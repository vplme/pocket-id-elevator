"""Run the ignored integration test against a fresh loopback-only Pocket ID."""
import json
import os
import secrets
import subprocess
import time
import urllib.request

BASE = "http://127.0.0.1:19411"
KEY = secrets.token_hex(32)
http = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def api(path, body=None, method=None):
    request = urllib.request.Request(
        BASE + "/api/admin/" + path,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"X-API-KEY": KEY, "Content-Type": "application/json"},
        method=method,
    )
    with http.open(request, timeout=5) as response:
        return json.load(response)


def user(name, admin):
    return api("users", dict(username=name, firstName="Test", lastName="User",
                             email=name+"@example.org", isAdmin=admin))["id"]


def run():
    for _ in range(60):
        try:
            api("users")
            break
        except OSError:
            time.sleep(0.5)
    else:
        raise RuntimeError("Pocket ID startup failed")

    root = user("rootuser", True)
    daily = user("daily", False)
    api("user-groups", dict(name="librarians", friendlyName="Librarians"))
    group = api("user-groups", dict(name="elevate-pocket-id-admin", friendlyName="Elevate"))
    api(f"users/{daily}/user-groups", {"userGroupIds": [group["id"]]}, "PUT")
    api("clients", dict(id="elevator", name="Elevator", pkceEnabled=True,
                        callbackURLs=["https://localhost/callback"]))
    secret = api("clients/elevator/secrets", {})["secret"]
    resource = "apis/00000000-0000-0000-0000-000000000000"
    scopes = {"users:read", "users:write", "admin-access:write", "groups:read", "groups:write"}
    ids = [p["id"] for p in api(resource)["permissions"] if p["key"] in scopes]
    api(resource+"/clients/elevator", dict(clientAccess=True, clientPermissionIds=ids), "PUT")
    if os.getenv("BROWSER_TEST"):
        import re
        import signal
        api("clients", dict(id="interactive", name="Interactive", pkceEnabled=True,
                            requiresReauthentication=True, skipConsent=True,
                            callbackURLs=["http://localhost:19412/callback"]))
        password = api("clients/interactive/secrets", {})["secret"]
        output = subprocess.check_output([
            "docker", "exec", container, "./pocket-id", "one-time-access-token", "daily"
        ], text=True)
        link = re.search(r"http://localhost:19411/[^\s]+", output).group()
        browser_env = dict(os.environ, TEST_LINK=link)
        if os.getenv("BROWSER_TEST") == "v2":
            reviewer = subprocess.check_output([
                "docker", "exec", container, "./pocket-id", "one-time-access-token", "rootuser"
            ], text=True)
            browser_env["REVIEW_LINK"] = re.search(r"http://localhost:19411/[^\s]+", reviewer).group()
        env = dict(os.environ, TEST_ROOT=root, CLIENT_ID="interactive",
                 CLIENT_SECRET=password,SERVICE_ID="elevator",SERVICE_SECRET=secret,
                 DATABASE_URL="sqlite::memory:",BIND="127.0.0.1:19412")
        server = subprocess.Popen([
            "cargo", "test", "--locked", "browser_fixture", "--", "--ignored"
        ], env=env, start_new_session=True)
        try:
            for _ in range(100):
                if server.poll() is not None:
                    raise RuntimeError("Browser fixture exited")
                try:
                    http.open("http://127.0.0.1:19412/style.css").close()
                    break
                except OSError:
                    time.sleep(.2)
            else:
                raise RuntimeError("Browser fixture startup failed")
            subprocess.run(["node", "tests/browser.cjs"],
                           env=browser_env, check=True)
            assert not api(f"users/{daily}")["isAdmin"]
            assert api(f"users/{root}")["isAdmin"]
        finally:
            if server.poll() is None:
                os.killpg(server.pid, signal.SIGTERM)
            server.wait()
        return
    api("clients", dict(id="monitor", name="Monitor", callbackURLs=["https://localhost/callback"]))
    monitor = api("clients/monitor/secrets", {})["secret"]
    reads = [p["id"] for p in api(resource)["permissions"] if p["key"] == "users:read"]
    api(resource+"/clients/monitor", dict(clientAccess=True, clientPermissionIds=reads), "PUT")
    subprocess.run(["cargo", "test", "--locked", "pocket_id_live", "--", "--ignored"],
                   env=dict(os.environ, TEST_ROOT=root, TEST_DAILY=daily,
                            TEST_SECRET=secret,
                            MONITOR_ID="monitor", MONITOR_SECRET=monitor,
                            MONITOR_DATABASE_URL="sqlite::memory:", NO_PROXY="localhost,127.0.0.1"), check=True)


if __name__ == "__main__":
    container = subprocess.check_output([
        "docker", "run", "--rm", "-d", "-p", "127.0.0.1:19411:1411",
        "-e", "APP_URL=http://localhost:19411", "-e", "ANALYTICS_DISABLED=true",
        "-e", "STATIC_API_KEY="+KEY, "-e", "ENCRYPTION_KEY="+secrets.token_hex(32),
        "ghcr.io/pocket-id/pocket-id:v3.2.0"], text=True).strip()
    try:
        run()
    finally:
        subprocess.run(["docker", "stop", container], check=True)
