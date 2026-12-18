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
    group = api("user-groups", dict(name="elevate-pocket-id-admin", friendlyName="Elevate"))
    api(f"users/{daily}/user-groups", {"userGroupIds": [group["id"]]}, "PUT")
    api("clients", dict(id="elevator", name="Elevator", pkceEnabled=True,
                        callbackURLs=["https://localhost/callback"]))
    secret = api("clients/elevator/secrets", {})["secret"]
    resource = "apis/00000000-0000-0000-0000-000000000000"
    scopes = {"users:read", "users:write", "admin-access:write"}
    ids = [p["id"] for p in api(resource)["permissions"] if p["key"] in scopes]
    api(resource+"/clients/elevator", dict(clientAccess=True, clientPermissionIds=ids), "PUT")
    subprocess.run(["cargo", "test", "--locked", "pocket_id_live", "--", "--ignored"],
                   env=dict(os.environ, TEST_ROOT=root, TEST_DAILY=daily,
                            TEST_SECRET=secret, NO_PROXY="localhost,127.0.0.1"), check=True)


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
