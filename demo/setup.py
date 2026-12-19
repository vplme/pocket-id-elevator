"""Provision only the isolated Docker Compose demo."""
import json
import os
import secrets
import ssl
import sys
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
)

ID = "https://id.localhost:8443"
APP = "https://elevator.localhost:8443"
WEB = "elevator-web"
SERVICE = "elevator-service"
CONFIG = Path("/config")
BOOT = Path("/bootstrap")
SCOPES = {"users:read", "users:write", "admin-access:write", "groups:read", "groups:write"}
RESOURCE = "apis/00000000-0000-0000-0000-000000000000"
local = build_opener(ProxyHandler({}))


def save(path, text):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(text)
    tmp.chmod(0o400)
    os.chown(tmp, 65532, 65532)
    tmp.replace(path)


def init():
    for name in ["encryption", "api"]:
        if not (BOOT / name).exists():
            save(BOOT / name, secrets.token_hex(32))


def request(path, body=None, method=None, content_type="application/json"):
    if body is not None and not isinstance(body, bytes):
        body = json.dumps(body).encode()
    req = Request("http://pocket-id:1411/api/admin/" + path, data=body,
                  headers={"X-API-KEY": (BOOT / "api").read_text(),
                           "Content-Type": content_type}, method=method)
    with local.open(req, timeout=5) as response:
        data = response.read()
        return json.loads(data) if data else None


def api(path, body=None):
    result = request(path, body)
    if not isinstance(result, dict):
        raise TypeError(f"Expected a JSON object from {path}")
    return result


def find_client(client_id):
    try:
        return api("clients/" + client_id)
    except HTTPError as err:
        if err.code != 404:
            raise
        return None


def client(client_id, label, callback):
    existing = find_client(client_id)
    if existing is None:
        request("clients", {
            "id": client_id, "name": label, "pkceEnabled": True,
            "requiresReauthentication": True, "skipConsent": True,
            "callbackURLs": [callback],
        })
    elif existing["name"] != label or existing["callbackURLs"] != [callback]:
        raise RuntimeError(f"Unexpected demo client {client_id}")
    if existing is None or not (CONFIG / client_id).exists():
        save(CONFIG / client_id, api(f"clients/{client_id}/secrets", {})["secret"])


def retire_legacy_client(client_id, callback):
    secret = CONFIG / client_id
    if not secret.exists():
        return
    existing = find_client(client_id)
    if existing:
        if existing["name"] != client_id.title() or existing["callbackURLs"] != [callback]:
            raise RuntimeError(f"Refusing to replace customized client {client_id}")
        request("clients/" + client_id, method="DELETE")
    secret.unlink()


def ensure_launch_url():
    web = api("clients/" + WEB)
    if not web.get("launchURL") and web["callbackURLs"] == [APP + "/callback"]:
        request("clients/" + WEB, {**web, "launchURL": APP}, "PUT")


def client_logo(name):
    if api(f"clients/{name}")["hasLogo"]:
        return
    boundary = secrets.token_hex(16)
    body = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="file"; filename="elevate.png"\r\n'
        "Content-Type: image/png\r\n\r\n"
    ).encode() + Path("/elevate.png").read_bytes() + f"\r\n--{boundary}--\r\n".encode()
    request(f"clients/{name}/logo?light=true", body,
            content_type=f"multipart/form-data; boundary={boundary}")


def seed():
    retries = 59
    while True:
        try:
            users = {u["username"]: u for u in api("users")["data"] or []}
            break
        except (URLError, ConnectionError):
            if not retries:
                raise
            retries -= 1
            time.sleep(1)
    if not (CONFIG / "root-id").exists():
        for name in ("rootuser", "daily"):
            if name not in users:
                users[name] = api("users", {
                    "username": name, "firstName": "Demo", "lastName": name.title(),
                    "email": name + "@example.org", "isAdmin": name == "rootuser",
                })
        groups = {g["name"]: g["id"] for g in api("user-groups")["data"] or []}
        for name, label in [("librarians", "Librarians"), ("elevate-pocket-id-admin", "Elevate")]:
            if name not in groups:
                groups[name] = api("user-groups", {"name": name, "friendlyName": label})["id"]
        request(f"users/{users['daily']['id']}/user-groups",
                {"userGroupIds": [groups["elevate-pocket-id-admin"]]}, "PUT")
        save(CONFIG / "root-id", users["rootuser"]["id"])
    if not (CONFIG / "clients-ready").exists():
        client(WEB, "Elevator", APP + "/callback")
        client(SERVICE, "Elevator Service", APP + "/unused")
        ids = [p["id"] for p in api(RESOURCE)["permissions"] if p["key"] in SCOPES]
        if len(ids) != len(SCOPES):
            raise RuntimeError("Pocket ID permissions unavailable")
        request(RESOURCE + "/clients/" + SERVICE, {"clientAccess": True, "clientPermissionIds": ids}, "PUT")
        retire_legacy_client("interactive", APP + "/callback")
        retire_legacy_client("elevator", APP + "/unused")
        save(CONFIG / "clients-ready", "1")
    ensure_launch_url()
    for name in (WEB, SERVICE):
        client_logo(name)
    root = (CONFIG / "root-id").read_text()
    if not api("users/" + root)["isAdmin"]:
        raise RuntimeError("Demo permanent admin missing")
    save(CONFIG / "policy.yaml", Path("/demo/policy.yaml.in").read_text().replace("@ROOT@", root))
    print("Demo ready. For a first sign-in link run docker compose exec pocket-id ./pocket-id one-time-access-token daily")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def smoke():
    tls = ssl.create_default_context(cafile="/config/root.crt")
    http = build_opener(ProxyHandler({}), HTTPSHandler(context=tls), NoRedirect())
    with http.open(ID + "/.well-known/openid-configuration", timeout=5) as response:
        metadata = json.load(response)
    assert metadata["issuer"] == ID
    with http.open(APP + "/launch", timeout=5) as response:
        page = response.read().decode()
        assert "img-src 'self'" in response.headers["Content-Security-Policy"]
    for path, mime in [("/favicon.ico", "image/x-icon"), ("/elevate.svg", "image/svg+xml"),
                       ("/apple-touch-icon.png", "image/png"), ("/site.webmanifest", "application/manifest+json")]:
        assert f'href="{path}"' in page
        with http.open(APP + path, timeout=5) as response:
            assert response.headers.get_content_type() == mime
            if path == "/site.webmanifest":
                icons = json.load(response)["icons"]
            else:
                assert response.read()
    assert {icon["sizes"] for icon in icons} == {"192x192", "512x512"}
    for icon in icons:
        with http.open(APP + icon["src"], timeout=5) as response:
            assert response.headers.get_content_type() == icon["type"]
            assert response.read(8) == b"\x89PNG\r\n\x1a\n"
    for name in (WEB, SERVICE):
        with http.open(f"{ID}/api/clients/{name}/logo?light=true", timeout=5) as response:
            assert response.headers.get_content_maintype() == "image"
    for role in ["pocket-id-admin", "library"]:
        try:
            http.open(APP + "/?role=" + role, timeout=5)
        except HTTPError as err:
            assert err.code == 303
            target = urlsplit(err.headers["Location"])
            assert target._replace(query="").geturl() == metadata["authorization_endpoint"]
            params = parse_qs(target.query)
            assert params["redirect_uri"] == [APP + "/callback"]
            assert params["client_id"] == [WEB]
            assert params["code_challenge_method"] == ["S256"]
            assert params["nonce"] and params["state"]
            assert "__Host-elevator=" in err.headers["Set-Cookie"]
        else:
            raise RuntimeError("Expected login redirect")
    print("PASS: verified icons, TLS, OIDC discovery, both role redirects, session cookie and PKCE")


def create_test():
    name = "browser" + secrets.token_hex(6)
    group = next(g for g in api("user-groups")["data"] if g["name"] == "elevate-pocket-id-admin")
    user = api("users", {
        "username": name, "firstName": "Test", "lastName": "Browser",
        "email": name + "@example.org", "isAdmin": False,
    })
    try:
        request(f"users/{user['id']}/user-groups", {"userGroupIds": [group["id"]]}, "PUT")
    except Exception:
        request("users/" + user["id"], method="DELETE")
        raise
    print(json.dumps({"username": name, "id": user["id"]}))


def delete_test():
    import re
    from uuid import UUID
    name, uid = sys.argv[2:]
    path = "users/" + str(UUID(uid))
    if not re.fullmatch("browser[0-9a-f]{12}", name) or api(path)["username"] != name:
        raise RuntimeError("Not the expected browser test account")
    request(path, method="DELETE")


if __name__ == "__main__":
    {"init": init, "seed": seed, "smoke": smoke,
     "create-test": create_test, "delete-test": delete_test}[sys.argv[1]]()
