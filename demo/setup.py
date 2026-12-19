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


def request(path, body=None, method=None):
    req = Request("http://pocket-id:1411/api/admin/" + path,
                  data=json.dumps(body).encode() if body is not None else None,
                  headers={"X-API-KEY": (BOOT / "api").read_text(),
                           "Content-Type": "application/json"}, method=method)
    with local.open(req, timeout=5) as response:
        return None if response.status == 204 else json.load(response)


def api(path, body=None):
    result = request(path, body)
    if not isinstance(result, dict):
        raise TypeError(f"Expected a JSON object from {path}")
    return result


def client(name, callback):
    try:
        request("clients/" + name)
    except HTTPError as err:
        if err.code != 404:
            raise
        request("clients", {
            "id": name, "name": name.title(), "pkceEnabled": True,
            "requiresReauthentication": True, "skipConsent": True,
            "callbackURLs": [callback],
        })
    if not (CONFIG / name).exists():
        save(CONFIG / name, api(f"clients/{name}/secrets", {})["secret"])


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
        client("interactive", APP + "/callback")
        client("elevator", APP + "/unused")
        ids = [p["id"] for p in api(RESOURCE)["permissions"] if p["key"] in SCOPES]
        if len(ids) != len(SCOPES):
            raise RuntimeError("Pocket ID permissions unavailable")
        request(RESOURCE + "/clients/elevator", {"clientAccess": True, "clientPermissionIds": ids}, "PUT")
        save(CONFIG / "root-id", users["rootuser"]["id"])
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
    for role in ["pocket-id-admin", "library"]:
        try:
            http.open(APP + "/?role=" + role, timeout=5)
        except HTTPError as err:
            assert err.code == 303
            target = urlsplit(err.headers["Location"])
            assert target._replace(query="").geturl() == metadata["authorization_endpoint"]
            params = parse_qs(target.query)
            assert params["redirect_uri"] == [APP + "/callback"]
            assert params["client_id"] == ["interactive"]
            assert params["code_challenge_method"] == ["S256"]
            assert params["nonce"] and params["state"]
            assert "__Host-elevator=" in err.headers["Set-Cookie"]
        else:
            raise RuntimeError("Expected login redirect")
    print("PASS: verified TLS, OIDC discovery, both role redirects, session cookie and PKCE")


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
