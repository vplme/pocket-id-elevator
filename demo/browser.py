"""Run the browser suite against the local demo without touching daily's passkeys."""
import json
import os
import re
import subprocess
import tempfile

compose = ["docker", "compose"]
setup = compose + ["run", "--rm", "--no-deps", "-T", "seed", "python", "/demo/setup.py"]
subprocess.run(compose + ["run", "--rm", "smoke"], check=True)
user = json.loads(subprocess.check_output(setup + ["create-test"], text=True))
try:
    output = subprocess.check_output(compose + [
        "exec", "-T", "pocket-id", "./pocket-id", "one-time-access-token", user["username"]
    ], text=True)
    link = re.search(r"https://id\.localhost:8443/[^\s]+", output).group()
    env = dict(os.environ, COMPOSE_DEMO="1", TEST_LINK=link)
    env.pop("REVIEW_LINK", None)
    env["DEMO_PINS"] = subprocess.check_output(
        ["demo/open.sh", "daily", "--pins"], text=True).strip()
    with tempfile.NamedTemporaryFile() as ca:
        subprocess.run(compose + ["exec", "-T", "elevator", "cat", "/config/root.crt"],
                       stdout=ca, check=True)
        env["NODE_EXTRA_CA_CERTS"] = ca.name
        subprocess.run(["node", "tests/browser.cjs"], env=env, check=True)
finally:
    subprocess.run(setup + ["delete-test", user["username"], user["id"]], check=True)
