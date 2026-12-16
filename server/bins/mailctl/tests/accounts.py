"""Config and terminal contract from mailctl/DOX.md. Test inputs use a private
account without an entry in passwd, so all config paths are under HOME.
"""

import json

from cli_contract import api, check

CONFIG = ".mailctl/config.yaml"


def verify(case, got):
    name = case["name"]
    if name == "b-login-missing-server":
        check(got, code=1, err="Usage: mailctl login <server-url>\n")
    elif name == "b-login-tty":
        auth = json.loads(case["responses"][0]["body"])
        server = "http://127.0.0.1:$PORT"
        expected = (
            f"server: {server}\nauth:\n    mode: jwt\n"
            f"    token: {auth['access_token']}\n    refresh_token: {auth['refresh_token']}\n"
        )
        check(
            got,
            calls=[api("POST", "/auth/login", case["pty_login"], token=None)],
            out=f"Email: Password: \nLogged into {server}\n",
            files={CONFIG: expected},
        )
    elif name == "b-logout":
        # Only the expiring JWT pair is cleared. Existing API keys are retained.
        config = case["files"][CONFIG].split("    token:")[0]
        check(got, out="Logged out.\n", files={CONFIG: config})
    else:
        token = {
            "private-config-token": "cfg-token",
            "private-config-key": "cfg-key",
            "private-config-server": "cfg-token",
            "private-config-env-overrides": "env-token",
            "private-config-inline-yaml": "cfg-token",
        }[name]
        check(
            got,
            calls=[api("GET", "/api/admin/health", token=token)],
            out='{"status":"ok"}\n',
        )
