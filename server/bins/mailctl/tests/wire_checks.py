"""ARCH-041 at the mailctl HTTP boundary."""

import base64
import json

from cli_contract import api, check, pretty


def check_wire(binary, observe):
    get = api("GET", "/api/admin/health")
    for bad in (
        b'{"ok":true} {}',
        b'{"ok":true} trailing',
        rb'{"a":"yes","\u0061":"no"}',
        b'{"label":"\xe2\x82"}',
        rb'{"label":"\ud800"}',
    ):
        got = observe(
            binary,
            {
                "args": ["health", "check", "--json"],
                "responses": [{"body_base64": base64.b64encode(bad).decode()}],
            },
        )
        assert got["exit"] == 1 and got["stdout"] == "" and got["requests"] == [get]
        assert got["stderr"].startswith("Error: invalid JSON response: ")
        assert "\ufffd" not in got["stderr"]
    status = {"id": 9007199254740993, "label": "a<&>\u2028\u2029"}
    got = observe(
        binary,
        {
            "args": ["health", "check", "--json"],
            "responses": [{"body": json.dumps(status)}],
        },
    )
    check(got, calls=[get], out=pretty(status))
    name = "mail<&>.test"
    got = observe(
        binary,
        {
            "args": ["domain", "add", name],
            "responses": [{"body": '{"id":9007199254740993}'}],
        },
    )
    check(
        got,
        calls=[api("POST", "/api/admin/domains", {"name": name})],
        out=f"Domain {name} added (id 9007199254740993).\n",
    )
    for extra in ('{"x":1,"x":2}', "[] []"):
        got = observe(
            binary,
            {
                "args": [
                    "eap",
                    "create",
                    "--name",
                    "raw",
                    "--primary",
                    "x@y",
                    "--additional",
                    extra,
                ]
            },
        )
        assert (
            got["exit"] != 0
            and not got["requests"]
            and not got["stdout"]
            and got["stderr"]
        )
    got = observe(
        binary, {"args": ["mailbox", "retained"], "responses": [{"body": "{}"}]}
    )
    check(
        got,
        calls=[api("GET", "/api/admin/mailboxes/retained")],
        code=1,
        err="Error: invalid response: expected an array of retained mailboxes\n",
    )
    for raw, reason in [
        ("bad", "invalid syntax"),
        ("9223372036854775808", "value out of range"),
    ]:
        got = observe(
            binary,
            {
                "args": ["user", "quota", "set", "ada@example.test", raw],
                "responses": [{"body": '[{"email":"ada@example.test","id":17}]'}],
            },
        )
        check(
            got,
            calls=[api("GET", "/api/admin/users")],
            code=1,
            err=f'Error: invalid bytes "{raw}": {reason}\n',
        )
