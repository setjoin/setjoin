"""Process expectations. Build requests from documented operations and case
inputs, and compare the exact process boundary, including absence of effects.
"""

import base64
import json


def compact(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def pretty(value):
    return json.dumps(value, ensure_ascii=False, indent=2) + "\n"


def api(
    method,
    path,
    data=None,
    *,
    token="test-token",
    mime="application/json",
    headers=None,
):
    header = {}
    if token:
        header["authorization"] = "Bearer " + token
    if mime:
        header["content-type"] = mime
    header.update(headers or {})
    body = data if isinstance(data, str) else compact(data) if data is not None else ""
    return {"method": method, "path": path, "headers": header, "body": body}


def check(got, *, calls=(), out="", err="", code=0, files=None):
    assert got["exit"] == code, f"expected {code}, got {got['exit']}"
    assert len(got["requests"]) == len(calls), "request count"
    for index, (actual, expected) in enumerate(
        zip(got["requests"], calls, strict=True)
    ):
        assert actual.keys() == expected.keys(), "request fields"
        for field in expected:
            assert actual[field] == expected[field], f"request {index} {field}"
    assert got["stdout"] == out, "stdout"
    assert got["stderr"] == err, "stderr"
    assert ("files" in got) == (files is not None), "artifact capture"
    if files is not None:
        assert got["files"].keys() == files.keys(), "artifact names"
        for name, want in files.items():
            item = got["files"][name]
            if want is None:
                assert item is None, f"{name} was published"
                continue
            content, mode = want if isinstance(want, tuple) else (want, 0o600)
            assert item is not None and item["mode"] == mode, f"{name} permissions"
            if isinstance(content, bytes):
                assert (
                    base64.b64decode(item["body_base64"], validate=True) == content
                ), name
            else:
                assert item["body"] == content, name


def ordered(value):
    """Untyped maps are displayed in key order, including nested maps."""
    return json.loads(json.dumps(value, sort_keys=True))


def json_output(value, args):
    if "--quiet" in args:
        return ""
    return pretty(value) if "--json" in args else compact(value) + "\n"


def flag(args, name, default=""):
    option = "--" + name
    return args[args.index(option) + 1] if option in args else default


def admin(method, path, data=None, **kwargs):
    return api(method, "/api/admin/" + path, data, **kwargs)


def failed(got, reason, *, calls=(), out="", prefix="", code=1, files=None):
    check(
        got,
        calls=calls,
        code=code,
        out=out,
        err=f"{prefix}Error: {reason}\n",
        files=files,
    )


def problem(response):
    """Construct the operator diagnostic from the peer's HTTP problem."""
    from http import HTTPStatus

    if response is None:
        return "HTTP 599: unexpected request"
    status = response["status"]
    assert status >= 400
    body = response.get("body", "")
    try:
        data = json.loads(body or "{}")
    except ValueError:
        data = {"detail": " ".join(body.split())}
    if data.get("code") and not isinstance(data["code"], str):
        return f"HTTP {status}: {body}"
    code = " " + data["code"] if data.get("code") else ""
    detail = data.get("detail") or HTTPStatus(status).phrase
    message = f"HTTP {status}{code}: {detail}"
    if remediation := data.get("remediation"):
        message += f" (remediation: {remediation})"
    if retry := response.get("headers", {}).get("Retry-After"):
        message += f" (retry after: {retry})"
    return message


def prompt(label):
    return f"{label} — are you sure? (type 'yes' to confirm): "


def table(rows):
    if not rows:
        return "(empty)\n"
    fields = list(rows[0])
    records = [fields, *[[str(row[key]) for key in fields] for row in rows]]
    widths = [max(map(len, column)) + 2 for column in zip(*records, strict=True)]
    return "".join(
        "".join(
            cell.ljust(width) for cell, width in zip(row, widths, strict=True)
        ).rstrip()
        + "\n"
        for row in records
    )
