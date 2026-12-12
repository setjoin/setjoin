"""Ordered public effects of one operator command. Inputs are the scripted
peer replies. Requests and local effects are authored per supported action.
"""

import json
from urllib.parse import urlencode

from cli_contract import (
    admin,
    check,
    failed,
    flag,
    json_output,
    ordered,
    pretty,
    problem,
)


class Refusal(Exception):
    def __init__(self, reason, code=1):
        super().__init__(reason)
        self.code = code


def query(path, values):
    values = {k: v for k, v in values.items() if v != ""}
    return path + "?" + urlencode(sorted(values.items())) if values else path


def columns(widths, *values):
    return "".join(str(v).ljust(n) for v, n in zip(values, widths, strict=True)) + "\n"


class Contract:
    def __init__(self, case):
        self.case = case
        self.group, self.action, *tail = case["args"]
        self.args = [
            v for v in tail if v not in {"--json", "--quiet", "--", "-y", "--yes"}
        ]
        self.json = "--json" in tail
        self.quiet = "--quiet" in tail
        self.yes = bool({"--yes", "-y"}.intersection(tail))
        self.calls = []
        self.files = None
        if captures := case.get("capture_files"):
            self.files = {name: case.get("files", {}).get(name) for name in captures}
        self.out = self.err = ""
        self.exit = 0

    def flag(self, key, default=""):
        return flag(self.args, key, default)

    def request(
        self,
        method,
        path,
        body=None,
        *,
        error="",
        raw=False,
        ignore_failure=False,
        **headers,
    ):
        pos = len(self.calls)
        if self.case.get("binary_requests"):
            call = admin(method, path, **headers)
            call.pop("body")
            call["body_base64"] = body or ""
        else:
            call = admin(method, path, body, **headers)
        self.calls.append(call)
        replies = self.case.get("responses", [])
        reply = replies[pos] if pos < len(replies) else None
        if reply is None or reply.get("status", 200) >= 400:
            if ignore_failure:
                return None
            policy_document = (
                self.group == "ca"
                and self.action not in {"list", "create", "update", "delete", "reorder"}
                or self.group == "approval"
                and self.action in {"export", "diff", "apply"}
            )
            code = (
                3
                if (policy_document or self.group == "identity")
                and reply
                and reply["status"] == 403
                else 1
            )
            raise Refusal(error + problem(reply), code)
        data = reply.get("body", "{}")
        return data if raw else json.loads(data)

    def render(self, data):
        return json_output(ordered(data), self.case["args"])

    def verify(self, got, handler):
        try:
            out = handler(self)
        except Refusal as failure:
            return failed(
                got,
                str(failure),
                calls=self.calls,
                files=self.files,
                out=self.out,
                prefix=self.err,
                code=failure.code,
            )
        assert isinstance(out, str)
        check(
            got,
            calls=self.calls,
            out=self.out + out,
            err=self.err,
            code=self.exit,
            files=self.files,
        )


def feature(t):
    from cli_contract import prompt

    rows = t.request("GET", "features")
    default = {
        "key": "",
        "enabled": False,
        "description": "",
        "changeMode": "",
        "disableBehavior": "",
        "dependencies": None,
        "confirmationRequired": False,
    }
    values = [default | entry for entry in rows]

    def state(row):
        return "enabled" if row["enabled"] else "disabled"

    if t.action == "list":
        if t.json:
            return pretty(values)
        header = columns([46, 8, 0], "Key", "Enabled", "Description")
        return header + "".join(
            columns([46, 8, 0], r["key"], state(r), r["description"]) for r in values
        )
    key = t.args[0]
    item = next((v for v in values if v["key"] == key), None)
    if item is None:
        raise Refusal(f'no feature toggle found with key "{key}"')
    if t.action == "get":
        return (
            pretty(item)
            if t.json
            else f"{key}: {state(item)} — {item['description']}\n"
        )
    assert t.action == "set"
    setting = t.args[1]
    if item["confirmationRequired"] and not t.yes:
        t.err = prompt(f"Set security feature {key} to {setting}")
        assert t.case["stdin"].strip() == "no"
        raise Refusal("cancelled")
    t.request("PUT", "features/" + key, {"enabled": setting == "on"})
    return f"Feature {key} set to {setting}.\n"


def device(t):
    op, args = t.action, t.args
    if op == "list":
        return t.render(t.request("GET", "mam/devices")["devices"])
    if op == "policy":
        action, device, key, *value = args
        path = f"mam/devices/{device}/policy"
        if action == "set":
            t.request("PUT", path, {"policies": {key: value[0]}})
        else:
            assert action == "unset"
            t.request("DELETE", path + "/" + key)
        return ""
    path = ("mdm/" if op in {"show", "wipe"} else "mam/") + "devices/" + args[0]
    if op == "show":
        return t.render(t.request("GET", path))
    if op == "events":
        return t.render(t.request("GET", path + "/events")["events"])
    assert op in ("lock", "unlock", "wipe") and t.yes
    t.request(
        "POST",
        path + "/" + op,
        {"level": t.flag("level", "account")} if op == "wipe" else None,
    )
    return ""


def policy(t):
    op, args = t.action, t.args
    path = "mam/policies"
    if op == "list":
        doc = t.request("GET", path)
        return (
            ""
            if t.quiet
            else "Global policies:\n"
            + pretty(ordered(doc["global"]))
            + "\nGroup policies:\n"
            + pretty(ordered(doc["groups"]))
        )
    if op == "set":
        t.request("PUT", path, {"policies": {args[0]: args[1]}})
        return ""
    if op == "group":
        action, *rest = args
        if action == "list":
            return t.render(t.request("GET", path)["groups"])
        group, group_id, key, *value = rest
        if action == "set":
            t.request(
                "PUT",
                path + "/group",
                {
                    "group_id": int(group_id) if group_id.isdecimal() else 0,
                    "group_type": group,
                    "policies": {key: value[0]},
                },
            )
        else:
            assert action == "unset"
            t.request("DELETE", f"{path}/group/{group}/{group_id}/{key}")
        return ""
    assert op == "template"
    if args[0] == "list":
        return "".join(
            name.rsplit("/", 1)[1][:-5] + "\n"
            for name in sorted(t.case["files"])
            if name.endswith(".json")
        )
    name = args[1]
    filename = f".config/mailctl/templates/{name}.json"
    if args[0] == "save":
        doc = t.request("GET", path, error="failed to fetch policies: ")
        if t.files is not None:
            t.files[filename] = pretty(ordered(doc)).rstrip("\n")
        return "" if t.quiet else f"Template saved: $HOME/{filename}\n"
    assert args[0] == "load"
    doc = json.loads(t.case["files"][filename])
    policies = {item["policy_key"]: item["policy_value"] for item in doc["global"]}
    t.request("PUT", path, {"policies": policies}, error="apply global policies: ")
    for item in doc["groups"]:
        # The global operation is required. A group outside this operator's
        # scope receives exactly one attempt and cannot undo earlier changes.
        body = {
            "group_id": item["group_id"],
            "group_type": item["group_type"],
            "policies": {item["policy_key"]: item["policy_value"]},
        }
        t.request("PUT", path + "/group", body, ignore_failure=True)
    return (
        ""
        if t.quiet
        else f'Applied {len(policies)} global policies from template "{name}"\nTemplate "{name}" loaded.\n'
    )


def quarantine(t):
    op = t.action
    if op == "list":
        path = query(
            "quarantine", {k: t.flag(k) for k in ("status", "q", "offset", "limit")}
        )
        doc = t.request("GET", path)
        fields = [
            "id",
            "messageId",
            "mailboxId",
            "subject",
            "fromAddr",
            "originalTag",
            "reason",
            "reasonType",
            "previewToken",
            "quarantinedAt",
            "sizeBytes",
            "recipient",
        ]
        defaults = {
            k: 0 if k in ("id", "messageId", "mailboxId", "sizeBytes") else ""
            for k in fields
        }
        rows = [defaults | row for row in doc["items"]]
        if t.json:
            return pretty(rows)
        widths = [7, 31, 31, 16, 0]
        header = columns(widths, "ID", "Subject", "From", "Reason", "Quarantined")
        return header + "".join(
            columns(
                widths,
                row["id"],
                row["subject"],
                row["fromAddr"],
                row["reasonType"],
                row["quarantinedAt"] + " (active)",
            )
            for row in rows
        )
    if op == "stats":
        data = t.request("GET", "quarantine/stats")
        return (
            pretty(ordered(data))
            if t.json
            else "Active:   {active}\nReleased: {released}\nRejected: {rejected}\n".format(
                **data
            )
        )
    key = t.args[0]
    path = f"quarantine/{key}/{op}"
    if op == "preview":
        data = t.request("GET", path)
        return (
            pretty(data)
            if t.json
            else "Subject:       {subject}\nFrom:          {fromAddr}\nQuarantined:   {quarantinedAt}\n---\n{html}\n".format(
                **data
            )
        )
    assert op in ("release", "reject") and t.yes
    t.request("POST", path)
    verb = "released" if op == "release" else "rejected"
    return f"Quarantined message {key} {verb}.\n"


def audit(t):
    if t.action == "export":
        return t.request("GET", "audit/csv", mime=None, raw=True)
    assert t.action == "verify-chain"
    path = query("audit/verify", {"from_id": t.flag("from"), "to_id": t.flag("to")})
    chain = t.request("GET", path)["chain"]
    rows = [
        {"id": 0, "valid": False, "occurredAt": "", "action": ""} | row for row in chain
    ]
    failures = [row["id"] for row in chain if not row["valid"]]
    if t.json:
        return pretty({"chain": rows})
    assert failures
    t.out = f"Audit chain BROKEN: {len(failures)}/{len(rows)} row(s) failed verification (ids: {failures})\n"
    raise Refusal(f"audit chain integrity check failed: {len(failures)} broken row(s)")


def upgrade(t):
    op = t.action
    path = "system/upgrades"
    if op == "status":
        return t.render(t.request("GET", path))
    if op == "history":
        history = t.request("GET", path)["history"]
        return (
            pretty(ordered(history))
            if t.json
            else "".join(
                "{createdAt}  {intentId}  {releaseId}  {state}\n".format(**r)
                for r in history
            )
        )
    path += "/intents/" + t.args[0]
    if op == "watch":
        first = t.request("GET", path)
        assert first["state"] == "queued"
        final = t.request("GET", path)
        assert final["state"] == "verified"
        return "".join(
            pretty(ordered(r)) if t.json else "{updatedAt}  {state}\n".format(**r)
            for r in [first, final]
        )
    if op == "cancel":
        reason = t.flag("reason")
        data = t.request(
            "POST",
            path + "/cancel",
            {"expectedGeneration": t.flag("generation"), "reason": reason},
            headers={"x-audit-reason": reason},
        )
        return t.render(data)
    assert op == "diagnostics"
    data = t.request("GET", path + "/diagnostics")
    output = t.flag("output")
    key = output.removeprefix("$HOME/")
    if t.files[key] is not None:
        raise Refusal(
            f"write diagnostics output: publish new private artifact: link $HOME/.mailctl-private-artifact-$TEMP {output}: file exists"
        )
    t.files[key] = pretty(ordered(data))
    return f"Sanitized diagnostics written to {output}\n"


def mailbox(t):
    op = t.action
    if op in ("retained", "parity", "preview"):
        if op == "retained":
            data = t.request("GET", "mailboxes/retained")
            if not isinstance(data, list):
                raise Refusal(
                    "invalid response: expected an array of retained mailboxes"
                )
        else:
            path = (
                "mailboxes/lifecycle/parity"
                if op == "parity"
                else f"mailboxes/{int(t.args[0])}/lifecycle/preview"
            )
            data = t.request("GET", path)
        return t.render(data)
    assert t.yes
    key = t.args[0]
    if op in ("purge-approve", "purge-deny"):
        body = {"comment": t.flag("comment"), "decision": op.split("-")[1]}
        return t.render(t.request("POST", "mailbox-purge-approvals/" + key, body))
    assert t.case["generated_key"]
    reason = t.flag("reason")
    headers = {"x-audit-reason": reason, "idempotency-key": "$UUID"}
    body = {"idempotencyKey": "$UUID", "reason": reason}
    if op in ("purge-cancel", "purge-execute"):
        path = f"mailbox-purges/{key}/{op.split('-')[1]}"
    else:
        body["expectedGeneration"] = t.flag("generation")
        if op == "purge-schedule":
            path = f"mailboxes/{key}/purge"
            body.update(
                approverUserId=t.flag("approver-user"),
                previewDigest=t.flag("preview-digest").lower(),
            )
        else:
            path = f"mailboxes/{key}/lifecycle"
            body["action"] = op.replace("-", "_")
            if op == "reconnect":
                body.update(
                    targetUserId=t.flag("target-user"),
                    evidenceKind=t.flag("evidence-kind"),
                    identityLinkId=t.flag("identity-link"),
                    linkGeneration=t.flag("link-generation"),
                    sourceKeyDigest=t.flag("source-key-digest").lower(),
                )
    return t.render(t.request("POST", path, ordered(body), headers=headers))
