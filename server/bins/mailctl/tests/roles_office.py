"""Role membership, reconciliation, and Office provider lifecycle."""

import json

from cli_contract import ordered, pretty
from group_contract import Refusal, columns


def split_csv(text):
    return [part.strip() for part in text.split(",") if part.strip()]


def role(t):
    op = t.action
    headers = {"x-audit-reason": t.flag("reason")} if t.flag("reason") else {}
    if op == "create":
        body = {
            "description": t.flag("desc"),
            "domainScope": int(t.flag("domain-scope")),
            "name": t.flag("name"),
            "permissions": split_csv(t.flag("permissions")),
        }
        new = t.request("POST", "roles", body, headers=headers)
        return pretty(new) if t.json else f"Role created: id={new['id']}\n"
    if op == "update":
        # The empty strings explicitly clear the description and SoD class.
        fields = {
            "desc": "description",
            "domain-scope": "domainScope",
            "name": "name",
            "sod-class": "sodClass",
        }
        body = {
            field: t.flag(flag)
            for flag, field in fields.items()
            if "--" + flag in t.args
        }
        if "domainScope" in body:
            body["domainScope"] = int(body["domainScope"])
        key = t.flag("id")
        t.request("PUT", "roles/" + key, body, headers=headers)
        return f"Role {key} updated.\n"
    if op == "delete":
        assert t.yes
        t.request("DELETE", "roles/" + t.args[0], headers=headers)
        return f"Role {t.args[0]} deleted.\n"
    read_headers = headers if op == "apply" else {}
    roles = t.request("GET", "roles", headers=read_headers)
    if op == "list":
        defaults = {
            "id": 0,
            "name": "",
            "description": "",
            "permissions": None,
            "isBuiltin": False,
            "memberCount": 0,
            "createdAt": "",
            "updatedAt": "",
        }
        rows = [defaults | row for row in roles]
        if t.json:
            return pretty(rows)
        widths = [6, 26, 9, 9, 0]
        out = columns(widths, "ID", "Name", "Builtin", "Members", "Permissions")
        for row in rows:
            out += columns(
                widths,
                row["id"],
                row["name"],
                "yes" if row["isBuiltin"] else "no",
                row["memberCount"],
                ",".join(row["permissions"]),
            )
        return out
    if op == "export":
        rows = []
        for row in roles:
            detail = t.request("GET", f"roles/{row['id']}")
            rows.append(
                {
                    "name": row["name"],
                    "description": row.get("description", ""),
                    "permissions": row["permissions"],
                    "members": sorted(m["userEmail"] for m in detail["members"]),
                }
            )
        return pretty({"roles": rows})
    users = {
        r["email"]: r["id"] for r in t.request("GET", "users", headers=read_headers)
    }
    current = {r["name"]: r for r in roles}
    if op in ("grant", "revoke"):
        assert t.yes
        name, email = t.flag("role"), t.args[0]
        path = f"roles/{current[name]['id']}/members"
        if op == "grant":
            t.request(
                "POST",
                path,
                {"expiresAt": t.flag("expires"), "userId": users[email]},
                headers=headers,
            )
            return f'Granted role "{name}" to {email}.\n'
        t.request("DELETE", path + "/" + str(users[email]), headers=headers)
        return f'Revoked role "{name}" from {email}.\n'
    desired = {r["name"]: r for r in json.loads(t.case["stdin"])["roles"]}
    if op == "apply":
        assert not current
        for name, row in desired.items():
            body = {k: row[k] for k in ("description", "name", "permissions")}
            key = t.request("POST", "roles", body, headers=headers)["id"]
            t.out += f'+ created role "{name}" (id={key})\n'
            for email in row["members"]:
                t.request(
                    "POST",
                    f"roles/{key}/members",
                    {"userId": users[email]},
                    headers=headers,
                )
                t.out += f'+ granted {email} -> "{name}"\n'
        return "Apply complete.\n"
    assert op == "diff" and "--prune" in t.args
    for name, row in desired.items():
        if name not in current:
            t.out += f'+ create role "{name}"\n'
            continue
        existing = current[name]
        if existing["description"] != row["description"]:
            t.out += f'~ update role "{name}"\n'
        members = t.request("GET", f"roles/{existing['id']}")["members"]
        emails = {r["userEmail"] for r in members}
        for email in sorted(set(row["members"]) - emails):
            assert email in users
            t.out += f'+ grant {email} -> "{name}"\n'
        for email in sorted(emails - set(row["members"])):
            t.out += f'- revoke {email} from "{name}"\n'
    for name in sorted(current.keys() - desired.keys()):
        t.out += f'- delete role "{name}"\n'
    assert t.out
    raise Refusal("changes present", 2)


def report(t):
    feature = {r["key"]: r["enabled"] for r in t.request("GET", "features")}
    flags = []
    hints = []
    report = {"source": "admin feature registry", "endpoint": "/admin/features"}
    diagnostic = t.action == "diagnostics"
    if diagnostic:
        assert not feature
        report["status"] = "partial"
    for key, label in [
        ("feature.office_editing", "Office online editing"),
        ("feature.office_local_open", "Office local open"),
    ]:
        present = key in feature
        value = feature.get(key, False)
        state = "missing" if not present else "on" if value else "off"
        row = {
            "key": key,
            "label": label,
            "present": present,
            "state": state,
            "enabled": value,
            "defaultEnabled": False,
        }
        if not diagnostic:
            row["defaultOff"] = True
        row.update(
            configured=False,
            gatewayEffective=value,
            gatewaySource="unknown",
            dependencies=["feature.drive"],
        )
        if not diagnostic:
            hint = (
                "configure only after an approved Office provider and Drive policy are ready"
                if value
                else f"default-OFF; configure with 'mailctl feature set {key} on' only after the required policy and evidence are ready"
            )
            row.update(confirmationRequired=False, hint=hint)
            hints.append(f"{key}: {hint}")
        flags.append(row)
    report["flags"] = flags
    if diagnostic:
        return "" if t.quiet else pretty(report)
    assert not feature["feature.drive"] and any(row["enabled"] for row in flags)
    report["hints"] = hints + [
        "All Office and Drive History capabilities are default-OFF; no capability is enabled until explicitly configured.",
        "Enabled Office/History capabilities require feature.drive to be enabled before admission can succeed.",
    ]
    t.out = pretty(report)
    raise Refusal(
        "office doctor: one or more enabled flags have disabled Drive dependencies"
    )


def office(t):
    op = t.action
    if op == "status":
        raw = t.request("GET", "office", raw=True)
        if raw == "{}{}":
            raise Refusal("invalid JSON response: multiple JSON values")
        return t.render(json.loads(raw))
    if op in ("doctor", "diagnostics"):
        return report(t)
    generation = int(t.flag("generation"))
    headers = {"x-audit-reason": t.flag("reason")}
    method = "POST"
    provider = "office/providers/collabora"
    operations = "apps/collabora-code/operations"
    if op == "configure":
        method = "PUT"
        path = provider
        config = {
            "editorUrl": t.flag("editor-url"),
            "privateAllowCidrs": [],
            "privateAllowHosts": split_csv(t.flag("allow-hosts")),
            "profile": "existing-provider",
            "proofDiscoveryUrl": t.flag("discovery-url"),
            "wopiPublicBaseUrl": t.flag("wopi-base-url"),
        }
        body = {
            "buildId": None,
            "config": config,
            "entitlementState": "unknown",
            "expectedGeneration": generation,
            "profile": config["profile"],
        }
    elif op == "qualify":
        path = provider + "/qualify"
        body = {
            "buildDigest": "",
            "expectedGeneration": generation,
            "routeRevision": 1,
            "syntheticReceiptId": int(t.flag("synthetic-receipt")),
        }
    elif op == "activate":
        assert t.yes
        path = provider + "/activate"
        body = {
            "expectedGeneration": generation,
            "qualificationId": t.flag("qualification"),
            "scope": json.loads(t.flag("scope")),
        }
    elif op == "recover":
        assert t.yes
        path = operations + "/" + t.flag("operation") + "/recover"
        body = {"expectedGeneration": generation}
    else:
        assert op == "install" and t.yes
        path = operations
        key = t.flag("idempotency-key")
        headers["idempotency-key"] = key
        request = {
            "catalogRevision": 1,
            "ingress": json.loads(t.flag("ingress")),
            "profile": "managed-customer-proxy",
        }
        body = {
            "expectedProviderGeneration": generation,
            "idempotencyKey": key,
            "kind": op,
            "providerId": "collabora",
            "request": request,
        }
    return t.render(t.request(method, path, ordered(body), headers=headers))
