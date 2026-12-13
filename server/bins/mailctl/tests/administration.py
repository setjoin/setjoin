"""Accounts, directory sync, domains, quotas and system administration."""

import csv
import io
import json
from urllib.parse import quote_plus

from cli_contract import (
    admin,
    check,
    failed,
    flag,
    json_output,
    ordered,
    pretty,
    problem,
    prompt,
    table,
)

MISSING = {
    "domain add": "usage: mailctl domain add <name>",
    "domain delete": "usage: mailctl domain delete <name>",
    "user delete": "email required",
    "user password": "usage: mailctl user password <email> (--new-password-file <path> | --new-password-stdin)",
    "user quota": "usage: mailctl user quota get <email> | set <email> <bytes>",
    "user bulk-create": "usage: mailctl user bulk-create <file.csv>",
    "config get": "config key required",
    "migration status": "job ID required",
    "migration cancel": "job ID required",
    "webhook create": "--url and --events are required",
    "webhook delete": "webhook ID required",
    "webhook rotate-secret": "webhook ID required",
    "webhook deliveries": "webhook ID required",
    "spam reset": "usage: mailctl spam reset <userId>",
    "storage migrate": "--target is required or set STORAGE_PROVIDER",
}
SECRET_ERRORS = {
    "password-argv-refused": "--password must not be passed on the command line (process listings and shell history expose it); pass --password-file (0600) or --password-stdin instead",
    "password-sources-conflict": "choose only one of --password-file or --password-stdin",
    "password-empty": "new password from stdin is empty",
    "password-large": "new password from stdin exceeds 4096 bytes",
    "password-file-newline": "new password contains invalid characters",
    "password-file-missing": "read initial password: lstat $HOME/missing: no such file or directory",
    "password-required": "a new password is required: pass --new-password-file (0600) or --new-password-stdin",
    **{
        f"password-file-{fault}": "initial password must be a regular non-symlink 0600 file of 1-4096 bytes"
        for fault in ("public", "symlink", "empty")
    },
}


def bulk(case, got):
    rows = list(csv.DictReader(io.StringIO(case["files"]["users.csv"])))
    calls = [
        admin(
            "POST",
            "users",
            {
                "displayName": row["display_name"],
                "email": row["email"],
                "password": row["password"],
            },
        )
        for row in rows
    ]
    quiet = "--quiet" in case["args"]
    out = err = ""
    errors = 0
    for index, row in enumerate(rows):
        reply = case["responses"][index] if index < len(case["responses"]) else None
        if not reply or reply.get("status", 200) >= 400:
            errors += 1
            err += f"  FAIL {row['email']}: {problem(reply)}\n"
        elif not quiet:
            out += f"  CREATED {row['email']}\n"
    if not quiet:
        out += f"Done: {len(rows) - errors} created, {errors} failed\n"
    assert errors > 0
    failed(
        got,
        f"bulk-create: {errors}/{len(rows)} failed",
        calls=calls,
        out=out,
        prefix=err,
    )


def search_user(email):
    return admin("GET", f"users?q={quote_plus(email)}&limit=100&offset=0")


def quota(case, got, tail):
    op, email, *size = tail
    calls = [search_user(email)]
    replies = case["responses"]
    if replies[0].get("status", 200) >= 400:
        return failed(got, problem(replies[0]), calls=calls)
    users = json.loads(replies[0]["body"])
    found = [u["id"] for u in users if u["email"] == email]
    if not found:
        return failed(got, f'no user found with email "{email}"', calls=calls)
    path = f"users/{found[0]}/quota"
    if op == "get":
        calls.append(admin("GET", path))
        out = json_output(json.loads(replies[1]["body"]), case["args"])
        return check(got, calls=calls, out=out)
    if not size:
        return failed(got, "usage: mailctl user quota set <email> <bytes>", calls=calls)
    try:
        value = int(size[0])
    except ValueError:
        return failed(got, f'invalid bytes "{size[0]}": invalid syntax', calls=calls)
    if value >= 2**63:
        return failed(got, f'invalid bytes "{value}": value out of range', calls=calls)
    if value <= 0:
        return failed(
            got,
            "quota bytes must be positive; the server ignores non-positive values (a quota cannot be zeroed this way)",
            calls=calls,
        )
    calls.append(admin("PUT", path, {"quotaBytes": value}))
    out = (
        pretty({"email": email, "quotaBytes": value})
        if "--json" in case["args"]
        else f"Quota set for {email}: {value} bytes.\n"
    )
    check(got, calls=calls, out=out)


def directory(got, calls, op, reply, as_json):
    counters = ["checked", "created", "updated", "disabled", "skipped", "errors"]

    def counts(entry):
        return {k: entry.get(k, 0) for k in counters}

    failure = None
    if op == "sync-log":
        data = [
            dict(
                source=row["source"],
                **counts(row),
                durationSeconds=row["durationSeconds"],
                syncedAt=row["syncedAt"],
            )
            for row in reply or []
        ]
        columns = ["SyncedAt", *map(str.title, counters), "Duration(s)"]
        widths = [21, 8, 8, 8, 9, 8, 7, 0]
        lines = [
            columns,
            *[
                [row["syncedAt"], *counts(row).values(), row["durationSeconds"]]
                for row in data
            ],
        ]
        out = (
            "".join(
                "".join(str(v).ljust(w) for v, w in zip(line, widths, strict=True))
                + "\n"
                for line in lines
            )
            if data
            else "No sync log entries.\n"
        )
    elif op == "sync":
        data = dict(**counts(reply or {}), duration=(reply or {}).get("duration", ""))
        out = (
            "Sync complete: "
            + " ".join(f"{key}={value}" for key, value in data.items())
            + "\n"
        )
        if data["errors"]:
            failure = f"sync completed with {data['errors']} error(s)"
    else:
        assert op == "health"
        row = reply or {}
        data = dict(
            lastSync=row.get("lastSync"),
            status=row.get("status", ""),
            **counts(row),
            pendingConflicts=row.get("pendingConflicts", 0),
        )
        out = f"Status: {data['status']}\nLast sync: {data['lastSync'] or 'never'}\n"
        out += (
            "  ".join(f"{k.title()}: {v}" for k, v in counts(row).items())
            + f"\nPending conflicts: {data['pendingConflicts']}\n"
        )
        if data["status"] != "healthy":
            failure = f"directory sync status: {data['status']}"
    if as_json:
        out = pretty(data)
    if failure:
        return failed(got, failure, calls=calls, out=out)
    check(got, calls=calls, out=out)


def format_success(command, data, arg, args):
    if command in ("migration cancel", "domain delete"):
        return ""
    if "--json" in args:
        return pretty(
            data if command in ("tls status", "spam status") else ordered(data)
        )
    if command.endswith(" list"):
        return table(ordered(data))
    if command in ("domain add", "user create"):
        label, verb = (
            ("Domain", "added") if command == "domain add" else ("User", "created")
        )
        return f"{label} {arg} {verb} (id {data['id']}).\n"
    if command.startswith("webhook "):
        secret = (
            f"signing secret (save now — cannot be recovered):\n  {data['secret']}\n"
        )
        if command == "webhook create":
            return (
                f"Webhook created (id {data['id']}).\n\n  "
                + secret[0].upper()
                + secret[1:]
            )
        assert command == "webhook rotate-secret"
        return f"Webhook {arg} secret rotated.\n\n  New {secret}\nUpdate your receiver's HMAC verification with this secret. The previous\nsecret stays valid briefly (prev_secret) so in-flight deliveries don't break.\n"
    if command == "system status":
        return "Status:       {status}\nPID:          {pid}\nUptime:       {uptime_sec} seconds\nVersion:      {version}\nGoroutines:   {goroutines}\nMemory:       {memory_mb} MB\nStarted:      {started_at}\n".format(
            **data
        )
    if command == "system restart":
        return "Restarting: {status} (mode: {mode})\n".format(**data)
    if command == "system stop":
        return "Stopping: {status}\n".format(**data)
    if command == "auto-update status":
        return f"Enabled:       {str(data['enabled']).lower()}\nChannel:       {data['channel']}\nInterval:      {data['check_interval']}\nAuto-apply:    {str(data['auto_apply_safe']).lower()}\n"
    if command == "tls status":
        assert data["enabled"]
        return (
            "TLS: enabled\nChallenge: {challenge}\nDomains: [{domains[0]}]\nEmail: {email}\nDNS Provider: {dns_provider}\nCache Dir: {cache_dir}\n\nCertificate:\n".format(
                **data
            )
            + "  Subject:   {subject}\n  Issuer:    {issuer}\n  Not Before: {not_before}\n  Not After:  {not_after}\n  Days Left:  {days_left}\n".format(
                **data["cert_info"]
            )
        )
    if command == "spam status":
        assert data["enabled"]
        return "Status:     enabled\nModels:     {total_models} users trained ({disabled_users} opted out)\nSamples:    {total_samples} total ({avg_samples} avg/user)\nActive:     {active_week} users this week\nAccuracy:   {fp_rate:.2%} FP rate ({total_fp} rescues / {total_classified} classified)\n".format(
            **data
        )
    assert command.startswith(("health ", "storage ", "config ", "migration "))
    return json_output(ordered(data), args)


def verify_admin(case, got, actions):
    name = case["name"]
    args = case["args"]
    group, op, *tail = args
    command = f"{group} {op}"
    if op == "bogus" and group != "health":
        if group == "tls":
            return failed(got, 'tls: unknown action "bogus" (use: status, set)')
        return failed(
            got,
            f"unknown {group} action: {op} (try: {', '.join(actions[group].split())})",
        )
    if name in SECRET_ERRORS:
        return failed(got, SECRET_ERRORS[name])
    if name == "config-server":
        return failed(
            got, 'http: Get "/api/admin/health": unsupported protocol scheme ""'
        )
    if name.startswith("incomplete-") and name != "incomplete-11":
        return failed(got, MISSING[command])
    values = [a for a in tail if a not in {"--json", "--yes", "-y", "--quiet"}]
    arg = next(iter(values), "")
    if command == "user quota":
        return quota(case, got, values)
    if command == "user bulk-create":
        return bulk(case, got)
    mode = "full_restart" if tail and tail[0] == "--full" else "hot_reload"
    labels = {
        "domain delete": f"Delete domain {arg}",
        "user delete": f"Delete user {arg}",
        "webhook delete": f"Delete webhook {arg}",
        "spam reset": f"Reset spam model for user {arg}",
        "system restart": f"Restart system (mode: {mode})",
        "system stop": "Stop system",
    }
    prefix = ""
    if command in labels and not {"--yes", "-y"}.intersection(args):
        prefix = prompt(labels[command])
        if case.get("stdin", "").strip().lower() != "yes":
            return failed(got, "cancelled", prefix=prefix)
    env = case.get("env", {})
    token = env.get("MAILCTL_TOKEN", "test-token") or env.get("MAILCTL_API_KEY")
    read = {
        "domain list": "domains",
        "user list": "users",
        "webhook list": "webhooks",
        "webhook events": "webhooks/events",
        "webhook deliveries": f"webhooks/{arg}/deliveries",
        "config list": "system/config",
        "config get": f"system/config/{arg}",
        "migration list": "migration/jobs",
        "migration status": f"migration/jobs/{arg}",
        "storage status": "storage/status",
        "system status": "system/status",
        "auto-update status": "system/auto-update",
        "tls status": "tls/status",
        "spam status": "spam",
    }
    if group == "health":
        request = admin("GET", "health", token=token)
    elif group in {"ad", "ldap"}:
        request = admin("POST" if op == "sync" else "GET", group + "/" + op)
    elif command in read:
        request = admin("GET", read[command])
    elif command in ("user delete", "user password"):
        email = next(v for v in values if "@" in v)
        calls = [search_user(email)]
        replies = case["responses"]
        users = json.loads(replies[0]["body"])
        (target,) = [u["id"] for u in users if u["email"] == email]
        if op == "delete":
            calls.append(admin("DELETE", f"users/{target}"))
        else:
            password = case["stdin"].rstrip("\r\n")
            calls.append(
                admin("PUT", f"users/{target}/password", {"password": password})
            )
        if len(replies) == 1:
            return failed(got, problem(None), calls=calls, prefix=prefix)
        assert replies[1].get("status", 200) < 400
        out = f"Password updated for {email}.\n" if op == "password" else ""
        return check(got, calls=calls, out=out, err=prefix)
    elif op == "delete" or command == "spam reset":
        request = admin(
            "DELETE",
            {
                "domain": f"domains?name={arg}",
                "webhook": f"webhooks/{arg}",
                "spam": f"spam/models/{arg}",
            }[group],
        )
    elif command == "user create":
        password = (
            case.get("files", {}).get("password", case.get("stdin", "")).rstrip("\r\n")
        )
        arg = flag(args, "email")
        request = admin(
            "POST",
            "users",
            {
                "displayName": flag(args, "display"),
                "email": arg,
                "password": password,
            },
        )
    elif command == "domain add":
        request = admin("POST", "domains", {"name": arg})
    elif command == "webhook create":
        request = admin(
            "POST",
            "webhooks",
            {"eventTypes": flag(args, "events").split(","), "url": flag(args, "url")},
        )
    elif command == "webhook rotate-secret":
        request = admin("POST", f"webhooks/{arg}/rotate-secret")
    elif command == "migration cancel":
        request = admin("POST", f"migration/jobs/{arg}/cancel")
    elif command == "storage verify":
        request = admin("POST", "storage/dr-scan")
    elif command == "storage migrate":
        request = admin("POST", f"storage/migrate?target={env['STORAGE_PROVIDER']}")
    elif command == "system restart":
        request = admin("POST", "system/restart", {"mode": mode})
    elif command == "system stop":
        request = admin("POST", "system/stop", {"drain_timeout_sec": 30})
    elif group == "auto-update":
        settings = {"enabled": op == "enable"}
        if settings["enabled"]:
            settings.update(
                auto_apply_safe=False,
                channel="stable",
                check_interval="daily",
                notify_admin=True,
                require_confirm_breaking=True,
            )
        request = admin("PUT", "system/auto-update", ordered(settings))
    else:
        assert command == "tls set"
        config = {
            "tls.autocert_" + k: flag(args, k)
            for k in ("challenge", "domains", "email")
        }
        config["tls.dns_provider"] = flag(args, "dns-provider")
        request = admin("PUT", "tls/config", config)
    calls = [request]
    reply = case["responses"][0] if case.get("responses") else None
    if reply is None or reply.get("status", 200) >= 400:
        return failed(got, problem(reply), calls=calls, prefix=prefix)
    if name == "response-empty":
        return failed(
            got,
            "invalid JSON response: EOF while parsing a value at line 1 column 0",
            calls=calls,
        )
    if name == "reject-trailing-json":
        return failed(got, "invalid JSON response: multiple JSON values", calls=calls)
    data = json.loads(reply.get("body", "{}"))
    if name == "health-large-number":
        # Compact JSON preserves small fractions without precision loss.
        return check(
            got,
            calls=calls,
            out=f'{{"fraction":{data["fraction"]:.5f},"quotaBytes":{data["quotaBytes"]}}}\n',
        )
    if group in {"ad", "ldap"}:
        return directory(got, calls, op, data, "--json" in args)
    check(got, calls=calls, out=format_success(command, data, arg, args), err=prefix)
