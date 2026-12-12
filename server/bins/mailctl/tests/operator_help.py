"""Public argument shapes, option help and fail-fast local checks."""

import json
import re

from cli_contract import check, failed
from commands import DOCS

DEFINITIONS = json.loads((DOCS / "flags_b.json").read_text())


def options():
    groups = {}

    def add(group, actions, keys=""):
        for action in actions.split("|"):
            common = " json quiet" if group == "identity" else ""
            groups[group + " " + action] = set((keys + common).split())

    add(
        "mailbox",
        "suspend|resume|detach-retain|reconnect",
        "generation reason target-user evidence-kind identity-link link-generation source-key-digest delivery",
    )
    add("mailbox", "purge-schedule", "generation preview-digest approver-user reason")
    add("mailbox", "purge-approve|purge-deny", "comment")
    add("mailbox", "purge-cancel|purge-execute", "reason")
    add("upgrade", "watch", "interval timeout")
    add("upgrade", "cancel", "generation reason")
    add("upgrade", "diagnostics", "output")
    for group, opts in [
        ("ca", "name desc state enabled scope target conditions actions"),
        (
            "eap",
            "name primary additional enabled overwrite cond-department cond-domain-ids cond-mailbox-type cond-ad-ou duplicate-resolution",
        ),
        ("approval", "name enabled conditions requires-approval approver-spec"),
        ("role", "name desc permissions domain-scope reason"),
    ]:
        add(group, "create", opts + (" consumer-type" if group == "approval" else ""))
        add(group, "update", "id " + opts + (" sod-class" if group == "role" else ""))
    add("ca", "validate", "strict")
    add("ca", "import", "f mode")
    add("ca", "apply", "f prune")
    add("ca", "promote", "id yes")
    add("ca", "why", "correlation")
    add("ca", "simulate", "user ip device-trust expect")
    add("ca", "coverage", "fail-on-gap")
    add("ca", "doctor", "json")
    add("ca", "signin-log", "limit user correlation")
    groups[""] = {"f"}
    add("eap", "apply", "id")
    add("device", "wipe", "level")
    add("quarantine", "list", "status q limit offset")
    add("identity", "source validate|source plan", "file")
    add("identity", "source apply", "file reason idempotency-key")
    add(
        "identity",
        "source dry-run|source activate|source pause|source resume|source retire",
        "reason idempotency-key",
    )
    add(
        "identity",
        "source set-secret|source rotate-secret",
        "name stdin file reason idempotency-key",
    )
    add(
        "identity",
        "conflict decide",
        "decision person generation reason idempotency-key",
    )
    add("identity", "doctor|upgrade shadow", "source")
    add(
        "identity",
        "inventory export|transition export|upgrade preflight",
        "output yes y",
    )
    add(
        "identity",
        "diagnostics",
        "source transition since reason output idempotency-key timeout yes y",
    )
    add("identity", "job watch", "timeout")
    add("identity", "job results", "after limit")
    add("identity", "transition preview", "person user reason idempotency-key")
    add(
        "identity",
        "transition request|transition execute|transition approve|transition deny|transition rollback",
        "id preview-digest elevation reason approval-request idempotency-key",
    )
    add("identity", "transition authorize", "preview-digest idempotency-key")
    add("identity", "transition watch", "timeout interval")
    add(
        "identity",
        "transition cancel|transition rollback-preview",
        "expected-generation reason idempotency-key",
    )
    add(
        "identity",
        "transition retry",
        "effect expected-generation reason idempotency-key",
    )
    add(
        "identity",
        "upgrade backfill start",
        "preflight-checksum reason idempotency-key",
    )
    add("identity", "upgrade canary", "source expected-generation enabled users reason")
    add("identity", "upgrade rollback", "reason yes y")
    add(
        "identity",
        "conflict list|conflict show|events list|people list|people show|source list|source show|transition list|transition show|upgrade retirement-check|upgrade status",
    )
    add("office", "doctor|diagnostics", "json quiet")
    add("office", "recover", "operation generation reason")
    add(
        "office",
        "configure",
        "provider generation profile entitlement-state build-id discovery-url wopi-base-url editor-url allow-hosts allow-cidrs reason",
    )
    add(
        "office",
        "qualify",
        "provider generation synthetic-receipt build-digest route-revision reason",
    )
    add("office", "activate", "provider generation qualification scope reason")
    add(
        "office",
        "install",
        "provider generation profile ingress reason idempotency-key",
    )
    add("audit", "export", "out")
    add("audit", "verify-chain", "from to")
    add("approval", "list|reorder|export", "consumer-type")
    add("approval", "apply", "f")
    add("approval", "audit", "limit offset")
    add("role", "delete", "reason")
    add("role", "grant", "role expires reason")
    add("role", "revoke", "role reason")
    add("role", "apply", "f prune reason")
    add("role", "diff", "f prune")
    return groups


OPTIONS = options()
EARLY_EXIT = {
    "ca update",
    "device wipe",
    "quarantine list",
    "eap create",
    "eap update",
    "eap apply",
    "approval create",
    "approval update",
    "approval reorder",
}
OFFICE_USAGE = {
    "office recover": "--operation UUID --generation N --reason TEXT --yes",
    "office configure": "--generation N --discovery-url URL --wopi-base-url URL --editor-url URL --reason TEXT [--profile existing-provider]",
    "office qualify": "--generation N --synthetic-receipt ID --reason TEXT [--build-digest sha256:...]",
    "office activate": "--generation N --qualification UUID --scope JSON --reason TEXT --yes",
    "office install": "--generation N --profile managed-customer-proxy --ingress JSON --reason TEXT --yes",
}


def verify_flags(case, got):
    assert set(OPTIONS) == set(DEFINITIONS) and len(OPTIONS) == 96
    args = case["args"]
    command = next(
        (k for k in OPTIONS if k and args[: len(k.split())] == k.split()), ""
    )
    if not command:
        assert args[:2] == ["ca", "diff"]
    options = OPTIONS[command]
    assert set(DEFINITIONS[command]["flags"]) == options
    if args[0] == "mailbox":
        op = args[1]
        label = (
            "purge approval"
            if op in ("purge-approve", "purge-deny")
            else op
            if op.startswith("purge-")
            else command
        )
        return failed(got, f"invalid {label} flags")
    doc = DEFINITIONS[command]["help"]
    assert doc.startswith(f"Usage of {command}:\n" if command else "Usage:\n")
    assert re.findall(r"^  -([\w-]+)", doc, re.MULTILINE) == sorted(options)
    option = next(a[2:] for a in args if a.startswith("--"))
    error = ""
    if option == "unrecognized-option":
        error = "flag provided but not defined: -unrecognized-option"
    elif option != "help":
        name, value = option.split("=")
        assert name in options
        error = (
            f'invalid boolean value "{value}" for -{name}: parse error'
            if value == "not-a-bool"
            else f'invalid value "{value}" for flag -{name}: parse error'
        )
    output = (error + "\n" if error else "") + doc
    if command in EARLY_EXIT:
        return check(got, err=output, code=2 if error else 0)
    reasons = {
        "upgrade watch": "invalid watch interval or timeout",
        "upgrade cancel": "invalid cancel arguments",
        "upgrade diagnostics": "--output is required",
    }
    reasons.update({k: f"usage: mailctl {k} {v}" for k, v in OFFICE_USAGE.items()})
    failed(got, reasons.get(command, error or "flag: help requested"), prefix=output)


def unknown(group, op, got):
    if group == "identity":
        return failed(
            got, f"unknown identity action \"{op}\"; run 'mailctl identity --help'"
        )
    actions = {
        "mailbox": "",
        "upgrade": "status watch cancel history diagnostics",
        "ca": "list create update delete reorder export import validate apply diff plan fmt migrate promote init why simulate coverage doctor explain install-pack pack signin-log",
        "eap": "list create update delete apply reorder",
        "device": "list show events policy lock unlock wipe",
        "policy": "list set group template",
        "quarantine": "list stats preview release reject",
        "feature": "list get set",
        "office": "doctor diagnostics status configure qualify activate install recover",
        "audit": "export verify-chain",
        "approval": "list create update delete reorder export apply diff audit",
        "role": "list create update delete grant revoke export apply diff",
    }
    choices = ", ".join(actions[group].split())
    hint = (
        f". Try: {choices}"
        if group in ("device", "policy")
        else f" (try: {choices})"
        if choices
        else ""
    )
    failed(got, f"unknown {group} action: {op}{hint}")


def missing(command):
    if command in ("approval create", "approval reorder"):
        return "--consumer-type is required"
    if command.endswith(" create"):
        return "--name is required"
    if command.endswith(" update") or command == "ca promote":
        return "--id is required"
    if command in ("ca apply", "ca import", "approval apply", "role diff", "ca diff"):
        arg = "positional arg" if command == "ca diff" else "first positional arg"
        return f"usage: -f <file.json> (or pass file as {arg})"
    if command in (
        "identity source validate",
        "identity source plan",
        "identity source apply",
    ):
        return "--file is required"
    if command in (
        "identity transition cancel",
        "identity transition rollback-preview",
        "identity transition retry",
    ):
        return command + " requires one transition UUID"
    if command in (
        "identity transition request",
        "identity transition execute",
        "identity transition approve",
        "identity transition deny",
        "identity transition rollback",
    ):
        return "transition id and --elevation must be UUIDs"
    invalid = {
        "ca simulate": "--user is required",
        "identity transition preview": "--person must be a positive decimal person id",
        "identity upgrade backfill start": "identity upgrade backfill start requires --preflight-checksum HEX",
        "identity upgrade shadow": "identity upgrade shadow requires --source KEY",
        "identity upgrade canary": "--source and a positive --expected-generation are required",
        "identity upgrade rollback": "--reason is required for identity upgrade rollback",
        "role apply": "--reason is required for role apply (audit-hardened deployments reject role mutations without an audit reason)",
    }
    if command in invalid:
        return invalid[command]
    usage = {
        **OFFICE_USAGE,
        **{
            "mailbox " + op: "<mailbox-id> --generation N --reason TEXT"
            for op in ("suspend", "resume", "detach-retain", "reconnect")
        },
        "mailbox purge-schedule": "<mailbox-id> --generation N --preview-digest HEX --approver-user ID --reason TEXT",
        **{
            "mailbox purge-" + op: "<approval-id> [--comment TEXT]"
            for op in ("approve", "deny")
        },
        **{
            "mailbox purge-" + op: "<purge-id> --reason TEXT"
            for op in ("cancel", "execute")
        },
        "upgrade watch": "<intent-id> [--interval 2s] [--timeout 10m]",
        "upgrade cancel": "<intent-id> --generation <n> --reason <text>",
        "upgrade diagnostics": "<intent-id> --output <file>",
        "ca validate": "[--strict] <file.json>",
        "ca why": "<email-or-user-id>",
        "device wipe": "<device_id> [--level account|device]",
        **{
            "identity source " + op: "SOURCE_KEY --reason TEXT [--idempotency-key UUID]"
            for op in ("dry-run", "activate", "pause", "resume", "retire")
        },
        **{
            "identity source "
            + op: "SOURCE_KEY --name KEY (--stdin|--file FILE) --reason TEXT"
            for op in ("set-secret", "rotate-secret")
        },
        "identity conflict decide": "CONFLICT_ID --decision link|create|reject|defer --generation N --reason TEXT [--person PERSON_ID] [--idempotency-key UUID]",
        "identity inventory export": "--output <file>",
        "identity diagnostics": "(--source KEY|--transition UUID) --since DURATION --reason TEXT --output FILE",
        "identity job watch": "UUID [--timeout DURATION]",
        "identity job results": "UUID [--after N] [--limit N]",
        "identity transition authorize": "ID --preview-digest DIGEST",
        "identity transition show": "<UUID>",
        "identity transition watch": "ID [--timeout 5m]",
        "identity transition export": "<UUID> --output <file>",
        "identity conflict show": "CONFLICT_ID [--json|--quiet]",
        "identity people show": "PERSON_ID [--json|--quiet]",
        "identity source show": "SOURCE_KEY [--json|--quiet]",
        "role delete": "<id> --reason <r>",
        "role grant": "<email> --role <name> --reason <r> [--expires <RFC3339>]",
        "role revoke": "<email> --role <name> --reason <r>",
    }
    if command in usage:
        return f"usage: mailctl {command} {usage[command]}"
    return None
