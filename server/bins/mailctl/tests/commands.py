"""Operator help, dispatch and status contracts. The published help assets
supply the prose. The supported commands, options and error behavior are
checked separately from those assets and from the binary.
"""

import json
import re
from pathlib import Path

from cli_contract import check

DOCS = Path(__file__).resolve().parents[1] / "src"
USAGE = json.loads((DOCS / "usage.json").read_text())
HELP = json.loads((DOCS / "flags_help.json").read_text())
ROOT_COMMANDS = {
    "login",
    "logout",
    "user",
    "domain",
    "health",
    "version",
    "webhook",
    "config",
    "migration",
    "mailbox",
    "schema",
    "bootstrap-admin",
    "backup",
    "backup-db",
    "restore",
    "entitlement",
    "exchange-a0",
    "exchange",
    "package",
    "system",
    "dane",
    "tls",
    "ca",
    "eap",
    "spam",
    "scim",
    "smime",
    "push",
    "device",
    "policy",
    "quarantine",
    "ad",
    "ldap",
    "identity",
    "feature",
    "office",
    "sources",
    "audit",
    "approval",
    "role",
}
ACTIONS = {
    "user": "list create delete password quota bulk-create",
    "domain": "add list delete",
    "webhook": "list create delete rotate-secret deliveries events",
    "config": "get list",
    "migration": "list status cancel",
    "system": "status restart stop",
    "spam": "status reset",
    "storage": "status migrate verify",
    "ad": "sync sync-log health",
    "ldap": "sync sync-log health",
    "health": "check",
    "tls": "status set",
}
OPTIONS = {
    "user create": "display email password password-file password-stdin",
    "user password": "new-password new-password-file new-password-stdin",
    "webhook create": "events url",
    "tls set": "challenge dns-provider domains email",
}


def verify_user_help(text):
    for option in ("password", "new-password"):
        assert f"(--{option}-file <f> | --{option}-stdin)" in text
        assert f"--{option} " not in text
    assert "email,password[,display_name][,is_local_admin][,quota_bytes]" in text


def verify_root(got):
    text = (DOCS / "help.txt").read_text()
    assert text.startswith("mailctl — Mailserver CLI\n\nCommands:\n")
    commands, flags = text.split("Flags (for all subcommands):\n")
    assert set(re.findall(r"^  ([\w-]+)", commands, re.MULTILINE)) == ROOT_COMMANDS
    assert re.findall(r"^  (--[\w-]+)", flags, re.MULTILINE) == [
        "--json",
        "--quiet",
        "--yes",
    ]
    assert "--yes, -y" in flags and "exit 0" in flags
    verify_user_help(commands)
    check(got, out=text)


def verify_usage(command, got):
    usage = USAGE[command]
    assert usage.split()[0] == command
    if command == "user":
        verify_user_help(usage)
    for action in ACTIONS.get(command, "").split():
        assert re.search(rf"\b{action}\b", usage), (command, action)
    check(
        got,
        out=f"Usage: mailctl {usage}\n\nFlags (all subcommands): --json, --quiet, --yes/-y\n",
    )


def verify_option(got, command, option):
    help_text = HELP[command]
    assert help_text.startswith(f"Usage of {command}:\n")
    assert (
        re.findall(r"^  -([\w-]+)", help_text, re.MULTILINE) == OPTIONS[command].split()
    )
    if option in ("-h", "--help"):
        return check(got, err=help_text)
    key = option.lstrip("-")
    if key == "email" and key in OPTIONS[command].split():
        error = "flag needs an argument: -email"
    elif key == "password-stdin=maybe":
        error = 'invalid boolean value "maybe" for -password-stdin: parse error'
    else:
        assert key not in OPTIONS[command].split()
        error = f"flag provided but not defined: -{key}"
    check(got, err=error + "\n" + help_text, code=2)


def verify(case, got):
    args = case["args"]
    if args and args[0] in ("upgrade", "auto-update"):
        return check(
            got,
            code=1,
            err=f"Unknown command: {args[0]}\nRun 'mailctl help' for available commands.\n",
        )
    if case["name"] == "package-verify-help":
        return check(got, err=HELP["package verify"])
    errors = {
        "package-unknown": "expected package verify",
        "package-verify-empty": "usage: mailctl package verify [--package DIR] --json",
        "schema-package-needs-yes": "package apply requires --yes",
        "schema-handoff-empty": "missing package directory",
        "schema-handoff-needs-yes": "--handoff requires --yes",
        "schema-package-empty": "missing package directory",
        "backup-proof-needs-file": "backup record-restore-proof requires --file FILE",
    }
    if case["name"] in errors:
        return check(got, code=1, err=f"Error: {errors[case['name']]}\n")
    if not args or args[0] == "unknown":
        first = (
            "Unknown command: unknown" if args else "Usage: mailctl <command> [args...]"
        )
        return check(
            got, code=1, err=first + "\nRun 'mailctl help' for available commands.\n"
        )
    if args[0] in {"help", "-h", "--help"}:
        return verify_root(got)
    if args[0] == "version" and "--help" not in args:
        import tomllib

        manifest = tomllib.loads((DOCS.parents[2] / "Cargo.toml").read_text())
        return check(
            got, out=f"mailctl {manifest['workspace']['package']['version']}\n"
        )
    if args[0] not in ("login", "logout") and (
        len(args) < 2 or args[1] in {"--help", "help", "-h"}
    ):
        return verify_usage(args[0], got)
    if case["name"].startswith("b-"):
        from command_groups import verify_group

        return verify_group(case, got)
    if case["name"].startswith("c-"):
        from offline_cases import verify_offline

        return verify_offline(case, got)
    command = " ".join(args[:2])
    if (
        command in OPTIONS
        and len(args) > 2
        and (
            args[2] in ("-h", "--help", "--unknown", "--password-stdin=maybe")
            or args[2] == "--email"
            and len(args) == 3
            or command != "user password"
            and args[2] in ("--json", "--quiet")
        )
    ):
        return verify_option(got, command, args[2])
    from administration import verify_admin

    verify_admin(case, got, ACTIONS)
