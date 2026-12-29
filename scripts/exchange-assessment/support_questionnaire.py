"""Offline Exchange-first #2 questionnaire. Read answers from stdin only."""

import hashlib
import json
import re
import sys
from datetime import date, datetime, timezone

SCHEMA = "setjoin.exchange.support-questionnaire/v1"
MAX_BYTES = 128 * 1024
ISSUE = "https://github.com/setjoin/setjoin/issues/"
CLIENTS = (11, 14)
IDENTITY = (16, 17)
MIGRATION = (19, 20)
AUTH = ["kerberos", "ntlm", "negotiate", "oauth2", "basic", "certificate", "federated"]
CHANNELS = [
    "current",
    "current_preview",
    "monthly_enterprise",
    "semi_annual_enterprise",
    "semi_annual_preview",
    "perpetual",
    "beta",
]
MAILBOX_TYPES = ("personal", "shared", "room", "equipment", "other")
COUNT = "non-negative integer"
FLAG = "boolean"
INSTANT = "YYYY-MM-DDTHH:MM:SSZ or YYYY-MM-DDTHH:MM:SS+/-HH:MM"
CU = "CU number (CU1, CU2, ...) or RTM"
EXCHANGE_BUILD = "four-part numeric build"
OUTLOOK_BUILD = "three- or four-part numeric build"


def questions():
    """Each field maps to a format or closed vocabulary and its affected tasks."""
    source = CLIENTS + MIGRATION
    fields = {
        "exchange_release": (["2016", "2019", "SE"], source),
        "exchange_cu": (CU, source),
        "exchange_build": (EXCHANGE_BUILD, source),
        "exchange_topology": (["on_premises", "hybrid"], source),
        "exchange_auth": (AUTH, source + IDENTITY),
        "ad_topology": (
            ["single_domain", "multiple_domains_one_forest", "multiple_forests"],
            CLIENTS + IDENTITY + MIGRATION,
        ),
        "ad_auth": (AUTH + ["ldaps_bind"], CLIENTS + IDENTITY),
        "ad_delegated_ou_count": (COUNT, (17,)),
        "ad_create_user_delegated": (FLAG, (17,)),
        "ad_enable_user_delegated": (FLAG, (17,)),
        "accepted_domain_count": (COUNT, source),
        "tls_trust": (["public_ca", "private_ca", "mixed"], source),
        "network_path": (["internal", "external", "both"], source),
        "pilot_mailboxes": (COUNT, CLIENTS + IDENTITY + MIGRATION),
        "total_mailboxes": (COUNT, MIGRATION),
        "total_mailbox_bytes": (COUNT, MIGRATION),
        "largest_mailbox_bytes": (COUNT, source),
        "largest_message_bytes": (COUNT, MIGRATION),
        "largest_attachment_bytes": (COUNT, MIGRATION),
        "peak_concurrent_sessions": (COUNT, source),
        "maintenance_start": (INSTANT, MIGRATION),
        "maintenance_end": (INSTANT, MIGRATION),
        "recovery_time_minutes": (COUNT, (20,)),
        "recovery_point_minutes": (COUNT, (20,)),
        "uses_external_mail_queue": (FLAG, (20,)),
    }
    for client, gate in (("windows", 11), ("mac", 14)):
        fields[f"{client}_classic_outlook_build"] = (OUTLOOK_BUILD, (gate,))
        fields[f"{client}_channel"] = (CHANNELS, (gate,))
        fields[f"{client}_license"] = (["subscription", "perpetual"], (gate,))
        fields[f"{client}_auth"] = (AUTH, (gate,))
        fields[f"{client}_original_profile_available"] = (FLAG, (gate,))
        fields[f"{client}_original_cache_available"] = (FLAG, (gate,))
    for kind in MAILBOX_TYPES:
        fields[f"{kind}_mailboxes"] = (COUNT, MIGRATION)
    for feature in (
        "server_rules",
        "client_rules",
        "shared_mailboxes",
        "delegation",
        "send_as",
        "send_on_behalf",
        "shared_calendars",
        "resource_booking",
        "archives",
        "public_folders",
        "retention_or_hold",
        "encrypted_messages",
        "recall",
        "coexistence",
        "other_integrations",
    ):
        fields[f"uses_{feature}"] = (FLAG, source)
    return fields


def template():
    facts = {}
    for name, (fmt, gates) in questions().items():
        facts[name] = {
            "format": list(fmt) if isinstance(fmt, list) else fmt,
            "affects": [f"#{gate}" for gate in gates],
            "status": "unknown",
            "value": None,
            "source": {"kind": "not_supplied", "reference": None, "as_of": None},
            "reason": None,
        }
    return {"schemaVersion": SCHEMA, "facts": facts}


def unique_fields(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def valid_source(source, status):
    if not isinstance(source, dict) or source.keys() != {"kind", "reference", "as_of"}:
        return False
    kind, ref, when = source["kind"], source["reference"], source["as_of"]
    if kind == "not_supplied":
        return status == "unknown" and ref is None and when is None
    if kind != "customer_admin" or not isinstance(ref, str):
        return False
    if not re.fullmatch(r"E-[1-9][0-9]{0,7}", ref) or not isinstance(when, str):
        return False
    try:
        day = date.fromisoformat(when)
    except ValueError:
        return False
    return when == day.isoformat() and day <= datetime.now(timezone.utc).date()


def parse_instant(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def value_valid(value, fmt):
    if isinstance(fmt, list):
        return value in fmt
    if fmt == COUNT:
        return type(value) is int and 0 <= value <= 2**53 - 1
    if fmt == FLAG:
        return type(value) is bool
    if not isinstance(value, str):
        return False
    if fmt == CU:
        return bool(re.fullmatch(r"CU[1-9][0-9]?|RTM", value))
    if fmt == EXCHANGE_BUILD:
        return bool(re.fullmatch(r"[1-9][0-9]{0,3}(?:\.[0-9]{1,6}){3}", value))
    if fmt == OUTLOOK_BUILD:
        return bool(re.fullmatch(r"[1-9][0-9]{0,3}(?:\.[0-9]{1,8}){2,3}", value))
    if fmt == INSTANT:
        if not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-5][0-9]:[0-5][0-9]"
            r"(?:Z|[+-](?:0[0-9]|1[0-3]):[0-5][0-9]|[+-]14:00)",
            value,
        ) or value.endswith("-00:00"):
            return False
        try:
            parse_instant(value)
        except ValueError:
            return False
        return True
    return False


def problem(row, expected):
    if not isinstance(row, dict) or row.keys() != expected.keys():
        return "fields"
    for key in ("format", "affects"):
        if row[key] != expected[key]:
            return key
    status = row["status"]
    if status not in ("confirmed", "unknown", "not_applicable"):
        return "status"
    if not valid_source(row["source"], status):
        return "source"
    if status == "not_applicable":
        if row["reason"] not in ("not_deployed", "not_used", "outside_pilot"):
            return "reason"
    elif row["reason"] is not None:
        return "reason"
    if status == "confirmed":
        if not value_valid(row["value"], expected["format"]):
            return "value"
    elif row["value"] is not None:
        return "value"
    return None


def inconsistencies(values):
    total = values.get("total_mailboxes")
    if total is not None:
        parts = [values.get(f"{kind}_mailboxes") for kind in MAILBOX_TYPES]
        subtotal = sum(count for count in parts if count is not None)
        if subtotal > total or (None not in parts and subtotal != total):
            yield "total_mailboxes.composition"
        if values.get("pilot_mailboxes", 0) > total:
            yield "pilot_mailboxes.total"
    size = values.get("total_mailbox_bytes")
    largest = values.get("largest_mailbox_bytes")
    if (
        size is not None
        and largest is not None
        and (largest > size or (total is not None and largest * total < size))
    ):
        yield "total_mailbox_bytes.capacity"
    if "maintenance_start" in values and "maintenance_end" in values:
        start = parse_instant(values["maintenance_start"])
        end = parse_instant(values["maintenance_end"])
        if start >= end:
            yield "maintenance_end.order"


def check(raw, expected_digest=None):
    if len(raw) > MAX_BYTES:
        return 1, {"status": "invalid", "issues": ["size"]}
    digest = hashlib.sha256(raw).hexdigest()
    if expected_digest is not None and digest != expected_digest:
        return 3, {"status": "STALE"}
    try:
        form = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)
    except (ValueError, RecursionError):
        return 1, {"status": "invalid", "issues": ["json"]}
    expected = template()
    if (
        not isinstance(form, dict)
        or form.keys() != expected.keys()
        or form["schemaVersion"] != SCHEMA
        or not isinstance(form["facts"], dict)
        or form["facts"].keys() != expected["facts"].keys()
    ):
        return 1, {"status": "invalid", "issues": ["schema_or_inventory"]}
    errors, known, unknown, inapplicable = [], {}, {}, {}
    for name, spec in expected["facts"].items():
        row = form["facts"][name]
        issue = problem(row, spec)
        if issue:
            errors.append(f"{name}.{issue}")
        elif row["status"] == "confirmed":
            known[name] = row["value"]
        else:
            group = unknown if row["status"] == "unknown" else inapplicable
            group[name] = [ISSUE + gate[1:] for gate in spec["affects"]]
    errors.extend(inconsistencies(known))
    if errors:
        return 1, {"status": "invalid", "issues": errors}
    return (2 if unknown else 0), {
        "status": "needs_info" if unknown else "review_only",
        "input_sha256": digest,
        "confirmed_fields": len(known),
        "unknown": unknown,
        "not_applicable": inapplicable,
        "customer_evidence_verified": False,
        "gate_decision": "none",
    }


def main(args):
    if args == ["template"]:
        code, result = 0, template()
    elif args == ["check"] or (
        len(args) == 2 and args[0] == "check" and re.fullmatch("[0-9a-f]{64}", args[1])
    ):
        code, result = check(sys.stdin.buffer.read(MAX_BYTES + 1), *args[1:])
    else:
        usage = "Usage: support_questionnaire.py template | check [sha256]"
        print(usage, file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
