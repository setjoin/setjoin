#!/usr/bin/env python3
"""Verify an offline Exchange-GA-1 / EX13-08 scorecard (#1527, #1556).

Use the v1 capture described by exchange_4client_evidence.py with independent
controller pins. Supply --input FILE --sha256 DIGEST --tier TIER
--candidate-sha COMMIT --tenant-sha256 TENANT and, for customer acceptance,
--customer-receipt-sha256 RECEIPT. Pin the original file including framing.

By default FILE contains UTF-8 JSON. With --sse supply one saved Server-Sent
Event with optional "event: capture", one or more "data:" lines containing
the JSON and a terminating blank line. Comments are allowed. The file limit
is 16 MiB. Observations use UTC seconds ending in Z and expire after seven days.
All 24 revocation probe references must be distinct within a capture, even
when iOS Mail did not observe the disable.

Exit 0 verifies 21 required passes and seven separate iOS Mail observations.
This cannot establish custody, authenticate sign-off or approve GA. Run
--self-test alone to check synthetic fixtures without a live client.
"""

import argparse
import hashlib
import json
import re
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, NoReturn

Document = dict[str, Any]
MAX_BYTES = 16 * 1024 * 1024
TIERS = {
    "synthetic_lab": ("Ex2019Lab", "synthetic", ("Exchange2019",)),
    "exchange_se_cu1": ("ExSeCu1", "live_client", ("ExchangeSeCu1",)),
    "customer_acceptance": (
        "CustomerAcceptance",
        "live_client",
        ("Exchange2019", "ExchangeSeCu1"),
    ),
}
RUN_IDS = ("tenant_sha256", "operator", "run_id", "server_build", "fixture_id")
PROBE = "IosMailProbe"
CLIENTS = ("Outlook2024Ltsc", "AndroidOutlook", "IosOutlook", PROBE)
SHARED = "SharedMailboxSendAndRevoke"
DISABLE = "AdDisableCrossProtocolRevocation"
CUTOVER = "MigrationCutoverZeroLossZeroDup"
STEPS = {
    "AutodiscoverSignIn": ("discovered", "signed_in"),
    "AttachmentsAndSearch": (
        "attachment_sent",
        "attachment_retrieved",
        "search_found_message",
    ),
    SHARED: ("sent", "access_revoked", "subsequent_send_denied"),
    "CalendarScheduleAndCancel": ("scheduled", "cancelled", "attendees_updated"),
    "OfflineRestartAndSync": (
        "worked_offline",
        "cache_survived_restart",
        "synced_after_reconnect",
    ),
}
JOURNEYS = (*STEPS, DISABLE, CUTOVER)
PROTOCOLS = ("Autodiscover", "Ews", "Eas", "MapiHttp", "Nspi", "Oab")
SPECS = (
    "[MS-OXDSCLI]",
    "[MS-OXCMAPIHTTP]",
    "[MS-OXCROPS]",
    "[MS-OXNSPI]",
    "[MS-OXOAB]",
    "[MS-ASCMD]",
    "[MS-ASWBXML]",
    "[MS-OXWSCORE]",
)


class Rejected(ValueError):
    """A fixed diagnostic safe to include in the JSON verdict."""


class Parser(argparse.ArgumentParser):
    """Keep paths and untrusted argument values out of diagnostics."""

    def error(self, message: str) -> NoReturn:
        raise Rejected("invalid arguments")


def require(condition: object, reason: str) -> None:
    if not condition:
        raise Rejected(reason)


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def fingerprint(value: object, size: int = 64) -> str:
    if (
        not isinstance(value, str)
        or len(value) != size
        or value == "0" * size
        or not re.fullmatch("[0-9a-f]+", value)
    ):
        raise Rejected("invalid fingerprint")
    return value


def fields(value: Any, *keys: str) -> None:
    require(isinstance(value, dict) and value.keys() == set(keys), "invalid fields")


def unique(pairs: list[tuple[str, Any]]) -> Document:
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate key")
    return obj


def reject_number(_: str) -> NoReturn:
    raise Rejected("invalid number")


def sse_data(text: str) -> str:
    """Accept exactly one complete capture, including its dispatch delimiter."""
    text = text.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    require(text.endswith("\n"), "incomplete SSE capture")
    data: list[str] = []
    named = done = False
    for line in text[:-1].split("\n"):
        if line.startswith(":"):
            continue
        if not line:
            require(data or not named, "empty SSE event")
            done = bool(data)
            continue
        key, separator, value = line.partition(":")
        require(not done and separator, "invalid SSE framing")
        value = value.removeprefix(" ")
        if key == "event":
            require(not named and value == "capture", "invalid SSE event")
            named = True
        else:
            require(key == "data", "invalid SSE field")
            data.append(value)
    require(done, "incomplete SSE capture")
    return "\n".join(data)


def check_run(run: Document, args: argparse.Namespace) -> None:
    topology, mode, servers = TIERS[args.tier]
    customer = args.tier == "customer_acceptance"
    receipt = "customer_receipt_sha256"
    fields(
        run,
        *RUN_IDS,
        "tier",
        "topology",
        "execution",
        "candidate_sha",
        "windows_server",
        "exchange_server",
        *((receipt,) if customer else ()),
    )
    for name in RUN_IDS:
        fingerprint(run[name])
    require(
        run["tier"] == args.tier
        and run["topology"] == topology
        and run["execution"] == mode
        and run["windows_server"] == "WindowsServer2019"
        and run["exchange_server"] in servers,
        "wrong environment",
    )
    candidate = fingerprint(args.candidate_sha, 40)
    require(run["candidate_sha"] == candidate, "candidate mismatch")
    require(run["tenant_sha256"] == args.tenant_sha256, "tenant mismatch")
    if customer:
        expected = fingerprint(args.customer_receipt_sha256)
        require(run[receipt] == expected, "receipt mismatch")
    else:
        require(args.customer_receipt_sha256 is None, "unexpected receipt")


def check_time(stamp: str, now: datetime) -> None:
    require(
        isinstance(stamp, str)
        and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", stamp, re.ASCII),
        "invalid UTC timestamp",
    )
    age = now - datetime.fromisoformat(stamp)
    require(timedelta(0) <= age <= timedelta(days=7), "stale or future timestamp")


def revocation(obs: Document, probe_refs: set[str]) -> bool:
    fields(obs, "ad_disabled", "client_observed", "protocol_probes")
    require(obs["ad_disabled"] is True, "missing AD disable")
    rows = obs["protocol_probes"]
    require(isinstance(rows, list) and len(rows) == 6, "incomplete revocation")
    remaining = set(PROTOCOLS)
    for row in rows:
        fields(
            row,
            "protocol",
            "before_allowed",
            "status",
            "stale_session_leak",
            "probe_ref",
        )
        protocol = row["protocol"]
        require(isinstance(protocol, str) and protocol in remaining, "invalid protocol")
        remaining.remove(protocol)
        ref = fingerprint(row["probe_ref"])
        require(ref not in probe_refs, "reused probe")
        probe_refs.add(ref)
        require(
            row["before_allowed"] is True
            and row["status"] in (401, 403)
            and row["stale_session_leak"] is False,
            "revocation failed",
        )
    require(not remaining, "incomplete protocol evidence")
    observed = obs["client_observed"]
    if not isinstance(observed, bool):
        raise Rejected("invalid AD observation")
    return observed


def migration(obs: Document, run_id: str) -> bool:
    fields(
        obs,
        "migration_run_id",
        "source_item_ids",
        "destination_item_ids",
        "recovery_receipt",
        "new_mail_recovered",
    )
    receipt = obs["recovery_receipt"]
    fields(receipt, "receipt_id", "migration_run_id", "write_fencing_verified")
    fingerprint(receipt["receipt_id"])
    require(
        receipt["migration_run_id"] == obs["migration_run_id"] == run_id
        and receipt["write_fencing_verified"] is True,
        "invalid recovery receipt",
    )
    source, dest = obs["source_item_ids"], obs["destination_item_ids"]
    require(isinstance(source, list) and source and isinstance(dest, list), "inventory")
    expected = {fingerprint(item) for item in source}
    actual = {fingerprint(item) for item in dest}
    require(len(expected) == len(source) and actual <= expected, "ambiguous inventory")
    recovered = obs["new_mail_recovered"]
    if not isinstance(recovered, bool):
        raise Rejected("missing recovery observation")
    return recovered and expected == actual and len(dest) == len(source)


def passed(journey: str, obs: Document, run_id: str, probe_refs: set[str]) -> bool:
    if journey == DISABLE:
        return revocation(obs, probe_refs)
    if journey == CUTOVER:
        return migration(obs, run_id)
    fields(obs, *STEPS[journey])
    require(all(isinstance(step, bool) for step in obs.values()), "invalid step")
    if journey == SHARED:
        require(obs["subsequent_send_denied"], "send after revocation")
    return all(obs.values())


def scorecard(doc: Document, args: argparse.Namespace, now: datetime) -> Document:
    """Grade verified observations and report the probe independently."""
    fields(doc, "schema", "run", "client_builds", "records")
    require(doc["schema"] == "setjoin.exchange.4client.capture/v1", "unknown schema")
    run, builds, records = doc["run"], doc["client_builds"], doc["records"]
    check_run(run, args)
    fields(builds, *CLIENTS)
    for build in builds.values():
        fingerprint(build)
    require(isinstance(records, list) and len(records) == 28, "incomplete matrix")
    results: dict[str, dict[str, str]] = {client: {} for client in CLIENTS}
    artifacts = set()
    probe_refs: set[str] = set()
    for record in records:
        fields(record, "payload", "artifact_sha256")
        payload = record["payload"]
        fields(
            payload,
            "client",
            "client_build",
            "journey",
            "run",
            "executed_at_utc",
            "no_binary_decompilation",
            "open_spec",
            "outcome",
            "observation",
        )
        client, journey = payload["client"], payload["journey"]
        require(client in CLIENTS and journey in JOURNEYS, "unknown cell")
        require(journey not in results[client], "duplicate cell")
        require(
            payload["run"] == run and payload["client_build"] == builds[client],
            "inconsistent provenance",
        )
        require(
            payload["no_binary_decompilation"] is True
            and payload["open_spec"] in SPECS,
            "missing clean-room evidence",
        )
        check_time(payload["executed_at_utc"], now)
        artifact = digest(canonical(payload))
        require(artifact == record["artifact_sha256"], "artifact mismatch")
        require(artifact not in artifacts, "duplicate artifact")
        artifacts.add(artifact)
        success = passed(journey, payload["observation"], run["run_id"], probe_refs)
        outcome = "pass" if success else "fail"
        require(payload["outcome"] == outcome, "inconsistent outcome")
        require(success or client == PROBE, "required journey failed")
        results[client][journey] = outcome

    probes = results.pop(PROBE)
    return {
        "schema": "setjoin.exchange.4client.scorecard/v1",
        "status": "pass",
        "ga_approved": False,
        "claim_ceiling": args.tier,
        "candidate_sha": run["candidate_sha"],
        "input_sha256": args.sha256,
        "required_passes": sum(len(row) for row in results.values()),
        "required": results,
        "informational": {PROBE: probes},
        "v1_exclusions": {
            "PublicFolders": "#990",
            "HybridDeployment": None,
            "DatabaseAvailabilityGroup": None,
            "ExchangePowerShellCmdlets": None,
        },
    }


def verify(argv: list[str], now: datetime) -> tuple[int, Document]:
    """Return the CLI exit code and a verdict without echoing input or paths."""
    parser = Parser(
        prog="exchange_4client_scorecard.py",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--tier", choices=TIERS, required=True)
    parser.add_argument("--candidate-sha", required=True)
    parser.add_argument("--tenant-sha256", required=True)
    parser.add_argument("--customer-receipt-sha256")
    parser.add_argument("--sse", action="store_true")
    try:
        args = parser.parse_args(argv)
        path = args.input
        require(path.is_file() and not path.is_symlink(), "invalid input file")
        with path.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        require(0 < len(raw) <= MAX_BYTES, "invalid file size")
        require(digest(raw) == args.sha256, "input digest mismatch")
        text = raw.decode("utf-8")
        doc = json.loads(
            sse_data(text) if args.sse else text,
            object_pairs_hook=unique,
            parse_float=reject_number,
            parse_constant=reject_number,
        )
        return 0, scorecard(doc, args, now)
    except Rejected as error:
        return 1, {"status": "fail", "reason": str(error)}
    except (OSError, ValueError, RecursionError):
        return 1, {"status": "fail", "reason": "invalid or unreadable capture"}


def fixture(tier: str) -> Document:
    """Construct synthetic observations for the fixed self-test clock only."""
    topology, execution, servers = TIERS[tier]
    run = {key: digest(key.encode()) for key in RUN_IDS}
    run.update(
        tier=tier,
        topology=topology,
        execution=execution,
        windows_server="WindowsServer2019",
        exchange_server=servers[0],
        candidate_sha=digest(b"candidate")[:40],
    )
    if tier == "customer_acceptance":
        run["customer_receipt_sha256"] = digest(b"approval")
    builds = {client: digest(client.encode()) for client in CLIENTS}
    records = []
    for client in CLIENTS:
        for journey in JOURNEYS:
            obs: Document
            if journey == DISABLE:
                obs = {
                    "ad_disabled": True,
                    "client_observed": True,
                    "protocol_probes": [
                        {
                            "protocol": protocol,
                            "before_allowed": True,
                            "status": 403,
                            "stale_session_leak": False,
                            "probe_ref": digest((client + protocol).encode()),
                        }
                        for protocol in PROTOCOLS
                    ],
                }
            elif journey == CUTOVER:
                items = [digest(b"one"), digest(b"two")]
                obs = {
                    "migration_run_id": run["run_id"],
                    "source_item_ids": items,
                    "destination_item_ids": items[::-1],
                    "new_mail_recovered": True,
                    "recovery_receipt": {
                        "migration_run_id": run["run_id"],
                        "receipt_id": digest(b"receipt"),
                        "write_fencing_verified": True,
                    },
                }
            else:
                obs = dict.fromkeys(STEPS[journey], True)
            payload = {
                "client": client,
                "client_build": builds[client],
                "journey": journey,
                "run": run.copy(),
                "executed_at_utc": "2026-12-20T00:00:00Z",
                "no_binary_decompilation": True,
                "open_spec": "[MS-OXWSCORE]",
                "observation": obs,
                "outcome": "pass",
            }
            records.append(
                {"payload": payload, "artifact_sha256": digest(canonical(payload))}
            )
    return {
        "schema": "setjoin.exchange.4client.capture/v1",
        "run": run,
        "client_builds": builds,
        "records": records,
    }


def self_test(path: Path) -> Document:
    """Exercise file handling, CLI pins and the exit status for each planted case."""
    now = datetime(2026, 12, 27, tzinfo=UTC)
    base = fixture("synthetic_lab")
    clean = canonical(base)
    run = base["run"]
    checks = 0

    def check(
        raw: bytes,
        reason: str = "",
        *,
        sse: bool = False,
        tier: str = "synthetic_lab",
        pin: str | None = None,
    ) -> Document:
        nonlocal checks
        path.write_bytes(raw)
        argv = [
            "--input",
            str(path),
            "--sha256",
            pin or digest(raw),
            "--tier",
            tier,
            "--candidate-sha",
            run["candidate_sha"],
            "--tenant-sha256",
            run["tenant_sha256"],
        ]
        if sse:
            argv.append("--sse")
        if tier == "customer_acceptance":
            argv.extend(["--customer-receipt-sha256", digest(b"approval")])
        code, result = verify(argv, now)
        checks += 1
        if reason:
            if code != 1 or result != {"status": "fail", "reason": reason}:
                raise AssertionError(f"expected rejection for {reason}")
        elif (
            code != 0
            or result["status"] != "pass"
            or result["claim_ceiling"] != tier
            or result["ga_approved"] is not False
            or result["required_passes"] != 21
            or len(result["informational"]["IosMailProbe"]) != 7
        ):
            raise AssertionError("incorrect clean verdict")
        return result

    for tier in TIERS:
        check(canonical(fixture(tier)), tier=tier)
    event = b": heartbeat\r\nevent: capture\r\ndata: " + clean + b"\r\n\r\n"
    check(event, sse=True)
    check(b"data: {\ndata: " + clean[1:] + b"\n\n", sse=True)
    check(event, "input digest mismatch", sse=True, pin=digest(clean))
    check(event[:-2], "incomplete SSE capture", sse=True)
    check(event + event, "invalid SSE framing", sse=True)
    wrong_event = event.replace(b"event: capture", b"event: error")
    check(wrong_event, "invalid SSE event", sse=True)
    check(clean, "input digest mismatch", pin=digest(b"other"))
    check(clean, "wrong environment", tier="exchange_se_cu1")
    check(b'{"schema":0,' + clean[1:], "duplicate key")
    check(b"{", "invalid or unreadable capture")
    check(b'{"value":NaN}', "invalid number")

    doc = json.loads(clean)
    doc["records"][-1] = doc["records"][0]
    check(canonical(doc), "duplicate cell")
    doc = json.loads(clean)
    doc["records"][0]["artifact_sha256"] = digest(b"other")
    check(canonical(doc), "artifact mismatch")

    def change(index: int, reason: str, value: object, *keys: str | int) -> None:
        # Rehash the edited payload so only its semantics can fail the check.
        doc = json.loads(clean)
        record = doc["records"][index]
        target = record["payload"]
        for key in keys[:-1]:
            target = target[key]
        target[keys[-1]] = value
        record["artifact_sha256"] = digest(canonical(record["payload"]))
        check(canonical(doc), reason)

    change(0, "unknown cell", "PublicFolders", "journey")
    change(0, "unknown cell", "unknown", "client")
    change(0, "inconsistent provenance", digest(b"other"), "run", "run_id")
    change(0, "missing clean-room evidence", 1, "no_binary_decompilation")
    change(-1, "inconsistent outcome", "skipped", "outcome")
    for stamp in ("2026-12-20T08:00:00+08:00", "2026-12-20T00:00:00"):
        change(0, "invalid UTC timestamp", stamp, "executed_at_utc")
    for stamp in ("2026-12-19T23:59:59Z", "2026-12-27T00:00:01Z"):
        change(0, "stale or future timestamp", stamp, "executed_at_utc")
    obs = "observation"
    change(0, "invalid step", 1, obs, "signed_in")
    change(-5, "send after revocation", False, obs, "subsequent_send_denied")
    change(5, "incomplete revocation", [], obs, "protocol_probes")
    change(5, "invalid protocol", "Ews", obs, "protocol_probes", 0, "protocol")
    change(-2, "invalid fingerprint", [], obs, "protocol_probes", 0, "probe_ref")
    change(5, "revocation failed", 200, obs, "protocol_probes", 0, "status")
    change(
        -2, "revocation failed", True, obs, "protocol_probes", 0, "stale_session_leak"
    )
    # Reuse LTSC's EWS reference within LTSC, on Android EWS, and on other
    # protocols in iOS Outlook and iOS Mail.
    outlook = base["records"][5]["payload"][obs]
    ews_ref = outlook["protocol_probes"][1]["probe_ref"]
    for index, target in ((5, 0), (12, 1), (19, 0), (-2, -1)):
        change(
            index, "reused probe", ews_ref, obs, "protocol_probes", target, "probe_ref"
        )
    change(
        6,
        "invalid recovery receipt",
        False,
        obs,
        "recovery_receipt",
        "write_fencing_verified",
    )
    for items in ([digest(b"one")], [digest(b"one")] * 2 + [digest(b"two")]):
        change(6, "inconsistent outcome", items, obs, "destination_item_ids")

    for index in range(28):
        doc = json.loads(clean)
        doc["records"].pop(index)
        check(canonical(doc), "incomplete matrix")

        doc = json.loads(clean)
        record = doc["records"][index]
        payload = record["payload"]
        journey = payload["journey"]
        if journey == DISABLE:
            payload[obs]["client_observed"] = False
        elif journey == CUTOVER:
            payload[obs]["new_mail_recovered"] = False
        else:
            payload[obs][STEPS[journey][0]] = False
        payload["outcome"] = "fail"
        record["artifact_sha256"] = digest(canonical(payload))
        if index < 21:
            check(canonical(doc), "required journey failed")
        else:
            result = check(canonical(doc))
            probes = result["informational"]["IosMailProbe"]
            if probes[journey] != "fail":
                raise AssertionError("lost probe failure")
            if journey == DISABLE:
                payload[obs]["protocol_probes"][-1]["probe_ref"] = ews_ref
                record["artifact_sha256"] = digest(canonical(payload))
                check(canonical(doc), "reused probe")
                doc["records"].reverse()  # iOS Mail supplies the reference first.
                event = b"data: " + canonical(doc) + b"\n\n"
                check(event, "reused probe", sse=True)
    return {"self_test": "pass", "checks": checks}


def main(argv: list[str]) -> int:
    """Write one deterministic JSON result and exit with the verifier status."""
    if argv == ["--self-test"]:
        try:
            with tempfile.TemporaryDirectory() as directory:
                result = self_test(Path(directory) / "capture")
            code = 0
        except (AssertionError, OSError):
            code, result = 1, {"self_test": "fail"}
    else:
        code, result = verify(argv, datetime.now(UTC).replace(microsecond=0))
    sys.stdout.buffer.write(canonical(result) + b"\n")
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
