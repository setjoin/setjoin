#!/usr/bin/env python3
"""Validate an offline ARCH-048 capture and emit a sanitized JSON bundle to stdout.

Usage: python3 scripts/qualify/exchange_4client_evidence.py --self-test
       python3 scripts/qualify/exchange_4client_evidence.py --input capture.json
         --sha256 DIGEST --tier TIER --candidate-sha COMMIT --tenant-sha256 TENANT
         [--customer-receipt-sha256 RECEIPT]

Obtain pins from the authorized run controller, independently of the capture.
Pin the exact file bytes, including any final newline. For customer acceptance
also pin the customer's approval receipt for this tenant, run and candidate.
Custody, operator authorization and receipt authentication are external. This
tool does not run clients, authenticate signatures or approve a release.

The v1 capture is one UTF-8 object with schema, run, client_builds and records.
See _fixture for a complete producer example. Run identifiers, operator, exact
build identifiers, fixture, tenant, probe references, item IDs and receipts use
lowercase SHA-256 fingerprints of opaque identifiers. Never supply raw labels.
All 24 revocation probe references must be distinct within a capture, even
when iOS Mail did not observe the disable.
Each record contains payload and artifact_sha256 over canonical(payload)
(sorted keys, compact separators, ASCII). Captures are limited to 16 MiB.
All observations must be within the last seven days, at UTC second precision.
The payload repeats the entire run and binds its client build, journey, UTC
timestamp, observation and outcome. This envelope uses the Rust scorecard's
names and carries additional run and step evidence. It is not Rust wire JSON.
V1 exclusions are fixed by ARCH-048, never supplied by the capture. The bundle
lists them separately from the 21 required passes and seven iOS Mail probes.
"""

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

CAPTURE = "setjoin.exchange.4client.capture/v1"
BUNDLE = "setjoin.exchange.4client.bundle/v1"
MAX_BYTES = 16 * 1024 * 1024
MAX_AGE = timedelta(days=7)
UTC = timezone.utc
TOPOLOGY = {
    "synthetic_lab": "Ex2019Lab",
    "exchange_se_cu1": "ExSeCu1",
    "customer_acceptance": "CustomerAcceptance",
}
PROBE = "IosMailProbe"
REQUIRED_CLIENTS = ("Outlook2024Ltsc", "AndroidOutlook", "IosOutlook")
CLIENTS = (*REQUIRED_CLIENTS, PROBE)
# Match exchange_ga_scorecard::V1_EXCLUSIONS and its tracking issues.
V1_EXCLUSIONS = {
    "PublicFolders": "#990",
    "HybridDeployment": None,
    "DatabaseAvailabilityGroup": None,
    "ExchangePowerShellCmdlets": None,
}
PROTOCOLS = ("Autodiscover", "Ews", "Eas", "MapiHttp", "Nspi", "Oab")
OPEN_SPECS = (
    "[MS-OXDSCLI]",
    "[MS-OXCMAPIHTTP]",
    "[MS-OXCROPS]",
    "[MS-OXNSPI]",
    "[MS-OXOAB]",
    "[MS-ASCMD]",
    "[MS-ASWBXML]",
    "[MS-OXWSCORE]",
)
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
RUN_DIGESTS = ("tenant_sha256", "operator", "run_id", "server_build", "fixture_id")


class Rejected(ValueError):
    """Only fixed diagnostics may leave the validator."""


def require(condition, reason):
    if not condition:
        raise Rejected(reason)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def fingerprint(value, length=64):
    require(
        isinstance(value, str)
        and len(value) == length
        and value != "0" * length
        and re.fullmatch("[a-f0-9]+", value),
        "invalid fingerprint",
    )
    return value


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        require(key not in obj, "duplicate JSON key")
        obj[key] = value
    return obj


def reject_number(_):
    raise Rejected("non-integer number")


def fields(obj, names):
    require(isinstance(obj, dict) and obj.keys() == set(names), "unexpected schema")


def check_run(run, tier, tenant, candidate, receipt):
    customer = tier == "customer_acceptance"
    extra = ("customer_receipt_sha256",) if customer else ()
    fields(
        run,
        (
            *RUN_DIGESTS,
            *extra,
            "tier",
            "topology",
            "execution",
            "candidate_sha",
            "windows_server",
            "exchange_server",
        ),
    )
    for name in RUN_DIGESTS:
        fingerprint(run[name])
    require(run["tenant_sha256"] == fingerprint(tenant), "tenant mismatch")
    require(run["candidate_sha"] == fingerprint(candidate, 40), "candidate mismatch")
    require(
        tier in TOPOLOGY and run["tier"] == tier and run["topology"] == TOPOLOGY[tier],
        "tier mismatch",
    )
    require(run["windows_server"] == "WindowsServer2019", "wrong Windows baseline")
    execution = "synthetic" if tier == "synthetic_lab" else "live_client"
    require(run["execution"] == execution, "wrong execution mode")
    server = run["exchange_server"]
    require(server in ("Exchange2019", "ExchangeSeCu1"), "unknown Exchange release")
    if customer:
        require(
            run["customer_receipt_sha256"] == fingerprint(receipt),
            "customer approval mismatch",
        )
    else:
        require(receipt is None, "unexpected customer approval")
        expected = "Exchange2019" if tier == "synthetic_lab" else "ExchangeSeCu1"
        require(server == expected, "wrong Exchange release")


def check_time(value, now):
    require(
        isinstance(value, str)
        and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", value, re.ASCII),
        "invalid UTC timestamp",
    )
    try:
        when = datetime.fromisoformat(value[:-1]).replace(tzinfo=UTC)
    except ValueError:
        raise Rejected("invalid UTC date") from None
    require(timedelta(0) <= now - when <= MAX_AGE, "stale or future evidence")


def revocation(obs, probe_refs):
    fields(obs, ("ad_disabled", "client_observed", "protocol_probes"))
    require(obs["ad_disabled"] is True, "missing AD disable")
    require(type(obs["client_observed"]) is bool, "missing client observation")
    rows = obs["protocol_probes"]
    require(isinstance(rows, list) and len(rows) == len(PROTOCOLS), "missing probes")
    remaining = set(PROTOCOLS)
    for row in rows:
        fields(
            row,
            ("protocol", "before_allowed", "status", "stale_session_leak", "probe_ref"),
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
            "revocation not demonstrated",
        )
    return obs["client_observed"]


def migration(obs, run_id):
    fields(
        obs,
        (
            "migration_run_id",
            "source_item_ids",
            "destination_item_ids",
            "recovery_receipt",
            "new_mail_recovered",
        ),
    )
    receipt = obs["recovery_receipt"]
    fields(receipt, ("migration_run_id", "receipt_id", "write_fencing_verified"))
    fingerprint(receipt["receipt_id"])
    require(
        obs["migration_run_id"] == receipt["migration_run_id"] == run_id,
        "wrong migration run",
    )
    require(receipt["write_fencing_verified"] is True, "missing write fence")
    source = obs["source_item_ids"]
    dest = obs["destination_item_ids"]
    require(
        isinstance(source, list) and source and isinstance(dest, list),
        "invalid inventory",
    )
    expected = {fingerprint(item) for item in source}
    actual = {fingerprint(item) for item in dest}
    require(len(expected) == len(source), "ambiguous source inventory")
    require(actual <= expected, "unexpected destination item")
    require(type(obs["new_mail_recovered"]) is bool, "missing recovery observation")
    return obs["new_mail_recovered"] and expected == actual and len(dest) == len(source)


def grade(journey, obs, run_id, probe_refs):
    if journey == DISABLE:
        return revocation(obs, probe_refs)
    if journey == CUTOVER:
        return migration(obs, run_id)
    fields(obs, STEPS[journey])
    require(all(type(value) is bool for value in obs.values()), "invalid step")
    if journey == SHARED:
        require(obs["subsequent_send_denied"], "send allowed after revocation")
    return all(obs.values())


def validate(raw, *, sha256, tier, tenant, candidate, receipt, now):
    require(
        now.utcoffset() == timedelta(0) and now.microsecond == 0,
        "expected UTC clock at second precision",
    )
    require(0 < len(raw) <= MAX_BYTES, "empty or oversized capture")
    require(digest(raw) == fingerprint(sha256), "capture digest mismatch")
    try:
        doc = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=unique_object,
            parse_float=reject_number,
            parse_constant=reject_number,
        )
    except (ValueError, RecursionError):
        raise Rejected("invalid capture JSON") from None

    fields(doc, ("schema", "run", "client_builds", "records"))
    require(doc["schema"] == CAPTURE, "unknown capture version")
    run = doc["run"]
    check_run(run, tier, tenant, candidate, receipt)
    builds = doc["client_builds"]
    fields(builds, CLIENTS)
    for build in builds.values():
        fingerprint(build)

    records = doc["records"]
    required = [(c, j) for c in REQUIRED_CLIENTS for j in JOURNEYS]
    probes = [(PROBE, j) for j in JOURNEYS]
    matrix = set(required + probes)
    require(
        isinstance(records, list) and len(records) == len(matrix), "incomplete matrix"
    )
    accepted = {}
    probe_refs = set()
    for record in records:
        fields(record, ("artifact_sha256", "payload"))
        payload = record["payload"]
        fields(
            payload,
            (
                "client",
                "client_build",
                "journey",
                "run",
                "executed_at_utc",
                "no_binary_decompilation",
                "open_spec",
                "observation",
                "outcome",
            ),
        )
        client, journey = payload["client"], payload["journey"]
        require(isinstance(client, str) and isinstance(journey, str), "invalid cell")
        require(journey not in V1_EXCLUSIONS, "excluded V1 feature")
        cell = (client, journey)
        require(cell in matrix, "unknown cell")
        require(cell not in accepted, "duplicate cell")
        require(payload["run"] == run, "run mismatch")
        require(payload["client_build"] == builds[client], "client build mismatch")
        require(
            payload["no_binary_decompilation"] is True
            and payload["open_spec"] in OPEN_SPECS,
            "missing clean-room evidence",
        )
        check_time(payload["executed_at_utc"], now)
        passed = grade(journey, payload["observation"], run["run_id"], probe_refs)
        require(payload["outcome"] == ("pass" if passed else "fail"), "invalid outcome")
        require(passed or client == PROBE, "required journey failed")
        require(
            digest(canonical(payload)) == record["artifact_sha256"],
            "artifact digest mismatch",
        )
        accepted[cell] = record

    return {
        "schema": BUNDLE,
        "capture_sha256": sha256,
        "claim_ceiling": tier,
        "ga_approved": False,
        "v1_exclusions": V1_EXCLUSIONS.copy(),
        "run": run,
        "required": [accepted[cell] for cell in required],
        "informational": [accepted[cell] for cell in probes],
    }


def _fixture(tier):
    """Synthetic schema examples for tests only. Never emit these as evidence."""
    run = {name: digest(name.encode()) for name in RUN_DIGESTS}
    run.update(
        tier=tier,
        topology=TOPOLOGY[tier],
        execution="synthetic" if tier == "synthetic_lab" else "live_client",
        candidate_sha=digest(b"candidate")[:40],
        windows_server="WindowsServer2019",
        exchange_server="Exchange2019" if tier == "synthetic_lab" else "ExchangeSeCu1",
    )
    if tier == "customer_acceptance":
        run["customer_receipt_sha256"] = digest(b"approval")
    builds = {client: digest(client.encode()) for client in CLIENTS}
    records = []
    for client in CLIENTS:
        for journey in JOURNEYS:
            if journey == DISABLE:
                observation = {
                    "ad_disabled": True,
                    "client_observed": True,
                    "protocol_probes": [
                        {
                            "protocol": protocol,
                            "before_allowed": True,
                            "status": 401 if index % 2 else 403,
                            "stale_session_leak": False,
                            "probe_ref": digest((client + protocol).encode()),
                        }
                        for index, protocol in enumerate(PROTOCOLS)
                    ],
                }
            elif journey == CUTOVER:
                items = [digest(b"first"), digest(b"second")]
                observation = {
                    "migration_run_id": run["run_id"],
                    "source_item_ids": items,
                    "destination_item_ids": items[::-1],
                    "new_mail_recovered": True,
                    "recovery_receipt": {
                        "migration_run_id": run["run_id"],
                        "receipt_id": digest(b"recovery"),
                        "write_fencing_verified": True,
                    },
                }
            else:
                observation = dict.fromkeys(STEPS[journey], True)
            payload = {
                "run": run.copy(),
                "client": client,
                "client_build": builds[client],
                "journey": journey,
                "executed_at_utc": "2026-12-20T00:00:00Z",
                "no_binary_decompilation": True,
                "open_spec": "[MS-OXWSCORE]",
                "observation": observation,
                "outcome": "pass",
            }
            records.append(
                {"artifact_sha256": digest(canonical(payload)), "payload": payload}
            )
    return {"schema": CAPTURE, "run": run, "client_builds": builds, "records": records}


def self_test():
    """Check both integrity and semantic rejection even with freshly hashed inputs."""
    now = datetime(2026, 12, 27, tzinfo=UTC)

    def check(condition):
        if not condition:
            raise AssertionError("self-test failed")

    def denied(raw, *, reason=None, **pins):
        try:
            validate(raw, **pins)
        except Rejected as error:
            if reason is not None and str(error) != reason:
                raise AssertionError(f"expected {reason}, got {error}") from error
            return
        raise AssertionError("accepted invalid evidence")

    def fixture(tier):
        doc = _fixture(tier)
        raw = canonical(doc)
        run = doc["run"]
        pins = dict(
            tier=tier,
            candidate=run["candidate_sha"],
            tenant=run["tenant_sha256"],
            receipt=run.get("customer_receipt_sha256"),
            sha256=digest(raw),
            now=now,
        )
        return raw, pins

    # Keep an independent oracle so a changed producer cannot shrink the gate.
    required_clients = ("Outlook2024Ltsc", "AndroidOutlook", "IosOutlook")
    journeys = (
        "AutodiscoverSignIn",
        "AttachmentsAndSearch",
        "SharedMailboxSendAndRevoke",
        "CalendarScheduleAndCancel",
        "OfflineRestartAndSync",
        "AdDisableCrossProtocolRevocation",
        "MigrationCutoverZeroLossZeroDup",
    )
    exclusions = {
        "PublicFolders": "#990",
        "HybridDeployment": None,
        "DatabaseAvailabilityGroup": None,
        "ExchangePowerShellCmdlets": None,
    }

    def cells(records):
        return [(r["payload"]["client"], r["payload"]["journey"]) for r in records]

    for tier in TOPOLOGY:
        raw, pins = fixture(tier)
        result = validate(raw, **pins)
        check(result["claim_ceiling"] == tier and result["ga_approved"] is False)
        check(result["v1_exclusions"] == exclusions)
        check(
            cells(result["required"])
            == [(c, j) for c in required_clients for j in journeys]
        )
        check(cells(result["informational"]) == [("IosMailProbe", j) for j in journeys])
        all_records = result["required"] + result["informational"]
        check(all_records == json.loads(raw)["records"])
        for other in TOPOLOGY:
            if other != tier:
                denied(raw, **dict(pins, tier=other))
        for name in ("tenant", "candidate", "receipt", "sha256"):
            other = digest(b"other")[:40] if name == "candidate" else digest(b"other")
            denied(raw, **dict(pins, **{name: other}))
        if tier == "customer_acceptance":
            denied(raw, **dict(pins, receipt=None))

    # Exercise both inclusive age boundaries without a clock override on the CLI.
    base, pins = fixture("synthetic_lab")
    validate(base, **dict(pins, now=now - MAX_AGE))
    denied(base, **dict(pins, now=now + timedelta(seconds=1)))
    denied(base, **dict(pins, now=now - MAX_AGE - timedelta(seconds=1)))
    denied(base + b" ", **pins)
    for bad in (
        b"",
        b"\xff",
        b" " * (MAX_BYTES + 1),
        base + b"{}",
        base.replace(b'"sent":true', b'"sent":true,"sent":true', 1),
        base.replace(b'"sent":true', b'"sent":NaN', 1),
        base.replace(b'"status":403', b'"status":403.0', 1),
    ):
        denied(bad, **dict(pins, sha256=digest(bad)))

    def exercise(change, *, index=0, rehash=True, probe_failure=False, reason=None):
        capture = json.loads(base)
        record = capture["records"][index]
        payload = record["payload"]
        change(capture, payload, payload["observation"])
        if rehash:
            record["artifact_sha256"] = digest(canonical(payload))
        data = canonical(capture)
        expected = dict(pins, sha256=digest(data))
        if probe_failure:
            report = validate(data, **expected)
            check(record in report["informational"] and payload["outcome"] == "fail")
            check(report["ga_approved"] is False)
            check(report["required"] == capture["records"][:21])
        else:
            denied(data, reason=reason, **expected)

    exercise(lambda d, p, o: d.update(ga_approved=True), reason="unexpected schema")
    exercise(
        lambda d, p, o: d["run"].update(ga_approved=True), reason="unexpected schema"
    )
    exercise(lambda d, p, o: p.update(ga_approved=True), reason="unexpected schema")
    exercise(lambda d, p, o: d.update(v1_exclusions={}), reason="unexpected schema")
    for feature in exclusions:
        exercise(
            lambda d, p, o: d.update(claimed_exclusions=[feature]),
            reason="unexpected schema",
        )
        exercise(
            lambda d, p, o: p.update(journey=feature), reason="excluded V1 feature"
        )

    def observed_failure(_, payload, obs):
        journey = payload["journey"]
        if journey == DISABLE:
            obs["client_observed"] = False
        elif journey == CUTOVER:
            obs["new_mail_recovered"] = False
        else:
            obs[STEPS[journey][0]] = False
        payload["outcome"] = "fail"

    for index in range(28):
        exercise(
            lambda d, p, o: d["records"].pop(index),
            index=index,
            reason="incomplete matrix",
        )
        exercise(
            lambda d, p, o: p.update(outcome="unverified"),
            index=index,
            reason="invalid outcome",
        )
        exercise(
            lambda d, p, o: d["records"][index].update(artifact_sha256=digest(b"bad")),
            index=index,
            rehash=False,
            reason="artifact digest mismatch",
        )
        exercise(
            observed_failure,
            index=index,
            probe_failure=index >= 21,
            reason="required journey failed",
        )

    for stamp in ("2026-12-19T23:59:59Z", "2026-12-27T00:00:01Z"):
        exercise(
            lambda d, p, o: p.update(executed_at_utc=stamp),
            reason="stale or future evidence",
        )
    for stamp in (
        "2026-12-20T08:00:00+08:00",
        "2026-12-20T00:00:00",
        "2026-12-20T00:00:00.1Z",
    ):
        exercise(
            lambda d, p, o: p.update(executed_at_utc=stamp),
            reason="invalid UTC timestamp",
        )
    for clock in (
        now.replace(tzinfo=None),
        now.astimezone(timezone(timedelta(hours=8))),
        now.replace(microsecond=1),
    ):
        denied(
            base,
            reason="expected UTC clock at second precision",
            **dict(pins, now=clock),
        )

    exercise(lambda d, p, o: d["records"][-1].update(d["records"][0]))
    exercise(lambda d, p, o: d["records"][0].pop("payload"))
    exercise(lambda d, p, o: d["records"][0].pop("artifact_sha256"), rehash=False)
    exercise(lambda d, p, o: d.update(notes="private"))
    exercise(lambda d, p, o: d["run"].update(operator="untrusted"))
    exercise(lambda d, p, o: d["run"].update(fixture_id="0" * 64))
    exercise(lambda d, p, o: d["run"].update(windows_server="unknown"))
    exercise(lambda d, p, o: d["run"].update(execution="live_client"))
    exercise(lambda d, p, o: d["run"].update(exchange_server="ExchangeSeCu1"))
    exercise(lambda d, p, o: p["run"].update(tenant_sha256=digest(b"another")))
    exercise(lambda d, p, o: p["run"].update(operator=digest(b"unauthorized")))
    exercise(lambda d, p, o: p["run"].update(run_id=digest(b"another")))
    exercise(lambda d, p, o: p["run"].update(tier="customer_acceptance"))
    exercise(lambda d, p, o: p.update(no_binary_decompilation=1))
    exercise(lambda d, p, o: p.update(open_spec="unknown"))
    exercise(lambda d, p, o: p.update(client="unknown"))
    exercise(lambda d, p, o: p.update(journey="unknown"))
    exercise(lambda d, p, o: p.update(client_build=digest(b"wrong")))
    exercise(lambda d, p, o: p.update(executed_at_utc="2026-12-31"))
    exercise(lambda d, p, o: p.update(executed_at_utc="2026-02-30T00:00:00Z"))
    exercise(
        lambda d, p, o: p.update(executed_at_utc="2026-12-21T00:00:00Z"), rehash=False
    )
    exercise(lambda d, p, o: p.update(outcome="skipped"), index=-1)
    exercise(lambda d, p, o: p.update(outcome="blocked"))
    exercise(lambda d, p, o: o.update(signed_in=1))
    exercise(lambda d, p, o: o.update(authorization="redacted"))
    exercise(lambda d, p, o: o.update(signed_in=None))
    exercise(lambda d, p, o: o.pop("discovered"))

    def leaked_send(_, payload, obs):
        obs["subsequent_send_denied"] = False
        payload["outcome"] = "fail"

    exercise(leaked_send, index=-5)
    for index, steps in enumerate(STEPS.values()):
        exercise(lambda d, p, o: o.update({steps[0]: False}), index=index)

    exercise(lambda d, p, o: o.update(ad_disabled=False), index=5)
    exercise(lambda d, p, o: o["protocol_probes"].pop(), index=5)
    for patch in (
        {"protocol": "Eas"},
        {"before_allowed": False},
        {"status": 200},
        {"stale_session_leak": True},
        {"probe_ref": "raw-host"},
    ):
        exercise(lambda d, p, o: o["protocol_probes"][0].update(patch), index=5)

    # Reuse LTSC's EWS reference within LTSC, on Android EWS, and on other
    # protocols in iOS Outlook and iOS Mail.
    outlook = json.loads(base)["records"][5]["payload"]["observation"]
    ews_ref = outlook["protocol_probes"][1]["probe_ref"]
    for index, target in ((5, 0), (12, 1), (19, 0), (-2, -1)):
        exercise(
            lambda d, p, o: o["protocol_probes"][target].update(probe_ref=ews_ref),
            index=index,
            reason="reused probe",
        )

    def unobserved_reuse(doc, payload, obs):
        observed_failure(doc, payload, obs)
        obs["protocol_probes"][-1]["probe_ref"] = ews_ref

    def unobserved_first(doc, payload, obs):
        unobserved_reuse(doc, payload, obs)
        doc["records"].reverse()

    exercise(unobserved_reuse, index=-2, reason="reused probe")
    exercise(unobserved_first, index=-2, reason="reused probe")
    exercise(
        lambda d, p, o: o["protocol_probes"][0].update(probe_ref=[]),
        index=-2,
        reason="invalid fingerprint",
    )
    exercise(lambda d, p, o: o.update(client_observed=False), index=5)
    exercise(lambda d, p, o: o.update(source_item_ids=[]), index=6)
    exercise(lambda d, p, o: o["destination_item_ids"].pop(), index=6)
    exercise(
        lambda d, p, o: o["destination_item_ids"].append(digest(b"first")), index=6
    )
    exercise(lambda d, p, o: o["source_item_ids"].append(digest(b"first")), index=6)
    exercise(lambda d, p, o: o.update(destination_item_ids=[digest(b"extra")]), index=6)
    exercise(lambda d, p, o: o.pop("recovery_receipt"), index=6)
    exercise(lambda d, p, o: o.update(new_mail_recovered=False), index=6)
    for patch in (
        {"migration_run_id": digest(b"wrong")},
        {"write_fencing_verified": False},
        {"receipt_id": "raw-label"},
    ):
        exercise(lambda d, p, o: o["recovery_receipt"].update(patch), index=6)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse diagnostics can include untrusted arguments and local paths.
        raise Rejected("invalid arguments (see --help)")


def main():
    parser = Parser(
        prog="exchange_4client_evidence.py",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    if sys.argv[1:] == ["--self-test"]:
        self_test()
        print("Exchange evidence self-test passed (fixtures only)", file=sys.stderr)
        return
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--tier", choices=TOPOLOGY, required=True)
    parser.add_argument("--tenant-sha256", required=True)
    parser.add_argument("--candidate-sha", required=True)
    parser.add_argument("--customer-receipt-sha256")
    args = parser.parse_args()
    require(
        args.input.is_file() and not args.input.is_symlink(), "invalid capture file"
    )
    with args.input.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    result = validate(
        raw,
        sha256=args.sha256,
        tier=args.tier,
        tenant=args.tenant_sha256,
        candidate=args.candidate_sha,
        receipt=args.customer_receipt_sha256,
        now=datetime.now(UTC).replace(microsecond=0),
    )
    sys.stdout.buffer.write(canonical(result) + b"\n")


if __name__ == "__main__":
    try:
        main()
    except Rejected as error:
        sys.exit(f"Exchange evidence rejected: {error}")
    except OSError:
        sys.exit("Exchange evidence I/O failed")
