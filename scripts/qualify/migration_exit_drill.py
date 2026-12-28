#!/usr/bin/env python3
"""Offline migration evidence gate for H14 (#1199), H07 (#1190), H09 (#1191).

Run with --manifest FILE --manifest-sha256 PIN --exports DIR or --self-test.
Obtain PIN independently over the exact UTF-8 file bytes. DIR holds regular
files named by lowercase SHA-256 of the original bytes, including retained
objects. Only digest names are opened. Use a stable, trusted evidence store.

The v1 JSON example in fixture() defines the exact fields for one team batch
(16 MiB maximum). All three sections are required for qualification.
The batch pins the source inventory through the freeze boundary, proposed
named links and writer inventory. Link keys and replacement paths are hashes
of opaque paths. Use lowercase opaque IDs throughout. Each link covers one
file version. The source is observed before revocation. Readers include
explicit denials. Cutover and rollback replay the same freeze. H14 measures
recovery from the H09 rollback stop.

Action approvals bind the batch. Admin and member reviews bind all evidence.
Hash each such object as sorted compact JSON (ASCII, separators ',' and ':').
All event times are UTC seconds within seven days. Renewal is inclusive by
UTC day, link expiry exclusive. The collector is responsible for complete
inventories, authentic receipts, authorized reviewers and a trusted clock.
This checks evidence only. It never grants access or retires a source.

Exit 0 Pass, 1 Fail (including absent approvals, stale or corrupt evidence),
2 Pending (manifest unavailable) or UsageError. Self-tests are synthetic.
"""

import argparse
import hashlib
import io
import json
import re
import stat
import sys
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

SCHEMA = "setjoin.migration.exit-drill/v1"
MAX_BYTES = 16 * 1024 * 1024
MAX_AGE = timedelta(days=7)
EXIT = {"Pass": 0, "Fail": 1, "Pending": 2, "UsageError": 2}


class Rejected(ValueError):
    """Only fixed diagnostics may appear in the report."""


def require(condition, reason):
    if not condition:
        raise Rejected(reason)


def fields(obj, names):
    require(type(obj) is dict, "expected JSON object")
    expected = names.split()
    for name in expected:
        require(name in obj, f"missing {name}")
    require(len(obj) == len(expected), "unexpected field")


def identifier(value):
    require(
        isinstance(value, str) and re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,127}", value),
        "invalid opaque ID",
    )
    return value


def ids(values):
    require(type(values) is list, "expected ID list")
    result = {identifier(value) for value in values}
    require(len(result) == len(values), "duplicate ID")
    return result


def fingerprint(value):
    require(
        isinstance(value, str)
        and re.fullmatch(r"[0-9a-f]{64}", value)
        and value != "0" * 64,
        "invalid SHA-256",
    )
    return value


def positive(value):
    require(type(value) is int and 0 < value < 2**53, "invalid positive integer")


def zero(value, reason):
    require(type(value) is int and value == 0, reason)


def timestamp(value):
    require(
        isinstance(value, str)
        and re.fullmatch(r"[0-9]{4}(-[0-9]{2}){2}T[0-9]{2}(:[0-9]{2}){2}Z", value),
        "invalid UTC timestamp",
    )
    return datetime.fromisoformat(value)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique_object(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON key")
    return obj


def reject_number(_):
    raise Rejected("invalid JSON number")


def open_regular(path):
    require(stat.S_ISREG(path.lstat().st_mode), "expected regular file")
    return path.open("rb")


class Review:
    def __init__(self, now):
        self.now = now
        self.receipts = set()

    def receipt(self, value):
        require(identifier(value) not in self.receipts, "reused receipt")
        self.receipts.add(value)

    def approval(self, row, binding, start, end):
        fields(row, "reviewer_id approved receipt approved_at sha256")
        require(row["approved"] is True, "approval required")
        require(row["sha256"] == binding, "approval binding mismatch")
        require(start <= timestamp(row["approved_at"]) <= end, "mistimed approval")
        self.receipt(row["receipt"])
        return identifier(row["reviewer_id"])

    def dual(self, rows, binding, start, end):
        fields(rows, "admin member")
        admin = self.approval(rows["admin"], binding, start, end)
        member = self.approval(rows["member"], binding, start, end)
        require(admin != member, "independent reviewers required")

    def exit_drill(self, batch, data, captured):
        fields(
            data,
            "exports migrated_ids retained unrecorded_drops stopped_at stop_receipt "
            "restored_at restore_receipt old_device_write_at old_device_write "
            "old_device_write_receipt historical_permissions "
            "historical_permissions_ref",
        )
        zero(data["unrecorded_drops"], "unrecorded drops")
        sources = batch["sources"]
        require(type(sources) is dict and sources, "missing source inventory")
        for key, sha in sources.items():
            identifier(key)
            fingerprint(sha)
        require(data["exports"] == sources, "export coverage or digest mismatch")
        migrated = ids(data["migrated_ids"])
        retained = data["retained"]
        require(
            type(retained) is dict
            and migrated.isdisjoint(retained)
            and migrated | retained.keys() == sources.keys(),
            "unreconciled source inventory",
        )
        for key, row in retained.items():
            fields(
                row,
                "sha256 owner_id approval_ref read_only permissions_expanded renew_on",
            )
            require(row["sha256"] == sources[key], "retained digest mismatch")
            identifier(row["owner_id"])
            self.receipt(row["approval_ref"])
            require(
                row["read_only"] is True and row["permissions_expanded"] is False,
                "unsafe source retention",
            )
            renewal = date.fromisoformat(row["renew_on"])
            require(
                renewal.isoformat() == row["renew_on"] and renewal >= self.now.date(),
                "invalid or overdue renewal",
            )
        for key in (
            "stop_receipt",
            "restore_receipt",
            "old_device_write_receipt",
            "historical_permissions_ref",
        ):
            self.receipt(data[key])
        stopped = timestamp(data["stopped_at"])
        restored = timestamp(data["restored_at"])
        probe = timestamp(data["old_device_write_at"])
        limit = batch["max_rollback_seconds"]
        positive(limit)
        require(
            stopped < probe < restored <= captured
            and (restored - stopped).total_seconds() <= limit
            and data["old_device_write"] == "rejected"
            and data["historical_permissions"] == "preserved",
            "rollback fence or recovery failed",
        )
        return migrated, stopped

    def links(self, batch, observed, migrated, start, end, binding):
        links = batch["links"]
        require(type(links) is dict and links, "missing link inventory")
        require(
            type(observed) is dict and observed.keys() == links.keys(),
            "unreconciled links",
        )
        paths = set(links)
        for old, plan in links.items():
            fingerprint(old)
            fields(plan, "source replacement_sha256 approved_readers")
            replacement = fingerprint(plan["replacement_sha256"])
            require(replacement not in paths, "reused link path")
            paths.add(replacement)
            row = observed[old]
            fields(row, "approval old_revoked_at issued_at target client")
            issued = timestamp(row["issued_at"])
            revoked = timestamp(row["old_revoked_at"])
            require(start <= revoked <= issued <= end, "unsafe reissue order")
            self.approval(row["approval"], binding, start, revoked)
            source, target = plan["source"], row["target"]
            common = "object_id version_id scope expires_at readers revoked"
            fields(source, common)
            fields(target, common + " path_sha256")
            # JSON booleans and integers must remain distinct in the readback.
            require(
                canonical(target) == canonical(row["client"]), "link client mismatch"
            )
            expiry = timestamp(target["expires_at"])
            require(
                identifier(source["object_id"]) in migrated
                and target["object_id"] == source["object_id"]
                and target["version_id"] == identifier(source["version_id"])
                and target["path_sha256"] == replacement
                and source["scope"] == target["scope"] == "named"
                and source["revoked"] is False
                and target["revoked"] is False
                and self.now < expiry <= timestamp(source["expires_at"]),
                "unsafe link replacement",
            )
            check_readers(
                source["readers"], target["readers"], plan["approved_readers"]
            )

    def cutover(self, batch, data, binding, stopped):
        fields(
            data,
            "observed_batch_sha256 frozen_at reconciled_at cutover_at proofs "
            "source_sessions_drained target_closed dual_writes_prevented "
            "scan_mode reliable_delta scanned_ids files_verified "
            "duplicate_notifications cutover_approvals rollback_approval "
            "target_frozen target_sessions_drained target_writes_reconciled "
            "permissions_preserved pending_writes final_writer",
        )
        require(data["observed_batch_sha256"] == binding, "frozen snapshot drift")
        frozen = timestamp(data["frozen_at"])
        reconciled = timestamp(data["reconciled_at"])
        cutover = timestamp(data["cutover_at"])
        require(
            self.now - MAX_AGE <= frozen < reconciled < cutover < stopped,
            "stale or unordered freeze",
        )
        self.dual(data["cutover_approvals"], binding, reconciled, cutover)
        self.approval(data["rollback_approval"], binding, cutover, stopped)
        writers, proofs = batch["writers"], data["proofs"]
        require(
            type(writers) is dict
            and type(proofs) is dict
            and writers.keys() == proofs.keys()
            and {"desktop", "web", "bot"} <= set(writers.values()),
            "incomplete writer coverage",
        )
        for writer, kind in writers.items():
            require(kind in ("desktop", "web", "bot", "other"), "unknown writer")
            proof = proofs[identifier(writer)]
            fields(proof, "freeze_id creates_blocked edits_blocked deletes_blocked")
            require(
                proof["freeze_id"] == batch["freeze_id"]
                and proof["creates_blocked"] is True
                and proof["edits_blocked"] is True
                and proof["deletes_blocked"] is True,
                "writer freeze failed",
            )
        require(
            type(data["reliable_delta"]) is bool
            and (
                data["scan_mode"] == "full"
                or (data["scan_mode"] == "delta" and data["reliable_delta"])
            )
            and ids(data["scanned_ids"]) == batch["sources"].keys()
            and data["files_verified"] is True,
            "incomplete cutover scan",
        )
        zero(data["duplicate_notifications"], "duplicate notifications")
        zero(data["pending_writes"], "outstanding writes")
        for key in (
            "source_sessions_drained",
            "target_closed",
            "dual_writes_prevented",
            "target_frozen",
            "target_sessions_drained",
            "target_writes_reconciled",
            "permissions_preserved",
        ):
            require(data[key] is True, "cutover or rollback fence failed")
        require(data["final_writer"] == "source", "wrong rollback writer")
        return reconciled


def check_readers(before, after, approved):
    allowed = ids(approved)
    require(
        type(before) is dict
        and type(after) is dict
        and before.keys() == after.keys()
        and allowed
        and allowed <= before.keys(),
        "incomplete reader inventory",
    )
    rights = ("view", "download", "edit", "edit-download")
    for key, previous in before.items():
        current = after[identifier(key)]
        require(previous in (*rights, "denied", "revoked"), "unknown source rights")
        if key in allowed:
            require(
                previous in rights
                and current in rights
                and (current in ("view", previous) or previous == "edit-download"),
                "reader access expanded or missing",
            )
        else:
            require(current in ("denied", "revoked"), "unapproved reader")


def validate(raw, pin, open_export, now):
    require(len(raw) <= MAX_BYTES, "manifest too large")
    require(digest(raw) == fingerprint(pin), "manifest digest mismatch")
    root = json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=unique_object,
        parse_float=reject_number,
        parse_constant=reject_number,
    )
    fields(root, "schema evidence reviews")
    require(root["schema"] == SCHEMA, "invalid schema")
    evidence = root["evidence"]
    fields(evidence, "batch captured_at h14 h07 h09")
    captured = timestamp(evidence["captured_at"])
    require(now - MAX_AGE <= captured <= now, "stale or future capture")
    batch = evidence["batch"]
    fields(
        batch,
        "tenant_id team_id batch_id epoch freeze_id membership_revision "
        "channel_revision through_seq migration_authorization max_rollback_seconds "
        "sources links writers",
    )
    for key in ("tenant_id", "team_id", "batch_id", "epoch", "through_seq"):
        positive(batch[key])
    for key in ("freeze_id", "membership_revision", "channel_revision"):
        identifier(batch[key])
    review = Review(now)
    review.receipt(batch["migration_authorization"])
    binding = digest(canonical(batch))
    migrated, stopped = review.exit_drill(batch, evidence["h14"], captured)
    start = review.cutover(batch, evidence["h09"], binding, stopped)
    review.links(batch, evidence["h07"], migrated, start, stopped, binding)
    review.dual(root["reviews"], digest(canonical(evidence)), captured, now)
    for sha in set(batch["sources"].values()):
        with open_export(sha) as stream:
            actual = hashlib.file_digest(stream, "sha256").hexdigest()
        require(actual == sha, "export bytes changed")


def assess(raw, pin, open_export, now):
    if raw is None:
        return "Pending", "manifest unavailable"
    try:
        validate(raw, pin, open_export, now)
    except Rejected as error:
        return "Fail", str(error)
    except (ValueError, TypeError, RecursionError, OverflowError):
        return "Fail", "malformed manifest"
    except OSError:
        return "Fail", "export unavailable"
    return "Pass", "H14, H07 and H09 evidence verified"


def fixture(now):
    """Construct a synthetic batch with one migrated and one retained object."""

    def at(seconds):
        return (now + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def approval(actor, receipt, seconds, binding):
        return {
            "reviewer_id": actor,
            "receipt": receipt,
            "approved": True,
            "approved_at": at(seconds),
            "sha256": binding,
        }

    def dual(prefix, seconds, binding):
        return {
            role: approval(role, prefix + role, seconds, binding)
            for role in ("admin", "member")
        }

    source = {
        "object_id": "file",
        "version_id": "v1",
        "scope": "named",
        "revoked": False,
        "expires_at": at(3600),
        "readers": {"member": "edit", "guest": "revoked"},
    }
    old, new = digest(b"old"), digest(b"new")
    target = {
        **source,
        "path_sha256": new,
        "expires_at": at(1800),
        "readers": {"member": "view", "guest": "denied"},
    }
    blobs = {digest(data): data for data in (b"file", b"thread")}
    batch = {
        "tenant_id": 1,
        "team_id": 2,
        "batch_id": 3,
        "epoch": 4,
        "freeze_id": "freeze",
        "membership_revision": "m1",
        "channel_revision": "c1",
        "through_seq": 12,
        "migration_authorization": "migration-only",
        "max_rollback_seconds": 120,
        "sources": {"file": digest(b"file"), "thread": digest(b"thread")},
        "links": {
            old: {
                "source": source,
                "replacement_sha256": new,
                "approved_readers": ["member"],
            }
        },
        "writers": {"w1": "desktop", "w2": "web", "w3": "bot"},
    }
    binding = digest(canonical(batch))
    evidence = {
        "batch": batch,
        "captured_at": at(-30),
        "h14": {
            "exports": batch["sources"].copy(),
            "migrated_ids": ["file"],
            "retained": {
                "thread": {
                    "sha256": digest(b"thread"),
                    "owner_id": "custodian",
                    "approval_ref": "retention",
                    "read_only": True,
                    "permissions_expanded": False,
                    "renew_on": now.date().isoformat(),
                }
            },
            "unrecorded_drops": 0,
            "stopped_at": at(-180),
            "stop_receipt": "stop",
            "restored_at": at(-60),
            "restore_receipt": "restore",
            "old_device_write_at": at(-120),
            "old_device_write": "rejected",
            "old_device_write_receipt": "probe",
            "historical_permissions": "preserved",
            "historical_permissions_ref": "history",
        },
        "h07": {
            old: {
                "approval": approval("admin", "reissue", -380, binding),
                "old_revoked_at": at(-370),
                "issued_at": at(-360),
                "target": target,
                "client": target.copy(),
            }
        },
        "h09": {
            "observed_batch_sha256": binding,
            "frozen_at": at(-600),
            "reconciled_at": at(-480),
            "cutover_at": at(-300),
            "proofs": {
                writer: {
                    "freeze_id": "freeze",
                    "creates_blocked": True,
                    "edits_blocked": True,
                    "deletes_blocked": True,
                }
                for writer in batch["writers"]
            },
            "source_sessions_drained": True,
            "target_closed": True,
            "dual_writes_prevented": True,
            "scan_mode": "full",
            "reliable_delta": False,
            "scanned_ids": ["thread", "file"],
            "files_verified": True,
            "duplicate_notifications": 0,
            "cutover_approvals": dual("cutover-", -420, binding),
            "rollback_approval": approval("admin", "rollback", -240, binding),
            "target_frozen": True,
            "target_sessions_drained": True,
            "target_writes_reconciled": True,
            "permissions_preserved": True,
            "pending_writes": 0,
            "final_writer": "source",
        },
    }
    reviews = dual("review-", -10, digest(canonical(evidence)))
    return {"schema": SCHEMA, "evidence": evidence, "reviews": reviews}, blobs


def self_test():
    now = datetime(2026, 1, 1, 0, 1, tzinfo=UTC)
    example, blobs = fixture(now)
    raw = canonical(example)
    old = digest(b"old")
    count = 0

    def open_blob(sha):
        if sha not in blobs:
            raise FileNotFoundError
        return io.BytesIO(blobs[sha])

    def check(data, expected="Fail", pin=None, reason=None):
        nonlocal count
        count += 1
        status, message = assess(data, pin or digest(data or b""), open_blob, now)
        if status != expected or (reason and message != reason):
            raise AssertionError(f"case {count} got {status} ({message})")

    check(raw, "Pass")
    check(None, "Pending")
    check(raw + b" ", pin=digest(raw), reason="manifest digest mismatch")
    for bad in (
        b"",
        b"\xff",
        b"[]",
        b'{"schema":null,' + raw[1:],
        raw.replace(b'"epoch":4', b'"epoch":NaN'),
        raw.replace(b'"epoch":4', b'"epoch":4.0'),
        b"[" * 2000 + b"]" * 2000,
        b" " * (MAX_BYTES + 1),
    ):
        check(bad)
    sha = digest(b"thread")
    blobs[sha] = b"changed"
    check(raw, reason="export bytes changed")
    del blobs[sha]
    check(raw, reason="export unavailable")
    blobs[sha] = b"thread"

    # Re-pin mutated manifests and renew final reviews so semantic defects
    # cannot be hidden by an earlier byte digest or final review mismatch.
    def edited(changes, expected="Fail", renew=True):
        doc = json.loads(raw)
        for path, value in changes.items():
            obj = doc
            *parents, key = path.split(".")
            for parent in parents:
                obj = obj[parent]
            if value is None:
                del obj[key]
            else:
                obj[key] = value
        if renew:
            for review in doc["reviews"].values():
                review["sha256"] = digest(canonical(doc["evidence"]))
        check(canonical(doc), expected)

    drill = "evidence.h14."
    retained = drill + "retained.thread."
    link = f"evidence.h07.{old}."
    team = "evidence.h09."
    for path, value in (
        ("schema", "unknown"),
        ("evidence.captured_at", "2025-12-01T00:00:00Z"),
        ("evidence.captured_at", "2026-01-01T00:01:01Z"),
        ("evidence.captured_at", "2025-02-29T00:00:00Z"),
        ("evidence.captured_at", "2026-01-01T00:00:59"),
        ("evidence.batch.epoch", True),
        ("evidence.batch.epoch", 5),
        ("evidence.batch.migration_authorization", None),
        ("reviews.admin", None),
        ("reviews.member.reviewer_id", "admin"),
        ("reviews.admin.approved", 1),
        ("reviews.admin.receipt", "restore"),
        ("reviews.member.approved_at", "2025-12-31T23:59:00Z"),
        (drill + "exports.thread", None),
        (drill + "exports.file", "a" * 64),
        (drill + "migrated_ids", []),
        (drill + "migrated_ids", ["file", "file"]),
        (drill + "migrated_ids", ["file", "thread"]),
        (drill + "migrated_ids", ["other"]),
        (drill + "unrecorded_drops", 1),
        (drill + "unrecorded_drops", False),
        (drill + "old_device_write", "accepted"),
        (drill + "old_device_write_at", "2025-12-31T23:58:00Z"),
        (drill + "restored_at", "2026-01-01T00:00:01Z"),
        (drill + "historical_permissions", "expanded"),
        (retained + "sha256", digest(b"file")),
        (retained + "read_only", False),
        (retained + "permissions_expanded", True),
        (retained + "owner_id", ""),
        (retained + "approval_ref", None),
        (retained + "renew_on", "2025-12-31"),
        ("evidence.h07", {}),
        (link + "approval", None),
        (link + "approval.approved", False),
        (link + "old_revoked_at", "2026-01-01T00:00:00Z"),
        (link + "client.version_id", "v2"),
        (link + "client.revoked", 0),
        (team + "observed_batch_sha256", "0" * 64),
        (team + "frozen_at", "2025-12-01T00:00:00Z"),
        (team + "proofs.w1", None),
        (team + "proofs.w2.freeze_id", "other"),
        (team + "proofs.w3.edits_blocked", False),
        (team + "scanned_ids", ["file", "file"]),
        (team + "scan_mode", "delta"),
        (team + "files_verified", False),
        (team + "cutover_approvals.member.reviewer_id", "admin"),
        (team + "cutover_approvals.admin.sha256", digest(b"other")),
        (team + "rollback_approval", None),
        (team + "rollback_approval.receipt", "cutover-admin"),
        (team + "target_frozen", False),
        (team + "target_sessions_drained", False),
        (team + "target_writes_reconciled", False),
        (team + "dual_writes_prevented", False),
        (team + "pending_writes", 1),
        (team + "final_writer", "target"),
    ):
        edited({path: value})
    for key, value in (
        ("scope", "public"),
        ("revoked", True),
        ("path_sha256", old),
        ("expires_at", "2026-01-01T00:01:00Z"),
        ("expires_at", "2026-01-02T00:00:00Z"),
        ("readers.member", "download"),
        ("readers.guest", "view"),
        ("readers.guest", None),
    ):
        edited({link + side + "." + key: value for side in ("target", "client")})
    edited({retained + "owner_id": "other"}, renew=False)
    edited({team + "scan_mode": "delta", team + "reliable_delta": True}, "Pass")
    for argv in ([], ["--self-test", "--manifest", "unused"], ["--unknown"]):
        if run(argv)[0] != "UsageError":
            raise AssertionError("expected usage error")
        count += 1
    return count


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Rejected("invalid arguments (see --help)")


def run(argv):
    parser = Parser(
        prog="migration_exit_drill.py",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--manifest-sha256")
    parser.add_argument("--exports", type=Path)
    try:
        args = parser.parse_args(argv)
        if args.self_test:
            require(argv == ["--self-test"], "run --self-test alone")
            return "Pass", f"{self_test()} synthetic checks passed"
        require(args.manifest and args.exports, "manifest and exports required")
        pin = fingerprint(args.manifest_sha256)
    except Rejected as error:
        return "UsageError", str(error)
    try:
        with open_regular(args.manifest) as stream:
            raw = stream.read(MAX_BYTES + 1)
    except FileNotFoundError:
        raw = None
    except (OSError, ValueError):
        return "Fail", "cannot read manifest"
    return assess(
        raw, pin, lambda sha: open_regular(args.exports / sha), datetime.now(UTC)
    )


if __name__ == "__main__":
    status, reason = run(sys.argv[1:])
    print(json.dumps({"status": status, "reason": reason}))
    sys.exit(EXIT[status])
