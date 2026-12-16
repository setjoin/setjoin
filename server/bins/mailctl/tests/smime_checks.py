"""S/MIME command checks against the CSV and the actual certificate."""

import datetime
import subprocess

from direct_result import Report, failure, help_text

ALICE = "alice@gofree-mctl3.test"


def check_import(case, tables):
    assert tables.keys() == {"user_smime_certs"}
    added = tables["user_smime_certs"]["added"]
    removed = tables["user_smime_certs"]["removed"]
    rows = {row["label"]: row for row in added}
    assert len(rows) == len(added)
    imported = rows.pop("signing")
    requested = "--default" in case["args"]
    assert imported["user_id"] == 9900201 and imported["is_default"] is requested
    assert (
        imported["id"] > 0
        and datetime.datetime.fromisoformat(imported["created_at"]).tzinfo
    )
    # Plaintext was already checked using pgp_sym_decrypt in the fixture.
    assert imported["private_key_enc"].startswith("\\x")
    assert imported["cert_pem"] == case["files"]["cert.pem"]
    dates = subprocess.check_output(
        ["openssl", "x509", "-noout", "-dateopt", "iso_8601", "-dates"],
        input=imported["cert_pem"],
        text=True,
    )
    for field, date in zip(
        ("issued_at", "expires_at"), dates.splitlines(), strict=True
    ):
        expected = datetime.datetime.fromisoformat(
            date.split("=", 1)[1].replace("Z", "+00:00")
        )
        assert datetime.datetime.fromisoformat(imported[field]) == expected, field
    assert set(imported) == {
        "user_id",
        "id",
        "label",
        "private_key_enc",
        "cert_pem",
        "created_at",
        "is_default",
        "issued_at",
        "expires_at",
    }
    if requested and not case["smime_fault"]:
        (previous,) = removed
        assert (
            previous["user_id"] == 9900201
            and previous["label"] == "seed"
            and previous["is_default"] is True
        )
        if rows.pop("seed") != previous | {"is_default": False}:
            raise AssertionError("only the signing default should change")
    else:
        assert not removed, "the seed must survive a failed set-default"
    assert not rows, "only Alice's signing and previous default may change"


def smime(case, tables):
    name = case["name"]
    events = []

    def event(index, email, message):
        events.append(f"  [{index}] {email}: {message}\n")

    def mismatch(index, email):
        event(index, email, f"WARN — cert SAN/CN does not include {email}")

    def summary(ok, skipped, verb="validated"):
        return (
            "".join(events)
            + f"smime import: {ok} {verb}, {skipped} skipped (of {ok + skipped} rows)\n"
        )

    if name.startswith("smime-write-"):
        check_import(case, tables)
        if case["smime_fault"]:
            event(
                1,
                ALICE,
                "WARN — stored, but set-default failed: ERROR: fixture set-default failure (SQLSTATE P0001)",
            )
        # The duplicate label is reported twice, but committed once by upsert.
        accepted = case["files"]["manifest.csv"].count(ALICE)
        for index in range(1, accepted + 1):
            event(index, ALICE, 'imported (label="signing")')
        if accepted == 2:
            address = "missing@gofree-mctl3.test"
            mismatch(3, address)
            event(3, address, "SKIP — no such user")
        return Report(out=summary(accepted, int(accepted == 2), "imported"))
    assert not tables, "validation must be read only"
    if name == "smime-dry-run":
        event(1, ALICE, 'OK (dry-run) cert={ROOT}/cert.pem label="signing"')
        return Report(out=summary(1, 0))
    if name == "smime-key-formats":
        bob = "bob@gofree-mctl3.test"
        event(1, ALICE, 'OK (dry-run) cert={ROOT}/cert.pem label="pkcs1"')
        mismatch(2, bob)
        event(2, bob, 'OK (dry-run) cert={ROOT}/cert.pem label="sec1"')
        event(
            3,
            ALICE,
            "SKIP — read cert {ROOT}/missing.pem: open {ROOT}/missing.pem: no such file or directory",
        )
        event(4, ALICE, "SKIP — invalid private key: not PEM-encoded")
        return Report(out=summary(2, 2))

    invalid = int(name.removeprefix("smime-invalid-"))
    if invalid in (3, 4):
        reason = (
            "certificate: not PEM-encoded"
            if invalid == 3
            else "private key: private key is passphrase-encrypted; decrypt it first"
        )
        event(1, "alice", "SKIP — invalid " + reason)
        return failure("no rows validated — see SKIP lines above", out=summary(0, 1))
    if invalid in (5, 6):
        usage = help_text(
            "smime import",
            [
                ("default", "make each imported cert the user's default signing cert"),
                (
                    "dry-run",
                    "validate manifest + certs and resolve users, but write nothing",
                ),
            ],
        )
        return (
            Report(2, err="flag provided but not defined: -unknown\n" + usage)
            if invalid == 5
            else Report(err=usage)
        )
    return failure(
        {
            0: "manifest {ROOT}/manifest.csv has no data rows",
            1: "manifest line 1: need at least email,cert_path,key_path",
            2: "manifest line 1: email, cert_path, key_path are all required",
            7: "usage: smime import <manifest.csv> [--dry-run] [--default]\n  manifest CSV columns: email,cert_path,key_path[,label]",
            8: "DB_ENCRYPTION_KEY is required to encrypt imported private keys (set it to the SAME value the gateway uses, or pass --dry-run to validate only)",
        }[invalid]
    )
