"""Operator command contracts. Compare the catalog, not a particular migration."""

import re
from pathlib import Path

from cli_contract import compact, flag
from direct_result import Report, failure

HERE = Path(__file__).resolve().parent
CATALOG = sorted(
    (int(p.name[1:].split("__", 1)[0]), p.name)
    for p in (HERE.parents[3] / "sql/dbschema").glob("V*__*.sql")
)
SCHEMA_LATEST = CATALOG[-1][0]


def pending_steps(case):
    """Use the assigned predecessor, independent of the CLI's reported ledger."""
    if case.get("schema") != "behind":
        return []
    start = case["schema_from"]
    assert 1 <= start < SCHEMA_LATEST
    assert [v for v, _ in CATALOG] == list(range(1, SCHEMA_LATEST + 1))
    return CATALOG[start:]


def schema(case, stderr):
    name = case["name"]
    target = SCHEMA_LATEST
    migrations = [filename for _, filename in pending_steps(case)]
    if name in {"schema-current", "schema-owner-precedence", "schema-behind"}:
        behind = name == "schema-behind"
        status = {
            "current": case["schema_from"] if behind else target,
            "expected": target,
            "pending": migrations,
            "up_to_date": not behind,
        }
        return Report(int(behind), compact(status) + "\n")
    if name == "schema-current-human":
        # The disposable connection has elevated privileges. An advisory is
        # mandatory, even when the migration ledger itself is current.
        assert re.fullmatch(
            r"ERROR: native-RLS preflight reported [1-9]\d* failure\(s\) \(server will refuse to start\) — run 'mailctl schema preflight' for details\n",
            stderr,
        )
        return Report(
            0,
            f"database schema version: current={target} expected={target}\nup to date\n",
            stderr,
        )
    if name == "schema-apply-current":
        return Report(out=f"database schema is up to date (version {target})\n")
    if name == "schema-unknown":
        return failure(
            "unknown schema action: bogus. Try: check, apply, preflight, provision-roles"
        )
    if name == "schema-missing-baseline":
        return failure(
            "database has no baseline (schema version 0) — load it first:\n"
            "  prod: deploy/scripts/install.sh\n"
            "  dev:  bash scripts/load-test-schema.sh\n"
            "then re-run 'mailctl schema apply' for the forward migrations"
        )
    start = case["schema_from"]
    pending = f"pending (current={start} → target={target}): {', '.join(migrations)}\n"
    if name == "schema-cancel":
        return failure(
            "aborted",
            out=pending,
            prefix=f"apply {len(migrations)} database schema migration(s) — are you sure? (type 'yes' to confirm): ",
        )
    if name == "schema-rollback":
        return failure(
            f"{migrations[0]} failed (rolled back, schema unchanged): ERROR: fixture migration failure (SQLSTATE P0001)",
            out=pending,
        )
    assert name in {"schema-apply", "schema-yes"}
    return Report(
        out=pending
        + "".join(f"  applied {step}\n" for step in migrations)
        + f"database schema is now at version {target}\n"
    )


SOURCE = "scim:gofree-mctl3"


def token(name, policy, expires):
    return {
        "name": name,
        "source": SOURCE,
        "policy": policy,
        "created_by": "mailctl",
        "expires": expires,
        "hash_format": "$2a$10$",
    }


def listing(case, tokens):
    def line(*cols):
        return " ".join(
            str(v).ljust(width)
            for v, width in zip(cols, (4, 24, 24, 20, 20, 20, 12, 6, 0), strict=True)
        )

    lines = [
        line(
            "ID",
            "NAME",
            "SOURCE",
            "CREATED",
            "LAST USED",
            "EXPIRES",
            "STATUS",
            "POLICY",
            "HASH",
        ),
        " ".join("─" * n for n in (4, 23, 23, 20, 20, 20, 12, 6, 8)),
    ]
    seeded = []
    if case.get("token_seed"):
        for i in range(1, 6):
            name = "a-very-long-token-name-for-truncate" if i == 1 else f"token-{i}"
            policy = "soft" if i % 2 else "hard"
            seeded.append(token(name, policy, i in {3, 4}))
            displayed = name[:22] + "…" if i == 1 else name
            used = "2020-02-03T04:05:06Z" if i == 2 else "-"
            expires = {3: "2000-01-01T00:00:00Z", 4: "2100-01-01T00:00:00Z"}.get(
                i, "never"
            )
            status = {3: "expired", 5: "revoked"}.get(
                i, case.get("source_state", "active")
            )
            lines.append(
                line(
                    9900000 + i,
                    displayed,
                    SOURCE,
                    "2020-01-02T03:04:05Z",
                    used,
                    expires,
                    status,
                    policy,
                    "$2a$10$a...",
                )
            )
    assert tokens == seeded
    lines.append(
        f"\n{len(seeded)} token(s)" if seeded else "(no SCIM tokens configured)"
    )
    return Report(out="\n".join(lines) + "\n")


def scim(case, tokens):
    name = case["name"]
    if case["args"][1] == "list-tokens":
        return listing(case, tokens)
    if name in {"scim-create", "scim-expiry"}:
        label = flag(case["args"], "name")
        policy = flag(case["args"], "deletion-policy", "soft")
        assert tokens == [token(label, policy, "expiry" in case)], (
            "stored token policy, source, hash format and expiry"
        )
        expires = "{EXPIRY}" if "expiry" in case else "never"
        fields = [
            ("Name:", label),
            ("Source:", SOURCE),
            ("Deletion policy:", policy),
            ("Expires:", expires),
        ]
        details = "".join(f"  {key:<17}{v}\n" for key, v in fields)
        return Report(
            out="SCIM token created successfully.\n\n"
            + details
            + "\n  Token (save now — cannot be recovered):\n  {TOKEN}\n\n"
            "  Authorization header:\n  Authorization: Bearer {TOKEN}\n\n"
            "Copy this header into your IdP provisioning configuration:\n"
            "  - Entra ID: Enterprise Applications → Provisioning → Admin Credentials\n"
            "  - Okta: Applications → Provisioning → API Integration\n"
        )
    assert tokens == []
    if name in {"scim-missing-source", "scim-paused-source"}:
        return failure(
            "token creation failed: ERROR: SCIM token requires an active SCIM identity source (SQLSTATE BZ228)"
        )
    errors = (
        "--name is required",
        "--name must be trimmed and at most 128 bytes",
        "--source is required",
        "--source must be a trimmed identity source key of at most 64 bytes",
        "--expiry must not be negative",
        'invalid value "wat" for flag -expiry: parse error',
        "flag provided but not defined: -unknown",
        "flag: help requested",
        "unexpected positional arguments",
        "--deletion-policy must be 'soft' or 'hard'",
    )
    return failure(errors[int(name.removeprefix("scim-invalid-"))])


def verify(case, got):
    name = case["name"]
    effects = got["database_effects"].copy()
    applied = name in {"schema-apply", "schema-yes"}
    added = [version for version, _ in pending_steps(case)] if applied else []
    if effects.pop("schema_added") != added:
        raise AssertionError("migration count or version")
    if effects.pop("schema_removed") != []:
        raise AssertionError("lost migration")
    if "files" in case and not effects.pop("host_unchanged"):
        raise AssertionError("input files or modes changed")
    command = case["args"][0]
    tables = (
        effects.pop("tables")
        if command not in {"schema", "scim"} or case.get("snapshot")
        else {}
    )
    if command not in {"bootstrap-admin", "smime"}:
        assert not tables, f"unexpected writes to {sorted(tables)}"
    if command == "schema":
        expected = schema(case, got["stderr"])
    elif command == "scim":
        expected = scim(case, effects.pop("tokens"))
    elif command == "bootstrap-admin":
        from bootstrap_checks import bootstrap

        expected = bootstrap(case, tables, effects)
    elif command == "smime":
        from smime_checks import smime

        expected = smime(case, tables)
    elif command == "push":
        from push_checks import push

        requests = effects.pop("outbound") if case.get("service") else []
        expected = push(case, requests)
    elif command == "sources":
        from sources_checks import sources

        expected = sources(case)
    else:
        raise AssertionError(command)
    assert not effects, f"unexamined observations {sorted(effects)}"
    assert got["exit"] == expected.code, f"expected {expected.code}, got {got['exit']}"
    assert got["stdout"] == expected.out, "stdout"
    assert got["stderr"] == expected.err, "stderr"
