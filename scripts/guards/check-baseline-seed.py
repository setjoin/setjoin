#!/usr/bin/env python3
"""Check upgrade and mailbox lifecycle contracts in the frozen baseline."""

import argparse
from pathlib import Path

from sql_schema import clauses, ident, literal, statements

RETIRED_TOGGLES = {
    "feature.transactional_upgrades_catalog",
    "feature.transactional_upgrades_execution",
    "feature.client_recovery_receipts",
    "feature.client_recovery_cache",
    "feature.client_recovery_ingest",
}
MAILBOX_TOGGLE = "feature.mailbox_lifecycle_retention"


def feature_toggle_rows(sql):
    toggles = {}
    for words, line in statements(sql):
        if words[:5] != ["insert", "into", "public", ".", "feature_toggles"]:
            continue
        try:
            columns_end = words.index(")", 5)
            if words[5] != "(" or words[columns_end + 1 : columns_end + 3] != [
                "values",
                "(",
            ]:
                raise ValueError("expected a column INSERT")
            columns = [ident(column) for column in words[6:columns_end:2]]
            values = list(clauses(words[columns_end + 3 : -1]))
            if words[-1] != ")" or len(columns) != len(values):
                raise ValueError("expected one seed row with all named values")
            # The explicit length check above also works on Python 3.8 and 3.9.
            row = dict(zip(columns, values))
            (key,) = row["key"]
            (enabled,) = row["enabled"]
            key = literal(key)
            if enabled not in ("true", "false") or key in toggles:
                raise ValueError(f"invalid or duplicate seed for {key}")
            toggles[key] = enabled == "true"
        except (IndexError, KeyError, ValueError) as exc:
            raise ValueError(f"feature toggle seed on line {line}: {exc}") from exc
    if not toggles:
        raise ValueError("missing feature toggle seeds")
    return toggles


def check_mailbox_trigger(sql):
    for words, _ in statements(sql):
        if words[:3] == ["create", "or", "replace"]:
            words = ["create", *words[3:]]
        if words[:5] != [
            "create",
            "function",
            "public",
            ".",
            "mailbox_lifecycle_mailbox_delete_guard",
        ]:
            continue
        for index, body in enumerate(words):
            if not index or words[index - 1] != "as" or not body.startswith(("$", "'")):
                continue
            if any(
                (stmt[:1] == ["if"] or stmt[:2] == ["begin", "if"])
                and "'retained'" in stmt
                and f"'{MAILBOX_TOGGLE}'" in stmt
                and "raise" in stmt
                and "'retained mailbox requires approved purge'" in stmt
                and "'BZ313'" in stmt
                for stmt, _ in statements(literal(body))
            ):
                return
    raise ValueError(
        "missing retained-mailbox refusal (BZ313) in the mailbox delete trigger"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("contract", choices=("mailbox", "upgrade"))
    args = parser.parse_args()
    try:
        sql = args.baseline.read_text(encoding="utf-8")
        toggles = feature_toggle_rows(sql)
        if args.contract == "upgrade":
            if retired := RETIRED_TOGGLES & toggles.keys():
                raise ValueError(
                    f"retired feature toggle seeded: {', '.join(sorted(retired))}"
                )
        else:
            if toggles.get(MAILBOX_TOGGLE) is not False:
                raise ValueError(f"{MAILBOX_TOGGLE} must be seeded off")
            check_mailbox_trigger(sql)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"baseline {args.contract} contract: {exc}\n")


if __name__ == "__main__":
    main()
