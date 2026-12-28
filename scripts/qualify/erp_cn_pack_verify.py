#!/usr/bin/env python3
"""Verify offline ERP-29 (#1963) CN Enhanced Pack evidence under ARCH-049.

Use --input FILE for one UTF-8 JSON object (64 KiB max).
Use --self-test for synthetic checks.
Exit 0 means pass, 1 means rejected evidence or failed checks, 2 means misuse.

Capture defaultPack from the jurisdiction selector and casAccounts from the
CAS enterprise chart (Ministry of Finance application guidance). For each
PRC VAT Law Article 10 rate, reverse a CNY 100 net sale on account. Record
redStorno by percentage and account code as [debit, credit] strings in fen.
Omit the tax line at 0%. Record Golden Tax, shu-dian-piao and red-letter
information slots as reserved (STA Announcement 11 of 2024 for e-invoices).
See self_test for a complete example. This checks a chart sample and voucher
previews only. It neither posts vouchers nor connects to tax services.
"""

import json
import sys
import tempfile
from pathlib import Path

MAX_BYTES = 64 * 1024
CAPTURE_KEYS = {"defaultPack", "casAccounts", "redStorno", "slots"}
PACK_KEYS = {"code", "tier", "features", "vatRates", "referenceDate"}
VAT_RATES = (13, 9, 6, 0)
CAS_ACCOUNTS = {
    "accountsReceivable": "1122",
    "taxesPayable": "2221",
    "mainBusinessRevenue": "6001",
}
SLOTS = ("goldenTax", "shuDianPiao", "redLetterInfo")


def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Reject duplicate keys at every depth before a value can be overwritten."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def validate(data: object) -> str:
    """Return the first failed check in a stable order, or an empty string."""
    if not isinstance(data, dict) or data.keys() != CAPTURE_KEYS:
        return "schema"
    pack = data["defaultPack"]
    if not isinstance(pack, dict) or pack.keys() != PACK_KEYS:
        return "defaultPack"
    if pack["code"] != "CN" or pack["tier"] != "enhanced":
        return "defaultPack"
    features = pack["features"]
    if (
        not isinstance(features, list)
        or not all(isinstance(name, str) for name in features)
        or sorted(features) != ["cas", "eInvoiceSlot", "extensions", "redStorno"]
    ):
        return "features"
    if data["casAccounts"] != CAS_ACCOUNTS:
        return "casAccounts"
    rates = pack["vatRates"]
    if (
        pack["referenceDate"] != "2026-01-01"
        or not isinstance(rates, list)
        or any(not isinstance(r, int) or isinstance(r, bool) for r in rates)
        or sorted(rates, reverse=True) != list(VAT_RATES)
    ):
        return "vatRates"
    if data["slots"] != dict.fromkeys(SLOTS, "reserved"):
        return "slots"

    # Red-Storno negates each original column, unlike a credit-note swap.
    expected = {}
    for rate in VAT_RATES:
        tax = 100 * rate
        lines = {"1122": [str(-10_000 - tax), "0"], "6001": ["0", "-10000"]}
        if tax:
            lines["2221"] = ["0", str(-tax)]
        expected[str(rate)] = lines
    if data["redStorno"] != expected:
        return "redStorno"
    return ""


def verify(path: Path) -> tuple[int, str]:
    """Read one bounded capture without disclosing paths or supplied values."""
    try:
        if not path.is_file():
            return 1, "input"
        with path.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            return 1, "input"
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    except OSError:
        return 1, "input"
    except (ValueError, RecursionError):
        return 1, "json"
    failure = validate(data)
    return (1, failure) if failure else (0, "verified")


def self_test() -> None:
    """Check file parsing and exit codes against independent synthetic results."""
    features = ["cas", "redStorno", "eInvoiceSlot", "extensions"]
    rates = [13, 9, 6, 0]
    pack = {
        "code": "CN",
        "tier": "enhanced",
        "features": features,
        "vatRates": rates,
        "referenceDate": "2026-01-01",
    }
    accounts = {
        "accountsReceivable": "1122",
        "taxesPayable": "2221",
        "mainBusinessRevenue": "6001",
    }
    slots = {
        "goldenTax": "reserved",
        "shuDianPiao": "reserved",
        "redLetterInfo": "reserved",
    }
    reversals = {
        "13": {
            "1122": ["-11300", "0"],
            "6001": ["0", "-10000"],
            "2221": ["0", "-1300"],
        },
        "9": {"1122": ["-10900", "0"], "6001": ["0", "-10000"], "2221": ["0", "-900"]},
        "6": {"1122": ["-10600", "0"], "6001": ["0", "-10000"], "2221": ["0", "-600"]},
        "0": {"1122": ["-10000", "0"], "6001": ["0", "-10000"]},
    }
    clean = {
        "defaultPack": pack,
        "casAccounts": accounts,
        "slots": slots,
        "redStorno": reversals,
    }
    with tempfile.TemporaryDirectory(prefix="erp-cn-") as directory:
        path = Path(directory) / "capture.json"
        argv = ["--input", str(path)]

        def check(raw: bytes, reason: str = "verified") -> None:
            path.write_bytes(raw)
            expected = (0 if reason == "verified" else 1, reason)
            if run(argv) != expected:
                raise AssertionError(reason)

        def capture(**changes: object) -> bytes:
            return json.dumps({**clean, **changes}).encode("utf-8")

        if run(argv) != (1, "input"):
            raise AssertionError("missing input")
        check(capture())
        check(capture(defaultPack={**pack, "vatRates": [0, 6, 9, 13]}))
        check(b"{", "json")
        check(b"\xff", "json")
        check(b" " * (MAX_BYTES + 1), "input")
        check(b"[]", "schema")
        check(capture(extra=True), "schema")
        check(capture().replace(b'"CN"', b'"US", "code": "CN"'), "json")
        check(capture(defaultPack={**pack, "code": "US"}), "defaultPack")
        check(capture(defaultPack={**pack, "tier": "standard"}), "defaultPack")
        check(capture(defaultPack={**pack, "referenceDate": "2025-01-01"}), "vatRates")
        for missing in features:
            remaining = [name for name in features if name != missing]
            check(capture(defaultPack={**pack, "features": remaining}), "features")
        check(capture(casAccounts={**accounts, "taxesPayable": "1122"}), "casAccounts")
        for omitted in rates:
            reduced = [r for r in rates if r != omitted]
            check(capture(defaultPack={**pack, "vatRates": reduced}), "vatRates")
        for invalid in ([13, 9, 6, False], [*rates, 0], [*rates, 5], [13, 9, 5, 0]):
            check(capture(defaultPack={**pack, "vatRates": invalid}), "vatRates")
        for slot in slots:
            check(capture(slots={k: v for k, v in slots.items() if k != slot}), "slots")
            check(capture(slots={**slots, slot: "live"}), "slots")
        for rate in reversals:
            bad = {**reversals[rate], "2221": ["0", "-1"]}
            check(capture(redStorno={**reversals, rate: bad}), "redStorno")
        swapped = {"1122": ["0", "10000"], "6001": ["10000", "0"]}
        check(capture(redStorno={**reversals, "0": swapped}), "redStorno")


def run(argv: list[str]) -> tuple[int, str]:
    """Return the CLI exit status and a safe, deterministic reason."""
    if argv == ["--self-test"]:
        try:
            self_test()
        except AssertionError as exc:
            return 1, f"self-test failed ({exc})"
        except OSError:
            return 1, "self-test I/O failed"
        return 0, "self-test passed"
    if len(argv) == 2 and argv[0] == "--input" and not argv[1].startswith("-"):
        return verify(Path(argv[1]))
    usage = "use --input FILE or --self-test"
    if argv in (["--help"], ["-h"]):
        return 0, __doc__ or usage
    return 2, usage


if __name__ == "__main__":
    code, reason = run(sys.argv[1:])
    print(json.dumps({"ok": code == 0, "reason": reason}, sort_keys=True))
    sys.exit(code)
