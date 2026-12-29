#!/usr/bin/env python3
"""Offline PdfSet qualification (#1534), matching office/src/pdf_oracle_harness.rs.

Run with --manifest FILE --manifest-sha256 PIN and one trusted local adapter
path per engine. Obtain PIN independently from the frozen P01 corpus owner.
The UTF-8 manifest is relative to its directory, for example

  {"corpus":"P01","fixtures":[{"path":"case.pdf","sha256":"<lowercase hex>",
    "category":"TrueRedaction","tokens":["private"]}]}

Adapters are executables or isolated Python scripts, invoked as
ADAPTER --engine NAME --category CATEGORY --input input.pdf in a fresh cwd.
Use offline adapters on a network-isolated host with a scratch quota. This
runner bounds execution time and reads, it does not sandbox third-party code.
For TrueRedaction, tokens.json contains the nonempty UTF-8 target strings.
Exit 77 for an unavailable tool. On success write observation.json, e.g.

  {"engine":"pdfcraft","oracle_version":"1.2.3","executed_at_unix":1800000000,
   "fixture_sha256":"<observed input digest>","page_count":1,
   "pages":[[612,792]],"extracted_text":"public","faux_redaction_count":0}

Report the actual engine version and capture time in Unix seconds within
the adapter invocation, allowing 60 seconds of clock skew. Write pixels.rgba as
packed RGBA8 pages in order at 72 DPI, dimensions [width,height] in pixels.
TextExtraction needs only these common observations. Other categories require
  TrueRedaction: objects.bin (decoded object streams, even when empty).
  SignedBytePreservation / EncryptionEnvelope: encrypted boolean and
    inner.pdf (actual plaintext recovered after opening the outer envelope).
  PageGeometry: geometry array of [width_millipoints,height_millipoints,rotation]
    per page. Optional manifest tolerance_millipoints defaults to zero.
  FormFields: form_fields array of canonical [name,value] string pairs.
  AnnotationRoundTrip: annotations array of strings in reopened page order.

Each invocation has 5 seconds. Limit the corpus to 64 cases and 256 MiB,
each PDF and binary capture to 64 MiB and each JSON file to 1 MiB. Pixel
tolerance is per page, 0 (default) to 1000 parts per million inclusive.
Only normalized evidence goes to stdout. Exit 0 for Pass, 2 for Pending
(Stage A Incomplete), 1 for failure. Run --self-test alone without any PDF tools.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import time


ENGINES = ("pdfcraft", "pdf24", "stirling-pdf", "acrobat-pro")
ENVELOPES = ("SignedBytePreservation", "EncryptionEnvelope")
CATEGORIES = (
    "TextExtraction",
    "TrueRedaction",
    "PageGeometry",
    "FormFields",
    "AnnotationRoundTrip",
    *ENVELOPES,
)
COUNTERS = {
    "Pass": "pass",
    "Pending": "incomplete",
    "Fail": "fail",
    "FailCriticalFauxRedaction": "critical_fail",
}
MIB = 1024 * 1024
MAX_BYTES = 64 * MIB
TIMEOUT = 5


class InvalidEvidence(ValueError):
    """Safe diagnostic containing no captured content."""


class Incomplete(Exception):
    """An observation required by Stage A was unavailable."""


def require(condition, reason):
    if not condition:
        raise InvalidEvidence(reason)


def uint(value, limit, minimum=0):
    return type(value) is int and minimum <= value <= limit


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def read(path, limit=MAX_BYTES):
    require(not path.is_symlink() and path.is_file(), "missing or unsafe file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    # Avoid blocking on a FIFO swapped in after the path check.
    fd = os.open(path, flags | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode), "missing or unsafe file")
        require(st.st_size <= limit, "file size limit")
        data = stream.read(limit + 1)
    require(len(data) <= limit, "file size limit")
    return data


def unique_object(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate JSON key")
    return result


def parse(data):
    result = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object)
    require(isinstance(result, dict), "expected JSON object")
    return result


def source(root, case):
    path = root / case["path"]
    require(path.resolve().is_relative_to(root), "fixture outside corpus")
    data = read(path)
    require(data and sha256(data) == case["sha256"], "fixture digest mismatch")
    return data


def verify(manifest, pin):
    root = manifest.parent.resolve()
    raw = read(manifest, MIB)
    require(sha256(raw) == pin, "manifest digest mismatch")
    corpus = parse(raw)
    cases = corpus.get("fixtures")
    require(corpus.get("corpus") == "P01", "expected P01")
    require(isinstance(cases, list) and 1 <= len(cases) <= 64, "fixture count")
    seen = set()
    total = 0
    for case in cases:
        require(isinstance(case, dict), "invalid fixture")
        name = case.get("path")
        require(
            isinstance(name, str)
            and 1 <= len(name) <= 244
            and name.isprintable()
            and name.lower().endswith(".pdf")
            and ":" not in name
            and "\\" not in name
            and not set(name.split("/")) & {"", ".", ".."},
            "invalid fixture path",
        )
        category = case.get("category")
        require(category in CATEGORIES, "unknown category")
        key = (name, category)
        require(key not in seen, "duplicate fixture")
        seen.add(key)
        require(uint(case.get("tolerance_millipoints", 0), 2**32 - 1), "tolerance")
        if category == "TrueRedaction":
            tokens = case.get("tokens")
            require(
                isinstance(tokens, list)
                and 1 <= len(tokens) <= 32
                and all(
                    isinstance(t, str) and 1 <= len(t.encode()) <= 256 for t in tokens
                ),
                "invalid redaction targets",
            )
        total += len(source(root, case))
        require(total <= 256 * MIB, "corpus size limit")
    return cases


def launch(adapter, engine, category, work):
    adapter = adapter.resolve()
    command = [str(adapter)]
    if adapter.suffix.lower() == ".py":
        command = [sys.executable, "-I", "-S", "-B", str(adapter)]
    elif os.name == "nt":
        require(adapter.suffix.lower() == ".exe", "expected native executable")
    argv = [
        *command,
        "--engine",
        engine,
        "--category",
        category,
        "--input",
        "input.pdf",
    ]
    return subprocess.run(
        argv,
        shell=False,
        timeout=TIMEOUT,
        cwd=work,
        env={k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR") if k in os.environ},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    ).returncode


def dimensions(pages, count, geometry=False):
    require(isinstance(pages, list) and len(pages) == count, "page list")
    limit = 2**32 - 1 if geometry else 4096
    for page in pages:
        require(
            isinstance(page, list)
            and len(page) == (3 if geometry else 2)
            and all(uint(n, limit, 1) for n in page[:2]),
            "page dimensions",
        )
        if geometry:
            require(type(page[2]) is int and page[2] in (0, 90, 180, 270), "rotation")


def read_observation(path, limit=MAX_BYTES):
    if not path.is_symlink() and not path.exists():
        raise Incomplete
    return read(path, limit)


def audit_capture(work, case, entry, started, finished):
    targets = case["tokens"] if case["category"] == "TrueRedaction" else []
    tokens = [t.encode() for t in targets]
    objects = work / "objects.bin"
    streams_available = not tokens or objects.is_symlink() or objects.exists()
    # A leak in either channel is conclusive even without the other channel.
    if tokens and streams_available:
        decoded = read(objects)
        if any(t in decoded for t in tokens):
            entry["zero_faux_redactions"] = False
    obs = parse(read_observation(work / "observation.json", MIB))
    text = obs.get("extracted_text")
    audit = obs.get("faux_redaction_count")
    if uint(audit, 2**64 - 1):
        entry["faux_redaction_count"] = audit
        if audit:
            entry["zero_faux_redactions"] = False
    if isinstance(text, str):
        encoded = text.encode()
        entry["text_sha256"] = sha256(encoded)
        if any(t in encoded for t in tokens):
            entry["zero_faux_redactions"] = False

    require(obs.get("engine") == entry["engine"], "engine mismatch")
    version = obs["oracle_version"]
    require(
        isinstance(version, str)
        and version.isprintable()
        and 0 < len(version) <= 160
        and any(c.isdigit() for c in version),
        "invalid engine version",
    )
    entry["oracle_version"] = version
    require(obs["fixture_sha256"] == case["sha256"], "input digest mismatch")
    entry["fixture_sha256"] = case["sha256"]
    executed = obs["executed_at_unix"]
    require(
        uint(executed, 2**64 - 1, 1) and started - 60 <= executed <= finished + 60,
        "invalid timestamp",
    )
    entry["executed_at_unix"] = executed
    if not streams_available:
        raise Incomplete
    return obs


def observe(work, case, original, entry, started, finished):
    category = case["category"]
    obs = audit_capture(work, case, entry, started, finished)
    if category in ENVELOPES and "encrypted" in obs:
        entry["encrypted"] = obs["encrypted"] is True
    if obs.get("extracted_text") is None or obs.get("faux_redaction_count") is None:
        raise Incomplete
    require(uint(obs["faux_redaction_count"], 2**64 - 1), "invalid audit")
    require(isinstance(obs["extracted_text"], str), "invalid text")
    entry.setdefault("zero_faux_redactions", True)

    count = obs["page_count"]
    require(uint(count, 4096, 1), "invalid page count")
    entry["page_count"] = count
    dimensions(obs["pages"], count)
    if category in ENVELOPES:
        inner = read_observation(work / "inner.pdf")
        digest = sha256(inner)
        entry["inner_sha256"] = digest
        entry["signed_bytes_preserved"] = digest == case["sha256"] and inner == original
        if "encrypted" not in obs:
            raise Incomplete
    elif category == "PageGeometry":
        dimensions(obs["geometry"], count, geometry=True)
    elif category == "FormFields":
        fields = obs["form_fields"]
        require(
            isinstance(fields, list)
            and all(
                isinstance(pair, list)
                and len(pair) == 2
                and all(isinstance(s, str) for s in pair)
                for pair in fields
            ),
            "form fields",
        )
    elif category == "AnnotationRoundTrip":
        records = obs["annotations"]
        require(
            isinstance(records, list) and all(isinstance(s, str) for s in records),
            "annotations",
        )
    pixels = read_observation(work / "pixels.rgba")
    require(len(pixels) == 4 * sum(w * h for w, h in obs["pages"]), "raster size")
    obs["pixels"] = pixels
    return obs


def capture(adapter, case, original, entry):
    if adapter is None or not adapter.is_file():
        return None
    entry.update(availability="available", status="Fail")
    try:
        with TemporaryDirectory(prefix="pdfset-") as directory:
            work = Path(directory)
            pdf = work / "input.pdf"
            pdf.write_bytes(original)
            if case["category"] == "TrueRedaction":
                (work / "tokens.json").write_bytes(json.dumps(case["tokens"]).encode())
            started = int(time.time())
            code = launch(adapter, entry["engine"], case["category"], work)
            finished = int(time.time())
            require(sha256(read(pdf)) == case["sha256"], "staged input changed")
            if code == 77:
                entry.update(availability="missing", status="Pending")
                return None
            require(code == 0, "adapter failed")
            result = observe(work, case, original, entry, started, finished)
        entry["status"] = "Pass"
        return result
    except (Incomplete, KeyError):
        entry.update(status="Pending", reason="incomplete observation")
    except subprocess.TimeoutExpired:
        entry["reason"] = "timeout"
    except InvalidEvidence as error:
        entry["reason"] = str(error)
    except (OSError, ValueError, RecursionError):
        entry["reason"] = "invalid capture"
    finally:
        if (
            entry.get("encrypted") is False
            or entry.get("signed_bytes_preserved") is False
        ):
            entry["status"] = "Fail"
        if entry.get("zero_faux_redactions") is False:
            entry["status"] = (
                "FailCriticalFauxRedaction" if entry["engine"] == "pdfcraft" else "Fail"
            )
    return None


def pixel_diff(a, b):
    """Worst page, rounded up so an over-limit fraction never passes."""
    if a["pages"] != b["pages"]:
        return None
    if a["pixels"] == b["pixels"]:
        return 0
    left = memoryview(a["pixels"]).cast("I")
    right = memoryview(b["pixels"]).cast("I")
    start = worst = 0
    for width, height in a["pages"]:
        size = width * height
        end = start + size
        x, y = left[start:end], right[start:end]
        if x != y:
            changed = sum(p != q for p, q in zip(x, y))
            worst = max(worst, (changed * 1_000_000 + size - 1) // size)
        start = end
    return worst


def compare(case, candidate, reference, tolerance):
    category = case["category"]
    ppm = pixel_diff(candidate, reference)
    checks = {
        "page_count_match": candidate["page_count"] == reference["page_count"],
        "text_layer_diff": candidate["extracted_text"] != reference["extracted_text"],
        "pixel_diff_ppm": ppm,
        "pixels_within_tolerance": ppm is not None and ppm <= tolerance,
    }
    if category == "PageGeometry":
        limit = case.get("tolerance_millipoints", 0)
        checks["category_match"] = checks["page_count_match"] and all(
            abs(w - x) <= limit and abs(h - y) <= limit and r == s
            for (w, h, r), (x, y, s) in zip(
                candidate["geometry"], reference["geometry"]
            )
        )
    elif category in ("FormFields", "AnnotationRoundTrip"):
        key = "form_fields" if category == "FormFields" else "annotations"
        checks["category_match"] = candidate[key] == reference[key]
    return checks


def worst(rows):
    return max((row["status"] for row in rows), key=tuple(COUNTERS).index)


def grade(case, original, adapters, tolerance):
    entries = []
    candidate = None
    for engine in ENGINES:
        entry = {
            "engine": engine,
            "availability": "missing",
            "oracle_version": None,
            "status": "Pending",
        }
        entries.append(entry)
        obs = capture(adapters.get(engine), case, original, entry)
        if engine == "pdfcraft":
            candidate = obs
        elif obs is not None and candidate is not None:
            checks = compare(case, candidate, obs, tolerance)
            entry.update(checks)
            if (
                not checks["page_count_match"]
                or checks["text_layer_diff"]
                or not checks["pixels_within_tolerance"]
                or not checks.get("category_match", True)
            ):
                entry["status"] = "Fail"
    status = worst(entries)
    return {
        "fixture_sha256": case["sha256"],
        "category": case["category"],
        "entries": entries,
        "status": status,
        "verdict": "Incomplete" if status == "Pending" else status,
    }


def qualify(manifest, pin, adapters, tolerance):
    require(uint(tolerance, 1000), "pixel tolerance outside 0..1000")
    manifest = manifest.parent.resolve() / manifest.name
    cases = verify(manifest, pin)
    rows = []
    score = dict.fromkeys(COUNTERS.values(), 0)
    try:
        for case in cases:
            original = source(manifest.parent, case)
            row = grade(case, original, adapters, tolerance)
            score[COUNTERS[row["status"]]] += 1
            rows.append(row)
    finally:
        verify(manifest, pin)
    return {
        "corpus": "P01",
        "manifest_sha256": pin,
        "pixel_tolerance_ppm": tolerance,
        "fixtures": rows,
        "scorecard": score,
        "status": worst(rows),
    }


def self_test():
    from unittest import TestCase
    from unittest.mock import patch

    check = TestCase()
    with patch.object(sys, "stderr"), check.assertRaises(SystemExit) as error:
        parse_args(["--self-test", "--pixel-tolerance-ppm", "0"])
    check.assertEqual(error.exception.code, 2)
    with TemporaryDirectory(prefix="pdfset-self-test-") as directory:
        root = Path(directory).resolve()
        manifest = root / "manifest.json"
        pdf = root / "fixture.pdf"
        original = b"%PDF-1.7\nprivate\n%%EOF"
        pdf.write_bytes(original)
        case = {
            "path": pdf.name,
            "sha256": sha256(original),
            "category": "TrueRedaction",
            "tokens": ["private"],
        }

        def freeze():
            raw = json.dumps({"corpus": "P01", "fixtures": [case]}).encode()
            manifest.write_bytes(raw)
            return sha256(raw)

        pin = freeze()
        manifest.write_bytes(manifest.read_bytes() + b" ")
        with check.assertRaisesRegex(ValueError, "manifest digest"):
            qualify(manifest, pin, {}, 0)
        pin = freeze()
        pdf.write_bytes(b"changed")
        with check.assertRaisesRegex(ValueError, "fixture digest"):
            qualify(manifest, pin, {}, 0)
        pdf.write_bytes(original)
        missing = qualify(manifest, pin, {"pdfcraft": root / "missing"}, 0)
        check.assertEqual(missing["status"], "Pending")
        check.assertEqual(missing["scorecard"]["incomplete"], 1)
        for entry in missing["fixtures"][0]["entries"]:
            check.assertEqual(entry["availability"], "missing")
            check.assertEqual(entry["status"], "Pending")

        # Exercise the real subprocess boundary with spaces and shell metacharacters.
        adapter = root / "probe & (literal) $value.py"
        probe = """
import hashlib, json, sys, time
from pathlib import Path
_, flag, engine, kind, category, option, filename = sys.argv
if (flag, kind, option, filename) != ("--engine", "--category", "--input", "input.pdf"):
    sys.exit(3)
data = Path(filename).read_bytes()
obs = dict(engine=engine, oracle_version="1.2.3", executed_at_unix=int(time.time()),
           fixture_sha256=hashlib.sha256(data).hexdigest(), page_count=1,
           pages=[[100, 10]], extracted_text="public", faux_redaction_count=0,
           geometry=[[100000, 10000, 0]], form_fields=[["name", "value"]],
           annotations=["first", "second"], encrypted=True)
Path("pixels.rgba").write_bytes(bytes(4000))
Path("objects.bin").write_bytes(b"")
Path("inner.pdf").write_bytes(data)
"""
        finish = '\nPath("observation.json").write_bytes(json.dumps(obs).encode())\n'

        def run(extra="", engines=ENGINES, tolerance=0):
            adapter.write_bytes((probe + extra + finish).encode())
            return qualify(manifest, pin, dict.fromkeys(engines, adapter), tolerance)

        with patch.object(subprocess, "run", wraps=subprocess.run) as calls:
            clean = run()
        check.assertEqual(calls.call_count, len(ENGINES))
        for call in calls.call_args_list:
            check.assertIsInstance(call.args[0], list)
            check.assertIn(str(adapter), call.args[0])
            check.assertIs(call.kwargs["shell"], False)
            check.assertEqual(call.kwargs["timeout"], TIMEOUT)
        check.assertEqual(clean["status"], "Pass")
        check.assertEqual(clean["scorecard"]["pass"], 1)
        check.assertNotIn("private", json.dumps(clean))
        previous = Path.cwd()
        try:
            os.chdir(root)
            relative = Path(manifest.name)
            check.assertEqual(verify(relative, pin), [case])
            adapters = dict.fromkeys(ENGINES, Path(adapter.name))
            check.assertEqual(qualify(relative, pin, adapters, 0)["status"], "Pass")
        finally:
            os.chdir(previous)

        def rejected(extra, reason):
            result = run(extra, ENGINES[:1])
            check.assertEqual(result["status"], "Fail")
            check.assertEqual(result["fixtures"][0]["entries"][0]["reason"], reason)

        rejected('obs["executed_at_unix"] = 1', "invalid timestamp")
        rejected('obs["executed_at_unix"] += 3600', "invalid timestamp")
        rejected('Path(filename).write_bytes(b"changed")', "staged input changed")
        is_link = Path.is_symlink
        for name in ("pixels.rgba", "objects.bin"):
            remove = f'Path("{name}").unlink()'
            if os.name == "nt":
                # Windows may require privileges to create a real symlink.
                with patch.object(
                    Path,
                    "is_symlink",
                    lambda p, target=name: p.name == target or is_link(p),
                ):
                    rejected(remove, "missing or unsafe file")
            else:
                rejected(
                    remove + f'\nPath("{name}").symlink_to("absent")',
                    "missing or unsafe file",
                )

        change = (
            'if engine == "acrobat-pro": '
            'Path("pixels.rgba").write_bytes(b"x" + bytes(3999))'
        )
        check.assertEqual(run(change, tolerance=1000)["status"], "Pass")
        check.assertEqual(run(change, tolerance=999)["status"], "Fail")
        with check.assertRaises(InvalidEvidence):
            run(tolerance=1001)
        unavailable = run('if engine == "pdf24": sys.exit(77)')
        check.assertEqual(unavailable["status"], "Pending")
        partial = run('Path("objects.bin").unlink()', ENGINES[:1])
        first = partial["fixtures"][0]["entries"][0]
        check.assertEqual(first["status"], "Pending")
        check.assertIsNone(first.get("zero_faux_redactions"))
        changed = run('if engine == "stirling-pdf": obs["extracted_text"] = "other"')
        check.assertEqual(changed["status"], "Fail")
        check.assertTrue(changed["fixtures"][0]["entries"][2]["text_layer_diff"])
        for leak in (
            'obs["faux_redaction_count"] = 1',
            'obs["extracted_text"] = "private"\nPath("objects.bin").unlink()',
            'Path("objects.bin").write_bytes(b"private")',
        ):
            failed = run(leak, ENGINES[:1])
            check.assertEqual(failed["status"], "FailCriticalFauxRedaction")
            check.assertEqual(failed["scorecard"]["critical_fail"], 1)
        leaked = run('Path("objects.bin").write_bytes(b"private")', ("pdf24",))
        check.assertEqual(leaked["status"], "Fail")
        check.assertEqual(leaked["scorecard"]["critical_fail"], 0)
        check.assertFalse(leaked["fixtures"][0]["entries"][1]["zero_faux_redactions"])

        del case["tokens"]
        case["category"] = "TextExtraction"
        pin = freeze()
        # A blank document still has an explicit text layer and packed RGBA pages.
        odd_pages = """
obs.update(page_count=3, pages=[[65, 65], [31, 33], [1, 1]], extracted_text="")
pixels = bytearray([255]) * (4 * (65 * 65 + 31 * 33 + 1))
if engine in ("pdf24", "stirling-pdf"):
    pixels[3] = 0
if engine == "pdf24":
    pixels[-8:-4] = bytes(4)
Path("pixels.rgba").write_bytes(pixels)
"""
        # One alpha change on page 1 is 237 ppm. All four channels changed in
        # the last pixel of page 2 still count once, so ceil(1,000,000 / 1023) = 978.
        for limit, status in ((978, "Pass"), (977, "Fail")):
            report = run(odd_pages, tolerance=limit)
            check.assertEqual(report["status"], status)
            entries = report["fixtures"][0]["entries"]
            check.assertEqual(
                [entry["pixel_diff_ppm"] for entry in entries[1:]], [978, 237, 0]
            )

        # Identical bytes with a transposed page are not an exact rendering.
        swapped = odd_pages + 'if engine == "acrobat-pro": obs["pages"][1] = [33, 31]'
        mismatch = run(swapped, tolerance=978)
        check.assertEqual(mismatch["status"], "Fail")
        check.assertIsNone(mismatch["fixtures"][0]["entries"][3]["pixel_diff_ppm"])

        for category, mismatch in (
            ("PageGeometry", 'obs["geometry"][0][2] = 90'),
            ("FormFields", 'obs["form_fields"][0][1] = "other"'),
            ("AnnotationRoundTrip", 'obs["annotations"].reverse()'),
        ):
            case["category"] = category
            pin = freeze()
            check.assertEqual(run()["status"], "Pass")
            changed = run(f'if engine == "pdf24": {mismatch}', ENGINES[:2])
            check.assertEqual(changed["status"], "Fail")
            check.assertFalse(changed["fixtures"][0]["entries"][1]["category_match"])

        case["category"] = "EncryptionEnvelope"
        pin = freeze()
        check.assertEqual(run()["status"], "Pass")
        for missing in (
            "",
            'Path("inner.pdf").unlink()',
            'del obs["pages"]',
            'del obs["faux_redaction_count"]',
        ):
            failed = run('obs["encrypted"] = False\n' + missing, ENGINES[:1])
            check.assertEqual(failed["status"], "Fail")
            check.assertIs(failed["fixtures"][0]["entries"][0]["encrypted"], False)
        unknown = run('del obs["encrypted"]', ENGINES[:1])
        check.assertEqual(unknown["fixtures"][0]["entries"][0]["status"], "Pending")

        case["category"] = "SignedBytePreservation"
        pin = freeze()
        check.assertEqual(run()["status"], "Pass")
        mutated = run('Path("inner.pdf").write_bytes(data + b"x")')
        check.assertEqual(mutated["status"], "Fail")
        first = mutated["fixtures"][0]["entries"][0]
        check.assertFalse(first["signed_bytes_preserved"])
        with check.assertRaisesRegex(ValueError, "manifest digest"):
            run(
                'Path(__file__).with_name("manifest.json").write_bytes(b"x")',
                ENGINES[:1],
            )
        pin = freeze()
        with check.assertRaisesRegex(ValueError, "fixture digest"):
            run(
                'Path(__file__).with_name("fixture.pdf").write_bytes(b"x")',
                ENGINES[:1],
            )


def local_path(value):
    if value.replace("\\", "/").startswith("//"):
        raise argparse.ArgumentTypeError("local paths only")
    return Path(value).absolute()


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--manifest", type=local_path)
    parser.add_argument("--manifest-sha256")
    parser.add_argument("--pixel-tolerance-ppm", type=int, default=0)
    for engine in ENGINES:
        parser.add_argument("--" + engine, type=local_path, metavar="ADAPTER")
    if "--self-test" in argv and len(argv) != 1:
        parser.error("--self-test must be used alone")
    args = parser.parse_args(argv)
    if not args.self_test and (not args.manifest or not args.manifest_sha256):
        parser.error("--manifest and --manifest-sha256 are required")
    return args


def main():
    args = parse_args(sys.argv[1:])
    if args.self_test:
        self_test()
        print("PdfSet-Oracle self-test: PASS")
        return 0
    adapters = {name: getattr(args, name.replace("-", "_")) for name in ENGINES}
    try:
        result = qualify(
            args.manifest, args.manifest_sha256, adapters, args.pixel_tolerance_ppm
        )
    except InvalidEvidence as error:
        result = {"status": "Fail", "reason": str(error)}
    except (ValueError, OSError, KeyError, RecursionError):
        result = {"status": "Fail", "reason": "invalid P01 corpus, digest or tolerance"}
    print(json.dumps(result, sort_keys=True, separators=(",", ":"), allow_nan=False))
    return {"Pass": 0, "Pending": 2}.get(result["status"], 1)


if __name__ == "__main__":
    sys.exit(main())
