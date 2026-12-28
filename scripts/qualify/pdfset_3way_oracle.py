#!/usr/bin/env python3
"""Replay trusted offline PdfSet captures for #1534, without running adapters.

Run with --manifest FILE --manifest-sha256 PIN --captures DIR or --self-test.
Use the independently pinned P01 manifest and raw adapter files described in
pdfset_oracle_runner.py. Retain one immutable capture per engine under
DIR/<category>/<fixture_sha256>/<engine>/, using pdfcraft, pdf24, stirling-pdf
and acrobat-pro. The collector owns provenance and capture-time verification.

Every category must occur and every manifest row must pass. Require matching
page dimensions, exact RGBA pixels and extracted text against all three
references. Require zero faux redactions for every capture. TrueRedaction
also checks decoded object streams. Both envelope probes require encryption
and the complete original signed bytes after unwrapping on all four engines.

Exit 0 for approval, 1 for failure, 2 for pending evidence or usage errors.
The synthetic self-test exits 0 on success and never grants approval.
"""

import argparse
import json
import sys
import time
from pathlib import Path

if __package__:
    from . import pdfset_oracle_runner as runner
else:
    # Isolated Python (-I) omits the script directory from the search path.
    _QUALIFY_DIR = str(Path(__file__).resolve().parent)
    if _QUALIFY_DIR not in sys.path:
        sys.path.insert(0, _QUALIFY_DIR)
    import pdfset_oracle_runner as runner


def capture(root, case, original, engine, now):
    """Read the same raw artifacts as the live runner, ignoring supplied verdicts."""
    entry = {"engine": engine, "status": "Pending"}
    observation = None
    try:
        directory = root
        for part in (case["category"], case["sha256"], engine):
            directory /= part
            runner.require(not directory.is_symlink(), "unsafe capture directory")
        runner.require(directory.resolve().is_relative_to(root), "outside captures")
        observation = runner.observe(directory, case, original, entry, 1, now)
        if case["category"] in runner.ENVELOPES:
            runner.require(entry["encrypted"] is True, "unencrypted envelope")
            runner.require(entry["signed_bytes_preserved"] is True, "changed payload")
        if entry["zero_faux_redactions"] is True and entry["faux_redaction_count"] == 0:
            entry["status"] = "Pass"
    except (runner.Incomplete, KeyError):
        pass
    except (OSError, ValueError, RuntimeError):
        entry["status"] = "Fail"

    # A known leak or damaged envelope outranks other missing evidence.
    if entry.get("encrypted") is False or entry.get("signed_bytes_preserved") is False:
        entry["status"] = "Fail"
    if entry.get("zero_faux_redactions") is False:
        entry["status"] = (
            "FailCriticalFauxRedaction" if engine == "pdfcraft" else "Fail"
        )
    # A collector's version label may contain private information.
    if "oracle_version" in entry:
        entry["version_sha256"] = runner.sha256(entry.pop("oracle_version").encode())
    return entry, observation


def grade(root, case, original, now):
    candidate, output = capture(root, case, original, "pdfcraft", now)
    entries = [candidate]
    for engine in runner.ENGINES[1:]:
        entry, reference = capture(root, case, original, engine, now)
        entries.append(entry)
        if output is None or reference is None:
            continue
        checks = runner.compare(case, output, reference, 0)
        entry.update(checks)
        if (
            not checks["page_count_match"]
            or checks["text_layer_diff"]
            or not checks["pixels_within_tolerance"]
            or not checks.get("category_match", True)
        ):
            entry["status"] = "Fail"
    return {
        "category": case["category"],
        "fixture_sha256": case["sha256"],
        "entries": entries,
        "status": runner.worst(entries),
    }


def qualify(manifest, pin, captures):
    result = {"oracle_approved": False, "status": "Fail"}
    try:
        manifest = manifest.parent.resolve() / manifest.name
        cases = runner.verify(manifest, pin)
        root = captures.resolve()
        now = int(time.time())
        rows = []
        seen = set()
        score = dict.fromkeys(runner.COUNTERS.values(), 0)
        for case in cases:
            key = (case["category"], case["sha256"])
            runner.require(key not in seen, "duplicate capture identity")
            seen.add(key)
            original = runner.source(manifest.parent, case)
            row = grade(root, case, original, now)
            rows.append(row)
            score[runner.COUNTERS[row["status"]]] += 1
        runner.verify(manifest, pin)
    except (OSError, ValueError, KeyError, RuntimeError):
        result["reason"] = "invalid corpus or capture directory"
        return result

    missing = sorted(set(runner.CATEGORIES) - {row["category"] for row in rows})
    status = runner.worst(rows)
    if missing and status == "Pass":
        status = "Pending"
    result.update(
        corpus="P01",
        manifest_sha256=pin,
        fixtures=rows,
        scorecard=score,
        missing_categories=missing,
        status=status,
    )
    result["oracle_approved"] = (
        status == "Pass" and not missing and score["pass"] == len(cases) > 0
    )
    return result


def self_test():
    from tempfile import TemporaryDirectory
    from unittest import TestCase

    check = TestCase()
    with TemporaryDirectory(prefix="pdfset-3way-") as temp:
        root = Path(temp)
        manifest = root / "manifest.json"
        original = b"%PDF-signed\r\n"
        digest = runner.sha256(original)
        (root / "case.pdf").write_bytes(original)
        cases = []

        def freeze():
            raw = json.dumps({"corpus": "P01", "fixtures": cases}).encode()
            manifest.write_bytes(raw)
            return runner.sha256(raw)

        def directory(category, engine):
            return root / category / digest / engine

        for category in runner.CATEGORIES:
            case = {"category": category, "path": "case.pdf", "sha256": digest}
            if category == "TrueRedaction":
                case["tokens"] = ["target"]
            cases.append(case)
            for engine in runner.ENGINES:
                folder = directory(category, engine)
                folder.mkdir(parents=True)
                obs = {
                    "engine": engine,
                    "oracle_version": "synthetic-1",
                    "fixture_sha256": digest,
                    "executed_at_unix": int(time.time()),
                    "page_count": 1,
                    "pages": [[1, 1]],
                    "extracted_text": "visible",
                    "faux_redaction_count": 0,
                    "geometry": [[1000, 1000, 0]],
                    "annotations": ["note"],
                    "form_fields": [["name", "value"]],
                    "encrypted": True,
                }
                (folder / "observation.json").write_bytes(json.dumps(obs).encode())
                (folder / "pixels.rgba").write_bytes(bytes(4))
                (folder / "objects.bin").write_bytes(b"")
                (folder / "inner.pdf").write_bytes(original)

        def expect(status):
            report = qualify(manifest, pin, root)
            check.assertEqual(report["status"], status)
            check.assertIs(report["oracle_approved"], status == "Pass")
            for private in ("target", "visible", "synthetic-1", "case.pdf"):
                check.assertNotIn(private, json.dumps(report))

        def probe(path, replacement, status="Fail"):
            before = path.read_bytes()
            if replacement is None:
                path.unlink()
            else:
                path.write_bytes(replacement)
            expect(status)
            path.write_bytes(before)

        def change(folder, status="Fail", **updates):
            path = folder / "observation.json"
            obs = json.loads(path.read_bytes())
            obs.update(updates)
            probe(path, json.dumps(obs).encode(), status)

        pin = freeze()
        expect("Pass")
        probe(root / "case.pdf", original + b"x")
        probe(manifest, manifest.read_bytes() + b" ")
        last = cases.pop()
        pin = freeze()
        expect("Pending")
        cases.append(last)
        pin = freeze()
        folder = directory("TrueRedaction", "pdfcraft")
        change(folder, "Pending", faux_redaction_count=None)
        change(folder, engine="pdf24")
        probe(folder / "observation.json", b'{"engine": "pdfcraft", "engine": null}')
        change(directory("PageGeometry", "pdf24"), geometry=[[1000, 1000, 90]])
        change(directory("FormFields", "stirling-pdf"), form_fields=[])
        change(directory("AnnotationRoundTrip", "acrobat-pro"), annotations=[])
        for engine in runner.ENGINES:
            folder = directory("TextExtraction", engine)
            probe(folder / "observation.json", None, "Pending")
            probe(folder / "pixels.rgba", b"\0\0\0\1")
            change(folder, extracted_text="changed")
            change(folder, faux_redaction_count=False)
            change(folder, fixture_sha256="0" * 64)
            for category in runner.ENVELOPES:
                folder = directory(category, engine)
                change(folder, encrypted=False)
                change(folder, encrypted=1)
                probe(folder / "inner.pdf", original[:-1] + b" ")
                probe(folder / "inner.pdf", None, "Pending")
            folder = directory("TrueRedaction", engine)
            leak = "FailCriticalFauxRedaction" if engine == "pdfcraft" else "Fail"
            change(folder, leak, faux_redaction_count=1)
            change(folder, leak, extracted_text="target")
            probe(folder / "objects.bin", b"\xfftarget", leak)
            probe(folder / "objects.bin", None, "Pending")
        directory("TrueRedaction", "pdf24").joinpath("observation.json").unlink()
        folder = directory("TrueRedaction", "pdfcraft")
        change(folder, "FailCriticalFauxRedaction", extracted_text="target")


def main(argv):
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--manifest", type=runner.local_path)
    parser.add_argument("--manifest-sha256")
    parser.add_argument("--captures", type=runner.local_path)
    args = parser.parse_args(argv)
    if args.self_test:
        if len(argv) != 1:
            parser.error("--self-test must be used alone")
        self_test()
        print(json.dumps({"self_test": "PASS", "oracle_approved": False}))
        return 0
    if not (args.manifest and args.manifest_sha256 and args.captures):
        result = {"status": "Pending", "oracle_approved": False}
    else:
        result = qualify(args.manifest, args.manifest_sha256, args.captures)
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    if result["oracle_approved"]:
        return 0
    return 2 if result["status"] == "Pending" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
