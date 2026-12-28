#!/usr/bin/env python3
"""Verify offline PdfSet TrueRedaction captures for #1533 and #1534.

Run with --manifest FILE --manifest-sha256 PIN --captures DIR or --self-test.
Pin a P01 redaction manifest independently. Each fixture needs category
TrueRedaction, a relative PDF path, its sha256 and a nonempty tokens array.

Use the pdfset_oracle_runner.py observation.json, pixels.rgba and objects.bin
contract under DIR/TrueRedaction/<fixture_sha256>/<engine>/. The trusted
collector must check capture times, decode all object streams and freeze the
files together. An explicitly empty decoded channel is valid. For pdfcraft
also retain redacted.pdf and its server audit in observation.json with
copy_sha256, true_burn=true, audit_passed=true and recoverable_text_count=0.

Exit 0 for redaction parity or successful synthetic tests, 1 for failure and
2 for missing evidence or usage errors. This never grants full P01 approval.
"""

import argparse
import hashlib
import json
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, NoReturn

ENGINES = ("pdfcraft", "pdf24", "stirling-pdf", "acrobat-pro")
MIB = 1024 * 1024
CRITICAL = "FailCriticalFauxRedaction"
STATUS = ("Pass", "Pending", "Fail", CRITICAL)
HEX_STRING = rb"<([0-9a-fA-F\s\x00]++)>"
# ISO 32000-1 §7.2.2. Consume names before matching operators after '/'.
WS = rb"\x00\t\n\x0c\r "
DELIM = rb"()<>\[\]{}/%"
WHITESPACE = rb"[" + WS + rb"]"
REGULAR = rb"[^" + WS + DELIM + rb"]"
TOKEN_START = rb"(?<!" + REGULAR + rb")"
TOKEN_END = rb"(?=$|[" + WS + DELIM + rb"])"
COMMENT_OR_NAME = rb"%[^\r\n]*|/" + REGULAR + rb"*"
COMMENT_OR_IMAGE = COMMENT_OR_NAME + rb"|" + TOKEN_START + rb"BI" + TOKEN_END
STRING_START_RAW = re.compile(HEX_STRING + rb"|\(")
STRING_START_COMMENT = re.compile(STRING_START_RAW.pattern + b"|" + COMMENT_OR_IMAGE)
FLAT_START_RAW = re.compile(HEX_STRING + rb"|\((?=(?:\\.|[^()\\])*+\))", re.S)
FLAT_START_COMMENT = re.compile(FLAT_START_RAW.pattern + b"|" + COMMENT_OR_IMAGE, re.S)
INLINE_DICT_TOKEN = re.compile(
    rb"<<|>>|<[^>]*+>|\(|\[|\]|"
    + COMMENT_OR_NAME
    + rb"|(?P<id>ID"
    + WHITESPACE
    + rb")|"
    + REGULAR
    + rb"++"
)
INLINE_KEYS = {
    b"/Width": b"/W",
    b"/Height": b"/H",
    b"/BitsPerComponent": b"/BPC",
    b"/ColorSpace": b"/CS",
    b"/ImageMask": b"/IM",
    b"/Filter": b"/F",
}
INLINE_COMPONENTS = {
    b"/G": 1,
    b"/DeviceGray": 1,
    b"/CalGray": 1,
    b"/I": 1,
    b"/Indexed": 1,
    b"/Separation": 1,
    b"/RGB": 3,
    b"/DeviceRGB": 3,
    b"/CalRGB": 3,
    b"/Lab": 3,
    b"/CMYK": 4,
    b"/DeviceCMYK": 4,
}
INLINE_END = re.compile(rb"(?<=" + WHITESPACE + rb")EI" + TOKEN_END)
LITERAL_MARK = re.compile(rb"\\([0-7]{1,3}|\r\n?|.)|[()]", re.S)
Observation = tuple[list[list[int]], str, bytes]


def require(condition: bool) -> None:
    """Reject invalid evidence without echoing paths, targets or captured data."""
    if not condition:
        raise ValueError


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read(path: Path, limit: int = 64 * MIB) -> bytes:
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_size <= limit)
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit)
    return data


def read_if_present(path: Path) -> bytes | None:
    """Defer missing evidence until the other channels have been checked."""
    try:
        return read(path)
    except FileNotFoundError:
        return None


def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def reject_number(_value: str) -> NoReturn:
    raise ValueError


def parse(data: bytes) -> dict[str, Any]:
    value = json.loads(
        data.decode("utf-8"),
        object_pairs_hook=unique,
        parse_constant=reject_number,
        parse_float=reject_number,
    )
    if not isinstance(value, dict):
        raise ValueError
    return value


def integer(value: object, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


def unescape(code: bytes) -> bytes:
    if code in (b"\r", b"\n", b"\r\n"):
        return b""
    if code[:1] in b"01234567":
        return bytes([int(code, 8) % 256])
    escapes = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f"}
    return escapes.get(code, code)


def append_literal(data: bytes, pos: int, strings: bytearray | None) -> int | None:
    """Scan after '(', optionally decoding, and return None if unterminated."""
    depth = 1
    for mark in LITERAL_MARK.finditer(data, pos):
        if strings is not None:
            strings.extend(data[pos : mark.start()])
        pos = mark.end()
        if mark[1] is not None:
            if strings is not None:
                strings.extend(unescape(mark[1]))
            continue
        depth += 1 if mark[0] == b"(" else -1
        if depth == 0:
            return pos
        # Balanced parentheses inside the literal are part of its value.
        if strings is not None:
            strings.extend(mark[0])
    if strings is not None:
        strings.extend(data[pos:])
    return None


def skip_inline_image(data: bytes, pos: int) -> int | None:
    """Scan the dictionary after BI, then treat everything from ID to EI as raw."""
    fields: dict[bytes, bytes] = {}
    key = None
    depth = 0
    capture_cs_head = False
    while match := INLINE_DICT_TOKEN.search(data, pos):
        pos = match.end()
        token = match[0]
        if token.startswith(b"%"):
            continue
        if token == b"(":
            end = append_literal(data, pos, None)
            if end is None:
                return None
            pos = end
        # An array or nested dictionary is one value, never a source of keys.
        if token in (b"]", b">>"):
            if not depth:
                return None
            capture_cs_head = False
            depth -= 1
            continue
        if capture_cs_head:
            fields[b"/CS"] = token
            capture_cs_head = False
        elif not depth:
            if match["id"]:
                break
            if key is None:
                key = INLINE_KEYS.get(token, token)
            else:
                if key in INLINE_KEYS.values():
                    fields[key] = token
                    capture_cs_head = key == b"/CS" and token == b"["
                key = None
        if token in (b"[", b"<<"):
            depth += 1
    else:
        return None

    def positive(name: bytes) -> int:
        value = fields.get(name, b"").removeprefix(b"+")
        if not value.isdigit():
            return 0
        # Bound int conversion. Any 20-digit dimension already exceeds the input.
        return int(value.lstrip(b"0")[:20] or b"0")

    id_end = pos
    color_space = fields.get(b"/CS", b"")
    if b"/F" not in fields and key != b"/F":
        w, h = positive(b"/W"), positive(b"/H")
        if fields.get(b"/IM") == b"true":
            components = bpc = 1
        else:
            components = INLINE_COMPONENTS.get(color_space, 0)
            bpc = positive(b"/BPC")
            # ISO 32000-1 §8.6.6.3 limits Indexed samples to at most 8 bits.
            if color_space in (b"/I", b"/Indexed") and bpc not in (1, 2, 4, 8):
                components = 0
        if w and h and components and bpc in (1, 2, 4, 8, 16):
            # ISO 32000-1 §8.9.5. Each unfiltered row ends on a byte boundary.
            row_bytes = (w * components * bpc + 7) // 8
            min_payload = row_bytes * h
            if id_end + min_payload > len(data):
                return None
            pos = id_end + min_payload
    marker = INLINE_END.search(data, pos)
    return marker.end() if marker else None


def leaks_in_strings(
    data: bytes,
    targets: tuple[bytes, ...],
    balanced: re.Pattern[bytes],
    flat: re.Pattern[bytes],
) -> bool:
    # A stray '(' in binary data can swallow later operands. Retry with
    # independently balanced strings only if a literal was unterminated.
    for pattern in (balanced, flat):
        strings = bytearray()
        pos: int | None = 0
        while pos is not None and (match := pattern.search(data, pos)):
            pos = match.end()
            if data[match.start()] in b"%/":
                continue
            if data[match.start()] == ord("B"):
                pos = skip_inline_image(data, pos) or pos
                continue
            if match[1] is None:
                pos = append_literal(data, pos, strings)
                continue
            digits = re.sub(rb"[\s\x00]", b"", match[1])
            if len(digits) % 2:
                digits += b"0"
            strings.extend(bytes.fromhex(digits.decode("ascii")))
        if any(token in strings for token in targets):
            return True
        if pos is not None:
            break
    return False


def leaks(data: bytes, targets: tuple[bytes, ...]) -> bool:
    """Check decoded bytes and PDF string operands, including split TJ strings."""
    if any(token in data for token in targets):
        return True
    # Keep a raw pass for malformed images. Only the second pass skips images
    # and comments, so a '%' in image data cannot start a comment there.
    return leaks_in_strings(data, targets, STRING_START_RAW, FLAT_START_RAW) or (
        leaks_in_strings(data, targets, STRING_START_COMMENT, FLAT_START_COMMENT)
    )


def capture(
    folder: Path, engine: str, fixture: str, targets: tuple[bytes, ...]
) -> tuple[str, Observation | None]:
    """A confirmed leak takes precedence over an absent companion channel."""
    failure = CRITICAL if engine == "pdfcraft" else "Fail"
    try:
        require(not folder.is_symlink())
        objects = read_if_present(folder / "objects.bin")
        if objects is not None and leaks(objects, targets):
            return failure, None
        obs = parse(read(folder / "observation.json", MIB))
        text = obs.get("extracted_text")
        if isinstance(text, str):
            encoded = text.encode()
            if any(token in encoded for token in targets):
                return failure, None
        count = obs.get("faux_redaction_count")
        if integer(count, 1, 2**64 - 1):
            return failure, None
        if engine == "pdfcraft":
            # Either finding is conclusive even if the other audit field is absent.
            recoverable = obs.get("recoverable_text_count")
            if obs.get("true_burn") is False or integer(recoverable, 1, 2**64 - 1):
                return failure, None
            copy = read_if_present(folder / "redacted.pdf")
            if copy is not None and "copy_sha256" in obs:
                require(copy.startswith(b"%PDF-"))
                require(digest(copy) == obs["copy_sha256"])
                if leaks(copy, targets):
                    return failure, None
            require(obs["audit_passed"] is True and obs["true_burn"] is True)
            require(integer(obs["recoverable_text_count"], 0, 0))
            if copy is None or "copy_sha256" not in obs:
                return "Pending", None
        if objects is None or text is None or count is None:
            return "Pending", None
        if not isinstance(text, str) or not integer(count, 0, 0):
            return "Fail", None
        require(obs["engine"] == engine and obs["fixture_sha256"] == fixture)
        version = obs["oracle_version"]
        require(
            isinstance(version, str)
            and version.isprintable()
            and 1 <= len(version) <= 160
            and any(c.isdigit() for c in version)
        )
        require(integer(obs["executed_at_unix"], 1, 2**64 - 1))
        pages = obs["pages"]
        require(integer(obs["page_count"], 1, 4096))
        require(isinstance(pages, list) and len(pages) == obs["page_count"])
        for page in pages:
            require(isinstance(page, list) and len(page) == 2)
            require(all(integer(n, 1, 4096) for n in page))
        pixels = read(folder / "pixels.rgba")
        require(len(pixels) == 4 * sum(w * h for w, h in pages))
        return "Pass", (pages, text, pixels)
    except (KeyError, FileNotFoundError):
        return "Pending", None
    except (OSError, ValueError, RecursionError):
        return "Fail", None


def grade(root: Path, fixture: str, tokens: list[str]) -> dict[str, str]:
    """Compare the candidate independently with each of the three references."""
    require(isinstance(tokens, list) and 1 <= len(tokens) <= 32)
    for token in tokens:
        require(isinstance(token, str) and 1 <= len(token.encode()) <= 256)
    targets = tuple(
        token.encode(encoding)
        for token in tokens
        for encoding in ("utf-8", "utf-16-be", "utf-16-le")
    )
    folder = root / fixture
    require(not folder.is_symlink() and folder.resolve().is_relative_to(root))
    entries = {}
    candidate = None
    for engine in ENGINES:
        status, output = capture(folder / engine, engine, fixture, targets)
        if engine == "pdfcraft":
            candidate = output
        elif output is not None and candidate is not None and output != candidate:
            status = "Fail"
        entries[engine] = status
    return entries


def qualify(manifest: Path, pin: str, captures: Path) -> dict[str, Any]:
    raw = read(manifest, MIB)
    require(digest(raw) == pin)
    corpus = parse(raw)
    cases = corpus["fixtures"]
    require(corpus["corpus"] == "P01" and isinstance(cases, list))
    require(1 <= len(cases) <= 64)
    base = manifest.parent.resolve()
    root = captures.resolve() / "TrueRedaction"
    require(not root.is_symlink())
    rows: dict[str, dict[str, str]] = {}
    total = 0
    for case in cases:
        require(isinstance(case, dict) and case["category"] == "TrueRedaction")
        name = case["path"]
        require(
            isinstance(name, str)
            and 1 <= len(name) <= 244
            and name.isprintable()
            and name.lower().endswith(".pdf")
            and ":" not in name
            and "\\" not in name
            and not set(name.split("/")) & {"", ".", ".."}
        )
        source = base / name
        require(source.resolve().is_relative_to(base))
        original = read(source)
        total += len(original)
        fixture = digest(original)
        require(original.startswith(b"%PDF-") and total <= 256 * MIB)
        require(fixture == case["sha256"] and fixture not in rows)
        rows[fixture] = grade(root, fixture, case["tokens"])
    worst = max((s for row in rows.values() for s in row.values()), key=STATUS.index)
    return {"status": worst, "manifest_sha256": pin, "fixtures": rows}


def sample_pdf(content: bytes) -> bytes:
    """Build a one-page fixture with a real content stream and xref table."""
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 72 18] /Contents 4 0 R "
        b"/Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length %d >>\nstream\n%s\nendstream" % (len(content), content),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    pdf = b"%PDF-1.7\n"
    xref = b"xref\n0 6\n0000000000 65535 f \n"
    for number, obj in enumerate(objects, 1):
        xref += b"%010d 00000 n \n" % len(pdf)
        pdf += b"%d 0 obj\n%s\nendobj\n" % (number, obj)
    trailer = b"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n%d\n" % len(pdf)
    return pdf + xref + trailer + b"%%EOF\n"


def self_test() -> int:
    """Run the real CLI on clean, incomplete and leaking captures."""
    with tempfile.TemporaryDirectory(prefix="pdfset-redaction-") as temporary:
        root = Path(temporary)
        manifest = root / "manifest.json"
        content = b"BT /F1 10 Tf 2 4 Td (public) Tj ET"
        sensitive = content + b" BT /F1 10 Tf 36 4 Td (target) Tj ET"
        cover = b" 36 0 36 18 re f"
        original = sample_pdf(sensitive)
        burned = sample_pdf(content + cover)
        pixels = bytes(72 * 18 * 4)
        fixture = digest(original)
        source = root / "case.pdf"
        source.write_bytes(original)
        case = {
            "category": "TrueRedaction",
            "path": source.name,
            "sha256": fixture,
            "tokens": ["removed", "target"],
        }
        raw = json.dumps({"corpus": "P01", "fixtures": [case]}).encode()
        manifest.write_bytes(raw)
        captures = root / "TrueRedaction" / fixture
        for engine in ENGINES:
            folder = captures / engine
            folder.mkdir(parents=True)
            obs = {
                "engine": engine,
                "oracle_version": "synthetic-1",
                "executed_at_unix": 1,
                "fixture_sha256": fixture,
                "extracted_text": "public",
                "faux_redaction_count": 0,
                "page_count": 1,
                "pages": [[72, 18]],
            }
            if engine == "pdfcraft":
                obs.update(
                    true_burn=True,
                    audit_passed=True,
                    recoverable_text_count=0,
                    copy_sha256=digest(burned),
                )
                (folder / "redacted.pdf").write_bytes(burned)
            (folder / "observation.json").write_bytes(json.dumps(obs).encode())
            (folder / "objects.bin").write_bytes(content)
            (folder / "pixels.rgba").write_bytes(pixels)

        command = [
            sys.executable,
            "-I",
            "-S",
            "-B",
            str(Path(__file__).resolve()),
            "--manifest",
            str(manifest),
            "--manifest-sha256",
            digest(raw),
            "--captures",
            str(root),
        ]
        checks = 0

        def expect(status: str) -> None:
            nonlocal checks
            run = subprocess.run(command, capture_output=True, timeout=10, check=False)
            report = parse(run.stdout)
            code = {"Pass": 0, "Pending": 2, "Fail": 1, CRITICAL: 1}[status]
            if (
                run.returncode != code
                or report["status"] != status
                or report["redaction_approved"] is not (code == 0)
                or run.stderr
                or b"target" in run.stdout
                or b"public" in run.stdout
            ):
                raise AssertionError
            checks += 1

        def probe(path: Path, data: bytes | None, status: str = "Fail") -> None:
            saved = path.read_bytes()
            if data is None:
                path.unlink()
            else:
                path.write_bytes(data)
            expect(status)
            path.write_bytes(saved)

        def change(path: Path, status: str = "Fail", **updates: object) -> None:
            observation = parse(path.read_bytes())
            observation.update(updates)
            probe(path, json.dumps(observation).encode(), status)

        expect("Pass")
        probe(manifest, raw + b" ")
        probe(source, original + b" ")
        for engine in ENGINES:
            folder = captures / engine
            path = folder / "observation.json"
            objects = folder / "objects.bin"
            leak = CRITICAL if engine == "pdfcraft" else "Fail"
            probe(objects, b"", "Pass")
            probe(objects, None, "Pending")
            probe(path, None, "Pending")
            probe(folder / "pixels.rgba", b"\x01" + pixels[1:])
            change(path, pages=[[18, 72]])
            change(path, extracted_text="different")
            change(path, fixture_sha256="0" * 64)
            change(path, faux_redaction_count=False)
            change(path, leak, faux_redaction_count=1)
            change(path, leak, extracted_text="visible target")
            probe(objects, b"\xffBT (target) Tj ET 0 0 2 1 re f", leak)
            probe(objects, rb"BT (t\141rget (public)) Tj ET", leak)

        candidate = captures / "pdfcraft"
        path = candidate / "observation.json"
        objects = candidate / "objects.bin"
        change(path, CRITICAL, true_burn=False)
        change(path, CRITICAL, recoverable_text_count=1)
        objects.unlink()
        change(path, CRITICAL, true_burn=False)
        change(path, CRITICAL, recoverable_text_count=1)
        change(path, audit_passed=False)
        objects.write_bytes(content)
        probe(path, b'{"true_burn":false}', CRITICAL)
        probe(path, b'{"recoverable_text_count":1}', CRITICAL)
        change(path, audit_passed=False)
        change(path, audit_passed=1)
        change(path, recoverable_text_count=False)
        change(path, engine="pdf24")
        probe(path, b'{"engine":"pdfcraft","engine":"pdf24"}')
        probe(candidate / "redacted.pdf", burned + b" ")
        probe(candidate / "redacted.pdf", None, "Pending")
        # Keep every other channel clean and bind the audit to the overlay.
        overlay = sample_pdf(sensitive + cover)
        (candidate / "redacted.pdf").write_bytes(overlay)
        change(path, CRITICAL, copy_sha256=digest(overlay))
        partial = {"copy_sha256": digest(overlay)}
        probe(path, json.dumps(partial).encode(), CRITICAL)
        (candidate / "redacted.pdf").write_bytes(burned)
        probe(objects, b"BT <7461 72676574> Tj ET", CRITICAL)
        probe(objects, rb"BT [(t\141r) -20 (get)] TJ ET", CRITICAL)
        probe(
            objects,
            rb"BI /W 1 /H 1 /CS /G /BPC 8 ID % EI BT /F1 10 Tf [(t\141r) -20 (get)] TJ ET",
            CRITICAL,
        )
        split = b"BT /F1 10 Tf [(t\\141r) % (X)\n-20 (get)] TJ ET"
        probe(objects, b"BI /W 1 /H 1 /CS /G /BPC 8 ID % EI " + split, CRITICAL)
        probe(
            objects,
            b"/Section-BI BMC " + split + b" EMC BI /W 1 /H 1 /CS /G /BPC 8 ID \x00 EI",
            CRITICAL,
        )
        probe(
            objects,
            b"BI%comment\n/W 1 /H 1 /CS /G /BPC 8 ID % EI " + split,
            CRITICAL,
        )
        probe(
            objects,
            b"BI%comment\n/W 6 /H 1 /CS /G /BPC 8 ID ( EI%) EI " + split,
            CRITICAL,
        )
        probe(
            objects,
            b"BI /W 6 /H 1 /CS [/I /RGB 0 <000000>] /BPC 8 ID ( EI%) EI " + split,
            CRITICAL,
        )
        probe(
            objects,
            b"BI /W 6 /H 1 /CS [/DeviceGray] /BPC 8 ID ( EI%) EI " + split,
            CRITICAL,
        )
        probe(objects, rb"BI /W 1 ID (target) Tj", CRITICAL)
        probe(objects, b"% (\nBT [(t\\141r) -20 (get)] TJ ET\n% )", CRITICAL)
        probe(objects, b"% comment\nBT (target) Tj ET", CRITICAL)
        # Only the raw fallback should recover the token after this ambiguous '%'.
        ambiguous = b"\xff(\n% (t\\141r)(get)\nBT (public) Tj ET"
        probe(objects, ambiguous, CRITICAL)
        require(
            not leaks_in_strings(
                ambiguous, (b"target",), STRING_START_COMMENT, FLAT_START_COMMENT
            )
        )
        probe(objects, rb"BT [((a(b\)c))t\141r) -20 <676574>] TJ ET", CRITICAL)
        probe(objects, rb"BT ((t\141r)(get)) Tj ET", "Pass")
        probe(objects, b"\xff(\x00BT <746172676574> Tj ET", CRITICAL)
        probe(objects, "target".encode("utf-16-be"), CRITICAL)
        (captures / "pdf24" / "pixels.rgba").unlink()
        path.unlink()
        probe(objects, b"target", CRITICAL)
        return checks


class Parser(argparse.ArgumentParser):
    """Keep invalid command lines out of diagnostics."""

    def error(self, message: str) -> NoReturn:
        raise ValueError


def main(argv: list[str]) -> int:
    parser = Parser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--manifest-sha256")
    parser.add_argument("--captures", type=Path)
    report: dict[str, Any] = {"status": "Fail", "redaction_approved": False}
    try:
        args = parser.parse_args(argv)
        if args.self_test:
            require(len(argv) == 1)
        else:
            require(all((args.manifest, args.manifest_sha256, args.captures)))
            for path in (args.manifest, args.captures):
                require(not str(path).replace("\\", "/").startswith("//"))
    except ValueError:
        report["status"] = "UsageError"
        print(json.dumps(report, sort_keys=True, separators=(",", ":")))
        return 2
    try:
        if args.self_test:
            report.update(checks=self_test(), self_test="PASS", status="Pass")
        else:
            report.update(qualify(args.manifest, args.manifest_sha256, args.captures))
            report["redaction_approved"] = report["status"] == "Pass"
    except FileNotFoundError:
        report["status"] = "Pending"
    except (
        AssertionError,
        KeyError,
        OSError,
        RuntimeError,
        ValueError,
        subprocess.SubprocessError,
    ):
        report["status"] = "Fail"
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return {"Pass": 0, "Pending": 2}.get(report["status"], 1)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
