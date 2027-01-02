"""Offline assessments. Compute bundle, report, and receipt digests independently
from operator inputs, including the registry shipped to every collector.
"""

import html
import json
import platform
import re
from collections import Counter

from cli_contract import admin, check, compact, failed, flag, ordered, pretty
from commands import DOCS
from offline_cases import canonical, sha

PHASE = "V1A assessment only — replacement readiness not established"
A0_PHASE = "A0 concierge discovery only — replacement readiness not established"
REGISTRY = (DOCS / "exchange_registry_v1.json").read_text()
V1 = json.loads(REGISTRY)
A0 = (DOCS / "exchange_a0_registry_v0.json").read_text()
CAPABILITIES = V1["capabilities"]
CELL = V1["supportCells"][0]
RUNTIME = "linux/" + {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
PREPARED = """schema_version: 1
exchange:
  servers: []
collection:
  modules: [topology, identities, delegates, calendars, resources]
  max_parallel: 4
redaction:
  profile: standard
output:
  locale: zh-CN
  retention_days: 30
"""


def preflight(got):
    status = {
        "PKG-REGISTRY": f"registry v{V1['registryVersion']} source {V1['sourceDigest']}",
        "RUNTIME": RUNTIME,
        "NETWORK": "offline: no network attempted",
        "FIXTURE": f"{len(CAPABILITIES)} capabilities; embedded sha256 {sha(REGISTRY)}",
    }
    checks = [
        {"detail": value, "id": key, "status": "pass"} for key, value in status.items()
    ]
    doc = {
        "checks": checks,
        "complete": True,
        "offline": True,
        "phase": PHASE,
        "schemaVersion": "setjoin.exchange.preflight/v1",
    }
    check(got, out=pretty(doc), files={"config.yaml": PREPARED})


def serialized(bundle, formatted):
    # V1 safe facts enter the digest as IEEE-754 numbers. Python formats
    # exponents with a leading zero, while the bundle uses minimal exponents.
    text = (pretty if formatted else compact)(bundle)
    return canonical(re.sub(r"(?<=\d)e-0([1-9])(?=[,}\n])", r"e-\1", text))


def build_bundle(source):
    probes = []
    if source:
        collected = source["collectedAt"]
        assert source["supportCellId"] == CELL["id"]
        for probe in source["probes"]:
            if "safeFacts" in probe:
                facts = ordered(probe["safeFacts"])
                for key, val in facts.items():
                    if type(val) is int:
                        facts[key] = int(float(val))
                probe = dict(probe, safeFacts=facts)
            probes.append(probe)
    else:
        collected = "2026-08-23T00:00:00Z"
        for capability in CAPABILITIES:
            probes.append(
                {
                    "capabilityId": capability["id"],
                    "state": "unassessed",
                    "diagnosticId": "SAMPLE-001",
                    "safeFacts": {"fixture": True},
                }
            )
    result = {
        "schemaVersion": "setjoin.exchange.bundle/v1",
        "phase": PHASE,
        "importable": source is not None,
        "registryVersion": V1["registryVersion"],
        "registryDigest": V1["sourceDigest"],
        "catalogVersion": V1["catalogVersion"],
        "supportCellId": CELL["id"],
        "supportCellDigest": CELL["digest"],
        "collectorVersion": CELL["collectorVersion"],
        "collectedAt": collected,
        "originDigest": "",
        "probes": probes,
    }
    result["originDigest"] = sha(serialized(result, False))
    return result


def upload_calls(case, raw, doc, run):
    assert doc["importable"]
    project = flag(case["args"], "project-id")
    attrs = {
        k: doc[k]
        for k in [
            "catalogVersion",
            "collectorVersion",
            "registryDigest",
            "registryVersion",
            "supportCellDigest",
            "supportCellId",
        ]
    }
    first = admin(
        "POST",
        f"exchange-replacement/projects/{project}/runs",
        attrs,
        headers={
            "idempotency-key": "$UUID",
            "x-audit-reason": "Import verified Exchange assessment bundle",
        },
    )
    second = admin(
        "PUT",
        f"exchange-replacement/runs/{run['id']}/bundle",
        raw,
        mime="application/vnd.setjoin.exchange-bundle+json",
        headers={
            "x-audit-reason": "Upload verified Exchange assessment bundle",
            "x-run-generation": str(run["generation"]),
            "x-content-sha256": sha(raw),
        },
    )
    return [first, second]


def upload(case, got, raw, doc):
    run, artifact = (json.loads(r["body"]) for r in case["responses"])
    output = ordered(
        dict(
            run,
            artifact=artifact,
            importDigestMatch=True,
            originDigest=doc["originDigest"],
        )
    )
    check(got, calls=upload_calls(case, raw, doc, run), out=pretty(output))


def check_a0_objects(binary, observe, fixtures):
    for action, name, context in (
        ("validate", "input.json", "A0 input"),
        ("report", "input.json", "A0 input"),
        ("attest", "report.json", "A0 report"),
        ("verify-receipt", "report.json", "bound A0 report"),
        ("verify-receipt", "receipt.json", "A0 receipt"),
    ):
        case = fixtures[f"c-exchange-a0-{action}"]
        document = json.loads(case["files"][name])
        positional = [list(document.values())]
        if "source" in document:
            positional.append(dict(document, source=list(document["source"].values())))
            key = "probes" if "probes" in document else "rows"
            first, *rest = document[key]
            row = [first["capabilityId"]]
            if key == "rows":
                row.extend([first["title"], first["outcome"]])
            row.extend([first["status"], "", "", first["facts"]])
            positional.append({**document, key: [row, *rest]})
        for malformed in positional:
            files = {**case["files"], name: compact(malformed)}
            got = observe(binary, dict(case, files=files))
            assert got["exit"] == 1
            assert got["stderr"].startswith(f"Error: decode {context}:")
            assert not got["requests"] and not got["stdout"]
            assert got.get("files", {}) == dict.fromkeys(case.get("capture_files", []))


def check_a0_reports(binary, observe, fixtures):
    case = fixtures["c-exchange-a0-report"]
    renderer = """#!/usr/bin/env python3
import sys
from pathlib import Path
pdf = Path(next(arg.split("=", 1)[1] for arg in sys.argv if arg.startswith("--print-to-pdf=")))
"""
    for operation, error in (
        ('pdf.symlink_to("report.html")', "Microsoft Edge did not produce report.pdf"),
        ('pdf.with_name("report.json").rename(pdf)', "cannot read report.json for report manifest"),
    ):
        broken = dict(
            case,
            args=[*case["args"], "--pdf"],
            files={**case["files"], "renderer": renderer + operation + "\n"},
            file_modes={"renderer": 0o700},
            env={"SETJOIN_A0_EDGE": "$HOME/renderer"},
            capture_files=[*case["capture_files"], "report/report.pdf"],
        )
        failed(observe(binary, broken), error, files=dict.fromkeys(broken["capture_files"]))

    attest = fixtures["c-exchange-a0-attest"]
    verify = fixtures["c-exchange-a0-verify-receipt"]
    report = json.loads(attest["files"]["report.json"])
    first = report["rows"][0]

    def with_first_row(**fields):
        row = {k: first[k] for k in ("capabilityId", "title", "outcome")}
        row.update(fields)
        row["facts"] = first["facts"]
        rows = [row, *report["rows"][1:]]
        return dict(report, rows=rows, rowSetDigest=sha(canonical(compact(rows))))

    empty = with_first_row(status="blocked", diagnosticId="A0-MISSING", detail="No data")
    empty["complete"] = 0
    valid = dict(attest, files={"report.json": compact(empty)})
    a0(valid, observe(binary, valid))
    for field in ("importable", "complete"):
        incomplete = empty.copy()
        del incomplete[field]
        raw = compact(incomplete)
        failed(
            observe(binary, dict(attest, files={"report.json": raw})),
            f"decode A0 report: missing field `{field}`",
            files={"receipt.json": None},
        )
        receipt = json.loads(verify["files"]["receipt.json"])
        receipt.update(reportDigest=sha(raw), receiptId="")
        receipt["receiptId"] = sha(canonical(compact(receipt)))
        files = {"report.json": raw, "receipt.json": compact(receipt)}
        failed(
            observe(binary, dict(verify, files=files)),
            f"decode bound A0 report: missing field `{field}`",
        )
    for detail in ("a" * 1025, "bad\ntext"):
        invalid = with_first_row(status="observed", detail=detail)
        failed(
            observe(binary, dict(attest, files={"report.json": compact(invalid)})),
            "receipt requires a valid non-importable A0/v0 report",
            files={"receipt.json": None},
        )


def check_assessment_boundaries(binary, observe, cases):
    fixtures = {c["name"]: c for c in cases}
    check_a0_objects(binary, observe, fixtures)
    check_a0_reports(binary, observe, fixtures)
    attest = fixtures["c-exchange-a0-attest"]
    args = attest["args"]
    retention = args.index("--retention-days")
    omitted = [*args[:retention], *args[retention + 2 :]]
    failed(
        observe(binary, dict(attest, args=omitted)),
        "--retention-days is required",
        files={"receipt.json": None},
    )
    reason = "--retention-days must be an integer in 0..3650"
    flags = json.loads((DOCS / "flags_c.json").read_text())
    usage = reason + "\n" + flags["exchange-a0 attest"]["help"]
    for value, prefix in (
        ("abc", usage),
        ("9223372036854775808", usage),
        ("-1", ""),
        ("3651", ""),
    ):
        invalid = args.copy()
        invalid[retention + 1] = value
        failed(
            observe(binary, dict(attest, args=invalid)),
            reason,
            prefix=prefix,
            files={"receipt.json": None},
        )
    zero_args = args.copy()
    zero_args[retention + 1] = "0"
    zero = dict(attest, args=zero_args)
    issued = observe(binary, zero)
    a0(zero, issued)
    raw_receipt = issued["files"]["receipt.json"]["body"]
    files = {**attest["files"], "receipt.json": raw_receipt}
    verify = dict(fixtures["c-exchange-a0-verify-receipt"], files=files)
    a0(verify, observe(binary, verify))
    for field in ("retentionDays", "importable"):
        receipt = json.loads(raw_receipt)
        del receipt[field]
        incomplete = {**files, "receipt.json": compact(receipt)}
        failed(
            observe(binary, dict(verify, files=incomplete)),
            f"decode A0 receipt: missing field `{field}`",
        )
    kind = args.index("--kind")
    for replacement in ([], ["--kind", "unknown"], ["--kind", "decision-use"]):
        invalid_args = [*args[:kind], *replacement, *args[kind + 2 :]]
        failed(
            observe(binary, dict(attest, args=invalid_args)),
            "invalid receipt kind or decision",
            files={"receipt.json": None},
        )
    decision_args = args.copy()
    decision_args[kind + 1] = "decision-use"
    decision_args[args.index("--decision") + 1] = "defer"
    decision = dict(attest, args=decision_args)
    a0(decision, observe(binary, decision))

    def with_facts(case, facts):
        ((name, raw),) = case["files"].items()
        raw = compact(json.loads(raw))
        assert raw.count('{"servers":2}') == 1
        return dict(case, files={name: raw.replace('{"servers":2}', facts)})

    report = fixtures["c-exchange-a0-report"]
    source = json.loads(report["files"]["input.json"])
    source["source"].update(
        organization="Example <{{.Report.Source.Topology}}>",
        topology="site {{.Report.Complete}}",
    )
    literal = dict(report, files={"input.json": compact(source)})
    got = observe(binary, literal)
    assert got["exit"] == 0 and not got["requests"] and not got["stderr"]
    page = got["files"]["report/report.html"]["body"]
    assert (
        "Example &lt;{{.Report.Source.Topology}}&gt; · site {{.Report.Complete}} · 1/4 observed"
        in page
    )
    for facts in ('{"servers":2,"servers":3}', "[" * 62 + "0" + "]" * 62):
        for action in ("validate", "report"):
            case = with_facts(fixtures[f"c-exchange-a0-{action}"], facts)
            failed(
                observe(binary, case),
                "probe EX-A0-TOPOLOGY facts must be valid JSON",
                files=dict.fromkeys(case.get("capture_files", [])) or None,
            )
        failed(
            observe(binary, with_facts(attest, facts)),
            "receipt requires a valid non-importable A0/v0 report",
            files={"receipt.json": None},
        )
    for facts in ('{"z":null,"a":2}', "[" * 61 + "0" + "]" * 61):
        case = with_facts(report, facts)
        a0(case, observe(binary, case))

    def repeated_fields(facts):
        case = with_facts(report, facts)
        raw = case["files"]["input.json"]
        raw = raw.replace(
            '"status":"observed"', '"status":"blocked","status":"observed"'
        )
        case["files"]["input.json"] = '{"artifactKind":"old",' + raw[1:]
        return case

    case = repeated_fields('{"z":null,"a":2}')
    a0(case, observe(binary, case))
    failed(
        observe(binary, repeated_fields('{"servers":2,"servers":3}')),
        "probe EX-A0-TOPOLOGY facts must be valid JSON",
        files=dict.fromkeys(report["capture_files"]),
    )

    for action, usage in (
        ("preflight", "[--offline] [--doctor] [--json] [--write-config <new-file>]"),
        ("sample", "--output <new-dir> [--json]"),
        ("inspect", "<bundle.sja> [--json]"),
        ("diagnose", "<bundle.sja> --output <new-file>"),
        ("report", "<bundle.sja> --output <new-dir> [--format html,json] [--inventory <independent-counts.json>]"),
        ("collect", "--input collector.json --output DIR [--resume checkpoint.json]"),
    ):
        case = fixtures[f"c-exchange-{action}"]
        failed(
            observe(binary, dict(case, args=[*case["args"], "extra.sja"])),
            f"usage: mailctl exchange assess {action} {usage}",
            code=2,
            files=dict.fromkeys(case.get("capture_files", [])) or None,
        )

    for action, name, diagnostic in (
        ("collect", "collector.json", "COLLECT-001"),
        ("import", "bundle.sja", "IMPORT-003"),
    ):
        case = fixtures[f"c-exchange-{action}"]
        document = json.loads(case["files"][name])
        first, *rest = document["probes"]
        for malformed in (
            list(document.values()),
            dict(document, probes=[list(first.values()), *rest]),
        ):
            got = observe(binary, dict(case, files={name: compact(malformed)}))
            assert got["exit"] == 5 and got["stderr"].startswith(f"Error: {diagnostic}:")
            assert not got["requests"] and not got["stdout"]
            assert got.get("files", {}) == dict.fromkeys(case.get("capture_files", []))

    case = fixtures["c-exchange-import"]
    prefix = ["exchange", "assess", "import"]
    path = "$HOME/bundle.sja"
    for args in (
        [path, "--project-id", "17", "other.sja"],
        ["--project-id", "17", path, "--server", "$SERVER"],
        [path, "--project-id", "17", "--server="],
    ):
        failed(
            observe(binary, dict(case, args=[*prefix, *args])),
            "usage: mailctl exchange assess import <bundle.sja> --project-id ID [--server URL] [--json]",
            code=2,
        )

    raw = case["files"]["bundle.sja"]
    run = case["responses"][0]
    receipt = json.loads(run["body"])
    generation = receipt["generation"]
    calls = upload_calls(case, raw, json.loads(raw), receipt)
    valid = dict(case, args=[*prefix, "--project-id", "17", "--json", path])
    upload(valid, observe(binary, valid), raw, json.loads(raw))
    denied = {"body": compact(dict(receipt, error="denied"))}
    failed(
        observe(binary, dict(case, responses=[denied])),
        "IMPORT-004: server returned an invalid run receipt",
        calls=calls[:1],
        code=10,
    )
    artifact = {"runId": receipt["id"], "runGeneration": generation + 1}
    reducer_artifact = {"run_id": receipt["id"], "runGeneration": generation + 1}
    for committed in (
        artifact,
        reducer_artifact,
        dict(artifact, run_id=receipt["id"]),
        dict(artifact, runGeneration=generation + 2),
    ):
        imported = dict(case, responses=[run, {"body": compact(committed)}])
        upload(imported, observe(binary, imported), raw, json.loads(raw))
    invalid = "IMPORT-004: server returned an invalid artifact receipt"
    for body, code, error in (
        ('{"stored":false,"stored":true}', 6, 'duplicate JSON key "stored"'),
        ("null", 10, invalid),
        ("{}", 10, invalid),
        ('{"stored":false}', 10, invalid),
        ('{"stored":"true"}', 10, invalid),
        (compact({"runId": receipt["id"]}), 10, invalid),
        (compact({"runGeneration": generation + 1}), 10, invalid),
        (compact({"runGeneration": generation + 2, "stored": True}), 10, invalid),
        ('{"error":"denied"}', 10, invalid),
        ('{"stored":true,"error":"denied"}', 10, invalid),
        (compact(dict(artifact, error="denied")), 10, invalid),
        (compact(dict(artifact, stored=False)), 10, invalid),
        (compact(dict(artifact, runId=receipt["id"] + 1)), 10, invalid),
        (compact(dict(reducer_artifact, run_id=receipt["id"] + 1)), 10, invalid),
        (compact(dict(reducer_artifact, run_id=str(receipt["id"]))), 10, invalid),
        (compact(dict(reducer_artifact, run_id=None)), 10, invalid),
        (compact(dict(artifact, run_id=receipt["id"] + 1)), 10, invalid),
        (compact(dict(reducer_artifact, runId=receipt["id"] + 1)), 10, invalid),
        (compact(dict(artifact, runGeneration=generation)), 10, invalid),
        (compact(dict(artifact, runGeneration=generation - 1, stored=True)), 10, invalid),
        (compact(dict(artifact, runGeneration=str(generation + 1))), 10, invalid),
    ):
        failed(
            observe(binary, dict(case, responses=[run, {"body": body}])),
            error,
            calls=calls,
            code=code,
        )

    maximum = 2**63 - 1
    last_run = dict(receipt, generation=maximum)
    responses = [
        {"body": compact(last_run)},
        {"body": compact(dict(artifact, runGeneration=maximum))},
    ]
    failed(
        observe(binary, dict(case, responses=responses)),
        invalid,
        calls=upload_calls(case, raw, json.loads(raw), last_run),
        code=10,
    )


def verify_report_landmarks(page, locale):
    assert f'<html lang="{locale}">' in page
    assert (
        '<meta name="viewport" content="width=device-width, initial-scale=1">' in page
    )
    assert page.count("<main>") == page.count("</main>") == 1
    main = page.split("<main>")[1].split("</main>")[0]
    assert main.count("<h1>") == main.count("<table>") == 1
    region = re.search(r"<div\b([^>]*)>\s*<table>", main)
    assert region is not None
    assert 'role="region"' in region[1] and 'tabindex="0"' in region[1]
    assert re.search(r'aria-label="[^"]+"', region[1])
    assert re.search(r"</table>\s*</div>", main)
    assert "<script" not in page and "<link" not in page


def verify_v1_html(raw, digest, rows, inventory_digest=None):
    verify_report_landmarks(raw, "zh-CN")
    # CSS is presentation. Validate the encoded text, metadata, table header,
    # all cells and document boundaries independently of its layout.
    before, rest = raw.split("<style>")
    assert (
        before == '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        "<title>Exchange replacement assessment</title>"
    )
    style, body = rest.split("</style>")
    assert "<" not in style and ".warning{" in style and "table{" in style
    warning = PHASE + "。未知不是零；本报告不构成替代就绪声明。"
    intro = f'<h1>Exchange 替代评估 / Exchange replacement assessment</h1><p class="warning">{warning}</p><p>Origin digest: <code>{digest}</code></p>'
    if inventory_digest:
        intro += f"<p>Inventory digest: <code>{inventory_digest}</code></p>"
    header = "<table><thead><tr><th>ID</th><th>Outcome</th><th>State</th></tr></thead><tbody>"

    def cells(row):
        return "".join(
            "<td>" + html.escape(s) + "</td>"
            for s in (row["capabilityId"], row["outcome"]["zh"], row["state"])
        )

    table = "".join("<tr>" + cells(row) + "</tr>" for row in rows)
    assert body == (
        "</head><body><main>"
        + intro
        + '<div class="results" role="region" tabindex="0" aria-label="Exchange 替代评估结果">'
        + header
        + table
        + "</tbody></table></div></main></body></html>"
    )


def reports(got, doc, output, out, include_bundle):
    probe_by_id = {p["capabilityId"]: p for p in doc["probes"]}
    assert len(probe_by_id) == len(doc["probes"]) == len(CAPABILITIES) == 31
    rows = []
    for capability in CAPABILITIES:
        key = capability["id"]
        probe = probe_by_id[key]
        assert probe["state"] == "unassessed"
        metadata = {
            k: capability[k]
            for k in ("category", "claimMaximum", "mappingMaximum", "outcome")
        }
        rows.append(
            dict(
                metadata,
                capabilityId=key,
                state=probe["state"],
                diagnosticId=probe["diagnosticId"],
            )
        )
    check_reports(got, doc, output, out, include_bundle, rows, complete=False)


def check_reports(got, doc, output, out, include_bundle, rows, *, complete, proof=None):
    directory = output.removeprefix("$HOME/") + "/"
    digest = doc["originDigest"]
    report = {
        "schemaVersion": "setjoin.exchange.report/v1",
        "originDigest": digest,
        "registryDigest": V1["sourceDigest"],
        "phase": PHASE,
        "complete": complete,
        "replacementReady": False,
        "rows": rows,
    }
    manifest = {
        "schemaVersion": "setjoin.exchange.manifest/v1",
        "originDigest": digest,
        "registryDigest": V1["sourceDigest"],
        "included": ["report.json", "report.html", "receipt.json"],
        "omitted": ["raw facts", "identities", "credentials", "customer documents"],
    }
    receipt = {
        "schemaVersion": "setjoin.exchange.receipt/v1",
        "kind": "local-report",
        "originDigest": digest,
        "importable": doc["importable"],
        "signatureStatus": "integrity_only_sha256"
        if doc["importable"]
        else "unsigned_fixture",
    }
    if proof:
        for artifact in (report, manifest, receipt):
            artifact["inventoryDigest"] = sha(proof)
    files = {
        directory + name + ".json": pretty(ordered(data))
        for name, data in zip(
            ("manifest", "report", "receipt"), (manifest, report, receipt), strict=True
        )
    }
    if include_bundle:
        files[directory + "bundle.sja"] = serialized(doc, True)
    remaining = dict(got["files"])
    page = remaining.pop(directory + "report.html")
    assert page["mode"] == 0o600
    verify_v1_html(page["body"], digest, rows, sha(proof) if proof else None)
    check(dict(got, files=remaining), out=out, files=files)


def check_inventory(binary, observe):
    """Discovery catalog, COLLECT-004. Empty reads require independent proof."""
    first, second = "EX-PUBLIC-FOLDERS", "EX-ROOM-LISTS"
    probes = [
        {
            "capabilityId": c["id"],
            "state": "complete_zero" if c["id"] == first else "complete",
            "diagnosticId": "COLLECT-OK",
            "safeFacts": {"count": 0 if c["id"] in (first, second) else 1},
        }
        for c in CAPABILITIES
    ]
    source = {
        "schemaVersion": "setjoin.exchange.collector-output/v1",
        "supportCellId": CELL["id"],
        "collectedAt": "2026-08-23T00:00:00Z",
        "probes": probes,
    }
    bundle = build_bundle(source)
    raw = serialized(bundle, True)
    output = "$HOME/check"
    prefix = ["exchange", "assess"]
    artifacts = [
        "check/report.json",
        "check/report.html",
        "check/receipt.json",
        "check/manifest.json",
    ]

    def rows(unknown):
        result = []
        for c in CAPABILITIES:
            key = c["id"]
            state = "complete_zero" if key in (first, second) else "complete"
            result.append(
                {
                    "capabilityId": key,
                    "category": c["category"],
                    "outcome": c["outcome"],
                    "claimMaximum": c["claimMaximum"],
                    "mappingMaximum": c["mappingMaximum"],
                    "state": "unassessed" if key in unknown else state,
                    "diagnosticId": "COLLECT-004" if key in unknown else "COLLECT-OK",
                }
            )
        return result

    got = observe(
        binary,
        {
            "args": [*prefix, "collect", "--input", "$HOME/source", "--output", output],
            "files": {"source": compact(source)},
            "capture_files": [*artifacts, "check/bundle.sja"],
        },
    )
    out = f"Importable V1A bundle written to {output} on {RUNTIME}; live Exchange evidence remains unassessed until the collector output is captured in an approved support cell.\n"
    check_reports(got, bundle, output, out, True, rows({first, second}), complete=False)

    def read(*args, proof=None, capture=()):
        files = {"bundle.sja": raw}
        if proof is not None:
            files["proof"] = proof
            args = (*args, "--inventory", "$HOME/proof")
        return observe(
            binary,
            {"args": [*prefix, *args], "files": files, "capture_files": capture},
        )

    path = "$HOME/bundle.sja"
    info = read("inspect", path, "--json")
    assert info["exit"] == 0 and not info["requests"] and not info["stderr"]
    assert json.loads(info["stdout"])["counts"] == {"complete": 29, "unassessed": 2}
    info = read("diagnose", path, "--output", "$HOME/support", capture=["support"])
    assert info["exit"] == 0 and not info["requests"] and not info["stderr"]
    assert json.loads(info["files"]["support"]["body"])["diagnosticCounts"] == {
        "COLLECT-OK": 29,
        "COLLECT-004": 2,
    }
    args = ("report", path, "--output", output)
    all_zero = build_bundle(
        dict(
            source,
            probes=[
                dict(p, state="complete_zero", safeFacts={"count": 0}) for p in probes
            ],
        )
    )
    check_reports(
        observe(
            binary,
            {
                "args": [*prefix, *args],
                "files": {"bundle.sja": serialized(all_zero, True)},
                "capture_files": artifacts,
            },
        ),
        all_zero,
        output,
        f"Reports written to {output}\n",
        False,
        rows({c["id"] for c in CAPABILITIES}),
        complete=False,
    )
    inventory = {
        "schemaVersion": "setjoin.exchange.inventory-check/v1",
        "originDigest": bundle["originDigest"],
        "counts": {first: 0, second: 0},
    }
    for counts, unknown in [
        (None, {first, second}),
        ({first: 0}, {second}),
        ({first: 1, second: 0}, {first}),
        ({first: 0, second: 0}, set()),
        # The same evidence must reproduce every byte in a fresh output directory.
        ({first: 0, second: 0}, set()),
    ]:
        proof = pretty(dict(inventory, counts=counts)) if counts else None
        check_reports(
            read(*args, proof=proof, capture=artifacts),
            bundle,
            output,
            f"Reports written to {output}\n",
            False,
            rows(unknown),
            complete=not unknown,
            proof=proof,
        )

    stale = pretty(dict(inventory, originDigest=all_zero["originDigest"]))
    for invalid, reason in [
        (stale, "inventory does not match bundle"),
        (raw, "invalid independent inventory"),
        (" " * 16385, "cannot read independent inventory"),
    ]:
        failed(
            read(*args, proof=invalid, capture=artifacts),
            f"COLLECT-004: {reason}",
            code=5,
            files=dict.fromkeys(artifacts),
        )


def assess(case, got):
    args = case["args"]
    action = args[2]
    output = flag(args, "output")
    if action == "preflight":
        return preflight(got)
    if action in ("sample", "collect"):
        if "--help" in args:
            return failed(
                got,
                "usage: mailctl exchange assess sample --output <new-dir> [--json]",
                code=2,
            )
        source = (
            None if action == "sample" else json.loads(case["files"]["collector.json"])
        )
        bundle = build_bundle(source)
        if source:
            out = f"Importable V1A bundle written to {output} on {RUNTIME}; live Exchange evidence remains unassessed until the collector output is captured in an approved support cell.\n"
        else:
            out = pretty(
                {
                    "complete": True,
                    "originDigest": bundle["originDigest"],
                    "output": output,
                }
            )
        return reports(got, bundle, output, out, True)
    raw = case["files"]["bundle.sja"]
    if case["name"] == "c-exchange-duplicate-json":
        return failed(got, 'IMPORT-003: duplicate JSON key "x"', code=5)
    bundle = json.loads(raw)
    digest = bundle["originDigest"]
    assert digest == sha(serialized(dict(bundle, originDigest=""), False))
    if action == "report":
        return reports(got, bundle, output, f"Reports written to {output}\n", False)
    if action == "import":
        return upload(case, got, raw, bundle)
    if action == "diagnose":
        doc = {
            "diagnosticCounts": Counter(r["diagnosticId"] for r in bundle["probes"]),
            "originDigest": digest,
            "redaction": "raw facts, identities, credentials and documents excluded",
            "schemaVersion": "setjoin.exchange.support/v1",
            "versions": {
                "catalog": bundle["catalogVersion"],
                "collector": bundle["collectorVersion"],
                "registry": bundle["registryVersion"],
            },
        }
        return check(got, files={"support.json": pretty(doc)})
    assert action == "inspect"
    info = {
        "collectorVersion": bundle["collectorVersion"],
        "counts": Counter(p["state"] for p in bundle["probes"]),
        "excludedByDefault": [
            "credentials",
            "tokens",
            "message content",
            "raw identities",
            "customer documents",
        ],
        "importable": bundle["importable"],
        "originDigest": digest,
        "phase": PHASE,
        "supportCellId": bundle["supportCellId"],
    }
    check(got, out=pretty(info))


def a0_page(report, locale):
    # Verify actual data escaping against the public report template.
    warnings = {
        "en-US": "Not importable as a product assessment or replacement commitment.",
        "zh-CN": "不可作为产品评估导入或替代承诺。",
    }
    assert locale in warnings
    template = (DOCS / "exchange_a0.html").read_text()
    assert (
        "<th>Evidence / blocker</th>" in template
        and "<title>Setjoin Exchange A0</title>" in template
    )

    def escape(value):
        return (
            html.escape(str(value))
            .replace("&quot;", "&#34;")
            .replace("&#x27;", "&#39;")
            .replace("+", "&#43;")
        )

    def interpolate(text, fields):
        def replace(m):
            return escape(fields[m.group(1)])

        return re.sub(r"{{\.([\w.]+)}}", replace, text)

    rows = []
    prefix, rest = template.split("{{range .Report.Rows}}")
    row_template, suffix = rest.split("{{end}}</tbody>")
    for row in report["rows"]:
        data = {
            "CapabilityID": row["capabilityId"],
            "Title": row["title"],
            "Outcome": row["outcome"],
            "Status": row["status"],
            "DiagnosticID": row.get("diagnosticId", ""),
            "Detail": row.get("detail", ""),
        }
        branch = re.sub(
            r"{{if .DiagnosticID}}(.*?){{end}}",
            r"\1" if data["DiagnosticID"] else "",
            row_template,
        )
        cells = interpolate(branch, data).replace(
            "{{json .Facts}}", escape(pretty(row["facts"]).rstrip())
        )
        rows.append(cells)
    prefix, matches = re.subn(
        r'{{if eq .Locale "zh-CN"}}(.*?){{else}}(.*?){{end}}',
        r"\1" if locale == "zh-CN" else r"\2",
        prefix,
    )
    assert matches == 1
    fields = {
        "Locale": locale,
        "Report.Source.Organization": report["source"]["organization"],
        "Report.Source.Topology": report["source"]["topology"],
    }
    for key in (
        "phase",
        "generatedAt",
        "registryDigest",
        "inputDigest",
        "rowSetDigest",
        "complete",
        "expected",
    ):
        fields["Report." + key[0].upper() + key[1:]] = report[key]
    page = (
        interpolate(prefix, fields)
        + "".join(rows)
        + "</tbody>"
        + interpolate(suffix, fields)
    )
    verify_report_landmarks(page, locale)
    assert (
        f'<p class="warning">{escape(report["phase"])} / {warnings[locale]}</p>' in page
        and all(text not in page for lang, text in warnings.items() if lang != locale)
        and report["source"]["organization"] not in page
        and "{{" not in page
    )
    return page


def a0_report(case, got, raw):
    data = json.loads(raw)
    assert data["registryDigest"] == sha(A0)
    capabilities = json.loads(A0)["capabilities"]
    assert len(capabilities) == 4
    probes = {p["capabilityId"]: p for p in data["probes"]}
    rows = []
    for cap in capabilities:
        key = cap["id"]
        row = {"capabilityId": key, "title": cap["title"], "outcome": cap["outcome"]}
        if key in probes:
            probe = probes[key]
            row.update(status=probe["status"], facts=probe["facts"])
        else:
            row.update(
                status="unassessed",
                diagnosticId="A0-MISSING",
                detail="Collector emitted no result for this capability.",
                facts={},
            )
        rows.append(row)
    count = sum(row["status"] == "observed" for row in rows)
    digests = {
        "registryDigest": sha(A0),
        "inputDigest": sha(raw),
        "rowSetDigest": sha(canonical(compact(rows))),
    }
    report = dict(
        schemaVersion="setjoin.exchange.a0.report/v0",
        phase=A0_PHASE,
        importable=False,
        **digests,
        generatedAt=flag(case["args"], "generated-at"),
        source=data["source"],
        complete=count,
        expected=len(rows),
        rows=rows,
    )
    page = a0_page(report, flag(case["args"], "locale"))
    doc = canonical(pretty(report))
    manifest = dict(
        schemaVersion="setjoin.exchange.a0.manifest/v0",
        **digests,
        artifacts={"report.html": sha(page), "report.json": sha(doc)},
    )
    output = flag(case["args"], "output")
    files = {
        "report/report.json": doc,
        "report/report.html": page,
        "report/manifest.json": pretty(manifest),
    }
    check(
        got,
        out=f"Non-importable A0/v0 report written to {output} ({count}/{len(rows)} observed).\n",
        files=files,
    )


def a0(case, got):
    args = case["args"]
    op = args[1]
    output = flag(args, "output")
    if op == "registry":
        if case.get("files"):
            return failed(
                got,
                f"create new output {output}: publish new private artifact: link $HOME/.mailctl-private-artifact-$TEMP {output}: file exists",
                files=case["files"],
            )
        return check(
            got,
            out=f"A0/v0 registry written to {output}\nSHA-256: {sha(A0)}\n",
            files={"registry.json": A0},
        )
    if op in ("validate", "report"):
        raw = case["files"]["input.json"]
        if op == "validate":
            return check(
                got, out=f"Valid non-importable A0/v0 input. SHA-256: {sha(raw)}\n"
            )
        return a0_report(case, got, raw)
    digest = sha(case["files"]["report.json"])
    if op == "attest":
        kind = flag(args, "kind")
        receipt = {
            "schemaVersion": "setjoin.exchange.a0.receipt/v0",
            "receiptKind": kind,
            "receiptId": "",
            "reportDigest": digest,
            "organization": flag(args, "organization"),
            "actor": flag(args, "actor"),
            "decision": flag(args, "decision"),
            "purpose": flag(args, "purpose"),
            "retentionDays": int(flag(args, "retention-days")),
            "issuedAt": flag(args, "issued-at"),
            "signatureStatus": "unsigned_customer_attestation",
            "importable": False,
        }
        receipt["receiptId"] = sha(canonical(compact(receipt)))
        return check(
            got,
            out=f"Unsigned, non-importable A0/v0 {kind} receipt written to {output}\n",
            files={"receipt.json": canonical(pretty(receipt))},
        )
    assert op == "verify-receipt"
    receipt = json.loads(case["files"]["receipt.json"])
    assert receipt["reportDigest"] == digest and not receipt["importable"]
    expected = sha(canonical(compact(dict(receipt, receiptId=""))))
    assert receipt["receiptId"] == expected
    check(
        got,
        out=f"Valid unsigned, non-importable A0/v0 {receipt['receiptKind']} receipt {expected}\n",
    )
