//! Frozen Exchange assessment package, available without a server.
mod inventory;

use crate::client::{json_text, Failure};
use inventory::Inventory;
use serde_json::{json, Value};
use setjoin_contracts::json::Object;
const PHASE: &str = "V1A assessment only — replacement readiness not established";
const REGISTRY: &[u8] = include_bytes!("exchange_registry_v1.json");

fn bundle_path<'a>(leading: Option<&'a str>, positional: &'a [String]) -> Option<&'a str> {
    match (leading, positional) {
        (Some(path), []) => Some(path),
        (None, [path]) => Some(path.as_str()),
        _ => None,
    }
}

pub fn run(action: &str, args: &[String]) -> Result<(), Failure> {
    if action != "assess" || args.is_empty() {
        return Err(Failure::from("usage: mailctl exchange assess preflight|sample|collect|inspect|report|import|diagnose").exit(2));
    }
    let verb = &args[0];
    let a = &args[1..];
    if verb == "preflight" {
        let f = crate::flags::parse(
            "exchange assess preflight",
            a,
            &["write-config"],
            &["json", "offline", "doctor"],
            false,
        );
        if !f.positional.is_empty() {
            return Err(Failure::from(concat!(
                "usage: mailctl exchange assess preflight [--offline] [--doctor] [--json] ",
                "[--write-config <new-file>]"
            ))
            .exit(2));
        }
        let registry: Value = serde_json::from_slice(REGISTRY).unwrap();
        let runtime = format!(
            "{}/{}",
            std::env::consts::OS,
            match std::env::consts::ARCH {
                "x86_64" => "amd64",
                "aarch64" => "arm64",
                "loongarch64" => "loong64",
                a => a,
            }
        );
        let mut checks = vec![
            json!({"id":"PKG-REGISTRY","status":"pass","detail":format!("registry v{} source {}",registry["registryVersion"],registry["sourceDigest"].as_str().unwrap())}),
            json!({"id":"RUNTIME","status":"pass","detail":runtime}),
            json!({"id":"NETWORK","status":"pass","detail":if f.boolean("offline"){"offline: no network attempted"}else{"connected checks not requested"}}),
        ];
        if f.boolean("doctor") {
            checks.push(json!({"id":"FIXTURE","status":"pass","detail":format!("{} capabilities; embedded sha256 {}",registry["capabilities"].as_array().unwrap().len(),crate::offline::digest(REGISTRY))}));
        }
        if !f.get("write-config").is_empty() {
            crate::offline::private_new(f.get("write-config"),b"schema_version: 1\nexchange:\n  servers: []\ncollection:\n  modules: [topology, identities, delegates, calendars, resources]\n  max_parallel: 4\nredaction:\n  profile: standard\noutput:\n  locale: zh-CN\n  retention_days: 30\n")?;
        }
        if f.boolean("json") {
            println!(
                "{}",
                json_text(
                    &json!({"schemaVersion":"setjoin.exchange.preflight/v1","phase":PHASE,"offline":f.boolean("offline"),"complete":true,"checks":checks}),
                    true
                )
            );
        } else {
            println!("{PHASE}");
            for c in checks {
                println!(
                    "[PASS] {}: {}",
                    c["id"].as_str().unwrap(),
                    c["detail"].as_str().unwrap()
                );
            }
        }
        return Ok(());
    }
    if verb == "sample" {
        let f = crate::flags::parse("exchange assess sample", a, &["output"], &["json"], false);
        if !f.positional.is_empty() || f.get("output").is_empty() {
            return Err(Failure::from(
                "usage: mailctl exchange assess sample --output <new-dir> [--json]",
            )
            .exit(2));
        }
        let r: Value = serde_json::from_slice(REGISTRY).unwrap();
        let cell = &r["supportCells"][0];
        let mut b = Bundle {
            schema_version: "setjoin.exchange.bundle/v1".into(),
            phase: PHASE.into(),
            importable: false,
            registry_version: r["registryVersion"].as_i64().unwrap(),
            registry_digest: r["sourceDigest"].as_str().unwrap().into(),
            catalog_version: r["catalogVersion"].as_i64().unwrap(),
            support_cell_id: cell["id"].as_str().unwrap().into(),
            support_cell_digest: cell["digest"].as_str().unwrap().into(),
            collector_version: cell["collectorVersion"].as_str().unwrap().into(),
            collected_at: "2026-08-23T00:00:00Z".into(),
            origin_digest: String::new(),
            probes: Some(
                r["capabilities"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|c| Probe {
                        capability_id: c["id"].as_str().unwrap().into(),
                        state: "unassessed".into(),
                        diagnostic_id: "SAMPLE-001".into(),
                        safe_facts: Some(std::collections::BTreeMap::from([(
                            "fixture".into(),
                            true.into(),
                        )])),
                    })
                    .collect(),
            ),
        };
        b.origin_digest = crate::offline::digest(serialized(&b).as_bytes());
        mkdir(f.get("output")).map_err(|e| Failure::from(format!("create output: {e}")).exit(2))?;
        crate::offline::private_new(
            &format!("{}/bundle.sja", f.get("output")),
            format!("{}\n", pretty(&b)).as_bytes(),
        )?;
        reports(f.get("output"), &b, &r, None)?;
        if f.boolean("json") {
            println!(
                "{}",
                json_text(
                    &json!({"output":f.get("output"),"originDigest":b.origin_digest,"complete":true}),
                    true
                )
            );
        } else {
            println!("Sample written to {}\n{PHASE}", f.get("output"));
        }
        return Ok(());
    }
    if verb == "inspect" {
        let (path, a) = if a.first().is_some_and(|s| !s.starts_with('-')) {
            (Some(a[0].as_str()), &a[1..])
        } else {
            (None, a)
        };
        let f = crate::flags::parse("exchange assess inspect", a, &[], &["json"], false);
        let path = bundle_path(path, &f.positional).ok_or_else(|| {
            Failure::from("usage: mailctl exchange assess inspect <bundle.sja> [--json]").exit(2)
        })?;
        let (b, _) = read_bundle(path)?;
        let mut counts = std::collections::BTreeMap::new();
        for p in b.probes.as_deref().unwrap_or_default() {
            *counts.entry(p.assessment(None).0).or_insert(0) += 1;
        }
        if f.boolean("json") {
            println!(
                "{}",
                json_text(
                    &json!({"phase":b.phase,"importable":b.importable,"originDigest":b.origin_digest,"supportCellId":b.support_cell_id,"collectorVersion":b.collector_version,"counts":counts,"excludedByDefault":["credentials","tokens","message content","raw identities","customer documents"]}),
                    true
                )
            );
        } else {
            println!(
                "{}\nDigest: {}\nSupport cell: {}",
                b.phase, b.origin_digest, b.support_cell_id
            );
            for (k, v) in counts {
                println!("{k}: {v}");
            }
        }
        return Ok(());
    }
    if verb == "report" {
        let (path, a) = if a.first().is_some_and(|s| !s.starts_with('-')) {
            (Some(a[0].as_str()), &a[1..])
        } else {
            (None, a)
        };
        let f = crate::flags::parse(
            "exchange assess report",
            a,
            &["output", "format", "inventory"],
            &[],
            false,
        );
        let path = bundle_path(path, &f.positional)
            .filter(|_| !f.get("output").is_empty())
            .ok_or_else(|| {
                Failure::from(concat!(
                    "usage: mailctl exchange assess report <bundle.sja> --output <new-dir> ",
                    "[--format html,json] [--inventory <independent-counts.json>]"
                ))
                .exit(2)
            })?;
        let (b, _) = read_bundle(path)?;
        let inventory = f
            .set("inventory")
            .then(|| Inventory::read(f.get("inventory"), &b))
            .transpose()?;
        let r = serde_json::from_slice(REGISTRY).unwrap();
        mkdir(f.get("output"))?;
        reports(f.get("output"), &b, &r, inventory.as_ref())?;
        println!("Reports written to {}", f.get("output"));
        return Ok(());
    }
    if verb == "diagnose" {
        let (path, a) = if a.first().is_some_and(|s| !s.starts_with('-')) {
            (Some(a[0].as_str()), &a[1..])
        } else {
            (None, a)
        };
        let f = crate::flags::parse("exchange assess diagnose", a, &["output"], &[], false);
        let path = bundle_path(path, &f.positional)
            .filter(|_| !f.get("output").is_empty())
            .ok_or_else(|| {
                Failure::from(
                    "usage: mailctl exchange assess diagnose <bundle.sja> --output <new-file>",
                )
                .exit(2)
            })?;
        let (b, _) = read_bundle(path)?;
        let mut counts = std::collections::BTreeMap::new();
        for p in b.probes.as_deref().unwrap_or_default() {
            *counts.entry(p.assessment(None).1).or_insert(0) += 1;
        }
        let support = json!({"schemaVersion":"setjoin.exchange.support/v1","originDigest":b.origin_digest,"versions":{"registry":b.registry_version,"catalog":b.catalog_version,"collector":b.collector_version},"diagnosticCounts":counts,"redaction":"raw facts, identities, credentials and documents excluded"});
        crate::offline::private_new(
            f.get("output"),
            format!("{}\n", json_text(&support, true)).as_bytes(),
        )?;
        return Ok(());
    }
    if verb == "collect" {
        let f = crate::flags::parse(
            "exchange assess collect",
            a,
            &["input", "output", "resume"],
            &["non-interactive"],
            false,
        );
        if !f.positional.is_empty() || f.get("input").is_empty() || f.get("output").is_empty() {
            return Err(Failure::from("usage: mailctl exchange assess collect --input collector.json --output DIR [--resume checkpoint.json]").exit(2));
        }
        if !f.get("resume").is_empty() {
            return Err(Failure::from("COLLECT-005: resumable collection is not available in the bounded V1A file-conversion lane; rerun the fixed source collector and collect into a new output directory").exit(2));
        }
        #[derive(Default, serde::Deserialize)]
        #[serde(default, deny_unknown_fields, rename_all = "camelCase")]
        struct Collector {
            schema_version: String,
            support_cell_id: String,
            collected_at: String,
            #[serde(deserialize_with = "object_probes")]
            probes: Option<Vec<Probe>>,
        }
        let raw = crate::offline::bounded(f.get("input"), 16 << 20)
            .map_err(|e| Failure::from(format!("COLLECT-001: {e}")).exit(5))?;
        let Object(c) = crate::offline::strict::<Object<Collector>>(&raw)
            .map_err(|e| Failure::from(format!("COLLECT-001: {e}")).exit(5))?;
        if c.schema_version != "setjoin.exchange.collector-output/v1" {
            return Err(Failure::from("COLLECT-001: unsupported collector output schema").exit(7));
        }
        let r: Value = serde_json::from_slice(REGISTRY).unwrap();
        let cell = r["supportCells"]
            .as_array()
            .unwrap()
            .iter()
            .find(|cell| cell["id"] == c.support_cell_id)
            .ok_or_else(|| Failure::from("COLLECT-002: unknown support cell").exit(7))?;
        let mut b = Bundle {
            schema_version: "setjoin.exchange.bundle/v1".into(),
            phase: PHASE.into(),
            importable: true,
            registry_version: r["registryVersion"].as_i64().unwrap(),
            registry_digest: r["sourceDigest"].as_str().unwrap().into(),
            catalog_version: r["catalogVersion"].as_i64().unwrap(),
            support_cell_id: c.support_cell_id,
            support_cell_digest: cell["digest"].as_str().unwrap().into(),
            collector_version: cell["collectorVersion"].as_str().unwrap().into(),
            collected_at: c.collected_at,
            origin_digest: String::new(),
            probes: c.probes,
        };
        b.origin_digest = crate::offline::digest(serialized(&b).as_bytes());
        mkdir(f.get("output"))?;
        let path = format!("{}/bundle.sja", f.get("output"));
        crate::offline::private_new(&path, format!("{}\n", pretty(&b)).as_bytes())?;
        // Use the same canonical facts as a subsequent report of this bundle.
        let (b, _) = read_bundle(&path).inspect_err(|_| {
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_dir(f.get("output"));
        })?;
        reports(f.get("output"), &b, &r, None)?;
        println!("Importable V1A bundle written to {} on {}/{}; live Exchange evidence remains unassessed until the collector output is captured in an approved support cell.",f.get("output"),std::env::consts::OS,match std::env::consts::ARCH{"x86_64"=>"amd64","aarch64"=>"arm64","loongarch64"=>"loong64",a=>a});
        return Ok(());
    }
    if verb == "import" {
        let (path, a) = if a.first().is_some_and(|s| !s.starts_with('-')) {
            (Some(a[0].as_str()), &a[1..])
        } else {
            (None, a)
        };
        let f = crate::flags::parse(
            "exchange assess import",
            a,
            &["project-id", "server"],
            &["json"],
            false,
        );
        let id = f.get("project-id").parse::<i64>().unwrap_or(0);
        let path = bundle_path(path, &f.positional)
            .filter(|_| id > 0 && (!f.set("server") || !f.get("server").trim().is_empty()))
            .ok_or_else(|| {
                Failure::from("usage: mailctl exchange assess import <bundle.sja> --project-id ID [--server URL] [--json]").exit(2)
            })?;
        let (b, raw) = read_bundle(path)?;
        if !b.importable {
            return Err(Failure::from(
                "IMPORT-001: this sample/A0 bundle is explicitly non-importable",
            )
            .exit(5));
        }
        let api = crate::client::Api::load()
            .map_err(|e| Failure::from(e).exit(3))?
            .override_server(f.get("server"));
        let body = json!({"supportCellId":b.support_cell_id,"supportCellDigest":b.support_cell_digest,"registryVersion":b.registry_version,"registryDigest":b.registry_digest,"catalogVersion":b.catalog_version,"collectorVersion":b.collector_version});
        let run = api
            .with_headers(
                "POST",
                &format!("/admin/exchange-replacement/projects/{id}/runs"),
                Some(body),
                true,
                &[
                    (
                        "X-Audit-Reason",
                        "Import verified Exchange assessment bundle".into(),
                    ),
                    ("Idempotency-Key", crate::part_b::new_uuid()?),
                ],
                1 << 20,
            )
            .map_err(api_exit)?;
        let id = run["id"].as_i64().unwrap_or(0);
        let generation = run["generation"].as_i64().unwrap_or(0);
        if id < 1 || generation < 1 || run.get("error").is_some() {
            return Err(
                Failure::from("IMPORT-004: server returned an invalid run receipt").exit(10),
            );
        }
        let (response, _) = api
            .bytes(
                "PUT",
                &format!("/admin/exchange-replacement/runs/{id}/bundle"),
                Some("application/vnd.setjoin.exchange-bundle+json"),
                Some(raw.clone()),
                &[
                    (
                        "X-Audit-Reason",
                        "Upload verified Exchange assessment bundle".into(),
                    ),
                    ("X-Run-Generation", generation.to_string()),
                    ("X-Content-SHA256", crate::offline::digest(&raw)),
                ],
                1 << 20,
            )
            .map_err(api_exit)?;
        let artifact: Value =
            crate::offline::strict(&response).map_err(|e| Failure::from(e).exit(6))?;
        let committed = (artifact.get("runId").is_some() || artifact.get("run_id").is_some())
            && artifact["runGeneration"]
                .as_i64()
                .is_some_and(|g| generation.checked_add(1).is_some_and(|next| g >= next));
        if artifact.get("error").is_some()
            || ["runId", "run_id"]
                .into_iter()
                .any(|key| artifact.get(key).is_some_and(|v| v.as_i64() != Some(id)))
            || artifact
                .get("stored")
                .is_some_and(|v| v.as_bool() != Some(true))
            || (!committed && artifact != json!({"stored": true}))
        {
            return Err(
                Failure::from("IMPORT-004: server returned an invalid artifact receipt").exit(10),
            );
        }
        if f.boolean("json") {
            println!(
                "{}",
                json_text(
                    &json!({"id":id,"generation":generation,"artifact":artifact,"originDigest":b.origin_digest,"importDigestMatch":true}),
                    true
                )
            );
        } else {
            println!("Imported assessment run {id}; encrypted artifact committed; origin digest {} verified",b.origin_digest);
        }
        return Ok(());
    }
    Err(Failure::from(format!("unknown exchange assess action {verb:?}")).exit(2))
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
struct Probe {
    capability_id: String,
    state: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    diagnostic_id: String,
    #[serde(skip_serializing_if = "empty_facts")]
    #[serde(serialize_with = "bundle_facts")]
    safe_facts: Option<std::collections::BTreeMap<String, Value>>,
}
fn object_probes<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Vec<Probe>>, D::Error> {
    use serde::Deserialize;
    let probes = Option::<Vec<Object<Probe>>>::deserialize(d)?;
    Ok(probes.map(|rows| rows.into_iter().map(|Object(p)| p).collect()))
}
fn empty_facts(v: &Option<std::collections::BTreeMap<String, Value>>) -> bool {
    v.as_ref().is_none_or(|v| v.is_empty())
}
#[derive(Default, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
struct Bundle {
    schema_version: String,
    phase: String,
    importable: bool,
    registry_version: i64,
    registry_digest: String,
    catalog_version: i64,
    support_cell_id: String,
    support_cell_digest: String,
    collector_version: String,
    collected_at: String,
    origin_digest: String,
    #[serde(deserialize_with = "object_probes")]
    probes: Option<Vec<Probe>>,
}
// Exchange V1 origin digests bind safe facts as IEEE-754 numbers. Keep
// this canonicalization local to the persisted bundle format.
struct CanonicalFact<'a> {
    value: &'a Value,
}
impl serde::Serialize for CanonicalFact<'_> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{SerializeMap, SerializeSeq};
        match self.value {
            Value::Null => s.serialize_none(),
            Value::Bool(v) => s.serialize_bool(*v),
            Value::String(v) => s.serialize_str(v),
            Value::Array(values) => {
                let mut seq = s.serialize_seq(Some(values.len()))?;
                for value in values {
                    seq.serialize_element(&CanonicalFact { value })?;
                }
                seq.end()
            }
            Value::Object(values) => {
                let mut map = s.serialize_map(Some(values.len()))?;
                for (k, value) in values {
                    map.serialize_entry(k, &CanonicalFact { value })?;
                }
                map.end()
            }
            Value::Number(n) => {
                let f = n
                    .as_f64()
                    .ok_or_else(|| serde::ser::Error::custom("invalid Exchange number"))?;
                let number = if f != 0.0 && (f.abs() < 1e-6 || f.abs() >= 1e21) {
                    let raw = format!("{f:e}");
                    let (m, e) = raw
                        .split_once('e')
                        .ok_or_else(|| serde::ser::Error::custom("invalid exponent"))?;
                    let e = e.parse::<i32>().map_err(serde::ser::Error::custom)?;
                    format!("{m}e{}{e}", if e >= 0 { "+" } else { "" })
                } else {
                    f.to_string()
                };
                serde_json::value::RawValue::from_string(number)
                    .map_err(serde::ser::Error::custom)?
                    .serialize(s)
            }
        }
    }
}

fn bundle_facts<S: serde::Serializer>(
    facts: &Option<std::collections::BTreeMap<String, Value>>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let value = serde_json::to_value(facts).map_err(serde::ser::Error::custom)?;
    serde::Serialize::serialize(&CanonicalFact { value: &value }, serializer)
}
fn serialized<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_string(v)
        .unwrap()
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}
fn pretty<T: serde::Serialize>(v: &T) -> String {
    crate::part_b::ordered_pretty(&serialized(v))
}
fn reports(dir: &str, b: &Bundle, r: &Value, inventory: Option<&Inventory>) -> Result<(), Failure> {
    let probes = b.probes.as_deref().unwrap_or_default();
    let rows = r["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            let (state, diagnostic) = probes
                .iter()
                .find(|p| c["id"] == p.capability_id)
                .map(|p| p.assessment(inventory))
                .unwrap_or(("unassessed", "COLLECT-003"));
            json!({
                "capabilityId": c["id"], "outcome": c["outcome"], "category": c["category"],
                "mappingMaximum": c["mappingMaximum"], "claimMaximum": c["claimMaximum"],
                "state": state, "diagnosticId": diagnostic
            })
        })
        .collect::<Vec<_>>();
    let complete = probes.len() == rows.len()
        && rows
            .iter()
            .all(|row| matches!(row["state"].as_str(), Some("complete" | "complete_zero")));
    let report = json!({"schemaVersion":"setjoin.exchange.report/v1","phase":b.phase,"replacementReady":false,"originDigest":b.origin_digest,"registryDigest":b.registry_digest,"complete":complete,"rows":rows});
    let manifest = json!({"schemaVersion":"setjoin.exchange.manifest/v1","originDigest":b.origin_digest,"registryDigest":b.registry_digest,"included":["report.json","report.html","receipt.json"],"omitted":["raw facts","identities","credentials","customer documents"]});
    let receipt = json!({"schemaVersion":"setjoin.exchange.receipt/v1","kind":"local-report","originDigest":b.origin_digest,"signatureStatus":if b.importable{"integrity_only_sha256"}else{"unsigned_fixture"},"importable":b.importable});
    for (name, mut v) in [
        ("report.json", report),
        ("manifest.json", manifest),
        ("receipt.json", receipt),
    ] {
        if let Some(inventory) = inventory {
            v["inventoryDigest"] = json!(inventory.digest);
        }
        crate::offline::private_new(
            &format!("{dir}/{name}"),
            format!("{}\n", json_text(&v, true)).as_bytes(),
        )?;
    }
    let mut html = String::from(concat!(
        r#"<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">"#,
        r#"<meta name="viewport" content="width=device-width, initial-scale=1">"#,
        "<title>Exchange replacement assessment</title><style>",
        "body{font:16px system-ui;max-width:1100px;margin:40px auto;padding:0 20px;color:#172033}",
        "table{width:100%;border-collapse:collapse}",
        "th,td{padding:10px;border-bottom:1px solid #ccd3dd;text-align:left}",
        ".warning{padding:16px;background:#fff4d6;border-left:4px solid #ad6b00}",
        "@media screen{body{margin-block:clamp(16px,4vw,40px);overflow-wrap:anywhere}",
        ".results{overflow-x:auto}.results:focus-visible{outline:3px solid #4a50d0}",
        "table{min-width:42rem}}",
        "</style></head><body><main>",
        r#"<h1>Exchange 替代评估 / Exchange replacement assessment</h1><p class="warning">"#,
    ));
    html.push_str(&escape(&b.phase));
    html.push_str("。未知不是零；本报告不构成替代就绪声明。</p><p>Origin digest: <code>");
    html.push_str(&escape(&b.origin_digest));
    if let Some(inventory) = inventory {
        html.push_str("</code></p><p>Inventory digest: <code>");
        html.push_str(&inventory.digest);
    }
    html.push_str(concat!(
        r#"</code></p><div class="results" role="region" tabindex="0" aria-label="Exchange 替代评估结果">"#,
        "<table><thead><tr><th>ID</th><th>Outcome</th><th>State</th></tr></thead><tbody>",
    ));
    for row in rows {
        html.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
            escape(row["capabilityId"].as_str().unwrap_or("")),
            escape(row["outcome"]["zh"].as_str().unwrap_or("")),
            escape(row["state"].as_str().unwrap_or(""))
        ));
    }
    html.push_str("</tbody></table></div></main></body></html>");
    crate::offline::private_new(&format!("{dir}/report.html"), html.as_bytes())
}
fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&#34;")
        .replace('\'', "&#39;")
        .replace('+', "&#43;")
}
fn mkdir(path: &str) -> Result<(), Failure> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|e| Failure::from(format!("mkdir {path}: {}", crate::flags::io_error(&e))).exit(2))
}
fn read_bundle(path: &str) -> Result<(Bundle, Vec<u8>), Failure> {
    let raw = crate::offline::bounded(path, 64 << 20)
        .map_err(|e| Failure::from(format!("IMPORT-003: {e}")).exit(5))?;
    let Object(mut b) = crate::offline::strict::<Object<Bundle>>(&raw)
        .map_err(|e| Failure::from(format!("IMPORT-003: {e}")).exit(5))?;
    if b.schema_version != "setjoin.exchange.bundle/v1" {
        return Err(Failure::from("IMPORT-001: unsupported bundle schema").exit(7));
    }
    let digest = std::mem::take(&mut b.origin_digest);
    let expected = crate::offline::digest(serialized(&b).as_bytes());
    b.origin_digest = digest;
    if b.origin_digest != expected {
        return Err(Failure::from("IMPORT-002: bundle digest mismatch").exit(5));
    }
    let r: Value = serde_json::from_slice(REGISTRY).unwrap();
    if b.registry_version != r["registryVersion"].as_i64().unwrap()
        || Some(b.registry_digest.as_str()) != r["sourceDigest"].as_str()
    {
        return Err(Failure::from("IMPORT-001: registry version/digest mismatch").exit(7));
    }
    if b.catalog_version != r["catalogVersion"].as_i64().unwrap() || b.phase != PHASE {
        return Err(Failure::from("IMPORT-001: catalog/phase mismatch").exit(7));
    }
    let cell = r["supportCells"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == b.support_cell_id);
    if cell.is_none_or(|c| {
        c["digest"] != b.support_cell_digest
            || c["collectorVersion"] != b.collector_version
            || c["catalogVersion"] != b.catalog_version
            || c["registryVersion"] != b.registry_version
    }) {
        return Err(Failure::from("IMPORT-001: support-cell/collector tuple mismatch").exit(7));
    }
    if !crate::offline::utc_second(&b.collected_at) {
        return Err(Failure::from("IMPORT-003: collectedAt must be canonical UTC RFC3339").exit(5));
    }
    let known = r["capabilities"].as_array().unwrap();
    let probes = b.probes.as_deref().unwrap_or_default();
    if probes.len() > known.len() {
        return Err(Failure::from("IMPORT-003: probe count exceeds registry denominator").exit(5));
    }
    let mut seen = std::collections::BTreeSet::new();
    for p in probes {
        if !known.iter().any(|c| c["id"] == p.capability_id) {
            return Err(Failure::from("IMPORT-003: unknown capability probe").exit(5));
        }
        if !seen.insert(&p.capability_id) {
            return Err(Failure::from("IMPORT-003: duplicate capability probe").exit(5));
        }
        if !matches!(
            p.state.as_str(),
            "complete" | "complete_zero" | "partial" | "failed" | "unassessed"
        ) {
            return Err(Failure::from("IMPORT-003: invalid terminal probe state").exit(5));
        }
        if !p.diagnostic_id.is_empty() && !diagnostic(&p.diagnostic_id) {
            return Err(Failure::from("IMPORT-003: invalid diagnostic ID").exit(5));
        }
        let facts = serde_json::to_value(&p.safe_facts).unwrap();
        if serialized(&p.safe_facts).len() > 64 << 10 || sensitive(&facts) {
            return Err(Failure::from("IMPORT-003: unsafe or oversized safeFacts").exit(5));
        }
    }
    if b.importable && seen.len() != known.len() {
        return Err(Failure::from(
            "COLLECT-003: importable bundle has an incomplete probe denominator",
        )
        .exit(4));
    }
    Ok((b, raw))
}
fn diagnostic(s: &str) -> bool {
    s.len() >= 2
        && s.len() <= 64
        && s.as_bytes()[0].is_ascii_uppercase()
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
}
fn sensitive(v: &Value) -> bool {
    match v {
        Value::Object(m) => m.iter().any(|(k, v)| {
            matches!(
                k.to_lowercase().replace(['_', '-'], "").as_str(),
                "credential"
                    | "password"
                    | "accesstoken"
                    | "refreshtoken"
                    | "privatekey"
                    | "messagebody"
                    | "rawidentity"
            ) || sensitive(v)
        }),
        Value::Array(a) => a.iter().any(sensitive),
        _ => false,
    }
}

fn api_exit(e: Failure) -> Failure {
    let code = match e.status {
        401 | 403 => 3,
        409 => 4,
        429 | 500..=599 => 6,
        0 => 6,
        _ => 10,
    };
    e.exit(code)
}
