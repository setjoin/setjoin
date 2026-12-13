//! Slice `smime` (#328): the admin trust-anchor routes and the user client-certificate status.
//! `smime_trust_anchors` is global, so a case stashes every row, seeds its own and `teardown`
//! puts the stash back. Certificates are fixed fixtures (`tests/conformance/mail-security/
//! smime-certs`). Check their complete stored metadata against those public inputs.
use super::{
    checks::{new_id, rows, utc_seconds, Case, Effects, Reply, MAIL_READ},
    Req, Seed,
};
use crate::common::BoxError;
use serde_json::{json, Value};
use setjoin_conformance::fixture::Account;
use sha2::{Digest, Sha256};

const BOUNDARY: &str = "XSMIMEORACLEBOUNDARY";
pub const A: &str = include_str!("../../../../tests/conformance/mail-security/smime-certs/a.pem");
pub const B: &str = include_str!("../../../../tests/conformance/mail-security/smime-certs/b.pem");
pub const C: &str = include_str!("../../../../tests/conformance/mail-security/smime-certs/c.pem");
pub const D: &str = include_str!("../../../../tests/conformance/mail-security/smime-certs/d.pem");
pub const OLD: &str =
    include_str!("../../../../tests/conformance/mail-security/smime-certs/old.pem");
pub const FUTURE: &str =
    include_str!("../../../../tests/conformance/mail-security/smime-certs/future.pem");
pub const NOCN: &str =
    include_str!("../../../../tests/conformance/mail-security/smime-certs/nocn.pem");
const KEY: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgC2pGDY0ZIGMQWFHg\nLCe8vS59NebOjL0n69B7ThNghzuhRANCAARZnvMH3hWt5eo+t7T5G81e9B3bQ8W9\nSlX4YECWE/MESQeca6W/BqfVid4r0iVCnnH1K8f7eQAaC4oVOoOWtNca\n-----END PRIVATE KEY-----\n";

/// Fixed validity dates (certificate fields) replaced by a readable token in every text.
/// A label that makes the caller a domain-scoped admin (`scoped` or `scoped-<variant>`).
pub fn is_scoped(label: &str) -> bool {
    label == "scoped" || label.starts_with("scoped-")
}

pub fn route(action: &str) -> (&'static str, &'static str) {
    match action {
        "list" => ("GET", "/admin/smime/trust-anchors"),
        "import" => ("POST", "/admin/smime/trust-anchors"),
        "delete" => ("DELETE", "/admin/smime/trust-anchors/{id}"),
        "cert-status" => ("GET", "/user/cert-status"),
        _ => panic!("unknown smime action {action}"),
    }
}

pub fn granted(action: &str) -> Vec<&'static str> {
    match action {
        "import" | "delete" => vec!["mail.security"],
        _ => vec!["mail.pipeline"],
    }
}

/// `(label, certificate, domain: None | Some(true = actor's domain, false = other's), created hour)`.
struct Row {
    label: &'static str,
    pem: &'static str,
    domain: Option<bool>,
    hour: i32,
    null_bounds: bool,
    null_cn: bool,
}
fn row(label: &'static str, pem: &'static str, domain: Option<bool>, hour: i32) -> Row {
    Row {
        label,
        pem,
        domain,
        hour,
        null_bounds: false,
        null_cn: false,
    }
}

async fn insert(
    owner: &tokio_postgres::Client,
    a: &Account,
    b: &Account,
    r: &Row,
) -> Result<i64, BoxError> {
    let cert = material(r.pem)?;
    let domain: Option<i64> = r.domain.map(|mine| if mine { a.domain } else { b.domain });
    let created = format!("2026-10-01 {:02}:00:00+00", r.hour);
    let row = owner
        .query_one(
            "INSERT INTO smime_trust_anchors(label,cert_pem,subject_cn,fingerprint,domain_id,not_before,not_after,created_at,created_by) \
             VALUES($1,$2,$3,$4,$5,CASE WHEN $6 THEN NULL ELSE to_timestamp($7::bigint) END,CASE WHEN $6 THEN NULL ELSE to_timestamp($8::bigint) END,$9::text::timestamptz,$10) RETURNING id",
            &[
                &r.label,
                &cert.pem,
                &(if r.null_cn { None } else { Some(cert.subject_cn.clone()) }),
                &cert.fingerprint,
                &domain,
                &r.null_bounds,
                &cert.not_before,
                &cert.not_after,
                &created,
                &a.user,
            ],
        )
        .await?;
    Ok(row.get(0))
}

pub async fn seed(
    owner: &tokio_postgres::Client,
    a: &Account,
    b: &Account,
    action: &str,
    label: &str,
) -> Result<Seed, BoxError> {
    let stash: Vec<String> = owner
        .query("SELECT to_jsonb(s)::text FROM smime_trust_anchors s", &[])
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    owner
        .batch_execute("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM smime_trust_anchors; COMMIT;")
        .await?;
    let mut vars = std::collections::BTreeMap::new();
    let rows: Vec<Row> = match (action, label) {
        ("cert-status", "foreign") => vec![row("ca-c", C, Some(false), 3)],
        ("list", "empty") | ("import", _) | ("cert-status", _) => vec![],
        ("list", "null-bounds") => vec![
            row("ca-a", A, None, 1),
            Row {
                null_bounds: true,
                ..row("no-bounds", D, None, 2)
            },
            row("ca-c", C, Some(false), 3),
        ],
        ("list", "html") => vec![
            row("<&>\"quoted\" label", B, None, 1),
            Row {
                null_cn: true,
                ..row("no-cn", NOCN, Some(true), 2)
            },
            row("cn-last", C, None, 3),
        ],
        ("list", _) => vec![
            row("ca-a", A, None, 1),
            row("ca-b", B, Some(true), 2),
            row("ca-c", C, Some(false), 3),
            row("ca-d", D, None, 4),
        ],
        ("delete", _) => vec![
            row("global", A, None, 1),
            row("actor-domain", B, Some(true), 2),
            row("other-domain", C, Some(false), 3),
        ],
        _ => vec![],
    };
    let mut ids = vec![];
    for r in &rows {
        ids.push(insert(owner, a, b, r).await?);
    }
    if action == "import" && matches!(label, "existing" | "scoped" | "invalid-label-utf8") {
        insert(owner, a, b, &row("old-label", A, None, 1)).await?;
    }
    if action == "import" && label == "scoped-existing" {
        insert(owner, a, b, &row("old-label", A, Some(false), 1)).await?;
    }
    if action == "delete" {
        vars.insert("global", ids[0]);
        vars.insert("actor", ids[1]);
        vars.insert("other", ids[2]);
    }
    Ok(Seed {
        stash,
        directory: None,
        vars,
    })
}

pub async fn teardown(owner: &tokio_postgres::Client, seed: &Seed) -> Result<(), BoxError> {
    owner
        .batch_execute(
            "BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM smime_trust_anchors;",
        )
        .await?;
    for row in &seed.stash {
        owner
            .execute("INSERT INTO smime_trust_anchors SELECT * FROM jsonb_populate_record(NULL::smime_trust_anchors, $1::text::jsonb)", &[row])
            .await?;
    }
    owner.batch_execute("COMMIT;").await?;
    Ok(())
}

fn multipart(parts: &[(&str, Option<&str>, &str)]) -> String {
    let mut out = String::new();
    for (name, file, content) in parts {
        out += &format!("--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{name}\"");
        if let Some(file) = file {
            out += &format!("; filename=\"{file}\"");
        }
        out += &format!("\r\n\r\n{content}\r\n");
    }
    out + &format!("--{BOUNDARY}--\r\n")
}

fn certs(parts: &[&str]) -> String {
    parts.concat()
}

pub fn request(action: &str, label: &str, seed: &Seed) -> Req {
    let (_, pattern) = route(action);
    let mut headers: Vec<(String, String)> = vec![];
    let mut query = String::new();
    let mut path = pattern.to_string();
    let form = |headers: &mut Vec<(String, String)>, parts: &[(&str, Option<&str>, &str)]| {
        headers.push((
            "content-type".into(),
            format!("multipart/form-data; boundary={BOUNDARY}"),
        ));
        multipart(parts)
    };
    let body = match (action, label) {
        ("import", l) => match l {
            l if l.starts_with("strict-") => form(&mut headers, &[("cert", Some("strict.pem"), &super::certificates::pem(&l[7..]))]),
            "duplicate-extension" => form(&mut headers, &[("cert", Some("duplicate.pem"), include_str!("../../../../tests/conformance/mail-security/smime-certs/duplicate-extension.pem"))]),
            "success" | "repeat" | "denied" | "scoped" | "existing" | "existing-scoped" => form(
                &mut headers,
                &[("label", None, "Corp CA"), ("cert", Some("ca.pem"), A)],
            ),
            "success-no-label" => form(&mut headers, &[("cert", Some("ca.pem"), A)]),
            "success-label-trim" => form(
                &mut headers,
                &[
                    ("label", None, " \t Spaced Label \r\n"),
                    ("cert", Some("ca.pem"), A),
                ],
            ),
            "blank-label" => form(
                &mut headers,
                &[("label", None, "  "), ("cert", Some("ca.pem"), A)],
            ),
            "invalid-label-utf8" => {
                // A would be renamed and B inserted if this label reached the reducer.
                query = "?label=fallback".into();
                form(
                    &mut headers,
                    &[("cert", Some("bundle.pem"), &certs(&[A, B])), ("label", None, "bad-label")],
                )
            }
            "invalid-repeated-label-utf8" => form(
                &mut headers,
                &[("label", None, "first"), ("label", None, "bad-label"), ("cert", Some("ca.pem"), A)],
            ),
            "invalid-query-label-utf8" => {
                query = "?label=bad-%E2%82".into();
                form(&mut headers, &[("cert", Some("ca.pem"), A)])
            }
            "label-in-query" => {
                query = "?label=from-query".into();
                form(
                    &mut headers,
                    &[("label", None, "from-body"), ("cert", Some("ca.pem"), A)],
                )
            }
            "label-first-wins" => form(
                &mut headers,
                &[
                    ("label", None, "first"),
                    ("label", None, "second"),
                    ("cert", Some("ca.pem"), A),
                ],
            ),
            "label-html" => form(
                &mut headers,
                &[
                    ("label", None, "<b>&\u{e9}\u{2028}</b>"),
                    ("cert", Some("ca.pem"), B),
                ],
            ),
            "cn-last" => form(
                &mut headers,
                &[("label", None, "cn"), ("cert", Some("c.pem"), C)],
            ),
            "no-cn" => form(
                &mut headers,
                &[("label", None, "nocn"), ("cert", Some("n.pem"), NOCN)],
            ),
            "future" => form(
                &mut headers,
                &[("label", None, "future"), ("cert", Some("f.pem"), FUTURE)],
            ),
            "bundle" => form(
                &mut headers,
                &[
                    ("label", None, "bundle"),
                    ("cert", Some("b.pem"), &certs(&[A, B, C])),
                ],
            ),
            "bundle-expired-last" => form(
                &mut headers,
                &[
                    ("label", None, "bundle"),
                    ("cert", Some("b.pem"), &certs(&[A, OLD])),
                ],
            ),
            "expired" => form(
                &mut headers,
                &[("label", None, "old"), ("cert", Some("o.pem"), OLD)],
            ),
            "expired-first" => form(
                &mut headers,
                &[
                    ("label", None, "old"),
                    ("cert", Some("o.pem"), &certs(&[OLD, A])),
                ],
            ),
            "not-multipart" => "{}".to_string(),
            "no-boundary" => {
                headers.push(("content-type".into(), "multipart/form-data".into()));
                "x".into()
            }
            "empty-body" => {
                headers.push((
                    "content-type".into(),
                    format!("multipart/form-data; boundary={BOUNDARY}"),
                ));
                String::new()
            }
            "missing-cert" => form(
                &mut headers,
                &[("label", None, "x"), ("other", Some("o.pem"), A)],
            ),
            "cert-not-file" => form(&mut headers, &[("cert", None, A)]),
            "empty-file-name" => form(&mut headers, &[("cert", Some(""), A)]),
            "empty-cert" => form(&mut headers, &[("cert", Some("e.pem"), "")]),
            "garbage" => form(
                &mut headers,
                &[("cert", Some("g.pem"), "not a certificate")],
            ),
            "key-block" => form(&mut headers, &[("cert", Some("k.pem"), KEY)]),
            "trailing-junk" => form(
                &mut headers,
                &[("cert", Some("t.pem"), &certs(&[A, "junk after\n"]))],
            ),
            "trailing-space" => form(
                &mut headers,
                &[("cert", Some("t.pem"), &certs(&[A, "\n  \n\t\n"]))],
            ),
            "leading-junk" => form(
                &mut headers,
                &[("cert", Some("l.pem"), &certs(&["leading text\n", A]))],
            ),
            "crlf" => form(
                &mut headers,
                &[("cert", Some("c.pem"), &A.replace('\n', "\r\n"))],
            ),
            "no-final-newline" => form(&mut headers, &[("cert", Some("n.pem"), A.trim_end())]),
            "pem-headers" => form(
                &mut headers,
                &[(
                    "cert",
                    Some("h.pem"),
                    &A.replacen(
                        "-----BEGIN CERTIFICATE-----\n",
                        "-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\n\n",
                        1,
                    ),
                )],
            ),
            "bad-base64" => form(
                &mut headers,
                &[("cert", Some("b.pem"), &A.replacen("MII", "M!I", 1))],
            ),
            "trailing-der" => {
                // A valid base64 body whose DER carries bytes after the certificate.
                let der: Vec<u8> = {
                    use base64::Engine as _;
                    let body: String = A.lines().filter(|l| !l.starts_with("-----")).collect();
                    let mut der = base64::engine::general_purpose::STANDARD
                        .decode(body)
                        .unwrap();
                    der.extend_from_slice(&[0, 1, 2]);
                    der
                };
                let pem = {
                    use base64::Engine as _;
                    format!(
                        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                        base64::engine::general_purpose::STANDARD.encode(der)
                    )
                };
                form(&mut headers, &[("cert", Some("t.pem"), &pem)])
            }
            "other-block-type" => form(
                &mut headers,
                &[(
                    "cert",
                    Some("x.pem"),
                    &A.replace("CERTIFICATE", "X509 CERTIFICATE"),
                )],
            ),
            "too-large" => {
                form(
                    &mut headers,
                    &[("cert", Some("big.pem"), &"A".repeat((1 << 20) + 1))],
                )
            }
            "bad-query" => {
                query = "?x=%zz".into();
                form(&mut headers, &[("cert", Some("ca.pem"), A)])
            }
            "semicolon-query" => {
                query = "?a=1;b=2".into();
                form(&mut headers, &[("cert", Some("ca.pem"), A)])
            }
            _ => form(
                &mut headers,
                &[("label", None, "Corp CA"), ("cert", Some("ca.pem"), A)],
            ),
        },
        ("delete", l) => {
            let id = match l {
                "bad-id" => "abc".to_string(),
                "overflow-id" => "99999999999999999999".to_string(),
                "negative-id" => "-5".to_string(),
                "plus-id" => format!("+{}", seed.vars["global"]),
                "not-found" => "999999999".to_string(),
                "scoped-own" | "other-domain" => seed.vars["other"].to_string(),
                "scoped-foreign" | "global-deletes-scoped" | "actor-domain" => {
                    seed.vars["actor"].to_string()
                }
                _ => seed.vars["global"].to_string(),
            };
            path = format!("/admin/smime/trust-anchors/{id}");
            String::new()
        }
        _ => String::new(),
    };
    if label == "ignored-query" {
        query = "?limit=-1&x=%zz".into();
    }
    Req {
        path,
        query,
        body,
        headers,
    }
}

/// Keep the multipart envelope and valid certificate chain intact while
/// transmitting a truncated three-byte sequence in the text field (#760).
pub fn wire_body(label: &str, body: String) -> Result<Vec<u8>, BoxError> {
    if !matches!(label, "invalid-label-utf8" | "invalid-repeated-label-utf8") {
        return Ok(body.into_bytes());
    }
    let (prefix, suffix) = body.split_once("bad-label").ok_or("missing label field")?;
    Ok([prefix.as_bytes(), b"bad-\xe2\x82", suffix.as_bytes()].concat())
}

pub(crate) struct Material {
    pem: String,
    pub subject_cn: String,
    pub issuer_cn: String,
    fingerprint: String,
    pub not_before: i64,
    pub not_after: i64,
}

/// Only called on known good public certificates. Each input file contains
/// one canonical PEM block. Compute its metadata without asking the HTTP
/// handler or the product's chain validation code.
pub(crate) fn material(pem: &str) -> Result<Material, BoxError> {
    let (_, block) = x509_parser::pem::parse_x509_pem(pem.as_bytes())
        .map_err(|_| "invalid certificate fixture")?;
    let (_, cert) = x509_parser::parse_x509_certificate(&block.contents)
        .map_err(|_| "unreadable certificate fixture")?;
    fn cn(subject: &x509_parser::x509::X509Name<'_>) -> Result<String, BoxError> {
        Ok(if let Some(name) = subject.iter_common_name().last() {
            let value = name.attr_value();
            match value.tag().0 {
                30 => {
                    let (pairs, remainder) = value.data.as_chunks::<2>();
                    if !remainder.is_empty() {
                        return Err("odd length certificate BMPString".into());
                    }
                    let chars = pairs
                        .iter()
                        .copied()
                        .map(u16::from_be_bytes)
                        .collect::<Vec<_>>();
                    String::from_utf16(&chars)?
                        .trim_end_matches('\0')
                        .to_owned()
                }
                20 => value.data.iter().copied().map(char::from).collect(),
                _ => std::str::from_utf8(value.data)?.to_owned(),
            }
        } else {
            String::new()
        })
    }
    Ok(Material {
        pem: pem.to_owned(),
        subject_cn: cn(cert.subject())?,
        issuer_cn: cn(cert.issuer())?,
        fingerprint: format!("{:x}", Sha256::digest(&block.contents)),
        not_before: cert.validity().not_before.timestamp(),
        not_after: cert.validity().not_after.timestamp(),
    })
}

pub async fn snapshot(owner: &tokio_postgres::Client) -> Result<Value, BoxError> {
    Ok(
        json!({"anchors":super::rows(owner,"SELECT to_jsonb(a)::text FROM smime_trust_anchors a ORDER BY id").await?}),
    )
}

/// Two domains may legitimately have a copy of the same public certificate.
/// A scoped deletion must identify a specific row in the caller's domain.
pub async fn seed_same_certificate(
    owner: &tokio_postgres::Client,
    a: &Account,
    b: &Account,
) -> Result<(), BoxError> {
    insert(owner, a, b, &row("same-public-anchor", B, Some(false), 4)).await?;
    Ok(())
}

pub fn detect_missing_foreign_anchor(case: &Case<'_>, effects: &Effects) -> Result<(), BoxError> {
    // Check the real scoped request, then prove the same state comparison
    // rejects loss of the protected row without modifying a live predicate.
    use setjoin_conformance::check::same;
    same("committed state", &effects.rows, case.after)?;
    let mut changed = case.after.clone();
    let protected = case.seed.vars["actor"];
    changed["anchors"]
        .as_array_mut()
        .ok_or("missing anchors")?
        .retain(|r| r["id"] != protected);
    if same("committed state", &effects.rows, &changed).is_ok() {
        return Err("missing protected anchor went undetected".into());
    }
    Ok(())
}

pub fn expect(case: &Case<'_>, effects: &mut Effects) -> Result<Reply, BoxError> {
    if case.label == "denied" {
        return Ok(case.denied(
            effects,
            if case.action == "list" {
                MAIL_READ
            } else {
                "mail.security"
            },
        ));
    }
    if matches!(
        case.label,
        "bad-query" | "ignored-query" | "invalid-query-label-utf8"
    ) {
        return Ok(Reply::problem(400, "invalid URL encoding"));
    }
    match case.action {
        "list" => {
            let mut anchors = Vec::new();
            for row in rows(&case.before["anchors"])?.iter().rev() {
                if is_scoped(case.label)
                    && !row["domain_id"].is_null()
                    && row["domain_id"] != case.b.domain
                {
                    continue;
                }
                let optional = |name: &str| {
                    (!row[name].is_null())
                        .then(|| utc_seconds(&row[name]))
                        .transpose()
                };
                anchors.push(json!({
                    "id":row["id"],"label":row["label"],"subjectCn":row["subject_cn"].as_str().unwrap_or_default(),
                    "fingerprint":row["fingerprint"],"domainId":row["domain_id"],
                    "notBefore":optional("not_before")?,"notAfter":optional("not_after")?,"createdAt":utc_seconds(&row["created_at"])?
                }));
            }
            Ok(Reply::json(200, json!({"anchors":anchors})))
        }
        "delete" => {
            if matches!(case.label, "bad-id" | "overflow-id") {
                return Ok(Reply::problem(400, "invalid id"));
            }
            effects.receipt = Some("smime.anchor.delete");
            if case.repeat
                || matches!(
                    case.label,
                    "scoped-global-row" | "scoped-foreign" | "not-found" | "negative-id"
                )
            {
                return Ok(Reply::problem(404, "trust anchor not found"));
            }
            let target = match case.label {
                "scoped-own" | "other-domain" => "other",
                "global-deletes-scoped" | "actor-domain" => "actor",
                _ => "global",
            };
            let id = case.seed.vars[target];
            effects.rows["anchors"]
                .as_array_mut()
                .ok_or("missing anchors")?
                .retain(|r| r["id"] != id);
            effects.notify("smime_trust_changed", json!("1"));
            Ok(Reply::json(200, json!({"ok":true})))
        }
        "import" => import(case, effects),
        "cert-status" => Ok(Reply::json(200, json!({"status":"none"}))),
        _ => Err("unrecognized certificate case".into()),
    }
}

fn import(case: &Case<'_>, effects: &mut Effects) -> Result<Reply, BoxError> {
    let invalid = || Reply::problem(400, "not a valid PEM certificate");
    let strict;
    let (label, certs): (&str, &[&str]) = match case.label {
        "not-multipart"
        | "no-boundary"
        | "empty-body"
        | "too-large"
        | "semicolon-query"
        | "invalid-label-utf8"
        | "invalid-repeated-label-utf8" => return Ok(Reply::problem(400, "failed to parse form")),
        "missing-cert" | "cert-not-file" | "empty-file-name" => {
            return Ok(Reply::problem(400, "missing cert file"))
        }
        "expired" | "expired-first" => {
            return Ok(Reply::problem(400, "certificate is already expired"))
        }
        "empty-cert"
        | "garbage"
        | "key-block"
        | "trailing-junk"
        | "bad-base64"
        | "trailing-der"
        | "duplicate-extension" => return Ok(invalid()),
        "success" | "existing" | "scoped" | "scoped-existing" | "repeat" => ("Corp CA", &[A]),
        "success-label-trim" => ("Spaced Label", &[A]),
        "label-in-query" => ("from-body", &[A]),
        "label-first-wins" => ("first", &[A]),
        "label-html" => ("<b>&é\u{2028}</b>", &[B]),
        "cn-last" => ("cn", &[C]),
        "no-cn" => ("nocn", &[NOCN]),
        "future" => ("future", &[FUTURE]),
        "bundle" => ("bundle", &[A, B, C]),
        "bundle-expired-last" => ("bundle", &[A, OLD]),
        "success-no-label" | "blank-label" | "trailing-space" | "leading-junk" | "crlf"
        | "no-final-newline" | "pem-headers" | "other-block-type" => ("imported", &[A]),
        l if l.starts_with("strict-") => {
            let name = &l[7..];
            let fixture = super::certificates::cases()
                .into_iter()
                .find(|c| c.name == name)
                .ok_or("unknown certificate fixture")?;
            if fixture.rejected {
                return Ok(invalid());
            }
            strict = super::certificates::pem(name);
            ("imported", &[strict.as_str()])
        }
        other => return Err(format!("unknown trust import {other}").into()),
    };
    let domain = json!(is_scoped(case.label).then_some(case.b.domain));
    let mut first = None;
    let time = |seconds| -> Result<Value, BoxError> {
        Ok(json!(jiff::Timestamp::from_second(seconds)?
            .to_string()
            .replace('Z', "+00:00")))
    };
    for pem in certs {
        let cert = material(pem)?;
        first.get_or_insert_with(|| cert.fingerprint.clone());
        let same = |r: &&Value| r["fingerprint"] == cert.fingerprint && r["domain_id"] == domain;
        let anchors = effects.rows["anchors"]
            .as_array_mut()
            .ok_or("missing anchors")?;
        if let Some(prior) = anchors.iter().position(|r| same(&r)) {
            anchors[prior]["label"] = json!(label);
            continue;
        }
        let stored = rows(&case.after["anchors"])?
            .iter()
            .find(same)
            .ok_or("missing imported certificate")?;
        let id = new_id(stored, &case.before["anchors"])?;
        anchors.push(json!({"id":id,"label":label,"cert_pem":cert.pem,"subject_cn":cert.subject_cn,
            "fingerprint":cert.fingerprint,"domain_id":domain,"not_before":time(cert.not_before)?,
            "not_after":time(cert.not_after)?,"created_by":case.a.user,"created_at":case.generated(&stored["created_at"])?}));
    }
    effects.receipt = Some("smime.anchor.import");
    effects.notify("smime_trust_changed", json!("1"));
    Ok(Reply::json(
        200,
        json!({"ok":true,"fingerprint":first.ok_or("empty valid chain")?}),
    ))
}
