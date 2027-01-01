//! Best-effort session aggregation; report submission belongs to #323.
use crate::mail_auth::{Dns, DnsType};
use setjoin_pg::{Type, WorkerPool};
use std::sync::Arc;

fn tlsrpt_dns_name(domain: &str) -> String {
    format!("_smtp._tls.{}", domain.to_ascii_lowercase())
}

const RECORD_SESSION: &str = "INSERT INTO public.tls_rpt_sessions(
    policy_domain, mx_host, mx_ip, result, failure_reason, report_uri, report_date, session_count,
    policy_type, policy_evidence
) VALUES ($1, $2, '', $3, $4, $5, $6::date, 1, $7, $8::jsonb)
ON CONFLICT (policy_domain, mx_host, mx_ip, result, report_date, policy_type,
    sha256(jsonb_send(policy_evidence))) DO UPDATE SET
    session_count = tls_rpt_sessions.session_count + 1,
    report_uri = COALESCE(NULLIF(tls_rpt_sessions.report_uri, ''), EXCLUDED.report_uri)
WHERE tls_rpt_sessions.policy_evidence = $8::jsonb
RETURNING id";

pub(super) struct Reporter {
    db: WorkerPool,
    dns: Arc<dyn Dns>,
}
impl Reporter {
    pub fn new(db: WorkerPool, dns: Arc<dyn Dns>) -> Self {
        Self { db, dns }
    }
    pub async fn discover(&self, domain: &str) -> String {
        if let Ok(records) = self
            .dns
            .lookup(DnsType::Txt, &tlsrpt_dns_name(domain))
            .await
        {
            for txt in records {
                if let Some(uri) = parse_tlsrpt_txt(&txt) {
                    return uri;
                }
            }
        }
        String::new()
    }
    pub async fn record(
        &self,
        domain: &str,
        host: &str,
        uri: &str,
        error: Option<&str>,
        tlsa: Option<Vec<String>>,
        mta: Option<&super::mtasts::Policy>,
    ) {
        let (kind, lines, hosts) = match (tlsa, mta) {
            (Some(lines), _) => ("tlsa", lines, Vec::new()),
            (None, Some(sts)) if sts.mode != "none" => {
                let (lines, hosts) = sts.report_fields();
                ("sts", lines, hosts)
            }
            _ => ("no-policy-found", Vec::new(), Vec::new()),
        };
        if host.ends_with("..")
            || crate::tls_rpt_parse_guard::validate_policy_fields(kind, &lines, &hosts).is_err()
        {
            eprintln!("tls-rpt: skipping session with unrepresentable policy evidence");
            return;
        }
        let evidence = serde_json::json!({"policy_string": lines, "mx_host": hosts}).to_string();
        let domain = domain.to_ascii_lowercase();
        let host = host.strip_suffix('.').unwrap_or(host);
        let result = classify_tls_error(error);
        let date = jiff::Timestamp::now()
            .to_zoned(jiff::tz::TimeZone::UTC)
            .date()
            .to_string();
        let failure = error.unwrap_or("");
        let recorded = crate::worker_query(
            &self.db,
            RECORD_SESSION,
            &[
                (&domain, Type::TEXT),
                (&host, Type::TEXT),
                (&result, Type::TEXT),
                (&failure, Type::TEXT),
                (&uri, Type::TEXT),
                (&date, Type::TEXT),
                (&kind, Type::TEXT),
                (&evidence, Type::TEXT),
            ],
        )
        .await;
        let err = match recorded {
            Ok(rows) if rows.len() == 1 => return,
            Ok(_) => "session evidence conflict".to_owned(),
            Err(err) => err,
        };
        eprintln!(
            "tls-rpt: failed to record session domain={domain} host={host} result={result}: {err}"
        );
    }
}

/// RFC 8460 §3 TXT record discovery: requires exact `v=TLSRPTv1` before `;`
/// (rejecting malformed version suffixes like `v=TLSRPTv1junk`, #282 item 10).
pub(crate) fn parse_tlsrpt_txt(raw: &str) -> Option<String> {
    const MAX_TXT_BYTES: usize = 4096;
    const MAX_RUA_URIS: usize = 5;
    const MAX_URI_BYTES: usize = 512;
    if raw.len() > MAX_TXT_BYTES {
        return None;
    }
    let txt = raw.trim();
    let (first, rest) = txt.split_once(';')?;
    if first.trim() != "v=TLSRPTv1" {
        return None;
    }
    for part in rest.split(';') {
        if let Some(list) = part.trim().strip_prefix("rua=") {
            let list = list.trim();
            if list.is_empty() {
                continue;
            }
            // The report worker tries each destination in order. Bound the
            // entire list before persisting it, without truncating a URI.
            for (index, uri) in list.split(',').map(str::trim).enumerate() {
                if index >= MAX_RUA_URIS || uri.is_empty() || uri.len() > MAX_URI_BYTES {
                    return None;
                }
            }
            return Some(list.into());
        }
    }
    None
}

/// RFC 8460 §4.3 failure classification (#282 item 11).
pub(crate) fn classify_tls_error(error: Option<&str>) -> &'static str {
    let Some(s) = error else {
        return "success";
    };
    let lower = s.to_ascii_lowercase();
    if lower.contains("dane:") {
        if lower.contains("does not match") || lower.contains("tlsa mismatch") {
            return "tlsa-invalid";
        }
        if lower.contains("dnssec") {
            return "dnssec-invalid";
        }
        return "dane-required";
    }
    if lower.contains("starttls") || lower.contains("tls required but not offered") {
        return "starttls-not-supported";
    }
    if lower.contains("not valid for")
        || lower.contains("hostname")
        || lower.contains("host mismatch")
        || lower.contains("notvalidforname")
    {
        return "certificate-host-mismatch";
    }
    if lower.contains("expired") || lower.contains("not yet valid") || lower.contains("notvalidyet")
    {
        return "certificate-expired";
    }
    if lower.contains("unknown issuer")
        || lower.contains("unknownissuer")
        || lower.contains("untrusted")
        || lower.contains("unknown authority")
    {
        return "certificate-not-trusted";
    }
    "validation-failure"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tlsrpt_discovery_lowercases_only_ascii_in_dns_name() {
        assert_eq!(
            tlsrpt_dns_name("Mx.ExAmPlE.TEST"),
            "_smtp._tls.mx.example.test"
        );
        assert_eq!(tlsrpt_dns_name("BÜCHER.Test"), "_smtp._tls.bÜcher.test");
    }

    #[test]
    fn tlsrpt_upsert_counts_sessions_and_keeps_first_nonempty_uri() {
        let (_, update) = RECORD_SESSION.split_once("DO UPDATE SET").unwrap();
        assert!(update.contains("session_count = tls_rpt_sessions.session_count + 1"));
        assert!(update.contains(
            "report_uri = COALESCE(NULLIF(tls_rpt_sessions.report_uri, ''), EXCLUDED.report_uri)"
        ));
    }

    #[test]
    fn tlsrpt_txt_requires_exact_version_tag() {
        assert_eq!(
            parse_tlsrpt_txt("v=TLSRPTv1; rua=https://reports.example.test"),
            Some("https://reports.example.test".into())
        );
        assert_eq!(
            parse_tlsrpt_txt("v=TLSRPTv1junk; rua=mailto:ops@example.test"),
            None
        );
        assert_eq!(parse_tlsrpt_txt("rua=mailto:ops@example.test"), None);
    }

    #[test]
    fn tlsrpt_txt_bounds_rua_before_storage() {
        let prefix = "https://reports.example.test/";
        let uri = format!("{prefix}{}", "a".repeat(512 - prefix.len()));
        let list = [uri.as_str(); 5].join(", ");
        assert_eq!(
            parse_tlsrpt_txt(&format!("v=TLSRPTv1; rua= ; rua={list}")).as_deref(),
            Some(list.as_str())
        );
        for invalid in [
            format!("{list},mailto:extra@example.test"),
            format!("mailto:ops@example.test,{uri}x"),
            format!("{uri},,mailto:ops@example.test"),
        ] {
            assert_eq!(
                parse_tlsrpt_txt(&format!("v=TLSRPTv1; rua={invalid}")),
                None
            );
        }
        let padded = format!("v=TLSRPTv1; rua={uri}{}", " ".repeat(4096));
        assert_eq!(parse_tlsrpt_txt(&padded), None);
    }

    #[test]
    fn classify_tls_error_maps_rfc_8460_categories() {
        assert_eq!(classify_tls_error(None), "success");
        assert_eq!(
            classify_tls_error(Some(
                "DANE: certificate does not match the authenticated TLSA records"
            )),
            "tlsa-invalid"
        );
        assert_eq!(
            classify_tls_error(Some("DANE: DNSSEC bogus signature")),
            "dnssec-invalid"
        );
        assert_eq!(
            classify_tls_error(Some(
                "DANE: server mx.test unreachable — TLSA lookup failed"
            )),
            "dane-required"
        );
        assert_eq!(
            classify_tls_error(Some("TLS required but not offered by mx.test")),
            "starttls-not-supported"
        );
        assert_eq!(
            classify_tls_error(Some("certificate is not valid for name mx.test")),
            "certificate-host-mismatch"
        );
        assert_eq!(
            classify_tls_error(Some("certificate has expired")),
            "certificate-expired"
        );
        assert_eq!(
            classify_tls_error(Some("certificate signed by unknown authority")),
            "certificate-not-trusted"
        );
        assert_eq!(
            classify_tls_error(Some("unexpected handshake EOF")),
            "validation-failure"
        );
    }
}
