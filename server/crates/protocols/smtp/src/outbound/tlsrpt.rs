//! Best-effort session aggregation; report submission belongs to #323.
use crate::mail_auth::{Dns, DnsType};
use setjoin_pg::{workers::WorkerDatabase, Type};
use std::sync::Arc;

pub(super) struct Reporter {
    db: WorkerDatabase,
    dns: Arc<dyn Dns>,
}
impl Reporter {
    pub fn new(db: WorkerDatabase, dns: Arc<dyn Dns>) -> Self {
        Self { db, dns }
    }
    pub async fn discover(&self, domain: &str) -> String {
        if let Ok(records) = self
            .dns
            .lookup(DnsType::Txt, &format!("_smtp._tls.{domain}"))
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
    pub async fn record(&self, domain: &str, host: &str, uri: &str, error: Option<&str>) {
        let result = classify_tls_error(error);
        let date = jiff::Timestamp::now()
            .to_zoned(jiff::tz::TimeZone::UTC)
            .date()
            .to_string();
        let failure = error.unwrap_or("");
        match self.db.connect_session().await {
            Ok(connection) => {
                if let Err(err) = connection.query("INSERT INTO tls_rpt_sessions(policy_domain,mx_host,mx_ip,result,failure_reason,report_uri,report_date,session_count) VALUES($1,$2,'',$3,$4,$5,$6::date,1) ON CONFLICT(policy_domain,mx_host,mx_ip,result,report_date) DO UPDATE SET session_count=tls_rpt_sessions.session_count+1",&[(&domain,Type::TEXT),(&host,Type::TEXT),(&result,Type::TEXT),(&failure,Type::TEXT),(&uri,Type::TEXT),(&date,Type::TEXT)]).await {
                    eprintln!("tls-rpt: failed to record session domain={domain} host={host} result={result}: {err}");
                }
            }
            Err(err) => {
                eprintln!("tls-rpt: failed to connect for session recording domain={domain}: {err}");
            }
        }
    }
}

/// RFC 8460 §3 TXT record discovery: requires exact `v=TLSRPTv1` before `;`
/// (rejecting malformed version suffixes like `v=TLSRPTv1junk`, #282 item 10).
pub(crate) fn parse_tlsrpt_txt(raw: &str) -> Option<String> {
    let txt = raw.trim();
    let (first, rest) = txt.split_once(';')?;
    if first.trim() != "v=TLSRPTv1" {
        return None;
    }
    for part in rest.split(';') {
        if let Some(uri) = part.trim().strip_prefix("rua=") {
            let uri = uri.trim();
            if !uri.is_empty() {
                return Some(uri.into());
            }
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
