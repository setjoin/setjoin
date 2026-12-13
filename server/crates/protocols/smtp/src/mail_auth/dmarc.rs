//! DMARC policy discovery, alignment, deterministic sampling and best-effort
//! report accounting. Owner-approved security fixes 2026-11-05 (#492, #493):
//! The organizational domain follows the public suffix list. Omitted alignment
//! settings are relaxed. The organizational policy's sp= applies to subdomains.
//! Multiple DMARC records end discovery without a policy (RFC 7489 §6.6.3).
use super::{DkimVerification, Dns, DnsError, DnsType};
use mail_auth::{
    common::parse::TxtRecordParser,
    dmarc::{Alignment, Dmarc, Policy},
};
use setjoin_pg::{Type, WorkerPool};
use sha2::{Digest, Sha256};

struct Record {
    policy: Policy,
    pct: i64,
    adkim: Alignment,
    aspf: Alignment,
    rua: String,
    temporary: bool,
}
impl Default for Record {
    fn default() -> Self {
        Self {
            policy: Policy::None,
            pct: 100,
            adkim: Alignment::Relaxed,
            aspf: Alignment::Relaxed,
            rua: String::new(),
            temporary: false,
        }
    }
}
pub(crate) struct Outcome {
    pub result: &'static str,
    pub quarantine: bool,
    pub reject: bool,
}
impl Default for Outcome {
    fn default() -> Self {
        Self {
            result: "none",
            quarantine: false,
            reject: false,
        }
    }
}
/// Organizational (registrable) domain by the public-suffix list. A name that is
/// itself a public suffix has no registrable parent and stands for itself.
fn org(domain: &str) -> &str {
    psl::domain_str(domain.trim_end_matches('.')).unwrap_or(domain)
}
fn aligned(child: &str, parent: &str, mode: &Alignment) -> bool {
    let (child, parent) = (child.to_lowercase(), parent.to_lowercase());
    let strict = *mode == Alignment::Strict;
    if strict {
        child == parent
    } else {
        org(&child) == org(&parent)
    }
}
fn raw_rua(value: &str) -> String {
    value
        .split(';')
        .filter_map(|part| part.trim().split_once('='))
        .find(|(k, _)| k.trim() == "rua")
        .map_or_else(String::new, |(_, v)| v.trim().to_owned())
}
async fn lookup(dns: &dyn Dns, domain: &str) -> Option<Record> {
    let domain = domain.strip_suffix('.').unwrap_or(domain);
    let organization = org(domain);
    let mut domains = vec![domain];
    if domain != organization && !organization.is_empty() {
        domains.push(organization)
    }
    for candidate in domains {
        if candidate.is_empty() {
            continue;
        }
        let txt = match dns
            .lookup(DnsType::Txt, &format!("_dmarc.{candidate}"))
            .await
        {
            Ok(txt) => txt,
            Err(DnsError::NotFound) => continue,
            Err(_) => {
                return Some(Record {
                    temporary: true,
                    ..Default::default()
                })
            }
        };
        let mut candidates = txt.iter().filter(|v| v.starts_with("v=DMARC1"));
        let value = match (candidates.next(), candidates.next()) {
            (Some(only), None) => only.clone(),
            // Several records (or none): policy discovery ends here.
            (Some(_), Some(_)) => return None,
            _ => continue,
        };
        if value.trim().is_empty() {
            continue;
        }
        let Ok(parsed) = Dmarc::parse(value.trim().as_bytes()) else {
            continue;
        };
        let subdomain = candidate != domain;
        let policy = if subdomain && parsed.sp != Policy::Unspecified {
            parsed.sp
        } else {
            parsed.p
        };
        return Some(Record {
            policy: if policy == Policy::Unspecified {
                Policy::None
            } else {
                policy
            },
            pct: i64::from(parsed.pct),
            adkim: parsed.adkim,
            aspf: parsed.aspf,
            rua: raw_rua(value.trim()),
            temporary: false,
        });
    }
    None
}
pub(crate) async fn check(
    dns: &dyn Dns,
    db: &WorkerPool,
    from_domain: &str,
    message_id: &str,
    spf: &str,
    spf_domain: &str,
    dkim: &DkimVerification,
) -> Outcome {
    // Keep any trailing domain dot for alignment and sampling.
    let domain = from_domain
        .strip_prefix('@')
        .unwrap_or(from_domain)
        .to_lowercase();
    if domain.is_empty() {
        return Outcome::default();
    }
    let Some(rec) = lookup(dns, &domain).await else {
        return Outcome::default();
    };
    let result = if rec.temporary {
        "temperror"
    } else if (spf == "pass" && aligned(spf_domain, &domain, &rec.aspf))
        || (dkim.result == "pass"
            && dkim
                .domains
                .iter()
                .any(|signed| aligned(signed, &domain, &rec.adkim)))
    {
        "pass"
    } else {
        if rec.pct < 100 && !message_id.is_empty() {
            let digest = Sha256::digest(format!("{domain}{message_id}").as_bytes());
            if i64::from(digest[0] % 100) >= rec.pct {
                return Outcome::default();
            }
        }
        "fail"
    };
    report(db, from_domain, result, &rec).await;
    Outcome {
        result,
        quarantine: result == "fail" && rec.policy == Policy::Quarantine,
        reject: result == "fail" && rec.policy == Policy::Reject,
    }
}
async fn report(db: &WorkerPool, domain: &str, result: &str, rec: &Record) {
    if rec.rua.is_empty() {
        return;
    }
    let counts: [i32; 5] = [
        i32::from(result == "none"),
        i32::from(result == "pass"),
        i32::from(result == "fail"),
        i32::from(result == "temperror"),
        i32::from(result == "permerror"),
    ];
    // This independent, one-statement write precedes delivery. It is
    // intentionally not rolled back when policy rejects or storage later fails.
    let now = jiff::Timestamp::now();
    let start_date = now.to_zoned(jiff::tz::TimeZone::UTC).date();
    let Ok(start_zoned) = start_date.at(0, 0, 0, 0).to_zoned(jiff::tz::TimeZone::UTC) else {
        return;
    };
    let start = start_zoned.timestamp();
    let end = start + jiff::SignedDuration::from_hours(24);
    let fmt = |ts: jiff::Timestamp| {
        ts.to_zoned(jiff::tz::TimeZone::UTC)
            .strftime("%Y-%m-%dT%H:%M:%S+00:00")
            .to_string()
    };
    let _=crate::worker_query(db, "INSERT INTO dmarc_reports (domain,report_uri,begin_time,end_time,total_count,count_none,count_pass,count_fail,count_temperror,count_permperror,policy_domain,policy_pct) VALUES ($1,$2,$3::text::timestamptz,$4::text::timestamptz,1,$5,$6,$7,$8,$9,$10,$11::bigint) ON CONFLICT (domain,begin_time,end_time) DO UPDATE SET total_count=dmarc_reports.total_count+1,count_none=dmarc_reports.count_none+EXCLUDED.count_none,count_pass=dmarc_reports.count_pass+EXCLUDED.count_pass,count_fail=dmarc_reports.count_fail+EXCLUDED.count_fail,count_temperror=dmarc_reports.count_temperror+EXCLUDED.count_temperror,count_permperror=dmarc_reports.count_permperror+EXCLUDED.count_permperror",&[(&domain,Type::TEXT),(&rec.rua,Type::TEXT),(&fmt(start),Type::TEXT),(&fmt(end),Type::TEXT),(&counts[0],Type::INT4),(&counts[1],Type::INT4),(&counts[2],Type::INT4),(&counts[3],Type::INT4),(&counts[4],Type::INT4),(&domain,Type::TEXT),(&rec.pct,Type::INT8)]).await;
}

pub(super) fn relaxed_aligned(child: &str, parent: &str) -> bool {
    aligned(child, parent, &Alignment::Relaxed)
}
