//! Go's process-local MTA-STS cache, loaded from its persistent policy table.
use crate::mail_auth::{Dns, DnsType};
use setjoin_pg::{workers::WorkerDatabase, Type};
use std::sync::Arc;

/// HTTP boundary: 200-only, no redirects, 10 seconds and at most 65536 bytes.
/// Production callers supply the shared SSRF-guarded client.
pub trait PolicyFetch: Send + Sync {
    fn get<'a>(
        &'a self,
        url: &'a str,
    ) -> futures_util::future::BoxFuture<'a, Result<Vec<u8>, String>>;
}
use std::collections::HashMap;
use tokio::sync::Mutex;

#[derive(Clone)]
pub(super) struct Policy {
    pub mode: String,
    version: String,
    mx: Vec<String>,
    max_age: i64,
    fetched: i128,
    /// Optional TXT `id=` observed when fetched (in-memory only; used to detect
    /// DNS policy updates per RFC 8461 §3.3 / #282).
    id: Option<String>,
}
impl Policy {
    /// RFC 8461 §4.1 MX matching: exact case-insensitive match or single-label
    /// leftmost wildcard (`*.example.com` matches `mail.example.com`, not
    /// `example.com` or `a.b.example.com`).
    pub fn matches(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.');
        if host.is_empty() {
            return false;
        }
        self.mx.iter().any(|allowed| {
            let allowed = allowed.trim_end_matches('.');
            if allowed.is_empty() {
                return false;
            }
            if let Some(rest) = allowed.strip_prefix("*.") {
                if rest.is_empty() || rest.starts_with('.') {
                    return false;
                }
                let Some((label, tail)) = host.split_once('.') else {
                    return false;
                };
                !label.is_empty() && tail.eq_ignore_ascii_case(rest)
            } else {
                allowed.eq_ignore_ascii_case(host)
            }
        })
    }
    fn is_valid_mode(mode: &str) -> bool {
        matches!(mode, "enforce" | "testing" | "none")
    }
    fn is_well_formed(&self) -> bool {
        self.version == "STSv1"
            && Self::is_valid_mode(&self.mode)
            && (self.mode == "none"
                || (!self.mx.is_empty() && self.mx.iter().all(|m| !m.is_empty())))
    }
    fn from_body(body: &[u8], fetched: i128, id: Option<String>) -> Option<Self> {
        let mut policy = Self {
            mode: String::new(),
            version: String::new(),
            mx: vec![],
            max_age: 86400,
            fetched,
            id,
        };
        for line in setjoin_mime::go_lossy(body).split('\n') {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim();
            match key.trim().to_ascii_lowercase().as_str() {
                "version" => policy.version = value.into(),
                "mode" => policy.mode = value.into(),
                "mx" => {
                    // Reject empty MX entries (#282 item 6 / RFC 8461 §3.2).
                    if value.is_empty() {
                        return None;
                    }
                    policy.mx.push(value.into());
                }
                "max_age" => {
                    let mut end = 0;
                    for (i, b) in value.bytes().enumerate() {
                        if b.is_ascii_digit() || (i == 0 && (b == b'+' || b == b'-')) {
                            end = i + 1
                        } else {
                            break;
                        }
                    }
                    if let Ok(n) = value[..end].parse::<i64>() {
                        policy.max_age = n
                    };
                    if policy.max_age <= 0 {
                        policy.max_age = 86400
                    }
                }
                _ => {}
            }
        }
        policy.is_well_formed().then_some(policy)
    }
    fn valid(&self) -> bool {
        let now = i128::from(chrono::Utc::now().timestamp_nanos_opt().unwrap());
        now - self.fetched < i128::from(self.max_age) * 1_000_000_000
    }
    fn from_json(raw: &str, fetched: i128) -> Option<Self> {
        let value: serde_json::Value = serde_json::from_str(raw).ok()?;
        if !value.is_object() {
            return None;
        }
        let mut policy = Self {
            version: String::new(),
            mode: String::new(),
            mx: vec![],
            max_age: 0,
            fetched,
            id: None,
        };
        for (key, value) in value.as_object().into_iter().flatten() {
            match key.to_ascii_lowercase().as_str() {
                "version" if !value.is_null() => policy.version = value.as_str()?.into(),
                "mode" if !value.is_null() => policy.mode = value.as_str()?.into(),
                "maxage" if !value.is_null() => policy.max_age = value.as_i64()?,
                "cachedat" if !value.is_null() => {
                    chrono::DateTime::parse_from_rfc3339(value.as_str()?).ok()?;
                }
                "mx" => {
                    policy.mx = if value.is_null() {
                        vec![]
                    } else {
                        value
                            .as_array()?
                            .iter()
                            .map(|v| v.as_str().map(str::to_owned))
                            .collect::<Option<Vec<_>>>()?
                    }
                }
                _ => {}
            }
        }
        // Re-validate cached policy version, mode, and MX list (#282 item 5).
        policy.is_well_formed().then_some(policy)
    }
}
/// Extract the RFC 8461 §3.1 `id=` value from `_mta-sts.<domain>` TXT records,
/// requiring an explicit `v=STSv1` version tag (#282 item 6).
fn discover_policy_id(txt: &[String]) -> Option<String> {
    let mut id = String::new();
    for record in txt {
        let mut has_version = false;
        let mut record_id: Option<String> = None;
        for (idx, part) in record.split(';').enumerate() {
            let part = part.trim();
            if idx == 0 && part == "v=STSv1" {
                has_version = true;
            } else if let Some(value) = part.strip_prefix("id=") {
                record_id = Some(value.trim().into());
            }
        }
        if has_version {
            if let Some(val) = record_id {
                id = val;
            }
        }
    }
    (!id.is_empty()).then_some(id)
}
pub(super) struct MtaSts {
    db: WorkerDatabase,
    network: Option<(Arc<dyn Dns>, Arc<dyn PolicyFetch>)>,
    cache: Mutex<Option<HashMap<String, Policy>>>,
}
impl MtaSts {
    pub fn new(db: WorkerDatabase) -> Self {
        Self {
            db,
            network: None,
            cache: Mutex::new(None),
        }
    }
    pub fn with_network(mut self, dns: Arc<dyn Dns>, fetch: Arc<dyn PolicyFetch>) -> Self {
        self.network = Some((dns, fetch));
        self
    }
    pub async fn initialize(&self) {
        let mut cache = self.cache.lock().await;
        if cache.is_none() {
            let mut loaded = HashMap::new();
            if let Ok(connection) = self.db.connect_session().await {
                if let Ok(rows)=connection.query("SELECT domain,policy_json::text,to_char(fetched_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') FROM mta_sts_policies",&[]).await {
                    for row in rows {
                        let (Ok(domain),Ok(raw),Ok(fetched))=(row.try_get::<_,String>(0),row.try_get::<_,String>(1),row.try_get::<_,String>(2)) else {continue};
                        let Some(fetched)=chrono::DateTime::parse_from_rfc3339(&fetched).ok().and_then(|t|t.timestamp_nanos_opt()).map(i128::from) else{continue};
                        if let Some(policy)=Policy::from_json(&raw,fetched).filter(Policy::valid) {loaded.insert(domain,policy);}
                    }
                }
            }
            *cache = Some(loaded);
        }
    }
    pub async fn lookup(&self, domain: &str) -> Option<Policy> {
        self.initialize().await;
        let cached = {
            let cache = self.cache.lock().await;
            cache
                .as_ref()
                .unwrap()
                .get(domain)
                .filter(|p| p.valid() && p.is_well_formed())
                .cloned()
        };
        let Some((dns, fetch)) = self.network.as_ref() else {
            return cached;
        };
        let discovered_id = dns
            .lookup(DnsType::Txt, &format!("_mta-sts.{domain}"))
            .await
            .ok()
            .and_then(|txt| discover_policy_id(&txt));
        // If we have a valid cached policy, check whether DNS advertises a new
        // policy id (RFC 8461 §3.3 / #282 item 5). If the id matches or DNS
        // has no newer id, reuse the valid cached policy. If DNS advertises a
        // new id, keep `fallback` so a refresh failure never downgrades a valid
        // non-expired cached policy to cleartext (RFC 8461 §5.1).
        let fallback = if let Some(mut policy) = cached {
            let version_changed = match (&policy.id, &discovered_id) {
                (Some(prev), Some(next)) => prev != next,
                _ => false,
            };
            if !version_changed {
                if policy.id.is_none() && discovered_id.is_some() {
                    policy.id = discovered_id;
                    self.cache
                        .lock()
                        .await
                        .as_mut()
                        .unwrap()
                        .insert(domain.into(), policy.clone());
                }
                return Some(policy);
            }
            Some(policy)
        } else {
            None
        };
        let Some(id) = discovered_id else {
            return fallback;
        };
        let Ok(body) = fetch
            .get(&format!("https://mta-sts.{domain}/.well-known/mta-sts.txt"))
            .await
        else {
            return fallback;
        };
        let at = chrono::Utc::now();
        let Some(fetched_ns) = at.timestamp_nanos_opt().map(i128::from) else {
            return fallback;
        };
        let Some(policy) = Policy::from_body(&body[..body.len().min(65536)], fetched_ns, Some(id))
        else {
            return fallback;
        };
        if policy.mode == "none" {
            self.cache.lock().await.as_mut().unwrap().remove(domain);
            if let Ok(connection) = self.db.connect_session().await {
                let _ = connection
                    .execute(
                        "DELETE FROM mta_sts_policies WHERE domain = $1",
                        &[(&domain, Type::TEXT)],
                    )
                    .await;
            }
            return None;
        }
        self.cache
            .lock()
            .await
            .as_mut()
            .unwrap()
            .insert(domain.into(), policy.clone());
        let timestamp = at.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true);
        let raw=serde_json::json!({"Version":policy.version,"Mode":policy.mode,"MX":policy.mx,"MaxAge":policy.max_age,"CachedAt":timestamp}).to_string();
        if let Ok(connection) = self.db.connect_session().await {
            let _=connection.query("INSERT INTO mta_sts_policies(domain,policy_json,fetched_at) VALUES($1,$2::jsonb,$3::timestamptz) ON CONFLICT(domain) DO UPDATE SET policy_json=$2::jsonb,fetched_at=$3::timestamptz",&[(&domain,Type::TEXT),(&raw,Type::TEXT),(&timestamp,Type::TEXT)]).await;
        }
        Some(policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_mx_matching_follows_rfc_8461() {
        let p = Policy {
            version: "STSv1".into(),
            mode: "enforce".into(),
            mx: vec!["*.example.com".into(), "mx.other.test".into()],
            max_age: 3600,
            fetched: 0,
            id: None,
        };
        assert!(p.matches("mail.example.com"));
        assert!(p.matches("MAIL.EXAMPLE.COM."));
        assert!(p.matches("mx.other.test."));
        assert!(!p.matches("example.com"), "apex must not match *.");
        assert!(
            !p.matches("a.b.example.com"),
            "wildcard matches single leftmost label only"
        );
        assert!(!p.matches("evil-example.com"));
        // Multi-byte UTF-8 hosts must never panic on split boundaries (B1).
        assert!(p.matches("ü.example.com"));
        assert!(p.matches("日本語.example.com"));
        assert!(!p.matches("a.ü.example.com"));
        assert!(!p.matches("ü-example.com"));

        // Malformed double-dot wildcard pattern must never match (B1).
        let bad_wildcard = Policy {
            version: "STSv1".into(),
            mode: "enforce".into(),
            mx: vec!["*..example.com".into()],
            max_age: 3600,
            fetched: 0,
            id: None,
        };
        assert!(!bad_wildcard.matches("mail..example.com"));
        assert!(!bad_wildcard.matches("mail.example.com"));
        assert!(!bad_wildcard.matches("a.b.example.com"));
    }

    #[test]
    fn txt_discovery_requires_exact_stsv1_and_non_empty_id() {
        assert_eq!(
            discover_policy_id(&["v=STSv1; id=20261129".into()]),
            Some("20261129".into())
        );
        assert_eq!(discover_policy_id(&["garbage; id=20261129".into()]), None);
        assert_eq!(
            discover_policy_id(&["v=STSv1extra; id=20261129".into()]),
            None
        );
        assert_eq!(discover_policy_id(&["v=STSv1".into()]), None);
        assert_eq!(discover_policy_id(&["v=STSv1; id=".into()]), None);
    }

    #[test]
    fn policy_body_and_cache_reject_unknown_mode_empty_mx_and_bad_version() {
        assert!(Policy::from_body(
            b"version: STSv1\nmode: surprise\nmx: mx.example.com\nmax_age: 3600\n",
            0,
            None,
        )
        .is_none());
        assert!(Policy::from_body(
            b"version: STSv1\nmode: enforce\nmx: \nmax_age: 3600\n",
            0,
            None,
        )
        .is_none());
        assert!(Policy::from_body(
            b"version: STSv2\nmode: enforce\nmx: mx.example.com\nmax_age: 3600\n",
            0,
            None,
        )
        .is_none());
        assert!(Policy::from_json(
            r#"{"Version":"STSv2","Mode":"enforce","MX":["mx.example.com"],"MaxAge":3600}"#,
            0,
        )
        .is_none());
        assert!(Policy::from_json(
            r#"{"Version":"STSv1","Mode":"surprise","MX":["mx.example.com"],"MaxAge":3600}"#,
            0,
        )
        .is_none());
        assert!(Policy::from_json(
            r#"{"Version":"STSv1","Mode":"enforce","MX":[""],"MaxAge":3600}"#,
            0,
        )
        .is_none());
        assert!(Policy::from_json(
            r#"{"Version":"STSv1","Mode":"enforce","MX":["*.example.com"],"MaxAge":3600}"#,
            0,
        )
        .is_some());
    }
}
