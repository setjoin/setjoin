//! MTA-STS transport policies loaded from the worker's persistent cache.
use crate::mail_auth::{Dns, DnsType};
use setjoin_pg::{Type, WorkerPool};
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
    pub(super) fn report_fields(&self) -> (Vec<String>, Vec<&str>) {
        // Keep repeated dots intact so the report parser rejects the whole policy.
        let hosts: Vec<_> = self
            .mx
            .iter()
            .map(|mx| match mx.strip_suffix('.') {
                Some(bare) if !bare.ends_with('.') => bare,
                _ => mx.as_str(),
            })
            .collect();
        let mut lines = vec![
            format!("version: {}", self.version),
            format!("mode: {}", self.mode),
        ];
        lines.extend(hosts.iter().map(|host| format!("mx: {host}")));
        lines.push(format!("max_age: {}", self.max_age));
        (lines, hosts)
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
        let (mut version, mut mode, mut max_age) = (None, None, None);
        let mut mx = Vec::new();
        for line in std::str::from_utf8(body).ok()?.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim();
            // RFC 8461 §3.2 uses the first occurrence of each singleton.
            match key {
                "version" if version.is_none() => version = Some(value),
                "mode" if mode.is_none() => mode = Some(value),
                "mx" => {
                    // Reject empty MX entries (#282 item 6 / RFC 8461 §3.2).
                    if value.is_empty() {
                        return None;
                    }
                    mx.push(value.into());
                }
                "max_age" => {
                    // The field is an unsigned decimal number of seconds.
                    // Do not cache an invalid or overflowing numeric prefix.
                    if !value.bytes().all(|b| b.is_ascii_digit()) {
                        return None;
                    }
                    max_age.get_or_insert(value.parse().ok()?);
                }
                _ => {}
            }
        }
        let policy = Self {
            mode: mode?.into(),
            version: version?.into(),
            mx,
            max_age: max_age.unwrap_or(86400),
            fetched,
            id,
        };
        policy.is_well_formed().then_some(policy)
    }
    fn valid(&self) -> bool {
        let now = jiff::Timestamp::now().as_nanosecond();
        now - self.fetched < i128::from(self.max_age) * 1_000_000_000
    }
    fn from_json(raw: &str, fetched: i128) -> Option<Self> {
        let value: serde_json::Value = serde_json::from_str(raw).ok()?;
        // The cache is written as a JSON object, with these exact property
        // names. Extra metadata cannot override the authoritative fields.
        let fields = value.as_object()?;
        let mx = match fields.get("MX") {
            None => Vec::new(),
            Some(entries) => entries
                .as_array()?
                .iter()
                .map(|v| v.as_str().map(str::to_owned))
                .collect::<Option<Vec<_>>>()?,
        };
        if let Some(at) = fields.get("CachedAt") {
            at.as_str()?.parse::<jiff::Timestamp>().ok()?;
        }
        let policy = Self {
            version: fields.get("Version")?.as_str()?.to_owned(),
            mode: fields.get("Mode")?.as_str()?.to_owned(),
            mx,
            max_age: fields.get("MaxAge")?.as_i64()?,
            fetched,
            id: None,
        };
        // Re-validate cached policy version, mode, and MX list (#282 item 5).
        policy.is_well_formed().then_some(policy)
    }
}
/// Extract the RFC 8461 §3.1 `id=` value from `_mta-sts.<domain>` TXT records,
/// requiring an explicit `v=STSv1` version tag (#282 item 6).
fn discover_policy_id(txt: &[String]) -> Option<String> {
    let mut records = txt.iter().filter_map(|record| {
        let (version, fields) = record.split_once(';')?;
        (version.trim() == "v=STSv1").then_some(fields)
    });
    let mut ids = records
        .next()?
        .split(';')
        .filter_map(|field| field.trim().strip_prefix("id="));
    let id = ids.next()?;
    if records.next().is_some()
        || ids.next().is_some()
        || !(1..=32).contains(&id.len())
        || !id.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return None;
    }
    Some(id.to_owned())
}
pub(super) struct MtaSts {
    db: WorkerPool,
    network: Option<(Arc<dyn Dns>, Arc<dyn PolicyFetch>)>,
    cache: Mutex<Option<HashMap<String, Policy>>>,
}
impl MtaSts {
    pub fn new(db: WorkerPool) -> Self {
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
            if let Ok(rows) = crate::worker_query(
                &self.db,
                "SELECT domain,policy_json::text,to_char(fetched_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') FROM mta_sts_policies ORDER BY fetched_at, domain",
                &[],
            )
            .await
            {
                for row in rows {
                    let (Ok(domain), Ok(raw), Ok(fetched)) = (
                        row.try_get::<_, String>(0),
                        row.try_get::<_, String>(1),
                        row.try_get::<_, String>(2),
                    ) else {
                        continue;
                    };
                    let Ok(fetched) = fetched.parse::<jiff::Timestamp>().map(jiff::Timestamp::as_nanosecond) else {
                        continue;
                    };
                    if let Some(policy) = Policy::from_json(&raw, fetched).filter(Policy::valid) {
                        // Keep the newest valid policy across legacy case variants.
                        loaded.insert(domain.to_ascii_lowercase(), policy);
                    }
                }
            }
            *cache = Some(loaded);
        }
    }
    async fn cached(&self, domain: &str) -> Option<Policy> {
        self.cache
            .lock()
            .await
            .as_ref()
            .and_then(|cache| cache.get(domain))
            .filter(|p| p.valid() && p.is_well_formed())
            .cloned()
    }
    pub async fn lookup(&self, domain: &str) -> Option<Policy> {
        self.initialize().await;
        let domain = domain.to_ascii_lowercase();
        let domain = domain.as_str();
        let Some((dns, fetch)) = self.network.as_ref() else {
            return self.cached(domain).await;
        };
        let Some(id) = dns
            .lookup(DnsType::Txt, &format!("_mta-sts.{domain}"))
            .await
            .ok()
            .and_then(|txt| discover_policy_id(&txt))
        else {
            return self.cached(domain).await;
        };
        // Persisted policies have no TXT id. Only a successful HTTPS refresh
        // can associate a policy with the currently advertised id.
        let cached = self.cached(domain).await;
        if let Some(policy) = cached.filter(|p| p.id.as_ref() == Some(&id)) {
            return Some(policy);
        }
        let Ok(body) = fetch
            .get(&format!("https://mta-sts.{domain}/.well-known/mta-sts.txt"))
            .await
        else {
            return self.cached(domain).await;
        };
        let at = jiff::Timestamp::now();
        let fetched_ns = at.as_nanosecond();
        let Some(policy) = Policy::from_body(&body[..body.len().min(65536)], fetched_ns, Some(id))
        else {
            return self.cached(domain).await;
        };
        if policy.mode == "none" {
            if let Some(cache) = self.cache.lock().await.as_mut() {
                cache.remove(domain);
            }
            let _ = crate::worker_query(
                &self.db,
                "DELETE FROM mta_sts_policies WHERE lower(domain COLLATE \"C\") = $1",
                &[(&domain, Type::TEXT)],
            )
            .await;
            return None;
        }
        if let Some(cache) = self.cache.lock().await.as_mut() {
            cache.insert(domain.into(), policy.clone());
        }
        let timestamp = at.to_string();
        let raw=serde_json::json!({"Version":policy.version,"Mode":policy.mode,"MX":policy.mx,"MaxAge":policy.max_age,"CachedAt":timestamp}).to_string();
        let _ = crate::worker_query(
            &self.db,
            "WITH refreshed AS ( \
                INSERT INTO mta_sts_policies(domain,policy_json,fetched_at) VALUES($1,$2::jsonb,$3::timestamptz) \
                ON CONFLICT(domain) DO UPDATE SET policy_json=EXCLUDED.policy_json,fetched_at=EXCLUDED.fetched_at \
                RETURNING domain \
             ) DELETE FROM mta_sts_policies AS legacy USING refreshed \
               WHERE lower(legacy.domain COLLATE \"C\") = refreshed.domain AND legacy.domain <> refreshed.domain",
            &[(&domain, Type::TEXT), (&raw, Type::TEXT), (&timestamp, Type::TEXT)],
        )
        .await;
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
    fn txt_discovery_requires_one_unambiguous_policy_id() {
        let id = "Ab12".repeat(8);
        let record = format!("v=STSv1; id={id}");
        assert_eq!(
            discover_policy_id(&["unrelated".into(), record.clone()]),
            Some(id)
        );
        assert_eq!(discover_policy_id(&[format!("{record}0")]), None);
        assert_eq!(discover_policy_id(&["v=STSv1; id=a b".into()]), None);
        assert_eq!(discover_policy_id(&[format!("{record}; id=next")]), None);
        let other = "v=STSv1; id=next".to_owned();
        assert_eq!(discover_policy_id(&[record.clone(), other.clone()]), None);
        assert_eq!(discover_policy_id(&[other, record]), None);
    }

    #[tokio::test]
    async fn persisted_policy_retries_unverified_id_and_uses_current_fallback() {
        use crate::mail_auth::DnsError;
        use futures_util::{future::BoxFuture, FutureExt};
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct Peer(AtomicUsize);
        impl Dns for Peer {
            fn lookup<'a>(
                &'a self,
                kind: DnsType,
                name: &'a str,
            ) -> BoxFuture<'a, Result<Vec<String>, DnsError>> {
                assert_eq!(kind, DnsType::Txt);
                assert_eq!(name, "_mta-sts.example.test");
                Box::pin(async { Ok(vec!["v=STSv1; id=new".into()]) })
            }
        }
        impl PolicyFetch for Peer {
            fn get<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Vec<u8>, String>> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Box::pin(async {
                    tokio::task::yield_now().await;
                    Err("unavailable".into())
                })
            }
        }

        let peer = Arc::new(Peer(AtomicUsize::new(0)));
        let pool = WorkerPool::from_dsn("application_name=setjoin-smtp-test", 1).unwrap();
        let sts = MtaSts::new(pool).with_network(peer.clone(), peer.clone());
        let domain = "example.test";
        let now = jiff::Timestamp::now().as_nanosecond();
        let stored = Policy::from_json(
            r#"{"Version":"STSv1","Mode":"testing","MX":["mx.example.test"],"MaxAge":3600}"#,
            now,
        )
        .unwrap();
        *sts.cache.lock().await = Some(HashMap::from([(domain.into(), stored)]));
        let fallback = sts.lookup(domain).await.unwrap();
        assert_eq!(fallback.mode, "testing");
        assert_eq!(fallback.id, None);

        let mut retry = std::pin::pin!(sts.lookup(domain));
        assert!(retry.as_mut().now_or_never().is_none());
        assert_eq!(peer.0.load(Ordering::SeqCst), 2);
        let refreshed = Policy::from_body(
            b"version: STSv1\nmode: enforce\nmx: mx.example.test\nmax_age: 3600\n",
            now,
            Some("new".into()),
        )
        .unwrap();
        *sts.cache.lock().await = Some(HashMap::from([(domain.into(), refreshed)]));
        assert_eq!(retry.await.unwrap().mode, "enforce");
        assert_eq!(sts.lookup(domain).await.unwrap().mode, "enforce");
        assert_eq!(peer.0.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn fetched_policy_keeps_first_singletons_and_all_mx_entries() {
        let body = b"version: STSv1\nMODE: none\nmode: enforce\nmx: mx.example.test\nmax_age: 60\n\
                     mode: none\nmax_age: 0\nmx: backup.example.test\n";
        let policy = Policy::from_body(body, 0, None).unwrap();
        assert_eq!(policy.mode, "enforce");
        assert_eq!(policy.max_age, 60);
        assert!(policy.matches("mx.example.test"));
        assert!(policy.matches("backup.example.test"));
        assert!(Policy::from_body(
            b"version: STSv2\nversion: STSv1\nmode: none\nmax_age: 0\n",
            0,
            None,
        )
        .is_none());
    }

    #[tokio::test]
    async fn cached_enforcement_applies_to_mixed_case_recipient_domains() {
        let pool = WorkerPool::from_dsn("application_name=setjoin-smtp-test", 1).unwrap();
        let sts = MtaSts::new(pool);
        let policy = Policy::from_body(
            b"version: STSv1\nmode: enforce\nmx: mx.example.test\nmax_age: 3600\n",
            jiff::Timestamp::now().as_nanosecond(),
            None,
        )
        .unwrap();
        *sts.cache.lock().await = Some(HashMap::from([("example.test".into(), policy)]));

        let cached = sts.lookup("ExAmPlE.TEST").await.unwrap();
        assert_eq!(cached.mode, "enforce");
        assert!(!cached.matches("other.example.test"));
        assert!(sts.lookup("sub.example.test").await.is_none());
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
