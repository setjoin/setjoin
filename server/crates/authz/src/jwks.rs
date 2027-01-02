//! The authserver's first-party JWKS, cached the way Go's gateway caches it
//! (`mailserver/internal/auth/jwks.go`, ARCH-005): only the configured URL is
//! ever fetched; a hit inside the 5-minute TTL is served from memory; an
//! unknown kid or an expired cache triggers a refresh at most once per 30 s;
//! a failed refresh keeps serving the previous keys (serve-stale); with no
//! keys at all every lookup misses (fail closed — the route forwards to Go).
//!
//! Public EC signing keys have unique IDs. If present, `alg` must match
//! the curve. A document with no usable keys fails.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hyper::{StatusCode, Uri};
use serde_json::Value;

use super::es256::{EcAlgorithm, VerifyingKey};
use super::token::KeySource;

pub const CACHE_TTL: Duration = Duration::from_secs(5 * 60);
pub const REFRESH_MIN_INTERVAL: Duration = Duration::from_secs(30);
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_DOCUMENT: usize = 1 << 20;

type Fetch = Box<
    dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>, String>> + Send>>
        + Send
        + Sync,
>;

#[derive(Default)]
struct Cache {
    keys: HashMap<String, VerifyingKey>,
    fetched_at: Option<Instant>,
    last_attempt: Option<Instant>,
}

pub struct Jwks {
    profile: Option<crate::profile_jwt::ProfileKeys>,
    fetch: Fetch,
    cache: Mutex<Cache>,
    /// Single flight: a lookup that needs a fetch holds this while fetching,
    /// so concurrent lookups wait for that fetch instead of seeing the
    /// refresh rate limit with an empty cache and failing.
    refresh: tokio::sync::Mutex<()>,
}

/// Returns true when `uri`'s host is loopback (`localhost`, `127.0.0.0/8`, `::1`).
pub(crate) fn is_loopback_uri(uri: &Uri) -> bool {
    let Some(host) = uri.host() else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    bare.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

impl Jwks {
    /// A client for exactly one `https://` or loopback `http://` JWKS URL. No
    /// network I/O here. Redirects are disabled so only the configured URL is
    /// ever fetched; plaintext `http://` is refused for non-loopback hosts.
    pub fn new(url: Uri) -> Result<Self, String> {
        let scheme = url.scheme_str();
        if !matches!(scheme, Some("http" | "https")) || url.authority().is_none() {
            return Err(format!(
                "JWKS URL must be https:// or loopback http://host[:port]/path, got {url}"
            ));
        }
        if scheme == Some("http") && !is_loopback_uri(&url) {
            return Err(format!(
                "JWKS URL refuses plaintext http:// for non-loopback host: {url}"
            ));
        }
        let url_str = url.to_string();
        setjoin_tls::install_default_provider();
        let client = reqwest::Client::builder()
            .timeout(FETCH_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("jwks client init failed: {e}"))?;
        Ok(Self::with_fetch(Box::new(move || {
            let (client, url_str) = (client.clone(), url_str.clone());
            Box::pin(async move {
                let mut resp = tokio::time::timeout(
                    FETCH_TIMEOUT,
                    client
                        .get(&url_str)
                        .header("accept", "application/json")
                        .send(),
                )
                .await
                .map_err(|_| "jwks fetch timed out".to_string())?
                .map_err(|e| e.to_string())?;
                if resp.status() != StatusCode::OK {
                    return Err(format!("jwks fetch: status {}", resp.status()));
                }
                let mut out = Vec::new();
                tokio::time::timeout(FETCH_TIMEOUT, async {
                    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
                        if out.len().saturating_add(chunk.len()) > MAX_DOCUMENT {
                            return Err("jwks document exceeds size limit".to_string());
                        }
                        out.extend_from_slice(&chunk);
                    }
                    Ok::<_, String>(())
                })
                .await
                .map_err(|_| "jwks read timed out".to_string())??;
                Ok(out)
            })
        })))
    }

    /// Test seam: any document source.
    pub fn with_fetch(fetch: Fetch) -> Self {
        Self {
            profile: None,
            fetch,
            cache: Mutex::new(Cache::default()),
            refresh: tokio::sync::Mutex::new(()),
        }
    }

    /// Attach deployment-owned profile/Drive-native verification material (never JWKS input).
    pub fn with_profile_keys(mut self, keys: crate::profile_jwt::ProfileKeys) -> Self {
        self.profile = Some(keys);
        self
    }

    fn fresh_key(&self, kid: &str, now: Instant) -> Option<VerifyingKey> {
        let c = self.cache();
        let fresh = c
            .fetched_at
            .is_some_and(|t| now.saturating_duration_since(t) < CACHE_TTL);
        c.keys.get(kid).copied().filter(|_| fresh)
    }

    /// The cache; a lock poisoned by an unrelated panic is still used (the
    /// cache holds only whole values, never a half-written state).
    fn cache(&self) -> std::sync::MutexGuard<'_, Cache> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn lookup(&self, kid: &str, now: Instant) -> Option<VerifyingKey> {
        if kid.is_empty() {
            return None;
        }
        if let Some(key) = self.fresh_key(kid, now) {
            return Some(key);
        }
        let _flight = self.refresh.lock().await;
        {
            // Re-checked under the flight: a fetch that finished while this
            // lookup waited has filled the cache.
            let mut c = self.cache();
            let fresh = c
                .fetched_at
                .is_some_and(|t| now.duration_since(t) < CACHE_TTL);
            if let (Some(key), true) = (c.keys.get(kid), fresh) {
                return Some(*key);
            }
            if c.last_attempt
                .is_some_and(|t| now.duration_since(t) < REFRESH_MIN_INTERVAL)
            {
                return c.keys.get(kid).copied();
            }
            c.last_attempt = Some(now);
        }
        if let Ok(keys) = (self.fetch)().await.and_then(|raw| parse(&raw)) {
            let mut c = self.cache();
            c.keys = keys;
            c.fetched_at = Some(now);
        }
        self.cache().keys.get(kid).copied()
    }
}

impl KeySource for Jwks {
    fn profile_keys(&self) -> Option<&crate::profile_jwt::ProfileKeys> {
        self.profile.as_ref()
    }
    async fn key(&self, kid: &str) -> Option<VerifyingKey> {
        self.lookup(kid, Instant::now()).await
    }
}

pub(crate) fn parse_key(k: &Value) -> Option<VerifyingKey> {
    let algorithm = EcAlgorithm::from_curve(k.get("crv")?.as_str()?)?;
    if k["kty"] != "EC"
        || k.get("d").is_some()
        || k.get("use").is_some_and(|v| v != "sig")
        || k.get("alg").is_some_and(|v| v != algorithm.as_str())
    {
        return None;
    }
    let coordinate = |name: &str| URL_SAFE_NO_PAD.decode(k.get(name)?.as_str()?).ok();
    VerifyingKey::from_affine_for(algorithm, &coordinate("x")?, &coordinate("y")?)
}

/// Skip unusable keys, but never resolve an ambiguous ID by document order.
pub fn parse(raw: &[u8]) -> Result<HashMap<String, VerifyingKey>, String> {
    let doc: Value = setjoin_contracts::json::parse_json(raw).map_err(|e| format!("jwks: {e}"))?;
    let keys = doc
        .get("keys")
        .and_then(Value::as_array)
        .ok_or("jwks: no keys array")?;
    let mut ids = HashSet::new();
    let mut out = HashMap::new();
    for k in keys {
        let Some(kid) = k
            .get("kid")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        if !ids.insert(kid) {
            return Err("jwks: duplicate key ID".into());
        }
        if let Some(key) = parse_key(k) {
            out.insert(kid.to_owned(), key);
        }
    }
    if out.is_empty() {
        return Err("jwks: document contains no usable EC signing keys".into());
    }
    Ok(out)
}

/// The public JWK of `key` (tests and fixtures).
pub fn jwk(kid: &str, key: &VerifyingKey) -> Value {
    serde_json::json!({
        "kty": "EC", "crv": key.algorithm().curve(), "use": "sig",
        "alg": key.algorithm().as_str(), "kid": kid,
        "x": URL_SAFE_NO_PAD.encode(key.x()),
        "y": URL_SAFE_NO_PAD.encode(key.y()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::tests::{es384_fixture, public_key, signing_key};
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn counting(doc: Arc<Mutex<Result<Vec<u8>, String>>>, calls: Arc<AtomicUsize>) -> Jwks {
        Jwks::with_fetch(Box::new(move || {
            calls.fetch_add(1, Ordering::SeqCst);
            let r = doc.lock().unwrap().clone();
            Box::pin(async move { r })
        }))
    }

    fn doc(keys: &[Value]) -> Vec<u8> {
        serde_json::json!({ "keys": keys }).to_string().into_bytes()
    }

    #[tokio::test]
    async fn keys_are_cached_refreshed_rate_limited_and_served_stale() {
        let k1 = public_key(&signing_key(1));
        let k2 = public_key(&signing_key(2));
        let source = Arc::new(Mutex::new(Ok(doc(&[jwk("k1", &k1)]))));
        let calls = Arc::new(AtomicUsize::new(0));
        let jwks = counting(source.clone(), calls.clone());
        let t0 = Instant::now();

        assert_eq!(jwks.lookup("k1", t0).await, Some(k1));
        assert_eq!(
            jwks.lookup("k1", t0 + Duration::from_secs(60)).await,
            Some(k1)
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "a hit inside the TTL is cached"
        );

        // A new kid is published: the unknown-kid refresh is rate limited.
        *source.lock().unwrap() = Ok(doc(&[jwk("k1", &k1), jwk("k2", &k2)]));
        assert_eq!(jwks.lookup("k2", t0 + Duration::from_secs(10)).await, None);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            jwks.lookup("k2", t0 + Duration::from_secs(31)).await,
            Some(k2)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // authserver down after the TTL: the stale keys keep verifying.
        *source.lock().unwrap() = Err("down".into());
        let late = t0 + CACHE_TTL + Duration::from_secs(60);
        assert_eq!(jwks.lookup("k1", late).await, Some(k1));
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn no_keys_means_every_lookup_misses() {
        let jwks = counting(
            Arc::new(Mutex::new(Err("unreachable".into()))),
            Arc::new(AtomicUsize::new(0)),
        );
        assert_eq!(jwks.lookup("k1", Instant::now()).await, None);
    }

    /// Found by the RP07 review-fix recovery re-run: right after a gateway
    /// restart, concurrent first requests raced the cold cache — one fetched,
    /// the others saw the refresh rate limit, found no key and forwarded to
    /// Go (a client-visible `401` where Go cannot verify ES256). Concurrent
    /// lookups now wait for the in-flight fetch: one fetch, every lookup
    /// gets the key.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_cold_lookups_share_one_fetch() {
        let k1 = public_key(&signing_key(1));
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let body = doc(&[jwk("k1", &k1)]);
        let jwks = Arc::new(Jwks::with_fetch(Box::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            let body = body.clone();
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(100)).await;
                Ok(body)
            })
        })));
        let now = Instant::now();
        let lookups: Vec<_> = (0..4)
            .map(|_| {
                let jwks = jwks.clone();
                tokio::spawn(async move { jwks.lookup("k1", now).await })
            })
            .collect();
        for l in lookups {
            assert_eq!(l.await.unwrap(), Some(k1));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    /// A poisoned cache lock (a panic while it was held) must not panic
    /// every later token lookup (review item 2).
    #[tokio::test]
    async fn a_poisoned_cache_still_serves_keys() {
        let k1 = public_key(&signing_key(1));
        let jwks = Arc::new(counting(
            Arc::new(Mutex::new(Ok(doc(&[jwk("k1", &k1)])))),
            Arc::new(AtomicUsize::new(0)),
        ));
        let held = jwks.clone();
        let _ = std::thread::spawn(move || {
            let _guard = held.cache.lock();
            panic!("poison the cache");
        })
        .join();
        assert!(jwks.cache.is_poisoned());
        assert_eq!(jwks.lookup("k1", Instant::now()).await, Some(k1));
    }

    #[test]
    fn only_public_ec_signing_keys_are_admitted() {
        let k = public_key(&signing_key(1));
        let mut private = jwk("priv", &k);
        private["d"] = "AAAA".into();
        let mut enc = jwk("enc", &k);
        enc["use"] = "enc".into();
        let mut rs = jwk("rs", &k);
        rs["alg"] = "RS256".into();
        let mut p384 = jwk("p384", &k);
        p384["crv"] = "P-384".into();
        let mut no_kid = jwk("", &k);
        no_kid["kid"] = "".into();
        let keys = parse(&doc(&[jwk("ok", &k), private, enc, rs, p384, no_kid])).unwrap();
        assert_eq!(keys.keys().collect::<Vec<_>>(), vec!["ok"]);
        assert!(parse(&doc(&[])).is_err());
    }

    #[test]
    fn es384_public_points_round_trip_and_legacy_constructors_remain_p256_only() {
        let (signer, public) = es384_fixture();
        let point = signer.verifying_key().to_sec1_point(false);
        let key = parse(&doc(std::slice::from_ref(&public))).unwrap()["k2"];
        assert_eq!(key.algorithm(), EcAlgorithm::Es384);
        assert_eq!(key.sec1(), point.as_bytes());
        assert_eq!(jwk("k2", &key), public);
        assert!(VerifyingKey::from_sec1(key.sec1()).is_none());
        assert!(VerifyingKey::from_affine(key.x(), key.y()).is_none());
        let mut bad = key.sec1().to_vec();
        bad[0] = 0x02;
        assert!(VerifyingKey::from_sec1_for(EcAlgorithm::Es384, &bad).is_none());

        let mut inferred = public.clone();
        inferred.as_object_mut().unwrap().remove("alg");
        inferred.as_object_mut().unwrap().remove("use");
        assert_eq!(parse(&doc(&[inferred])).unwrap()["k2"], key);

        let mut off_curve = key.y().to_vec();
        off_curve[47] ^= 1;
        for (field, value) in [
            ("alg", json!("ES256")),
            ("alg", json!("")),
            ("alg", Value::Null),
            ("alg", json!(384)),
            ("kty", json!("RSA")),
            ("crv", json!("P-256")),
            ("crv", json!("P-521")),
            ("use", Value::Null),
            ("use", json!("enc")),
            ("d", Value::Null),
            ("x", json!(URL_SAFE_NO_PAD.encode(&key.x()[1..]))),
            ("x", json!(URL_SAFE_NO_PAD.encode([0xff; 48]))),
            ("y", json!(URL_SAFE_NO_PAD.encode(off_curve))),
            ("y", json!(URL_SAFE_NO_PAD.encode([0; 49]))),
        ] {
            let mut invalid = public.clone();
            invalid[field] = value;
            assert!(parse(&doc(&[invalid])).is_err(), "{field}");
        }
    }

    #[test]
    fn ambiguous_ids_and_duplicate_members_fail_the_document() {
        let (_, new) = es384_fixture();
        let old = jwk("k2", &public_key(&signing_key(1)));
        assert!(parse(&doc(&[old.clone(), new.clone()])).is_err());
        assert!(parse(&doc(&[new.clone(), old])).is_err());
        let duplicate = new
            .to_string()
            .replace(r#""kid":"k2""#, r#""kid":"k1","kid":"k2""#);
        assert!(parse(format!(r#"{{"keys":[{duplicate}]}}"#).as_bytes()).is_err());
    }

    /// A JWK whose coordinates are not a P-256 point is never a verifier:
    /// off the curve, or a coordinate not reduced below the field prime.
    #[test]
    fn only_points_on_the_curve_are_admitted() {
        let k = public_key(&signing_key(1));
        let good = jwk("ok", &k);
        let coord = |v: &Value| URL_SAFE_NO_PAD.decode(v.as_str().unwrap()).unwrap();
        let mut off = jwk("off", &k);
        let mut y = coord(&good["y"]);
        y[31] ^= 1;
        off["y"] = URL_SAFE_NO_PAD.encode(&y).into();
        // x = p, the field prime: not a canonical coordinate.
        let p: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ];
        let mut unreduced = jwk("unreduced", &k);
        unreduced["x"] = URL_SAFE_NO_PAD.encode(p).into();
        let mut zero = jwk("zero", &k);
        zero["x"] = URL_SAFE_NO_PAD.encode([0u8; 32]).into();
        zero["y"] = URL_SAFE_NO_PAD.encode([0u8; 32]).into();
        let mut short = jwk("short", &k);
        short["x"] = URL_SAFE_NO_PAD.encode(&coord(&good["x"])[1..]).into();
        let invalid = [off, unreduced, zero, short];
        let keys = parse(&doc(&[&[good][..], &invalid[..]].concat())).unwrap();
        assert_eq!(keys.keys().collect::<Vec<_>>(), vec!["ok"]);
        assert_eq!(keys["ok"], k);
        assert!(parse(&doc(&invalid)).is_err(), "no usable key left");
    }

    #[test]
    fn jwks_new_accepts_http_and_https_and_rejects_other_schemes() {
        setjoin_tls::install_default_provider();
        assert!(Jwks::new(
            "http://127.0.0.1:8443/.well-known/jwks.json"
                .parse()
                .unwrap()
        )
        .is_ok());
        assert!(Jwks::new("http://[::1]:8443/.well-known/jwks.json".parse().unwrap()).is_ok());
        assert!(Jwks::new(
            "http://localhost:8443/.well-known/jwks.json"
                .parse()
                .unwrap()
        )
        .is_ok());
        assert!(Jwks::new(
            "https://auth.internal.example:8443/.well-known/jwks.json"
                .parse()
                .unwrap()
        )
        .is_ok());
        // Non-loopback plaintext http:// MUST be refused.
        assert!(Jwks::new(
            "http://auth.internal.example:8443/.well-known/jwks.json"
                .parse()
                .unwrap()
        )
        .is_err());
        assert!(Jwks::new(
            "http://10.0.0.5:8443/.well-known/jwks.json"
                .parse()
                .unwrap()
        )
        .is_err());
        assert!(Jwks::new("ftp://auth.example/jwks.json".parse().unwrap()).is_err());
        assert!(Jwks::new("/.well-known/jwks.json".parse().unwrap()).is_err());

        let k = public_key(&signing_key(1));
        let mut private_null = jwk("priv-null", &k);
        private_null["d"] = Value::Null;
        assert!(parse(&doc(&[private_null])).is_err());
    }
}
