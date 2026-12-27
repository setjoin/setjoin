//! OIDC Back-Channel Logout 1.0 after signature verification. Serialize one
//! guard per tenant across clients and sessions. The host must pin the actual
//! signing key and algorithm, supply the exact signed payload and sample Unix
//! seconds under the same lock. Never take tenant or generation from the JWT.
//!
//! This profile requires exp, a single audience and exactly one empty logout
//! event. Consume once for the entire matched session set. Atomically persist
//! consumption with logout and restore replay evidence across workers, key
//! rotation and restarts before opening admission. Local state alone is insufficient.
#![forbid(unsafe_code)]

use serde_json::value::RawValue;
use setjoin_contracts::ids::{ActorId, Generation};
use setjoin_contracts::json::parse_json;
use std::collections::BTreeMap;

pub const LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";
pub const MAX_KEYS_PER_TENANT: usize = 64;
pub const MAX_IDS_PER_TENANT: usize = 4096;
pub const MAX_SKEW_SECONDS: i64 = 180;
pub const MAX_LIFETIME_SECONDS: i64 = 300;
const MAX_PAYLOAD_BYTES: usize = 16 * 1024;
const MAX_ID_BYTES: usize = 512;
const MAX_SUB_BYTES: usize = 255;
// Leave room for the latest permitted iat, maximum lifetime and expiry skew.
const MAX_NOW: i64 = i64::MAX - MAX_LIFETIME_SECONDS - 2 * MAX_SKEW_SECONDS;

pub type Hash = [u8; 32];
const ZERO: Hash = [0; 32];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

/// Same canonical HTTPS origin as the discovery pin. Use the RFC 7638
/// SHA-256 thumbprint of the verified public key, never a JWT-supplied kid.
#[derive(Clone, Copy)]
pub struct IssuerKey<'a> {
    pub issuer: &'a str,
    pub thumbprint: Hash,
}

/// Authoritative registration and session facts. Hash exact decoded strings
/// without normalization. A missing selector cannot match a supplied claim.
#[derive(Clone, Copy)]
pub struct LiveSession<'a> {
    pub tenant_id: i64,
    pub key: IssuerKey<'a>,
    pub client_id: &'a str,
    pub owner: ActorId,
    pub generation: Generation,
    pub sub_sha256: Option<Hash>,
    pub sid_sha256: Option<Hash>,
}

/// Trusted verifier output. Bind generation to the original login. Supply
/// None on signature failure, an unsupported algorithm or ambiguous evidence.
#[derive(Clone, Copy)]
pub struct LogoutToken<'a> {
    pub tenant_id: i64,
    pub generation: Generation,
    pub verified_thumbprint: Option<Hash>,
    pub payload: &'a [u8],
}

/// Trusted host primitives supplied by oidc_backchannel_logout_provider!.
pub trait LogoutProvider {
    type User;

    fn sha256(&self, value: &str) -> Hash;
    fn ct_eq(&self, left: Hash, right: Hash) -> bool;
    fn canonical_origin(&self, issuer: &str) -> bool;
    fn require_direct_user(&self, user: &Self::User, live: &LiveSession<'_>) -> bool;
}

/// Expand in the host with setjoin-authz, url 2 and sha2 0.10 (digest's
/// mac feature enabled by hmac 0.12). Federation has no such runtime deps.
#[macro_export]
macro_rules! oidc_backchannel_logout_provider {
    ($name:ident) => {
        pub struct $name;

        impl $crate::oidc_backchannel_logout_guard::LogoutProvider for $name {
            type User = ::setjoin_authz::principals::UserPrincipal;

            fn sha256(&self, value: &str) -> [u8; 32] {
                use ::sha2::{Digest, Sha256};
                Sha256::digest(value.as_bytes()).into()
            }

            fn ct_eq(&self, left: [u8; 32], right: [u8; 32]) -> bool {
                use ::sha2::{digest::CtOutput, Sha256};
                CtOutput::<Sha256>::new(left.into()) == CtOutput::new(right.into())
            }

            fn canonical_origin(&self, issuer: &str) -> bool {
                $crate::oidc_backchannel_logout_provider!(@origin issuer)
            }

            fn require_direct_user(
                &self,
                user: &Self::User,
                live: &$crate::oidc_backchannel_logout_guard::LiveSession<'_>,
            ) -> bool {
                user.domain_id() == Some(live.tenant_id)
                    && user.user() == live.owner
                    && user.generation() == live.generation
                    && !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none()
            }
        }
    };
    (@origin $issuer:expr) => {{
        $issuer.strip_prefix("https://").is_some_and(|host| {
            host.len() <= 253
                && host.contains('.')
                && !host.ends_with(".localhost")
                && !host.ends_with(".local")
                && !host.ends_with(".internal")
                && host.split('.').all(|label| {
                    (1..=63).contains(&label.len())
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                })
                && matches!(::url::Host::parse(host), Ok(::url::Host::Domain(name)) if name == host)
        })
    }};
}

type Claims<'a> = BTreeMap<String, &'a RawValue>;

fn field<'a>(claims: &Claims<'a>, name: &str) -> Result<&'a str, Denied> {
    claims.get(name).map(|raw| raw.get()).ok_or(Denied)
}

fn visible(value: &str) -> bool {
    (1..=MAX_ID_BYTES).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic())
}

fn identifier(raw: &str) -> Result<String, Denied> {
    let value: String = serde_json::from_str(raw).map_err(|_| Denied)?;
    visible(&value).then_some(value).ok_or(Denied)
}

fn audience(raw: &str) -> Result<String, Denied> {
    if raw.starts_with('[') {
        let [client]: [String; 1] = serde_json::from_str(raw).map_err(|_| Denied)?;
        Ok(client)
    } else {
        identifier(raw)
    }
}

fn valid_until(claims: &Claims<'_>, now: i64, skew: i64) -> Result<i64, Denied> {
    if claims.contains_key("nonce") {
        return Err(Denied);
    }
    let events: Claims<'_> = serde_json::from_str(field(claims, "events")?).map_err(|_| Denied)?;
    let event: Claims<'_> =
        serde_json::from_str(field(&events, LOGOUT_EVENT)?).map_err(|_| Denied)?;
    if events.len() != 1 || !event.is_empty() {
        return Err(Denied);
    }
    let iat: i64 = serde_json::from_str(field(claims, "iat")?).map_err(|_| Denied)?;
    let exp: i64 = serde_json::from_str(field(claims, "exp")?).map_err(|_| Denied)?;
    let lifetime = exp.checked_sub(iat).ok_or(Denied)?;
    let until = exp.checked_add(skew).ok_or(Denied)?;
    if iat < 0
        || !(1..=MAX_LIFETIME_SECONDS).contains(&lifetime)
        || iat > now.checked_add(skew).ok_or(Denied)?
        || now >= until
    {
        return Err(Denied);
    }
    Ok(until)
}

#[derive(Clone, Copy)]
pub struct ReplayKey<'a> {
    pub tenant_id: i64,
    pub key: IssuerKey<'a>,
    pub jti_sha256: Hash,
}

#[derive(Clone, Copy)]
pub enum Observation {
    /// A signature-verified, session-bound presentation.
    Presented,
    /// Independent authoritative replay evidence, even if unseen locally.
    Replayed,
}

enum Fence {
    ConsumedUntil(i64),
    ReplayedUntil(i64),
    Replayed,
}

struct Entry {
    jti: Hash,
    fence: Fence,
}

struct Bucket<'a> {
    key: IssuerKey<'a>,
    entries: Vec<Entry>,
    last_now: i64,
    sealed_until: Option<i64>,
}

impl Bucket<'_> {
    fn valid_clock(&self, now: i64) -> bool {
        (self.last_now..=MAX_NOW).contains(&now)
    }

    fn is_sealed(&self, now: i64) -> bool {
        match self.sealed_until {
            None => false,
            Some(until) => !self.valid_clock(now) || now < until,
        }
    }

    /// A rollback must never resurrect a token whose slot was recycled.
    fn make_room(&mut self, capacity: usize, now: i64) -> bool {
        let floor = if self.valid_clock(now) {
            now
        } else {
            self.last_now
        };
        if self.sealed_until.is_some_and(|until| floor >= until) {
            self.sealed_until = None;
        }
        let previous = self.entries.len();
        self.entries.retain(|entry| match entry.fence {
            Fence::ConsumedUntil(end) | Fence::ReplayedUntil(end) => end > floor,
            Fence::Replayed => true,
        });
        if self.entries.len() < previous {
            self.last_now = floor;
        }
        self.entries.len() < capacity
    }
}

pub struct OidcBackchannelLogoutGuard<'a, P> {
    tenant_id: i64,
    skew: i64,
    capacity: usize,
    provider: P,
    buckets: Vec<Bucket<'a>>,
}

impl<'a, P: LogoutProvider> OidcBackchannelLogoutGuard<'a, P> {
    /// Reserve disjoint quotas up front. Neither incoming keys nor replay
    /// floods can borrow slots or advance another signing key's clock.
    pub fn new(
        tenant_id: i64,
        keys: &[IssuerKey<'a>],
        skew_seconds: i64,
        capacity_per_key: usize,
        provider: P,
    ) -> Result<Self, Denied> {
        if tenant_id <= 0
            || !(1..=MAX_KEYS_PER_TENANT).contains(&keys.len())
            || !(0..=MAX_SKEW_SECONDS).contains(&skew_seconds)
            || capacity_per_key == 0
            || keys.len().checked_mul(capacity_per_key).ok_or(Denied)? > MAX_IDS_PER_TENANT
        {
            return Err(Denied);
        }
        let mut buckets = Vec::<Bucket>::new();
        buckets.try_reserve_exact(keys.len()).map_err(|_| Denied)?;
        for &key in keys {
            if !visible(key.issuer)
                || !provider.canonical_origin(key.issuer)
                || provider.ct_eq(key.thumbprint, ZERO)
                || buckets.iter().any(|b| {
                    b.key.issuer == key.issuer && provider.ct_eq(b.key.thumbprint, key.thumbprint)
                })
            {
                return Err(Denied);
            }
            let mut entries = Vec::new();
            entries
                .try_reserve_exact(capacity_per_key)
                .map_err(|_| Denied)?;
            buckets.push(Bucket {
                key,
                entries,
                last_now: 0,
                sealed_until: None,
            });
        }
        Ok(Self {
            tenant_id,
            skew: skew_seconds,
            capacity: capacity_per_key,
            provider,
            buckets,
        })
    }

    fn bound_jti(&self, live: &LiveSession<'_>, claims: &Claims<'_>) -> Result<Hash, Denied> {
        if audience(field(claims, "aud")?)? != live.client_id
            || identifier(field(claims, "iss")?)? != live.key.issuer
            || !(claims.contains_key("sub") || claims.contains_key("sid"))
        {
            return Err(Denied);
        }
        for (name, expected) in [("sub", live.sub_sha256), ("sid", live.sid_sha256)] {
            if expected.is_some_and(|hash| self.provider.ct_eq(hash, ZERO)) {
                return Err(Denied);
            }
            if let Some(raw) = claims.get(name) {
                let value = identifier(raw.get())?;
                if (name == "sub" && value.len() > MAX_SUB_BYTES)
                    || !self
                        .provider
                        .ct_eq(self.provider.sha256(&value), expected.ok_or(Denied)?)
                {
                    return Err(Denied);
                }
            }
        }
        Ok(self.provider.sha256(&identifier(field(claims, "jti")?)?))
    }

    fn bucket(&mut self, key: IssuerKey<'_>) -> Result<(&P, &mut Bucket<'a>), Denied> {
        let provider = &self.provider;
        let bucket = self
            .buckets
            .iter_mut()
            .find(|b| {
                b.key.issuer == key.issuer && provider.ct_eq(b.key.thumbprint, key.thumbprint)
            })
            .ok_or(Denied)?;
        Ok((provider, bucket))
    }

    /// Observe before authorization or time checks. Terminal evidence returns
    /// Denied even when latched successfully. Only a trusted clock can retire
    /// a temporary fence. A broken clock cannot suppress a confirmed replay.
    pub fn observe(
        &mut self,
        id: ReplayKey<'_>,
        observation: Observation,
        now: i64,
    ) -> Result<(), Denied> {
        if id.tenant_id != self.tenant_id
            || !visible(id.key.issuer)
            || self.provider.ct_eq(id.key.thumbprint, ZERO)
            || self.provider.ct_eq(id.jti_sha256, ZERO)
        {
            return Err(Denied);
        }
        let capacity = self.capacity;
        let skew = self.skew;
        let (provider, bucket) = self.bucket(id.key)?;
        let confirmed = matches!(observation, Observation::Replayed);
        if !confirmed && bucket.is_sealed(now) {
            return Err(Denied);
        }
        let valid_now = bucket.valid_clock(now);
        let last_now = bucket.last_now;
        if let Some(entry) = bucket
            .entries
            .iter_mut()
            .find(|entry| provider.ct_eq(entry.jti, id.jti_sha256))
        {
            match entry.fence {
                Fence::Replayed => return Err(Denied),
                Fence::ReplayedUntil(end) => {
                    if confirmed {
                        entry.fence = Fence::Replayed;
                        return Err(Denied);
                    }
                    if now < end || !valid_now {
                        return Err(Denied);
                    }
                }
                Fence::ConsumedUntil(end) => {
                    if confirmed {
                        entry.fence = Fence::Replayed;
                        return Err(Denied);
                    }
                    if !valid_now {
                        // Do not poison an already-expired slot on a bad clock.
                        if last_now < end {
                            entry.fence = Fence::ReplayedUntil(end);
                        }
                        return Err(Denied);
                    }
                    if now < end {
                        // Keep time-bounded replay denial through `end` so routine
                        // retries never permanently exhaust the shared key bucket.
                        entry.fence = Fence::ReplayedUntil(end);
                        return Err(Denied);
                    }
                }
            }
        }
        if confirmed {
            if bucket.make_room(capacity, now) {
                bucket.entries.push(Entry {
                    jti: id.jti_sha256,
                    fence: Fence::Replayed,
                });
            } else {
                // Time-bound the overflow seal so a burst or bad clock cannot
                // permanently brick back-channel logout for this signing key.
                let base = if bucket.valid_clock(now) {
                    now
                } else {
                    bucket.last_now
                };
                let bound = base
                    .saturating_add(MAX_LIFETIME_SECONDS)
                    .saturating_add(skew.saturating_mul(2));
                let max_entry_end = bucket
                    .entries
                    .iter()
                    .filter_map(|e| match e.fence {
                        Fence::ConsumedUntil(end) | Fence::ReplayedUntil(end) => Some(end),
                        Fence::Replayed => None,
                    })
                    .max()
                    .unwrap_or(0);
                let next_until = bound
                    .max(max_entry_end)
                    .max(bucket.sealed_until.unwrap_or(0));
                bucket.sealed_until = Some(next_until);
            }
            return Err(Denied);
        }
        if !bucket.valid_clock(now) {
            return Err(Denied);
        }
        Ok(())
    }

    /// Check and consume in one critical section. Never log the JWT or
    /// propagate decoder diagnostics. Failed fresh requests consume no slots.
    pub fn consume(
        &mut self,
        user: &P::User,
        live: &LiveSession<'_>,
        token: &LogoutToken<'_>,
        now: i64,
    ) -> Result<(), Denied> {
        if live.tenant_id != self.tenant_id
            || token.tenant_id != self.tenant_id
            || live.generation == Generation(0)
            || live.generation != token.generation
            || token.payload.len() > MAX_PAYLOAD_BYTES
            || !visible(live.client_id)
            || self.provider.ct_eq(live.key.thumbprint, ZERO)
            || !self.provider.ct_eq(
                live.key.thumbprint,
                token.verified_thumbprint.ok_or(Denied)?,
            )
        {
            return Err(Denied);
        }
        let claims: Claims<'_> = parse_json(token.payload).map_err(|_| Denied)?;
        let jti = self.bound_jti(live, &claims)?;
        let id = ReplayKey {
            tenant_id: live.tenant_id,
            key: live.key,
            jti_sha256: jti,
        };
        self.observe(id, Observation::Presented, now)?;
        if !self.provider.require_direct_user(user, live) {
            return Err(Denied);
        }
        let until = valid_until(&claims, now, self.skew)?;
        let capacity = self.capacity;
        let (_, bucket) = self.bucket(live.key)?;
        if !bucket.make_room(capacity, now) {
            return Err(Denied);
        }
        bucket.entries.push(Entry {
            jti,
            fence: Fence::ConsumedUntil(until),
        });
        bucket.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use std::cell::Cell;

    const PRIMARY: IssuerKey<'static> = IssuerKey {
        issuer: "https://op.example",
        thumbprint: [1; 32],
    };
    const ROTATED: IssuerKey<'static> = IssuerKey {
        thumbprint: [2; 32],
        ..PRIMARY
    };
    const OTHER: IssuerKey<'static> = IssuerKey {
        issuer: "https://other.example",
        ..PRIMARY
    };
    const USER: (Option<i64>, i64, Generation) = (Some(1), 7, Generation(3));

    #[derive(Default)]
    struct Checks {
        authorizations: Cell<usize>,
    }

    impl LogoutProvider for Checks {
        type User = (Option<i64>, i64, Generation);

        fn sha256(&self, value: &str) -> Hash {
            if value == "zero-digest" {
                return ZERO;
            }
            let hex = setjoin_contracts::command::request_digest_v1(value);
            setjoin_contracts::ids::Digest::from_hex(&hex).unwrap().0
        }

        fn ct_eq(&self, left: Hash, right: Hash) -> bool {
            left == right
        }

        fn canonical_origin(&self, issuer: &str) -> bool {
            crate::oidc_backchannel_logout_provider!(@origin issuer)
        }

        fn require_direct_user(&self, user: &Self::User, live: &LiveSession<'_>) -> bool {
            self.authorizations.set(self.authorizations.get() + 1);
            *user == (Some(live.tenant_id), live.owner.get(), live.generation)
        }
    }

    type Guard = OidcBackchannelLogoutGuard<'static, Checks>;

    fn guard(cap: usize) -> Guard {
        Guard::new(1, &[PRIMARY, ROTATED, OTHER], 10, cap, Checks::default()).unwrap()
    }

    fn session(key: IssuerKey<'static>) -> LiveSession<'static> {
        let checks = Checks::default();
        LiveSession {
            tenant_id: 1,
            key,
            client_id: "rp",
            owner: ActorId::new(7).unwrap(),
            generation: USER.2,
            sub_sha256: Some(checks.sha256("subject")),
            sid_sha256: Some(checks.sha256("session")),
        }
    }

    fn claims(key: IssuerKey<'_>, id: &str) -> Value {
        json!({
            "iss": key.issuer, "aud": "rp", "sub": "subject", "sid": "session",
            "jti": id, "iat": 100, "exp": 200,
            "events": {"http://schemas.openid.net/event/backchannel-logout": {}}
        })
    }

    fn token(payload: &[u8]) -> LogoutToken<'_> {
        LogoutToken {
            tenant_id: 1,
            generation: USER.2,
            verified_thumbprint: Some(PRIMARY.thumbprint),
            payload,
        }
    }

    fn consume(
        g: &mut Guard,
        key: IssuerKey<'static>,
        body: Value,
        now: i64,
    ) -> Result<(), Denied> {
        let bytes = serde_json::to_vec(&body).unwrap();
        let jwt = LogoutToken {
            verified_thumbprint: Some(key.thumbprint),
            ..token(&bytes)
        };
        g.consume(&USER, &session(key), &jwt, now)
    }

    fn evidence(key: IssuerKey<'static>, id: &str) -> ReplayKey<'static> {
        ReplayKey {
            tenant_id: 1,
            key,
            jti_sha256: Checks::default().sha256(id),
        }
    }

    #[test]
    fn rejects_bad_quotas_and_noncanonical_or_ambiguous_pins() {
        for (tenant, skew, capacity) in [
            (0, 0, 1),
            (-1, 0, 1),
            (1, -1, 1),
            (1, MAX_SKEW_SECONDS + 1, 1),
            (1, 0, 0),
            (1, 0, MAX_IDS_PER_TENANT / 2 + 1),
            (1, 0, usize::MAX),
        ] {
            assert!(
                Guard::new(tenant, &[PRIMARY, OTHER], skew, capacity, Checks::default()).is_err()
            );
        }
        for keys in [
            vec![],
            vec![PRIMARY; MAX_KEYS_PER_TENANT + 1],
            vec![PRIMARY, PRIMARY],
            vec![IssuerKey {
                thumbprint: ZERO,
                ..PRIMARY
            }],
        ] {
            assert!(Guard::new(1, &keys, 0, 1, Checks::default()).is_err());
        }
        for issuer in [
            "",
            "http://op.example",
            "https://op.example/",
            "https://127.1",
            "https://0177.0.0.1",
            "https://op.example:443",
            "https://Op.example",
            "https://op..example",
            "https://op.local",
            "https://op.localhost",
            "https://op.internal",
            "https://op.example\u{000c}",
        ] {
            let key = IssuerKey { issuer, ..PRIMARY };
            assert!(Guard::new(1, &[key], 0, 1, Checks::default()).is_err());
        }
        assert!(Guard::new(
            1,
            &[PRIMARY],
            MAX_SKEW_SECONDS,
            MAX_IDS_PER_TENANT,
            Checks::default()
        )
        .is_ok());
    }

    #[test]
    fn accepts_either_or_both_selectors_and_a_singleton_audience() {
        for absent in ["sub", "sid", "neither"] {
            let mut body = claims(PRIMARY, "first");
            body.as_object_mut().unwrap().remove(absent);
            body["aud"] = json!(["rp"]);
            assert_eq!(consume(&mut guard(1), PRIMARY, body, 100), Ok(()));
        }
    }

    #[test]
    fn subject_limit_applies_even_when_the_live_digest_matches() {
        let mut g = guard(1);
        for (length, expected) in [(MAX_SUB_BYTES + 1, Err(Denied)), (MAX_SUB_BYTES, Ok(()))] {
            let sub = "x".repeat(length);
            let mut live = session(PRIMARY);
            live.sub_sha256 = Some(g.provider.sha256(&sub));
            let mut body = claims(PRIMARY, "first");
            body["sub"] = json!(sub);
            let bytes = serde_json::to_vec(&body).unwrap();
            assert_eq!(g.consume(&USER, &live, &token(&bytes), 100), expected);
        }
    }

    #[test]
    fn exact_event_object_nonce_absence_and_strict_document_are_mandatory() {
        let mut g = guard(1);
        let good = claims(PRIMARY, "first");
        for events in [
            json!({}),
            json!(null),
            json!([LOGOUT_EVENT]),
            json!(LOGOUT_EVENT),
            json!({"https://schemas.openid.net/event/backchannel-logout": {}}),
            json!({"http://schemas.openid.net/event/backchannel-logout/": {}}),
            json!({(LOGOUT_EVENT): {}, "other": {}}),
            json!({(LOGOUT_EVENT): null}),
            json!({(LOGOUT_EVENT): []}),
            json!({(LOGOUT_EVENT): {"extra": true}}),
        ] {
            let mut body = good.clone();
            body["events"] = events;
            assert_eq!(consume(&mut g, PRIMARY, body, 100), Err(Denied));
        }
        for nonce in [Value::Null, json!(""), json!("present"), json!(false)] {
            let mut body = good.clone();
            body["nonce"] = nonce;
            assert_eq!(consume(&mut g, PRIMARY, body, 100), Err(Denied));
        }
        for name in ["iss", "aud", "iat", "exp", "events", "jti"] {
            let mut body = good.clone();
            body.as_object_mut().unwrap().remove(name);
            assert_eq!(consume(&mut g, PRIMARY, body, 100), Err(Denied));
        }
        let text = good.to_string();
        for raw in [
            text.replacen('{', r#"{"\u006ati":"first","#, 1),
            text.replace(
                "{}",
                r#"{},"http://schemas.openid.net/event/backchannel-logout":{}"#,
            ),
            text.replacen('{', r#"{"n\u006fnce":null,"#, 1),
            format!("{text}{{}}"),
            "[]".into(),
            " ".repeat(MAX_PAYLOAD_BYTES + 1),
        ] {
            assert_eq!(
                g.consume(&USER, &session(PRIMARY), &token(raw.as_bytes()), 100),
                Err(Denied)
            );
        }
        assert_eq!(format!("{Denied:?}"), "Denied");
        assert_eq!(consume(&mut g, PRIMARY, good, 100), Ok(()));
    }

    #[test]
    fn requires_every_supplied_selector_and_rejects_bad_identifiers() {
        let mut g = guard(1);
        let mut missing = claims(PRIMARY, "first");
        missing.as_object_mut().unwrap().remove("sub");
        missing.as_object_mut().unwrap().remove("sid");
        assert_eq!(consume(&mut g, PRIMARY, missing, 100), Err(Denied));
        for (field, bad) in [
            ("iss", json!(OTHER.issuer)),
            ("aud", json!("RP")),
            ("aud", json!(["rp", "other"])),
            ("aud", json!([])),
            ("sid", json!("Session")),
            ("sub", json!("Subject")),
            ("sid", json!(null)),
            ("sub", json!(false)),
            ("jti", json!("zero-digest")),
            ("jti", json!("x".repeat(MAX_ID_BYTES + 1))),
        ] {
            let mut body = claims(PRIMARY, "first");
            body[field] = bad;
            assert_eq!(consume(&mut g, PRIMARY, body, 100), Err(Denied));
        }
        for bad in [
            "",
            " ",
            "\u{c}",
            "\u{85}",
            "\u{a0}",
            "\u{34f}",
            "\u{115f}",
            "\u{1160}",
            "\u{3164}",
            "\u{ffa0}",
            "\u{202e}",
            "\u{fe0f}",
            "\u{e0100}",
            "\u{e01ef}",
        ] {
            assert_eq!(
                consume(&mut g, PRIMARY, claims(PRIMARY, bad), 100),
                Err(Denied)
            );
        }
        assert_eq!(g.provider.authorizations.get(), 0);
        assert_eq!(
            consume(&mut g, PRIMARY, claims(PRIMARY, "first"), 100),
            Ok(())
        );
    }

    #[test]
    fn rejects_wrong_binding_before_touching_fences_and_requires_direct_user() {
        let mut g = guard(1);
        let live = session(PRIMARY);
        let bytes = claims(PRIMARY, "first").to_string();
        let jwt = token(bytes.as_bytes());
        for user in [
            (None, 7, USER.2),
            (Some(2), 7, USER.2),
            (Some(1), 8, USER.2),
            (Some(1), 7, Generation(4)),
        ] {
            assert_eq!(g.consume(&user, &live, &jwt, 100), Err(Denied));
        }
        assert_eq!(g.consume(&USER, &live, &jwt, 100), Ok(()));
        let zero = Generation(0);
        assert_eq!(
            g.consume(
                &USER,
                &LiveSession {
                    generation: zero,
                    ..live
                },
                &LogoutToken {
                    generation: zero,
                    ..jwt
                },
                100
            ),
            Err(Denied)
        );
        for wrong in [
            LiveSession {
                tenant_id: 2,
                ..live
            },
            LiveSession {
                client_id: "other",
                ..live
            },
            LiveSession {
                sub_sha256: Some(ZERO),
                ..live
            },
            LiveSession {
                sid_sha256: Some(ZERO),
                ..live
            },
            LiveSession {
                sub_sha256: None,
                ..live
            },
            LiveSession {
                sid_sha256: None,
                ..live
            },
        ] {
            assert_eq!(g.consume(&USER, &wrong, &jwt, 100), Err(Denied));
        }
        for bad in [
            LogoutToken {
                tenant_id: 2,
                ..jwt
            },
            LogoutToken {
                generation: Generation(4),
                ..jwt
            },
            LogoutToken {
                verified_thumbprint: None,
                ..jwt
            },
            LogoutToken {
                verified_thumbprint: Some(ZERO),
                ..jwt
            },
            LogoutToken {
                verified_thumbprint: Some(ROTATED.thumbprint),
                ..jwt
            },
        ] {
            assert_eq!(g.consume(&USER, &live, &bad, 100), Err(Denied));
        }
        let id = evidence(PRIMARY, "first");
        for wrong in [
            ReplayKey { tenant_id: 2, ..id },
            ReplayKey {
                jti_sha256: ZERO,
                ..id
            },
            ReplayKey {
                key: IssuerKey {
                    thumbprint: ZERO,
                    ..PRIMARY
                },
                ..id
            },
        ] {
            assert_eq!(g.observe(wrong, Observation::Replayed, 100), Err(Denied));
        }
        assert_eq!(consume(&mut g, PRIMARY, later("next"), 210), Ok(()));
    }

    fn later(id: &str) -> Value {
        let mut body = claims(PRIMARY, id);
        body["iat"] = json!(210);
        body["exp"] = json!(310);
        body
    }

    #[test]
    fn checked_skew_and_lifetime_bounds_do_not_poison_the_clock() {
        let mut g = guard(1);
        for (iat, exp, now) in [
            (0, 1, -1),
            (-1, 1, 0),
            (i64::MIN, i64::MAX, 100),
            (100, 100, 100),
            (100, 99, 100),
            (0, MAX_LIFETIME_SECONDS + 1, 100),
            (100, 200, 89),
            (100, 200, 210),
            (i64::MAX - 10, i64::MAX, 100),
            (100, 200, i64::MAX),
        ] {
            let mut body = claims(PRIMARY, "first");
            body["iat"] = json!(iat);
            body["exp"] = json!(exp);
            assert_eq!(consume(&mut g, PRIMARY, body, now), Err(Denied));
        }
        for bad in [json!(-0.0), json!(100.5), json!("100"), json!(null)] {
            let mut body = claims(PRIMARY, "first");
            body["iat"] = bad;
            assert_eq!(consume(&mut g, PRIMARY, body, 100), Err(Denied));
        }
        for now in [90, 209] {
            assert_eq!(
                consume(&mut guard(1), PRIMARY, claims(PRIMARY, "first"), now),
                Ok(())
            );
        }
        let mut epoch = claims(PRIMARY, "first");
        epoch["iat"] = json!(0);
        epoch["exp"] = json!(MAX_LIFETIME_SECONDS);
        assert_eq!(consume(&mut g, PRIMARY, epoch, 0), Ok(()));
    }

    #[test]
    fn duplicate_latches_before_actor_clock_or_claim_policy_and_cannot_expire() {
        for now in [-1, 100, i64::MAX] {
            let mut g = guard(2);
            let good = claims(PRIMARY, "first");
            assert_eq!(consume(&mut g, PRIMARY, good, 100), Ok(()));
            let mut body = claims(PRIMARY, "first");
            body["nonce"] = json!(null);
            let bytes = body.to_string().replace("first", r"f\u0069rst");
            assert_eq!(
                g.consume(
                    &(None, 7, USER.2),
                    &session(PRIMARY),
                    &token(bytes.as_bytes()),
                    now
                ),
                Err(Denied)
            );
            // Still blocked within the original lifetime (`end = 210`).
            assert_eq!(
                consume(&mut g, PRIMARY, claims(PRIMARY, "first"), 209),
                Err(Denied)
            );
            assert_eq!(g.provider.authorizations.get(), 1);
            assert_eq!(consume(&mut g, PRIMARY, later("other"), 220), Ok(()));
        }
    }

    #[test]
    fn ordinary_pressure_recovers_and_expired_id_cannot_shadow_its_replacement() {
        for cap in [1, 2] {
            let mut g = guard(cap);
            assert_eq!(
                consume(&mut g, PRIMARY, claims(PRIMARY, "first"), 100),
                Ok(())
            );
            if cap == 1 {
                assert_eq!(
                    consume(&mut g, PRIMARY, claims(PRIMARY, "other"), 209),
                    Err(Denied)
                );
            }
            assert_eq!(consume(&mut g, PRIMARY, later("first"), 210), Ok(()));
            let checked = g.provider.authorizations.get();
            assert_eq!(consume(&mut g, PRIMARY, later("first"), 211), Err(Denied));
            assert_eq!(g.provider.authorizations.get(), checked);
        }
    }

    #[test]
    fn replay_cannot_be_reset_by_changing_client_session_or_generation() {
        let mut g = guard(2);
        assert_eq!(
            consume(&mut g, PRIMARY, claims(PRIMARY, "same"), 100),
            Ok(())
        );
        let live = LiveSession {
            generation: Generation(4),
            client_id: "second",
            sid_sha256: Some(g.provider.sha256("second-session")),
            ..session(PRIMARY)
        };
        let user = (Some(1), 7, live.generation);
        let mut body = claims(PRIMARY, "same");
        body["aud"] = json!(live.client_id);
        body["sid"] = json!("second-session");
        let bytes = serde_json::to_vec(&body).unwrap();
        let jwt = LogoutToken {
            generation: live.generation,
            ..token(&bytes)
        };
        assert_eq!(g.consume(&user, &live, &jwt, 100), Err(Denied));
        // Duplicate remains denied throughout its lifetime across clients/generations.
        assert_eq!(
            consume(&mut g, PRIMARY, claims(PRIMARY, "same"), 209),
            Err(Denied)
        );
        assert_eq!(g.provider.authorizations.get(), 1);
    }

    #[test]
    fn observe_reclaims_at_exclusive_deadline_before_sealing_and_blocks_rollback() {
        let mut g = guard(2);
        assert_eq!(
            consume(&mut g, PRIMARY, claims(PRIMARY, "old"), 100),
            Ok(())
        );
        assert_eq!(
            consume(&mut g, PRIMARY, claims(PRIMARY, "older"), 100),
            Ok(())
        );
        let id = evidence(PRIMARY, "external");
        assert_eq!(g.observe(id, Observation::Replayed, 210), Err(Denied));
        assert_eq!(
            consume(&mut g, PRIMARY, claims(PRIMARY, "old"), 209),
            Err(Denied)
        );
        assert_eq!(
            consume(&mut g, PRIMARY, later("external"), 210),
            Err(Denied)
        );
        assert_eq!(consume(&mut g, PRIMARY, later("new"), 210), Ok(()));
    }

    #[test]
    fn terminal_capacity_and_clock_are_isolated_by_both_issuer_and_signing_key() {
        let mut g = guard(1);
        let first = evidence(PRIMARY, "id");
        assert_eq!(g.observe(first, Observation::Replayed, -1), Err(Denied));
        assert_eq!(
            consume(&mut g, PRIMARY, claims(PRIMARY, "id"), 100),
            Err(Denied)
        );
        assert_eq!(g.provider.authorizations.get(), 0);
        assert_eq!(
            g.observe(evidence(PRIMARY, "other"), Observation::Replayed, i64::MAX),
            Err(Denied)
        );
        assert!(g.buckets[0].sealed_until.is_some());
        assert_eq!(consume(&mut g, PRIMARY, later("new"), 220), Err(Denied));
        // Once past the time-bounded seal, the key unseals instead of permanent DoS.
        let until = g.buckets[0].sealed_until.unwrap();
        assert_eq!(
            g.observe(evidence(PRIMARY, "probe"), Observation::Presented, until),
            Ok(())
        );
        // With capacity=1 still holding confirmed `first`, a fresh entry waits;
        // a bucket filled by temporary ConsumedUntil entries recovers completely.
        let mut temp = guard(1);
        assert_eq!(
            consume(&mut temp, PRIMARY, claims(PRIMARY, "tmp"), 100),
            Ok(())
        );
        assert_eq!(
            temp.observe(evidence(PRIMARY, "burst"), Observation::Replayed, 150),
            Err(Denied)
        );
        let temp_until = temp.buckets[0].sealed_until.unwrap();
        let mut recovered = claims(PRIMARY, "recovered");
        recovered["iat"] = json!(temp_until);
        recovered["exp"] = json!(temp_until + 100);
        assert_eq!(consume(&mut temp, PRIMARY, recovered, temp_until), Ok(()));
        // Confirmed Observation::Replayed arriving during an active seal must not be dropped.
        let mut sealed_obs = guard(1);
        assert_eq!(
            consume(&mut sealed_obs, PRIMARY, claims(PRIMARY, "t0"), 100),
            Ok(())
        );
        assert_eq!(
            sealed_obs.observe(evidence(PRIMARY, "b1"), Observation::Replayed, 150),
            Err(Denied)
        );
        let first_until = sealed_obs.buckets[0].sealed_until.unwrap();
        assert_eq!(
            sealed_obs.observe(evidence(PRIMARY, "b2"), Observation::Replayed, 300),
            Err(Denied)
        );
        let mut b2 = claims(PRIMARY, "b2");
        b2["iat"] = json!(300);
        b2["exp"] = json!(600);
        assert_eq!(
            consume(&mut sealed_obs, PRIMARY, b2, first_until),
            Err(Denied)
        );
        assert_eq!(consume(&mut g, ROTATED, claims(ROTATED, "id"), 200), Ok(()));
        assert_eq!(consume(&mut g, OTHER, claims(OTHER, "id"), 100), Ok(()));
    }
}
