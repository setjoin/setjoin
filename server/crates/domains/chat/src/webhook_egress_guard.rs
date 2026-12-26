//! One authorized, signed Chat POST per admission. Share the guard across
//! dispatchers and sample monotonic milliseconds under the admission lock.
//! Quotas are process-local. Charge before DNS, including failed lookups and
//! retries. A retry needs fresh admission, resolution and signing.
//!
//! The worker must enforce the remaining deadline across DNS, connect, TLS,
//! write and response. Resolve the exact name without search suffixes, pin
//! the returned socket, verify TLS and set Host for the name. Disable proxies,
//! additional lookups, automatic retries and redirects. Serialize the final
//! write handoff with revocation. Never log URLs, payloads, keys or headers.
#![forbid(unsafe_code)]

use crate::outbound_webhook_guard as outbound;
pub use outbound::{
    MAX_DNS_ANSWERS, MAX_PAYLOAD_BYTES, MAX_REDIRECTS, MAX_URL_BYTES, SIGNATURE_HEADER,
};
use setjoin_authz::ssrf::valid_url;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::fmt::Write;
use std::net::IpAddr;
use std::time::Duration;

pub const MAX_TIMEOUT_MS: i64 = 10_000;
pub const MAX_PER_MINUTE: usize = 60;
pub const MAX_TENANTS: usize = 4_096;
const WINDOW_MS: i64 = 60_000;

/// Server policy for the authenticated tenant. Limits may only be lowered.
#[derive(Clone, Copy)]
pub struct TenantPolicy {
    pub tenant_id: i64,
    pub max_per_minute: usize,
    pub max_payload_bytes: usize,
    pub timeout_ms: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    InvalidTime,
    InvalidKey,
    RateLimited,
    AtCapacity,
    TimedOut,
    Webhook(outbound::Denial),
}

impl From<outbound::Denial> for Denial {
    fn from(reason: outbound::Denial) -> Self {
        Self::Webhook(reason)
    }
}

/// Disabled by default. Each tenant occupies at most one bounded expiry queue
/// regardless of the number of subscriptions, channels or URLs it uses.
#[derive(Default)]
pub struct WebhookEgressGuard {
    webhooks: outbound::WebhookGuard,
    buckets: HashMap<i64, VecDeque<i64>>,
    last_ms: i64,
}

pub struct Attempt<'a> {
    delivery: outbound::Delivery<'a>,
    key: &'a [u8; 32],
    budget: Budget,
}

pub struct SignedPost<'a> {
    post: outbound::Post<'a>,
    budget: &'a mut Budget,
}

struct Budget {
    last_ms: i64,
    deadline_ms: i64,
}

impl WebhookEgressGuard {
    pub fn enable(&mut self) {
        self.webhooks.enable();
    }

    /// Revoke existing attempts without forgiving outstanding charges.
    pub fn kill_switch(&mut self) {
        self.webhooks.kill_switch();
    }

    /// Bind the subscription's dedicated random key and exact serialized body.
    /// Obtain the URL, key and policy together from trusted tenant configuration.
    pub fn admit<'a>(
        &mut self,
        policy: TenantPolicy,
        url: &'a str,
        body: &'a [u8],
        key: &'a [u8; 32],
        now_ms: i64,
    ) -> Result<Attempt<'a>, Denial> {
        if policy.tenant_id <= 0
            || !(1..=MAX_PER_MINUTE).contains(&policy.max_per_minute)
            || !(1..=MAX_PAYLOAD_BYTES).contains(&policy.max_payload_bytes)
            || !(1..=MAX_TIMEOUT_MS).contains(&policy.timeout_ms)
        {
            return Err(Denial::InvalidPolicy);
        }
        if now_ms < 0 || now_ms < self.last_ms {
            return Err(Denial::InvalidTime);
        }
        let deadline_ms = now_ms
            .checked_add(policy.timeout_ms)
            .ok_or(Denial::InvalidTime)?;
        let expiry = now_ms.checked_add(WINDOW_MS).ok_or(Denial::InvalidTime)?;
        if key.iter().all(|&b| b == 0) {
            return Err(Denial::InvalidKey);
        }
        if body.is_empty() || body.len() > policy.max_payload_bytes {
            return Err(outbound::Denial::InvalidPayload.into());
        }
        // plan bounds the input and requires a strict DNS authority on HTTPS
        // port 443. Authz uses url::Url's HTTPS host parser (the same parser as
        // url::Host::parse) for IDNA validation, including malformed A-labels.
        let delivery = self.webhooks.plan(url, body)?;
        if !valid_url(url) {
            return Err(outbound::Denial::InvalidUrl.into());
        }
        self.charge(policy, now_ms, expiry)?;
        self.last_ms = now_ms;
        Ok(Attempt {
            delivery,
            key,
            budget: Budget {
                last_ms: now_ms,
                deadline_ms,
            },
        })
    }

    fn charge(&mut self, policy: TenantPolicy, now_ms: i64, expiry: i64) -> Result<(), Denial> {
        if let Some(queue) = self.buckets.get_mut(&policy.tenant_id) {
            // A lower policy can deny even with expired entries. Leave the
            // ledger and clock unchanged on denial.
            if queue.iter().filter(|&&t| t > now_ms).count() >= policy.max_per_minute {
                return Err(Denial::RateLimited);
            }
            if queue.front().is_some_and(|&t| t <= now_ms) {
                queue.retain(|&t| t > now_ms);
            } else {
                queue.try_reserve(1).map_err(|_| Denial::AtCapacity)?;
            }
            queue.push_back(expiry);
            return Ok(());
        }
        let mut queue = VecDeque::new();
        queue.try_reserve(1).map_err(|_| Denial::AtCapacity)?;
        queue.push_back(expiry);
        self.buckets
            .try_reserve(1)
            .map_err(|_| Denial::AtCapacity)?;
        if self.buckets.len() >= MAX_TENANTS {
            // Expiries are ordered. Never evict a live tenant to make space.
            self.buckets
                .retain(|_, q| q.back().is_some_and(|&t| t > now_ms));
            if self.buckets.len() >= MAX_TENANTS {
                return Err(Denial::AtCapacity);
            }
        }
        self.buckets.insert(policy.tenant_id, queue);
        Ok(())
    }
}

impl Budget {
    fn remaining(&mut self, now_ms: i64) -> Result<Duration, Denial> {
        if now_ms < self.last_ms {
            return Err(Denial::InvalidTime);
        }
        // Once expired, a clock rollback cannot revive this attempt.
        self.last_ms = now_ms;
        if now_ms >= self.deadline_ms {
            return Err(Denial::TimedOut);
        }
        Ok(Duration::from_millis(self.deadline_ms.abs_diff(now_ms)))
    }
}

impl Attempt<'_> {
    /// Exact DNS name and remaining budget for resolution.
    pub fn resolve(&mut self, now_ms: i64) -> Result<(&str, Duration), Denial> {
        let now = u64::try_from(now_ms).map_err(|_| Denial::InvalidTime)?;
        Ok((self.delivery.dns_name(now)?, self.budget.remaining(now_ms)?))
    }

    /// Supply all fresh A/AAAA answers and trusted UTC Unix seconds. The
    /// underlying delivery rejects mixed answers before invoking the signer.
    pub fn dispatch(
        &mut self,
        now_ms: i64,
        answers: &[IpAddr],
        unix_seconds: i64,
    ) -> Result<SignedPost<'_>, Denial> {
        if unix_seconds <= 0 {
            return Err(Denial::InvalidTime);
        }
        let now = u64::try_from(now_ms).map_err(|_| Denial::InvalidTime)?;
        self.budget.remaining(now_ms)?;
        let key = self.key;
        let post = self
            .delivery
            .dispatch(now, answers, unix_seconds, |body, ts| {
                signature(key, body, ts)
            })?;
        Ok(SignedPost {
            post,
            budget: &mut self.budget,
        })
    }
}

impl SignedPost<'_> {
    /// Recheck immediately before writing. Use only the supplied headers,
    /// exact body and pinned connect_to socket.
    pub fn request(&mut self, now_ms: i64) -> Result<(&outbound::Post<'_>, Duration), Denial> {
        if self.post.is_revoked() {
            return Err(outbound::Denial::Disabled.into());
        }
        Ok((&self.post, self.budget.remaining(now_ms)?))
    }

    /// A late success is a timeout. Never consume a Location header.
    pub fn finish(mut self, now_ms: i64, status: u16) -> Result<(), Denial> {
        self.request(now_ms)?;
        match status {
            200..=299 => Ok(()),
            300..=399 => Err(outbound::Denial::Redirect.into()),
            _ => Err(outbound::Denial::PermanentFailure.into()),
        }
    }
}

// RFC 2104 HMAC-SHA256 over decimal Unix seconds, '.', and the exact body.
// The fixed 32-byte key fits one SHA-256 block. Stream the body without copying.
fn signature(key: &[u8; 32], body: &[u8], timestamp: i64) -> Option<String> {
    let pad = |byte| {
        let mut block = [byte; 64];
        for (slot, k) in block.iter_mut().zip(key) {
            *slot ^= k;
        }
        block
    };
    let timestamp = timestamp.to_string();
    let inner = Sha256::new()
        .chain_update(pad(0x36))
        .chain_update(timestamp.as_bytes())
        .chain_update(b".")
        .chain_update(body)
        .finalize();
    let tag = Sha256::new()
        .chain_update(pad(0x5c))
        .chain_update(inner)
        .finalize();
    let mut header = String::new();
    header
        .try_reserve_exact(outbound::MAX_SIGNATURE_BYTES)
        .ok()?;
    write!(header, "v1,t={timestamp},sig=").ok()?;
    for byte in tag {
        write!(header, "{byte:02x}").ok()?;
    }
    Some(header)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr};

    const URL: &str = "https://Hooks.Example.com:443/events?token=private-marker";
    const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    const TS: i64 = 1_700_000_000;
    const POLICY: TenantPolicy = TenantPolicy {
        tenant_id: 1,
        max_per_minute: 2,
        max_payload_bytes: MAX_PAYLOAD_BYTES,
        timeout_ms: MAX_TIMEOUT_MS,
    };
    const KEY: [u8; 32] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31,
    ];

    fn enabled() -> WebhookEgressGuard {
        let mut guard = WebhookEgressGuard::default();
        guard.enable();
        guard
    }

    #[test]
    fn refuses_ambiguous_or_non_public_targets_before_charging() {
        let mut guard = enabled();
        for url in [
            "http://hooks.example.com",
            "https://example.com:8443",
            "https://@example.com",
            "https://user:private-marker@example.com",
            "https://example.com\\@other.com",
            "https://example.com#frag",
            "https://example.com/%0a",
            "https://example.com/?q=%0D",
            "https://example.com/\t",
            "https://example.com\r\nX-Test: injected",
            "https://localhost",
            "https://localservice",
            "https://hooks.localhost",
            "https://metadata.google.internal",
            "https://foo.local",
            "https://127.1",
            "https://0x7f000001",
            "https://0x7f.0.0.1",
            "https://1.1.1.1",
            "https://[::1]",
            "https://[::ffff:1.1.1.1]",
            "https://%65xample.com",
            "https://bad..com",
            "https://xn--a.example.com",
            "https://a\u{200b}.example.com",
            &format!("https://example.com/{}", "x".repeat(MAX_URL_BYTES)),
        ] {
            let error = guard.admit(POLICY, url, b"{}", &KEY, 1).err();
            assert_eq!(error, Some(Denial::Webhook(outbound::Denial::InvalidUrl)));
            assert_eq!(format!("{error:?}"), "Some(Webhook(InvalidUrl))");
        }
        assert!(guard.buckets.is_empty());
        assert!(guard
            .admit(POLICY, "https://xn--bcher-kva.com", b"{}", &KEY, 0)
            .is_ok());
    }

    #[test]
    fn rejects_empty_excessive_or_mixed_dns_and_cannot_retry_in_place() {
        let mut guard = enabled();
        let mut reject = |answers: &[IpAddr]| {
            let policy = TenantPolicy {
                max_per_minute: MAX_PER_MINUTE,
                ..POLICY
            };
            let mut attempt = guard.admit(policy, URL, b"{}", &KEY, 0).unwrap();
            assert_eq!(
                attempt.dispatch(1, answers, TS).err(),
                Some(outbound::Denial::UnsafeDns.into())
            );
            assert!(attempt.dispatch(2, &[PUBLIC], TS).is_err());
        };
        reject(&[]);
        reject(&[PUBLIC; MAX_DNS_ANSWERS + 1]);
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.255",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fc00::1",
            "fd00::1",
            "::ffff:127.0.0.1",
            "::ffff:1.1.1.1",
            "2002::1",
        ] {
            reject(&[PUBLIC, ip.parse().unwrap()]);
        }
    }

    #[test]
    fn signs_exact_multiline_bytes_and_pins_the_checked_peer() {
        let mut guard = enabled();
        let body = b"{\r\n\t\"x\": 1\n}";
        let mut attempt = guard.admit(POLICY, URL, body, &KEY, 10).unwrap();
        assert_eq!(
            attempt.resolve(11),
            Ok(("hooks.example.com", Duration::from_millis(9_999)))
        );
        let v6 = "2606:4700:4700::1111".parse().unwrap();
        let mut signed = attempt.dispatch(12, &[v6, PUBLIC], TS).unwrap();
        let (post, budget) = signed.request(15).unwrap();
        assert_eq!(budget, Duration::from_millis(9_995));
        assert_eq!(post.connect_to, SocketAddr::new(v6, 443));
        assert_eq!(post.host, "hooks.example.com");
        assert_eq!(post.body, body);
        assert_eq!(post.max_redirects, 0);
        // Independent HMAC-SHA256 vector for the literal bytes above.
        assert_eq!(
            post.headers,
            [
                ("Content-Type", "application/json".to_owned()),
                (
                    "X-Webhook-Signature",
                    concat!(
                        "v1,t=1700000000,sig=",
                        "d37c4df4551969085282a8435cfd2f185f171c611b92c3c2e0c3d6844db7c03e"
                    )
                    .to_owned()
                ),
            ]
        );
        assert_eq!(signed.finish(16, 204), Ok(()));
        assert!(attempt.dispatch(17, &[PUBLIC], TS).is_err());
    }

    #[test]
    fn payload_limits_are_in_bytes_and_signing_is_mandatory() {
        let mut guard = enabled();
        let policy = TenantPolicy {
            max_payload_bytes: 2,
            ..POLICY
        };
        let mut body = vec![b'x'; MAX_PAYLOAD_BYTES + 1];
        for invalid in [b"".as_slice(), "雪".as_bytes(), &body] {
            assert_eq!(
                guard.admit(policy, URL, invalid, &KEY, 1).err(),
                Some(outbound::Denial::InvalidPayload.into())
            );
        }
        assert!(guard.admit(POLICY, URL, &body, &KEY, 1).is_err());
        assert_eq!(
            guard.admit(POLICY, URL, b"{}", &[0; 32], 1).err(),
            Some(Denial::InvalidKey)
        );
        body.pop();
        let mut attempt = guard.admit(POLICY, URL, &body, &KEY, 1).unwrap();
        assert!(attempt.dispatch(1, &[PUBLIC], i64::MAX).is_ok());
        let mut attempt = guard.admit(policy, URL, b"{}", &KEY, 1).unwrap();
        assert!(attempt.dispatch(1, &[PUBLIC], 0).is_err());
    }

    #[test]
    fn deadline_includes_resolution_and_rejects_late_success() {
        let mut guard = enabled();
        let policy = TenantPolicy {
            timeout_ms: 5,
            ..POLICY
        };
        let mut attempt = guard.admit(policy, URL, b"{}", &KEY, 10).unwrap();
        assert_eq!(attempt.resolve(9), Err(Denial::InvalidTime));
        attempt.resolve(12).unwrap();
        assert_eq!(
            attempt.dispatch(11, &[PUBLIC], TS).err(),
            Some(Denial::InvalidTime)
        );
        assert_eq!(
            attempt.dispatch(15, &[PUBLIC], TS).err(),
            Some(Denial::TimedOut)
        );
        assert_eq!(
            attempt.dispatch(14, &[PUBLIC], TS).err(),
            Some(Denial::InvalidTime)
        );
        let mut attempt = guard.admit(policy, URL, b"{}", &KEY, 20).unwrap();
        let mut signed = attempt.dispatch(22, &[PUBLIC], TS).unwrap();
        assert_eq!(signed.request(21).err(), Some(Denial::InvalidTime));
        assert_eq!(signed.request(25).err(), Some(Denial::TimedOut));
        assert_eq!(signed.finish(25, 200), Err(Denial::TimedOut));
    }

    #[test]
    fn redirects_are_terminal_and_revocation_survives_reenable() {
        let mut guard = WebhookEgressGuard::default();
        assert!(guard.admit(POLICY, URL, b"{}", &KEY, 0).is_err());
        guard.enable();
        for status in [300, 301, 302, 303, 307, 308, 399] {
            let now = i64::from(status) * WINDOW_MS;
            let mut attempt = guard.admit(POLICY, URL, b"{}", &KEY, now).unwrap();
            let signed = attempt.dispatch(now, &[PUBLIC], TS).unwrap();
            assert_eq!(
                signed.finish(now, status),
                Err(outbound::Denial::Redirect.into())
            );
            assert!(attempt.resolve(now).is_err());
        }
        let now = 399 * WINDOW_MS;
        let mut attempt = guard.admit(POLICY, URL, b"{}", &KEY, now).unwrap();
        let mut signed = attempt.dispatch(now, &[PUBLIC], TS).unwrap();
        guard.kill_switch();
        guard.enable();
        assert_eq!(
            signed.request(now).err(),
            Some(outbound::Denial::Disabled.into())
        );
        assert_eq!(
            guard.admit(POLICY, URL, b"{}", &KEY, now).err(),
            Some(Denial::RateLimited)
        );
    }

    #[test]
    fn invalid_policy_or_clock_never_sweeps_live_charges() {
        let mut guard = enabled();
        guard.admit(POLICY, URL, b"{}", &KEY, 10).unwrap();
        let before = guard.buckets.clone();
        for invalid in [
            TenantPolicy {
                tenant_id: 0,
                ..POLICY
            },
            TenantPolicy {
                tenant_id: -1,
                ..POLICY
            },
            TenantPolicy {
                max_per_minute: 0,
                ..POLICY
            },
            TenantPolicy {
                max_per_minute: MAX_PER_MINUTE + 1,
                ..POLICY
            },
            TenantPolicy {
                timeout_ms: 0,
                ..POLICY
            },
            TenantPolicy {
                timeout_ms: MAX_TIMEOUT_MS + 1,
                ..POLICY
            },
            TenantPolicy {
                max_payload_bytes: 0,
                ..POLICY
            },
            TenantPolicy {
                max_payload_bytes: MAX_PAYLOAD_BYTES + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                guard.admit(invalid, URL, b"{}", &KEY, WINDOW_MS + 10).err(),
                Some(Denial::InvalidPolicy)
            );
        }
        for now in [-1, 9, i64::MAX - MAX_TIMEOUT_MS, i64::MAX] {
            assert_eq!(
                guard.admit(POLICY, URL, b"{}", &KEY, now).err(),
                Some(Denial::InvalidTime)
            );
        }
        assert_eq!(guard.last_ms, 10);
        assert_eq!(guard.buckets, before);
    }

    #[test]
    fn rolling_quota_follows_tenant_across_targets_and_policy_changes() {
        let mut guard = enabled();
        guard.admit(POLICY, URL, b"{}", &KEY, 0).unwrap();
        guard
            .admit(POLICY, "https://other.example.com", b"{}", &KEY, 5)
            .unwrap();
        assert_eq!(
            guard.admit(POLICY, URL, b"{}", &KEY, WINDOW_MS - 1).err(),
            Some(Denial::RateLimited)
        );
        let other = TenantPolicy {
            tenant_id: 2,
            ..POLICY
        };
        guard.admit(other, URL, b"{}", &KEY, WINDOW_MS - 1).unwrap();
        assert_eq!(guard.buckets.len(), 2);
        let lower = TenantPolicy {
            max_per_minute: 1,
            ..POLICY
        };
        let before = guard.buckets.clone();
        assert_eq!(
            guard.admit(lower, URL, b"{}", &KEY, WINDOW_MS).err(),
            Some(Denial::RateLimited)
        );
        assert_eq!(guard.buckets, before);
        guard.admit(POLICY, URL, b"{}", &KEY, WINDOW_MS).unwrap();
        assert_eq!(
            guard.admit(POLICY, URL, b"{}", &KEY, WINDOW_MS + 4).err(),
            Some(Denial::RateLimited)
        );
        guard
            .admit(POLICY, URL, b"{}", &KEY, WINDOW_MS + 5)
            .unwrap();
    }

    #[test]
    fn full_registry_preserves_live_tenants_and_reuses_expired_slots() {
        let mut guard = enabled();
        for id in 1..=MAX_TENANTS {
            let policy = TenantPolicy {
                tenant_id: i64::try_from(id).unwrap(),
                ..POLICY
            };
            guard.admit(policy, URL, b"{}", &KEY, 0).unwrap();
        }
        let extra = TenantPolicy {
            tenant_id: i64::MAX,
            ..POLICY
        };
        assert_eq!(
            guard.admit(extra, URL, b"{}", &KEY, 1).err(),
            Some(Denial::AtCapacity)
        );
        guard.admit(POLICY, URL, b"{}", &KEY, 1).unwrap();
        guard.admit(extra, URL, b"{}", &KEY, WINDOW_MS).unwrap();
        assert_eq!(guard.buckets.len(), 2);
        assert!(guard.buckets.contains_key(&POLICY.tenant_id));
    }
}
