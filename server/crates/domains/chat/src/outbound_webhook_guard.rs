//! In-memory guard for one authorized Chat webhook per delivery. The worker
//! owns deduplication, bounded concurrency and the monotonic millisecond clock.
//! Resolve the exact DNS name afresh without search suffixes for each attempt.
//! Verify TLS and set Host for the DNS name. Check Post::is_revoked after
//! connecting and serialize the final handoff with revocation. POST only to
//! the pinned socket. Disable proxies, redirects, automatic retries and any
//! second lookup. Never log URLs, bodies or signatures.
#![forbid(unsafe_code)]

use setjoin_authz::ssrf::blocked;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Weak};

pub const MAX_URL_BYTES: usize = 2048;
pub const MAX_PAYLOAD_BYTES: usize = 256 * 1024;
pub const MAX_DNS_ANSWERS: usize = 32;
pub const MAX_REDIRECTS: u8 = 0;
pub const MAX_ATTEMPTS: u8 = 8;
pub const MAX_BACKOFF_MS: u64 = 60_000;
pub const MAX_JITTER_MS: u64 = 1_000;
pub const SIGNATURE_HEADER: &str = "X-Webhook-Signature";
/// The only variable application header is the v1 signature.
pub const MAX_SIGNATURE_BYTES: usize = 93; // prefix, 19 timestamp digits and 64 hex digits

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Disabled,
    InvalidUrl,
    InvalidPayload,
    UnsafeDns,
    InvalidSignature,
    NotDue,
    InvalidState,
    Redirect,
    PermanentFailure,
    Exhausted,
    ClockOverflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Http(u16),
    TransientNetworkFailure,
    PermanentFailure,
}

/// Disabled by default. Only this guard owns a strong reference.
#[derive(Default)]
pub struct WebhookGuard {
    active: Option<Arc<()>>,
}

impl WebhookGuard {
    pub fn enable(&mut self) {
        self.active.get_or_insert_with(|| Arc::new(()));
    }

    /// Revoke all outstanding plans and retries, even across re-enablement.
    /// The transport owns cancellation of requests already handed off.
    pub fn kill_switch(&mut self) {
        self.active = None;
    }

    pub fn plan<'a>(&self, url: &'a str, body: &'a [u8]) -> Result<Delivery<'a>, Denial> {
        let active = self.active.as_ref().ok_or(Denial::Disabled)?;
        if body.is_empty() || body.len() > MAX_PAYLOAD_BYTES {
            return Err(Denial::InvalidPayload);
        }
        Ok(Delivery {
            active: Arc::downgrade(active),
            host: public_host(url)?,
            url,
            body,
            attempts: 0,
            state: State::ReadyAt(0),
        })
    }
}

enum State {
    ReadyAt(u64),
    InFlight(u64),
    Finished,
}

pub struct Delivery<'a> {
    active: Weak<()>,
    host: String,
    url: &'a str,
    body: &'a [u8],
    attempts: u8,
    state: State,
}

/// A single HTTPS POST. There is no caller-supplied header map.
pub struct Post<'a> {
    active: &'a Weak<()>,
    pub url: &'a str,
    pub host: &'a str,
    pub connect_to: SocketAddr,
    pub max_redirects: u8,
    pub headers: [(&'static str, String); 2],
    pub body: &'a [u8],
}

impl Post<'_> {
    /// Abort before writing if the guard was killed during connection setup.
    pub fn is_revoked(&self) -> bool {
        self.active.strong_count() == 0
    }
}

impl Delivery<'_> {
    fn check_enabled(&self) -> Result<(), Denial> {
        if self.active.strong_count() == 0 {
            return Err(Denial::Disabled);
        }
        Ok(())
    }

    /// Check before DNS and again at the send boundary.
    pub fn dns_name(&self, now_ms: u64) -> Result<&str, Denial> {
        self.check_enabled()?;
        match self.state {
            State::ReadyAt(due) if now_ms >= due => Ok(&self.host),
            State::ReadyAt(_) => Err(Denial::NotDue),
            _ => Err(Denial::InvalidState),
        }
    }

    /// Supply the complete, unfiltered A/AAAA answer set for dns_name().
    /// Bind a trusted server signer to this subscription's secret. It must
    /// return the platform v1 HMAC-SHA256 over `<unix>.<exact body>` or None
    /// on failure. Never take a signature from a message or subscription.
    pub fn dispatch(
        &mut self,
        now_ms: u64,
        answers: &[IpAddr],
        unix_seconds: i64,
        sign: impl FnOnce(&[u8], i64) -> Option<String>,
    ) -> Result<Post<'_>, Denial> {
        self.dns_name(now_ms)?;
        self.state = State::Finished;
        let peer = answers.first().ok_or(Denial::UnsafeDns)?;
        if answers.len() > MAX_DNS_ANSWERS || !answers.iter().copied().all(public_address) {
            return Err(Denial::UnsafeDns);
        }
        if unix_seconds <= 0 {
            return Err(Denial::InvalidSignature);
        }
        let signature = sign(self.body, unix_seconds).ok_or(Denial::InvalidSignature)?;
        if signature.len() > MAX_SIGNATURE_BYTES || !valid_signature(&signature, unix_seconds) {
            return Err(Denial::InvalidSignature);
        }
        self.check_enabled()?;
        self.attempts = self.attempts.checked_add(1).ok_or(Denial::Exhausted)?;
        self.state = State::InFlight(now_ms);
        Ok(Post {
            active: &self.active,
            url: self.url,
            host: &self.host,
            connect_to: SocketAddr::new(*peer, 443),
            max_redirects: MAX_REDIRECTS,
            headers: [
                ("Content-Type", "application/json".to_owned()),
                (SIGNATURE_HEADER, signature),
            ],
            body: self.body,
        })
    }

    /// Return the earliest next attempt on the monotonic clock, or None
    /// for success. Draw fresh random bits per retry, independent of the peer.
    pub fn finish(
        &mut self,
        outcome: Outcome,
        now_ms: u64,
        random: u64,
    ) -> Result<Option<u64>, Denial> {
        self.check_enabled()?;
        let State::InFlight(started) = self.state else {
            return Err(Denial::InvalidState);
        };
        self.state = State::Finished;
        if now_ms < started {
            return Err(Denial::InvalidState);
        }
        match outcome {
            Outcome::Http(200..=299) => return Ok(None),
            Outcome::Http(300..=399) => return Err(Denial::Redirect),
            Outcome::Http(408 | 429 | 500 | 502..=504) | Outcome::TransientNetworkFailure => {}
            _ => return Err(Denial::PermanentFailure),
        }
        if self.attempts >= MAX_ATTEMPTS {
            return Err(Denial::Exhausted);
        }
        let exponent = self.attempts.checked_sub(1).ok_or(Denial::InvalidState)?;
        let base = 1_000_u64
            .checked_shl(u32::from(exponent))
            .ok_or(Denial::ClockOverflow)?
            .min(MAX_BACKOFF_MS - MAX_JITTER_MS);
        // Reserve room for jitter even when the exponential delay saturates.
        let due = now_ms
            .checked_add(base)
            .and_then(|t| t.checked_add(random % (MAX_JITTER_MS + 1)))
            .ok_or(Denial::ClockOverflow)?;
        self.state = State::ReadyAt(due);
        Ok(Some(due))
    }
}

fn valid_signature(value: &str, timestamp: i64) -> bool {
    let prefix = format!("v1,t={timestamp},sig=");
    value.strip_prefix(&prefix).is_some_and(|tag| {
        tag.len() == 64
            && tag.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            && tag.bytes().any(|b| b != b'0')
    })
}

fn public_address(ip: IpAddr) -> bool {
    if blocked(ip) {
        return false;
    }
    match ip {
        // Azure platform virtual IP is reachable inside a virtual network.
        IpAddr::V4(v4) => v4.octets() != [168, 63, 129, 16],
        IpAddr::V6(v6) => {
            // Only native global unicast. Exclude protocol assignments,
            // 6to4, AS112 and the additional documentation prefix.
            let [first, second, third, ..] = v6.segments();
            (0x2000..=0x3fff).contains(&first)
                && !matches!(
                    (first, second, third),
                    (0x2001, 0..=0x1ff, _)
                        | (0x2002, _, _)
                        | (0x2620, 0x4f, 0x8000)
                        | (0x3fff, 0..=0xfff, _)
                )
        }
    }
}

fn public_host(url: &str) -> Result<String, Denial> {
    if url.len() > MAX_URL_BYTES
        || !url.bytes().all(|b| b.is_ascii_graphic())
        || url.contains(['\\', '#', '"', '<', '>', '[', ']', '^', '`', '{', '|', '}'])
    {
        return Err(Denial::InvalidUrl);
    }
    let (scheme, rest) = url.split_once("://").ok_or(Denial::InvalidUrl)?;
    if !scheme.eq_ignore_ascii_case("https") {
        return Err(Denial::InvalidUrl);
    }
    let authority = rest.split(['/', '?']).next().ok_or(Denial::InvalidUrl)?;
    let host = authority.strip_suffix(":443").unwrap_or(authority);
    // A strictly alphabetic final label also rejects legacy numeric IP forms.
    if host.len() > 253 {
        return Err(Denial::InvalidUrl);
    }
    let host = host.to_ascii_lowercase();
    let (_, tld) = host.rsplit_once('.').ok_or(Denial::InvalidUrl)?;
    if tld.len() < 2
        || !tld.bytes().all(|b| b.is_ascii_alphabetic())
        || !host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(Denial::InvalidUrl);
    }
    const RESERVED: &[&str] = &[
        "local",
        "localdomain",
        "localnet",
        "internal",
        "intranet",
        "intra",
        "lan",
        "home",
        "corp",
        "private",
        "svc",
        "cluster",
        "arpa",
        "onion",
        "alt",
        "invalid",
        "test",
        "example",
    ];
    if RESERVED.contains(&tld)
        || host
            .split('.')
            .any(|s| matches!(s, "localhost" | "metadata" | "instance-data"))
    {
        return Err(Denial::InvalidUrl);
    }
    // Validate escapes in both path and query, including encoded CR/LF.
    for escape in url.split('%').skip(1) {
        let byte = escape
            .get(..2)
            .and_then(|pair| u8::from_str_radix(pair, 16).ok());
        if byte.is_none_or(|b| b.is_ascii_control() || b == b'\\') {
            return Err(Denial::InvalidUrl);
        }
    }
    Ok(host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const URL: &str = "https://Hooks.Example.com:443/events?q=a%20b";
    const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    const TS: i64 = 1_700_000_000;

    fn enabled() -> WebhookGuard {
        let mut guard = WebhookGuard::default();
        guard.enable();
        guard
    }

    // Synthetic signer output. Production supplies the keyed platform signer.
    fn sign(body: &[u8], timestamp: i64) -> Option<String> {
        assert_eq!(body, b"{}");
        Some(format!("v1,t={timestamp},sig={}", "ab".repeat(32)))
    }

    #[test]
    fn only_https_public_dns_names_and_unambiguous_authorities() {
        let guard = enabled();
        for url in [
            "",
            "http://hooks.example.com",
            "ftp://example.com",
            "//example.com",
            " https://example.com",
            "https://example.com:80",
            "https://example.com:443:443",
            "https://user@example.com",
            "https://example.com\\@other.com",
            "https://%65xample.com",
            "https://example.com#fragment",
            "https://example.com/\r",
            "https://example.com?x=\n",
            "https://example.com/%0D",
            "https://example.com?x=%0a",
            "https://example.com/%z",
            "https://localhost",
            "https://a.LOCALHOST",
            "https://intranet",
            "https://a.internal",
            "https://a.LoCaL",
            "https://a.lan",
            "https://a.corp",
            "https://a.home.arpa",
            "https://metadata.google.internal",
            "https://metadata.example.com",
            "https://a.test",
            "https://example.com.",
            "https://bad..com",
            "https://-bad.com",
            "https://bad_.com",
            "https://1.1.1.1",
            "https://127.1",
            "https://2130706433",
            "https://0x7f.0x1",
            "https://[::1]",
            "https://[2606:4700:4700::1111]",
            "https://169.254.169.254",
            &format!("https://{}.com", "a".repeat(64)),
        ] {
            assert_eq!(
                guard.plan(url, b"{}").err(),
                Some(Denial::InvalidUrl),
                "{url}"
            );
        }
        let base = "https://example.com/";
        let exact = format!("{base}{}", "x".repeat(MAX_URL_BYTES - base.len()));
        assert!(guard.plan(&exact, b"{}").is_ok());
        assert!(guard.plan(&(exact + "x"), b"{}").is_err());
    }

    #[test]
    fn refuses_missing_excessive_and_mixed_answers_before_signing() {
        let guard = enabled();
        let reject = |answers: &[IpAddr]| {
            let mut delivery = guard.plan(URL, b"{}").unwrap();
            assert_eq!(
                delivery
                    .dispatch(0, answers, TS, |_, _| unreachable!())
                    .err(),
                Some(Denial::UnsafeDns)
            );
        };
        reject(&[]);
        reject(&[PUBLIC; MAX_DNS_ANSWERS + 1]);
        for address in [
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "169.254.169.254",
            "100.100.100.200",
            "168.63.129.16",
            "192.0.2.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fc00::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:1.1.1.1",
            "64:ff9b::1",
            "2001:db8::1",
            "2001::1",
            "2002::1",
            "3fff::1",
        ] {
            reject(&[PUBLIC, address.parse().unwrap()]);
        }
    }

    #[test]
    fn pins_one_socket_and_signs_the_exact_bounded_body() {
        let guard = enabled();
        assert_eq!(guard.plan(URL, b"").err(), Some(Denial::InvalidPayload));
        let mut bytes = vec![b'x'; MAX_PAYLOAD_BYTES];
        bytes.push(b'x');
        assert_eq!(guard.plan(URL, &bytes).err(), Some(Denial::InvalidPayload));
        bytes.pop();
        let mut delivery = guard.plan(URL, &bytes).unwrap();
        let v6 = "2606:4700:4700::1111".parse().unwrap();
        let post = delivery
            .dispatch(0, &[v6, PUBLIC], i64::MAX, |body, ts| {
                assert_eq!(body, bytes);
                assert_eq!(ts, i64::MAX);
                sign(b"{}", ts)
            })
            .unwrap();
        assert_eq!(post.host, "hooks.example.com");
        assert_eq!(post.url, URL);
        assert_eq!(post.connect_to, SocketAddr::new(v6, 443));
        assert_eq!(post.max_redirects, 0);
        assert_eq!(post.body, bytes);
        assert_eq!(
            post.headers,
            [
                ("Content-Type", "application/json".to_owned()),
                (SIGNATURE_HEADER, sign(b"{}", i64::MAX).unwrap()),
            ]
        );
        assert_eq!(post.headers[1].1.len(), MAX_SIGNATURE_BYTES);
        assert_eq!(
            delivery.dispatch(1, &[PUBLIC], TS, sign).err(),
            Some(Denial::InvalidState)
        );
        assert_eq!(delivery.finish(Outcome::Http(204), 1, 0), Ok(None));
        assert_eq!(delivery.dns_name(2), Err(Denial::InvalidState));
    }

    #[test]
    fn requires_canonical_v1_signature_for_this_timestamp() {
        let guard = enabled();
        let value = sign(b"{}", TS).unwrap();
        for bad in [
            None,
            sign(b"{}", TS - 1),
            Some(value.replace("v1", "v2")),
            Some(value.replace("ab", "00")),
            Some(value.replace("ab", "z0")),
            Some(value.replacen("ab", "\r\n", 1)),
            Some(format!("{value}\nX-Test: 1")),
            Some(format!("{value}ab")),
            Some("a".repeat(MAX_SIGNATURE_BYTES + 1)),
        ] {
            let mut delivery = guard.plan(URL, b"{}").unwrap();
            assert_eq!(
                delivery.dispatch(0, &[PUBLIC], TS, |_, _| bad).err(),
                Some(Denial::InvalidSignature)
            );
        }
        let mut delivery = guard.plan(URL, b"{}").unwrap();
        assert_eq!(
            delivery.dispatch(0, &[PUBLIC], 0, sign).err(),
            Some(Denial::InvalidSignature)
        );
    }

    #[test]
    fn every_redirect_and_permanent_failure_is_terminal() {
        let guard = enabled();
        for code in (300..400).chain([0, 101, 400, 401, 403, 404, 501, 600]) {
            let mut delivery = guard.plan(URL, b"{}").unwrap();
            delivery.dispatch(0, &[PUBLIC], TS, sign).unwrap();
            let reason = if (300..400).contains(&code) {
                Denial::Redirect
            } else {
                Denial::PermanentFailure
            };
            assert_eq!(delivery.finish(Outcome::Http(code), 0, 0), Err(reason));
            assert_eq!(delivery.dns_name(u64::MAX), Err(Denial::InvalidState));
        }
    }

    #[test]
    fn bounded_backoff_prevents_early_or_unlimited_retries() {
        let guard = enabled();
        let mut delivery = guard.plan(URL, b"{}").unwrap();
        let mut now = 0;
        for base in [1000, 2000, 4000, 8000, 16000, 32000, 59000] {
            delivery.dispatch(now, &[PUBLIC], TS, sign).unwrap();
            let due = now + base + MAX_JITTER_MS;
            assert_eq!(
                delivery.finish(Outcome::Http(429), now, MAX_JITTER_MS),
                Ok(Some(due))
            );
            assert!(due - now <= MAX_BACKOFF_MS);
            assert_eq!(
                delivery.finish(Outcome::Http(503), now, 0),
                Err(Denial::InvalidState)
            );
            assert_eq!(delivery.dns_name(due - 1), Err(Denial::NotDue));
            assert_eq!(
                delivery.dispatch(due - 1, &[PUBLIC], TS, sign).err(),
                Some(Denial::NotDue)
            );
            now = due;
        }
        delivery.dispatch(now, &[PUBLIC], TS, sign).unwrap();
        assert_eq!(
            delivery.finish(Outcome::TransientNetworkFailure, now, 0),
            Err(Denial::Exhausted)
        );
        assert_eq!(delivery.dns_name(u64::MAX), Err(Denial::InvalidState));
    }

    #[test]
    fn retries_recheck_dns_and_fail_closed_on_clock_errors() {
        let guard = enabled();
        let mut delivery = guard.plan(URL, b"{}").unwrap();
        delivery.dispatch(0, &[PUBLIC], TS, sign).unwrap();
        assert_eq!(delivery.finish(Outcome::Http(503), 0, 0), Ok(Some(1000)));
        let local = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert_eq!(
            delivery.dispatch(1000, &[local], TS, sign).err(),
            Some(Denial::UnsafeDns)
        );
        for (now, reason) in [(0, Denial::InvalidState), (u64::MAX, Denial::ClockOverflow)] {
            let mut delivery = guard.plan(URL, b"{}").unwrap();
            delivery.dispatch(1, &[PUBLIC], TS, sign).unwrap();
            assert_eq!(
                delivery.finish(Outcome::Http(408), now, u64::MAX),
                Err(reason)
            );
            assert_eq!(delivery.dns_name(u64::MAX), Err(Denial::InvalidState));
        }
    }

    #[test]
    fn kill_revokes_fresh_waiting_and_in_flight_deliveries_permanently() {
        let mut guard = WebhookGuard::default();
        assert_eq!(guard.plan(URL, b"{}").err(), Some(Denial::Disabled));
        guard.enable();
        let mut fresh = guard.plan(URL, b"{}").unwrap();
        let mut retry = guard.plan(URL, b"{}").unwrap();
        retry.dispatch(0, &[PUBLIC], TS, sign).unwrap();
        retry
            .finish(Outcome::TransientNetworkFailure, 0, 0)
            .unwrap();
        let mut sending = guard.plan(URL, b"{}").unwrap();
        let result = sending.dispatch(0, &[PUBLIC], TS, |body, ts| {
            guard.kill_switch();
            sign(body, ts)
        });
        assert_eq!(result.err(), Some(Denial::Disabled));
        guard.enable();
        assert_eq!(
            fresh.dispatch(0, &[PUBLIC], TS, sign).err(),
            Some(Denial::Disabled)
        );
        assert_eq!(retry.dns_name(u64::MAX), Err(Denial::Disabled));
        let mut current = guard.plan(URL, b"{}").unwrap();
        let post = current.dispatch(0, &[PUBLIC], TS, sign).unwrap();
        assert!(!post.is_revoked());
        guard.kill_switch();
        guard.enable();
        assert!(post.is_revoked());
        assert_eq!(
            current.finish(Outcome::Http(503), 1, 0),
            Err(Denial::Disabled)
        );
    }
}
