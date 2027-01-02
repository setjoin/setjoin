//! In-memory EWS notification cursors. Callers supply monotonic seconds and
//! ordered events from one subscription's authorized change stream. Watermarks
//! here are internal sequence numbers, independent of their opaque wire encoding.
#![forbid(unsafe_code)]

use crate::query::decode_query_component;

/// Upper bound on both the work and the number of events returned per poll.
pub const MAX_EVENTS_PER_POLL: usize = 50;

/// Maximum UTF-8 length after XML reference decoding and before URL parsing.
pub const MAX_CALLBACK_URL_BYTES: usize = 2048;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode<'a> {
    Streaming {
        connection_timeout_minutes: u16,
    },
    Pull {
        timeout_minutes: u16,
    },
    Push {
        callback_url: &'a str,
        status_frequency_minutes: u16,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Active,
    Expired,
    Unsubscribed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidConnectionTimeout,
    InvalidPullTimeout,
    InvalidStatusFrequency,
    InvalidCallbackUrl,
    InvalidWatermark,
    Expired,
    Unsubscribed,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Event<T> {
    pub watermark: u64,
    pub payload: T,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Batch<'a, T> {
    pub previous_watermark: u64,
    pub watermark: u64,
    pub events: &'a [Event<T>],
    /// The supplied slice still contains events to offer on the next poll.
    pub more_events: bool,
    /// Emit a StatusEvent for an empty pull or a due push heartbeat.
    pub status_event: bool,
}

pub struct Subscription<'a> {
    mode: Mode<'a>,
    state: State,
    watermark: u64,
    expires_at_secs: u64,
    last_activity_secs: u64,
    now_secs: u64,
}

impl<'a> Subscription<'a> {
    /// The caller's absolute expiry caps even a repeatedly renewed pull lease.
    pub fn new(
        mode: Mode<'a>,
        watermark: u64,
        now_secs: u64,
        expires_at_secs: u64,
    ) -> Result<Self, Error> {
        match mode {
            Mode::Streaming {
                connection_timeout_minutes,
            } => {
                if !(1..=30).contains(&connection_timeout_minutes) {
                    return Err(Error::InvalidConnectionTimeout);
                }
            }
            Mode::Pull { timeout_minutes } => {
                if !(1..=1440).contains(&timeout_minutes) {
                    return Err(Error::InvalidPullTimeout);
                }
            }
            Mode::Push {
                callback_url,
                status_frequency_minutes,
            } => {
                if !(1..=1440).contains(&status_frequency_minutes) {
                    return Err(Error::InvalidStatusFrequency);
                }
                validate_push_callback_url(callback_url)?;
            }
        }
        if expires_at_secs <= now_secs {
            return Err(Error::Expired);
        }
        Ok(Self {
            mode,
            state: State::Active,
            watermark,
            expires_at_secs,
            last_activity_secs: now_secs,
            now_secs,
        })
    }

    pub fn mode(&self) -> Mode<'a> {
        self.mode
    }

    pub fn watermark(&self) -> u64 {
        self.watermark
    }

    /// ConnectionTimeout closes a GetStreamingEvents connection. The same
    /// subscription can open another connection until the hard expiry.
    pub fn connection_deadline(&mut self, opened_at_secs: u64) -> Option<u64> {
        let Mode::Streaming {
            connection_timeout_minutes,
        } = self.mode
        else {
            return None;
        };
        if self.state(opened_at_secs) != State::Active {
            return None;
        }
        let end = self
            .now_secs
            .saturating_add(u64::from(connection_timeout_minutes) * 60);
        Some(end.min(self.expires_at_secs))
    }

    /// Observe time without letting a stale timestamp revive or shorten a lease.
    pub fn state(&mut self, now_secs: u64) -> State {
        self.now_secs = self.now_secs.max(now_secs);
        let idle_expired = match self.mode {
            Mode::Pull { timeout_minutes } => {
                self.now_secs - self.last_activity_secs >= u64::from(timeout_minutes) * 60
            }
            _ => false,
        };
        if self.state == State::Active && (self.now_secs >= self.expires_at_secs || idle_expired) {
            self.state = State::Expired;
        }
        self.state
    }

    /// Idempotent. Whichever terminal state was reached first is retained.
    pub fn unsubscribe(&mut self, now_secs: u64) -> State {
        if self.state(now_secs) == State::Active {
            self.state = State::Unsubscribed;
        }
        self.state
    }

    /// Accept one page starting strictly after the current cursor. Gaps are
    /// allowed for filtered events. A rejected page never moves the watermark
    /// or renews the lease. Keep the returned batch for any delivery retries.
    pub fn poll<'e, T>(
        &mut self,
        now_secs: u64,
        previous_watermark: u64,
        pending: &'e [Event<T>],
    ) -> Result<Batch<'e, T>, Error> {
        match self.state(now_secs) {
            State::Expired => return Err(Error::Expired),
            State::Unsubscribed => return Err(Error::Unsubscribed),
            State::Active => {}
        }
        if previous_watermark != self.watermark {
            return Err(Error::InvalidWatermark);
        }

        let (events, remaining) = pending.split_at(pending.len().min(MAX_EVENTS_PER_POLL));
        let mut watermark = previous_watermark;
        for event in events {
            if event.watermark <= watermark {
                return Err(Error::InvalidWatermark);
            }
            watermark = event.watermark;
        }

        let status_event = events.is_empty()
            && match self.mode {
                Mode::Pull { .. } => true,
                Mode::Streaming { .. } => false,
                Mode::Push {
                    status_frequency_minutes,
                    ..
                } => {
                    self.now_secs - self.last_activity_secs
                        >= u64::from(status_frequency_minutes) * 60
                }
            };
        if status_event || !events.is_empty() {
            self.last_activity_secs = self.now_secs;
        }
        self.watermark = watermark;
        Ok(Batch {
            previous_watermark,
            watermark,
            events,
            more_events: !remaining.is_empty(),
            status_event,
        })
    }
}

/// Admit only unambiguous ASCII HTTPS URLs with a DNS hostname. The delivery
/// transport must still resolve and pin a public address on every connection
/// and disable redirects. Syntax checks alone cannot prevent DNS rebinding.
pub fn validate_push_callback_url(url: &str) -> Result<(), Error> {
    let invalid = Error::InvalidCallbackUrl;
    if url.len() > MAX_CALLBACK_URL_BYTES || !url.is_ascii() {
        return Err(invalid);
    }
    let (scheme, rest) = url.split_once("://").ok_or(invalid)?;
    if !scheme.eq_ignore_ascii_case("https") {
        return Err(invalid);
    }
    let (authority, resource) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
    let host = match authority.split_once(':') {
        Some((host, port)) => {
            if !port.bytes().all(|b| b.is_ascii_digit())
                || !port.parse::<u16>().is_ok_and(|p| p != 0)
            {
                return Err(invalid);
            }
            host
        }
        None => authority,
    };
    if !valid_callback_host(host) {
        return Err(invalid);
    }

    // RFC 3986 path and query characters. Never decode the authority.
    if !resource
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/?%".contains(&b))
    {
        return Err(invalid);
    }
    let decoded = decode_query_component(resource).ok_or(invalid)?;
    if decoded.chars().any(char::is_control) || decoded.contains('\\') {
        return Err(invalid);
    }
    Ok(())
}

fn valid_callback_host(host: &str) -> bool {
    if host.len() > 253 {
        return false;
    }
    let host = host.to_ascii_lowercase();
    let Some((_, tld)) = host.rsplit_once('.') else {
        return false;
    };
    // Common loopback and IP-literal wildcard DNS aliases.
    if ["localtest.me", "lvh.me", "nip.io", "sslip.io", "xip.io"]
        .iter()
        .any(|suffix| {
            host.strip_suffix(suffix)
                .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
        })
    {
        return false;
    }
    // A letters-only final label excludes IPv4, including shortened, decimal,
    // octal and 0x-prefixed forms. DNS label syntax excludes IPv6 and userinfo.
    if tld.len() < 2
        || !tld.bytes().all(|b| b.is_ascii_alphabetic())
        || matches!(
            tld,
            "local"
                | "localdomain"
                | "internal"
                | "lan"
                | "home"
                | "corp"
                | "private"
                | "intranet"
                | "arpa"
                | "onion"
        )
    {
        return false;
    }
    host.split('.').all(|label| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && !matches!(label, "localhost" | "localhost6" | "loopback" | "metadata")
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn streaming(connection_timeout_minutes: u16) -> Mode<'static> {
        Mode::Streaming {
            connection_timeout_minutes,
        }
    }

    fn pull(timeout_minutes: u16) -> Mode<'static> {
        Mode::Pull { timeout_minutes }
    }

    fn push(status_frequency_minutes: u16) -> Mode<'static> {
        Mode::Push {
            callback_url: "https://notify.example.org/ews",
            status_frequency_minutes,
        }
    }

    fn event(watermark: u64) -> Event<()> {
        Event {
            watermark,
            payload: (),
        }
    }

    #[test]
    fn ews_intervals_are_inclusive_minutes() {
        for mode in [
            streaming(1),
            streaming(30),
            pull(1),
            pull(1440),
            push(1),
            push(1440),
        ] {
            assert!(Subscription::new(mode, 0, 0, 1).is_ok());
        }
        for (mode, error) in [
            (streaming(0), Error::InvalidConnectionTimeout),
            (streaming(31), Error::InvalidConnectionTimeout),
            (pull(0), Error::InvalidPullTimeout),
            (pull(1441), Error::InvalidPullTimeout),
            (push(0), Error::InvalidStatusFrequency),
            (push(1441), Error::InvalidStatusFrequency),
        ] {
            assert_eq!(Subscription::new(mode, 0, 0, 1).err(), Some(error));
        }
    }

    #[test]
    fn connection_timeout_allows_reconnect_and_respects_expiry() -> Result<(), Error> {
        let mut sub = Subscription::new(streaming(1), 7, 10, 100)?;
        assert_eq!(sub.connection_deadline(10), Some(70));
        assert_eq!(sub.state(70), State::Active);
        assert_eq!(sub.connection_deadline(70), Some(100));
        assert!(!sub.poll::<()>(71, 7, &[])?.status_event);
        assert_eq!(sub.connection_deadline(100), None);
        let mut near_end = Subscription::new(streaming(30), 0, u64::MAX - 1, u64::MAX)?;
        assert_eq!(near_end.connection_deadline(u64::MAX - 1), Some(u64::MAX));
        near_end.unsubscribe(u64::MAX - 1);
        assert_eq!(near_end.connection_deadline(u64::MAX - 1), None);
        Ok(())
    }

    #[test]
    fn pages_advance_only_through_returned_events() -> Result<(), Error> {
        let pending: Vec<_> = (1..=MAX_EVENTS_PER_POLL as u64 + 1).map(event).collect();
        for mode in [pull(1), streaming(1), push(1)] {
            let mut sub = Subscription::new(mode, 0, 0, 100)?;
            let page = sub.poll(1, 0, &pending)?;
            assert_eq!(page.previous_watermark, 0);
            assert_eq!(page.events, &pending[..MAX_EVENTS_PER_POLL]);
            assert!(page.more_events);
            assert_eq!(page.watermark, MAX_EVENTS_PER_POLL as u64);
            let last = sub.poll(2, page.watermark, &pending[page.events.len()..])?;
            assert_eq!(last.events.len(), 1);
            assert!(!last.more_events);
            assert_eq!(last.watermark, pending.len() as u64);
            assert_eq!(sub.watermark(), last.watermark);
        }
        Ok(())
    }

    #[test]
    fn invalid_cursors_and_disordered_pages_are_atomic() -> Result<(), Error> {
        let mut sub = Subscription::new(pull(1), 4, 0, 200)?;
        for cursor in [3, 5] {
            assert_eq!(
                sub.poll(1, cursor, &[event(6)]),
                Err(Error::InvalidWatermark)
            );
        }
        for (a, b) in [(3, 6), (4, 5), (5, 5), (8, 6)] {
            assert_eq!(
                sub.poll(2, 4, &[event(a), event(b)]),
                Err(Error::InvalidWatermark)
            );
            assert_eq!(sub.watermark(), 4);
        }
        let pending = [event(7), event(u64::MAX)];
        let page = sub.poll(3, 4, &pending)?;
        assert_eq!(page.watermark, u64::MAX);
        assert_eq!(
            sub.poll(4, u64::MAX, &[event(0)]),
            Err(Error::InvalidWatermark)
        );
        Ok(())
    }

    #[test]
    fn only_successful_pulls_renew_idle_timeout() -> Result<(), Error> {
        let mut sub = Subscription::new(pull(1), 3, 0, 200)?;
        let empty = sub.poll::<()>(59, 3, &[])?;
        assert!(empty.status_event);
        assert_eq!(empty.watermark, 3);
        assert_eq!(sub.poll(118, 3, &[event(3)]), Err(Error::InvalidWatermark));
        assert_eq!(sub.poll(119, 3, &[event(4)]), Err(Error::Expired));
        assert_eq!(sub.state(0), State::Expired);
        assert_eq!(sub.unsubscribe(120), State::Expired);
        Ok(())
    }

    #[test]
    fn push_status_is_due_only_after_a_quiet_interval() -> Result<(), Error> {
        let mut sub = Subscription::new(push(1), 0, 10, 300)?;
        assert!(!sub.poll::<()>(69, 0, &[])?.status_event);
        assert!(sub.poll::<()>(70, 0, &[])?.status_event);
        assert!(!sub.poll::<()>(70, 0, &[])?.status_event);
        assert!(!sub.poll(130, 0, &[event(2)])?.status_event);
        assert!(!sub.poll::<()>(189, 2, &[])?.status_event);
        assert!(sub.poll::<()>(190, 2, &[])?.status_event);
        assert_eq!(sub.watermark(), 2);
        Ok(())
    }

    #[test]
    fn terminal_states_reject_all_delivery_modes() -> Result<(), Error> {
        for mode in [pull(1), streaming(1), push(1)] {
            assert_eq!(
                Subscription::new(mode, 0, 10, 10).err(),
                Some(Error::Expired)
            );
            let mut sub = Subscription::new(mode, 0, 0, 10)?;
            sub.poll(9, 0, &[event(1)])?;
            assert_eq!(sub.poll(10, 1, &[event(2)]), Err(Error::Expired));
            assert_eq!(sub.watermark(), 1);

            let mut sub = Subscription::new(mode, 0, 0, 10)?;
            assert_eq!(sub.unsubscribe(9), State::Unsubscribed);
            assert_eq!(sub.unsubscribe(10), State::Unsubscribed);
            assert_eq!(sub.poll(11, 0, &[event(1)]), Err(Error::Unsubscribed));
            assert_eq!(sub.watermark(), 0);
        }
        Ok(())
    }

    #[test]
    fn push_requires_a_validated_https_dns_callback() {
        for url in [
            "https://example.org",
            "HTTPS://mail-2.example.org:443/notify?x=a%20b&y=%E2%9C%93",
            "https://events.example:8443?kind=mail",
        ] {
            assert_eq!(validate_push_callback_url(url), Ok(()));
        }
        for url in [
            "http://example.org",
            "https:///example.org",
            "https://example.org@other.example",
            "https://example.org#fragment",
            "https://example.org\\other",
            "https://example.org:0",
            "https://example.org:65536",
            "https://example.org:",
            "https://example.org:443:443",
            "https://example.org/a b",
            "https://example.org/\r\n",
            "https://example.org/%",
            "https://example.org/%g0",
            "https://example.org/%5C",
            "https://example.org/?q=%0d%0A",
            "https://example.org/%C2%85",
            "https://%65xample.org",
        ] {
            let mode = Mode::Push {
                callback_url: url,
                status_frequency_minutes: 1,
            };
            assert_eq!(
                Subscription::new(mode, 0, 0, 10).err(),
                Some(Error::InvalidCallbackUrl),
                "{url:?}"
            );
        }
    }

    #[test]
    fn rejects_ip_literals_private_names_and_malformed_labels() {
        for host in [
            "192.0.2.1",
            "127.1",
            "127.0.0.1:443",
            "10.0.0.1",
            "169.254.169.254",
            "[::1]",
            "[::ffff:127.0.0.1]",
            "2130706433",
            "0177.0.0.1",
            "0x7f000001",
            "0X7f.0.0.0x01",
            "0xa9.0xfe.0xa9.0xfe",
            "LOCALHOST",
            "sub.LocalHost",
            "localtest.me",
            "127.0.0.1.nip.io",
            "127-0-0-1.sslip.io",
            "metadata.google.internal",
            "metadata.example.org",
            "mail.local",
            "mail.private",
            "mail.internal",
            "host",
            "example.123",
            "example.a2",
            "example.org.",
            ".example.org",
            "a..org",
            "-a.org",
            "a-.org",
            "a_b.org",
            "é.org",
        ] {
            assert_eq!(
                validate_push_callback_url(&format!("https://{host}/ews")),
                Err(Error::InvalidCallbackUrl),
                "{host}"
            );
        }
    }

    #[test]
    fn callback_limits_and_escaped_controls() {
        let full = format!(
            "https://example.org/{}",
            "x".repeat(2048 - "https://example.org/".len())
        );
        assert!(validate_push_callback_url(&full).is_ok());
        assert!(validate_push_callback_url(&format!("{full}x")).is_err());
        assert!(validate_push_callback_url(&format!("https://{}.org", "a".repeat(64))).is_err());
        for byte in (0..=31).chain([127]) {
            let url = format!("https://example.org/notify%{byte:02X}");
            assert_eq!(
                validate_push_callback_url(&url),
                Err(Error::InvalidCallbackUrl)
            );
        }
    }
}
