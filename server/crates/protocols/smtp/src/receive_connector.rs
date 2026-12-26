//! Pure policy for enabled Receive Connectors on one local SMTP binding.
//! Select once per peer. A policy refusal must never fall back to a broader range.

#![forbid(unsafe_code)]

use ipnet::IpNet;
use std::{cmp::Reverse, net::IpAddr, time::Duration};

/// Exchange's maximum TarpitInterval for a single SMTP response.
pub const MAX_TARPIT_INTERVAL: Duration = Duration::from_secs(600);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiveConnector {
    pub id: u64,
    pub remote_ip_ranges: Vec<IpNet>,
    pub auth_mechanisms: AuthMechanisms,
    pub max_message_bytes: Option<u64>,
    pub max_recipients: Option<u32>,
    pub messages_per_minute: Option<u32>,
    pub tarpit_interval: Duration,
}

/// Longest matching CIDR wins, then lowest connector ID. If an ID is
/// repeated at the same specificity, keep its first occurrence.
/// Configure IPv4-mapped peers with IPv4 ranges, as on the SMTP listener.
pub fn select_connector(
    connectors: &[ReceiveConnector],
    remote_ip: IpAddr,
) -> Option<&ReceiveConnector> {
    let peer = remote_ip.to_canonical();
    connectors
        .iter()
        .filter_map(|connector| {
            let prefix = connector
                .remote_ip_ranges
                .iter()
                .filter(|range| range.contains(&peer))
                .map(IpNet::prefix_len)
                .max()?;
            Some((prefix, connector))
        })
        .min_by_key(|(prefix, connector)| (Reverse(*prefix), connector.id))
        .map(|(_, connector)| connector)
}

/// Connector flags. BasicAuthRequireTls restricts BasicAuth and never grants it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AuthMechanism {
    Tls = 1,
    Integrated = 2,
    BasicAuth = 4,
    BasicAuthRequireTls = 8,
    // Bit 16 belongs to ExchangeServer, outside this policy.
    ExternallySecured = 32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuthMechanisms(u8);

impl AuthMechanisms {
    pub fn new(flags: &[AuthMechanism]) -> Self {
        Self(flags.iter().fold(0, |bits, flag| bits | *flag as u8))
    }

    pub fn contains(self, flag: AuthMechanism) -> bool {
        self.0 & flag as u8 != 0
    }

    /// Check permission before accepting a mechanism. The caller supplies
    /// actual transport state and verifies credentials or external trust.
    pub fn check(self, mechanism: AuthMechanism, tls_active: bool) -> Result<(), Rejection> {
        use AuthMechanism::{BasicAuth, BasicAuthRequireTls, Tls};

        if mechanism == BasicAuthRequireTls || !self.contains(mechanism) {
            return Err(Rejection::MechanismDisabled);
        }
        let needs_tls =
            mechanism == Tls || (mechanism == BasicAuth && self.contains(BasicAuthRequireTls));
        if needs_tls && !tls_active {
            return Err(Rejection::TlsRequired);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    MechanismDisabled,
    TlsRequired,
    MessageTooLarge,
    TooManyRecipients,
    RateLimited,
}

impl ReceiveConnector {
    /// Size and recipient totals include the candidate message. The caller
    /// owns the rate window and supplies the count *before* this message.
    /// None means unlimited. An explicit zero is a real limit.
    pub fn check_quotas(
        &self,
        message_bytes: u64,
        recipients: u32,
        accepted_last_minute: u32,
    ) -> Result<(), Rejection> {
        if self
            .max_message_bytes
            .is_some_and(|max| message_bytes > max)
        {
            return Err(Rejection::MessageTooLarge);
        }
        if self.max_recipients.is_some_and(|max| recipients > max) {
            return Err(Rejection::TooManyRecipients);
        }
        if self
            .messages_per_minute
            .is_some_and(|max| accepted_last_minute >= max)
        {
            return Err(Rejection::RateLimited);
        }
        Ok(())
    }

    /// Delay before a negative SMTP reply. Only unauthenticated peers wait.
    pub fn tarpit_delay(&self, authenticated: bool) -> Duration {
        if authenticated {
            Duration::ZERO
        } else {
            self.tarpit_interval.min(MAX_TARPIT_INTERVAL)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use AuthMechanism::*;
    use Rejection::*;

    fn connector(id: u64, ranges: &[&str]) -> ReceiveConnector {
        ReceiveConnector {
            id,
            remote_ip_ranges: ranges.iter().map(|cidr| cidr.parse().unwrap()).collect(),
            auth_mechanisms: AuthMechanisms::default(),
            max_message_bytes: None,
            max_recipients: None,
            messages_per_minute: None,
            tarpit_interval: Duration::ZERO,
        }
    }

    fn selected(connectors: &[ReceiveConnector], peer: &str) -> Option<u64> {
        select_connector(connectors, peer.parse().unwrap()).map(|c| c.id)
    }

    #[test]
    fn most_specific_matching_range_wins_across_all_bindings() {
        let connectors = [
            connector(1, &["0.0.0.0/0", "192.0.2.1/32"]),
            connector(2, &["192.0.2.0/24"]),
            connector(3, &["198.51.100.0/24", "192.0.2.128/25"]),
            connector(4, &["192.0.2.128/32"]),
        ];
        assert_eq!(selected(&connectors, "203.0.113.1"), Some(1));
        assert_eq!(selected(&connectors, "192.0.2.127"), Some(2));
        assert_eq!(selected(&connectors, "192.0.2.128"), Some(4));
        assert_eq!(selected(&connectors, "::ffff:192.0.2.129"), Some(3));
    }

    #[test]
    fn ipv6_and_empty_ranges_never_catch_unrelated_peers() {
        let connectors = [
            connector(1, &[]),
            connector(2, &["::/0"]),
            connector(3, &["2001:db8::/64"]),
            connector(4, &["2001:db8::1/128"]),
        ];
        assert_eq!(selected(&connectors, "192.0.2.1"), None);
        assert_eq!(selected(&connectors, "::1"), Some(2));
        assert_eq!(selected(&connectors, "2001:db8::2"), Some(3));
        assert_eq!(selected(&connectors, "2001:db8::1"), Some(4));
        assert_eq!(selected(&[], "::1"), None);
    }

    #[test]
    fn equal_prefix_prefers_lower_id_regardless_of_order() {
        let mut connectors = [
            connector(9, &["192.0.2.0/24"]),
            connector(5, &["192.0.2.0/24"]),
        ];
        assert_eq!(selected(&connectors, "192.0.2.1"), Some(5));
        connectors.reverse();
        assert_eq!(selected(&connectors, "192.0.2.1"), Some(5));
    }

    #[test]
    fn basic_auth_checks_live_tls_even_when_tls_is_configured() {
        let mask = AuthMechanisms::new(&[Tls, BasicAuth, BasicAuthRequireTls, Integrated]);
        assert_eq!(mask.check(BasicAuth, false), Err(TlsRequired));
        assert_eq!(mask.check(BasicAuth, true), Ok(()));
        assert_eq!(mask.check(Integrated, false), Ok(()));
        assert_eq!(mask.check(Tls, false), Err(TlsRequired));
        assert_eq!(mask.check(Tls, true), Ok(()));
        assert_eq!(mask.check(ExternallySecured, true), Err(MechanismDisabled));
    }

    #[test]
    fn auth_flags_only_grant_the_enabled_mechanism() {
        let modifier = AuthMechanisms::new(&[BasicAuthRequireTls]);
        assert_eq!(modifier.check(BasicAuth, true), Err(MechanismDisabled));
        assert_eq!(
            modifier.check(BasicAuthRequireTls, true),
            Err(MechanismDisabled)
        );
        assert_eq!(
            AuthMechanisms::default().check(Tls, true),
            Err(MechanismDisabled)
        );
        let basic = AuthMechanisms::new(&[BasicAuth, BasicAuth]);
        assert_eq!(basic.check(BasicAuth, false), Ok(()));
        assert_eq!(basic.check(Integrated, true), Err(MechanismDisabled));
        let external = AuthMechanisms::new(&[ExternallySecured]);
        assert_eq!(external.check(ExternallySecured, false), Ok(()));
        assert_eq!(external.check(BasicAuth, true), Err(MechanismDisabled));
    }

    #[test]
    fn quota_limits_include_the_candidate_exactly_once() {
        let mut policy = connector(1, &[]);
        policy.max_message_bytes = Some(1024);
        policy.max_recipients = Some(2);
        policy.messages_per_minute = Some(3);
        assert_eq!(policy.check_quotas(1024, 2, 2), Ok(()));
        assert_eq!(policy.check_quotas(1025, 2, 2), Err(MessageTooLarge));
        assert_eq!(policy.check_quotas(1024, 3, 2), Err(TooManyRecipients));
        assert_eq!(policy.check_quotas(1024, 2, 3), Err(RateLimited));
    }

    #[test]
    fn zero_and_unlimited_rates_are_distinct_and_counters_cannot_wrap() {
        let mut policy = connector(1, &[]);
        assert_eq!(policy.check_quotas(u64::MAX, u32::MAX, u32::MAX), Ok(()));
        policy.messages_per_minute = Some(0);
        assert_eq!(policy.check_quotas(1, 1, 0), Err(RateLimited));
        policy.messages_per_minute = Some(u32::MAX);
        assert_eq!(policy.check_quotas(1, 1, u32::MAX), Err(RateLimited));
    }

    #[test]
    fn tarpit_is_bounded_and_only_for_unauthenticated_replies() {
        let mut policy = connector(1, &[]);
        assert_eq!(policy.tarpit_delay(false), Duration::ZERO);
        policy.tarpit_interval = Duration::from_secs(5);
        assert_eq!(policy.tarpit_delay(false), Duration::from_secs(5));
        policy.tarpit_interval = Duration::MAX;
        assert_eq!(policy.tarpit_delay(false), Duration::from_secs(600));
        assert_eq!(policy.tarpit_delay(true), Duration::ZERO);
    }
}
