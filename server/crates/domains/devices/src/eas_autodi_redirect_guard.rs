//! One Exchange ActiveSync Autodiscover XML chain. Admit the initial URL and
//! each absolute Location in order. Keep the same guard through all redirects.
//! Serialize with enrollment changes and replay committed terminal evidence
//! before use, including after recovery. Never restart a chain at a Location.
//!
//! Disable proxies and automatic redirects. Connect only to the returned
//! address on port 443, verifying TLS against the admitted URL's DNS name.
//! Do not forward credentials or cookies between origins.
#![forbid(unsafe_code)]

pub use crate::eas_folder_sync_cap_guard::{Binding, Device};
use crate::exchange_mobile_policy::State;
use setjoin_authz::{
    principals::{MailboxPrincipal, UserPrincipal},
    ssrf,
};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_http_wire::{
    autodiscover_conformance::{MAX_ADDRESSES, MAX_URL_BYTES},
    eas_sync::RemoteWipe,
    ews_subscription::validate_push_callback_url,
    input,
};
use std::net::IpAddr;

pub const MAX_HOPS: usize = 5;
const PATH: &str = "autodiscover/autodiscover.xml";

/// Fresh tenant ceiling. Zero permits the initial request only.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_hops: usize,
}

/// Supply fresh principals and independently sourced committed device state.
pub struct Access {
    device: Device,
    domain_id: Option<i64>,
    actor: ActorId,
    generation: Generation,
    mailbox: MailboxId,
    direct: bool,
}

impl Access {
    pub fn for_user(user: &UserPrincipal, mailbox: &MailboxPrincipal, device: Device) -> Self {
        Self {
            device,
            domain_id: user.domain_id(),
            actor: user.user(),
            generation: user.generation(),
            mailbox: mailbox.mailbox(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.impersonator().is_none()
                && mailbox.agent_grant_id().is_none()
                && mailbox.authority().is_owner()
                && mailbox.actor() == user.user()
                && mailbox.generation() == user.generation(),
        }
    }

    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        if !self.direct
            || self.domain_id != Some(binding.tenant_id)
            || self.actor != binding.enrollment.owner
            || self.mailbox != binding.mailbox_id
            || self.generation == Generation(0)
            || self.generation != binding.generation
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Fixed audit codes. Never attach a URL, identity or resolver diagnostic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Forbidden,
    WipeFenced,
    Revoked,
    Quarantined,
    DeviceNotAllowed,
    InvalidClock,
    InvalidPolicy,
    HopLimit,
    InvalidUrl,
    OutsideDomain,
    RedirectLoop,
    UnsafeAddress,
    Capacity,
}

pub struct Guard {
    binding: Binding,
    domain: String,
    closed: Option<Denial>,
    last_now: i64,
    visited: Vec<String>,
}

impl Guard {
    /// Pin the original mailbox's authoritative DNS domain, never a domain
    /// inferred from a request, redirect or DNS answer.
    pub fn new(binding: Binding, mailbox_domain: &str) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        let domain = dns_name(mailbox_domain, Denial::InvalidPolicy)?;
        let mut visited = Vec::new();
        visited
            .try_reserve_exact(MAX_HOPS + 1)
            .map_err(|_| Denial::Capacity)?;
        Ok(Self {
            binding,
            domain,
            closed: None,
            last_now: 0,
            visited,
        })
    }

    /// Feed matching events even without a request. Wipe supersedes revocation
    /// and neither can be undone by a stale allowed or quarantined snapshot.
    pub fn observe(&mut self, device: Device) -> Result<(), Denial> {
        if device.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        if device.remote_wipe != RemoteWipe::None
            || matches!(
                device.state,
                Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_))
            )
        {
            self.closed = Some(Denial::WipeFenced);
        } else if self.closed.is_none() && device.state == Some(State::Revoked) {
            self.closed = Some(Denial::Revoked);
        }
        self.closed.map_or(Ok(()), Err)
    }

    /// Supply nondecreasing server Unix seconds. Resolve the supplied bare
    /// hostname as absolute, without search suffixes. Return the full A/AAAA
    /// answer set or an empty slice on failure. Never resolve again to dial.
    pub fn admit<'dns>(
        &mut self,
        access: Access,
        policy: Policy,
        url: &str,
        now: i64,
        resolve: impl FnOnce(&str) -> &'dns [IpAddr],
    ) -> Result<IpAddr, Denial> {
        self.observe(access.device)?;
        access.require_direct_user(self.binding)?;
        if now < self.last_now || now == i64::MAX {
            return Err(Denial::InvalidClock);
        }
        if access.device.state == Some(State::Quarantined) {
            return Err(Denial::Quarantined);
        }
        if access.device.state != Some(State::Allowed) {
            return Err(Denial::DeviceNotAllowed);
        }
        if policy.tenant_id != self.binding.tenant_id || policy.max_hops > MAX_HOPS {
            return Err(Denial::InvalidPolicy);
        }
        // The origin occupies one slot but consumes no redirect.
        if self.visited.len() > policy.max_hops {
            return Err(Denial::HopLimit);
        }

        let host = endpoint(url)?;
        if host != self.domain
            && !host
                .strip_suffix(&self.domain)
                .is_some_and(|prefix| prefix.ends_with('.'))
        {
            return Err(Denial::OutsideDomain);
        }
        // Scheme, port and XML resource are fixed. Host case and explicit
        // default port cannot create a distinct endpoint.
        if self.visited.contains(&host) {
            return Err(Denial::RedirectLoop);
        }
        let answers = resolve(&host);
        if answers.len() > MAX_ADDRESSES || !answers.iter().copied().all(public_address) {
            return Err(Denial::UnsafeAddress);
        }
        let address = answers.first().ok_or(Denial::UnsafeAddress)?.to_canonical();
        self.visited.push(host);
        self.last_now = now;
        Ok(address)
    }
}

fn endpoint(raw: &str) -> Result<String, Denial> {
    if raw.len() > MAX_URL_BYTES {
        return Err(Denial::InvalidUrl);
    }
    let (scheme, rest) = raw.split_once("://").ok_or(Denial::InvalidUrl)?;
    let (authority, path) = rest.split_once('/').ok_or(Denial::InvalidUrl)?;
    if !scheme.eq_ignore_ascii_case("https") || !path.eq_ignore_ascii_case(PATH) {
        return Err(Denial::InvalidUrl);
    }
    dns_name(
        authority.strip_suffix(":443").unwrap_or(authority),
        Denial::InvalidUrl,
    )
}

fn dns_name(raw: &str, invalid: Denial) -> Result<String, Denial> {
    // Check the raw authority before URL normalization. The wire DNS policy
    // requires an alphabetic TLD, excluding even public IPv4 in dotted,
    // integer, octal, shortened and hexadecimal forms. No IP can be a DNS pin.
    input::domain(raw).map_err(|_| invalid)?;
    let mut url = String::new();
    url.try_reserve_exact("https://".len() + 253)
        .map_err(|_| Denial::Capacity)?;
    url.push_str("https://");
    url.push_str(raw);
    // Authz runs the same special-host parser as url::Host::parse, including
    // IDNA validation. The wire check additionally excludes local DNS aliases.
    if validate_push_callback_url(&url).is_err()
        || !ssrf::valid_url(&url)
        || raw
            .split('.')
            .any(|s| s.eq_ignore_ascii_case("instance-data"))
    {
        return Err(invalid);
    }
    url.clear();
    url.push_str(raw);
    url.make_ascii_lowercase();
    Ok(url)
}

fn public_address(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    if ssrf::blocked(ip) {
        return false;
    }
    // Match Autodiscover's additional metadata, transition and special-use
    // exclusions, including IPv4-mapped answers.
    match ip {
        IpAddr::V4(v4) => v4.octets() != [168, 63, 129, 16],
        IpAddr::V6(v6) => {
            matches!(v6.segments(), [0x2000..=0x3fff, ..])
                && !matches!(
                    v6.segments(),
                    [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002, ..] | [0x3fff, 0..=0xfff, ..]
                )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
    use std::net::Ipv4Addr;

    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_hops: MAX_HOPS,
    };
    const START: &str = "https://example.org/Autodiscover/Autodiscover.xml";
    const NEXT: &str = "https://mail.example.org:443/autodiscover/autodiscover.xml";
    const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));

    fn enrollment(owner: i64, device: i64, generation: u64) -> Enrollment {
        Enrollment::new(ActorId::new(owner).unwrap(), device, generation).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 1,
            mailbox_id: MailboxId::new(2).unwrap(),
            enrollment: enrollment(3, 4, 5),
            generation: Generation(6),
        }
    }

    fn access() -> Access {
        let b = binding();
        Access {
            device: Device {
                binding: b,
                state: Some(State::Allowed),
                remote_wipe: RemoteWipe::None,
            },
            domain_id: Some(b.tenant_id),
            actor: b.enrollment.owner,
            generation: b.generation,
            mailbox: b.mailbox_id,
            direct: true,
        }
    }

    fn guard() -> Guard {
        Guard::new(binding(), "EXAMPLE.org").unwrap()
    }

    fn no_dns(_: &str) -> &'static [IpAddr] {
        panic!("denied requests must not reach DNS")
    }

    #[test]
    fn counts_only_redirects_and_rejects_a_sixth_before_resolution() {
        let mut g = guard();
        assert_eq!(
            g.admit(access(), POLICY, START, 0, |_| &[PUBLIC]),
            Ok(PUBLIC)
        );
        for i in 1..=5 {
            let url = format!("https://host{i}.example.org/{PATH}");
            assert_eq!(
                g.admit(access(), POLICY, &url, i, |_| &[PUBLIC]),
                Ok(PUBLIC)
            );
        }
        assert_eq!(
            g.admit(access(), POLICY, NEXT, 6, no_dns),
            Err(Denial::HopLimit)
        );

        let origin_only = Policy {
            max_hops: 0,
            ..POLICY
        };
        let mut g = guard();
        assert_eq!(
            g.admit(access(), origin_only, START, 0, |_| &[PUBLIC]),
            Ok(PUBLIC)
        );
        assert_eq!(
            g.admit(access(), origin_only, NEXT, 0, no_dns),
            Err(Denial::HopLimit)
        );
    }

    #[test]
    fn loops_include_the_origin_and_ignore_case_and_default_port() {
        let mut g = guard();
        assert!(g.admit(access(), POLICY, START, 1, |_| &[PUBLIC]).is_ok());
        assert!(g.admit(access(), POLICY, NEXT, 2, |_| &[PUBLIC]).is_ok());
        for alias in [
            NEXT,
            "https://MAIL.example.org/Autodiscover/Autodiscover.xml",
            "HTTPS://Example.Org:443/autodiscover/autodiscover.XML",
        ] {
            assert_eq!(
                g.admit(access(), POLICY, alias, 3, no_dns),
                Err(Denial::RedirectLoop)
            );
        }
    }

    #[test]
    fn pin_is_the_original_domain_at_a_label_boundary() {
        let mut g = guard();
        for host in ["other.org", "notexample.org", "example.org.other.org"] {
            let url = format!("https://{host}/{PATH}");
            assert_eq!(
                g.admit(access(), POLICY, &url, 100, no_dns),
                Err(Denial::OutsideDomain)
            );
        }
        assert_eq!(
            g.admit(
                access(),
                POLICY,
                "https://A.b.Example.org/autodiscover/autodiscover.xml",
                0,
                |name| {
                    assert!(name == "a.b.example.org");
                    &[PUBLIC]
                }
            ),
            Ok(PUBLIC)
        );
        assert_eq!(
            g.admit(access(), POLICY, NEXT, 1, |_| &[PUBLIC]),
            Ok(PUBLIC)
        );
        assert_eq!(
            g.admit(
                access(),
                POLICY,
                "https://other.org/autodiscover/autodiscover.xml",
                2,
                no_dns
            ),
            Err(Denial::OutsideDomain)
        );
    }

    #[test]
    fn raw_authorities_must_be_dns_names_even_for_public_ips() {
        for host in [
            "",
            "localhost",
            "localhost.example.org",
            "metadata.google.internal",
            "MeTadata.example.org",
            "instance-data.example.org",
            "a.local",
            "a.nip.io",
            "127.1",
            "127.0.0.1",
            "169.254.169.254",
            "[::1]",
            "[::ffff:127.0.0.1]",
            "8.8.8.8",
            "8.8.2056",
            "8.8.8.8.",
            "010.010.010.010",
            "0x08080808",
            "0x8.8.8.8",
            "134744072",
            "%38.8.8.8",
            "xn--a.example.org",
            "example.org.",
            "a..example.org",
            "-x.example.org",
            "user@example.org",
            "@example.org",
            "user:pass@example.org",
            "evil.org\\@example.org",
            "example.org:0",
            "example.org:80",
            "example.org:8443",
            "example.org:0443",
            "example.org:",
            "example.org:443:443",
            "example.org#x",
            "example.org?x",
        ] {
            assert!(Guard::new(binding(), host).is_err());
            let url = format!("https://{host}/{PATH}");
            assert_eq!(
                guard().admit(access(), POLICY, &url, 0, no_dns),
                Err(Denial::InvalidUrl)
            );
        }
    }

    #[test]
    fn rejects_parser_repairs_fragments_and_non_xml_targets_without_echo() {
        for raw in [
            "http://example.org/autodiscover/autodiscover.xml",
            "//example.org/autodiscover/autodiscover.xml",
            "https:///example.org/autodiscover/autodiscover.xml",
            "https://example.org/../autodiscover/autodiscover.xml",
            "https://example.org/autodiscover%2fautodiscover.xml",
            "https://example.org/autodiscover/autodiscover.xml#",
            "https://example.org/autodiscover/autodiscover.xml?email=user@example.org",
            "https://example.org/autodiscover/autodiscover.xml\n",
            "https://example.org/other",
            &"x".repeat(MAX_URL_BYTES + 1),
        ] {
            let error = guard().admit(access(), POLICY, raw, 0, no_dns).unwrap_err();
            assert_eq!(format!("{error:?}"), "InvalidUrl");
        }
        for c in [
            '\x0c',
            '\u{85}',
            '\u{a0}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{200b}',
            '\u{202e}',
            '\u{fe0f}',
            '\u{e0100}',
        ] {
            let raw = format!("https://a{c}.example.org/{PATH}");
            assert_eq!(
                guard().admit(access(), POLICY, &raw, 0, no_dns),
                Err(Denial::InvalidUrl)
            );
        }
    }

    #[test]
    fn checks_all_addresses_on_every_hop_before_advancing() {
        let mut g = guard();
        for answers in [&[][..], &[PUBLIC; MAX_ADDRESSES + 1][..]] {
            assert_eq!(
                g.admit(access(), POLICY, START, 7, |_| answers),
                Err(Denial::UnsafeAddress)
            );
        }
        let public_v6 = "2606:4700:4700::1111".parse().unwrap();
        assert_eq!(
            g.admit(access(), POLICY, START, 1, |_| &[PUBLIC]),
            Ok(PUBLIC)
        );
        for bad in [
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "100.100.100.200",
            "169.254.169.254",
            "168.63.129.16",
            "224.0.0.1",
            "::",
            "::1",
            "::ffff:169.254.169.254",
            "::ffff:168.63.129.16",
            "::ffff:10.0.0.1",
            "fe80::1",
            "fd00:ec2::254",
            "64:ff9b::a00:1",
            "2002:7f00:1::",
            "2001:db8::1",
            "ff02::1",
        ] {
            let mixed = [public_v6, bad.parse().unwrap()];
            assert_eq!(
                g.admit(access(), POLICY, NEXT, 100, |_| &mixed),
                Err(Denial::UnsafeAddress)
            );
        }
        let answers = [public_v6; MAX_ADDRESSES];
        assert_eq!(
            g.admit(access(), POLICY, NEXT, 2, |_| &answers),
            Ok(public_v6)
        );
    }

    #[test]
    fn binding_precedes_latch_reads_and_writes() {
        let b = binding();
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(matches!(
                Guard::new(invalid, "example.org"),
                Err(Denial::BindingMismatch)
            ));
        }
        for other in [
            Binding { tenant_id: 9, ..b },
            Binding {
                mailbox_id: MailboxId::new(9).unwrap(),
                ..b
            },
            Binding {
                enrollment: enrollment(9, 4, 5),
                ..b
            },
            Binding {
                enrollment: enrollment(3, 9, 5),
                ..b
            },
            Binding {
                enrollment: enrollment(3, 4, 9),
                ..b
            },
            Binding {
                generation: Generation(9),
                ..b
            },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            let mut g = guard();
            let foreign = Device {
                binding: other,
                remote_wipe: RemoteWipe::Wiped,
                ..access().device
            };
            assert_eq!(g.observe(foreign), Err(Denial::BindingMismatch));
            assert!(g.admit(access(), POLICY, START, 0, |_| &[PUBLIC]).is_ok());
            let revoked = Device {
                state: Some(State::Revoked),
                ..access().device
            };
            assert_eq!(g.observe(revoked), Err(Denial::Revoked));
            assert_eq!(g.observe(foreign), Err(Denial::BindingMismatch));
            assert_eq!(g.observe(access().device), Err(Denial::Revoked));
            assert_eq!(
                g.observe(Device {
                    binding: b,
                    ..foreign
                }),
                Err(Denial::WipeFenced)
            );
        }
    }

    #[test]
    fn terminal_evidence_beats_bad_actor_clock_policy_and_transient_states() {
        for (state, remote_wipe, expected) in [
            (State::Revoked, RemoteWipe::None, Denial::Revoked),
            (State::Revoked, RemoteWipe::Pending, Denial::WipeFenced),
            (State::Quarantined, RemoteWipe::Acked, Denial::WipeFenced),
            (State::Blocked, RemoteWipe::Wiped, Denial::WipeFenced),
            (
                State::WipeRequested(None),
                RemoteWipe::None,
                Denial::WipeFenced,
            ),
            (
                State::WipeAcknowledged(WipeLevel::Account),
                RemoteWipe::None,
                Denial::WipeFenced,
            ),
            (
                State::WipeExecuted(WipeLevel::Device),
                RemoteWipe::None,
                Denial::WipeFenced,
            ),
        ] {
            let mut g = guard();
            let mut a = access();
            a.device.state = Some(state);
            a.device.remote_wipe = remote_wipe;
            a.direct = false;
            let invalid = Policy {
                max_hops: usize::MAX,
                ..POLICY
            };
            assert_eq!(g.admit(a, invalid, "", -1, no_dns), Err(expected));
            for state in [
                None,
                Some(State::Quarantined),
                Some(State::Allowed),
                Some(State::Revoked),
            ] {
                let mut a = access();
                a.device.state = state;
                assert_eq!(g.admit(a, POLICY, START, i64::MAX, no_dns), Err(expected));
            }
            assert_eq!(g.admit(access(), POLICY, START, 0, no_dns), Err(expected));
        }
    }

    #[test]
    fn requires_direct_owner_with_exact_tenant_mailbox_and_generation() {
        let mut g = guard();
        for a in [
            Access {
                direct: false,
                ..access()
            },
            Access {
                domain_id: None,
                ..access()
            },
            Access {
                domain_id: Some(2),
                ..access()
            },
            Access {
                actor: ActorId::new(8).unwrap(),
                ..access()
            },
            Access {
                mailbox: MailboxId::new(8).unwrap(),
                ..access()
            },
            Access {
                generation: Generation(0),
                ..access()
            },
            Access {
                generation: Generation(9),
                ..access()
            },
        ] {
            assert_eq!(g.admit(a, POLICY, START, 5, no_dns), Err(Denial::Forbidden));
        }
        assert!(g.admit(access(), POLICY, START, 1, |_| &[PUBLIC]).is_ok());
    }

    #[test]
    fn transient_denials_and_bad_policy_never_consume_history_or_clock() {
        let mut g = guard();
        for (state, expected) in [
            (None, Denial::DeviceNotAllowed),
            (Some(State::Blocked), Denial::DeviceNotAllowed),
            (Some(State::Quarantined), Denial::Quarantined),
        ] {
            let mut a = access();
            a.device.state = state;
            assert_eq!(g.admit(a, POLICY, START, 100, no_dns), Err(expected));
        }
        for policy in [
            Policy {
                tenant_id: 2,
                ..POLICY
            },
            Policy {
                max_hops: MAX_HOPS + 1,
                ..POLICY
            },
            Policy {
                max_hops: usize::MAX,
                ..POLICY
            },
        ] {
            assert_eq!(
                g.admit(access(), policy, START, 100, no_dns),
                Err(Denial::InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX] {
            assert_eq!(
                g.admit(access(), POLICY, START, now, no_dns),
                Err(Denial::InvalidClock)
            );
        }
        assert!(g.admit(access(), POLICY, START, 3, |_| &[PUBLIC]).is_ok());
        assert_eq!(
            g.admit(access(), POLICY, NEXT, 2, no_dns),
            Err(Denial::InvalidClock)
        );
        assert!(g.admit(access(), POLICY, NEXT, 3, |_| &[PUBLIC]).is_ok());
    }
}
