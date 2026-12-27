//! One POX discovery chain per authenticated partnership. Serialize admission
//! with enrollment changes and replay committed terminal events on recovery.
//! Never initialize a new guard from a Location or a POX redirectUrl.
//!
//! Disable proxies, automatic redirects and ambient authentication. Dial only
//! the admitted address on port 443 with TLS verified for the pinned name.
//! At an origin change start a fresh connection without cookies, Authorization,
//! client certificates or connection-bound NTLM state. Never log the request.
#![forbid(unsafe_code)]

pub use crate::eas_autodi_redirect_guard::{Binding, Device, Policy, MAX_HOPS};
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

const POX: &str = "autodiscover/autodiscover.xml";

/// Classify the intended outbound request, including connection credentials.
/// No credential material enters the guard.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Credentials {
    None,
    Basic,
    Ntlm,
    Bearer,
}

/// Fresh sealed principals and independently sourced committed device evidence.
pub struct Access {
    device: Device,
    tenant: Option<i64>,
    actor: ActorId,
    generation: Generation,
    mailbox: MailboxId,
    direct: bool,
}

impl Access {
    pub fn for_user(user: &UserPrincipal, mailbox: &MailboxPrincipal, device: Device) -> Self {
        Self {
            device,
            tenant: user.domain_id(),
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
            || self.tenant != Some(binding.tenant_id)
            || self.actor != binding.enrollment.owner
            || self.generation == Generation(0)
            || self.generation != binding.generation
            || self.mailbox != binding.mailbox_id
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Only fixed codes may be used for diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    WipePending,
    Revoked,
    Forbidden,
    DeviceNotAllowed,
    InvalidClock,
    InvalidPolicy,
    HopLimit,
    InvalidUrl,
    HostMismatch,
    CrossOriginCredentials,
    RedirectLoop,
    UnsafeAddress,
    Capacity,
}

/// Transport-only evidence for this hop. Deliberately has no Debug or Display.
#[must_use]
pub struct Destination<'a> {
    pub tls_name: &'a str,
    pub address: IpAddr,
}

struct Pin {
    host: String,
    visited: bool,
}

pub struct Guard {
    binding: Binding,
    pins: Vec<Pin>,
    admitted: usize,
    closed: Option<Denial>,
    last_now: i64,
}

impl Guard {
    /// Use bare DNS names from the tenant's trusted configuration. The first
    /// pin is the required starting origin. Others are exact redirect targets,
    /// with no implicit trust in children, siblings, CNAMEs or shared IPs.
    pub fn new(binding: Binding, hosts: &[&str]) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        if hosts.is_empty() || hosts.len() > MAX_HOPS + 1 {
            return Err(Denial::InvalidPolicy);
        }
        let mut pins = Vec::<Pin>::new();
        pins.try_reserve_exact(hosts.len())
            .map_err(|_| Denial::Capacity)?;
        for raw in hosts {
            let host = pin_name(raw)?;
            if pins.iter().any(|pin| pin.host == host) {
                return Err(Denial::InvalidPolicy);
            }
            pins.push(Pin {
                host,
                visited: false,
            });
        }
        Ok(Self {
            binding,
            pins,
            admitted: 0,
            closed: None,
            last_now: 0,
        })
    }

    /// Feed committed changes even without a caller or usable clock. A wipe
    /// can upgrade a previous revocation, including on a stale access attempt.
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
            self.closed = Some(Denial::WipePending);
        } else if device.state == Some(State::Revoked) && self.closed.is_none() {
            self.closed = Some(Denial::Revoked);
        }
        self.closed.map_or(Ok(()), Err)
    }

    /// Supply fresh tenant policy and nondecreasing server Unix seconds.
    /// Admit the original URL, then each redirect in order. Resolve the
    /// absolute name without search suffixes, returning all A/AAAA answers
    /// or an empty slice on failure. Never resolve again for the connection.
    pub fn admit<'dns>(
        &mut self,
        access: Access,
        policy: Policy,
        url: &str,
        credentials: Credentials,
        now: i64,
        resolve: impl FnOnce(&str) -> &'dns [IpAddr],
    ) -> Result<Destination<'_>, Denial> {
        self.observe(access.device)?;
        access.require_direct_user(self.binding)?;
        if access.device.state != Some(State::Allowed) {
            return Err(Denial::DeviceNotAllowed);
        }
        if policy.tenant_id != self.binding.tenant_id || policy.max_hops > MAX_HOPS {
            return Err(Denial::InvalidPolicy);
        }
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        // The initial request occupies one slot but consumes no redirect.
        if self.admitted > policy.max_hops {
            return Err(Denial::HopLimit);
        }
        let next = self.admitted.checked_add(1).ok_or(Denial::HopLimit)?;
        let host = endpoint(url)?;
        let (index, pin) = self
            .pins
            .iter_mut()
            .enumerate()
            .find(|(_, pin)| pin.host.eq_ignore_ascii_case(host))
            .ok_or(Denial::HostMismatch)?;
        if self.admitted == 0 && index != 0 {
            return Err(Denial::HostMismatch);
        }
        // Scheme, port and POX resource are fixed. Revisiting any host
        // (including the original credentialed host) is a redirect loop.
        if pin.visited {
            return Err(Denial::RedirectLoop);
        }
        if index != 0 && credentials != Credentials::None {
            return Err(Denial::CrossOriginCredentials);
        }
        let answers = resolve(&pin.host);
        if answers.len() > MAX_ADDRESSES || !answers.iter().copied().all(public_address) {
            return Err(Denial::UnsafeAddress);
        }
        let address = *answers.first().ok_or(Denial::UnsafeAddress)?;
        pin.visited = true;
        self.admitted = next;
        self.last_now = now;
        Ok(Destination {
            tls_name: &pin.host,
            address,
        })
    }
}

fn pin_name(raw: &str) -> Result<String, Denial> {
    input::domain(raw).map_err(|_| Denial::InvalidPolicy)?;
    let mut value = String::new();
    value
        .try_reserve_exact("https://".len() + 253)
        .map_err(|_| Denial::Capacity)?;
    value.push_str("https://");
    value.push_str(raw);
    // Authz uses the URL crate's special-host parser (url::Host::parse).
    // The wire profile also requires an alphabetic TLD, excluding every
    // numeric IPv4 spelling, and rejects local and metadata aliases.
    if validate_push_callback_url(&value).is_err()
        || !ssrf::valid_url(&value)
        || raw
            .split('.')
            .any(|label| label.eq_ignore_ascii_case("instance-data"))
    {
        return Err(Denial::InvalidPolicy);
    }
    value.clear();
    value.push_str(raw);
    value.make_ascii_lowercase();
    Ok(value)
}

// Compare the raw host directly against a validated pin. No URL repairs,
// percent decoding, userinfo, query strings or Unicode normalization.
fn endpoint(raw: &str) -> Result<&str, Denial> {
    if raw.len() > MAX_URL_BYTES || !raw.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Denial::InvalidUrl);
    }
    let (scheme, rest) = raw.split_once("://").ok_or(Denial::InvalidUrl)?;
    let (authority, path) = rest.split_once('/').ok_or(Denial::InvalidUrl)?;
    if !scheme.eq_ignore_ascii_case("https") || !path.eq_ignore_ascii_case(POX) {
        return Err(Denial::InvalidUrl);
    }
    let host = authority.strip_suffix(":443").unwrap_or(authority);
    input::domain(host).map_err(|_| Denial::InvalidUrl)?;
    Ok(host)
}

fn public_address(ip: IpAddr) -> bool {
    let canonical = ip.to_canonical();
    if ssrf::blocked(canonical) || ip != canonical {
        return false;
    }
    // Autodiscover also excludes the platform virtual IP and special-use
    // IPv6 allocations, including transition mechanisms and documentation.
    match canonical {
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
    const START: &str = "HTTPS://Autodiscover.Example.org:443/Autodiscover/Autodiscover.xml";
    const NEXT: &str = "https://mail.example.org/autodiscover/autodiscover.xml";
    const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));

    fn binding() -> Binding {
        Binding {
            tenant_id: 1,
            enrollment: Enrollment::new(ActorId::new(2).unwrap(), 3, 4).unwrap(),
            generation: Generation(5),
            mailbox_id: MailboxId::new(6).unwrap(),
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
            tenant: Some(b.tenant_id),
            actor: b.enrollment.owner,
            generation: b.generation,
            mailbox: b.mailbox_id,
            direct: true,
        }
    }

    fn guard() -> Guard {
        Guard::new(binding(), &["AUTODISCOVER.example.org", "mail.example.org"]).unwrap()
    }

    fn no_dns(_: &str) -> &'static [IpAddr] {
        panic!("unexpected resolver call")
    }

    #[test]
    fn only_initial_origin_may_receive_credentials_even_on_shared_ip() {
        for auth in [Credentials::Basic, Credentials::Ntlm, Credentials::Bearer] {
            let mut g = guard();
            assert_eq!(
                g.admit(access(), POLICY, NEXT, auth, 20, no_dns).err(),
                Some(Denial::HostMismatch)
            );
            let start = g
                .admit(access(), POLICY, START, auth, 0, |name| {
                    assert!(name == "autodiscover.example.org");
                    &[PUBLIC]
                })
                .unwrap();
            assert!(start.tls_name == "autodiscover.example.org" && start.address == PUBLIC);
            assert_eq!(
                g.admit(access(), POLICY, NEXT, auth, 20, no_dns).err(),
                Some(Denial::CrossOriginCredentials)
            );
            let next = g
                .admit(access(), POLICY, NEXT, Credentials::None, 1, |name| {
                    assert!(name == "mail.example.org");
                    &[PUBLIC]
                })
                .unwrap();
            assert!(next.tls_name == "mail.example.org" && next.address == PUBLIC);
            for alias in [
                "https://autodiscover.example.org/autodiscover/autodiscover.xml",
                "https://MAIL.example.org:443/autodiscover/Autodiscover.XML",
            ] {
                assert_eq!(
                    g.admit(access(), POLICY, alias, Credentials::None, 2, no_dns)
                        .err(),
                    Some(Denial::RedirectLoop)
                );
            }
        }
    }

    #[test]
    fn exact_pins_only_and_no_url_repairs_or_diagnostic_echo() {
        for pins in [
            &[][..],
            &["example.org", "EXAMPLE.org"],
            &[
                "a.example.org",
                "b.example.org",
                "c.example.org",
                "d.example.org",
                "e.example.org",
                "f.example.org",
                "g.example.org",
            ],
        ] {
            assert!(matches!(
                Guard::new(binding(), pins),
                Err(Denial::InvalidPolicy)
            ));
        }
        let mut g = guard();
        assert!(g
            .admit(access(), POLICY, START, Credentials::None, 0, |_| &[PUBLIC])
            .is_ok());
        for host in [
            "example.org",
            "child.mail.example.org",
            "mail.example.org.other.org",
            "notmail.example.org",
            "unlisted.example.org",
        ] {
            let url = format!("https://{host}/{POX}");
            assert_eq!(
                g.admit(access(), POLICY, &url, Credentials::None, 0, no_dns)
                    .err(),
                Some(Denial::HostMismatch)
            );
        }
        for host in [
            "",
            "localhost",
            "localhost.example.org",
            "metadata.google.internal",
            "instance-data.example.org",
            "a.local",
            "a.nip.io",
            "xn--a.example.org",
            "127.1",
            "127.0.0.1",
            "169.254.169.254",
            "[::1]",
            "[::ffff:127.0.0.1]",
            "8.8.8.8",
            "8.8.2056",
            "010.010.010.010",
            "0x08080808",
            "0x8.8.8.8",
            "134744072",
            "%38.8.8.8",
            "mail.example.org.",
            "mail..example.org",
            "user@mail.example.org",
            "@mail.example.org",
            "other.org\\@mail.example.org",
            "mail.example.org:80",
            "mail.example.org:8443",
            "mail.example.org:0443",
            "mail.example.org:",
            "mail.example.org:443:443",
            "ma%69l.example.org",
        ] {
            assert!(matches!(
                Guard::new(binding(), &[host]),
                Err(Denial::InvalidPolicy)
            ));
            let url = format!("https://{host}/{POX}");
            assert!(g
                .admit(access(), POLICY, &url, Credentials::None, 0, no_dns)
                .is_err());
        }
        for url in [
            "http://mail.example.org/autodiscover/autodiscover.xml",
            "//mail.example.org/autodiscover/autodiscover.xml",
            "https:///mail.example.org/autodiscover/autodiscover.xml",
            "https://mail.example.org/../autodiscover/autodiscover.xml",
            "https://mail.example.org/autodiscover%2fautodiscover.xml",
            "https://mail.example.org/other",
            &format!("{NEXT}#fragment"),
            &format!("{NEXT}?email=user@example.org"),
            &"x".repeat(MAX_URL_BYTES + 1),
        ] {
            let denial = g
                .admit(access(), POLICY, url, Credentials::None, 0, no_dns)
                .err();
            assert_eq!(format!("{denial:?}"), "Some(InvalidUrl)");
        }
    }

    #[test]
    fn controls_and_invisible_characters_are_never_normalized_away() {
        for c in [
            '\0',
            '\t',
            '\n',
            '\r',
            '\x0c',
            '\x7f',
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let name = format!("mail{c}.example.org");
            assert!(matches!(
                Guard::new(binding(), &[&name]),
                Err(Denial::InvalidPolicy)
            ));
            for url in [format!("https://{name}/{POX}"), format!("{START}{c}")] {
                assert_eq!(
                    guard()
                        .admit(access(), POLICY, &url, Credentials::None, 0, no_dns)
                        .err(),
                    Some(Denial::InvalidUrl)
                );
            }
        }
    }

    #[test]
    fn every_answer_must_be_public_before_committing_a_hop() {
        let mut g = guard();
        for answers in [&[][..], &[PUBLIC; MAX_ADDRESSES + 1][..]] {
            assert_eq!(
                g.admit(access(), POLICY, START, Credentials::None, 9, |_| answers)
                    .err(),
                Some(Denial::UnsafeAddress)
            );
        }
        assert!(g
            .admit(access(), POLICY, START, Credentials::None, 0, |_| &[PUBLIC])
            .is_ok());
        for bad in [
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "100.64.0.1",
            "100.127.255.255",
            "169.254.169.254",
            "168.63.129.16",
            "192.0.2.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:169.254.169.254",
            "::ffff:168.63.129.16",
            "::ffff:10.0.0.1",
            "::ffff:8.8.8.8",
            "fe80::1",
            "fd00:ec2::254",
            "64:ff9b::a00:1",
            "2002:7f00:1::",
            "2001:db8::1",
            "ff02::1",
        ] {
            let mixed = [PUBLIC, bad.parse().unwrap()];
            assert_eq!(
                g.admit(access(), POLICY, NEXT, Credentials::None, 9, |_| &mixed)
                    .err(),
                Some(Denial::UnsafeAddress)
            );
        }
        let public_v6 = "2606:4700:4700::1111".parse().unwrap();
        let answers = [public_v6; MAX_ADDRESSES];
        let dest = g
            .admit(access(), POLICY, NEXT, Credentials::None, 1, |_| &answers)
            .unwrap();
        assert!(dest.address == public_v6);
    }

    #[test]
    fn hop_ceiling_excludes_start_and_cannot_be_clamped_or_reset() {
        let initial_only = Policy {
            max_hops: 0,
            ..POLICY
        };
        let mut g = guard();
        let anonymous = Credentials::None;
        assert!(g
            .admit(access(), initial_only, START, anonymous, 0, |_| &[PUBLIC])
            .is_ok());
        assert_eq!(
            g.admit(access(), initial_only, NEXT, Credentials::None, 0, no_dns)
                .err(),
            Some(Denial::HopLimit)
        );
        let pins = [
            "a.example.org",
            "b.example.org",
            "c.example.org",
            "d.example.org",
            "e.example.org",
            "f.example.org",
        ];
        let mut g = Guard::new(binding(), &pins).unwrap();
        for host in pins {
            let url = format!("https://{host}/{POX}");
            assert!(g
                .admit(access(), POLICY, &url, Credentials::None, 0, |_| &[PUBLIC])
                .is_ok());
        }
        assert_eq!(
            g.admit(access(), POLICY, NEXT, Credentials::None, 0, no_dns)
                .err(),
            Some(Denial::HopLimit)
        );
    }

    #[test]
    fn fresh_policy_cannot_reset_history_or_poison_the_clock_mid_chain() {
        let mut g = Guard::new(
            binding(),
            &[
                "autodiscover.example.org",
                "mail.example.org",
                "final.example.org",
            ],
        )
        .unwrap();
        let anonymous = Credentials::None;
        for url in [START, NEXT] {
            assert!(g
                .admit(access(), POLICY, url, anonymous, 1, |_| &[PUBLIC])
                .is_ok());
        }
        let last = "https://final.example.org/autodiscover/autodiscover.xml";
        for (max_hops, expected) in [(1, Denial::HopLimit), (MAX_HOPS + 1, Denial::InvalidPolicy)] {
            let policy = Policy { max_hops, ..POLICY };
            assert_eq!(
                g.admit(access(), policy, last, anonymous, 90, no_dns).err(),
                Some(expected)
            );
        }
        assert_eq!(
            g.admit(access(), POLICY, last, anonymous, i64::MAX, no_dns)
                .err(),
            Some(Denial::InvalidClock)
        );
        assert_eq!(
            g.admit(access(), POLICY, last, Credentials::Bearer, 90, no_dns)
                .err(),
            Some(Denial::CrossOriginCredentials)
        );
        let exact = Policy {
            max_hops: 2,
            ..POLICY
        };
        assert!(g
            .admit(access(), exact, last, anonymous, 2, |_| &[PUBLIC])
            .is_ok());
    }

    #[test]
    fn invalid_policy_clocks_and_transient_state_leave_chain_unchanged() {
        let mut g = guard();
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
                g.admit(access(), policy, START, Credentials::None, 90, no_dns)
                    .err(),
                Some(Denial::InvalidPolicy)
            );
        }
        for state in [None, Some(State::Quarantined), Some(State::Blocked)] {
            let mut a = access();
            a.device.state = state;
            assert_eq!(
                g.admit(a, POLICY, START, Credentials::None, 90, no_dns)
                    .err(),
                Some(Denial::DeviceNotAllowed)
            );
        }
        for now in [-1, i64::MAX] {
            assert_eq!(
                g.admit(access(), POLICY, START, Credentials::None, now, no_dns)
                    .err(),
                Some(Denial::InvalidClock)
            );
        }
        assert!(g
            .admit(access(), POLICY, START, Credentials::None, 2, |_| &[PUBLIC])
            .is_ok());
        assert_eq!(
            g.admit(access(), POLICY, NEXT, Credentials::None, 1, no_dns)
                .err(),
            Some(Denial::InvalidClock)
        );
        assert!(g
            .admit(access(), POLICY, NEXT, Credentials::None, 2, |_| &[PUBLIC])
            .is_ok());
    }

    #[test]
    fn requires_direct_owner_and_current_authority() {
        let mut g = guard();
        for a in [
            Access {
                direct: false,
                ..access()
            },
            Access {
                tenant: None,
                ..access()
            },
            Access {
                tenant: Some(9),
                ..access()
            },
            Access {
                actor: ActorId::new(9).unwrap(),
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
            Access {
                mailbox: MailboxId::new(9).unwrap(),
                ..access()
            },
        ] {
            assert_eq!(
                g.admit(a, POLICY, START, Credentials::None, 90, no_dns)
                    .err(),
                Some(Denial::Forbidden)
            );
        }
        assert!(g
            .admit(access(), POLICY, START, Credentials::None, 0, |_| &[PUBLIC])
            .is_ok());
    }

    #[test]
    fn foreign_evidence_neither_sets_nor_reads_a_fence() {
        let b = binding();
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(matches!(
                Guard::new(invalid, &[]),
                Err(Denial::BindingMismatch)
            ));
        }
        let enrollment = |actor, id, generation| {
            Enrollment::new(ActorId::new(actor).unwrap(), id, generation).unwrap()
        };
        for other in [
            Binding { tenant_id: 9, ..b },
            Binding {
                enrollment: enrollment(9, 3, 4),
                ..b
            },
            Binding {
                enrollment: enrollment(2, 9, 4),
                ..b
            },
            Binding {
                enrollment: enrollment(2, 3, 9),
                ..b
            },
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                generation: Generation(9),
                ..b
            },
            Binding {
                mailbox_id: MailboxId::new(9).unwrap(),
                ..b
            },
        ] {
            let mut g = guard();
            let foreign = Device {
                binding: other,
                remote_wipe: RemoteWipe::Pending,
                ..access().device
            };
            assert_eq!(g.observe(foreign), Err(Denial::BindingMismatch));
            assert_eq!(g.observe(access().device), Ok(()));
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
                Err(Denial::WipePending)
            );
            assert_eq!(g.observe(revoked), Err(Denial::WipePending));
        }
    }

    #[test]
    fn terminal_evidence_precedes_auth_clock_policy_and_quarantine() {
        let invalid = Policy {
            max_hops: usize::MAX,
            ..POLICY
        };
        for (state, wipe, reason) in [
            (State::Revoked, RemoteWipe::None, Denial::Revoked),
            (State::Revoked, RemoteWipe::Pending, Denial::WipePending),
            (State::Blocked, RemoteWipe::Acked, Denial::WipePending),
            (State::Quarantined, RemoteWipe::Wiped, Denial::WipePending),
            (
                State::WipeRequested(None),
                RemoteWipe::None,
                Denial::WipePending,
            ),
            (
                State::WipeAcknowledged(WipeLevel::Account),
                RemoteWipe::None,
                Denial::WipePending,
            ),
            (
                State::WipeExecuted(WipeLevel::Device),
                RemoteWipe::None,
                Denial::WipePending,
            ),
        ] {
            let mut g = guard();
            let mut a = access();
            a.direct = false;
            a.device.state = Some(state);
            a.device.remote_wipe = wipe;
            assert_eq!(
                g.admit(a, invalid, "", Credentials::None, -1, no_dns).err(),
                Some(reason)
            );
            for state in [None, Some(State::Quarantined), Some(State::Allowed)] {
                let mut a = access();
                a.device.state = state;
                assert_eq!(
                    g.admit(a, POLICY, START, Credentials::None, i64::MAX, no_dns)
                        .err(),
                    Some(reason)
                );
            }
            assert_eq!(
                g.admit(access(), POLICY, START, Credentials::None, 0, no_dns)
                    .err(),
                Some(reason)
            );
        }
    }
}
