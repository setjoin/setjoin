//! Offline RFC 8460 dispatch admission. Provision a fixed roster independently
//! of DNS. Serialize events and retries through the same guard and preserve
//! stops and floors across restarts. The caller supplies the complete TXT RR
//! for the bound owner, fresh route evidence and the uncompressed report.
//!
//! Dispatch only the checked bytes to the exact checked destinations and
//! peers, without re-resolution, redirects or proxies. Verify TLS against the
//! original HTTPS name. SMTP routing and MX authentication remain with the MTA.
//! This profile uses DNS names only, lowercase ASCII mailboxes, HTTPS on 443
//! and direct SMTP on 25. The complete rua list must pass before any dispatch.
#![forbid(unsafe_code)]

use crate::dkim_key_length_floor_guard::Scope;
use crate::tls_rpt_aggregate_guard::{validate_report, validate_rua, AggregateSummary};
use crate::tlsrpt_report_parser::{parse_dns_record, DnsSummary};
pub use crate::tlsrpt_report_parser::{MAX_DNS_BYTES, MAX_REPORT_BYTES, MAX_RUA_URIS};
use serde_json::Value;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Digest, Sha256};
use std::{
    collections::BTreeSet,
    net::{IpAddr, SocketAddr},
};

pub const MAX_DOMAINS_PER_TENANT: usize = 256;
pub const MAX_ANSWERS: usize = 32;
pub const MAX_URI_BYTES: usize = 2048;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub domain_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Registration<'a> {
    pub binding: Binding,
    /// Canonical ASCII owner without the _smtp._tls prefix or root dot.
    pub policy_domain: &'a str,
    /// Independently approved exact URIs, including path and mailbox.
    pub pins: &'a [&'a str],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_endpoints: usize,
    pub max_report_bytes: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        max_endpoints: MAX_RUA_URIS,
        max_report_bytes: MAX_REPORT_BYTES,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_endpoints).contains(&self.max_endpoints)
            || !(1..=ceiling.max_report_bytes).contains(&self.max_report_bytes)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Authoritative state for one enrolled generation, even during policy outages.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub revoked: bool,
    pub disabled: bool,
    pub policy: Option<Policy>,
}

/// One fresh resolution per URI in record order. Supply the complete address
/// set for the HTTPS host or selected SMTP MX and the actual socket peer.
#[derive(Clone, Copy)]
pub struct Route<'a> {
    pub uri: &'a str,
    pub answers: &'a [IpAddr],
    pub peer: SocketAddr,
}

#[derive(Clone, Copy)]
pub struct Submission<'a> {
    pub binding: Binding,
    pub record: &'a str,
    pub routes: &'a [Route<'a>],
    pub json: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Revoked,
    Disabled,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    InvalidRecord,
    InvalidEndpoint,
    TooManyEndpoints,
    PinMismatch,
    UnsafeRoute,
    ReportTooLarge,
    InvalidReport,
    Capacity,
}

// Security column (including shared reads) of admin-identity's private
// roles::PERM_CLASSES. Domain crates cannot import each other.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    "compliance.write",
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

fn require_security(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&BTreeSet<String>>,
    permissions: &BTreeSet<String>,
    global_any: impl FnOnce(&[&str]) -> bool,
) -> Result<(), Denial> {
    let expected = "security";
    if admin_scope.is_some_and(|id| id != tenant)
        || roles == 0
        || !unconfined
        || classes.is_none()
        || classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
        || permissions.len() > SECURITY_PERMISSIONS.len()
        || !permissions.contains("mail.security")
        || permissions
            .iter()
            .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        || ((roles > 1 || admin_scope.is_none()) && !global_any(&crate::MAIL_SECURITY))
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn require_direct_user(
    tenant: i64,
    user: &UserPrincipal,
    admin: &AdminPrincipal,
) -> Result<(), Denial> {
    // Scope checks the sealed user domain, nonzero generation and direct actor.
    Scope::require_direct_user(user, tenant).map_err(|_| Denial::Forbidden)?;
    if user.user() != admin.actor() || user.generation() != admin.generation() {
        return Err(Denial::Forbidden);
    }
    require_security(
        tenant,
        admin.enforced_domain_scope(),
        admin.role_group_ids().len(),
        admin.is_unconfined(),
        admin.sod_enforced().then(|| admin.active_sod_classes()),
        admin.permissions(),
        |wanted| admin.global_any(wanted),
    )
}

type Pin = CtOutput<Sha256>;

fn pin(text: &str) -> Result<Pin, Denial> {
    let digest = Pin::new(Sha256::digest(text.as_bytes()));
    if digest == Pin::new(Default::default()) {
        return Err(Denial::InvalidEndpoint);
    }
    Ok(digest)
}

// Require DNS names even for public IPs. Check the raw spelling before
// normalization, including short, octal and hexadecimal IPv4 forms.
fn public_name(name: &str) -> bool {
    name.len() <= 253
        && name.rsplit_once('.').is_some_and(|(_, suffix)| {
            suffix.len() >= 2
                && suffix.bytes().all(|b| b.is_ascii_lowercase())
                && !matches!(
                    suffix,
                    "local"
                        | "localdomain"
                        | "internal"
                        | "lan"
                        | "home"
                        | "corp"
                        | "onion"
                        | "arpa"
                        | "svc"
                        | "private"
                        | "intranet"
                )
        })
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !matches!(label, "localhost" | "metadata" | "instance-data")
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && matches!(url::Host::parse(name), Ok(url::Host::Domain(host)) if host == name)
}

fn endpoint_pin(uri: &str) -> Result<Pin, Denial> {
    if uri.len() > MAX_URI_BYTES || !uri.is_ascii() || uri.contains(',') {
        return Err(Denial::InvalidEndpoint);
    }
    // Shared grammar rejects userinfo, escapes, fragments, header parameters,
    // ambiguous paths, non-default ports and malformed addr-specs.
    validate_rua(uri).map_err(|_| Denial::InvalidEndpoint)?;
    let host = if let Some(rest) = uri.strip_prefix("https://") {
        let authority = rest.split_once('/').map_or(rest, |(a, _)| a);
        authority.strip_suffix(":443").unwrap_or(authority)
    } else {
        let (local, host) = uri
            .strip_prefix("mailto:")
            .and_then(|address| address.split_once('@'))
            .ok_or(Denial::InvalidEndpoint)?;
        if local.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(Denial::InvalidEndpoint);
        }
        host
    };
    if !public_name(host) {
        return Err(Denial::InvalidEndpoint);
    }
    pin(uri)
}

fn public_peer(address: IpAddr) -> bool {
    let ip = address.to_canonical();
    if setjoin_authz::ssrf::blocked(ip) {
        return false;
    }
    // Also exclude Azure's platform address and IPv6 transition and
    // special-purpose ranges outside ordinary global unicast.
    match ip {
        IpAddr::V4(v4) => v4.octets() != [168, 63, 129, 16],
        IpAddr::V6(v6) => {
            matches!(v6.segments(), [0x2000..=0x3fff, ..])
                && !matches!(
                    v6.segments(),
                    [0x2001, 0..=0x1ff, ..]
                        | [0x2002, ..]
                        | [0x2620, 0x4f, 0x8000, ..]
                        | [0x3fff, 0..=0xfff, ..]
                )
        }
    }
}

impl Route<'_> {
    fn check(&self, uri: &str) -> Result<(), Denial> {
        let port = if uri.starts_with("https://") { 443 } else { 25 };
        if self.uri.len() > MAX_URI_BYTES
            || self.uri != uri
            || self.peer.port() != port
            || matches!(self.peer, SocketAddr::V6(v6) if v6.scope_id() != 0)
            || !(1..=MAX_ANSWERS).contains(&self.answers.len())
            || !self.answers.iter().copied().all(public_peer)
            || !self
                .answers
                .iter()
                .any(|ip| ip.to_canonical() == self.peer.ip().to_canonical())
        {
            return Err(Denial::UnsafeRoute);
        }
        Ok(())
    }
}

// The aggregate parser already checks decoded controls, bidi and default
// ignorables. Reject remaining non-ASCII spaces even in escaped nested text.
fn has_hidden_space(value: &Value) -> bool {
    match value {
        Value::String(s) => s.chars().any(|c| !c.is_ascii() && c.is_whitespace()),
        Value::Array(items) => items.iter().any(has_hidden_space),
        Value::Object(fields) => fields.values().any(has_hidden_space),
        _ => false,
    }
}

struct Domain {
    binding: Binding,
    owner: Pin,
    pins: Vec<Pin>,
    revoked: bool,
    disabled: bool,
    held_floor: Policy,
    last_now: i64,
}

impl Domain {
    fn destinations(&self, record: &str, routes: &[Route<'_>]) -> Result<DnsSummary, Denial> {
        if record.len() > MAX_DNS_BYTES
            || !record.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
        {
            return Err(Denial::InvalidRecord);
        }
        let summary = parse_dns_record(record).map_err(|_| Denial::InvalidRecord)?;
        let count = summary
            .https_count
            .checked_add(summary.mailto_count)
            .filter(|&n| n <= self.held_floor.max_endpoints)
            .ok_or(Denial::TooManyEndpoints)?;
        if routes.len() != count {
            return Err(Denial::UnsafeRoute);
        }
        // The shared parser requires exactly one rua and validates every URI.
        let list = record
            .split(';')
            .find_map(|tag| tag.trim_matches(' ').strip_prefix("rua="))
            .ok_or(Denial::InvalidRecord)?;
        let mut seen = Vec::new();
        seen.try_reserve(count).map_err(|_| Denial::Capacity)?;
        let mut entries = list.split(',');
        for route in routes {
            let uri = entries
                .next()
                .ok_or(Denial::InvalidRecord)?
                .trim_matches(' ');
            let digest = pin(uri)?;
            if !self.pins.contains(&digest) || seen.contains(&digest) {
                return Err(Denial::PinMismatch);
            }
            route.check(uri)?;
            seen.push(digest);
        }
        if entries.next().is_some() {
            return Err(Denial::InvalidRecord);
        }
        Ok(summary)
    }

    fn validate(&self, submission: Submission<'_>) -> Result<AggregateSummary, Denial> {
        if submission.json.len() > self.held_floor.max_report_bytes {
            return Err(Denial::ReportTooLarge);
        }
        let destinations = self.destinations(submission.record, submission.routes)?;
        let report = validate_report(submission.json).map_err(|_| Denial::InvalidReport)?;
        // Only decode the bounded, duplicate-free, shallow RFC 8460 schema.
        let document: Value =
            serde_json::from_slice(submission.json).map_err(|_| Denial::InvalidReport)?;
        let policies = document
            .get("policies")
            .and_then(Value::as_array)
            .ok_or(Denial::InvalidReport)?;
        if has_hidden_space(&document) {
            return Err(Denial::InvalidReport);
        }
        for policy in policies {
            let domain = policy
                .pointer("/policy/policy-domain")
                .and_then(Value::as_str)
                .ok_or(Denial::InvalidReport)?;
            if pin(domain)? != self.owner {
                return Err(Denial::InvalidReport);
            }
        }
        Ok(AggregateSummary {
            destinations,
            report,
        })
    }
}

/// One fixed roster per tenant. Requests cannot allocate or evict bindings.
pub struct Guard {
    tenant_id: i64,
    ceiling: Policy,
    domains: Vec<Domain>,
}

impl Guard {
    pub fn new(
        tenant_id: i64,
        ceiling: Policy,
        roster: &[Registration<'_>],
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 || roster.is_empty() {
            return Err(Denial::InvalidBinding);
        }
        if roster.len() > MAX_DOMAINS_PER_TENANT {
            return Err(Denial::Capacity);
        }
        ceiling.validate(Policy::MAX)?;
        let mut domains: Vec<Domain> = Vec::new();
        domains
            .try_reserve(roster.len())
            .map_err(|_| Denial::Capacity)?;
        for entry in roster {
            let binding = entry.binding;
            if binding.tenant_id != tenant_id
                || binding.domain_id <= 0
                || binding.generation == Generation(0)
                || entry.policy_domain.len() > 253 - "_smtp._tls.".len()
                || !public_name(entry.policy_domain)
            {
                return Err(Denial::InvalidBinding);
            }
            let owner = pin(entry.policy_domain)?;
            if domains
                .iter()
                .any(|d| d.binding.domain_id == binding.domain_id || d.owner == owner)
            {
                return Err(Denial::InvalidBinding);
            }
            if !(1..=ceiling.max_endpoints).contains(&entry.pins.len()) {
                return Err(Denial::InvalidEndpoint);
            }
            let mut pins = Vec::new();
            pins.try_reserve(entry.pins.len())
                .map_err(|_| Denial::Capacity)?;
            for uri in entry.pins {
                let digest = endpoint_pin(uri)?;
                if pins.contains(&digest) {
                    return Err(Denial::InvalidEndpoint);
                }
                pins.push(digest);
            }
            domains.push(Domain {
                binding,
                owner,
                pins,
                revoked: false,
                disabled: false,
                held_floor: ceiling,
                last_now: 0,
            });
        }
        Ok(Self {
            tenant_id,
            ceiling,
            domains,
        })
    }

    /// Latch authoritative stops without a clock, policy or sending principal.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding.tenant_id != self.tenant_id
            || live.binding.domain_id <= 0
            || live.binding.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        let domain = self
            .domains
            .iter_mut()
            .find(|d| d.binding == live.binding)
            .ok_or(Denial::InvalidBinding)?;
        domain.revoked |= live.revoked;
        domain.disabled |= live.disabled;
        if domain.revoked {
            Err(Denial::Revoked)
        } else if domain.disabled {
            Err(Denial::Disabled)
        } else {
            Ok(())
        }
    }

    pub fn admit(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        submission: Submission<'_>,
        now: i64,
    ) -> Result<AggregateSummary, Denial> {
        self.admit_with(live, submission, now, |tenant| {
            require_direct_user(tenant, user, admin)
        })
    }

    fn admit_with(
        &mut self,
        live: Live,
        submission: Submission<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<AggregateSummary, Denial> {
        let observed = self.observe(live);
        if submission.binding != live.binding {
            return Err(Denial::InvalidBinding);
        }
        observed?;
        if now < 0 || jiff::Timestamp::from_second(now).is_err() {
            return Err(Denial::InvalidClock);
        }
        authorize(self.tenant_id)?;
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.ceiling)?;
        let domain = self
            .domains
            .iter_mut()
            .find(|d| d.binding == live.binding)
            .ok_or(Denial::InvalidBinding)?;
        if now < domain.last_now {
            return Err(Denial::InvalidClock);
        }
        // Valid restrictions survive rejected payloads and stale snapshots.
        domain.last_now = now;
        domain.held_floor.max_endpoints = domain.held_floor.max_endpoints.min(policy.max_endpoints);
        domain.held_floor.max_report_bytes = domain
            .held_floor
            .max_report_bytes
            .min(policy.max_report_bytes);
        domain.validate(submission)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const BINDING: Binding = Binding {
        tenant_id: 1,
        domain_id: 7,
        generation: Generation(3),
    };
    const LIVE: Live = Live {
        binding: BINDING,
        revoked: false,
        disabled: false,
        policy: Some(Policy::MAX),
    };
    const HTTPS: &str = "https://collector.example:443/private/path";
    const MAIL: &str = "mailto:alerts+tls@collector.example";
    const OWNER: &str = "sender.example";
    const REG: Registration<'static> = Registration {
        binding: BINDING,
        policy_domain: OWNER,
        pins: &[HTTPS, MAIL],
    };
    const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    const WEB: Route<'static> = Route {
        uri: HTTPS,
        answers: &[IP],
        peer: SocketAddr::new(IP, 443),
    };
    const SMTP: Route<'static> = Route {
        uri: MAIL,
        answers: &[IP],
        peer: SocketAddr::new(IP, 25),
    };
    const JSON: &str = r#"{
        "organization-name":"Sample Team",
        "report-id":"redacted-id",
        "contact-info":"contact@sender.example",
        "date-range":{"start-datetime":"2026-01-01T00:00:00Z","end-datetime":"2026-01-02T00:00:00Z"},
        "policies":[{"policy":{"policy-type":"no-policy-found","policy-domain":"sender.example"},
            "summary":{"total-successful-session-count":2,"total-failure-session-count":0}}]
    }"#;
    const INPUT: Submission<'static> = Submission {
        binding: BINDING,
        record: "v=TLSRPTv1; x=ok; rua=https://collector.example:443/private/path, mailto:alerts+tls@collector.example;",
        routes: &[WEB, SMTP],
        json: JSON.as_bytes(),
    };

    fn guard() -> Result<Guard, Denial> {
        Guard::new(1, Policy::MAX, &[REG])
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, BINDING.tenant_id);
        Ok(())
    }

    #[test]
    fn mixed_record_returns_only_counts() -> Result<(), Denial> {
        let mut guard = guard()?;
        let summary = guard.admit_with(LIVE, INPUT, 0, allow)?;
        assert_eq!(
            summary.destinations,
            DnsSummary {
                mailto_count: 1,
                https_count: 1
            }
        );
        assert_eq!(summary.report.successful_sessions, 2);
        let error = guard
            .admit_with(
                LIVE,
                Submission {
                    json: b"private",
                    ..INPUT
                },
                0,
                allow,
            )
            .unwrap_err();
        assert_eq!(error, Denial::InvalidReport);
        let diagnostics = format!("{summary:?} {error:?}");
        for marker in [
            "sender",
            "collector",
            "example",
            "https:",
            "mailto:",
            "private",
            "@",
            "redacted-id",
            "Sample",
        ] {
            assert!(!diagnostics.contains(marker));
        }
        Ok(())
    }

    #[test]
    fn independent_pins_and_complete_routes_are_required() -> Result<(), Denial> {
        let mut guard = guard()?;
        for other in [
            "https://collector.example:443/private/Path",
            "https://collector.example/private/path",
            "https://other.example:443/private/path",
            "mailto:other@collector.example",
            MAIL,
        ] {
            let record = format!("v=TLSRPTv1;rua={other},{MAIL}");
            let transport = if other.starts_with("mailto:") {
                SMTP
            } else {
                WEB
            };
            let routes = [
                Route {
                    uri: other,
                    ..transport
                },
                SMTP,
            ];
            assert_eq!(
                guard.admit_with(
                    LIVE,
                    Submission {
                        record: &record,
                        routes: &routes,
                        ..INPUT
                    },
                    0,
                    allow
                ),
                Err(Denial::PinMismatch)
            );
        }
        for routes in [&[WEB][..], &[SMTP, WEB], &[WEB, SMTP, WEB]] {
            assert_eq!(
                guard.admit_with(LIVE, Submission { routes, ..INPUT }, 0, allow),
                Err(Denial::UnsafeRoute)
            );
        }
        for bad in [
            "",
            "v=TLSRPTv1",
            "v=TLSRPTv1;rua=",
            "v=TLSRPTv1;rua=mailto:x@example.org,",
            "v=TLSRPTv1;rua=mailto:x@example.org;RUA=mailto:x@example.org",
            "v=TLSRPTv1;rua=mailto:x@example.org;v=TLSRPTv1",
            "v=TLSRPTv10;rua=mailto:x@example.org",
            "v=TLSRPTv1;\trua=mailto:x@example.org",
            &"a".repeat(MAX_DNS_BYTES + 1),
        ] {
            assert_eq!(
                guard.admit_with(
                    LIVE,
                    Submission {
                        record: bad,
                        ..INPUT
                    },
                    0,
                    allow
                ),
                Err(Denial::InvalidRecord)
            );
        }
        Ok(())
    }

    #[test]
    fn deny_ambiguous_or_unsafe_pins_at_registration() {
        for uri in [
            "http://example.org",
            "file:///x",
            "https://user@example.org",
            "https://@example.org",
            "https://example.org:8443",
            "https://example.org#",
            "https://example.org/path?secret",
            "https://example.org/../a",
            "https://example.org/%0a",
            "https://example.org\\@elsewhere.example",
            "https://127.1",
            "https://0x08080808",
            "https://010.010.010.010",
            "https://134744072",
            "https://8.8.8.8",
            "https://[::ffff:127.0.0.1]",
            "https://169.254.169.254",
            "https://metadata.google.internal",
            "https://metadata.example",
            "https://localhost.example",
            "https://mx.local",
            "mailto:Team@example.org",
            "mailto:a..b@example.org",
            "mailto:a@127.1",
            "mailto:a@[::1]",
            "mailto:a@instance-data.example",
            "mailto:a@x.internal",
            "mailto:a@example.org#x",
            "mailto:a@example.org?bcc=other@example.org",
            "mailto:a%0d@example.org",
            "mailto:a@example.org,mailto:b@example.org",
            &format!("https://example.org/{}", "a".repeat(MAX_URI_BYTES)),
        ] {
            let bad = Registration {
                pins: &[uri],
                ..REG
            };
            assert!(matches!(
                Guard::new(1, Policy::MAX, &[bad]),
                Err(Denial::InvalidEndpoint)
            ));
        }
        for pins in [&[][..], &[MAIL, MAIL], &[MAIL; MAX_RUA_URIS + 1]] {
            assert!(matches!(
                Guard::new(1, Policy::MAX, &[Registration { pins, ..REG }]),
                Err(Denial::InvalidEndpoint)
            ));
        }
    }

    #[test]
    fn checks_every_answer_and_the_selected_peer_on_both_transports() -> Result<(), Denial> {
        for route in [WEB, SMTP] {
            for text in [
                "0.0.0.0",
                "127.0.0.1",
                "192.168.0.1",
                "169.254.169.254",
                "100.100.100.200",
                "168.63.129.16",
                "224.0.0.1",
                "::1",
                "fe80::1",
                "fd00:ec2::254",
                "::ffff:168.63.129.16",
                "::ffff:169.254.169.254",
                "::ffff:127.0.0.1",
                "64:ff9b::7f00:1",
                "2002:7f00:1::",
            ] {
                let ip: IpAddr = text.parse().unwrap();
                let mixed = Route {
                    answers: &[IP, ip],
                    ..route
                };
                assert_eq!(mixed.check(route.uri), Err(Denial::UnsafeRoute));
                let blocked = Route {
                    answers: &[ip],
                    peer: SocketAddr::new(ip, route.peer.port()),
                    ..route
                };
                assert_eq!(blocked.check(route.uri), Err(Denial::UnsafeRoute));
            }
            for answers in [
                &[][..],
                &[IP; MAX_ANSWERS + 1],
                &[IpAddr::from([8, 8, 8, 8])],
            ] {
                assert_eq!(
                    Route { answers, ..route }.check(route.uri),
                    Err(Denial::UnsafeRoute)
                );
            }
            assert_eq!(
                Route {
                    peer: SocketAddr::new(IP, 80),
                    ..route
                }
                .check(route.uri),
                Err(Denial::UnsafeRoute)
            );
            let mapped = "::ffff:1.1.1.1".parse().unwrap();
            Route {
                answers: &[mapped],
                ..route
            }
            .check(route.uri)?;
        }
        Ok(())
    }

    #[test]
    fn controls_and_invisibles_fail_in_dns_and_decoded_json() -> Result<(), Denial> {
        let mut guard = guard()?;
        for c in [
            '\0',
            '\t',
            '\n',
            '\r',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{2007}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let record = INPUT.record.replace("; rua", &format!(";{c}rua"));
            assert_eq!(
                guard.admit_with(
                    LIVE,
                    Submission {
                        record: &record,
                        ..INPUT
                    },
                    0,
                    allow
                ),
                Err(Denial::InvalidRecord)
            );
            assert!(endpoint_pin(&format!("{HTTPS}{c}")).is_err());
            let encoded: String = c
                .encode_utf16(&mut [0; 2])
                .iter()
                .map(|v| format!(r"\u{v:04x}"))
                .collect();
            let json = JSON.replace("Sample", &format!("Sample{encoded}"));
            assert_eq!(
                guard.admit_with(
                    LIVE,
                    Submission {
                        json: json.as_bytes(),
                        ..INPUT
                    },
                    0,
                    allow
                ),
                Err(Denial::InvalidReport)
            );
        }
        Ok(())
    }

    #[test]
    fn checks_domain_in_every_policy_and_rejects_ambiguous_json() -> Result<(), Denial> {
        let mut guard = guard()?;
        let mut document: Value = serde_json::from_str(JSON).unwrap();
        let mut extra = document["policies"][0].clone();
        extra["policy"]["policy-domain"] = Value::from("foreign.example");
        document["policies"].as_array_mut().unwrap().push(extra);
        for json in [
            "",
            "{}",
            &document.to_string(),
            &format!("{JSON} null"),
            &JSON.replace(
                r#""report-id":"#,
                r#""report\u002did":"other","report-id":"#,
            ),
        ] {
            assert_eq!(
                guard.admit_with(
                    LIVE,
                    Submission {
                        json: json.as_bytes(),
                        ..INPUT
                    },
                    0,
                    allow
                ),
                Err(Denial::InvalidReport)
            );
        }
        Ok(())
    }

    #[test]
    fn limits_are_inclusive_and_valid_tightening_persists() -> Result<(), Denial> {
        let mut guard = guard()?;
        let limit = Policy {
            max_endpoints: 2,
            max_report_bytes: JSON.len(),
        };
        guard.admit_with(
            Live {
                policy: Some(limit),
                ..LIVE
            },
            INPUT,
            0,
            allow,
        )?;
        let bigger = format!("{JSON} ");
        assert_eq!(
            guard.admit_with(
                LIVE,
                Submission {
                    json: bigger.as_bytes(),
                    ..INPUT
                },
                1,
                allow
            ),
            Err(Denial::ReportTooLarge)
        );
        let stricter = Policy {
            max_endpoints: 1,
            ..limit
        };
        assert_eq!(
            guard.admit_with(
                Live {
                    policy: Some(stricter),
                    ..LIVE
                },
                INPUT,
                2,
                allow
            ),
            Err(Denial::TooManyEndpoints)
        );
        assert_eq!(
            guard.admit_with(LIVE, INPUT, 3, allow),
            Err(Denial::TooManyEndpoints)
        );
        let one = Submission {
            record: "v=TLSRPTv1; rua=mailto:alerts+tls@collector.example",
            routes: &[SMTP],
            ..INPUT
        };
        assert_eq!(
            guard.admit_with(LIVE, one, 2, allow),
            Err(Denial::InvalidClock)
        );
        guard.admit_with(LIVE, one, 3, allow)?;
        Ok(())
    }

    #[test]
    fn hard_limits_admit_exactly_the_last_endpoint_and_byte() -> Result<(), Denial> {
        let names: Vec<_> = (0..MAX_RUA_URIS).map(|i| format!("{HTTPS}/{i}")).collect();
        let pins: Vec<_> = names.iter().map(String::as_str).collect();
        let routes: Vec<_> = pins.iter().map(|uri| Route { uri, ..WEB }).collect();
        let record = format!("v=TLSRPTv1;rua={}", pins.join(","));
        let mut json = JSON.as_bytes().to_vec();
        json.resize(MAX_REPORT_BYTES, b' ');
        let registration = Registration { pins: &pins, ..REG };
        let mut guard = Guard::new(1, Policy::MAX, &[registration])?;
        let batch = Submission {
            record: &record,
            routes: &routes,
            json: &json,
            ..INPUT
        };
        let summary = guard.admit_with(LIVE, batch, 0, allow)?;
        assert_eq!(summary.destinations.https_count, MAX_RUA_URIS);
        let too_many = format!("{record},{MAIL}");
        assert!(guard
            .admit_with(
                LIVE,
                Submission {
                    record: &too_many,
                    ..batch
                },
                0,
                allow
            )
            .is_err());
        json.push(b' ');
        let oversized = Submission {
            json: &json,
            ..INPUT
        };
        assert_eq!(
            guard.admit_with(LIVE, oversized, 0, allow),
            Err(Denial::ReportTooLarge)
        );
        for ceiling in [
            Policy {
                max_endpoints: MAX_RUA_URIS + 1,
                ..Policy::MAX
            },
            Policy {
                max_report_bytes: MAX_REPORT_BYTES + 1,
                ..Policy::MAX
            },
        ] {
            assert!(matches!(
                Guard::new(1, ceiling, &[REG]),
                Err(Denial::InvalidPolicy)
            ));
        }
        Ok(())
    }

    #[test]
    fn invalid_policy_clock_and_actor_do_not_poison_floors() -> Result<(), Denial> {
        let ceiling = Policy {
            max_endpoints: 2,
            max_report_bytes: JSON.len(),
        };
        let mut guard = Guard::new(1, ceiling, &[REG])?;
        let good = Live {
            policy: Some(ceiling),
            ..LIVE
        };
        for policy in [
            None,
            Some(Policy {
                max_endpoints: 0,
                ..ceiling
            }),
            Some(Policy {
                max_report_bytes: 0,
                ..ceiling
            }),
            Some(Policy {
                max_endpoints: 3,
                max_report_bytes: 1,
            }),
            Some(Policy {
                max_endpoints: 1,
                max_report_bytes: JSON.len() + 1,
            }),
            Some(Policy {
                max_endpoints: usize::MAX,
                max_report_bytes: usize::MAX,
            }),
        ] {
            assert_eq!(
                guard.admit_with(Live { policy, ..LIVE }, INPUT, 100, allow),
                Err(Denial::InvalidPolicy)
            );
        }
        let tight = Live {
            policy: Some(Policy {
                max_endpoints: 1,
                max_report_bytes: 1,
            }),
            ..LIVE
        };
        for now in [i64::MIN, -1, i64::MAX] {
            assert_eq!(
                guard.admit_with(tight, INPUT, now, allow),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!(
            guard.admit_with(tight, INPUT, 100, |_| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        guard.admit_with(good, INPUT, 0, allow)?;
        Ok(())
    }

    #[test]
    fn binding_precedes_latches_and_stops_precede_all_other_checks() -> Result<(), Denial> {
        let mut guard = guard()?;
        for binding in [
            Binding {
                tenant_id: 2,
                ..BINDING
            },
            Binding {
                domain_id: 8,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            assert_eq!(
                guard.observe(Live {
                    binding,
                    revoked: true,
                    ..LIVE
                }),
                Err(Denial::InvalidBinding)
            );
        }
        guard.admit_with(LIVE, INPUT, 1, allow)?;
        let stop = Live {
            disabled: true,
            policy: None,
            ..LIVE
        };
        let never = |_| panic!("authorization reached after stop");
        assert_eq!(
            guard.admit_with(stop, INPUT, -1, never),
            Err(Denial::Disabled)
        );
        assert_eq!(
            guard.admit_with(LIVE, INPUT, i64::MAX, never),
            Err(Denial::Disabled)
        );
        let foreign = Binding {
            tenant_id: 2,
            ..BINDING
        };
        let other = Submission {
            binding: foreign,
            ..INPUT
        };
        assert_eq!(
            guard.admit_with(
                Live {
                    revoked: true,
                    ..stop
                },
                other,
                -1,
                never
            ),
            Err(Denial::InvalidBinding)
        );
        assert_eq!(
            guard.observe(Live {
                binding: foreign,
                ..LIVE
            }),
            Err(Denial::InvalidBinding)
        );
        assert_eq!(guard.observe(LIVE), Err(Denial::Revoked));
        assert_eq!(
            guard.admit_with(LIVE, INPUT, 1, never),
            Err(Denial::Revoked)
        );
        Ok(())
    }

    #[test]
    fn bounded_roster_isolates_stops_and_clock_by_binding() -> Result<(), Denial> {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                tenant_id: 2,
                ..BINDING
            },
            Binding {
                domain_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                Guard::new(1, Policy::MAX, &[Registration { binding, ..REG }]),
                Err(Denial::InvalidBinding)
            ));
        }
        assert!(matches!(
            Guard::new(1, Policy::MAX, &[REG, REG]),
            Err(Denial::InvalidBinding)
        ));
        assert!(matches!(
            Guard::new(1, Policy::MAX, &[REG; MAX_DOMAINS_PER_TENANT + 1]),
            Err(Denial::Capacity)
        ));
        let binding = Binding {
            domain_id: 8,
            ..BINDING
        };
        let second = Registration {
            binding,
            policy_domain: "second.example",
            ..REG
        };
        let mut guard = Guard::new(1, Policy::MAX, &[REG, second])?;
        guard.admit_with(LIVE, INPUT, 100, allow)?;
        assert_eq!(
            guard.observe(Live {
                revoked: true,
                ..LIVE
            }),
            Err(Denial::Revoked)
        );
        let json = JSON.replace(OWNER, second.policy_domain);
        guard.admit_with(
            Live { binding, ..LIVE },
            Submission {
                binding,
                json: json.as_bytes(),
                ..INPUT
            },
            0,
            allow,
        )?;
        Ok(())
    }

    #[test]
    fn security_class_and_permission_must_match_exactly() {
        let security = BTreeSet::from(["security".to_owned()]);
        let permissions = BTreeSet::from(["mail.security".to_owned()]);
        fn check(
            scope: Option<i64>,
            roles: usize,
            unconfined: bool,
            classes: Option<&BTreeSet<String>>,
            grants: &BTreeSet<String>,
            global: bool,
        ) -> Result<(), Denial> {
            require_security(1, scope, roles, unconfined, classes, grants, |wanted| {
                assert_eq!(wanted, crate::MAIL_SECURITY);
                global
            })
        }
        let ok = Some(&security);
        assert_eq!(check(Some(1), 1, true, ok, &permissions, false), Ok(()));
        assert_eq!(check(None, 2, true, ok, &permissions, true), Ok(()));
        for (scope, roles, free, global) in [
            (Some(2), 1, true, true),
            (Some(1), 2, true, false),
            (Some(1), 0, true, true),
            (Some(1), 1, false, true),
            (None, 1, true, false),
        ] {
            assert_eq!(
                check(scope, roles, free, ok, &permissions, global),
                Err(Denial::Forbidden)
            );
        }
        for classes in [
            None,
            Some(BTreeSet::new()),
            Some(BTreeSet::from(["audit".into()])),
            Some(BTreeSet::from(["audit".into(), "security".into()])),
        ] {
            assert_eq!(
                check(Some(1), 1, true, classes.as_ref(), &permissions, true),
                Err(Denial::Forbidden)
            );
        }
        for extra in [
            "users.impersonate",
            "mail.security.extra",
            "audit.read",
            "users.create",
        ] {
            let mut grants = permissions.clone();
            grants.insert(extra.into());
            assert_eq!(
                check(Some(1), 1, true, ok, &grants, true),
                Err(Denial::Forbidden)
            );
        }
    }
}
