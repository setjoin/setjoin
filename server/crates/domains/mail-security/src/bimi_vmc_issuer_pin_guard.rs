//! Administrative BIMI admission for one enrolled domain generation. Keep one
//! guard across attempts, including failed fetches. Persist stops, clock and
//! policy restrictions upstream. Rotate pins only with a new generation.
//! No network, logging, cache or rendering. Only the exact admitted SVG bytes
//! may be used for this message. Parsing alone never establishes VMC trust.
#![forbid(unsafe_code)]

pub use crate::bimi_vmc_policy::{
    Dmarc, Response, Target, MAX_DNS_ANSWERS, MAX_RECORD_BYTES, MAX_SVG_BYTES, MAX_URL_BYTES,
    MAX_VMC_BYTES,
};
pub use crate::bimi_vmc_verify_guard::VmcEvidence;
use crate::{bimi_svg_policy_guard::validate_svg, bimi_vmc_chain_guard::MAX_CHAIN_DEPTH};
use setjoin_authz::{
    principals::{AdminPrincipal, UserPrincipal},
    ssrf::blocked,
};
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Digest, Sha256};
use std::{collections::BTreeSet, net::IpAddr};

type Pin = CtOutput<Sha256>;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub domain_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub require_pct_100: bool,
    pub max_svg_bytes: usize,
    pub max_vmc_bytes: usize,
}

impl Policy {
    pub const STRICT: Self = Self {
        require_pct_100: true,
        max_svg_bytes: MAX_SVG_BYTES,
        max_vmc_bytes: MAX_VMC_BYTES,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_svg_bytes).contains(&self.max_svg_bytes)
            || !(1..=ceiling.max_vmc_bytes).contains(&self.max_vmc_bytes)
            || (ceiling.require_pct_100 && !self.require_pct_100)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Trusted local state. A missing policy cannot mask either terminal event.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub revoked: bool,
    pub disabled: bool,
    pub policy: Option<Policy>,
}

/// Receiver-authenticated aligned From domain, effective DMARC evidence and
/// all BIMI TXT records for its authenticated selector. Apply DMARC defaults
/// upstream. Use Unconfirmed for any ambiguity.
#[derive(Clone, Copy)]
pub struct Indicator<'a> {
    pub domain: &'a str,
    pub dmarc: Dmarc<'a>,
    pub records: &'a [&'a str],
}

/// From the independent path verifier. Supply the immediate issuer's complete
/// DER certificate from the verified path, never the HTTPS peer or an
/// unauthenticated intermediate from the response.
pub enum Verdict<'a> {
    Verified {
        issuer_der: &'a [u8],
    },
    Untrusted,
    /// Authenticated revocation for this enrolled binding.
    Revoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Revoked,
    Disabled,
    Forbidden,
    InvalidPolicy,
    InvalidClock,
    ClockRegression,
    DmarcRequired,
    InvalidRecord,
    InvalidUrl,
    UnsafeDns,
    InvalidResponse,
    TooLarge,
    InvalidSvg,
    InvalidVmc,
    UntrustedVmc,
    PinMismatch,
    Capacity,
}

pub struct IssuerPinGuard {
    binding: Binding,
    domain: String,
    issuer: Pin,
    ceiling: Policy,
    held_floor: Policy,
    last_now: i64,
    revoked: bool,
    disabled: bool,
}

/// Fresh sealed principals for a domain verification attempt.
pub struct Approver<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
}

/// Single-use, exclusively borrowed until verified or abandoned.
pub struct Plan<'guard, 'a> {
    guard: &'guard mut IssuerPinGuard,
    logo: Target<'a>,
    vmc: Target<'a>,
    pct: u8,
}

impl IssuerPinGuard {
    /// Enroll from trusted configuration, independent of TXT and HTTPS.
    /// The pin covers the complete DER SubjectPublicKeyInfo, including its
    /// algorithm identifier. The domain is a canonical lowercase DNS name.
    pub fn new(
        binding: Binding,
        domain: &str,
        issuer_spki_sha256: [u8; 32],
        ceiling: Policy,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.domain_id <= 0
            || binding.generation == Generation(0)
            || domain.len() > 253 - "s._bimi.".len()
            || !public_domain(domain)
        {
            return Err(Denial::InvalidBinding);
        }
        let issuer = Pin::new(issuer_spki_sha256.into());
        if issuer == Pin::new([0; 32].into()) {
            return Err(Denial::InvalidPolicy);
        }
        ceiling.validate(Policy {
            require_pct_100: false,
            ..Policy::STRICT
        })?;
        let mut name = String::new();
        name.try_reserve_exact(domain.len())
            .map_err(|_| Denial::Capacity)?;
        name.push_str(domain);
        Ok(Self {
            binding,
            domain: name,
            issuer,
            ceiling,
            held_floor: ceiling,
            last_now: 0,
            revoked: false,
            disabled: false,
        })
    }

    /// Deliver matching stops even without a usable clock or principal.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.revoked |= live.revoked;
        self.disabled |= live.disabled;
        if self.revoked {
            Err(Denial::Revoked)
        } else if self.disabled {
            Err(Denial::Disabled)
        } else {
            Ok(())
        }
    }

    fn check(
        &mut self,
        live: Live,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<Policy, Denial> {
        self.observe(live)?;
        if now < 0 || jiff::Timestamp::from_second(now).is_err() {
            return Err(Denial::InvalidClock);
        }
        if now < self.last_now {
            return Err(Denial::ClockRegression);
        }
        authorize(self.binding.tenant_id)?;
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.ceiling)?;
        // Valid restrictions survive later stale snapshots and failed fetches.
        self.last_now = now;
        self.held_floor.require_pct_100 |= policy.require_pct_100;
        self.held_floor.max_svg_bytes = self.held_floor.max_svg_bytes.min(policy.max_svg_bytes);
        self.held_floor.max_vmc_bytes = self.held_floor.max_vmc_bytes.min(policy.max_vmc_bytes);
        Ok(self.held_floor)
    }

    /// Return all fresh A/AAAA answers for each absolute name, without search
    /// suffixes or filtering. Return an empty slice on any resolver error.
    pub fn plan<'guard, 'a, 'dns>(
        &'guard mut self,
        approver: Approver<'_>,
        live: Live,
        now: i64,
        indicator: Indicator<'a>,
        resolve: impl FnMut(&str) -> &'dns [IpAddr],
    ) -> Result<Plan<'guard, 'a>, Denial> {
        self.plan_with(live, now, indicator, resolve, |tenant| {
            require_direct_user(tenant, approver.user, approver.admin)
        })
    }

    fn plan_with<'guard, 'a, 'dns>(
        &'guard mut self,
        live: Live,
        now: i64,
        indicator: Indicator<'a>,
        mut resolve: impl FnMut(&str) -> &'dns [IpAddr],
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<Plan<'guard, 'a>, Denial> {
        let limits = self.check(live, now, authorize)?;
        if !self.domain.eq_ignore_ascii_case(indicator.domain) {
            return Err(Denial::InvalidBinding);
        }
        let Dmarc::Pass { policy, pct } = indicator.dmarc else {
            return Err(Denial::DmarcRequired);
        };
        if !(policy.eq_ignore_ascii_case("reject") || policy.eq_ignore_ascii_case("quarantine"))
            || !(1..=100).contains(&pct)
            || (limits.require_pct_100 && pct != 100)
        {
            return Err(Denial::DmarcRequired);
        }
        let (logo, vmc) = parse_record(indicator.records).ok_or(Denial::InvalidRecord)?;
        // Validate both original spellings before the first resolver call.
        let logo_host = endpoint(logo).ok_or(Denial::InvalidUrl)?;
        let vmc_host = endpoint(vmc).ok_or(Denial::InvalidUrl)?;
        Ok(Plan {
            guard: self,
            logo: target(logo, resolve(logo_host), limits.max_svg_bytes)?,
            vmc: target(vmc, resolve(vmc_host), limits.max_vmc_bytes)?,
            pct,
        })
    }
}

impl<'a> Plan<'_, 'a> {
    /// Pin the indicated socket and verify TLS for the URL host. Disable
    /// redirects, proxies and retries. Cap reads even after decompression.
    pub fn logo(&self) -> &Target<'a> {
        &self.logo
    }

    pub fn vmc(&self) -> &Target<'a> {
        &self.vmc
    }

    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        self.guard.observe(live)
    }

    /// Recheck live authority at use. The trusted verifier must authenticate
    /// this leaf's path to a VMC anchor, signatures, purpose, validity, status,
    /// exact sender domain and signed SVG digest. Fail closed on uncertainty.
    pub fn verify<'issuer>(
        self,
        approver: Approver<'_>,
        live: Live,
        now: i64,
        logo: Response<'_>,
        vmc: Response<'_>,
        verify_vmc: impl FnOnce(VmcEvidence<'_>) -> Verdict<'issuer>,
    ) -> Result<(), Denial> {
        self.verify_with(live, now, logo, vmc, verify_vmc, |tenant| {
            require_direct_user(tenant, approver.user, approver.admin)
        })
    }

    fn verify_with<'issuer>(
        self,
        live: Live,
        now: i64,
        logo: Response<'_>,
        vmc: Response<'_>,
        verify_vmc: impl FnOnce(VmcEvidence<'_>) -> Verdict<'issuer>,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        let limits = self.guard.check(live, now, authorize)?;
        if limits.require_pct_100 && self.pct != 100 {
            return Err(Denial::DmarcRequired);
        }
        check_response(&self.logo, logo, limits.max_svg_bytes)?;
        check_response(&self.vmc, vmc, limits.max_vmc_bytes)?;
        check_svg(logo.body)?;
        check_chain(vmc.body, now)?;
        let issuer_der = match verify_vmc(VmcEvidence {
            domain: &self.guard.domain,
            now,
            chain_pem: vmc.body,
            svg: logo.body,
        }) {
            Verdict::Verified { issuer_der } => issuer_der,
            Verdict::Untrusted => return Err(Denial::UntrustedVmc),
            Verdict::Revoked => {
                return self.guard.observe(Live {
                    revoked: true,
                    ..live
                })
            }
        };
        if !(1..=MAX_VMC_BYTES).contains(&issuer_der.len()) {
            return Err(Denial::InvalidVmc);
        }
        let issuer = crate::certificate::parse(issuer_der).map_err(|_| Denial::InvalidVmc)?;
        // Path building can supply a local issuer absent from the PEM bundle.
        let validity = issuer.validity();
        if !issuer.is_ca()
            || validity.not_before.timestamp() < 0
            || !(validity.not_before.timestamp()..validity.not_after.timestamp()).contains(&now)
        {
            return Err(Denial::InvalidVmc);
        }
        let actual = Pin::new(Sha256::digest(issuer.public_key().raw));
        if actual == Pin::new([0; 32].into()) || actual != self.guard.issuer {
            return Err(Denial::PinMismatch);
        }
        Ok(())
    }
}

// Same narrow record grammar as bimi_vmc_policy. Its planner always requires
// pct=100, so never pass it a fabricated DMARC result for sampled policy.
fn parse_record<'a>(records: &[&'a str]) -> Option<(&'a str, &'a str)> {
    let [record] = records else { return None };
    if record.len() > MAX_RECORD_BYTES || !record.bytes().all(|b| (b' '..=b'~').contains(&b)) {
        return None;
    }
    let record = record.trim();
    let mut tags = record.strip_suffix(';').unwrap_or(record).split(';');
    if tags.next()?.trim() != "v=BIMI1" {
        return None;
    }
    let (mut logo, mut vmc) = (None, None);
    for tag in tags {
        match tag.trim().split_once('=')? {
            ("l", url) if logo.is_none() && !url.is_empty() => logo = Some(url),
            ("a", url) if vmc.is_none() && !url.is_empty() => vmc = Some(url),
            _ => return None,
        }
    }
    Some((logo?, vmc?))
}

fn public_domain(name: &str) -> bool {
    name.len() <= 253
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
        && name.rsplit_once('.').is_some_and(|(_, tld)| {
            tld.len() >= 2
                && tld.bytes().all(|b| b.is_ascii_lowercase())
                && !matches!(
                    tld,
                    "alt"
                        | "arpa"
                        | "cluster"
                        | "corp"
                        | "example"
                        | "home"
                        | "internal"
                        | "intra"
                        | "intranet"
                        | "invalid"
                        | "lan"
                        | "local"
                        | "localdomain"
                        | "localnet"
                        | "onion"
                        | "private"
                        | "svc"
                        | "test"
                )
        })
}

// Check raw authority and path. No IP literals, ports, userinfo (even empty),
// escapes, dot segments, fragments or query parameters can be normalized away.
fn endpoint(raw: &str) -> Option<&str> {
    if raw.len() > MAX_URL_BYTES {
        return None;
    }
    let (host, path) = raw.strip_prefix("https://")?.split_once('/')?;
    (public_domain(host)
        && path.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        }))
    .then_some(host)
}

fn public_address(ip: IpAddr) -> bool {
    let canonical = ip.to_canonical();
    if canonical != ip || blocked(canonical) {
        return false;
    }
    // Match the BIMI planner's additional platform and transition exclusions.
    match canonical {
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

fn target<'a>(url: &'a str, answers: &[IpAddr], max_bytes: usize) -> Result<Target<'a>, Denial> {
    let peer = answers.first().ok_or(Denial::UnsafeDns)?;
    if answers.len() > MAX_DNS_ANSWERS || !answers.iter().copied().all(public_address) {
        return Err(Denial::UnsafeDns);
    }
    Ok(Target {
        url,
        connect_to: (*peer, 443).into(),
        max_bytes,
    })
}

fn check_response(target: &Target<'_>, response: Response<'_>, cap: usize) -> Result<(), Denial> {
    if response.body.len() > cap || response.body.len() > target.max_bytes {
        return Err(Denial::TooLarge);
    }
    if response.body.is_empty()
        || response.status != 200
        || response.redirects != 0
        || response.url != target.url
        || response.peer != target.connect_to
    {
        return Err(Denial::InvalidResponse);
    }
    Ok(())
}

fn check_chain(pem: &[u8], now: i64) -> Result<(), Denial> {
    let text = std::str::from_utf8(pem).map_err(|_| Denial::InvalidVmc)?;
    let depth = text.matches("-----BEGIN ").count();
    if !(1..=MAX_CHAIN_DEPTH).contains(&depth) || !text.starts_with("-----BEGIN CERTIFICATE-----") {
        return Err(Denial::InvalidVmc);
    }
    let chain = setjoin_certificates::parse_chain(pem).map_err(|_| Denial::InvalidVmc)?;
    // The general PEM reader tolerates skipped bytes and unrelated labels.
    if chain.len() != depth || !text.lines().eq(chain.iter().flat_map(|c| c.pem.lines())) {
        return Err(Denial::InvalidVmc);
    }
    for (i, cert) in chain.iter().enumerate() {
        if cert.not_before < 0
            || !(cert.not_before..cert.not_after).contains(&now)
            || chain.iter().take(i).any(|prev| prev.pem == cert.pem)
        {
            return Err(Denial::InvalidVmc);
        }
    }
    Ok(())
}

fn check_svg(svg: &[u8]) -> Result<(), Denial> {
    // The shared allowlist rejects scripting, handlers, foreign namespaces,
    // styles, entities and every reference. Never rewrite a signed document.
    validate_svg(svg).map_err(|_| Denial::InvalidSvg)?;
    let xml = std::str::from_utf8(svg).map_err(|_| Denial::InvalidSvg)?;
    if xml.chars().any(|c| {
        (!c.is_ascii() && c.is_whitespace())
            || matches!(
                c,
                '\u{00ad}' | '\u{034f}' | '\u{115f}' | '\u{1160}' | '\u{180b}'..='\u{180f}'
                    | '\u{200b}'..='\u{200d}' | '\u{2060}'..='\u{2065}' | '\u{3164}'
                    | '\u{fe00}'..='\u{fe0f}' | '\u{ffa0}' | '\u{e0000}'..='\u{e0fff}'
            )
    }) {
        return Err(Denial::InvalidSvg);
    }
    // The admitted decimal grammar excludes exponents. A minus can directly
    // follow another path operand. Ignore inert text, comments and CDATA.
    let mut rest = xml;
    while let Some((_, tag)) = rest.split_once('<') {
        if let Some(body) = tag.strip_prefix("!--") {
            (_, rest) = body.split_once("-->").ok_or(Denial::InvalidSvg)?;
        } else if let Some(body) = tag.strip_prefix("![CDATA[") {
            (_, rest) = body.split_once("]]>").ok_or(Denial::InvalidSvg)?;
        } else {
            let (fields, tail) = tag.split_once('>').ok_or(Denial::InvalidSvg)?;
            rest = tail;
            if fields.split('-').skip(1).any(|s| {
                s.split(|c: char| !c.is_ascii_digit() && c != '.')
                    .next()
                    .is_some_and(|n| n.contains('0') && n.bytes().all(|b| matches!(b, b'0' | b'.')))
            }) {
                return Err(Denial::InvalidSvg);
            }
        }
    }
    Ok(())
}

// Security column of the private admin-identity roles::PERM_CLASSES catalog.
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

fn require_direct_user(
    tenant: i64,
    user: &UserPrincipal,
    admin: &AdminPrincipal,
) -> Result<(), Denial> {
    if user.domain_id() != Some(tenant)
        || user.user() != admin.actor()
        || user.generation() == Generation(0)
        || user.generation() != admin.generation()
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
    {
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

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_certificates::self_signed::{generate, CertificateParams};
    use std::net::Ipv4Addr;

    const KEY: Binding = Binding {
        tenant_id: 7,
        domain_id: 12,
        generation: Generation(3),
    };
    const LIVE: Live = Live {
        binding: KEY,
        revoked: false,
        disabled: false,
        policy: Some(Policy::STRICT),
    };
    const DOMAIN: &str = "brand.example.org";
    const LOGO: &str = "https://logo.example.org/logo.svg";
    const VMC: &str = "https://ca.example.org/mark.pem";
    const RECORD: &str =
        "v=BIMI1; l=https://logo.example.org/logo.svg; a=https://ca.example.org/mark.pem;";
    const MESSAGE: Indicator<'static> = Indicator {
        domain: DOMAIN,
        dmarc: Dmarc::Pass {
            policy: "reject",
            pct: 100,
        },
        records: &[RECORD],
    };
    const NOW: i64 = 1_700_000_000;
    const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    const SVG: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 8 8"><title>Brand</title><circle r="2"/></svg>"#;

    fn guard() -> IssuerPinGuard {
        IssuerPinGuard::new(KEY, DOMAIN, [1; 32], Policy::STRICT).unwrap()
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, KEY.tenant_id);
        Ok(())
    }

    fn ready(g: &mut IssuerPinGuard) -> Plan<'_, 'static> {
        g.plan_with(LIVE, NOW, MESSAGE, |_| &[IP], allow).unwrap()
    }

    fn response<'a>(url: &'static str, body: &'a [u8]) -> Response<'a> {
        Response {
            url,
            peer: (IP, 443).into(),
            status: 200,
            redirects: 0,
            body,
        }
    }

    #[test]
    fn exact_binding_before_any_terminal_disclosure_or_mutation() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..KEY
            },
            Binding {
                domain_id: -1,
                ..KEY
            },
            Binding {
                generation: Generation(0),
                ..KEY
            },
        ] {
            assert_eq!(
                IssuerPinGuard::new(binding, DOMAIN, [1; 32], Policy::STRICT).err(),
                Some(Denial::InvalidBinding)
            );
        }
        for name in ["", "127.1", "a..org", "a.org\u{000c}", "a\u{fe00}.org"] {
            assert_eq!(
                IssuerPinGuard::new(KEY, name, [1; 32], Policy::STRICT).err(),
                Some(Denial::InvalidBinding)
            );
        }
        assert_eq!(
            IssuerPinGuard::new(KEY, DOMAIN, [0; 32], Policy::STRICT).err(),
            Some(Denial::InvalidPolicy)
        );
        for binding in [
            Binding {
                tenant_id: 8,
                ..KEY
            },
            Binding {
                domain_id: 13,
                ..KEY
            },
            Binding {
                generation: Generation(0),
                ..KEY
            },
            Binding {
                generation: Generation(4),
                ..KEY
            },
        ] {
            let mut g = guard();
            let wrong = Live {
                binding,
                revoked: true,
                ..LIVE
            };
            assert_eq!(g.observe(wrong), Err(Denial::InvalidBinding));
            assert_eq!(g.observe(LIVE), Ok(()));
            assert_eq!(
                g.observe(Live {
                    disabled: true,
                    ..LIVE
                }),
                Err(Denial::Disabled)
            );
            assert_eq!(g.observe(wrong), Err(Denial::InvalidBinding));
            assert_eq!(g.observe(LIVE), Err(Denial::Disabled));
        }
    }

    #[test]
    fn matching_stops_survive_failed_and_abandoned_attempts() {
        for (revoked, disabled, error) in [
            (false, true, Denial::Disabled),
            (true, false, Denial::Revoked),
            (true, true, Denial::Revoked),
        ] {
            let stop = Live {
                revoked,
                disabled,
                policy: None,
                ..LIVE
            };
            let mut g = guard();
            assert_eq!(
                g.plan_with(stop, -1, MESSAGE, |_| unreachable!(), |_| unreachable!())
                    .err(),
                Some(error)
            );
            assert_eq!(
                g.check(LIVE, i64::MAX, |_| unreachable!()).err(),
                Some(error)
            );
            let mut g = guard();
            assert_eq!(ready(&mut g).observe(stop), Err(error));
            assert_eq!(g.observe(LIVE), Err(error));
            let mut g = guard();
            assert_eq!(
                ready(&mut g).verify_with(
                    stop,
                    -1,
                    response(LOGO, b""),
                    response(VMC, b""),
                    |_| unreachable!(),
                    |_| unreachable!()
                ),
                Err(error)
            );
            assert_eq!(g.observe(LIVE), Err(error));
        }
    }

    #[test]
    fn invalid_limits_clock_and_actor_cannot_poison_either_floor() {
        let mut g = guard();
        for policy in [
            None,
            Some(Policy {
                max_svg_bytes: 0,
                ..Policy::STRICT
            }),
            Some(Policy {
                max_vmc_bytes: 0,
                ..Policy::STRICT
            }),
            Some(Policy {
                max_svg_bytes: 1,
                max_vmc_bytes: MAX_VMC_BYTES + 1,
                ..Policy::STRICT
            }),
            Some(Policy {
                max_svg_bytes: usize::MAX,
                max_vmc_bytes: 1,
                ..Policy::STRICT
            }),
            Some(Policy {
                require_pct_100: false,
                ..Policy::STRICT
            }),
        ] {
            assert_eq!(
                g.check(Live { policy, ..LIVE }, NOW, allow).err(),
                Some(Denial::InvalidPolicy)
            );
        }
        let strict = Live {
            policy: Some(Policy {
                max_svg_bytes: 2,
                ..Policy::STRICT
            }),
            ..LIVE
        };
        for now in [-1, i64::MAX, i64::MAX - 1] {
            assert_eq!(
                g.check(strict, now, allow).err(),
                Some(Denial::InvalidClock)
            );
        }
        assert_eq!(
            g.check(strict, NOW, |_| Err(Denial::Forbidden)).err(),
            Some(Denial::Forbidden)
        );
        assert_eq!(
            g.check(LIVE, 0, allow).unwrap().max_svg_bytes,
            MAX_SVG_BYTES
        );
        assert_eq!(
            g.check(LIVE, 0, allow).unwrap().max_vmc_bytes,
            MAX_VMC_BYTES
        );
        assert_eq!(g.check(strict, 10, allow).unwrap().max_svg_bytes, 2);
        assert_eq!(g.check(LIVE, 9, allow).err(), Some(Denial::ClockRegression));
        assert_eq!(g.check(LIVE, 10, allow).unwrap().max_svg_bytes, 2);
    }

    #[test]
    fn failed_refresh_cannot_advance_the_clock_or_tighten_a_limit() {
        let ceiling = Policy {
            max_vmc_bytes: 4096,
            ..Policy::STRICT
        };
        let live = Live {
            policy: Some(ceiling),
            ..LIVE
        };
        let mut g = IssuerPinGuard::new(KEY, DOMAIN, [1; 32], ceiling).unwrap();
        let tighter = Policy {
            max_svg_bytes: 1,
            ..ceiling
        };
        let invalid = Policy {
            max_vmc_bytes: 4097,
            ..tighter
        };
        for (now, policy, denial) in [
            (NOW + 1, invalid, Denial::InvalidPolicy),
            (i64::MAX, tighter, Denial::InvalidClock),
            (NOW - 1, tighter, Denial::ClockRegression),
        ] {
            let plan = g.plan_with(live, NOW, MESSAGE, |_| &[IP], allow).unwrap();
            assert_eq!(
                plan.verify_with(
                    Live {
                        policy: Some(policy),
                        ..live
                    },
                    now,
                    response(LOGO, SVG.as_bytes()),
                    response(VMC, b"pem"),
                    |_| unreachable!(),
                    allow,
                ),
                Err(denial)
            );
            assert_eq!(g.last_now, NOW);
            assert_eq!(g.held_floor.max_svg_bytes, MAX_SVG_BYTES);
        }
    }

    #[test]
    fn dmarc_is_enforced_before_discovery_and_again_after_tightening() {
        let mut g = guard();
        for dmarc in [
            Dmarc::Unconfirmed,
            Dmarc::Pass {
                policy: "none",
                pct: 100,
            },
            Dmarc::Pass {
                policy: "reject ",
                pct: 100,
            },
            Dmarc::Pass {
                policy: "reject",
                pct: 99,
            },
            Dmarc::Pass {
                policy: "quarantine",
                pct: 0,
            },
            Dmarc::Pass {
                policy: "quarantine",
                pct: 101,
            },
        ] {
            assert_eq!(
                g.plan_with(
                    LIVE,
                    NOW,
                    Indicator { dmarc, ..MESSAGE },
                    |_| unreachable!(),
                    allow
                )
                .err(),
                Some(Denial::DmarcRequired)
            );
        }
        assert_eq!(
            g.plan_with(
                LIVE,
                NOW,
                Indicator {
                    domain: "other.example.org",
                    ..MESSAGE
                },
                |_| unreachable!(),
                allow
            )
            .err(),
            Some(Denial::InvalidBinding)
        );
        let sampled = Policy {
            require_pct_100: false,
            ..Policy::STRICT
        };
        let live = Live {
            policy: Some(sampled),
            ..LIVE
        };
        let mut g = IssuerPinGuard::new(KEY, DOMAIN, [1; 32], sampled).unwrap();
        let indicator = Indicator {
            dmarc: Dmarc::Pass {
                policy: "Quarantine",
                pct: 80,
            },
            ..MESSAGE
        };
        let p = g.plan_with(live, NOW, indicator, |_| &[IP], allow).unwrap();
        assert_eq!(
            p.verify_with(
                LIVE,
                NOW,
                response(LOGO, b""),
                response(VMC, b""),
                |_| unreachable!(),
                allow
            ),
            Err(Denial::DmarcRequired)
        );
        assert_eq!(
            g.plan_with(live, NOW, indicator, |_| unreachable!(), allow)
                .err(),
            Some(Denial::DmarcRequired)
        );
    }

    #[test]
    fn reject_ambiguous_records_and_both_bad_urls_before_dns() {
        let mut g = guard();
        let mut check = |records: &[&str]| {
            g.plan_with(
                LIVE,
                NOW,
                Indicator { records, ..MESSAGE },
                |_| unreachable!(),
                allow,
            )
            .err()
        };
        for records in [
            &[][..],
            &[RECORD, RECORD],
            &["v=BIMI1;l=x;l=y;a=z"],
            &["v=BIMI1;l=x"],
            &[&"a".repeat(MAX_RECORD_BYTES + 1)],
        ] {
            assert_eq!(check(records), Some(Denial::InvalidRecord));
        }
        for bad in [
            "http://a.org/x",
            "https://@a.org/x",
            "https://x:y@a.org/x",
            "https://a.org/x#",
            "https://a.org/x?y",
            "https://a.org:8080/x",
            "https://a.org/%2e%2e/x",
            "https://a.org/../x",
            "https://metadata.google.internal/x",
            "https://metadata.example.org/x",
            "https://0x7f.1/x",
            "https://0177.0.0.1/x",
            "https://2130706433/x",
            "https://[::1]/x",
            "https://169.254.169.254/x",
            "https://127.0.0.1/x",
            "https://xn--a.org/x",
        ] {
            for original in [LOGO, VMC] {
                let record = RECORD.replace(original, bad);
                assert_eq!(check(&[&record]), Some(Denial::InvalidUrl));
            }
        }
    }

    #[test]
    fn every_answer_must_be_public_and_the_actual_connection_pinned() {
        let mut g = guard();
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "::ffff:169.254.169.254",
            "168.63.129.16",
            "::1",
            "fd00::1",
            "fe80::1",
            "2002:7f00:1::",
        ] {
            let answers = [IP, ip.parse().unwrap()];
            assert_eq!(
                g.plan_with(
                    LIVE,
                    NOW,
                    MESSAGE,
                    |host| if host == "ca.example.org" {
                        &answers
                    } else {
                        &[IP]
                    },
                    allow
                )
                .err(),
                Some(Denial::UnsafeDns)
            );
        }
        for answers in [&[][..], &[IP; MAX_DNS_ANSWERS + 1]] {
            assert_eq!(
                g.plan_with(LIVE, NOW, MESSAGE, |_| answers, allow).err(),
                Some(Denial::UnsafeDns)
            );
        }
        let logo = response(LOGO, SVG.as_bytes());
        let vmc = response(VMC, b"x");
        for bad in [
            Response { url: LOGO, ..vmc },
            Response {
                peer: (IP, 80).into(),
                ..vmc
            },
            Response {
                redirects: 1,
                ..vmc
            },
            Response { status: 206, ..vmc },
        ] {
            assert_eq!(
                ready(&mut g).verify_with(LIVE, NOW, logo, bad, |_| unreachable!(), allow),
                Err(Denial::InvalidResponse)
            );
        }
    }

    #[test]
    fn reject_active_content_hidden_text_and_negative_zero() {
        assert_eq!(check_svg(SVG.as_bytes()), Ok(()));
        for extra in [
            "<script/>",
            "<foreignObject/>",
            "<g onload='run()'/>",
            "<path d='M1 2' onclick='x'/>",
            "<g xlink:href='https://a.org/x'/>",
            "<image href='https://a.org/x'/>",
            "<g fill='url(#x)'/>",
            "<path d='M2-0.00'/>",
            "<circle cx='-0.0' r='2'/>",
            "<!--><script/>",
            "<?xml-stylesheet?>",
        ] {
            let xml = SVG.replace("</svg>", &format!("{extra}</svg>"));
            assert_eq!(check_svg(xml.as_bytes()), Err(Denial::InvalidSvg));
        }
        for mark in [
            '\u{c}',
            '\u{85}',
            '\u{a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{202e}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let xml = SVG.replace("Brand", &format!("<![CDATA[Br{mark}and]]>"));
            assert_eq!(check_svg(xml.as_bytes()), Err(Denial::InvalidSvg));
        }
    }

    #[test]
    fn recheck_live_byte_caps_before_trust() {
        for (svg, pem) in [(SVG.len() - 1, MAX_VMC_BYTES), (MAX_SVG_BYTES, 1)] {
            let mut g = guard();
            let limits = Policy {
                max_svg_bytes: svg,
                max_vmc_bytes: pem,
                ..Policy::STRICT
            };
            let strict = Live {
                policy: Some(limits),
                ..LIVE
            };
            let result = ready(&mut g).verify_with(
                strict,
                NOW,
                response(LOGO, SVG.as_bytes()),
                response(VMC, b"pem"),
                |_| unreachable!(),
                allow,
            );
            assert_eq!(result, Err(Denial::TooLarge));
            let plan = ready(&mut g);
            assert_eq!((plan.logo().max_bytes, plan.vmc().max_bytes), (svg, pem));
        }
    }

    #[test]
    fn verified_issuer_spki_only_and_exact_signed_bytes() {
        let mut params = CertificateParams::new(NOW, NOW + 3600);
        params.dns_names = &[DOMAIN];
        let leaf = generate(&params).unwrap();
        params.is_ca = true;
        let issuer = generate(&params).unwrap();
        let issuer_der = &issuer.certificate_der;
        let cert = crate::certificate::parse(issuer_der).unwrap();
        let pin = Sha256::digest(cert.public_key().raw).into();
        let mut g = IssuerPinGuard::new(KEY, DOMAIN, pin, Policy::STRICT).unwrap();
        let logo = response(LOGO, SVG.as_bytes());
        let vmc = response(VMC, leaf.certificate_pem.as_bytes());
        let exact = Live {
            policy: Some(Policy {
                max_svg_bytes: logo.body.len(),
                max_vmc_bytes: vmc.body.len(),
                ..Policy::STRICT
            }),
            ..LIVE
        };
        // Real certificate parsing, simulated verification of the VMC path.
        assert_eq!(
            ready(&mut g).verify_with(
                exact,
                NOW,
                logo,
                vmc,
                |e| {
                    assert!(
                        e.now == NOW
                            && e.domain == DOMAIN
                            && e.svg == logo.body
                            && e.chain_pem == vmc.body
                    );
                    Verdict::Verified { issuer_der }
                },
                allow
            ),
            Ok(())
        );
        assert_eq!(
            ready(&mut g).verify_with(LIVE, NOW, logo, vmc, |_| Verdict::Untrusted, allow),
            Err(Denial::UntrustedVmc)
        );
        params.not_before = NOW + 1;
        let future = generate(&params).unwrap();
        for invalid in [
            b"bad".as_slice(),
            &leaf.certificate_der,
            &future.certificate_der,
        ] {
            assert_eq!(
                ready(&mut g).verify_with(
                    LIVE,
                    NOW,
                    logo,
                    vmc,
                    |_| Verdict::Verified {
                        issuer_der: invalid
                    },
                    allow
                ),
                Err(Denial::InvalidVmc)
            );
        }
        params.not_before = NOW;
        let other_ca = generate(&params).unwrap();
        let err = ready(&mut g)
            .verify_with(
                LIVE,
                NOW,
                logo,
                vmc,
                |_| Verdict::Verified {
                    issuer_der: &other_ca.certificate_der,
                },
                allow,
            )
            .unwrap_err();
        assert_eq!(format!("{err:?}"), "PinMismatch");
        assert_eq!(
            ready(&mut g).verify_with(LIVE, NOW, logo, vmc, |_| Verdict::Revoked, allow),
            Err(Denial::Revoked)
        );
        assert_eq!(g.observe(LIVE), Err(Denial::Revoked));
        assert_eq!(check_chain(vmc.body, NOW - 1), Err(Denial::InvalidVmc));
        assert_eq!(check_chain(vmc.body, NOW + 3600), Err(Denial::InvalidVmc));
        assert_eq!(
            check_chain(leaf.certificate_pem.repeat(2).as_bytes(), NOW),
            Err(Denial::InvalidVmc)
        );
    }

    #[test]
    fn security_permissions_match_the_canonical_catalog() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|row| row.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(name, _)| name.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn exact_security_class_and_unconfined_scope() {
        let security = BTreeSet::from(["security".to_owned()]);
        let perms = BTreeSet::from(["mail.security".to_owned()]);
        let check = |scope, roles, free, classes, grants, global| {
            require_security(7, scope, roles, free, classes, grants, |wanted| {
                assert_eq!(wanted, ["mail.security"]);
                global
            })
        };
        let ok = Some(&security);
        assert_eq!(check(Some(7), 1, true, ok, &perms, false), Ok(()));
        assert_eq!(check(None, 2, true, ok, &perms, true), Ok(()));
        for result in [
            check(Some(8), 1, true, ok, &perms, true),
            check(Some(7), 2, true, ok, &perms, false),
            check(None, 1, true, ok, &perms, false),
            check(Some(7), 1, false, ok, &perms, true),
            check(Some(7), 1, true, None, &perms, true),
            check(
                Some(7),
                1,
                true,
                Some(&BTreeSet::from(["security".into(), "audit".into()])),
                &perms,
                true,
            ),
        ] {
            assert_eq!(result, Err(Denial::Forbidden));
        }
        for extra in ["users.impersonate", "mail.security.extra", "domains.read"] {
            let grants = BTreeSet::from(["mail.security".to_owned(), extra.to_owned()]);
            assert_eq!(
                require_security(7, Some(7), 1, true, ok, &grants, |_| true),
                Err(Denial::Forbidden)
            );
        }
    }
}
