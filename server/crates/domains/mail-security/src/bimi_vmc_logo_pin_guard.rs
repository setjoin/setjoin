//! Administrative admission for a single BIMI domain generation. Enroll both
//! pins independently of DNS and HTTPS. Retain one guard across attempts and
//! persist stops, clock and tightened limits upstream. Rotate with a new generation.
//! No I/O or logging. Success covers only this message and these exact bytes.
#![forbid(unsafe_code)]

use crate::bimi_vmc_chain_guard as chain;
pub use crate::bimi_vmc_issuer_pin_guard::{Approver, Binding, Indicator};
pub use chain::{Dmarc, Response, Target, VmcEvidence, MAX_SVG_BYTES, MAX_VMC_BYTES};
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Digest, Sha256};
use std::{collections::BTreeSet, net::IpAddr};

type Pin = CtOutput<Sha256>;

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_svg_bytes: usize,
}

impl Policy {
    pub const STRICT: Self = Self {
        max_svg_bytes: MAX_SVG_BYTES,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_svg_bytes).contains(&self.max_svg_bytes) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Trusted authority snapshot. Deliver terminal evidence even without policy.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub disabled: bool,
    pub revoked: bool,
    pub policy: Option<Policy>,
}

/// Only the independent VMC verifier may attest the signed logotype hash.
pub enum Verdict {
    Verified { signed_svg_sha256: [u8; 32] },
    Untrusted,
    LeafRevoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidPolicy,
    InvalidClock,
    ClockRegression,
    Forbidden,
    Disabled,
    Revoked,
    Capacity,
    TooLarge,
    InvalidSvg,
    PinMismatch,
    UntrustedVmc,
    Chain(chain::Denial),
}

pub struct LogoPinGuard {
    domain: String,
    authority: Authority,
    chain: chain::VmcChainGuard,
}

struct Authority {
    binding: Binding,
    logo: Pin,
    ceiling: Policy,
    held_floor: Policy,
    last_now: i64,
    disabled: bool,
    revoked: bool,
    expired: bool,
}

/// Single-use plan. The exclusive borrow prevents overlapping admissions.
pub struct Plan<'a> {
    authority: &'a mut Authority,
    inner: chain::Plan<'a, 'a>,
}

impl LogoPinGuard {
    /// Pin the SHA-256 of the unmodified SVG and of the complete VMC leaf DER.
    /// PEM wrapping and intermediates do not change the certificate identity.
    pub fn new(
        binding: Binding,
        domain: &str,
        svg_sha256: [u8; 32],
        vmc_leaf_sha256: [u8; 32],
        ceiling: Policy,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.domain_id <= 0
            || binding.generation == Generation(0)
            || !valid_domain(domain)
        {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(Policy::STRICT)?;
        let logo = Pin::new(svg_sha256.into());
        if logo == Pin::new([0; 32].into()) {
            return Err(Denial::InvalidPolicy);
        }
        // The chain guard rejects zero and compares the DER pin with CtOutput.
        let chain =
            chain::VmcChainGuard::new(vmc_leaf_sha256).map_err(|_| Denial::InvalidPolicy)?;
        let mut name = String::new();
        name.try_reserve_exact(domain.len())
            .map_err(|_| Denial::Capacity)?;
        name.push_str(domain);
        Ok(Self {
            domain: name,
            chain,
            authority: Authority {
                binding,
                logo,
                ceiling,
                held_floor: ceiling,
                last_now: 0,
                disabled: false,
                revoked: false,
                expired: false,
            },
        })
    }

    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        self.authority.observe(live)
    }

    /// Supply authenticated aligned DMARC and all TXT records for the selected
    /// name. Resolve absolute names without search suffixes, returning every
    /// fresh A/AAAA answer or an empty slice on error.
    pub fn plan<'a, 'dns>(
        &'a mut self,
        approver: Approver<'_>,
        live: Live,
        now: i64,
        indicator: Indicator<'a>,
        resolve: impl FnMut(&str) -> &'dns [IpAddr],
    ) -> Result<Plan<'a>, Denial> {
        self.plan_with(live, now, indicator, resolve, |tenant| {
            require_direct_user(tenant, approver)
        })
    }

    fn plan_with<'a, 'dns>(
        &'a mut self,
        live: Live,
        now: i64,
        indicator: Indicator<'a>,
        resolve: impl FnMut(&str) -> &'dns [IpAddr],
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<Plan<'a>, Denial> {
        let observation = self.authority.check(live, now, |tenant| {
            if !self.domain.eq_ignore_ascii_case(indicator.domain) {
                return Err(Denial::InvalidBinding);
            }
            authorize(tenant)
        })?;
        // Shared discovery checks full DMARC enforcement, one v=BIMI1 record,
        // both canonical DNS-only HTTPS URLs and every address before use.
        let inner = self
            .chain
            .plan(
                observation,
                indicator.dmarc,
                &self.domain,
                indicator.records,
                resolve,
            )
            .map_err(Denial::Chain)?;
        Ok(Plan {
            authority: &mut self.authority,
            inner,
        })
    }
}

impl Authority {
    fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.disabled |= live.disabled;
        self.revoked |= live.revoked;
        if self.revoked {
            Err(Denial::Revoked)
        } else if self.disabled {
            Err(Denial::Disabled)
        } else if self.expired {
            Err(Denial::Chain(chain::Denial::Expired))
        } else {
            Ok(())
        }
    }

    fn check(
        &mut self,
        live: Live,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<chain::Observation, Denial> {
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
        // Only valid restrictions accumulate, including on abandoned fetches.
        self.held_floor.max_svg_bytes = self.held_floor.max_svg_bytes.min(policy.max_svg_bytes);
        self.last_now = now;
        Ok(chain::Observation {
            now,
            revoked_leaf_sha256: None,
        })
    }
}

impl<'a> Plan<'a> {
    /// Pin both sockets, verify TLS for each host, disable redirects, proxies,
    /// retries and re-resolution, and cap reads even after decompression.
    pub fn logo(&self) -> Target<'a> {
        let target = self.inner.logo();
        Target {
            url: target.url,
            connect_to: target.connect_to,
            max_bytes: self.authority.held_floor.max_svg_bytes,
        }
    }

    pub fn vmc(&self) -> &Target<'a> {
        self.inner.vmc()
    }

    /// Deliver stops during a fetch even if the plan will be abandoned.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        self.authority.observe(live)
    }

    /// Supply fresh authority and an independent verifier of the exact leaf,
    /// path to a VMC anchor, signatures, purpose, status, time and sender domain.
    /// Require a unique signed SHA-256 logotype digest. Fail closed on ambiguity.
    pub fn verify(
        self,
        approver: Approver<'_>,
        live: Live,
        now: i64,
        logo: Response<'_>,
        vmc: Response<'_>,
        verify_vmc: impl FnOnce(VmcEvidence<'_>) -> Verdict,
    ) -> Result<(), Denial> {
        self.verify_with(live, now, logo, vmc, verify_vmc, |tenant| {
            require_direct_user(tenant, approver)
        })
    }

    fn verify_with(
        self,
        live: Live,
        now: i64,
        logo: Response<'_>,
        vmc: Response<'_>,
        verify_vmc: impl FnOnce(VmcEvidence<'_>) -> Verdict,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        let observation = self.authority.check(live, now, authorize)?;
        if logo.body.len() > self.authority.held_floor.max_svg_bytes {
            return Err(Denial::TooLarge);
        }
        let expected = &self.authority.logo;
        let mut failure = Denial::UntrustedVmc;
        // The chain guard checks both responses, the leaf pin, certificate
        // windows and the static Tiny PS grammar before invoking this closure.
        let result = self.inner.verify(observation, logo, vmc, |evidence| {
            if !safe_metadata(evidence.svg) {
                failure = Denial::InvalidSvg;
                return chain::Verdict::Untrusted;
            }
            if Pin::new(Sha256::digest(evidence.svg)) != *expected {
                failure = Denial::PinMismatch;
                return chain::Verdict::Untrusted;
            }
            match verify_vmc(evidence) {
                Verdict::Verified { signed_svg_sha256 } => {
                    // Both comparisons are against the same nonzero enrollment.
                    if Pin::new(signed_svg_sha256.into()) != *expected {
                        failure = Denial::PinMismatch;
                        return chain::Verdict::Untrusted;
                    }
                    chain::Verdict::Verified
                }
                Verdict::LeafRevoked => chain::Verdict::LeafRevoked,
                Verdict::Untrusted => chain::Verdict::Untrusted,
            }
        });
        match result {
            Ok(_) => Ok(()),
            Err(chain::Denial::Revoked) => self.authority.observe(Live {
                revoked: true,
                ..live
            }),
            // Only expiry of the bound leaf is terminal. The verifier may
            // later supply a different, valid intermediate for the same leaf.
            Err(chain::Denial::Expired) => {
                self.authority.expired = true;
                Err(Denial::Chain(chain::Denial::Expired))
            }
            Err(chain::Denial::InvalidBinding) => Err(Denial::PinMismatch),
            Err(chain::Denial::InvalidSvg) => Err(Denial::InvalidSvg),
            Err(chain::Denial::UntrustedVmc) => Err(failure),
            Err(reason) => Err(Denial::Chain(reason)),
        }
    }
}

fn valid_domain(name: &str) -> bool {
    name.len() <= 253 - "s._bimi.".len()
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && !matches!(label, "localhost" | "metadata" | "instance-data")
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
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
        && matches!(url::Host::parse(name), Ok(url::Host::Domain(host)) if host == name)
}

// Only called after the shared grammar excludes handlers, scripts, foreign
// content, references, bidi controls, fillers and variation selectors.
// Require single-line metadata without comments, CDATA or a leading BOM.
fn safe_metadata(svg: &[u8]) -> bool {
    let Ok(xml) = std::str::from_utf8(svg) else {
        return false;
    };
    if xml.contains("<!")
        || xml.chars().any(|c| {
            c.is_control()
                || (c != ' ' && c.is_whitespace())
                || matches!(c,
                    '\u{0600}'..='\u{0605}' | '\u{06dd}' | '\u{070f}' | '\u{0890}'..='\u{0891}'
                    | '\u{08e2}' | '\u{17b4}'..='\u{17b5}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}'
                    | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
                    | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
                )
        })
    {
        return false;
    }
    // In this grammar signs can separate path operands, never exponents.
    // Inspect only markup, so a title containing "-0" is inert.
    !xml.split('<')
        .skip(1)
        .filter_map(|s| s.split_once('>'))
        .any(|(tag, _)| {
            tag.split('-').skip(1).any(|s| {
                s.split(|c: char| !c.is_ascii_digit() && c != '.')
                    .next()
                    .is_some_and(|n| n.contains('0') && n.bytes().all(|b| matches!(b, b'0' | b'.')))
            })
        })
}

// Exact security column of admin-identity's private roles::PERM_CLASSES.
// The parity test below checks shared reads as well as exclusive grants.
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

fn require_direct_user(tenant: i64, Approver { user, admin }: Approver<'_>) -> Result<(), Denial> {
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
        || admin.global_any(&crate::MAIL_SECURITY),
    )
}

fn require_security(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&BTreeSet<String>>,
    permissions: &BTreeSet<String>,
    global_any: impl FnOnce() -> bool,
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
        || ((roles > 1 || admin_scope.is_none()) && !global_any())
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
        tenant_id: 3,
        domain_id: 9,
        generation: Generation(2),
    };
    const LIVE: Live = Live {
        binding: KEY,
        disabled: false,
        revoked: false,
        policy: Some(Policy::STRICT),
    };
    const DOMAIN: &str = "brand.example.org";
    const RECORD: &str =
        "v=BIMI1; l=https://img.example.org/logo.svg; a=https://ca.example.org/vmc.pem;";
    const MESSAGE: Indicator<'static> = Indicator {
        domain: DOMAIN,
        dmarc: Dmarc::Pass {
            policy: "reject",
            pct: 100,
        },
        records: &[RECORD],
    };
    const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    const NOW: i64 = 1_700_000_000;
    const SVG: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 8 8"><title>Brand</title><circle r="2"/></svg>"#;

    fn digest(data: &[u8]) -> [u8; 32] {
        Sha256::digest(data).into()
    }

    fn fixture() -> (String, [u8; 32]) {
        let mut params = CertificateParams::new(NOW, NOW + 3600);
        params.dns_names = &[DOMAIN];
        let cert = generate(&params).unwrap();
        (cert.certificate_pem, digest(&cert.certificate_der))
    }

    fn guard(leaf: [u8; 32]) -> LogoPinGuard {
        LogoPinGuard::new(KEY, DOMAIN, digest(SVG.as_bytes()), leaf, Policy::STRICT).unwrap()
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, KEY.tenant_id);
        Ok(())
    }

    fn ready(g: &mut LogoPinGuard) -> Plan<'_> {
        g.plan_with(LIVE, NOW, MESSAGE, |_| &[IP], allow).unwrap()
    }

    fn response<'a>(target: &Target<'a>, body: &'a [u8]) -> Response<'a> {
        Response {
            url: target.url,
            peer: target.connect_to,
            status: 200,
            redirects: 0,
            body,
        }
    }

    fn verify(
        g: &mut LogoPinGuard,
        svg: &[u8],
        pem: &str,
        verifier: impl FnOnce(VmcEvidence<'_>) -> Verdict,
    ) -> Result<(), Denial> {
        let plan = ready(g);
        let logo = response(&plan.logo(), svg);
        let vmc = response(plan.vmc(), pem.as_bytes());
        plan.verify_with(LIVE, NOW, logo, vmc, verifier, allow)
    }

    #[test]
    fn enrollment_requires_positive_binding_and_nonzero_independent_pins() {
        for key in [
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
                LogoPinGuard::new(key, DOMAIN, [1; 32], [2; 32], Policy::STRICT).err(),
                Some(Denial::InvalidBinding)
            );
        }
        for domain in [
            "localhost",
            "127.1",
            "0x7f.1",
            "x..org",
            "x.local",
            "a\u{115f}.org",
            "a.org\u{c}",
        ] {
            assert_eq!(
                LogoPinGuard::new(KEY, domain, [1; 32], [2; 32], Policy::STRICT).err(),
                Some(Denial::InvalidBinding)
            );
        }
        for (logo, leaf) in [([0; 32], [1; 32]), ([1; 32], [0; 32])] {
            assert_eq!(
                LogoPinGuard::new(KEY, DOMAIN, logo, leaf, Policy::STRICT).err(),
                Some(Denial::InvalidPolicy)
            );
        }
        for max_svg_bytes in [0, MAX_SVG_BYTES + 1, usize::MAX] {
            assert_eq!(
                LogoPinGuard::new(KEY, DOMAIN, [1; 32], [2; 32], Policy { max_svg_bytes }).err(),
                Some(Denial::InvalidPolicy)
            );
        }
    }

    #[test]
    fn binding_precedes_both_new_and_existing_stops() {
        for binding in [
            Binding {
                tenant_id: 4,
                ..KEY
            },
            Binding {
                domain_id: 10,
                ..KEY
            },
            Binding {
                generation: Generation(0),
                ..KEY
            },
            Binding {
                generation: Generation(3),
                ..KEY
            },
        ] {
            let mut g = guard([1; 32]);
            let wrong = Live {
                binding,
                revoked: true,
                policy: None,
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
    fn terminal_evidence_wins_at_discovery_during_fetch_and_at_use() {
        for (disabled, revoked, reason) in [
            (true, false, Denial::Disabled),
            (false, true, Denial::Revoked),
            (true, true, Denial::Revoked),
        ] {
            let stop = Live {
                disabled,
                revoked,
                policy: None,
                ..LIVE
            };
            let mut g = guard([1; 32]);
            assert_eq!(
                g.plan_with(stop, -1, MESSAGE, |_| unreachable!(), |_| unreachable!())
                    .err(),
                Some(reason)
            );
            assert_eq!(
                g.plan_with(
                    LIVE,
                    i64::MAX,
                    MESSAGE,
                    |_| unreachable!(),
                    |_| unreachable!()
                )
                .err(),
                Some(reason)
            );
            let mut g = guard([1; 32]);
            assert_eq!(ready(&mut g).observe(stop), Err(reason));
            assert_eq!(g.observe(LIVE), Err(reason));
            let mut g = guard([1; 32]);
            let plan = ready(&mut g);
            let empty = response(&plan.logo(), b"");
            assert_eq!(
                plan.verify_with(
                    stop,
                    -1,
                    empty,
                    empty,
                    |_| unreachable!(),
                    |_| unreachable!()
                ),
                Err(reason)
            );
            assert_eq!(g.observe(LIVE), Err(reason));
        }
    }

    #[test]
    fn invalid_evidence_cannot_change_the_clock_or_restrictions() {
        let ceiling = Policy { max_svg_bytes: 512 };
        let mut g = LogoPinGuard::new(KEY, DOMAIN, [1; 32], [2; 32], ceiling).unwrap();
        let live = Live {
            policy: Some(ceiling),
            ..LIVE
        };
        let tight = Live {
            policy: Some(Policy { max_svg_bytes: 1 }),
            ..live
        };
        for policy in [
            None,
            LIVE.policy,
            Some(Policy { max_svg_bytes: 0 }),
            Some(Policy {
                max_svg_bytes: usize::MAX,
            }),
        ] {
            assert_eq!(
                g.plan_with(
                    Live { policy, ..live },
                    NOW,
                    MESSAGE,
                    |_| unreachable!(),
                    allow
                )
                .err(),
                Some(Denial::InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX, i64::MAX - 1] {
            assert_eq!(
                g.plan_with(tight, now, MESSAGE, |_| unreachable!(), |_| unreachable!())
                    .err(),
                Some(Denial::InvalidClock)
            );
        }
        assert_eq!(
            g.plan_with(
                tight,
                NOW,
                MESSAGE,
                |_| unreachable!(),
                |_| Err(Denial::Forbidden)
            )
            .err(),
            Some(Denial::Forbidden)
        );
        assert_eq!(
            g.plan_with(
                tight,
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
        assert_eq!(
            g.plan_with(live, 0, MESSAGE, |_| &[IP], allow)
                .unwrap()
                .logo()
                .max_bytes,
            512
        );
        let plan = g.plan_with(live, 1, MESSAGE, |_| &[IP], allow).unwrap();
        let empty = response(plan.vmc(), b"");
        assert_eq!(
            plan.verify_with(LIVE, NOW, empty, empty, |_| unreachable!(), allow),
            Err(Denial::InvalidPolicy)
        );
        let plan = g.plan_with(live, 2, MESSAGE, |_| &[IP], allow).unwrap();
        let logo = response(&plan.logo(), SVG.as_bytes());
        assert_eq!(
            plan.verify_with(tight, 3, logo, logo, |_| unreachable!(), allow),
            Err(Denial::TooLarge)
        );
        assert_eq!(
            g.plan_with(live, 2, MESSAGE, |_| unreachable!(), allow)
                .err(),
            Some(Denial::ClockRegression)
        );
        assert_eq!(
            g.plan_with(live, 3, MESSAGE, |_| &[IP], allow)
                .unwrap()
                .logo()
                .max_bytes,
            1
        );
    }

    #[test]
    fn exact_record_and_enforced_dmarc_before_dns() {
        let mut g = guard([1; 32]);
        for dmarc in [
            Dmarc::Unconfirmed,
            Dmarc::Pass {
                policy: "none",
                pct: 100,
            },
            Dmarc::Pass {
                policy: "quarantine",
                pct: 99,
            },
            Dmarc::Pass {
                policy: "reject",
                pct: 0,
            },
            Dmarc::Pass {
                policy: "reject",
                pct: 101,
            },
        ] {
            assert!(g
                .plan_with(
                    LIVE,
                    NOW,
                    Indicator { dmarc, ..MESSAGE },
                    |_| unreachable!(),
                    allow
                )
                .is_err());
        }
        let dmarc = Dmarc::Pass {
            policy: "quarantine",
            pct: 100,
        };
        assert!(g
            .plan_with(LIVE, NOW, Indicator { dmarc, ..MESSAGE }, |_| &[IP], allow)
            .is_ok());
        let mut denied = |records: &[&str]| {
            g.plan_with(
                LIVE,
                NOW,
                Indicator { records, ..MESSAGE },
                |_| unreachable!(),
                allow,
            )
            .is_err()
        };
        assert!(denied(&[]));
        assert!(denied(&[RECORD, RECORD]));
        assert!(denied(&[&RECORD.replace("BIMI1", "BIMI10")]));
        assert!(denied(&[&format!(
            "{RECORD}l=https://img.example.org/logo.svg"
        )]));
        for host in ["img.example.org", "ca.example.org"] {
            let prefix = format!("https://{host}");
            for bad in [
                "http://example.org",
                "https://localhost",
                "https://metadata.google.internal",
                "https://metadata.example.org",
                "https://127.1",
                "https://0x7f000001",
                "https://0177.0.0.1",
                "https://[::ffff:1.1.1.1]",
                "https://@example.org",
                "https://example.org:444",
                "https://example.org/%2e",
                "https://example.org\u{c}",
            ] {
                assert!(denied(&[&RECORD.replace(&prefix, bad)]));
            }
        }
    }

    #[test]
    fn every_address_and_both_pinned_transports_must_match() {
        let mut g = guard([1; 32]);
        for bad in [
            "::1",
            "::ffff:1.1.1.1",
            "169.254.169.254",
            "168.63.129.16",
            "192.168.0.1",
            "fc00::1",
        ] {
            let mixed = [IP, bad.parse().unwrap()];
            for target in ["img.example.org", "ca.example.org"] {
                assert!(g
                    .plan_with(
                        LIVE,
                        NOW,
                        MESSAGE,
                        |host| if host == target { &mixed } else { &[IP] },
                        allow
                    )
                    .is_err());
            }
        }
        let (pem, pin) = fixture();
        let mut g = guard(pin);
        for wrong_logo in [false, true] {
            let plan = ready(&mut g);
            let mut logo = response(&plan.logo(), SVG.as_bytes());
            let mut vmc = response(plan.vmc(), pem.as_bytes());
            if wrong_logo {
                logo.peer = (IP, 80).into();
            } else {
                vmc.redirects = 1;
            }
            assert_eq!(
                plan.verify_with(LIVE, NOW, logo, vmc, |_| unreachable!(), allow),
                Err(Denial::Chain(chain::Denial::InvalidResponse))
            );
        }
    }

    #[test]
    fn leaf_exact_bytes_and_signed_digest_must_all_agree() {
        let (pem, pin) = fixture();
        let svg = SVG.as_bytes();
        let mut g = guard(pin);
        assert_eq!(
            verify(&mut g, svg, &pem, |evidence| {
                assert!(evidence.domain == DOMAIN && evidence.now == NOW);
                assert!(evidence.svg == svg && evidence.chain_pem == pem.as_bytes());
                Verdict::Verified {
                    signed_svg_sha256: digest(svg),
                }
            }),
            Ok(())
        );
        for signed_svg_sha256 in [[0; 32], [3; 32]] {
            assert_eq!(
                verify(&mut g, svg, &pem, |_| Verdict::Verified {
                    signed_svg_sha256
                }),
                Err(Denial::PinMismatch)
            );
        }
        let changed = SVG.replace("Brand", "Other");
        assert_eq!(
            verify(&mut g, changed.as_bytes(), &pem, |_| unreachable!()),
            Err(Denial::PinMismatch)
        );
        assert_eq!(
            verify(&mut guard([2; 32]), svg, &pem, |_| unreachable!()),
            Err(Denial::PinMismatch)
        );
        assert_eq!(
            verify(&mut g, svg, &pem, |_| Verdict::Untrusted),
            Err(Denial::UntrustedVmc)
        );
        assert_eq!(
            verify(&mut g, svg, &pem, |_| Verdict::LeafRevoked),
            Err(Denial::Revoked)
        );
        assert_eq!(g.observe(LIVE), Err(Denial::Revoked));
    }

    #[test]
    fn leaf_expiry_survives_a_bad_clock_and_missing_policy() {
        let (pem, pin) = fixture();
        let mut g = guard(pin);
        let plan = ready(&mut g);
        let logo = response(&plan.logo(), SVG.as_bytes());
        let vmc = response(plan.vmc(), pem.as_bytes());
        let expired = Denial::Chain(chain::Denial::Expired);
        assert_eq!(
            plan.verify_with(LIVE, NOW + 3600, logo, vmc, |_| unreachable!(), allow),
            Err(expired)
        );
        let unavailable = Live {
            policy: None,
            ..LIVE
        };
        assert_eq!(
            g.plan_with(
                unavailable,
                -1,
                MESSAGE,
                |_| unreachable!(),
                |_| unreachable!()
            )
            .err(),
            Some(expired)
        );
        assert_eq!(
            g.observe(Live {
                revoked: true,
                ..LIVE
            }),
            Err(Denial::Revoked)
        );
    }

    #[test]
    fn refresh_requires_authority_and_honors_the_inclusive_limit() {
        let (pem, pin) = fixture();
        let mut g = guard(pin);
        let limit = Live {
            policy: Some(Policy {
                max_svg_bytes: SVG.len(),
            }),
            ..LIVE
        };
        let plan = g.plan_with(limit, NOW, MESSAGE, |_| &[IP], allow).unwrap();
        let logo = response(&plan.logo(), SVG.as_bytes());
        let vmc = response(plan.vmc(), pem.as_bytes());
        assert_eq!(
            plan.verify_with(
                LIVE,
                NOW + 1,
                logo,
                vmc,
                |_| unreachable!(),
                |_| Err(Denial::Forbidden)
            ),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            verify(&mut g, SVG.as_bytes(), &pem, |_| Verdict::Verified {
                signed_svg_sha256: digest(SVG.as_bytes())
            }),
            Ok(())
        );
        assert_eq!(
            verify(
                &mut g,
                format!("{SVG} ").as_bytes(),
                &pem,
                |_| unreachable!()
            ),
            Err(Denial::TooLarge)
        );
    }

    #[test]
    fn even_pinned_unsafe_svg_never_reaches_the_verifier() {
        let (pem, pin) = fixture();
        let denied = |xml: &str| {
            let mut g = LogoPinGuard::new(KEY, DOMAIN, digest(xml.as_bytes()), pin, Policy::STRICT)
                .unwrap();
            assert_eq!(
                verify(&mut g, xml.as_bytes(), &pem, |_| unreachable!()),
                Err(Denial::InvalidSvg)
            );
        };
        for replacement in [
            "<script/>",
            "<foreignObject/>",
            "<image href='https://example.org/x'/>",
            "<circle r='2' onload='run()'/>",
            "<circle r='2' fill='url(https://example.org/x)'/>",
            "<circle r='2' cx='-0.0'/>",
            "<path d='M2-0.00'/>",
            "<![CDATA[<script/>]]>",
        ] {
            denied(&SVG.replace("</svg>", &format!("{replacement}</svg>")));
        }
        for c in [
            '\0',
            '\t',
            '\n',
            '\u{c}',
            '\u{85}',
            '\u{a0}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{fff9}',
            '\u{1d17a}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            denied(&SVG.replace("Brand", &format!("B{c}rand")));
        }
    }

    #[test]
    fn exact_security_catalog_and_separation_of_duties() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let canonical: BTreeSet<_> = table
            .lines()
            .filter_map(|row| row.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(name, _)| name.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(canonical, SECURITY_PERMISSIONS.iter().copied().collect());

        let classes = BTreeSet::from(["security".to_owned()]);
        let perms = BTreeSet::from(["mail.security".to_owned(), "users.read".to_owned()]);
        let check = |scope,
                     roles,
                     free,
                     classes: Option<&BTreeSet<String>>,
                     grants: &BTreeSet<String>,
                     global| {
            require_security(3, scope, roles, free, classes, grants, || global)
        };
        let ok = Some(&classes);
        assert_eq!(check(Some(3), 1, true, ok, &perms, false), Ok(()));
        assert_eq!(check(None, 2, true, ok, &perms, true), Ok(()));
        for result in [
            check(Some(4), 1, true, ok, &perms, true),
            check(Some(3), 2, true, ok, &perms, false),
            check(None, 1, true, ok, &perms, false),
            check(Some(3), 1, false, ok, &perms, true),
            check(Some(3), 1, true, None, &perms, true),
            check(
                Some(3),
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
            let mut grants = perms.clone();
            grants.insert(extra.to_owned());
            assert_eq!(
                check(Some(3), 1, true, ok, &grants, true),
                Err(Denial::Forbidden)
            );
        }
    }
}
