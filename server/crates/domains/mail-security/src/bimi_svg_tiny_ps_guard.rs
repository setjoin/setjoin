//! Additional Tiny PS limits and issuer pinning for the BIMI chain verifier.
//! Retain one guard per authenticated tenant, aligned From domain and VMC leaf.
//! Serialize discovery and verification, deliver revocations even on abandoned
//! attempts, and persist revocations and clock floors across restarts upstream.
//! This mail-pipeline check does no I/O and grants no user or admin authority.
#![forbid(unsafe_code)]

use crate::{bimi_vmc_chain_guard as chain, bimi_vmc_policy as discovery};
use sha2::{digest::CtOutput, Sha256};
use std::net::IpAddr;
use url::Host;

pub use crate::bimi_svg_policy_guard::{MAX_SVG_BYTES, MAX_XML_DEPTH};
pub use chain::{Dmarc, Response, Target, VmcEvidence};

type Pin = CtOutput<Sha256>;

/// Authenticated tenant and sender, and SHA-256 of the complete leaf DER.
/// Revocation is independent of issuer rotation, URLs and message policy.
#[derive(Clone, Copy)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    pub domain: &'a str,
    pub leaf_sha256: [u8; 32],
}

/// Trusted local configuration. Both limits are inclusive. The root counts
/// as one element, and self-closing elements count at their full depth.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub max_svg_bytes: usize,
    pub max_depth: usize,
    pub vmc_url: &'a str,
    pub issuer_spki_sha256: [u8; 32],
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding<'a>,
    pub revoked: bool,
    pub now: i64,
    pub policy: Policy<'a>,
}

/// From the independent verifier for this exact VMC, domain and SVG.
/// Use the SHA-256 of the immediate issuer's complete DER SubjectPublicKeyInfo
/// from the verified path. A TLS endpoint key cannot attest the VMC issuer.
pub enum Verdict {
    Verified { issuer_spki_sha256: [u8; 32] },
    Untrusted,
    LeafRevoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Revoked,
    InvalidPolicy,
    InvalidClock,
    ClockRegression,
    WrongEndpoint,
    TooLarge,
    TooDeep,
    InvalidSvg,
    ResourceLimit,
    Chain(chain::Denial),
}

pub struct TinyPsGuard {
    state: State,
    chain: chain::VmcChainGuard,
}

struct State {
    tenant_id: i64,
    domain: String,
    leaf: Pin,
    revoked: bool,
    last_now: i64,
}

pub struct Plan<'guard, 'a> {
    state: &'guard mut State,
    inner: chain::Plan<'guard, 'a>,
    planned: Policy<'a>,
}

impl TinyPsGuard {
    pub fn new(binding: Binding<'_>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.domain.len() > 253 - "s._bimi.".len()
            || !valid_domain(binding.domain)
        {
            return Err(Denial::InvalidBinding);
        }
        let chain =
            chain::VmcChainGuard::new(binding.leaf_sha256).map_err(|_| Denial::InvalidBinding)?;
        let mut domain = String::new();
        domain
            .try_reserve_exact(binding.domain.len())
            .map_err(|_| Denial::ResourceLimit)?;
        domain.push_str(binding.domain);
        Ok(Self {
            state: State {
                tenant_id: binding.tenant_id,
                domain,
                leaf: Pin::new(binding.leaf_sha256.into()),
                revoked: false,
                last_now: 0,
            },
            chain,
        })
    }

    /// Deliver authenticated leaf status even without a message or clock.
    pub fn observe(&mut self, binding: Binding<'_>, revoked: bool) -> Result<(), Denial> {
        self.state.observe(binding, revoked)
    }

    /// Supply the complete records for the authenticated selector and fresh
    /// DMARC evidence. Resolve all addresses as required by [discovery::plan].
    pub fn plan<'guard, 'a, 'dns>(
        &'guard mut self,
        live: Live<'a>,
        dmarc: Dmarc<'_>,
        records: &[&'a str],
        resolve: impl FnMut(&str) -> &'dns [IpAddr],
    ) -> Result<Plan<'guard, 'a>, Denial> {
        let observation = self.state.check(live)?;
        // Check the raw a= before any lookup. The common planner enforces
        // unique tags, canonical URLs and public addresses for both GETs.
        let [record] = records else {
            return Err(Denial::WrongEndpoint);
        };
        if record.len() > discovery::MAX_RECORD_BYTES
            || !record
                .split(';')
                .any(|tag| tag.trim().strip_prefix("a=") == Some(live.policy.vmc_url))
        {
            return Err(Denial::WrongEndpoint);
        }
        let inner = self
            .chain
            .plan(observation, dmarc, live.binding.domain, records, resolve)
            .map_err(Denial::Chain)?;
        Ok(Plan {
            state: &mut self.state,
            inner,
            planned: live.policy,
        })
    }
}

impl State {
    fn observe(&mut self, binding: Binding<'_>, revoked: bool) -> Result<(), Denial> {
        if binding.tenant_id != self.tenant_id
            || !self.domain.eq_ignore_ascii_case(binding.domain)
            || self.leaf != Pin::new(binding.leaf_sha256.into())
        {
            return Err(Denial::InvalidBinding);
        }
        self.revoked |= revoked;
        if self.revoked {
            return Err(Denial::Revoked);
        }
        Ok(())
    }

    fn check(&mut self, live: Live<'_>) -> Result<chain::Observation, Denial> {
        self.observe(live.binding, live.revoked)?;
        let policy = live.policy;
        if !(1..=MAX_SVG_BYTES).contains(&policy.max_svg_bytes)
            || !(1..=MAX_XML_DEPTH).contains(&policy.max_depth)
            || Pin::new(policy.issuer_spki_sha256.into()) == Pin::new([0; 32].into())
            || !valid_endpoint(policy.vmc_url)
        {
            return Err(Denial::InvalidPolicy);
        }
        if !(0..i64::MAX).contains(&live.now) {
            return Err(Denial::InvalidClock);
        }
        if live.now < self.last_now {
            return Err(Denial::ClockRegression);
        }
        self.last_now = live.now;
        Ok(chain::Observation {
            now: live.now,
            revoked_leaf_sha256: None,
        })
    }
}

impl<'a> Plan<'_, 'a> {
    /// Pin both sockets, disable redirects and cap reads after decompression.
    pub fn logo(&self) -> Target<'a> {
        let target = self.inner.logo();
        Target {
            url: target.url,
            connect_to: target.connect_to,
            max_bytes: self.planned.max_svg_bytes,
        }
    }

    pub fn vmc(&self) -> &Target<'a> {
        self.inner.vmc()
    }

    /// Deliver a revocation during a fetch, including one that will be dropped.
    pub fn observe(&mut self, binding: Binding<'_>, revoked: bool) -> Result<(), Denial> {
        self.state.observe(binding, revoked)
    }

    /// Require both the planned and live policy for this one response. The
    /// verifier must check path, purpose, validity, revocation, sender domain
    /// and exact logo binding. Fail closed on missing or uncertain evidence.
    pub fn verify(
        self,
        live: Live<'_>,
        logo: Response<'_>,
        vmc: Response<'_>,
        verify_vmc: impl FnOnce(VmcEvidence<'_>) -> Verdict,
    ) -> Result<(), Denial> {
        let observation = self.state.check(live)?;
        let policy = live.policy;
        if self.inner.vmc().url != policy.vmc_url || vmc.url != policy.vmc_url {
            return Err(Denial::WrongEndpoint);
        }
        let issuer = Pin::new(policy.issuer_spki_sha256.into());
        if issuer != Pin::new(self.planned.issuer_spki_sha256.into()) {
            return Err(Denial::Chain(chain::Denial::UntrustedVmc));
        }
        if logo.body.len() > self.planned.max_svg_bytes || logo.body.len() > policy.max_svg_bytes {
            return Err(Denial::TooLarge);
        }
        // Both limits have passed range checks independently.
        let max_depth = self.planned.max_depth.min(policy.max_depth);
        let mut rejection = None;
        let result = self.inner.verify(observation, logo, vmc, |evidence| {
            // The chain guard calls us only after the static Tiny PS grammar,
            // response pins, leaf fingerprint and certificate windows pass.
            if let Err(reason) = check_limits(evidence.svg, max_depth) {
                rejection = Some(reason);
                return chain::Verdict::Untrusted;
            }
            match verify_vmc(evidence) {
                Verdict::Verified { issuer_spki_sha256 }
                    if Pin::new(issuer_spki_sha256.into()) == issuer =>
                {
                    chain::Verdict::Verified
                }
                Verdict::LeafRevoked => chain::Verdict::LeafRevoked,
                _ => chain::Verdict::Untrusted,
            }
        });
        match result {
            Ok(_) => Ok(()),
            Err(chain::Denial::Revoked) => self.state.observe(live.binding, true),
            Err(chain::Denial::InvalidSvg) => Err(Denial::InvalidSvg),
            Err(reason) => Err(rejection.unwrap_or(Denial::Chain(reason))),
        }
    }
}

fn valid_domain(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && !label.eq_ignore_ascii_case("localhost")
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && matches!(Host::parse(name), Ok(Host::Domain(parsed)) if parsed.eq_ignore_ascii_case(name))
}

// Match the chain guard's canonical, DNS-only HTTPS form. No literal IP
// (including legacy numeric IPv4), userinfo, ports, escapes or dot segments.
fn valid_endpoint(raw: &str) -> bool {
    if raw.len() > discovery::MAX_URL_BYTES {
        return false;
    }
    let Some((host, path)) = raw.strip_prefix("https://").and_then(|s| s.split_once('/')) else {
        return false;
    };
    let Some((_, tld)) = host.rsplit_once('.') else {
        return false;
    };
    valid_domain(host)
        && !host.bytes().any(|b| b.is_ascii_uppercase())
        && tld.len() >= 2
        && tld.bytes().all(|b| b.is_ascii_alphabetic())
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
        && !host
            .split('.')
            .any(|s| matches!(s, "metadata" | "instance-data"))
        && path.split('/').all(|s| {
            !matches!(s, "" | "." | "..")
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        })
}

// Only run on the shared parser's accepted grammar. No quoted '<' or '>'
// is legal there. Count actual elements, skipping complete inert sections.
fn check_limits(svg: &[u8], max_depth: usize) -> Result<(), Denial> {
    let mut xml = std::str::from_utf8(svg).map_err(|_| Denial::InvalidSvg)?;
    if xml.chars().any(|c| !c.is_ascii() && c.is_whitespace()) {
        return Err(Denial::InvalidSvg);
    }
    let mut depth = 0usize;
    while let Some((_, markup)) = xml.split_once('<') {
        // Strip the opener before looking for the closer. In particular
        // the hyphens in "<!-->" cannot also terminate the comment.
        if let Some(body) = markup.strip_prefix("!--") {
            (_, xml) = body.split_once("-->").ok_or(Denial::InvalidSvg)?;
            continue;
        }
        if let Some(body) = markup.strip_prefix("![CDATA[") {
            (_, xml) = body.split_once("]]>").ok_or(Denial::InvalidSvg)?;
            continue;
        }
        let (tag, tail) = markup.split_once('>').ok_or(Denial::InvalidSvg)?;
        xml = tail;
        if tag.starts_with('?') {
            continue;
        }
        if tag.starts_with('/') {
            depth = depth.checked_sub(1).ok_or(Denial::InvalidSvg)?;
            continue;
        }
        if depth >= max_depth {
            return Err(Denial::TooDeep);
        }
        if !tag.ends_with('/') {
            depth = depth.checked_add(1).ok_or(Denial::TooDeep)?;
        }
        // Decimal operands in paths may be adjacent, e.g. M2-0.00.
        if tag.split('-').skip(1).any(|s| {
            let number = s.split(|c: char| !c.is_ascii_digit() && c != '.').next();
            number.is_some_and(|n| n.contains('0') && n.bytes().all(|b| matches!(b, b'0' | b'.')))
        }) {
            return Err(Denial::InvalidSvg);
        }
    }
    if depth != 0 {
        return Err(Denial::InvalidSvg);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_certificates::self_signed::{generate, CertificateParams};
    use sha2::Digest as _;
    use std::net::Ipv4Addr;

    const DOMAIN: &str = "brand.example.org";
    const LOGO: &str = "https://logo.example.org/brand.svg";
    const VMC: &str = "https://ca.example.org/mark.pem";
    const RECORD: &str =
        "v=BIMI1; l=https://logo.example.org/brand.svg; a=https://ca.example.org/mark.pem;";
    const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    const PASS: Dmarc<'static> = Dmarc::Pass {
        policy: "reject",
        pct: 100,
    };
    const SVG: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 8 8"><title>Brand</title><circle r="2"/></svg>"#;
    const ISSUER: [u8; 32] = [3; 32];
    const LIVE: Live<'static> = Live {
        binding: Binding {
            tenant_id: 1,
            domain: DOMAIN,
            leaf_sha256: [1; 32],
        },
        revoked: false,
        now: 1_700_000_000,
        policy: Policy {
            max_svg_bytes: MAX_SVG_BYTES,
            max_depth: MAX_XML_DEPTH,
            vmc_url: VMC,
            issuer_spki_sha256: ISSUER,
        },
    };

    fn fixture() -> (TinyPsGuard, Live<'static>, String) {
        let mut params = CertificateParams::new(LIVE.now, LIVE.now + 3600);
        params.dns_names = &[DOMAIN];
        let cert = generate(&params).unwrap();
        let mut live = LIVE;
        live.binding.leaf_sha256 = Sha256::digest(cert.certificate_der).into();
        (
            TinyPsGuard::new(live.binding).unwrap(),
            live,
            cert.certificate_pem,
        )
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

    fn ready<'a>(guard: &'a mut TinyPsGuard, live: Live<'static>) -> Plan<'a, 'static> {
        guard.plan(live, PASS, &[RECORD], |_| &[IP]).unwrap()
    }

    fn verify(
        guard: &mut TinyPsGuard,
        live: Live<'static>,
        pem: &str,
        svg: &[u8],
    ) -> Result<(), Denial> {
        ready(guard, live).verify(
            live,
            response(LOGO, svg),
            response(VMC, pem.as_bytes()),
            |e| {
                assert!(e.domain == DOMAIN && e.svg == svg && e.chain_pem == pem.as_bytes());
                Verdict::Verified {
                    issuer_spki_sha256: ISSUER,
                }
            },
        )
    }

    #[test]
    fn rejects_invalid_bindings_and_checks_scope_even_after_revocation() {
        let binding = LIVE.binding;
        for domain in [
            "",
            "0x7f.1",
            "a..org",
            "xn--a.org",
            "x.org\n",
            "a\u{115f}.org",
            "x\u{fe00}.org",
        ] {
            assert_eq!(
                TinyPsGuard::new(Binding { domain, ..binding }).err(),
                Some(Denial::InvalidBinding)
            );
        }
        for invalid in [
            Binding {
                tenant_id: 0,
                ..binding
            },
            Binding {
                leaf_sha256: [0; 32],
                ..binding
            },
        ] {
            assert_eq!(
                TinyPsGuard::new(invalid).err(),
                Some(Denial::InvalidBinding)
            );
        }
        for other in [
            Binding {
                tenant_id: 2,
                ..binding
            },
            Binding {
                domain: "other.example.org",
                ..binding
            },
            Binding {
                leaf_sha256: [2; 32],
                ..binding
            },
        ] {
            let mut guard = TinyPsGuard::new(binding).unwrap();
            assert_eq!(guard.observe(other, true), Err(Denial::InvalidBinding));
            assert_eq!(guard.observe(binding, false), Ok(()));
            assert_eq!(guard.observe(binding, true), Err(Denial::Revoked));
            assert_eq!(guard.observe(other, false), Err(Denial::InvalidBinding));
            assert_eq!(guard.observe(binding, false), Err(Denial::Revoked));
        }
    }

    #[test]
    fn revocation_precedes_time_policy_discovery_and_response_checks() {
        let mut bad = LIVE;
        bad.revoked = true;
        bad.now = -1;
        bad.policy.max_depth = 0;
        let mut guard = TinyPsGuard::new(LIVE.binding).unwrap();
        assert_eq!(
            guard
                .plan(bad, Dmarc::Unconfirmed, &[], |_| unreachable!())
                .err(),
            Some(Denial::Revoked)
        );
        assert_eq!(
            guard.plan(LIVE, PASS, &[RECORD], |_| unreachable!()).err(),
            Some(Denial::Revoked)
        );

        let mut guard = TinyPsGuard::new(LIVE.binding).unwrap();
        let result = ready(&mut guard, LIVE).verify(
            bad,
            response(LOGO, b""),
            response(LOGO, b""),
            |_| unreachable!(),
        );
        assert_eq!(result, Err(Denial::Revoked));
        assert_eq!(guard.observe(LIVE.binding, false), Err(Denial::Revoked));

        let mut guard = TinyPsGuard::new(LIVE.binding).unwrap();
        assert_eq!(
            ready(&mut guard, LIVE).observe(LIVE.binding, true),
            Err(Denial::Revoked)
        );
        assert_eq!(guard.observe(LIVE.binding, false), Err(Denial::Revoked));
    }

    #[test]
    fn invalid_policy_or_clock_never_advances_time() {
        let mut guard = TinyPsGuard::new(LIVE.binding).unwrap();
        let p = LIVE.policy;
        for policy in [
            Policy {
                max_svg_bytes: 0,
                ..p
            },
            Policy {
                max_svg_bytes: MAX_SVG_BYTES + 1,
                ..p
            },
            Policy { max_depth: 0, ..p },
            Policy {
                max_depth: MAX_XML_DEPTH + 1,
                ..p
            },
            Policy {
                max_depth: usize::MAX,
                ..p
            },
            Policy {
                issuer_spki_sha256: [0; 32],
                ..p
            },
            Policy {
                vmc_url: "http://ca.example.org/mark.pem",
                ..p
            },
        ] {
            let live = Live {
                policy,
                now: i64::MAX - 1,
                ..LIVE
            };
            assert_eq!(
                guard.plan(live, PASS, &[RECORD], |_| unreachable!()).err(),
                Some(Denial::InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX] {
            assert_eq!(
                guard
                    .plan(Live { now, ..LIVE }, PASS, &[RECORD], |_| unreachable!())
                    .err(),
                Some(Denial::InvalidClock)
            );
        }
        ready(&mut guard, Live { now: 0, ..LIVE });
        let plan = ready(&mut guard, LIVE);
        let invalid = Live {
            now: LIVE.now + 1,
            policy: Policy { max_depth: 0, ..p },
            ..LIVE
        };
        assert_eq!(
            plan.verify(
                invalid,
                response(LOGO, b""),
                response(VMC, b""),
                |_| unreachable!()
            ),
            Err(Denial::InvalidPolicy)
        );
        ready(&mut guard, LIVE);
        let earlier = Live {
            now: LIVE.now - 1,
            ..LIVE
        };
        assert_eq!(
            guard
                .plan(earlier, PASS, &[RECORD], |_| unreachable!())
                .err(),
            Some(Denial::ClockRegression)
        );
    }

    #[test]
    fn rejects_unsafe_pins_before_dns_and_mixed_answers_before_fetch() {
        let mut guard = TinyPsGuard::new(LIVE.binding).unwrap();
        for vmc_url in [
            "http://ca.example.org/mark.pem",
            "https://@ca.example.org/x",
            "https://ca.example.org:444/x",
            "https://ca.example.org/../x",
            "https://ca.example.org/%2fx",
            "https://ca.example.org/x#f",
            "https://ca.example.org/x?y",
            "https://ca.example.org/\u{c}",
            "https://metadata.google.internal/x",
            "https://169.254.169.254/x",
            "https://127.1/x",
            "https://0x7f.1/x",
            "https://0177.0.0.1/x",
            "https://2130706433/x",
            "https://[::1]/x",
            "https://[::ffff:127.0.0.1]/x",
        ] {
            let policy = Policy {
                vmc_url,
                ..LIVE.policy
            };
            let record = RECORD.replace(VMC, vmc_url);
            assert_eq!(
                guard
                    .plan(
                        Live { policy, ..LIVE },
                        PASS,
                        &[&record],
                        |_| unreachable!()
                    )
                    .err(),
                Some(Denial::InvalidPolicy)
            );
        }
        let changed = RECORD.replace("mark.pem", "other.pem");
        assert_eq!(
            guard
                .plan(LIVE, PASS, &[&changed], |_| unreachable!())
                .err(),
            Some(Denial::WrongEndpoint)
        );
        for address in [
            "10.0.0.1",
            "169.254.169.254",
            "168.63.129.16",
            "fd00::1",
            "::ffff:127.0.0.1",
        ] {
            let mixed = [IP, address.parse().unwrap()];
            assert_eq!(
                guard
                    .plan(LIVE, PASS, &[RECORD], |host| if host == "ca.example.org" {
                        &mixed
                    } else {
                        &[IP]
                    })
                    .err(),
                Some(Denial::Chain(chain::Denial::Discovery(
                    discovery::Denial::UnsafeDns
                )))
            );
        }
    }

    #[test]
    fn verifies_exact_issuer_and_response_and_latches_verifier_revocation() {
        let (mut guard, live, pem) = fixture();
        let logo = response(LOGO, SVG.as_bytes());
        let vmc = response(VMC, pem.as_bytes());
        assert_eq!(verify(&mut guard, live, &pem, SVG.as_bytes()), Ok(()));
        for verdict in [
            Verdict::Untrusted,
            Verdict::Verified {
                issuer_spki_sha256: [0; 32],
            },
            Verdict::Verified {
                issuer_spki_sha256: [4; 32],
            },
        ] {
            assert_eq!(
                ready(&mut guard, live).verify(live, logo, vmc, |_| verdict),
                Err(Denial::Chain(chain::Denial::UntrustedVmc))
            );
        }
        assert_eq!(
            ready(&mut guard, live).verify(
                live,
                logo,
                Response { url: LOGO, ..vmc },
                |_| unreachable!()
            ),
            Err(Denial::WrongEndpoint)
        );
        assert_eq!(
            ready(&mut guard, live).verify(
                live,
                logo,
                Response {
                    redirects: 1,
                    ..vmc
                },
                |_| unreachable!()
            ),
            Err(Denial::Chain(chain::Denial::InvalidResponse))
        );
        assert_eq!(
            ready(&mut guard, live).verify(live, logo, vmc, |_| Verdict::LeafRevoked),
            Err(Denial::Revoked)
        );
        assert_eq!(guard.observe(live.binding, false), Err(Denial::Revoked));
    }

    #[test]
    fn in_flight_admission_requires_both_policies() {
        let (mut guard, live, pem) = fixture();
        let logo = response(LOGO, SVG.as_bytes());
        let vmc = response(VMC, pem.as_bytes());
        let mut changed = live;
        changed.policy.issuer_spki_sha256 = [9; 32];
        assert_eq!(
            ready(&mut guard, live).verify(changed, logo, vmc, |_| unreachable!()),
            Err(Denial::Chain(chain::Denial::UntrustedVmc))
        );
        changed = live;
        changed.policy.vmc_url = "https://ca.example.org/other.pem";
        assert_eq!(
            ready(&mut guard, live).verify(changed, logo, vmc, |_| unreachable!()),
            Err(Denial::WrongEndpoint)
        );
        let mut shallow = live;
        shallow.policy.max_depth = 1;
        let mut small = live;
        small.policy.max_svg_bytes = SVG.len() - 1;
        for (strict, reason) in [(shallow, Denial::TooDeep), (small, Denial::TooLarge)] {
            for (before, after) in [(live, strict), (strict, live)] {
                assert_eq!(
                    ready(&mut guard, before).verify(after, logo, vmc, |_| unreachable!()),
                    Err(reason)
                );
            }
        }
    }

    #[test]
    fn counts_bytes_and_actual_elements_including_empty_shapes() {
        let (mut guard, mut live, pem) = fixture();
        let svg = SVG
            .replace("Brand", "<![CDATA[<g>]]>")
            .replace("<circle", "<g><!--></g>--><circle")
            .replace("</svg>", "</g></svg>");
        live.policy.max_svg_bytes = svg.len();
        live.policy.max_depth = 3;
        assert_eq!(ready(&mut guard, live).logo().max_bytes, svg.len());
        assert_eq!(verify(&mut guard, live, &pem, svg.as_bytes()), Ok(()));
        let mut oversized = svg.as_bytes().to_vec();
        oversized.push(0xff);
        assert_eq!(
            verify(&mut guard, live, &pem, &oversized),
            Err(Denial::TooLarge)
        );
        live.policy.max_depth = 2;
        assert_eq!(
            verify(&mut guard, live, &pem, svg.as_bytes()),
            Err(Denial::TooDeep)
        );
        assert_eq!(verify(&mut guard, live, &pem, SVG.as_bytes()), Ok(()));
    }

    #[test]
    fn strict_profile_and_inert_static_graphics_only() {
        let (mut guard, live, pem) = fixture();
        let mut denied = |xml: &str| {
            let result = verify(&mut guard, live, &pem, xml.as_bytes());
            assert_eq!(format!("{result:?}"), "Err(InvalidSvg)");
        };
        for (original, changed) in [
            ("tiny-ps", "tiny"),
            ("tiny-ps", "Tiny-PS"),
            ("1.2", "1.1"),
            ("baseProfile", "baseprofile"),
            ("<svg ", "<svg onload='x' "),
            ("<circle ", "<circle a:onFocus='x' "),
            ("<circle ", "<circle opacity='-0.0' "),
            ("<circle ", "<circle style='fill:url(//example.org/x)' "),
            ("<circle ", "<circle fill='u&#114;l(//example.org/x)' "),
        ] {
            denied(&SVG.replace(original, changed));
        }
        for prefix in [
            "<!DOCTYPE svg>",
            "<!ENTITY x SYSTEM 'https://example.org/x'>",
            "<?xml-stylesheet href='x'?>",
        ] {
            denied(&format!("{prefix}{SVG}"));
        }
        for extra in [
            "<script/>",
            "<svg:script/>",
            "<foreignObject/>",
            "<image/>",
            "<style>@import url(x)</style>",
            "<animate/>",
            "<animateMotion/>",
            "<animateTransform/>",
            "<set/>",
            "<use href='#x'/>",
            "<path d='M2-0.00L1 2'/>",
            "<g>",
            "</svg>",
            "<g fill='url(x)'/>",
        ] {
            denied(&SVG.replace("</svg>", &format!("{extra}</svg>")));
        }
        for c in [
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
            denied(&SVG.replace("Brand", &format!("Brand{c}")));
        }
    }
}
