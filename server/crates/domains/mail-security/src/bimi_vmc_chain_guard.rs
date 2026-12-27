//! Per-leaf BIMI admission. Retain one guard per authenticated tenant and
//! VMC DER fingerprint across messages, selectors and policy changes. The
//! caller owns durable revocations across restarts, DNS, pinned HTTPS and
//! path verification. No network, logging or cache of successful decisions.
#![forbid(unsafe_code)]

use crate::{bimi_svg_policy_guard, bimi_vmc_policy as policy};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::net::IpAddr;

pub use crate::bimi_vmc_verify_guard::VmcEvidence;
pub use policy::{Dmarc, Response, Target, MAX_SVG_BYTES, MAX_VMC_BYTES};

pub const MAX_CHAIN_DEPTH: usize = 8;
type Fingerprint = CtOutput<Sha256>;

/// Trusted Unix seconds and any newly authenticated leaf revocation.
/// Deliver revocations even when the clock or message policy is invalid.
#[derive(Clone, Copy)]
pub struct Observation {
    pub now: i64,
    pub revoked_leaf_sha256: Option<[u8; 32]>,
}

/// Result from the trusted verifier for this exact leaf, domain and logo.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    Verified,
    Untrusted,
    LeafRevoked,
}

/// Fixed reasons only. Inputs, fingerprints and parser diagnostics stay private.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Revoked,
    Expired,
    InvalidTime,
    InvalidDomain,
    Discovery(policy::Denial),
    InvalidResponse,
    InvalidSvg,
    InvalidVmc,
    NotYetValid,
    ExpiredIssuer,
    UntrustedVmc,
}

#[derive(Clone, Copy)]
enum State {
    Active,
    Revoked,
    Expired,
}

pub struct VmcChainGuard {
    leaf: Fingerprint,
    state: State,
}

/// A single message. Keep both GETs direct and pinned as required by [Target].
pub struct Plan<'guard, 'a> {
    guard: &'guard mut VmcChainGuard,
    domain: &'a str,
    started_at: i64,
    fetch: policy::FetchPlan<'a>,
}

impl VmcChainGuard {
    /// Bind to SHA-256 of the complete leaf DER, independent of PEM formatting
    /// and the intermediates supplied with it. The binding grants no trust.
    pub fn new(leaf_sha256: [u8; 32]) -> Result<Self, Denial> {
        let leaf = Fingerprint::new(leaf_sha256.into());
        if leaf == Fingerprint::new([0; 32].into()) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            leaf,
            state: State::Active,
        })
    }

    fn observe(&mut self, observation: Observation) -> Result<i64, Denial> {
        match self.state {
            State::Revoked => return Err(Denial::Revoked),
            State::Expired => return Err(Denial::Expired),
            State::Active => {}
        }
        if let Some(revoked) = observation.revoked_leaf_sha256 {
            if self.leaf != Fingerprint::new(revoked.into()) {
                return Err(Denial::InvalidBinding);
            }
            self.state = State::Revoked;
            return Err(Denial::Revoked);
        }
        if observation.now < 0 {
            return Err(Denial::InvalidTime);
        }
        Ok(observation.now)
    }

    /// Supply fresh aligned DMARC evidence and all BIMI TXT records at the
    /// authenticated selector for this From domain. Apply DMARC's default
    /// pct upstream. Both quarantine and reject require full enforcement.
    /// Resolve absolute names with all answers as specified by [policy::plan].
    pub fn plan<'guard, 'a, 'dns>(
        &'guard mut self,
        observation: Observation,
        dmarc: Dmarc<'_>,
        domain: &'a str,
        records: &[&'a str],
        resolve: impl FnMut(&str) -> &'dns [IpAddr],
    ) -> Result<Plan<'guard, 'a>, Denial> {
        let started_at = self.observe(observation)?;
        if !valid_domain(domain) {
            return Err(Denial::InvalidDomain);
        }
        check_urls(records).map_err(Denial::Discovery)?;
        // Shared policy checks DMARC, exact tag grammar, both raw authorities
        // and paths, then rejects any non-public answer before pinning.
        let fetch = policy::plan(dmarc, records, resolve).map_err(Denial::Discovery)?;
        Ok(Plan {
            guard: self,
            domain,
            started_at,
            fetch,
        })
    }

    fn check_chain(&mut self, pem: &[u8], now: i64) -> Result<(), Denial> {
        let text = std::str::from_utf8(pem).map_err(|_| Denial::InvalidVmc)?;
        // Count every block before decoding. The shared decoder also accepts
        // DER certificates under unrelated labels.
        let depth = text.matches("-----BEGIN ").count();
        if !(1..=MAX_CHAIN_DEPTH).contains(&depth)
            || !text.starts_with("-----BEGIN CERTIFICATE-----")
        {
            return Err(Denial::InvalidVmc);
        }
        let chain = setjoin_certificates::parse_chain(pem).map_err(|_| Denial::InvalidVmc)?;
        // Reject skipped input, unrelated PEM labels and noncanonical blocks.
        if chain.len() != depth
            || !text
                .lines()
                .eq(chain.iter().flat_map(|cert| cert.pem.lines()))
        {
            return Err(Denial::InvalidVmc);
        }
        let der = setjoin_certificates::first_pem_bytes(pem).ok_or(Denial::InvalidVmc)?;
        if self.leaf != Fingerprint::new(Sha256::digest(der)) {
            return Err(Denial::InvalidBinding);
        }
        for (index, cert) in chain.iter().enumerate() {
            if cert.not_before < 0
                || cert.not_after <= cert.not_before
                || chain.iter().take(index).any(|prior| prior.pem == cert.pem)
            {
                return Err(Denial::InvalidVmc);
            }
            if now < cert.not_before {
                return Err(Denial::NotYetValid);
            }
            if now >= cert.not_after {
                // An alternate path may replace an issuer, never the bound leaf.
                if index != 0 {
                    return Err(Denial::ExpiredIssuer);
                }
                self.state = State::Expired;
                return Err(Denial::Expired);
            }
        }
        Ok(())
    }
}

impl<'a> Plan<'_, 'a> {
    pub fn logo(&self) -> &Target<'a> {
        self.fetch.logo()
    }

    pub fn vmc(&self) -> &Target<'a> {
        self.fetch.vmc()
    }

    /// Consume both complete responses. The independent verifier must check
    /// signatures, path to an approved VMC anchor, purpose, current revocation
    /// status, domain and exact SVG binding. Any uncertainty is Untrusted.
    /// Only the returned bytes are eligible, for this message alone.
    pub fn verify<'logo>(
        self,
        observation: Observation,
        logo: Response<'logo>,
        vmc: Response<'_>,
        verify_vmc: impl FnOnce(VmcEvidence<'_>) -> Verdict,
    ) -> Result<&'logo [u8], Denial> {
        let now = self.guard.observe(observation)?;
        if now < self.started_at {
            return Err(Denial::InvalidTime);
        }
        check_response(self.vmc(), vmc)?;
        self.guard.check_chain(vmc.body, now)?;
        check_response(self.logo(), logo)?;
        check_svg(logo.body)?;
        match verify_vmc(VmcEvidence {
            domain: self.domain,
            now,
            chain_pem: vmc.body,
            svg: logo.body,
        }) {
            Verdict::Verified => Ok(logo.body),
            Verdict::Untrusted => Err(Denial::UntrustedVmc),
            Verdict::LeafRevoked => {
                self.guard.state = State::Revoked;
                Err(Denial::Revoked)
            }
        }
    }
}

fn valid_domain(name: &str) -> bool {
    // Leave room for at least a one-byte selector and the BIMI label.
    name.len() <= 253 - "s._bimi.".len()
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
        && matches!(url::Host::parse(name), Ok(url::Host::Domain(host)) if host.eq_ignore_ascii_case(name))
}

// Check serialization before either DNS lookup. Do not silently normalize
// case, explicit default ports, dot segments, escapes or empty userinfo.
fn check_urls(records: &[&str]) -> Result<(), policy::Denial> {
    let [record] = records else {
        return Err(policy::Denial::InvalidRecord);
    };
    if record.len() > policy::MAX_RECORD_BYTES
        || !record.bytes().all(|b| (b' '..=b'~').contains(&b))
    {
        return Err(policy::Denial::InvalidRecord);
    }
    for tag in record.split(';') {
        let Some(("l" | "a", raw)) = tag.trim().split_once('=') else {
            continue;
        };
        if raw.len() > policy::MAX_URL_BYTES {
            return Err(policy::Denial::InvalidUrl);
        }
        let url = url::Url::parse(raw).map_err(|_| policy::Denial::InvalidUrl)?;
        if url.as_str() != raw
            || url.scheme() != "https"
            || !matches!(url.host(), Some(url::Host::Domain(_)))
            || !url.username().is_empty()
            || url.password().is_some()
            || url.port().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(policy::Denial::InvalidUrl);
        }
    }
    Ok(())
}

fn check_response(target: &Target<'_>, response: Response<'_>) -> Result<(), Denial> {
    if response.status != 200
        || response.redirects != 0
        || response.peer != target.connect_to
        || response.url != target.url
        || !(1..=target.max_bytes).contains(&response.body.len())
    {
        return Err(Denial::InvalidResponse);
    }
    Ok(())
}

fn check_svg(svg: &[u8]) -> Result<(), Denial> {
    // The bounded Tiny PS allowlist excludes scripting, foreign content,
    // styles, events and all references, even local fragment links.
    bimi_svg_policy_guard::validate_svg(svg).map_err(|_| Denial::InvalidSvg)?;
    let xml = std::str::from_utf8(svg).map_err(|_| Denial::InvalidSvg)?;
    if xml.chars().any(|c| {
        matches!(
            c,
            '\u{00ad}' | '\u{034f}' | '\u{115f}' | '\u{1160}' | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200d}' | '\u{2060}'..='\u{2065}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{ffa0}' | '\u{e0000}'..='\u{e0fff}'
        )
    }) {
        return Err(Denial::InvalidSvg);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_certificates::self_signed::{generate, CertificateParams};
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
    const START: i64 = 1_700_000_000;
    const END: i64 = 1_710_000_000;

    fn at(now: i64) -> Observation {
        Observation {
            now,
            revoked_leaf_sha256: None,
        }
    }

    fn certificate(start: i64, end: i64) -> (String, [u8; 32]) {
        let mut params = CertificateParams::new(start, end);
        params.dns_names = &[DOMAIN];
        let cert = generate(&params).unwrap();
        (
            cert.certificate_pem,
            Sha256::digest(cert.certificate_der).into(),
        )
    }

    fn ready(guard: &mut VmcChainGuard) -> Plan<'_, 'static> {
        guard
            .plan(at(0), PASS, DOMAIN, &[RECORD], |_| &[IP])
            .unwrap()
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

    fn check(guard: &mut VmcChainGuard, now: i64, pem: &str) -> Result<(), Denial> {
        ready(guard)
            .verify(
                at(now),
                response(LOGO, SVG.as_bytes()),
                response(VMC, pem.as_bytes()),
                |_| Verdict::Verified,
            )
            .map(|_| ())
    }

    #[test]
    fn only_full_enforcement_can_resolve_either_host() {
        let mut guard = VmcChainGuard::new([1; 32]).unwrap();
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
                pct: 99,
            },
            Dmarc::Pass {
                policy: "reject",
                pct: 101,
            },
            Dmarc::Pass {
                policy: "reject ",
                pct: 100,
            },
        ] {
            assert_eq!(
                guard
                    .plan(at(0), dmarc, DOMAIN, &[RECORD], |_| unreachable!())
                    .err(),
                Some(Denial::Discovery(policy::Denial::DmarcRequired))
            );
        }
        for domain in ["0x7f.1", "a..org", "a.org\n", "xn--a.org", "a\u{115f}.org"] {
            assert_eq!(
                guard
                    .plan(at(0), PASS, domain, &[RECORD], |_| unreachable!())
                    .err(),
                Some(Denial::InvalidDomain)
            );
        }
        assert_eq!(
            guard
                .plan(at(-1), PASS, DOMAIN, &[RECORD], |_| unreachable!())
                .err(),
            Some(Denial::InvalidTime)
        );
        let quarantine = Dmarc::Pass {
            policy: "quarantine",
            pct: 100,
        };
        let plan = guard
            .plan(at(0), quarantine, DOMAIN, &[RECORD], |_| &[IP])
            .unwrap();
        assert_eq!(plan.logo().max_bytes, MAX_SVG_BYTES);
        assert_eq!(plan.vmc().max_bytes, MAX_VMC_BYTES);
    }

    #[test]
    fn ambiguous_records_and_noncanonical_urls_fail_before_resolution() {
        let mut guard = VmcChainGuard::new([1; 32]).unwrap();
        let mut denied = |records: &[&str]| {
            guard
                .plan(at(0), PASS, DOMAIN, records, |_| unreachable!())
                .is_err()
        };
        assert!(denied(&[]));
        assert!(denied(&[RECORD, RECORD]));
        for extra in [
            "v=BIMI1",
            "l=https://example.org/x",
            "a=https://example.org/y",
            "x=1",
            ";",
        ] {
            assert!(denied(&[&format!("{RECORD}{extra}")]));
        }
        assert!(denied(&[&format!("v=BIMI1;l={LOGO}")]));
        assert!(denied(&[&" ".repeat(policy::MAX_RECORD_BYTES + 1)]));
        for invalid in [
            "http://example.org/x",
            "HTTPS://example.org/x",
            "https://EXAMPLE.org/x",
            "https://example.org:443/x",
            "https://example.org:444/x",
            "https://@example.org/x",
            "https://user@example.org/x",
            "https://example.org/x#fragment",
            "https://example.org/x?jump",
            "https://example.org/../x",
            "https://example.org/%2fx",
            "https://localhost/x",
            "https://127.0.0.1/x",
            "https://0x7f.1/x",
            "https://[::1]/x",
            "https://xn--a.org/x",
            "https://example.org/\u{fe0f}",
        ] {
            for field in [LOGO, VMC] {
                assert!(denied(&[&RECORD.replace(field, invalid)]));
            }
        }
    }

    #[test]
    fn mixed_dns_redirects_and_substituted_responses_are_denied() {
        let (pem, id) = certificate(START, END);
        let mut guard = VmcChainGuard::new(id).unwrap();
        let mixed = [IP, IpAddr::V4(Ipv4Addr::LOCALHOST)];
        assert_eq!(
            guard
                .plan(at(0), PASS, DOMAIN, &[RECORD], |host| {
                    if host == "ca.example.org" {
                        &mixed
                    } else {
                        &[IP]
                    }
                })
                .err(),
            Some(Denial::Discovery(policy::Denial::UnsafeDns))
        );
        let logo = response(LOGO, SVG.as_bytes());
        let vmc = response(VMC, pem.as_bytes());
        for (first, second) in [
            (
                Response {
                    redirects: 1,
                    ..logo
                },
                vmc,
            ),
            (
                logo,
                Response {
                    redirects: 1,
                    ..vmc
                },
            ),
            (logo, Response { status: 302, ..vmc }),
            (
                Response {
                    peer: (IP, 80).into(),
                    ..logo
                },
                vmc,
            ),
            (logo, Response { url: LOGO, ..vmc }),
            (logo, response(VMC, &vec![0; MAX_VMC_BYTES + 1])),
            (response(LOGO, &vec![0; MAX_SVG_BYTES + 1]), vmc),
        ] {
            assert_eq!(
                ready(&mut guard).verify(at(START), first, second, |_| unreachable!()),
                Err(Denial::InvalidResponse)
            );
        }
    }

    #[test]
    fn exact_bytes_and_fresh_positive_trust_are_required() {
        let (pem, id) = certificate(START, END);
        let mut guard = VmcChainGuard::new(id).unwrap();
        let mut svg = SVG.to_owned();
        svg.push_str(&" ".repeat(MAX_SVG_BYTES - svg.len()));
        let logo = response(LOGO, svg.as_bytes());
        let vmc = response(VMC, pem.as_bytes());
        for now in [START, END - 1] {
            let result = ready(&mut guard).verify(at(now), logo, vmc, |e| {
                assert!(e.domain == DOMAIN && e.now == now);
                assert!(e.svg == svg.as_bytes() && e.chain_pem == pem.as_bytes());
                Verdict::Verified
            });
            assert!(result == Ok(svg.as_bytes()));
        }
        assert_eq!(
            ready(&mut guard).verify(at(START), logo, vmc, |_| Verdict::Untrusted),
            Err(Denial::UntrustedVmc)
        );
        let plan = guard
            .plan(at(START), PASS, DOMAIN, &[RECORD], |_| &[IP])
            .unwrap();
        assert_eq!(
            plan.verify(at(START - 1), logo, vmc, |_| unreachable!()),
            Err(Denial::InvalidTime)
        );
    }

    #[test]
    fn malformed_or_unbound_chain_cannot_expire_the_leaf() {
        let (pem, id) = certificate(START, END);
        let (other, _) = certificate(START, END - 1);
        let mut guard = VmcChainGuard::new(id).unwrap();
        for bad in [
            "not a certificate".to_owned(),
            format!("{pem}junk"),
            pem.replace("CERTIFICATE", "OTHER"),
            pem.repeat(2),
            pem.repeat(MAX_CHAIN_DEPTH + 1),
        ] {
            assert_eq!(check(&mut guard, START, &bad), Err(Denial::InvalidVmc));
        }
        assert_eq!(check(&mut guard, END, &other), Err(Denial::InvalidBinding));
        assert_eq!(
            check(&mut guard, END - 1, &format!("{pem}{other}")),
            Err(Denial::ExpiredIssuer)
        );
        assert_eq!(check(&mut guard, START - 1, &pem), Err(Denial::NotYetValid));
        assert_eq!(check(&mut guard, START, &pem), Ok(()));
        assert_eq!(check(&mut guard, END, &pem), Err(Denial::Expired));
        let revoked = Observation {
            now: -1,
            revoked_leaf_sha256: Some(id),
        };
        for obs in [revoked, at(START)] {
            assert_eq!(
                guard
                    .plan(obs, PASS, DOMAIN, &[RECORD], |_| unreachable!())
                    .err(),
                Some(Denial::Expired)
            );
        }
    }

    #[test]
    fn matching_revocation_precedes_clock_policy_and_transport_and_never_clears() {
        assert_eq!(
            VmcChainGuard::new([0; 32]).err(),
            Some(Denial::InvalidBinding)
        );
        let (pem, id) = certificate(START, END);
        let revoked = Observation {
            now: -1,
            revoked_leaf_sha256: Some(id),
        };
        let foreign = Observation {
            now: START,
            revoked_leaf_sha256: Some([1; 32]),
        };
        for stage in 0..3 {
            let mut guard = VmcChainGuard::new(id).unwrap();
            assert_eq!(
                guard
                    .plan(foreign, PASS, DOMAIN, &[RECORD], |_| unreachable!())
                    .err(),
                Some(Denial::InvalidBinding)
            );
            match stage {
                0 => assert_eq!(
                    guard
                        .plan(revoked, Dmarc::Unconfirmed, "", &[], |_| unreachable!())
                        .err(),
                    Some(Denial::Revoked)
                ),
                1 => assert_eq!(
                    ready(&mut guard).verify(
                        revoked,
                        response(LOGO, &[]),
                        response(VMC, &[]),
                        |_| unreachable!()
                    ),
                    Err(Denial::Revoked)
                ),
                _ => assert_eq!(
                    ready(&mut guard).verify(
                        at(START),
                        response(LOGO, SVG.as_bytes()),
                        response(VMC, pem.as_bytes()),
                        |_| Verdict::LeafRevoked
                    ),
                    Err(Denial::Revoked)
                ),
            }
            for obs in [at(-1), foreign, at(START), at(i64::MAX)] {
                assert_eq!(
                    guard
                        .plan(obs, PASS, DOMAIN, &[RECORD], |_| unreachable!())
                        .err(),
                    Some(Denial::Revoked)
                );
            }
        }
    }

    #[test]
    fn tiny_ps_rejects_active_content_and_hidden_brand_characters() {
        let (pem, id) = certificate(START, END);
        let mut guard = VmcChainGuard::new(id).unwrap();
        for extra in [
            "<script/>",
            "<foreignObject/>",
            "<g href='https://example.org/content'/>",
            "<image xlink:href='data:image/png;base64,AA=='/>",
            "<g fill='url(data:image/svg+xml,foo)'/>",
            "<g onload='run()'/>",
            "<g OnClick='run()'/>",
            "<style/>",
        ] {
            let xml = SVG.replace("</svg>", &format!("{extra}</svg>"));
            let error = ready(&mut guard)
                .verify(
                    at(START),
                    response(LOGO, xml.as_bytes()),
                    response(VMC, pem.as_bytes()),
                    |_| unreachable!(),
                )
                .unwrap_err();
            assert_eq!(format!("{error:?}"), "InvalidSvg");
        }
        for mark in [
            '\u{0000}',
            '\u{0085}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            let xml = SVG.replace("Brand", &format!("<![CDATA[Br{mark}and]]>"));
            assert_eq!(check_svg(xml.as_bytes()), Err(Denial::InvalidSvg));
        }
        assert_eq!(
            check_svg(SVG.replace("tiny-ps", "tiny").as_bytes()),
            Err(Denial::InvalidSvg)
        );
    }
}
