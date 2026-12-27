//! Single-message BIMI admission. The caller supplies authenticated mail
//! evidence, DNS and pinned HTTPS observations, and the VMC trust verifier.
//! No network, cache, logging or cross-message state lives here.
#![forbid(unsafe_code)]

use crate::{bimi_svg_policy_guard, bimi_vmc_policy as policy};
use std::net::IpAddr;

pub use policy::{Dmarc, Response, Target, MAX_SVG_BYTES, MAX_VMC_BYTES};

const MAX_HEADER_BYTES: usize = 998;
const MAX_NAME_BYTES: usize = 253;
const WSP: [char; 2] = [' ', '\t'];

/// One unfolded BIMI-Selector field body. Include all occurrences, even
/// unsigned ones. Only the receiving DKIM verifier can attest coverage.
#[derive(Clone, Copy)]
pub struct SelectorHeader<'a> {
    pub value: &'a str,
    pub signed_by_aligned_dkim: bool,
}

/// No names, record contents, URLs, certificate fields or parser errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    DmarcRequired,
    InvalidTime,
    InvalidDomain,
    InvalidSelector,
    InvalidRecord,
    InvalidUrl,
    UnsafeDns,
    InvalidResponse,
    InvalidSvg,
    InvalidVmc,
    NotYetValid,
    Expired,
    UntrustedVmc,
}

pub struct Plan<'a> {
    domain: &'a str,
    started_at: i64,
    fetch: policy::FetchPlan<'a>,
}

/// Supply the effective aligned From domain and fresh DMARC evidence for
/// this message. Times are trusted Unix seconds. Look up the absolute name
/// without search suffixes and return all BIMI TXT records, joining strings
/// only within each record. Resolve hosts as required by [policy::plan].
/// An absent selector selects `default`. Invalid or unsigned fields fail.
pub fn plan<'a, 'dns>(
    dmarc: Dmarc<'_>,
    now: i64,
    domain: &'a str,
    selectors: &[SelectorHeader<'_>],
    lookup: impl FnOnce(&str) -> &'a [&'a str],
    resolve: impl FnMut(&str) -> &'dns [IpAddr],
) -> Result<Plan<'a>, Denial> {
    match dmarc {
        Dmarc::Pass { policy, pct: 100 }
            if policy.eq_ignore_ascii_case("reject")
                || policy.eq_ignore_ascii_case("quarantine") => {}
        _ => return Err(Denial::DmarcRequired),
    }
    if now < 0 {
        return Err(Denial::InvalidTime);
    }
    if !dns_domain(domain) {
        return Err(Denial::InvalidDomain);
    }
    let selector = selector(selectors).ok_or(Denial::InvalidSelector)?;
    let size = selector
        .len()
        .checked_add("._bimi.".len())
        .and_then(|n| n.checked_add(domain.len()))
        .filter(|&n| n <= MAX_NAME_BYTES)
        .ok_or(Denial::InvalidSelector)?;
    let mut name = String::new();
    name.try_reserve_exact(size)
        .map_err(|_| Denial::InvalidSelector)?;
    name.push_str(selector);
    name.push_str("._bimi.");
    name.push_str(domain);
    name.make_ascii_lowercase();

    let records = lookup(&name);
    let [record] = records else {
        return Err(Denial::InvalidRecord);
    };
    check_hosts(record)?;
    // The common policy owns record grammar, raw URL restrictions, the
    // public-address check for every DNS answer, and socket pinning.
    let fetch = policy::plan(dmarc, records, resolve).map_err(|reason| match reason {
        policy::Denial::InvalidUrl => Denial::InvalidUrl,
        policy::Denial::UnsafeDns => Denial::UnsafeDns,
        _ => Denial::InvalidRecord,
    })?;
    Ok(Plan {
        domain,
        started_at: now,
        fetch,
    })
}

fn label(value: &str) -> bool {
    (1..=63).contains(&value.len())
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn dns_domain(value: &str) -> bool {
    value.len() <= MAX_NAME_BYTES
        && value.contains('.')
        && value
            .split('.')
            .all(|s| label(s) && !s.eq_ignore_ascii_case("localhost"))
        && canonical_host(value)
}

fn canonical_host(value: &str) -> bool {
    matches!(url::Host::parse(value), Ok(url::Host::Domain(host)) if host.eq_ignore_ascii_case(value))
}

fn selector<'a>(headers: &[SelectorHeader<'a>]) -> Option<&'a str> {
    let header = match headers {
        [] => return Some("default"),
        [one] if one.signed_by_aligned_dkim && one.value.len() <= MAX_HEADER_BYTES => one.value,
        _ => return None,
    };
    let header = header.trim_matches(WSP);
    let mut tags = header.strip_suffix(';').unwrap_or(header).split(';');
    if tags.next()?.trim_matches(WSP) != "v=BIMI1" {
        return None;
    }
    let value = tags.next()?.trim_matches(WSP).strip_prefix("s=")?;
    if tags.next().is_some() || !label(value) {
        return None;
    }
    // Only A-labels need IDNA validation here. A numeric selector is a
    // valid DNS label even when it would parse as a standalone IP host.
    if value
        .get(..4)
        .is_some_and(|s| s.eq_ignore_ascii_case("xn--"))
        && !canonical_host(value)
    {
        return None;
    }
    Some(value)
}

// Check both raw authorities with the URL library before the first address
// lookup. The shared planner's ASCII label checks alone allow bad A-labels.
fn check_hosts(record: &str) -> Result<(), Denial> {
    if record.len() > policy::MAX_RECORD_BYTES || !record.is_ascii() {
        return Err(Denial::InvalidRecord);
    }
    for tag in record.split(';') {
        let Some(("l" | "a", url)) = tag.trim().split_once('=') else {
            continue;
        };
        let (scheme, rest) = url.split_once("://").ok_or(Denial::InvalidUrl)?;
        let (authority, _) = rest.split_once('/').ok_or(Denial::InvalidUrl)?;
        let host = authority.strip_suffix(":443").unwrap_or(authority);
        if url.len() > policy::MAX_URL_BYTES
            || !scheme.eq_ignore_ascii_case("https")
            || !dns_domain(host)
        {
            return Err(Denial::InvalidUrl);
        }
    }
    Ok(())
}

/// The verifier must authenticate the first certificate in this PEM chain
/// for VMC use, including trust path, revocation, domain and exact logo
/// binding. Fail on any uncertainty. Never take this verdict from the sender.
pub struct VmcEvidence<'a> {
    pub domain: &'a str,
    pub now: i64,
    pub chain_pem: &'a [u8],
    pub svg: &'a [u8],
}

impl<'a> Plan<'a> {
    pub fn logo(&self) -> &Target<'a> {
        self.fetch.logo()
    }

    pub fn vmc(&self) -> &Target<'a> {
        self.fetch.vmc()
    }

    /// Consume this plan after both direct GETs. Use a fresh clock reading
    /// and return only the exact bytes authorized for this message.
    pub fn verify<'logo>(
        self,
        now: i64,
        logo: Response<'logo>,
        vmc: Response<'_>,
        verify_vmc: impl FnOnce(VmcEvidence<'_>) -> bool,
    ) -> Result<&'logo [u8], Denial> {
        if now < self.started_at {
            return Err(Denial::InvalidTime);
        }
        check_response(self.logo(), logo)?;
        check_response(self.vmc(), vmc)?;
        check_logo(logo.body)?;
        check_window(vmc.body, now)?;
        if !verify_vmc(VmcEvidence {
            domain: self.domain,
            now,
            chain_pem: vmc.body,
            svg: logo.body,
        }) {
            return Err(Denial::UntrustedVmc);
        }
        Ok(logo.body)
    }
}

fn check_logo(svg: &[u8]) -> Result<(), Denial> {
    // The Tiny PS parser counts real elements (including empty tags),
    // rejects all URI-bearing attributes and enforces the byte limit.
    bimi_svg_policy_guard::validate_svg(svg).map_err(|_| Denial::InvalidSvg)?;
    // In addition to its control and bidi checks, reject invisible marks
    // in brand text, including CDATA. Preserve the exact signed bytes.
    let text = std::str::from_utf8(svg).map_err(|_| Denial::InvalidSvg)?;
    if text.chars().any(|c| {
        matches!(
            c,
            '\u{00ad}' | '\u{034f}' | '\u{180e}' | '\u{200b}'..='\u{200d}'
                | '\u{2060}'..='\u{2065}' | '\u{e0000}'..='\u{e007f}'
        )
    }) {
        return Err(Denial::InvalidSvg);
    }
    Ok(())
}

fn check_response(target: &Target<'_>, response: Response<'_>) -> Result<(), Denial> {
    if response.status != 200
        || response.redirects != 0
        || response.peer != target.connect_to
        || !(1..=target.max_bytes).contains(&response.body.len())
        || response.url != target.url
    {
        return Err(Denial::InvalidResponse);
    }
    Ok(())
}

fn check_window(pem: &[u8], now: i64) -> Result<(), Denial> {
    let text = std::str::from_utf8(pem).map_err(|_| Denial::InvalidVmc)?;
    let chain = setjoin_certificates::parse_chain(pem).map_err(|_| Denial::InvalidVmc)?;
    // The shared PEM decoder tolerates unrelated labels and skipped text.
    // Require only canonical CERTIFICATE blocks, accepting LF or CRLF.
    if !text
        .lines()
        .eq(chain.iter().flat_map(|cert| cert.pem.lines()))
    {
        return Err(Denial::InvalidVmc);
    }
    let leaf = chain.first().ok_or(Denial::InvalidVmc)?;
    if leaf.not_before < 0 || leaf.not_after <= leaf.not_before {
        return Err(Denial::InvalidVmc);
    }
    if now < leaf.not_before {
        return Err(Denial::NotYetValid);
    }
    // No remaining lifetime at the expiry second.
    if now >= leaf.not_after {
        return Err(Denial::Expired);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_certificates::self_signed::{generate, CertificateParams};
    use std::net::Ipv4Addr;

    const PASS: Dmarc<'static> = Dmarc::Pass {
        policy: "reject",
        pct: 100,
    };
    const DOMAIN: &str = "brand.example.org";
    const RECORD: &str =
        "v=BIMI1; l=https://logo.example.org/logo.svg; a=https://ca.example.org:443/vmc.pem;";
    const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    const SVG: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 8 8"><title>Brand</title><circle r="2"/></svg>"#;
    const START: i64 = 1_700_000_000;
    const END: i64 = 1_710_000_000;

    fn signed(value: &str) -> SelectorHeader<'_> {
        SelectorHeader {
            value,
            signed_by_aligned_dkim: true,
        }
    }

    fn before_dns(
        dmarc: Dmarc<'_>,
        now: i64,
        domain: &str,
        headers: &[SelectorHeader<'_>],
    ) -> Option<Denial> {
        plan(
            dmarc,
            now,
            domain,
            headers,
            |_| unreachable!(),
            |_| unreachable!(),
        )
        .err()
    }

    fn ready() -> Plan<'static> {
        plan(
            PASS,
            0,
            DOMAIN,
            &[],
            |name| {
                assert_eq!(name, "default._bimi.brand.example.org");
                &[RECORD]
            },
            |_| &[IP],
        )
        .unwrap()
    }

    fn response<'a>(target: &Target<'static>, body: &'a [u8]) -> Response<'a> {
        Response {
            url: target.url,
            peer: target.connect_to,
            status: 200,
            redirects: 0,
            body,
        }
    }

    // Exercise real X.509 dates. Only the independent trust verdict is mocked.
    fn certificate() -> String {
        let mut params = CertificateParams::new(START, END);
        params.dns_names = &[DOMAIN];
        generate(&params).unwrap().certificate_pem
    }

    #[test]
    fn enforcement_and_time_precede_all_discovery() {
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
                pct: 101,
            },
        ] {
            assert_eq!(
                before_dns(dmarc, -1, "", &[signed("bad")]),
                Some(Denial::DmarcRequired)
            );
        }
        assert_eq!(before_dns(PASS, -1, DOMAIN, &[]), Some(Denial::InvalidTime));
        let p = ready();
        let logo = response(p.logo(), b"");
        let vmc = response(p.vmc(), b"");
        assert_eq!(
            p.verify(-1, logo, vmc, |_| unreachable!()),
            Err(Denial::InvalidTime)
        );
    }

    #[test]
    fn signed_selector_is_bound_to_exact_domain() {
        let dmarc = Dmarc::Pass {
            policy: "Quarantine",
            pct: 100,
        };
        let p = plan(
            dmarc,
            START,
            "Brand.Example.org",
            &[signed("\tv=BIMI1;\ts=Logo-2;\t")],
            |name| {
                assert_eq!(name, "logo-2._bimi.brand.example.org");
                &[RECORD]
            },
            |_| &[IP],
        )
        .unwrap();
        let logo = response(p.logo(), SVG.as_bytes());
        let vmc = response(p.vmc(), b"pem");
        assert_eq!(
            p.verify(START - 1, logo, vmc, |_| unreachable!()),
            Err(Denial::InvalidTime)
        );
    }

    #[test]
    fn no_fallback_for_invalid_or_ambiguous_selector() {
        let valid = signed("v=BIMI1; s=logo");
        let unsigned = SelectorHeader {
            signed_by_aligned_dkim: false,
            ..valid
        };
        for headers in [&[valid, valid][..], &[unsigned]] {
            assert_eq!(
                before_dns(PASS, 0, DOMAIN, headers),
                Some(Denial::InvalidSelector)
            );
        }
        for value in [
            "",
            "v=BIMI2;s=x",
            "s=x",
            "v=BIMI1;s=",
            "v=BIMI1;s=-x",
            "v=BIMI1;s=x.y",
            "v=BIMI1;s=XN--a",
            "v=BIMI1;s=x;s=y",
            "v=BIMI1;\r\ns=x",
            "v=BIMI1;s=x\u{200b}",
            &format!("v=BIMI1;s={}", "a".repeat(64)),
            &format!("v=BIMI1;s=x{}", " ".repeat(MAX_HEADER_BYTES)),
        ] {
            assert_eq!(
                before_dns(PASS, 0, DOMAIN, &[signed(value)]),
                Some(Denial::InvalidSelector)
            );
        }
        let long = format!("{}org", format!("{}.", "a".repeat(61)).repeat(4));
        assert_eq!(
            before_dns(PASS, 0, &long, &[]),
            Some(Denial::InvalidSelector)
        );
        for domain in [
            "",
            "a..org",
            "mail.localhost",
            "0x7f.1",
            "xn--a.org",
            "user@example.org",
            "a.org\n",
        ] {
            assert_eq!(
                before_dns(PASS, 0, domain, &[]),
                Some(Denial::InvalidDomain)
            );
        }
    }

    #[test]
    fn rejects_bad_records_and_either_unsafe_url_before_resolving() {
        let check =
            |records: &[&str]| plan(PASS, 0, DOMAIN, &[], |_| records, |_| unreachable!()).err();
        for records in [
            &[][..],
            &[RECORD, RECORD],
            &["v=BIMI1;l=https://logo.example.org/l"],
        ] {
            assert_eq!(check(records), Some(Denial::InvalidRecord));
        }
        for url in [
            "http://example.org/a",
            "https://localhost/a",
            "https://a.localhost/a",
            "https://127.0.0.1/a",
            "https://0x7f000001/a",
            "https://0x7f.1/a",
            "https://[::1]/a",
            "https://xn--a.org/a",
            "https://@example.org/a",
            "https://x@example.org/a",
            "https://example.org:8443/a",
            "https://example.org/a?to=other",
            "https://example.org/a#x",
            "https://%65xample.org/a",
            "https://example.org/../a",
        ] {
            for original in [
                "https://logo.example.org/logo.svg",
                "https://ca.example.org:443/vmc.pem",
            ] {
                assert_eq!(
                    check(&[&RECORD.replace(original, url)]),
                    Some(Denial::InvalidUrl)
                );
            }
        }
    }

    #[test]
    fn refuses_mixed_dns_and_unbound_or_redirected_responses() {
        let mixed = [IP, IpAddr::V4(Ipv4Addr::LOCALHOST)];
        assert_eq!(
            plan(PASS, 0, DOMAIN, &[], |_| &[RECORD], |_| &mixed).err(),
            Some(Denial::UnsafeDns)
        );
        let p = ready();
        let logo = response(p.logo(), SVG.as_bytes());
        let vmc = response(p.vmc(), b"pem");
        for bad in [
            Response {
                url: logo.url,
                ..vmc
            },
            Response {
                peer: (IP, 80).into(),
                ..vmc
            },
            Response {
                redirects: 1,
                ..vmc
            },
            Response { status: 206, ..vmc },
            Response {
                body: &vec![0; MAX_VMC_BYTES + 1],
                ..vmc
            },
        ] {
            assert_eq!(
                ready().verify(START, logo, bad, |_| unreachable!()),
                Err(Denial::InvalidResponse)
            );
        }
    }

    #[test]
    fn exact_logo_and_leaf_window_require_positive_trust() {
        let pem = certificate();
        let p = ready();
        let vmc = response(p.vmc(), pem.as_bytes());
        let mut xml = format!("<?xml\tversion='1.0'?>\r\n{SVG}");
        xml.push_str(&" ".repeat(MAX_SVG_BYTES - xml.len()));
        let logo = response(p.logo(), xml.as_bytes());
        for now in [START, END - 1] {
            let result = ready().verify(now, logo, vmc, |evidence| {
                evidence.now == now
                    && evidence.domain == DOMAIN
                    && evidence.chain_pem == pem.as_bytes()
                    && evidence.svg == xml.as_bytes()
            });
            assert_eq!(result, Ok(xml.as_bytes()));
        }
        assert_eq!(
            ready().verify(START, logo, vmc, |_| false),
            Err(Denial::UntrustedVmc)
        );
        for (now, reason) in [
            (START - 1, Denial::NotYetValid),
            (END, Denial::Expired),
            (i64::MAX, Denial::Expired),
        ] {
            assert_eq!(
                ready().verify(now, logo, vmc, |_| unreachable!()),
                Err(reason)
            );
        }
        for bad in [
            "not PEM".to_owned(),
            format!("{pem}junk"),
            pem.replace("CERTIFICATE", "OTHER"),
        ] {
            assert_eq!(
                ready().verify(
                    START,
                    logo,
                    response(p.vmc(), bad.as_bytes()),
                    |_| unreachable!()
                ),
                Err(Denial::InvalidVmc)
            );
        }
        xml.push(' ');
        let oversized = response(p.logo(), xml.as_bytes());
        assert_eq!(
            p.verify(START, oversized, vmc, |_| unreachable!()),
            Err(Denial::InvalidResponse)
        );
    }

    #[test]
    fn xml_whitespace_is_valid_but_hidden_brand_characters_are_not() {
        for space in [' ', '\t', '\r', '\n'] {
            let xml = format!("<?xml{space}version='1.0'?>{SVG}");
            assert_eq!(check_logo(xml.as_bytes()), Ok(()));
        }
        for mark in [
            '\u{00ad}',
            '\u{034f}',
            '\u{180e}',
            '\u{200b}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{feff}',
            '\u{e0061}',
        ] {
            let xml = SVG.replace("Brand", &format!("<![CDATA[Br{mark}and]]>"));
            assert_eq!(check_logo(xml.as_bytes()), Err(Denial::InvalidSvg));
        }
    }

    #[test]
    fn tiny_ps_rejections_are_content_free_and_precede_trust() {
        let p = ready();
        let vmc = response(p.vmc(), b"pem");
        let deep = "<g><!--></g>-->".repeat(bimi_svg_policy_guard::MAX_XML_DEPTH)
            + &"</g>".repeat(bimi_svg_policy_guard::MAX_XML_DEPTH);
        for extra in [
            "<script/>",
            "<foreignObject/>",
            "<g href='https://private.example.org/x'/>",
            "<image xlink:href='data:image/png;base64,AA=='/>",
            "<g fill='url(data:x)'/>",
            "<!--><script/>",
            "<![CDATA[embed]]><script/>",
            "<?xml-stylesheet?>",
            &deep,
        ] {
            let xml = SVG.replace("</svg>", &format!("{extra}</svg>"));
            let logo = response(p.logo(), xml.as_bytes());
            let error = ready()
                .verify(START, logo, vmc, |_| unreachable!())
                .unwrap_err();
            assert_eq!(format!("{error:?}"), "InvalidSvg");
        }
    }
}
