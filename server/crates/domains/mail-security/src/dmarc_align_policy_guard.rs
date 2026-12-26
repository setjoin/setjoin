//! Stateless RFC 7489 evaluation for one message and one discovered policy.
//! The receiver owns header parsing, DNS discovery and authentication. Resolve
//! temporary errors first. Never use inbound Authentication-Results as evidence.
//! A denial stops processing. Safe-sender preferences have no authority here.
#![forbid(unsafe_code)]

/// Same bound as the SMTP evaluator. Do not truncate the signature list.
pub const MAX_DKIM_PASSES: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Alignment {
    Relaxed,
    Strict,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Disposition {
    None,
    Quarantine,
    Reject,
}

/// A single parsed record. Reject ambiguous records and invalid tags at
/// discovery. Only omitted tags take the defaults in `new`.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    /// TXT owner without the _dmarc prefix.
    pub domain: &'a str,
    pub p: Disposition,
    pub sp: Option<Disposition>,
    pub aspf: Alignment,
    pub adkim: Alignment,
    /// Sampling percentage in 0..=100. Evaluation rejects out-of-range values.
    pub pct: i64,
}

impl<'a> Policy<'a> {
    pub fn new(domain: &'a str, p: Disposition) -> Self {
        Self {
            domain,
            p,
            sp: None,
            aspf: Alignment::Relaxed,
            adkim: Alignment::Relaxed,
            pct: 100,
        }
    }
}

/// All identifiers are ASCII DNS names (IDNs in A-label form).
#[derive(Clone, Copy)]
pub struct Request<'a> {
    /// One list of author domains per RFC5322.From field, preserving empty
    /// fields and duplicates. Reject parse errors before calling.
    pub from_headers: &'a [&'a [&'a str]],
    /// Passing MAIL FROM domain, or passing HELO only for a null reverse path.
    pub spf_pass: Option<&'a str>,
    /// Verified d= domains only. Never use i= or a failed signature.
    pub dkim_passes: &'a [&'a str],
    /// Uniform receiver-selected bucket in 0..=99, independent of the sender.
    pub sample: u8,
}

/// Fixed reasons only. No addresses, domains, header text or parser errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidFromCount,
    InvalidFromDomain,
    InvalidPolicyDomain,
    InvalidPct,
    InapplicablePolicy,
    InvalidSpfDomain,
    InvalidDkimDomain,
    TooManyDkimPasses,
    InvalidSample,
    UnknownOrganization,
}

#[must_use = "enforce the DMARC disposition even for safe senders"]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Decision {
    pub spf_aligned: bool,
    pub dkim_aligned: bool,
    pub sampled: bool,
    pub disposition: Disposition,
}

impl Decision {
    /// A monitoring policy or an unsampled failure can also yield no action.
    pub fn passed(&self) -> bool {
        self.spf_aligned || self.dkim_aligned
    }
}

fn domain(raw: &str) -> Option<String> {
    let name = raw.strip_suffix('.').unwrap_or(raw);
    // Check DNS syntax before URL parsing can decode escapes or map characters.
    if name.len() > 253
        || !name.contains('.')
        || !name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    match url::Host::parse(name).ok()? {
        url::Host::Domain(host) if host.eq_ignore_ascii_case(name) => Some(host),
        _ => None,
    }
}

// RFC 7489 §3.2. Take exactly one label to the left of the prevailing
// suffix. A bare suffix, missing lookup or partial label cannot confer trust.
fn organization<'a>(
    name: &'a str,
    public_suffix: &impl Fn(&str) -> Option<&str>,
) -> Option<&'a str> {
    let suffix = public_suffix(name)?;
    let prefix = name.strip_suffix(suffix)?.strip_suffix('.')?;
    match prefix.rsplit_once('.') {
        Some((parent, _)) => name.strip_prefix(parent)?.strip_prefix('.'),
        None => Some(name),
    }
}

/// Use a trusted Public Suffix List lookup including private rules (e.g.
/// `psl::suffix_str` in SMTP). It receives lowercase names without a root dot.
/// Never guess the suffix from the final label or accept one from the sender.
pub fn evaluate(
    policy: Policy<'_>,
    request: Request<'_>,
    public_suffix: impl Fn(&str) -> Option<&str>,
) -> Result<Decision, Denial> {
    let &[&[author]] = request.from_headers else {
        return Err(Denial::InvalidFromCount);
    };
    if request.dkim_passes.len() > MAX_DKIM_PASSES {
        return Err(Denial::TooManyDkimPasses);
    }
    if request.sample >= 100 {
        return Err(Denial::InvalidSample);
    }
    if !(0..=100).contains(&policy.pct) {
        return Err(Denial::InvalidPct);
    }
    let from = domain(author).ok_or(Denial::InvalidFromDomain)?;
    let owner = domain(policy.domain).ok_or(Denial::InvalidPolicyDomain)?;
    let org = organization(&from, &public_suffix).ok_or(Denial::UnknownOrganization)?;
    let effective = if owner == from {
        policy.p
    } else if owner == org {
        policy.sp.unwrap_or(policy.p)
    } else {
        return Err(Denial::InapplicablePolicy);
    };

    let aligned = |candidate: &str, mode: Alignment| match mode {
        Alignment::Strict => candidate == from,
        Alignment::Relaxed => organization(candidate, &public_suffix) == Some(org),
    };
    let spf_aligned = match request.spf_pass {
        Some(raw) => {
            let name = domain(raw).ok_or(Denial::InvalidSpfDomain)?;
            aligned(&name, policy.aspf)
        }
        None => false,
    };
    let mut dkim_aligned = false;
    for raw in request.dkim_passes {
        // Validate the entire input even after an aligned pass.
        let name = domain(raw).ok_or(Denial::InvalidDkimDomain)?;
        dkim_aligned |= aligned(&name, policy.adkim);
    }

    // RFC 7489 §6.6.4. Sampling changes only the action on failure.
    let sampled = i64::from(request.sample) < policy.pct;
    let disposition = match (spf_aligned || dkim_aligned, sampled, effective) {
        (true, _, _) => Disposition::None,
        (false, true, action) => action,
        (false, false, Disposition::Reject) => Disposition::Quarantine,
        (false, false, _) => Disposition::None,
    };
    Ok(Decision {
        spf_aligned,
        dkim_aligned,
        sampled,
        disposition,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Alignment::{Relaxed, Strict};
    use Disposition::{Quarantine, Reject};

    fn policy() -> Policy<'static> {
        Policy::new("Example.Co.Uk.", Reject)
    }

    fn request() -> Request<'static> {
        Request {
            from_headers: &[&["News.Example.Co.UK"]],
            spf_pass: None,
            dkim_passes: &[],
            sample: 0,
        }
    }

    // Fixture for exact, private, wildcard (*.ck) and exception (!www.ck) rules.
    fn suffix(name: &str) -> Option<&str> {
        match name.rsplit_once('.')? {
            (_, "org") => Some("org"),
            (_, "uk") if name.ends_with("co.uk") => Some("co.uk"),
            (_, "io") if name.ends_with("github.io") => Some("github.io"),
            ("www", "ck") => Some("ck"),
            (_, "ck") if name.ends_with(".www.ck") => Some("ck"),
            (_, "ck") if name.ends_with(".city.ck") => Some("city.ck"),
            _ => None,
        }
    }

    #[test]
    fn independent_modes_and_any_verified_signature() {
        let input = Request {
            spf_pass: Some("bounce.EXAMPLE.co.uk."),
            dkim_passes: &["unrelated.org", "example.co.uk"],
            ..request()
        };
        for (aspf, adkim, spf, dkim) in [
            (Relaxed, Relaxed, true, true),
            (Strict, Relaxed, false, true),
            (Relaxed, Strict, true, false),
            (Strict, Strict, false, false),
        ] {
            let record = Policy {
                aspf,
                adkim,
                ..policy()
            };
            let result = evaluate(record, input, suffix).unwrap();
            assert_eq!((result.spf_aligned, result.dkim_aligned), (spf, dkim));
            assert_eq!(result.passed(), spf || dkim);
            assert_eq!(
                result.disposition,
                if spf || dkim {
                    Disposition::None
                } else {
                    Reject
                }
            );
        }
        let exact = Policy {
            aspf: Strict,
            adkim: Strict,
            ..policy()
        };
        let input = Request {
            spf_pass: Some("NEWS.EXAMPLE.CO.UK"),
            dkim_passes: &["news.example.co.uk."],
            ..request()
        };
        let result = evaluate(exact, input, suffix).unwrap();
        assert!(result.spf_aligned && result.dkim_aligned);
    }

    #[test]
    fn relaxed_requires_the_same_registrable_domain() {
        for (from, candidate, expected) in [
            ("news.example.co.uk", "other.co.uk", false),
            ("news.example.co.uk", "badexample.co.uk", false),
            ("news.example.co.uk", "example.co.uk.attacker.org", false),
            ("mail.first.github.io", "second.github.io", false),
            ("mail.first.github.io", "bounce.first.github.io", true),
            ("a.city.ck", "b.city.ck", false),
            ("a.www.ck", "b.www.ck", true),
            ("xn--bcher-kva.org", "mx.XN--BCHER-KVA.org", true),
        ] {
            let input = Request {
                from_headers: &[&[from]],
                spf_pass: Some(candidate),
                dkim_passes: &[candidate],
                ..request()
            };
            let result = evaluate(Policy::new(from, Reject), input, suffix).unwrap();
            assert_eq!(result.spf_aligned, expected);
            assert_eq!(result.dkim_aligned, expected);
        }
    }

    #[test]
    fn from_requires_a_resolvable_organization() {
        for name in ["unknown.invalid", "co.uk", "github.io", "notco.uk"] {
            let input = Request {
                from_headers: &[&[name]],
                spf_pass: Some(name),
                ..request()
            };
            assert_eq!(
                evaluate(Policy::new(name, Reject), input, suffix),
                Err(Denial::UnknownOrganization)
            );
        }
    }

    #[test]
    fn relaxed_alignment_ignores_nonregistrable_candidates() {
        for dkim_passes in [
            ["example.co.uk", "github.io"],
            ["github.io", "example.co.uk"],
        ] {
            let input = Request {
                spf_pass: Some("github.io"),
                dkim_passes: &dkim_passes,
                ..request()
            };
            let result = evaluate(policy(), input, suffix).unwrap();
            assert!(!result.spf_aligned && result.dkim_aligned);
            assert_eq!(result.disposition, Disposition::None);
        }
        let input = Request {
            spf_pass: Some("example.co.uk"),
            dkim_passes: &["unknown.invalid"],
            ..request()
        };
        let result = evaluate(policy(), input, suffix).unwrap();
        assert!(result.spf_aligned && !result.dkim_aligned);
    }

    #[test]
    fn bare_suffix_dkim_does_not_prevent_rejection() {
        let input = Request {
            spf_pass: Some("unrelated.org"),
            dkim_passes: &["github.io"],
            ..request()
        };
        let result = evaluate(policy(), input, suffix).unwrap();
        assert!(!result.passed());
        assert_eq!(result.disposition, Reject);
    }

    #[test]
    fn only_exact_or_organizational_policy_applies_even_on_pass() {
        let inherited = Policy {
            sp: Some(Quarantine),
            ..policy()
        };
        assert_eq!(
            evaluate(inherited, request(), suffix).unwrap().disposition,
            Quarantine
        );
        let exact = Policy {
            domain: "NEWS.example.co.uk.",
            ..inherited
        };
        assert_eq!(
            evaluate(exact, request(), suffix).unwrap().disposition,
            Reject
        );
        let input = Request {
            from_headers: &[&["a.news.example.co.uk"]],
            spf_pass: Some("a.news.example.co.uk"),
            ..request()
        };
        for owner in ["news.example.co.uk", "other.co.uk", "co.uk", "attacker.org"] {
            assert_eq!(
                evaluate(Policy::new(owner, Disposition::None), input, suffix),
                Err(Denial::InapplicablePolicy)
            );
        }
    }

    #[test]
    fn rejects_duplicate_or_empty_from_fields_and_multiple_authors() {
        let one = &["news.example.co.uk"][..];
        let cases: &[&[&[&str]]] = &[
            &[],
            &[&[]],
            &[one, &[]],
            &[one, one],
            &[one, &["other.org"]],
            &[&["news.example.co.uk", "news.example.co.uk"]],
            &[&["news.example.co.uk", "other.org"]],
        ];
        for from_headers in cases {
            let input = Request {
                from_headers,
                spf_pass: Some("news.example.co.uk"),
                ..request()
            };
            assert_eq!(
                evaluate(policy(), input, suffix),
                Err(Denial::InvalidFromCount)
            );
        }
    }

    #[test]
    fn invalid_identifiers_never_pass_or_leak_even_after_a_match() {
        for bad in [
            "",
            "localhost",
            "192.0.2.1",
            "0xC0000201",
            "0xc0.0.2.0x1",
            "0300.0.2.1",
            "[2001:db8::1]",
            "xn--a.org",
            ".a.org",
            "a..org",
            "a.org..",
            "-a.org",
            "a-.org",
            "a_b.org",
            "%61.org",
            "a.org:25",
            "alice@example.org",
            "a.org,b.org",
            "a.org\r\nFrom: b.org",
            "a\t.org",
            "a\u{00ad}.org",
            "a\u{200b}.org",
            "a\u{202e}.org",
            "a\u{e0061}.org",
            "a\u{feff}.org",
            " a.org",
            "a.org ",
            &format!("{}.org", "a".repeat(64)),
            &format!("{}ex.org", "abc.".repeat(62)),
        ] {
            let input = Request {
                spf_pass: Some("news.example.co.uk"),
                dkim_passes: &["news.example.co.uk"],
                ..request()
            };
            let author = Request {
                from_headers: &[&[bad]],
                ..input
            };
            let spf = Request {
                spf_pass: Some(bad),
                ..input
            };
            let dkim = Request {
                dkim_passes: &["news.example.co.uk", bad],
                ..input
            };
            assert_eq!(
                evaluate(policy(), author, suffix),
                Err(Denial::InvalidFromDomain)
            );
            assert_eq!(
                evaluate(Policy::new(bad, Reject), input, suffix),
                Err(Denial::InvalidPolicyDomain)
            );
            assert_eq!(
                evaluate(policy(), spf, suffix),
                Err(Denial::InvalidSpfDomain)
            );
            let error = evaluate(policy(), dkim, suffix).unwrap_err();
            assert_eq!(format!("{error:?}"), "InvalidDkimDomain");
        }
    }

    #[test]
    fn cap_signatures_and_check_sampling_before_accepting_a_pass() {
        let input = Request {
            dkim_passes: &["example.co.uk"; MAX_DKIM_PASSES],
            ..request()
        };
        assert!(evaluate(policy(), input, suffix).unwrap().passed());
        let excess = Request {
            dkim_passes: &["example.co.uk"; MAX_DKIM_PASSES + 1],
            ..input
        };
        assert_eq!(
            evaluate(policy(), excess, suffix),
            Err(Denial::TooManyDkimPasses)
        );
        let invalid = Request {
            sample: 100,
            ..input
        };
        assert_eq!(
            evaluate(policy(), invalid, suffix),
            Err(Denial::InvalidSample)
        );
    }

    #[test]
    fn invalid_pct_is_denied_even_on_pass() {
        for pct in [i64::MIN, -1, 101, i64::MAX] {
            let record = Policy { pct, ..policy() };
            for spf_pass in [None, Some("example.co.uk")] {
                let input = Request {
                    spf_pass,
                    ..request()
                };
                assert_eq!(evaluate(record, input, suffix), Err(Denial::InvalidPct));
            }
        }
    }

    #[test]
    fn sampling_changes_only_failure_disposition() {
        for count in 0..=100 {
            let pct = i64::from(count);
            for sample in 0..100 {
                let input = Request {
                    sample,
                    ..request()
                };
                for (p, fallback) in [
                    (Reject, Quarantine),
                    (Quarantine, Disposition::None),
                    (Disposition::None, Disposition::None),
                ] {
                    let record = Policy { p, pct, ..policy() };
                    let result = evaluate(record, input, suffix).unwrap();
                    assert!(!result.passed());
                    assert_eq!(result.sampled, sample < count);
                    assert_eq!(
                        result.disposition,
                        if sample < count { p } else { fallback }
                    );
                }
            }
        }
    }
}
