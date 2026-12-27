//! Evaluate one discovered RFC 7489 policy, including the RFC 9091 `np` extension.
//! The caller resolves DNS, selects a unique record, extracts every RFC5322.From
//! domain and supplies authenticated identities. Resolve temporary errors first.
//! Report destinations (`rua`, `ruf`) are discarded. This module never authorizes
//! a destination, generates a report or changes delivery state.
#![forbid(unsafe_code)]

use crate::inbound::dmarc_align;
pub use dmarc_align::{Alignment, Evaluation, ParseError, Policy, MAX_RECORD_BYTES};
use std::fmt;

/// Same budget as the SMTP transport policy. Never truncate verified signatures.
pub const MAX_DKIM_PASSES: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record {
    pub rfc7489: dmarc_align::Record,
    /// Override for a nonexistent subdomain, falling back to `sp`, then `p`.
    pub np: Option<Policy>,
}

impl Record {
    /// Parse one concatenated TXT RR. The shared parser checks the byte limit
    /// before trimming, tag order, syntax and uniqueness (including extensions).
    pub fn parse(txt: &str) -> Result<Self, ParseError> {
        let rfc7489 = dmarc_align::Record::parse(txt)?;
        let np = txt
            .split(';')
            .filter_map(|field| field.split_once('='))
            .find(|(name, _)| name.trim().eq_ignore_ascii_case("np"))
            .map(
                |(_, value)| match value.trim().to_ascii_lowercase().as_str() {
                    "none" => Ok(Policy::None),
                    "quarantine" => Ok(Policy::Quarantine),
                    "reject" => Ok(Policy::Reject),
                    _ => Err(ParseError::InvalidPolicy),
                },
            )
            .transpose()?;
        Ok(Self { rfc7489, np })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DomainStatus {
    Exists,
    /// Confirmed NXDOMAIN for the author domain itself. A missing DMARC
    /// record or a DNS timeout does not establish nonexistence.
    NxDomain,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    /// One ASCII DNS name per author across all From fields, without deduplication.
    pub from_domains: &'a [&'a str],
    pub from_status: DomainStatus,
    /// Owner of the discovered policy without the `_dmarc.` prefix.
    pub policy_domain: &'a str,
    /// SPF pass for MAIL FROM, or HELO only for the null reverse path.
    pub spf_pass: Option<&'a str>,
    /// The d= domains of passing DKIM signatures only.
    pub dkim_passes: &'a [&'a str],
    /// Uniform per-message value chosen by the receiver, independent of the sender.
    pub sample_seed: u64,
}

impl fmt::Debug for Request<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("from_count", &self.from_domains.len())
            .field("from_status", &self.from_status)
            .field("has_spf_pass", &self.spf_pass.is_some())
            .field("dkim_pass_count", &self.dkim_passes.len())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvaluationError {
    InvalidFromCount,
    TooManyDkimPasses,
    NonexistentPolicyDomain,
    Alignment(dmarc_align::EvaluationError),
}

/// Use the public suffix list for organizational alignment and policy inheritance.
/// Sampling affects disposition only. Outside the sample a failed reject policy
/// becomes quarantine and a failed quarantine policy becomes none (§6.6.4).
pub fn evaluate(record: &Record, request: Request<'_>) -> Result<Evaluation, EvaluationError> {
    let &[from_domain] = request.from_domains else {
        return Err(EvaluationError::InvalidFromCount);
    };
    if request.dkim_passes.len() > MAX_DKIM_PASSES {
        return Err(EvaluationError::TooManyDkimPasses);
    }

    // Only an inherited policy consults sp. Keep the original record reusable
    // for existing siblings and let the shared evaluator check the owner.
    let mut policy = record.rfc7489;
    if request.from_status == DomainStatus::NxDomain {
        policy.sp = record.np.or(policy.sp);
    }
    let result = dmarc_align::evaluate(
        &policy,
        dmarc_align::Request {
            from_domain,
            policy_domain: request.policy_domain,
            spf_pass: request.spf_pass,
            dkim_passes: request.dkim_passes,
            sample_seed: request.sample_seed,
        },
    )
    .map_err(EvaluationError::Alignment)?;

    // Both names are now validated and bounded. An exact TXT owner contradicts
    // confirmed NXDOMAIN, even when the authenticated identifiers align.
    if request.from_status == DomainStatus::NxDomain
        && from_domain
            .trim_end_matches('.')
            .eq_ignore_ascii_case(request.policy_domain.trim_end_matches('.'))
    {
        return Err(EvaluationError::NonexistentPolicyDomain);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> Request<'static> {
        Request {
            from_domains: &["news.example.co.uk"],
            from_status: DomainStatus::Exists,
            policy_domain: "example.co.uk",
            spf_pass: None,
            dkim_passes: &[],
            sample_seed: 0,
        }
    }

    #[test]
    fn request_debug_omits_all_identities_and_sampling_seed() {
        let input = Request {
            from_domains: &["sender@author.test"],
            policy_domain: "policy.test",
            spf_pass: Some("bounce.test"),
            dkim_passes: &["signer.test"],
            sample_seed: 123456,
            ..request()
        };
        for debug in [format!("{input:?}"), format!("{input:#?}")] {
            assert!(debug.contains("Request"));
            for private in [
                "sender",
                "author",
                "policy.test",
                "bounce",
                "signer",
                "123456",
            ] {
                assert!(!debug.contains(private));
            }
        }
    }

    #[test]
    fn reports_and_unknown_extensions_cannot_change_or_escape_the_policy() {
        let plain = Record::parse("v=DMARC1; p=reject").unwrap();
        let extended = Record::parse(
            "v=DMARC1; p=reject; rua=mailto:ops@outside.test!1m; \
             ruf=mailto:np=none@outside.test; x_test=np=quarantine;",
        )
        .unwrap();
        assert_eq!(extended, plain);
        assert_eq!(plain.np, None);
        assert_eq!(plain.rfc7489.aspf, Alignment::Relaxed);
        assert_eq!(plain.rfc7489.adkim, Alignment::Relaxed);
        assert_eq!(plain.rfc7489.pct(), 100);
        assert_eq!(
            evaluate(&extended, request()).unwrap().disposition,
            Policy::Reject
        );
    }

    #[test]
    fn bounds_and_validates_the_complete_record_before_reading_np() {
        let mut txt = format!("{:<MAX_RECORD_BYTES$}", "v=DMARC1; p=none; NP = ReJeCt;");
        assert_eq!(Record::parse(&txt).unwrap().np, Some(Policy::Reject));
        txt.push(' ');
        assert_eq!(Record::parse(&txt), Err(ParseError::TooLong));
        for bad in [
            "p=reject",
            "v=DMARC1; np=none; p=reject",
            "v=DMARC1; p=none; np=",
            "v=DMARC1; p=none; np=discard",
            "v=DMARC1; p=none; np=reject=none",
            "v=DMARC1; p=none; aspf=strict",
            "v=DMARC1; p=none; adkim=x",
            "v=DMARC1; p=none; pct=101",
            "v=DMARC1; p=none; rua=mailto:x@example.org\r\n",
        ] {
            assert!(Record::parse(bad).is_err(), "{bad:?}");
        }
        for tail in [
            "P=none",
            "np=reject; NP=reject",
            "NP=none; np=reject",
            "pct=10; PCT=50",
            "rua=a; RUA=b",
            "x=a; X=a",
        ] {
            assert_eq!(
                Record::parse(&format!("v=DMARC1; p=none; {tail}")),
                Err(ParseError::DuplicateTag)
            );
        }
    }

    #[test]
    fn requires_exactly_one_valid_author_even_with_an_aligned_pass() {
        let record = Record::parse("v=DMARC1; p=none").unwrap();
        let mut input = request();
        input.spf_pass = Some("example.co.uk");
        for domains in [
            &[][..],
            &["example.co.uk", "example.co.uk"],
            &["example.co.uk", "other.co.uk"],
        ] {
            input.from_domains = domains;
            assert_eq!(
                evaluate(&record, input),
                Err(EvaluationError::InvalidFromCount)
            );
        }
        for domain in [
            "",
            "co.uk",
            "a@example.co.uk",
            "a..example.co.uk",
            "a.test,b.test",
        ] {
            let domains = [domain];
            let input = Request {
                from_domains: &domains,
                ..input
            };
            assert_eq!(
                evaluate(&record, input),
                Err(EvaluationError::Alignment(
                    dmarc_align::EvaluationError::InvalidFromDomain
                ))
            );
        }
    }

    #[test]
    fn either_mechanism_can_pass_under_its_own_mode() {
        let mut input = request();
        input.spf_pass = Some("bounce.example.co.uk");
        input.dkim_passes = &["other.co.uk", "EXAMPLE.co.uk."];
        for (tags, spf, dkim) in [
            ("aspf=s; adkim=r", false, true),
            ("aspf=r; adkim=s", true, false),
            ("aspf=s; adkim=s", false, false),
        ] {
            let record = Record::parse(&format!("v=DMARC1; p=reject; {tags}")).unwrap();
            let result = evaluate(&record, input).unwrap();
            assert_eq!((result.spf_aligned, result.dkim_aligned), (spf, dkim));
            assert_eq!(result.passed(), spf || dkim);
            assert_eq!(
                result.disposition,
                if spf || dkim {
                    Policy::None
                } else {
                    Policy::Reject
                }
            );
        }
        let strict = Record::parse("v=DMARC1; p=reject; aspf=s; adkim=s").unwrap();
        input.spf_pass = Some("NEWS.EXAMPLE.CO.UK.");
        input.dkim_passes = &["news.example.co.uk"; MAX_DKIM_PASSES];
        let result = evaluate(&strict, input).unwrap();
        assert!(result.spf_aligned && result.dkim_aligned);
        input.dkim_passes = &["news.example.co.uk"; MAX_DKIM_PASSES + 1];
        assert_eq!(
            evaluate(&strict, input),
            Err(EvaluationError::TooManyDkimPasses)
        );
    }

    #[test]
    fn relaxed_alignment_and_inheritance_stop_at_the_organizational_boundary() {
        let record = Record::parse("v=DMARC1; p=reject; sp=none").unwrap();
        let mut input = request();
        input.spf_pass = Some("badexample.co.uk");
        input.dkim_passes = &["other.co.uk", "co.uk", "example.co.uk.other.test"];
        assert!(!evaluate(&record, input).unwrap().passed());
        input.from_domains = &["mail.one.github.io"];
        input.policy_domain = "one.github.io";
        input.spf_pass = Some("two.github.io");
        assert!(!evaluate(&record, input).unwrap().passed());
        input.policy_domain = "github.io";
        assert_eq!(
            evaluate(&record, input),
            Err(EvaluationError::Alignment(
                dmarc_align::EvaluationError::InapplicablePolicy
            ))
        );
    }

    #[test]
    fn nonexistent_subdomains_use_np_then_sp_then_p() {
        let mut input = request();
        input.from_status = DomainStatus::NxDomain;
        for (txt, expected) in [
            ("v=DMARC1; p=reject", Policy::Reject),
            ("v=DMARC1; p=reject; sp=quarantine", Policy::Quarantine),
            ("v=DMARC1; p=reject; sp=quarantine; np=none", Policy::None),
            ("v=DMARC1; p=none; np=quarantine", Policy::Quarantine),
        ] {
            let result = evaluate(&Record::parse(txt).unwrap(), input).unwrap();
            assert!(!result.passed());
            assert_eq!(result.disposition, expected);
        }
        let record = Record::parse("v=DMARC1; p=none; sp=quarantine; np=reject").unwrap();
        assert_eq!(
            evaluate(&record, input).unwrap().disposition,
            Policy::Reject
        );
        input.from_status = DomainStatus::Exists;
        assert_eq!(
            evaluate(&record, input).unwrap().disposition,
            Policy::Quarantine
        );
        input.policy_domain = "NEWS.example.co.uk.";
        assert_eq!(evaluate(&record, input).unwrap().disposition, Policy::None);
        input.from_status = DomainStatus::NxDomain;
        input.spf_pass = Some("example.co.uk");
        assert_eq!(
            evaluate(&record, input),
            Err(EvaluationError::NonexistentPolicyDomain)
        );
    }

    #[test]
    fn sampling_changes_enforcement_without_changing_authentication() {
        let reject = Record::parse("v=DMARC1; p=none; np=reject; pct=25").unwrap();
        let quarantine = Record::parse("v=DMARC1; p=quarantine; pct=0").unwrap();
        let mut input = request();
        input.from_status = DomainStatus::NxDomain;
        for seed in 0..100 {
            input.sample_seed = seed;
            let result = evaluate(&reject, input).unwrap();
            assert!(!result.passed());
            assert_eq!(result.sampled, seed < 25);
            assert_eq!(
                result.disposition,
                if seed < 25 {
                    Policy::Reject
                } else {
                    Policy::Quarantine
                }
            );
        }
        let zero = evaluate(&quarantine, input).unwrap();
        assert!(!zero.passed() && !zero.sampled);
        assert_eq!(zero.disposition, Policy::None);
        input.dkim_passes = &["example.co.uk"];
        let passed = evaluate(&reject, input).unwrap();
        assert!(passed.passed() && !passed.sampled);
        assert_eq!(passed.disposition, Policy::None);
    }
}
