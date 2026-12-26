//! RFC 7489 alignment and disposition for one discovered TXT record.
//! The caller handles DNS discovery, authentication and temporary errors.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

/// Local limit on a single record after concatenating its TXT strings.
pub const MAX_RECORD_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    None,
    Quarantine,
    Reject,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alignment {
    Relaxed,
    Strict,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    TooLong,
    MalformedTag,
    DuplicateTag,
    InvalidVersion,
    InvalidPolicy,
    InvalidAlignment,
    InvalidPercentage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub p: Policy,
    pub sp: Option<Policy>,
    pub adkim: Alignment,
    pub aspf: Alignment,
    pct: u8,
}

fn policy(value: &str) -> Result<Policy, ParseError> {
    match value.to_ascii_lowercase().as_str() {
        "none" => Ok(Policy::None),
        "quarantine" => Ok(Policy::Quarantine),
        "reject" => Ok(Policy::Reject),
        _ => Err(ParseError::InvalidPolicy),
    }
}

fn alignment(value: &str) -> Result<Alignment, ParseError> {
    match value {
        "r" | "R" => Ok(Alignment::Relaxed),
        "s" | "S" => Ok(Alignment::Strict),
        _ => Err(ParseError::InvalidAlignment),
    }
}

fn percentage(value: &str) -> Result<u8, ParseError> {
    if value.len() > 3 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseError::InvalidPercentage);
    }
    value
        .parse::<u8>()
        .ok()
        .filter(|pct| *pct <= 100)
        .ok_or(ParseError::InvalidPercentage)
}

fn tag(field: &str) -> Result<(&str, &str), ParseError> {
    let (name, value) = field.split_once('=').ok_or(ParseError::MalformedTag)?;
    let name = name.trim_matches([' ', '\t']);
    let value = value.trim_matches([' ', '\t']);
    if !name.starts_with(|c: char| c.is_ascii_alphabetic())
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        || value.is_empty()
    {
        return Err(ParseError::MalformedTag);
    }
    Ok((name, value))
}

impl Record {
    /// Require the version and policy first (§6.4). Ignore well-formed
    /// extensions, but reject duplicate names and malformed policy values.
    pub fn parse(txt: &str) -> Result<Self, ParseError> {
        if txt.len() > MAX_RECORD_BYTES {
            return Err(ParseError::TooLong);
        }
        if !txt
            .bytes()
            .all(|b| b.is_ascii_graphic() || matches!(b, b' ' | b'\t'))
        {
            return Err(ParseError::MalformedTag);
        }
        let txt = txt.trim_matches([' ', '\t']);
        let mut fields = txt.strip_suffix(';').unwrap_or(txt).split(';');
        let (name, version) = tag(fields.next().ok_or(ParseError::InvalidVersion)?)?;
        if !name.eq_ignore_ascii_case("v") || version != "DMARC1" {
            return Err(ParseError::InvalidVersion);
        }
        let (name, value) = tag(fields.next().ok_or(ParseError::InvalidPolicy)?)?;
        if !name.eq_ignore_ascii_case("p") {
            return Err(ParseError::InvalidPolicy);
        }
        let mut record = Self {
            p: policy(value)?,
            sp: None,
            adkim: Alignment::Relaxed,
            aspf: Alignment::Relaxed,
            pct: 100,
        };
        let mut seen = BTreeSet::new();
        for field in fields {
            let (name, value) = tag(field)?;
            let name = name.to_ascii_lowercase();
            match name.as_str() {
                "v" | "p" => return Err(ParseError::DuplicateTag),
                "sp" => record.sp = Some(policy(value)?),
                "adkim" => record.adkim = alignment(value)?,
                "aspf" => record.aspf = alignment(value)?,
                "pct" => record.pct = percentage(value)?,
                _ => {}
            }
            if !seen.insert(name) {
                return Err(ParseError::DuplicateTag);
            }
        }
        Ok(record)
    }

    pub fn pct(&self) -> u8 {
        self.pct
    }
}

/// Supply DNS names in ASCII (A-label) form, without addresses or TXT prefixes.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// RFC5322.From domain.
    pub from_domain: &'a str,
    /// Domain where the record was found, without `_dmarc.`.
    pub policy_domain: &'a str,
    /// SPF-authenticated MAIL FROM domain, or HELO for a null reverse path.
    pub spf_pass: Option<&'a str>,
    /// Only the d= domains of signatures that verified.
    pub dkim_passes: &'a [&'a str],
    /// Receiver-selected, uniformly distributed per-message seed.
    pub sample_seed: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvaluationError {
    InvalidFromDomain,
    InapplicablePolicy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Evaluation {
    pub spf_aligned: bool,
    pub dkim_aligned: bool,
    /// Membership in the pct sample, independent of authentication.
    pub sampled: bool,
    /// Recommended action after applying alignment and sampling (§6.6.4).
    pub disposition: Policy,
}

impl Evaluation {
    pub fn passed(&self) -> bool {
        self.spf_aligned || self.dkim_aligned
    }
}

fn domain(name: &str) -> Option<String> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.len() > 253 {
        return None;
    }
    let (_, tld) = name.rsplit_once('.')?;
    if tld.bytes().all(|b| b.is_ascii_digit())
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
    Some(name.to_ascii_lowercase())
}

/// Only the exact author domain or its registrable domain can publish the
/// applicable record (§6.6.3). An exact record always uses p, even on a subdomain.
pub fn evaluate(record: &Record, request: Request<'_>) -> Result<Evaluation, EvaluationError> {
    let from = domain(request.from_domain).ok_or(EvaluationError::InvalidFromDomain)?;
    let org = psl::domain_str(&from).ok_or(EvaluationError::InvalidFromDomain)?;
    let policy = match domain(request.policy_domain).as_deref() {
        Some(owner) if owner == from => record.p,
        Some(owner) if owner == org => record.sp.unwrap_or(record.p),
        _ => return Err(EvaluationError::InapplicablePolicy),
    };
    let aligned = |candidate: &str, mode| {
        domain(candidate).is_some_and(|name| match mode {
            Alignment::Strict => name == from,
            Alignment::Relaxed => psl::domain_str(&name) == Some(org),
        })
    };
    let spf_aligned = request
        .spf_pass
        .is_some_and(|name| aligned(name, record.aspf));
    let dkim_aligned = request
        .dkim_passes
        .iter()
        .any(|name| aligned(name, record.adkim));
    let sampled = request.sample_seed % 100 < u64::from(record.pct);
    let disposition = match (spf_aligned || dkim_aligned, sampled, policy) {
        (true, _, _) => Policy::None,
        (false, true, policy) => policy,
        (false, false, Policy::Reject) => Policy::Quarantine,
        (false, false, _) => Policy::None,
    };
    Ok(Evaluation {
        spf_aligned,
        dkim_aligned,
        sampled,
        disposition,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> Request<'static> {
        Request {
            from_domain: "news.example.co.uk",
            policy_domain: "example.co.uk",
            spf_pass: None,
            dkim_passes: &[],
            sample_seed: 0,
        }
    }

    #[test]
    fn defaults_and_extensions() {
        let record =
            Record::parse(" v = DMARC1; p = NoNe; rua=mailto:reports@example.org; x_test=a=b;\t")
                .unwrap();
        assert_eq!(record.p, Policy::None);
        assert_eq!(record.sp, None);
        assert_eq!(record.adkim, Alignment::Relaxed);
        assert_eq!(record.aspf, Alignment::Relaxed);
        assert_eq!(record.pct(), 100);
        let result = evaluate(&record, request()).unwrap();
        assert!(!result.passed());
        assert_eq!(result.disposition, Policy::None);
    }

    #[test]
    fn rejects_malformed_records() {
        for txt in [
            "",
            "p=reject",
            "v=DMARC1",
            "p=none; v=DMARC1",
            "v=DMARC1; sp=reject; p=none",
            "v=dmarc1; p=none",
            "v=DMARC10; p=none",
            "v=DMARC1; p=",
            "v=DMARC1; p=discard",
            "v=DMARC1; p=none; sp=invalid",
            "v=DMARC1; p=none; adkim=strict",
            "v=DMARC1; p=none; aspf=x",
            "v=DMARC1; p=none; pct=+1",
            "v=DMARC1; p=none; pct=-1",
            "v=DMARC1; p=none; pct=101",
            "v=DMARC1; p=none; pct=999",
            "v=DMARC1; p=none; pct=0001",
            "v=DMARC1; p=none; pct=1.0",
            "v=DMARC1; p=none;;",
            "v=DMARC1; p=none; missing",
            "v=DMARC1; p=none; =x",
            "v=DMARC1; p=none; bad name=x",
            "v=DMARC1; p=none; x=y\r\n",
            "v=DMARC1; p=none; x=y\0",
        ] {
            assert!(Record::parse(txt).is_err(), "{txt:?}");
        }
    }

    #[test]
    fn rejects_repeated_and_conflicting_tags() {
        for tail in [
            "V=DMARC1",
            "p=reject",
            "P=none",
            "sp=none; SP=quarantine",
            "aspf=r; aspf=s",
            "adkim=s; ADKIM=r",
            "pct=1; pct=100",
            "x=a; x=b",
        ] {
            assert_eq!(
                Record::parse(&format!("v=DMARC1; p=none; {tail}")),
                Err(ParseError::DuplicateTag),
                "{tail}"
            );
        }
    }

    #[test]
    fn bounds_the_entire_txt_record_before_trimming() {
        let mut txt = format!("{:<MAX_RECORD_BYTES$}", "v=DMARC1; p=none");
        assert!(Record::parse(&txt).is_ok());
        txt.push(' ');
        assert_eq!(Record::parse(&txt), Err(ParseError::TooLong));
    }

    #[test]
    fn independent_modes_and_any_verified_signature() {
        let mut input = request();
        input.spf_pass = Some("bounces.EXAMPLE.co.uk.");
        input.dkim_passes = &["unrelated.org", "example.co.uk"];
        let strict_spf = Record::parse("v=DMARC1; p=reject; aspf=s; adkim=r").unwrap();
        let result = evaluate(&strict_spf, input).unwrap();
        assert!(!result.spf_aligned && result.dkim_aligned);
        assert!(result.passed());
        assert_eq!(result.disposition, Policy::None);

        let strict_dkim = Record::parse("v=DMARC1; p=reject; adkim=s").unwrap();
        let result = evaluate(&strict_dkim, input).unwrap();
        assert!(result.spf_aligned && !result.dkim_aligned);
        assert_eq!(result.disposition, Policy::None);

        let strict = Record::parse("v=DMARC1; p=reject; aspf=s; adkim=s").unwrap();
        assert_eq!(
            evaluate(&strict, input).unwrap().disposition,
            Policy::Reject
        );
        input.spf_pass = Some("News.Example.Co.Uk.");
        input.dkim_passes = &["NEWS.example.co.uk"];
        let result = evaluate(&strict, input).unwrap();
        assert!(result.spf_aligned && result.dkim_aligned);
    }

    #[test]
    fn relaxed_alignment_respects_public_and_private_suffix_boundaries() {
        let record = Record::parse("v=DMARC1; p=reject").unwrap();
        for candidate in [
            "badexample.co.uk",
            "example.co.uk.other.org",
            "other.co.uk",
            "co.uk",
            ".example.co.uk",
            "a..example.co.uk",
            "a.example.co.uk..",
            "-a.example.co.uk",
            "a-.example.co.uk",
            "a@example.co.uk",
            "a.example.co.uk ",
            &format!("{}.example.co.uk", "a".repeat(64)),
        ] {
            let result = evaluate(
                &record,
                Request {
                    spf_pass: Some(candidate),
                    dkim_passes: &[candidate],
                    ..request()
                },
            )
            .unwrap();
            assert!(!result.passed(), "{candidate}");
        }
        let result = evaluate(
            &record,
            Request {
                from_domain: "one.github.io",
                policy_domain: "one.github.io",
                spf_pass: Some("two.github.io"),
                ..request()
            },
        )
        .unwrap();
        assert!(!result.passed());
    }

    #[test]
    fn only_inherited_policy_uses_sp() {
        let record = Record::parse("v=DMARC1; p=reject; sp=quarantine").unwrap();
        let mut input = request();
        assert_eq!(
            evaluate(&record, input).unwrap().disposition,
            Policy::Quarantine
        );
        input.policy_domain = "NEWS.example.co.uk.";
        assert_eq!(
            evaluate(&record, input).unwrap().disposition,
            Policy::Reject
        );
        input.from_domain = "a.news.example.co.uk";
        assert_eq!(
            evaluate(&record, input),
            Err(EvaluationError::InapplicablePolicy)
        );
        input.policy_domain = "badexample.co.uk";
        assert_eq!(
            evaluate(&record, input),
            Err(EvaluationError::InapplicablePolicy)
        );
    }

    #[test]
    fn invalid_author_domains_cannot_align_even_with_themselves() {
        let record = Record::parse("v=DMARC1; p=reject").unwrap();
        for name in [
            "",
            "co.uk",
            "localhost",
            "a..org",
            "example.org..",
            "192.0.2.1",
            &format!("{}example.org", "abc.".repeat(61)),
        ] {
            let input = Request {
                from_domain: name,
                policy_domain: name,
                spf_pass: Some(name),
                ..request()
            };
            assert_eq!(
                evaluate(&record, input),
                Err(EvaluationError::InvalidFromDomain)
            );
        }
    }

    #[test]
    fn sampling_changes_disposition_only() {
        let record = Record::parse("v=DMARC1; p=none; sp=reject; pct=025").unwrap();
        for sample_seed in 0..200 {
            let input = Request {
                sample_seed,
                ..request()
            };
            let result = evaluate(&record, input).unwrap();
            assert_eq!(result, evaluate(&record, input).unwrap());
            assert!(!result.passed());
            let selected = matches!(sample_seed, 0..=24 | 100..=124);
            assert_eq!(result.sampled, selected);
            assert_eq!(
                result.disposition,
                if selected {
                    Policy::Reject
                } else {
                    Policy::Quarantine
                }
            );
        }
        let zero = Record::parse("v=DMARC1; p=quarantine; pct=0").unwrap();
        let result = evaluate(&zero, request()).unwrap();
        assert!(!result.sampled && !result.passed());
        assert_eq!(result.disposition, Policy::None);
        let full = Record::parse("v=DMARC1; p=reject; pct=100").unwrap();
        let result = evaluate(
            &full,
            Request {
                sample_seed: u64::MAX,
                ..request()
            },
        )
        .unwrap();
        assert!(result.sampled);
        assert_eq!(result.disposition, Policy::Reject);
    }
}
