//! J01 Stage A (#1010). Audit the supplied Round 1 supplement in memory.
//! The host supplies the authenticated tenant, audit day, existing Classic
//! dates and independently authenticated owner snapshots. Completion also
//! requires a separate extract of the original records. No adoption or I/O.
#![forbid(unsafe_code)]

use setjoin_contracts::rfc3339;
use setjoin_http_wire::{input, query};
use std::collections::{BTreeMap, BTreeSet};

pub const FIRST_ROUND_SIZE: usize = 68;
const MAX_LABEL_BYTES: usize = 128;
const MAX_TEXT_BYTES: usize = 2048;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Disposition {
    Merge,
    KeepAsEvidence,
    NeedsDecision,
    ProposeNew,
}

impl Disposition {
    /// Owner review never adopts a requirement. Every Round 1 result is advisory.
    pub const fn can_assign_implementation(self) -> bool {
        match self {
            Self::Merge | Self::KeepAsEvidence | Self::NeedsDecision | Self::ProposeNew => false,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClassicDates<'a> {
    pub tenant_id: i64,
    pub retirement: Option<&'a str>,
    pub deprecation: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClassicLifecycle {
    Unrelated,
    /// Record disputed dates only in the observed difference.
    Conflict,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Evidence {
    Document,
    SyntheticComparison,
    DeviceCheckPending,
    Unverified,
}

/// Frozen evidence supplied by the host independently of the supplement
/// and owner review. A proposal can change without changing these facts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Original<'a> {
    pub tenant_id: i64,
    pub original_id: &'a str,
    pub app: &'a str,
    pub requirement: &'a str,
    pub source_url: &'a str,
    pub source_date: &'a str,
    pub product_version: &'a str,
    pub applicability: &'a str,
    pub evidence_url: &'a str,
    pub evidence: Evidence,
    pub expected: &'a str,
    pub actual: &'a str,
    pub difference: &'a str,
    pub classic_lifecycle: ClassicLifecycle,
    pub duplicate_of: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Candidate<'a> {
    pub tenant_id: i64,
    pub original_id: &'a str,
    pub app: &'a str,
    pub requirement: &'a str,
    pub source_url: &'a str,
    pub source_date: &'a str,
    pub product_version: &'a str,
    pub applicability: &'a str,
    pub evidence_url: &'a str,
    pub evidence: Evidence,
    pub expected: &'a str,
    pub actual: &'a str,
    pub difference: &'a str,
    pub classic_lifecycle: ClassicLifecycle,
    pub proposed: Disposition,
    /// Existing requirement ID, required only for a merge.
    pub duplicate_of: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OwnerSignOff<'a> {
    pub owner_id: i64,
    pub signed_on: &'a str,
    pub reviewed: Candidate<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Review<'a> {
    pub candidate: Candidate<'a>,
    pub sign_off: Option<OwnerSignOff<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditError {
    WrongCount,
    InvalidTenant,
    InvalidDate,
    InvalidId,
    DuplicateId,
    OriginalMismatch,
    InvalidSource,
    InvalidVersion,
    InvalidScope,
    InvalidEvidence,
    InvalidMergeTarget,
    InvalidSignOff,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Finding<'a> {
    pub candidate: &'a Candidate<'a>,
    pub disposition: Disposition,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Audit<'a> {
    pub classic: &'a ClassicDates<'a>,
    findings: BTreeMap<&'a str, Finding<'a>>,
}

impl<'a> Audit<'a> {
    pub fn findings(&self) -> &BTreeMap<&'a str, Finding<'a>> {
        &self.findings
    }

    /// Compare the whole extract even if some decisions are pending. Never
    /// infer roster coverage from the count of signed proposals alone.
    pub fn complete_for(&self, originals: &[Original<'_>]) -> Result<bool, AuditError> {
        if originals.len() != FIRST_ROUND_SIZE {
            return Err(AuditError::WrongCount);
        }
        let mut ids = BTreeSet::new();
        for original in originals {
            if original.tenant_id != self.classic.tenant_id {
                return Err(AuditError::InvalidTenant);
            }
            if !valid_id(original.original_id) {
                return Err(AuditError::InvalidId);
            }
            if !ids.insert(original.original_id) {
                return Err(AuditError::DuplicateId);
            }
            let finding = self
                .findings
                .get(original.original_id)
                .ok_or(AuditError::OriginalMismatch)?;
            if finding.candidate.facts() != *original {
                return Err(AuditError::OriginalMismatch);
            }
        }
        Ok(self
            .findings
            .values()
            .all(|finding| finding.disposition != Disposition::NeedsDecision))
    }
}

fn text(value: &str, limit: usize) -> bool {
    (1..=limit).contains(&value.len()) && value.trim() == value && !value.contains(char::is_control)
}

fn valid_id(id: &str) -> bool {
    (1..=MAX_LABEL_BYTES).contains(&id.len())
        && id.bytes().any(|b| b.is_ascii_alphanumeric())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
}

fn valid_day(day: &str) -> bool {
    day.len() == 10
        && !day.starts_with("0000")
        && rfc3339::parse_strict(&format!("{day}T00:00:00Z")).is_some()
}

// HTTPS citations with a DNS host. The authority never contains credentials.
fn valid_citation(url: &str) -> bool {
    if url.len() > MAX_TEXT_BYTES || !url.is_ascii() {
        return false;
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    let Some(host) = rest.split(['/', '?', '#']).next() else {
        return false;
    };
    scheme.eq_ignore_ascii_case("https")
        && input::domain(host).is_ok()
        && rest.matches('#').count() <= 1
        && host
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_alphabetic()))
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/?%#".contains(&b))
        && query::decode_query_component(rest)
            .is_some_and(|s| !s.contains(char::is_control) && !s.contains('\\'))
}

impl Candidate<'_> {
    fn facts(&self) -> Original<'_> {
        Original {
            tenant_id: self.tenant_id,
            original_id: self.original_id,
            app: self.app,
            requirement: self.requirement,
            source_url: self.source_url,
            source_date: self.source_date,
            product_version: self.product_version,
            applicability: self.applicability,
            evidence_url: self.evidence_url,
            evidence: self.evidence,
            expected: self.expected,
            actual: self.actual,
            difference: self.difference,
            classic_lifecycle: self.classic_lifecycle,
            duplicate_of: self.duplicate_of,
        }
    }

    fn validate(&self, as_of: &str) -> Result<(), AuditError> {
        if !valid_id(self.original_id) {
            return Err(AuditError::InvalidId);
        }
        if !valid_citation(self.source_url) {
            return Err(AuditError::InvalidSource);
        }
        if !valid_day(self.source_date) || self.source_date > as_of {
            return Err(AuditError::InvalidDate);
        }
        if !text(self.product_version, MAX_LABEL_BYTES) {
            return Err(AuditError::InvalidVersion);
        }
        if !text(self.app, MAX_LABEL_BYTES)
            || !text(self.requirement, MAX_TEXT_BYTES)
            || !text(self.applicability, MAX_TEXT_BYTES)
        {
            return Err(AuditError::InvalidScope);
        }
        if !valid_citation(self.evidence_url)
            || ![self.expected, self.actual, self.difference]
                .into_iter()
                .all(|v| text(v, MAX_TEXT_BYTES))
        {
            return Err(AuditError::InvalidEvidence);
        }
        match (self.proposed, self.duplicate_of) {
            (Disposition::Merge, Some(id)) if valid_id(id) && id != self.original_id => Ok(()),
            (Disposition::Merge, _) | (_, Some(_)) => Err(AuditError::InvalidMergeTarget),
            (_, None) => Ok(()),
        }
    }
}

impl Review<'_> {
    fn disposition(&self, as_of: &str) -> Result<Disposition, AuditError> {
        let Some(sign_off) = &self.sign_off else {
            return Ok(Disposition::NeedsDecision);
        };
        let candidate = &self.candidate;
        if sign_off.owner_id <= 0
            || !valid_day(sign_off.signed_on)
            || sign_off.signed_on < candidate.source_date
            || sign_off.signed_on > as_of
        {
            return Err(AuditError::InvalidSignOff);
        }
        if &sign_off.reviewed != candidate {
            sign_off.reviewed.validate(as_of)?;
            return Ok(Disposition::NeedsDecision);
        }
        if candidate.classic_lifecycle == ClassicLifecycle::Conflict
            || !matches!(
                candidate.evidence,
                Evidence::Document | Evidence::SyntheticComparison
            )
        {
            return Ok(Disposition::NeedsDecision);
        }
        Ok(candidate.proposed)
    }
}

/// Reject the whole roster on malformed provenance or repeated IDs across apps.
/// Valid but unresolved submissions stay visible for owner review. Use
/// [`Audit::complete_for`] with independent originals to establish coverage.
pub fn verify_roster<'a>(
    tenant_id: i64,
    as_of: &str,
    classic: &'a ClassicDates<'a>,
    reviews: &'a [Review<'a>],
) -> Result<Audit<'a>, AuditError> {
    if reviews.len() != FIRST_ROUND_SIZE {
        return Err(AuditError::WrongCount);
    }
    if tenant_id <= 0
        || classic.tenant_id != tenant_id
        || reviews.iter().any(|review| {
            review.candidate.tenant_id != tenant_id
                || review
                    .sign_off
                    .as_ref()
                    .is_some_and(|s| s.reviewed.tenant_id != tenant_id)
        })
    {
        return Err(AuditError::InvalidTenant);
    }
    if !valid_day(as_of)
        || !classic.retirement.is_none_or(valid_day)
        || !classic.deprecation.is_none_or(valid_day)
    {
        return Err(AuditError::InvalidDate);
    }
    let mut findings = BTreeMap::new();
    for review in reviews {
        let candidate = &review.candidate;
        candidate.validate(as_of)?;
        let finding = Finding {
            candidate,
            disposition: review.disposition(as_of)?,
        };
        if findings.insert(candidate.original_id, finding).is_some() {
            return Err(AuditError::DuplicateId);
        }
    }
    Ok(Audit { classic, findings })
}

#[cfg(test)]
mod tests {
    use super::*;

    const AS_OF: &str = "2024-06-15";
    const CLASSIC: ClassicDates<'static> = ClassicDates {
        tenant_id: 7,
        retirement: Some("2026-06-01"),
        deprecation: Some("2025-06-01"),
    };
    const SAMPLE: Candidate<'static> = Candidate {
        tenant_id: 7,
        original_id: "fixture-1",
        app: "Excel",
        requirement: "Retain the named range on reopen",
        source_url: "https://example.invalid/docs#range",
        source_date: "2024-02-29",
        product_version: "fixture-v1",
        applicability: "Desktop workbook with a sheet-local name",
        evidence_url: "https://example.invalid/evidence/1",
        evidence: Evidence::SyntheticComparison,
        expected: "Sheet-local name",
        actual: "Workbook-wide name",
        difference: "The scope changed",
        classic_lifecycle: ClassicLifecycle::Unrelated,
        proposed: Disposition::ProposeNew,
        duplicate_of: None,
    };

    fn signed(candidate: Candidate<'_>) -> Review<'_> {
        Review {
            candidate,
            sign_off: Some(OwnerSignOff {
                owner_id: 42,
                signed_on: AS_OF,
                reviewed: candidate,
            }),
        }
    }

    fn other_ids() -> Vec<String> {
        (2..=68).map(|n| format!("fixture-{n}")).collect()
    }

    fn roster<'a>(first: Review<'a>, ids: &'a [String]) -> Vec<Review<'a>> {
        std::iter::once(first)
            .chain(ids.iter().map(|id| {
                signed(Candidate {
                    original_id: id,
                    ..SAMPLE
                })
            }))
            .collect()
    }

    fn check(first: Review<'_>) -> Result<Disposition, AuditError> {
        let ids = other_ids();
        let reviews = roster(first, &ids);
        let audit = verify_roster(7, AS_OF, &CLASSIC, &reviews)?;
        assert_eq!(audit.findings().len(), 68);
        assert_eq!(audit.classic, &CLASSIC);
        let finding = audit
            .findings()
            .get(first.candidate.original_id)
            .ok_or(AuditError::InvalidId)?;
        assert_eq!(finding.candidate, &first.candidate);
        Ok(finding.disposition)
    }

    #[test]
    fn requires_exactly_68_distinct_original_ids_across_apps() {
        let ids = other_ids();
        let mut reviews = roster(signed(SAMPLE), &ids);
        assert!(verify_roster(7, AS_OF, &CLASSIC, &reviews).is_ok());
        reviews.push(signed(Candidate {
            original_id: "extra",
            ..SAMPLE
        }));
        assert_eq!(
            verify_roster(7, AS_OF, &CLASSIC, &reviews),
            Err(AuditError::WrongCount)
        );
        reviews.truncate(67);
        assert_eq!(
            verify_roster(7, AS_OF, &CLASSIC, &reviews),
            Err(AuditError::WrongCount)
        );
        let repeated = Candidate {
            app: "Word",
            original_id: "fixture-68",
            ..SAMPLE
        };
        assert_eq!(check(signed(repeated)), Err(AuditError::DuplicateId));
        assert_eq!(
            check(signed(Candidate {
                original_id: " ",
                ..SAMPLE
            })),
            Err(AuditError::InvalidId)
        );
    }

    #[test]
    fn rejects_missing_or_malformed_provenance() {
        for source_url in [
            "",
            "http://example.invalid",
            "https://",
            "https://user@example.invalid/",
            "https://bad..host",
            "https://example.invalid/#one#two",
            "https://example.invalid/%0a",
            "https://example.invalid/%zz",
        ] {
            assert_eq!(
                check(signed(Candidate {
                    source_url,
                    ..SAMPLE
                })),
                Err(AuditError::InvalidSource)
            );
        }
        for source_date in ["", "0000-01-01", "2023-02-29", "2024-06-16"] {
            assert_eq!(
                check(signed(Candidate {
                    source_date,
                    ..SAMPLE
                })),
                Err(AuditError::InvalidDate)
            );
        }
        for product_version in ["", " ", "v1\n2", &"x".repeat(129)] {
            assert_eq!(
                check(signed(Candidate {
                    product_version,
                    ..SAMPLE
                })),
                Err(AuditError::InvalidVersion)
            );
        }
        assert_eq!(
            check(signed(Candidate {
                applicability: " ",
                ..SAMPLE
            })),
            Err(AuditError::InvalidScope)
        );
        assert_eq!(
            check(signed(Candidate {
                evidence_url: "",
                ..SAMPLE
            })),
            Err(AuditError::InvalidEvidence)
        );
    }

    #[test]
    fn classic_conflict_preserves_both_dates_even_after_sign_off() {
        let conflict = Candidate {
            app: "Outlook Classic",
            classic_lifecycle: ClassicLifecycle::Conflict,
            expected: "Retirement 2026-06-01, deprecation 2025-06-01",
            actual: "Retirement 2025-01-01, deprecation 2024-01-01",
            difference: "Supplement claims earlier dates",
            ..SAMPLE
        };
        let mut review = signed(conflict);
        assert_eq!(check(review), Ok(Disposition::NeedsDecision));
        review.sign_off = None;
        assert_eq!(check(review), Ok(Disposition::NeedsDecision));
    }

    #[test]
    fn unadopted_recommendations_never_authorize_implementation() {
        for proposed in [
            Disposition::Merge,
            Disposition::KeepAsEvidence,
            Disposition::NeedsDecision,
            Disposition::ProposeNew,
        ] {
            let duplicate_of = (proposed == Disposition::Merge).then_some("existing-12");
            let review = signed(Candidate {
                proposed,
                duplicate_of,
                ..SAMPLE
            });
            assert_eq!(check(review), Ok(proposed));
            assert!(!proposed.can_assign_implementation());
        }
        for duplicate_of in [None, Some(" "), Some(SAMPLE.original_id)] {
            let candidate = Candidate {
                proposed: Disposition::Merge,
                duplicate_of,
                ..SAMPLE
            };
            assert_eq!(
                check(signed(candidate)),
                Err(AuditError::InvalidMergeTarget)
            );
        }
    }

    #[test]
    fn unsigned_changed_and_unverified_records_stay_pending() {
        let mut review = signed(SAMPLE);
        review.candidate.product_version = "fixture-v2";
        assert_eq!(check(review), Ok(Disposition::NeedsDecision));
        review.sign_off = None;
        assert_eq!(check(review), Ok(Disposition::NeedsDecision));
        for evidence in [Evidence::Unverified, Evidence::DeviceCheckPending] {
            assert_eq!(
                check(signed(Candidate { evidence, ..SAMPLE })),
                Ok(Disposition::NeedsDecision)
            );
        }
    }

    #[test]
    fn tenant_and_date_must_match_the_trusted_context() {
        let ids = other_ids();
        let reviews = roster(signed(SAMPLE), &ids);
        let foreign = ClassicDates {
            tenant_id: 8,
            ..CLASSIC
        };
        assert_eq!(
            verify_roster(0, AS_OF, &CLASSIC, &reviews),
            Err(AuditError::InvalidTenant)
        );
        assert_eq!(
            verify_roster(7, AS_OF, &foreign, &reviews),
            Err(AuditError::InvalidTenant)
        );
        assert_eq!(
            verify_roster(7, "2024-02-30", &CLASSIC, &reviews),
            Err(AuditError::InvalidDate)
        );
        let mut review = signed(SAMPLE);
        review.candidate.tenant_id = 8;
        assert_eq!(check(review), Err(AuditError::InvalidTenant));
        let mut foreign_review = signed(review.candidate);
        foreign_review.candidate = SAMPLE;
        assert_eq!(check(foreign_review), Err(AuditError::InvalidTenant));
        let mut malformed = signed(Candidate {
            product_version: "",
            ..SAMPLE
        });
        malformed.candidate = SAMPLE;
        assert_eq!(check(malformed), Err(AuditError::InvalidVersion));
        let mut stale = signed(SAMPLE);
        if let Some(sign_off) = &mut stale.sign_off {
            sign_off.signed_on = "2024-02-28";
        }
        assert_eq!(check(stale), Err(AuditError::InvalidSignOff));
    }
}
