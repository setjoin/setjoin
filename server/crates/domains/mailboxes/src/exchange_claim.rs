//! Pure checks for one Exchange capability. SQL owns authorization, registry
//! binding and selection of current evidence. Pass the same instant to every
//! row in a snapshot and revalidate stored decisions when resolving them.
#![forbid(unsafe_code)]

use setjoin_contracts::rfc3339::{parse_strict, StrictParts};
use std::{str::FromStr, time::SystemTime};

/// Check the wire format and PostgreSQL's numeric time zone and year bounds.
/// The reducer compares the instant with its own statement clock.
pub fn parse_waiver_expiry(raw: &str) -> Option<StrictParts> {
    parse_strict(raw).filter(|p| p.year > 0 && p.offset_secs.abs() < 16 * 3600)
}

/// Declaration order matches the registry's mapping ceiling.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Mapping {
    None,
    Alternative,
    Transformed,
    Native,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Pending,
    Rejected,
    Accepted,
    Waived,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Evidence {
    Missing,
    Stale,
    T0,
    T1,
    T2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Claim {
    Excluded,
    Unsupported,
    Unassessed,
    Experimental,
    Provisional,
    Supported,
}

macro_rules! parse_tokens {
    ($kind:ident { $($token:literal => $variant:ident),+ $(,)? }) => {
        impl FromStr for $kind {
            type Err = &'static str;

            fn from_str(raw: &str) -> Result<Self, Self::Err> {
                match raw {
                    $($token => Ok(Self::$variant),)+
                    _ => Err(concat!("invalid Exchange ", stringify!($kind))),
                }
            }
        }
    };
}

parse_tokens!(Mapping {
    "none" => None,
    "alternative" => Alternative,
    "transformed" => Transformed,
    "native" => Native,
});
parse_tokens!(Decision {
    "pending" => Pending,
    "rejected" => Rejected,
    "accepted" => Accepted,
    "waived" => Waived,
});
parse_tokens!(Evidence {
    "unassessed" => Missing,
    "stale" => Stale,
    "T0" => T0,
    "T1" => T1,
    "T2" => T2,
});
parse_tokens!(Claim {
    "excluded" => Excluded,
    "unsupported" => Unsupported,
    "unassessed" => Unassessed,
    "experimental" => Experimental,
    "provisional" => Provisional,
    "supported" => Supported,
});

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvalidClaim {
    MappingAboveMaximum,
    MissingExpiry,
    UnexpectedExpiry,
    ExpiredWaiver,
    StaleEvidence,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Assessment {
    pub mapping: Mapping,
    pub decision: Decision,
    pub waiver_expires_at: Option<SystemTime>,
}

impl Assessment {
    pub fn validate(self, mapping_maximum: Mapping, now: SystemTime) -> Result<(), InvalidClaim> {
        if self.mapping > mapping_maximum {
            return Err(InvalidClaim::MappingAboveMaximum);
        }
        match (self.decision, self.waiver_expires_at) {
            (Decision::Waived, None) => Err(InvalidClaim::MissingExpiry),
            (Decision::Waived, Some(expiry)) if expiry <= now => Err(InvalidClaim::ExpiredWaiver),
            (Decision::Waived, Some(_)) | (_, None) => Ok(()),
            (_, Some(_)) => Err(InvalidClaim::UnexpectedExpiry),
        }
    }

    /// A failed check on a stored decision must block the claim as stale.
    /// Even a current waiver requires evidence and can only reach experimental.
    pub fn resolve(
        self,
        mapping_maximum: Mapping,
        claim_maximum: Claim,
        evidence: Evidence,
        now: SystemTime,
    ) -> Result<Claim, InvalidClaim> {
        self.validate(mapping_maximum, now)?;
        if matches!(self.decision, Decision::Pending | Decision::Rejected) {
            return Ok(Claim::Unassessed);
        }
        match evidence {
            Evidence::Missing => return Ok(Claim::Unassessed),
            Evidence::Stale => return Err(InvalidClaim::StaleEvidence),
            _ => {}
        }
        Ok(match claim_maximum {
            Claim::Excluded | Claim::Unsupported | Claim::Unassessed => claim_maximum,
            _ if self.decision == Decision::Waived || evidence == Evidence::T0 => {
                Claim::Experimental
            }
            Claim::Supported if evidence == Evidence::T2 => Claim::Supported,
            Claim::Supported | Claim::Provisional => Claim::Provisional,
            Claim::Experimental => Claim::Experimental,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    const ACCEPTED: Assessment = Assessment {
        mapping: Mapping::Alternative,
        decision: Decision::Accepted,
        waiver_expires_at: None,
    };

    fn waiver() -> Assessment {
        Assessment {
            decision: Decision::Waived,
            waiver_expires_at: Some(UNIX_EPOCH + Duration::from_micros(1)),
            ..ACCEPTED
        }
    }

    #[test]
    fn expiry_requires_a_strict_timestamp_representable_by_postgres() {
        assert!(parse_waiver_expiry("2099-01-01T00:00:00Z").is_some());
        let parts = parse_waiver_expiry("2028-02-29T12:34:56.123456-03:30").unwrap();
        assert_eq!(parts.offset_secs, -12600);
        assert_eq!(parts.nanosecond, 123456000);
        for invalid in [
            "2099-01-01",
            "tomorrow",
            "infinity",
            "0000-01-01T00:00:00Z",
            "2099-02-29T00:00:00Z",
            "2099-01-01 00:00:00Z",
            "2099-01-01T00:00:00",
            "2099-01-01T00:00:00+16:00",
        ] {
            assert_eq!(parse_waiver_expiry(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn registry_and_decision_tokens_are_exact() {
        assert_eq!("alternative".parse(), Ok(Mapping::Alternative));
        assert_eq!("waived".parse(), Ok(Decision::Waived));
        assert_eq!("T0".parse(), Ok(Evidence::T0));
        assert_eq!("experimental".parse(), Ok(Claim::Experimental));
        assert!("Native".parse::<Mapping>().is_err());
        assert!("waived ".parse::<Decision>().is_err());
        assert!("t0".parse::<Evidence>().is_err());
        assert!("unknown".parse::<Claim>().is_err());
    }

    #[test]
    fn waiver_is_rechecked_at_and_after_expiry() {
        let decision = waiver();
        assert_eq!(decision.validate(Mapping::Native, UNIX_EPOCH), Ok(()));
        for elapsed in [1, 2] {
            let now = UNIX_EPOCH + Duration::from_micros(elapsed);
            assert_eq!(
                decision.resolve(Mapping::Native, Claim::Supported, Evidence::T0, now),
                Err(InvalidClaim::ExpiredWaiver)
            );
        }
    }

    #[test]
    fn only_waivers_have_expiry() {
        let missing = Assessment {
            waiver_expires_at: None,
            ..waiver()
        };
        assert_eq!(
            missing.validate(Mapping::Native, UNIX_EPOCH),
            Err(InvalidClaim::MissingExpiry)
        );
        for decision in [Decision::Accepted, Decision::Pending, Decision::Rejected] {
            let unexpected = Assessment {
                decision,
                ..waiver()
            };
            assert_eq!(
                unexpected.validate(Mapping::Native, UNIX_EPOCH),
                Err(InvalidClaim::UnexpectedExpiry)
            );
        }
    }

    #[test]
    fn every_mapping_pair_is_checked_even_for_waivers() {
        let mappings = [
            Mapping::None,
            Mapping::Alternative,
            Mapping::Transformed,
            Mapping::Native,
        ];
        for (limit, maximum) in mappings.into_iter().enumerate() {
            for (rank, mapping) in mappings.into_iter().enumerate() {
                for base in [ACCEPTED, waiver()] {
                    let row = Assessment { mapping, ..base };
                    let expected = if rank > limit {
                        Err(InvalidClaim::MappingAboveMaximum)
                    } else {
                        Ok(())
                    };
                    assert_eq!(row.validate(maximum, UNIX_EPOCH), expected);
                }
            }
        }
    }

    #[test]
    fn waivers_never_raise_a_registry_ceiling() {
        use Claim::*;
        for (maximum, expected) in [
            (Excluded, Excluded),
            (Unsupported, Unsupported),
            (Unassessed, Unassessed),
            (Experimental, Experimental),
            (Provisional, Experimental),
            (Supported, Experimental),
        ] {
            for tier in [Evidence::T0, Evidence::T1, Evidence::T2] {
                assert_eq!(
                    waiver().resolve(Mapping::Alternative, maximum, tier, UNIX_EPOCH),
                    Ok(expected)
                );
            }
        }
    }

    #[test]
    fn accepted_claims_require_both_evidence_and_registry_admission() {
        use Claim::*;
        for (maximum, expected) in [
            (Excluded, [Excluded; 3]),
            (Unsupported, [Unsupported; 3]),
            (Unassessed, [Unassessed; 3]),
            (Experimental, [Experimental; 3]),
            (Provisional, [Experimental, Provisional, Provisional]),
            (Supported, [Experimental, Provisional, Supported]),
        ] {
            let actual = [Evidence::T0, Evidence::T1, Evidence::T2]
                .map(|tier| ACCEPTED.resolve(Mapping::Alternative, maximum, tier, UNIX_EPOCH));
            assert_eq!(actual, expected.map(Ok));
        }
    }

    #[test]
    fn no_claim_without_a_decision_and_current_evidence() {
        for decision in [Decision::Pending, Decision::Rejected] {
            let row = Assessment {
                decision,
                ..ACCEPTED
            };
            assert_eq!(
                row.resolve(Mapping::Native, Claim::Supported, Evidence::T2, UNIX_EPOCH),
                Ok(Claim::Unassessed)
            );
        }
        for row in [ACCEPTED, waiver()] {
            assert_eq!(
                row.resolve(
                    Mapping::Native,
                    Claim::Supported,
                    Evidence::Missing,
                    UNIX_EPOCH
                ),
                Ok(Claim::Unassessed)
            );
            assert_eq!(
                row.resolve(
                    Mapping::Native,
                    Claim::Supported,
                    Evidence::Stale,
                    UNIX_EPOCH
                ),
                Err(InvalidClaim::StaleEvidence)
            );
        }
    }
}
