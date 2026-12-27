//! RFC 2891 admission between control decoding and GAL sort/VLV planning.
//! Share one guard across all binds and segments of a tenant. Resolve scope,
//! usable indexes and effective read grants server-side for each search,
//! including continuations. Row visibility remains the directory's responsibility.
#![forbid(unsafe_code)]

use crate::address_list_eval::MAX_LITERAL_BYTES;
use crate::attr_redaction_acl::ReadGrants;
use crate::control_allowlist::{SortKey, MAX_OID_BYTES};
use crate::schema_attr_validator::validate_oid;
use crate::vlv_sort_plan::{Scope, SortKey as PlanKey, MAX_SORT_KEYS};
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub const MAX_CONCURRENT_SORTS: usize = 16;

/// Only mark indexes usable for the planner's default ordering. Missing
/// index evidence denies the field even when it is readable.
#[derive(Clone, Copy, Default)]
pub struct SortIndexes {
    pub display_name: bool,
    pub cn: bool,
    pub mail: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SortError {
    InvalidConfiguration,
    InvalidScope,
    InvalidKeyCount,
    AttributeDenied,
    DuplicateAttribute,
    InvalidRuleOid,
    UnsupportedRule,
    TenantBusy,
    AllocationFailed,
}

#[derive(Clone)]
pub struct TenantSortGuard {
    tenant_id: i64,
    slots: Arc<Semaphore>,
}

/// Hold through the sort and response write. Cancellation releases the slot.
#[must_use]
pub struct SortPermit {
    keys: Vec<PlanKey>,
    _slot: OwnedSemaphorePermit,
}

impl SortPermit {
    pub fn keys(&self) -> &[PlanKey] {
        &self.keys
    }
}

impl TenantSortGuard {
    pub fn new(tenant_id: i64, max_concurrent: usize) -> Result<Self, SortError> {
        if tenant_id <= 0 || !(1..=MAX_CONCURRENT_SORTS).contains(&max_concurrent) {
            return Err(SortError::InvalidConfiguration);
        }
        Ok(Self {
            tenant_id,
            slots: Arc::new(Semaphore::new(max_concurrent)),
        })
    }

    /// Pass the complete decoded SortKeyList and grants common to the entire
    /// candidate set. Ordering by a redacted field would reveal information.
    pub fn admit(
        &self,
        viewer: Scope<'_>,
        indexes: SortIndexes,
        grants: ReadGrants,
        requested: &[SortKey<'_>],
    ) -> Result<SortPermit, SortError> {
        if viewer.tenant_id != self.tenant_id || !viewer.abp_segment.is_some_and(valid_segment) {
            return Err(SortError::InvalidScope);
        }
        if !(1..=MAX_SORT_KEYS).contains(&requested.len()) {
            return Err(SortError::InvalidKeyCount);
        }

        // Exact ASCII names only. Options, OID aliases, secrets and unknown
        // fields all get the same refusal, even for privileged callers.
        let allowed = [
            ("displayName", indexes.display_name && grants.display_name),
            ("cn", indexes.cn && grants.cn),
            ("mail", indexes.mail && grants.mail),
        ];
        let mut keys = Vec::new();
        keys.try_reserve_exact(requested.len())
            .map_err(|_| SortError::AllocationFailed)?;
        for (position, key) in requested.iter().enumerate() {
            let name = key.attribute;
            if name.len() > MAX_OID_BYTES
                || !allowed
                    .iter()
                    .any(|&(field, enabled)| enabled && field.eq_ignore_ascii_case(name))
            {
                return Err(SortError::AttributeDenied);
            }
            if requested
                .iter()
                .take(position)
                .any(|prior| prior.attribute.eq_ignore_ascii_case(name))
            {
                return Err(SortError::DuplicateAttribute);
            }
            if let Some(rule) = key.ordering_rule {
                // The planner cannot implement explicit matching rules.
                // Never silently substitute its default comparison.
                return Err(if valid_rule_oid(rule) {
                    SortError::UnsupportedRule
                } else {
                    SortError::InvalidRuleOid
                });
            }
            keys.push(PlanKey::new(name, key.reverse).map_err(|_| SortError::AttributeDenied)?);
        }
        let slot = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| SortError::TenantBusy)?;
        Ok(SortPermit { keys, _slot: slot })
    }
}

fn valid_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment.len() <= MAX_LITERAL_BYTES
        && segment.trim() == segment
        && !segment.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '*' | '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}'
                        | '\u{2066}'..='\u{206f}' | '\u{feff}'
                )
        })
}

fn valid_rule_oid(rule: &str) -> bool {
    // The schema validator bounds bytes and checks canonical decimal arcs.
    // Require a numeric OID with valid root arcs, excluding descriptors.
    if validate_oid(rule).is_err() {
        return false;
    }
    let mut arcs = rule.split('.');
    match (arcs.next(), arcs.next()) {
        (Some("0" | "1"), Some(second)) => second.parse::<u8>().is_ok_and(|n| n <= 39),
        (Some("2"), Some(_)) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control_allowlist::{
        validate_controls, ControlScope, GalControl, RequestControl, SERVER_SIDE_SORT_OID,
    };
    use SortError::*;

    const VIEWER: Scope<'static> = Scope {
        tenant_id: 7,
        abp_segment: Some("north"),
    };
    const INDEXES: SortIndexes = SortIndexes {
        cn: true,
        display_name: true,
        mail: true,
    };

    fn grants() -> ReadGrants {
        ReadGrants {
            cn: true,
            display_name: true,
            mail: true,
            department: true,
            ..ReadGrants::default()
        }
    }

    fn key(attribute: &str) -> SortKey<'_> {
        SortKey {
            attribute,
            ordering_rule: None,
            reverse: false,
        }
    }

    #[test]
    fn decoded_list_preserves_priority_and_direction() {
        let request = RequestControl {
            oid: SERVER_SIDE_SORT_OID,
            criticality: true,
            value: Some(b"\x30\x20\x30\x06\x04\x04MAIL\x30\x07\x04\x02Cn\x81\x01\xff\x30\x0d\x04\x0bdisplayName"),
        };
        let decoded = validate_controls(&[request], ControlScope::User).unwrap();
        let GalControl::ServerSideSort(keys) = &decoded[0].control else {
            panic!("expected server-side sort");
        };
        let guard = TenantSortGuard::new(7, 1).unwrap();
        let permit = guard.admit(VIEWER, INDEXES, grants(), keys).unwrap();
        assert_eq!(
            permit.keys(),
            &[
                PlanKey::new("mail", false).unwrap(),
                PlanKey::new("cn", true).unwrap(),
                PlanKey::new("displayName", false).unwrap(),
            ]
        );
    }

    #[test]
    fn rejects_entire_list_for_secrets_options_aliases_and_unindexed_fields() {
        let guard = TenantSortGuard::new(7, 1).unwrap();
        for name in [
            "",
            "userPassword",
            "UNICODEpwd",
            "authPassword",
            "secret",
            "supplementalCredentials",
            "msDS-ManagedPassword",
            "2.5.4.35",
            "department",
            "unknown",
            "*",
            "cn;binary",
            "cn;lang-en",
            "2.5.4.3",
            " cn",
            "cn ",
            "сn",
            &"x".repeat(MAX_OID_BYTES + 1),
        ] {
            assert_eq!(
                guard
                    .admit(VIEWER, INDEXES, grants(), &[key("mail"), key(name)])
                    .err(),
                Some(AttributeDenied)
            );
        }
        let keys = [key("cn"), key("MaIl")];
        let missing = SortIndexes {
            mail: false,
            ..INDEXES
        };
        let denied = ReadGrants {
            mail: false,
            ..grants()
        };
        assert_eq!(
            guard.admit(VIEWER, missing, grants(), &keys).err(),
            Some(AttributeDenied)
        );
        assert_eq!(
            guard.admit(VIEWER, INDEXES, denied, &keys).err(),
            Some(AttributeDenied)
        );
        assert!(guard.admit(VIEWER, INDEXES, grants(), &keys).is_ok());
    }

    #[test]
    fn enforces_planner_limit_and_detects_nonadjacent_reverse_duplicates() {
        let guard = TenantSortGuard::new(7, 1).unwrap();
        let check = |keys: &[SortKey<'_>]| guard.admit(VIEWER, INDEXES, grants(), keys).err();
        assert_eq!(check(&[]), Some(InvalidKeyCount));
        assert_eq!(
            check(&[key("cn"), key("mail"), key("displayName"), key("cn")]),
            Some(InvalidKeyCount)
        );
        let reverse = SortKey {
            reverse: true,
            ..key("CN")
        };
        assert_eq!(
            check(&[key("cn"), key("mail"), reverse]),
            Some(DuplicateAttribute)
        );
    }

    #[test]
    fn malformed_and_unsupported_rules_never_fall_back_to_default_ordering() {
        let guard = TenantSortGuard::new(7, 1).unwrap();
        let check = |rule: &str| {
            let explicit = SortKey {
                ordering_rule: Some(rule),
                ..key("mail")
            };
            guard
                .admit(VIEWER, INDEXES, grants(), &[key("cn"), explicit])
                .err()
        };
        for rule in [
            "",
            "caseIgnoreOrderingMatch",
            "1",
            ".1",
            "1.",
            "1..2",
            "01.2",
            "1.02",
            "1.-2",
            "1.+2",
            "2.５",
            "1.2 ",
            "3.1",
            "0.40",
            "1.40",
        ] {
            assert_eq!(check(rule), Some(InvalidRuleOid));
        }
        let longest = format!("2.{}", "9".repeat(MAX_OID_BYTES - 2));
        for rule in ["0.0", "1.39", "2.5.13.3", "2.999.1", &longest] {
            assert_eq!(check(rule), Some(UnsupportedRule));
        }
        assert_eq!(check(&format!("{longest}0")), Some(InvalidRuleOid));
    }

    #[test]
    fn refuses_controls_and_direction_changes_in_every_text_field() {
        let guard = TenantSortGuard::new(7, 1).unwrap();
        for c in [
            '\0', '\n', '\u{85}', '\u{061c}', '\u{200e}', '\u{200f}', '\u{2028}', '\u{2029}',
            '\u{202a}', '\u{202e}', '\u{2066}', '\u{2069}', '\u{feff}',
        ] {
            let name = format!("c{c}n");
            let oid = format!("1.{c}2");
            let rule = SortKey {
                ordering_rule: Some(&oid),
                ..key("cn")
            };
            let viewer = Scope {
                abp_segment: Some(&name),
                ..VIEWER
            };
            assert_eq!(
                guard.admit(viewer, INDEXES, grants(), &[]).err(),
                Some(InvalidScope)
            );
            assert_eq!(
                guard.admit(VIEWER, INDEXES, grants(), &[key(&name)]).err(),
                Some(AttributeDenied)
            );
            assert_eq!(
                guard.admit(VIEWER, INDEXES, grants(), &[rule]).err(),
                Some(InvalidRuleOid)
            );
        }
    }

    #[test]
    fn validates_configuration_and_bound_scope_before_empty_requests() {
        for (tenant, limit) in [
            (0, 1),
            (-1, 1),
            (7, 0),
            (7, MAX_CONCURRENT_SORTS + 1),
            (7, usize::MAX),
        ] {
            assert_eq!(
                TenantSortGuard::new(tenant, limit).err(),
                Some(InvalidConfiguration)
            );
        }
        let guard = TenantSortGuard::new(7, MAX_CONCURRENT_SORTS).unwrap();
        let long = "x".repeat(MAX_LITERAL_BYTES + 1);
        for segment in [
            None,
            Some(""),
            Some(" north"),
            Some("n*"),
            Some(long.as_str()),
        ] {
            let viewer = Scope {
                abp_segment: segment,
                ..VIEWER
            };
            assert_eq!(
                guard.admit(viewer, INDEXES, grants(), &[]).err(),
                Some(InvalidScope)
            );
        }
        let foreign = Scope {
            tenant_id: 8,
            ..VIEWER
        };
        assert_eq!(
            guard.admit(foreign, INDEXES, grants(), &[key("cn")]).err(),
            Some(InvalidScope)
        );
    }

    #[test]
    fn clones_share_tenant_capacity_across_segments_until_permits_drop() {
        let guard = TenantSortGuard::new(7, 2).unwrap();
        let other_bind = guard.clone();
        let south = Scope {
            abp_segment: Some("south"),
            ..VIEWER
        };
        let keys = [key("cn")];
        let first = guard.admit(VIEWER, INDEXES, grants(), &keys).unwrap();
        let _second = other_bind.admit(south, INDEXES, grants(), &keys).unwrap();
        assert_eq!(
            guard.admit(VIEWER, INDEXES, grants(), &keys).err(),
            Some(TenantBusy)
        );
        let foreign = Scope {
            tenant_id: 8,
            ..VIEWER
        };
        let independent = TenantSortGuard::new(8, 1).unwrap();
        assert!(independent.admit(foreign, INDEXES, grants(), &keys).is_ok());
        drop(first);
        let _replacement = other_bind.admit(south, INDEXES, grants(), &keys).unwrap();
        assert_eq!(
            guard.admit(VIEWER, INDEXES, grants(), &keys).err(),
            Some(TenantBusy)
        );
    }
}
