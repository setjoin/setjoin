//! H04 Stage A (#1047). Verify one complete, immutable migration snapshot.
//! The host supplies the live scope and Unix time, authoritative inventory,
//! authenticated reviews and independent source probes. Never accept these
//! as self-attestations from an import. No grants, network calls or writes.
#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};

pub const MAX_IDENTITIES: usize = 10_000;
pub const MAX_ITEMS: usize = 100_000;
pub const MAX_NAME_BYTES: usize = 256;
pub const MAX_ENDPOINT_BYTES: usize = 2048;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Issue a new manifest ID whenever the source snapshot changes.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub manifest_id: u64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Principal {
    pub tenant_id: i64,
    pub id: i64,
}

#[derive(Clone, Copy)]
pub enum IdentityKind {
    Member,
    Guest { expires_at: i64 },
}

#[derive(Clone, Copy)]
pub struct SourceIdentity<'a> {
    pub scope: Scope,
    pub source_id: i64,
    pub display_name: &'a str,
    pub kind: IdentityKind,
}

/// A review of this exact pair of immutable IDs. The ordinary mapping
/// approval alone cannot resolve a name collision or an expired guest.
#[derive(Clone, Copy)]
pub struct MappingApproval {
    pub scope: Scope,
    pub source_id: i64,
    pub target: Principal,
    pub reviewer: Principal,
    pub name_collision_reviewed: bool,
    pub expired_guest_reviewed_at: Option<i64>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Protection {
    Unprotected,
    Recognized,
    Unrecognized,
}

#[derive(Clone, Copy)]
pub struct SourceItem {
    pub scope: Scope,
    pub item_id: i64,
    pub owner_source_id: i64,
    pub protection: Protection,
}

#[derive(Clone, Copy)]
pub struct Inventory<'a> {
    pub identities: &'a [SourceIdentity<'a>],
    pub items: &'a [SourceItem],
}

#[derive(Clone, Copy)]
pub struct Custody<'a> {
    pub custodian: Option<Principal>,
    pub lookup_endpoint: &'a str,
    pub review_expires_at: i64,
}

#[derive(Clone, Copy)]
pub enum Disposition<'a> {
    MigratePreserve,
    Convert,
    Reissue,
    RetainReadOnlyAtSource(Custody<'a>),
    Block,
}

#[derive(Clone, Copy)]
pub struct ItemDecision<'a> {
    pub scope: Scope,
    pub item_id: i64,
    pub disposition: Disposition<'a>,
    /// Explicit review of the protection for this item and disposition.
    pub protection_reviewer: Option<Principal>,
}

/// Current evidence from the trusted source, independent of the decision.
#[derive(Clone, Copy)]
pub struct LookupProbe<'a> {
    pub scope: Scope,
    pub item_id: i64,
    pub custodian: Principal,
    pub endpoint: &'a str,
    pub read_succeeded: bool,
    pub write_denied: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    InvalidTime,
    InvalidInventory,
    InvalidPrincipal,
    IdentityCollision,
    NameCollision,
    MissingApproval,
    ExpiredGuest,
    UnknownOwner,
    InvalidDecision,
    MissingDisposition,
    UnreviewedProtection,
    MissingCustodian,
    InvalidLookup,
    InvalidReviewExpiry,
    Blocked,
}

impl Scope {
    fn check(self, row: Scope) -> Result<(), Denial> {
        if self != row {
            return Err(Denial::InvalidScope);
        }
        Ok(())
    }

    fn check_principal(self, principal: Principal) -> Result<(), Denial> {
        if principal.tenant_id != self.tenant_id || principal.id <= 0 {
            return Err(Denial::InvalidPrincipal);
        }
        Ok(())
    }
}

fn valid_time(time: i64) -> bool {
    (1..=MAX_UNIX_SECONDS).contains(&time)
}

fn verify_identities(
    scope: Scope,
    now: i64,
    identities: &[SourceIdentity<'_>],
    approvals: &[MappingApproval],
) -> Result<HashSet<i64>, Denial> {
    let mut by_source = HashMap::new();
    let mut targets = HashSet::new();
    for approval in approvals {
        scope.check(approval.scope)?;
        scope.check_principal(approval.target)?;
        scope.check_principal(approval.reviewer)?;
        if approval.source_id <= 0 {
            return Err(Denial::InvalidPrincipal);
        }
        if by_source.insert(approval.source_id, approval).is_some()
            || !targets.insert(approval.target.id)
        {
            return Err(Denial::IdentityCollision);
        }
    }

    let mut sources = HashSet::new();
    let mut names = HashMap::new();
    for identity in identities {
        scope.check(identity.scope)?;
        let name = identity.display_name;
        if identity.source_id <= 0
            || name.len() > MAX_NAME_BYTES
            || name.trim().is_empty()
            || name.chars().any(char::is_control)
        {
            return Err(Denial::InvalidInventory);
        }
        if !sources.insert(identity.source_id) {
            return Err(Denial::IdentityCollision);
        }
        let approval = by_source
            .remove(&identity.source_id)
            .ok_or(Denial::MissingApproval)?;
        // Names only raise a review requirement. Never use them to find a target.
        let reviewed = approval.name_collision_reviewed;
        if names
            .insert(name.trim().to_lowercase(), reviewed)
            .is_some_and(|previous| !previous || !reviewed)
        {
            return Err(Denial::NameCollision);
        }
        let review = approval.expired_guest_reviewed_at;
        match identity.kind {
            IdentityKind::Guest { expires_at } if !valid_time(expires_at) => {
                return Err(Denial::InvalidTime);
            }
            IdentityKind::Guest { expires_at } if expires_at <= now => {
                let at = review.ok_or(Denial::ExpiredGuest)?;
                if !(expires_at..=now).contains(&at) {
                    return Err(Denial::ExpiredGuest);
                }
            }
            _ if review.is_some() => return Err(Denial::InvalidInventory),
            _ => {}
        }
    }
    if !by_source.is_empty() {
        return Err(Denial::InvalidInventory);
    }
    Ok(sources)
}

// Deliberately narrow HTTPS profile. Require a DNS host and an opaque path
// without credentials, query strings, fragments, escapes or dot segments.
fn valid_endpoint(endpoint: &str) -> bool {
    if endpoint.len() > MAX_ENDPOINT_BYTES {
        return false;
    }
    let Some((host, path)) = endpoint
        .strip_prefix("https://")
        .and_then(|s| s.split_once('/'))
    else {
        return false;
    };
    host.len() <= 253
        && host.rsplit_once('.').is_some_and(|(_, suffix)| {
            suffix.len() >= 2 && suffix.bytes().all(|b| b.is_ascii_alphabetic())
        })
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && path.split('/').all(|segment| {
            !matches!(segment, "" | "." | "..")
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        })
}

/// Only a complete success admits the supplied plan at this instant.
/// Recheck at cutover with fresh evidence. No partial approvals escape.
pub fn verify_cutover(
    scope: Scope,
    now: i64,
    inventory: Inventory<'_>,
    approvals: &[MappingApproval],
    decisions: &[ItemDecision<'_>],
    probes: &[LookupProbe<'_>],
) -> Result<(), Denial> {
    if scope.tenant_id <= 0 || scope.manifest_id == 0 {
        return Err(Denial::InvalidScope);
    }
    if !valid_time(now) {
        return Err(Denial::InvalidTime);
    }
    if !(1..=MAX_IDENTITIES).contains(&inventory.identities.len())
        || !(1..=MAX_ITEMS).contains(&inventory.items.len())
        || approvals.len() > MAX_IDENTITIES
        || decisions.len() > MAX_ITEMS
        || probes.len() > MAX_ITEMS
    {
        return Err(Denial::InvalidInventory);
    }
    let owners = verify_identities(scope, now, inventory.identities, approvals)?;
    let mut items = HashMap::new();
    for item in inventory.items {
        scope.check(item.scope)?;
        if !owners.contains(&item.owner_source_id) {
            return Err(Denial::UnknownOwner);
        }
        if item.item_id <= 0 || items.insert(item.item_id, item.protection).is_some() {
            return Err(Denial::InvalidInventory);
        }
    }

    let mut lookups = HashMap::new();
    for probe in probes {
        scope.check(probe.scope)?;
        if probe.endpoint.len() > MAX_ENDPOINT_BYTES
            || lookups.insert(probe.item_id, probe).is_some()
        {
            return Err(Denial::InvalidLookup);
        }
    }

    for decision in decisions {
        scope.check(decision.scope)?;
        let protection = items
            .remove(&decision.item_id)
            .ok_or(Denial::InvalidDecision)?;
        match decision.disposition {
            Disposition::Block => return Err(Denial::Blocked),
            Disposition::RetainReadOnlyAtSource(custody) => {
                let custodian = custody.custodian.ok_or(Denial::MissingCustodian)?;
                scope.check_principal(custodian)?;
                if !valid_time(custody.review_expires_at) || custody.review_expires_at <= now {
                    return Err(Denial::InvalidReviewExpiry);
                }
                let probe = lookups
                    .remove(&decision.item_id)
                    .ok_or(Denial::InvalidLookup)?;
                if probe.custodian != custodian
                    || !probe.read_succeeded
                    || !probe.write_denied
                    || !valid_endpoint(custody.lookup_endpoint)
                    || probe.endpoint != custody.lookup_endpoint
                {
                    return Err(Denial::InvalidLookup);
                }
            }
            Disposition::MigratePreserve | Disposition::Convert | Disposition::Reissue => {}
        }
        if let Some(reviewer) = decision.protection_reviewer {
            scope.check_principal(reviewer)?;
        } else if protection == Protection::Unrecognized {
            return Err(Denial::UnreviewedProtection);
        }
    }
    if !items.is_empty() {
        return Err(Denial::MissingDisposition);
    }
    if !lookups.is_empty() {
        return Err(Denial::InvalidLookup);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Disposition::*;

    const SCOPE: Scope = Scope {
        tenant_id: 1,
        manifest_id: 2,
    };
    const NOW: i64 = 100;
    const REVIEWER: Principal = Principal {
        tenant_id: 1,
        id: 3,
    };
    const IDENTITY: SourceIdentity<'static> = SourceIdentity {
        scope: SCOPE,
        source_id: 4,
        display_name: "Alex Chen",
        kind: IdentityKind::Member,
    };
    const APPROVAL: MappingApproval = MappingApproval {
        scope: SCOPE,
        source_id: IDENTITY.source_id,
        target: Principal {
            tenant_id: 1,
            id: 5,
        },
        reviewer: REVIEWER,
        name_collision_reviewed: false,
        expired_guest_reviewed_at: None,
    };
    const ITEM: SourceItem = SourceItem {
        scope: SCOPE,
        item_id: 6,
        owner_source_id: IDENTITY.source_id,
        protection: Protection::Recognized,
    };
    const INVENTORY: Inventory<'static> = Inventory {
        identities: &[IDENTITY],
        items: &[ITEM],
    };
    const DECISION: ItemDecision<'static> = ItemDecision {
        scope: SCOPE,
        item_id: ITEM.item_id,
        disposition: MigratePreserve,
        protection_reviewer: None,
    };
    const CUSTODIAN: Principal = Principal {
        tenant_id: 1,
        id: 7,
    };
    const CUSTODY: Custody<'static> = Custody {
        custodian: Some(CUSTODIAN),
        lookup_endpoint: "https://archive.example/items/6",
        review_expires_at: 101,
    };
    const PROBE: LookupProbe<'static> = LookupProbe {
        scope: SCOPE,
        item_id: ITEM.item_id,
        custodian: CUSTODIAN,
        endpoint: CUSTODY.lookup_endpoint,
        read_succeeded: true,
        write_denied: true,
    };

    fn mappings(
        identities: &[SourceIdentity<'_>],
        approvals: &[MappingApproval],
    ) -> Result<(), Denial> {
        let inventory = Inventory {
            identities,
            ..INVENTORY
        };
        verify_cutover(SCOPE, NOW, inventory, approvals, &[DECISION], &[])
    }

    fn retain(custody: Custody<'_>, probes: &[LookupProbe<'_>]) -> Result<(), Denial> {
        let decision = ItemDecision {
            disposition: RetainReadOnlyAtSource(custody),
            ..DECISION
        };
        verify_cutover(SCOPE, NOW, INVENTORY, &[APPROVAL], &[decision], probes)
    }

    #[test]
    fn duplicate_names_require_review_of_both_distinct_id_pairs() {
        let first = MappingApproval {
            name_collision_reviewed: true,
            ..APPROVAL
        };
        let second = MappingApproval {
            source_id: 8,
            target: Principal {
                id: 9,
                ..first.target
            },
            ..first
        };
        for display_name in ["Alex Chen", "  ALEX chen "] {
            let other = SourceIdentity {
                source_id: 8,
                display_name,
                ..IDENTITY
            };
            let identities = [IDENTITY, other];
            assert_eq!(
                mappings(&identities, &[first]),
                Err(Denial::MissingApproval)
            );
            assert_eq!(
                mappings(&identities, &[APPROVAL, second]),
                Err(Denial::NameCollision)
            );
            assert_eq!(
                mappings(&[other, IDENTITY], &[APPROVAL, second]),
                Err(Denial::NameCollision)
            );
            assert_eq!(mappings(&identities, &[second, first]), Ok(()));
            let merged = MappingApproval {
                target: first.target,
                ..second
            };
            assert_eq!(
                mappings(&identities, &[first, merged]),
                Err(Denial::IdentityCollision)
            );
        }
    }

    #[test]
    fn conflicting_immutable_ids_never_select_a_winner() {
        let other = SourceIdentity {
            display_name: "Robin",
            ..IDENTITY
        };
        let conflicting = MappingApproval {
            target: CUSTODIAN,
            ..APPROVAL
        };
        let extra = MappingApproval {
            source_id: 8,
            ..conflicting
        };
        assert_eq!(
            mappings(&[IDENTITY], &[APPROVAL, extra]),
            Err(Denial::InvalidInventory)
        );
        assert_eq!(
            mappings(&[IDENTITY, other], &[APPROVAL]),
            Err(Denial::IdentityCollision)
        );
        assert_eq!(
            mappings(&[IDENTITY], &[APPROVAL, conflicting]),
            Err(Denial::IdentityCollision)
        );
        assert_eq!(mappings(&[IDENTITY], &[]), Err(Denial::MissingApproval));
    }

    #[test]
    fn expired_guest_needs_explicit_review_after_expiry() {
        let guest = |expires_at| SourceIdentity {
            kind: IdentityKind::Guest { expires_at },
            ..IDENTITY
        };
        assert_eq!(mappings(&[guest(101)], &[APPROVAL]), Ok(()));
        assert_eq!(mappings(&[guest(0)], &[APPROVAL]), Err(Denial::InvalidTime));
        for expired_guest_reviewed_at in [None, Some(99), Some(101)] {
            let approval = MappingApproval {
                expired_guest_reviewed_at,
                ..APPROVAL
            };
            assert_eq!(
                mappings(&[guest(NOW)], &[approval]),
                Err(Denial::ExpiredGuest)
            );
        }
        let reviewed = MappingApproval {
            expired_guest_reviewed_at: Some(98),
            ..APPROVAL
        };
        assert_eq!(mappings(&[guest(95)], &[reviewed]), Ok(()));
    }

    #[test]
    fn guest_mapping_is_rechecked_at_the_expiry_instant() {
        let guest = SourceIdentity {
            kind: IdentityKind::Guest { expires_at: NOW },
            ..IDENTITY
        };
        let inventory = Inventory {
            identities: &[guest],
            ..INVENTORY
        };
        let check = |now, expired_guest_reviewed_at| {
            let approval = MappingApproval {
                expired_guest_reviewed_at,
                ..APPROVAL
            };
            verify_cutover(SCOPE, now, inventory, &[approval], &[DECISION], &[])
        };

        assert_eq!(check(NOW - 1, None), Ok(()));
        assert_eq!(check(NOW - 1, Some(NOW - 1)), Err(Denial::InvalidInventory));
        assert_eq!(check(NOW, None), Err(Denial::ExpiredGuest));
        assert_eq!(check(NOW, Some(NOW)), Ok(()));
        assert_eq!(check(NOW + 1, Some(NOW)), Ok(()));
        assert_eq!(check(NOW + 1, Some(NOW + 1)), Ok(()));
    }

    #[test]
    fn unrecognized_protection_needs_item_specific_review_even_for_retention() {
        let protected = SourceItem {
            protection: Protection::Unrecognized,
            ..ITEM
        };
        let inventory = Inventory {
            items: &[protected],
            ..INVENTORY
        };
        for disposition in [
            MigratePreserve,
            Convert,
            Reissue,
            RetainReadOnlyAtSource(CUSTODY),
        ] {
            let probes: &[LookupProbe<'_>] = if matches!(disposition, RetainReadOnlyAtSource(_)) {
                &[PROBE]
            } else {
                &[]
            };
            let check = |protection_reviewer| {
                let decision = ItemDecision {
                    disposition,
                    protection_reviewer,
                    ..DECISION
                };
                verify_cutover(SCOPE, NOW, inventory, &[APPROVAL], &[decision], probes)
            };
            assert_eq!(check(None), Err(Denial::UnreviewedProtection));
            let foreign = Principal {
                tenant_id: 2,
                ..REVIEWER
            };
            assert_eq!(check(Some(foreign)), Err(Denial::InvalidPrincipal));
            assert_eq!(check(Some(REVIEWER)), Ok(()));
        }
    }

    #[test]
    fn missing_custodian_blocks_the_whole_cutover_even_with_a_successful_probe() {
        let second = SourceItem {
            item_id: 10,
            ..ITEM
        };
        let inventory = Inventory {
            items: &[ITEM, second],
            ..INVENTORY
        };
        let custody = Custody {
            custodian: None,
            ..CUSTODY
        };
        let retained = ItemDecision {
            item_id: second.item_id,
            disposition: RetainReadOnlyAtSource(custody),
            ..DECISION
        };
        let probe = LookupProbe {
            item_id: second.item_id,
            ..PROBE
        };
        assert_eq!(
            verify_cutover(
                SCOPE,
                NOW,
                inventory,
                &[APPROVAL],
                &[DECISION, retained],
                &[probe]
            ),
            Err(Denial::MissingCustodian)
        );
    }

    #[test]
    fn retention_requires_unexpired_review_and_an_exact_read_only_probe() {
        assert_eq!(retain(CUSTODY, &[PROBE]), Ok(()));
        for review_expires_at in [0, 99, NOW, i64::MAX] {
            let custody = Custody {
                review_expires_at,
                ..CUSTODY
            };
            assert_eq!(retain(custody, &[PROBE]), Err(Denial::InvalidReviewExpiry));
        }
        assert_eq!(retain(CUSTODY, &[]), Err(Denial::InvalidLookup));
        assert_eq!(retain(CUSTODY, &[PROBE, PROBE]), Err(Denial::InvalidLookup));
        for probe in [
            LookupProbe {
                read_succeeded: false,
                ..PROBE
            },
            LookupProbe {
                write_denied: false,
                ..PROBE
            },
            LookupProbe {
                custodian: REVIEWER,
                ..PROBE
            },
            LookupProbe {
                item_id: 10,
                ..PROBE
            },
            LookupProbe {
                endpoint: "https://archive.example/items/7",
                ..PROBE
            },
        ] {
            assert_eq!(retain(CUSTODY, &[probe]), Err(Denial::InvalidLookup));
        }
    }

    #[test]
    fn even_matching_probe_text_cannot_bypass_endpoint_validation() {
        let oversized = format!("https://archive.example/{}", "x".repeat(MAX_ENDPOINT_BYTES));
        for endpoint in [
            "",
            "http://archive.example/items/6",
            "https://user@archive.example/items/6",
            "https://archive.example/",
            "https://archive.example/../6",
            "https://archive.example/6?token=x",
            oversized.as_str(),
        ] {
            let custody = Custody {
                lookup_endpoint: endpoint,
                ..CUSTODY
            };
            let probe = LookupProbe { endpoint, ..PROBE };
            assert_eq!(retain(custody, &[probe]), Err(Denial::InvalidLookup));
        }
    }

    #[test]
    fn require_one_decision_per_known_item_and_enforce_block() {
        let check = |items: &[SourceItem], decisions: &[ItemDecision<'_>]| {
            let inventory = Inventory { items, ..INVENTORY };
            verify_cutover(SCOPE, NOW, inventory, &[APPROVAL], decisions, &[])
        };
        let blocked = ItemDecision {
            disposition: Block,
            ..DECISION
        };
        let orphan = SourceItem {
            owner_source_id: 99,
            ..ITEM
        };
        let another = SourceItem {
            item_id: 10,
            ..ITEM
        };
        let converted = ItemDecision {
            item_id: 10,
            disposition: Convert,
            ..DECISION
        };
        assert_eq!(check(&[ITEM, another], &[converted, DECISION]), Ok(()));
        assert_eq!(
            check(&[ITEM, another], &[converted]),
            Err(Denial::MissingDisposition)
        );
        assert_eq!(check(&[ITEM], &[converted]), Err(Denial::InvalidDecision));
        assert_eq!(check(&[ITEM], &[blocked]), Err(Denial::Blocked));
        assert_eq!(check(&[ITEM], &[]), Err(Denial::MissingDisposition));
        assert_eq!(
            check(&[ITEM], &[DECISION, DECISION]),
            Err(Denial::InvalidDecision)
        );
        assert_eq!(
            check(&[ITEM, ITEM], &[DECISION]),
            Err(Denial::InvalidInventory)
        );
        assert_eq!(check(&[orphan], &[DECISION]), Err(Denial::UnknownOwner));
    }

    #[test]
    fn check_tenant_and_manifest_on_rows_and_nested_principals() {
        let foreign = Principal {
            tenant_id: 2,
            ..REVIEWER
        };
        for approval in [
            MappingApproval {
                target: foreign,
                ..APPROVAL
            },
            MappingApproval {
                reviewer: foreign,
                ..APPROVAL
            },
        ] {
            assert_eq!(
                mappings(&[IDENTITY], &[approval]),
                Err(Denial::InvalidPrincipal)
            );
        }
        let custody = Custody {
            custodian: Some(foreign),
            ..CUSTODY
        };
        assert_eq!(retain(custody, &[PROBE]), Err(Denial::InvalidPrincipal));
        for scope in [
            Scope {
                tenant_id: 2,
                ..SCOPE
            },
            Scope {
                manifest_id: 3,
                ..SCOPE
            },
        ] {
            let identity = SourceIdentity { scope, ..IDENTITY };
            let approval = MappingApproval { scope, ..APPROVAL };
            let probe = LookupProbe { scope, ..PROBE };
            let item = SourceItem { scope, ..ITEM };
            let inventory = Inventory {
                items: &[item],
                ..INVENTORY
            };
            assert_eq!(
                verify_cutover(SCOPE, NOW, inventory, &[APPROVAL], &[DECISION], &[]),
                Err(Denial::InvalidScope)
            );
            assert_eq!(
                mappings(&[identity], &[APPROVAL]),
                Err(Denial::InvalidScope)
            );
            assert_eq!(
                mappings(&[IDENTITY], &[approval]),
                Err(Denial::InvalidScope)
            );
            assert_eq!(retain(CUSTODY, &[probe]), Err(Denial::InvalidScope));
            let decision = ItemDecision { scope, ..DECISION };
            assert_eq!(
                verify_cutover(SCOPE, NOW, INVENTORY, &[APPROVAL], &[decision], &[]),
                Err(Denial::InvalidScope)
            );
        }
    }

    #[test]
    fn reject_invalid_scope_empty_or_oversize_inputs_and_bad_names() {
        let zero = Scope {
            tenant_id: 0,
            ..SCOPE
        };
        assert_eq!(
            verify_cutover(zero, NOW, INVENTORY, &[APPROVAL], &[DECISION], &[]),
            Err(Denial::InvalidScope)
        );
        assert_eq!(
            verify_cutover(SCOPE, 0, INVENTORY, &[APPROVAL], &[DECISION], &[]),
            Err(Denial::InvalidTime)
        );
        assert_eq!(mappings(&[], &[]), Err(Denial::InvalidInventory));
        let empty = Inventory {
            items: &[],
            ..INVENTORY
        };
        assert_eq!(
            verify_cutover(SCOPE, NOW, empty, &[APPROVAL], &[], &[]),
            Err(Denial::InvalidInventory)
        );
        let large = vec![IDENTITY; MAX_IDENTITIES + 1];
        assert_eq!(mappings(&large, &[APPROVAL]), Err(Denial::InvalidInventory));
        // An oversized inventory must fail before trying to resolve owners.
        let large_items = vec![
            SourceItem {
                owner_source_id: 99,
                ..ITEM
            };
            MAX_ITEMS + 1
        ];
        let inventory = Inventory {
            items: &large_items,
            ..INVENTORY
        };
        assert_eq!(
            verify_cutover(SCOPE, NOW, inventory, &[APPROVAL], &[DECISION], &[]),
            Err(Denial::InvalidInventory)
        );
        let long_name = "x".repeat(MAX_NAME_BYTES + 1);
        for display_name in [" ", "bad\nname", long_name.as_str()] {
            let identity = SourceIdentity {
                display_name,
                ..IDENTITY
            };
            assert_eq!(
                mappings(&[identity], &[APPROVAL]),
                Err(Denial::InvalidInventory)
            );
        }
    }
}
