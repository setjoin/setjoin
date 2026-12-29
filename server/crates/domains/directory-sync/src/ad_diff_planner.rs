//! Pure, all-or-nothing AD reconciliation for one source. Supply the complete
//! Setjoin ownership inventory, including disabled and locally managed accounts.
//! No address grants identity. Only an immutable objectGUID can select a user.
#![forbid(unsafe_code)]

use crate::proxy_addresses::ProxyAddress;
use std::collections::{BTreeMap, BTreeSet};

/// AD binary byte order, as returned by `ad::guid_from_string`.
pub type ObjectGuid = [u8; 16];

/// Per inventory or AD batch (including tombstones). Never truncate a snapshot.
pub const MAX_ROWS: usize = 50_000;
pub const MAX_PROXIES_PER_USER: usize = 128;
pub const MAX_ADDRESS_BYTES: usize = 320;
/// Across both inputs, including local aliases and duplicates before normalization.
pub const MAX_TOTAL_PROXIES: usize = 200_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub upn: Option<String>,
    pub primary_smtp: String,
    /// Directory-owned proxyAddresses. Bare aliases and SMTP-prefixed values
    /// are equivalent. Output aliases are sorted, unique and omit the primary.
    pub proxy_addresses: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetjoinAccount {
    pub user_id: i64,
    /// None reserves names without admitting the account to this source.
    pub object_guid: Option<ObjectGuid>,
    pub identity: Identity,
    pub disabled: bool,
    /// Reserve these too, but never replace them with directory aliases.
    pub local_aliases: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdEntry {
    pub object_guid: ObjectGuid,
    pub identity: Identity,
    pub disabled: bool,
}

#[derive(Clone, Copy, Debug)]
pub enum AdBatch<'a> {
    /// An upsert carries the whole identity. Omitted GUIDs are unchanged.
    Incremental {
        upserts: &'a [AdEntry],
        deleted: &'a [ObjectGuid],
    },
    /// Only a successfully completed, authoritative enumeration can infer loss.
    FullSnapshot(&'a [AdEntry]),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    Create(AdEntry),
    /// Same anchor, changed UPN or primary SMTP address.
    Rename {
        user_id: i64,
        entry: AdEntry,
    },
    /// Alias change or reactivation.
    Update {
        user_id: i64,
        entry: AdEntry,
    },
    /// Soft removal preserves the existing binding and its address reservations.
    Disable {
        user_id: i64,
        object_guid: ObjectGuid,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    Managed(ObjectGuid),
    Local(i64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanError {
    LimitExceeded,
    InvalidDeletePct,
    InvalidUserId(i64),
    NilGuid,
    DuplicateGuid(ObjectGuid),
    InvalidAddress,
    ConflictingPrimary,
    AddressCollision {
        owner: Owner,
        claimant: Owner,
    },
    DeleteLimitExceeded {
        deleting: usize,
        active: usize,
        max_delete_pct: u8,
    },
}

/// Plan in binary GUID order. No partial plan escapes a validation failure.
/// The inclusive deletion allowance uses the original active managed population.
/// New accounts cannot dilute it. Disabled AD entries count like tombstones.
pub fn plan_ad_diff(
    current: &[SetjoinAccount],
    batch: AdBatch<'_>,
    max_delete_pct: u8,
) -> Result<Vec<Change>, PlanError> {
    if max_delete_pct > 100 {
        return Err(PlanError::InvalidDeletePct);
    }
    let (upserts, deleted) = match batch {
        AdBatch::Incremental { upserts, deleted } => (upserts, deleted),
        AdBatch::FullSnapshot(rows) => (rows, &[][..]),
    };
    if current.len() > MAX_ROWS || upserts.len().saturating_add(deleted.len()) > MAX_ROWS {
        return Err(PlanError::LimitExceeded);
    }

    let mut claims = Claims {
        owners: BTreeMap::new(),
        remaining: MAX_TOTAL_PROXIES,
    };
    let mut users = BTreeSet::new();
    let mut existing = BTreeMap::new();
    let mut active = 0;
    for account in current {
        if account.user_id <= 0 || !users.insert(account.user_id) {
            return Err(PlanError::InvalidUserId(account.user_id));
        }
        let owner = account
            .object_guid
            .map_or(Owner::Local(account.user_id), Owner::Managed);
        let identity = claims.reserve(owner, &account.identity, &account.local_aliases)?;
        if let Some(guid) = account.object_guid {
            insert_unique(&mut existing, guid, (account, identity))?;
            active += usize::from(!account.disabled);
        }
    }

    // Keep every old claim through the entire batch, even on rename or
    // deletion. Otherwise ordering could permit a swap or a recreated account
    // to inherit another user's login or mailbox.
    let mut desired = BTreeMap::new();
    for row in upserts {
        let guid = row.object_guid;
        let identity = claims.reserve(Owner::Managed(guid), &row.identity, &[])?;
        insert_unique(&mut desired, guid, (!row.disabled).then_some(identity))?;
    }
    for &guid in deleted {
        insert_unique(&mut desired, guid, None)?;
    }
    if matches!(batch, AdBatch::FullSnapshot(_)) {
        for &guid in existing.keys() {
            desired.entry(guid).or_insert(None);
        }
    }

    let mut changes = Vec::new();
    let mut deleting = 0;
    let mut inventory_size = current.len();
    for (object_guid, identity) in desired {
        let previous = existing.get(&object_guid);
        let Some(identity) = identity else {
            if let Some((account, _)) = previous {
                if !account.disabled {
                    deleting += 1;
                    changes.push(Change::Disable {
                        user_id: account.user_id,
                        object_guid,
                    });
                }
            }
            continue;
        };
        let entry = AdEntry {
            object_guid,
            identity,
            disabled: false,
        };
        let Some((account, old)) = previous else {
            if inventory_size == MAX_ROWS {
                return Err(PlanError::LimitExceeded);
            }
            inventory_size += 1;
            changes.push(Change::Create(entry));
            continue;
        };
        let proxy_count = entry.identity.proxy_addresses.len() + account.local_aliases.len();
        if proxy_count > MAX_PROXIES_PER_USER {
            return Err(PlanError::LimitExceeded);
        }
        let user_id = account.user_id;
        if old.upn != entry.identity.upn || old.primary_smtp != entry.identity.primary_smtp {
            changes.push(Change::Rename { user_id, entry });
        } else if account.disabled || old != &entry.identity {
            changes.push(Change::Update { user_id, entry });
        }
    }
    check_delete_limit(deleting, active, max_delete_pct)?;
    Ok(changes)
}

fn check_delete_limit(deleting: usize, active: usize, max_delete_pct: u8) -> Result<(), PlanError> {
    if (deleting as u128) * 100 > (active as u128) * u128::from(max_delete_pct) {
        return Err(PlanError::DeleteLimitExceeded {
            deleting,
            active,
            max_delete_pct,
        });
    }
    Ok(())
}

fn insert_unique<T>(
    map: &mut BTreeMap<ObjectGuid, T>,
    guid: ObjectGuid,
    value: T,
) -> Result<(), PlanError> {
    if guid == [0; 16] {
        return Err(PlanError::NilGuid);
    }
    if map.insert(guid, value).is_some() {
        return Err(PlanError::DuplicateGuid(guid));
    }
    Ok(())
}

struct Claims {
    owners: BTreeMap<String, Owner>,
    remaining: usize,
}

impl Claims {
    fn reserve(
        &mut self,
        claimant: Owner,
        identity: &Identity,
        local_aliases: &[String],
    ) -> Result<Identity, PlanError> {
        let count = identity
            .proxy_addresses
            .len()
            .saturating_add(local_aliases.len());
        if count > MAX_PROXIES_PER_USER || count > self.remaining {
            return Err(PlanError::LimitExceeded);
        }
        self.remaining -= count;

        let primary_smtp = smtp(bounded(&identity.primary_smtp)?, true)?;
        let upn = identity.upn.as_deref().map(address).transpose()?;
        let mut aliases = BTreeSet::new();
        for raw in &identity.proxy_addresses {
            let value = proxy(raw)?;
            if raw.trim().starts_with("SMTP:") && value != primary_smtp {
                return Err(PlanError::ConflictingPrimary);
            }
            if value != primary_smtp {
                aliases.insert(value);
            }
        }
        for key in upn.iter().chain([&primary_smtp]).chain(&aliases) {
            self.claim(key.clone(), claimant)?;
        }
        for raw in local_aliases {
            self.claim(proxy(raw)?, claimant)?;
        }
        Ok(Identity {
            upn,
            primary_smtp,
            proxy_addresses: aliases.into_iter().collect(),
        })
    }

    fn claim(&mut self, key: String, claimant: Owner) -> Result<(), PlanError> {
        if let Some(owner) = self.owners.insert(key, claimant) {
            if owner != claimant {
                return Err(PlanError::AddressCollision { owner, claimant });
            }
        }
        Ok(())
    }
}

// Accept bare, unquoted ASCII identifiers. Reject unsupported spellings
// rather than guessing how a downstream provider would fold them.
fn address(raw: &str) -> Result<String, PlanError> {
    let value = bounded(raw)?;
    let (local, domain) = value.split_once('@').ok_or(PlanError::InvalidAddress)?;
    if local.is_empty()
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~.".contains(&b))
        || domain.split('.').any(|label| {
            label.is_empty()
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(PlanError::InvalidAddress);
    }
    Ok(value.to_ascii_lowercase())
}

// Reserve an encapsulated reply address under its X500 name, independent
// of the routing domain. Preserve the planner's bare-alias convention.
fn smtp(value: &str, primary: bool) -> Result<String, PlanError> {
    let scheme = if primary { "SMTP" } else { "smtp" };
    let raw = format!("{scheme}:{value}");
    match ProxyAddress::parse(&raw).map_err(|_| PlanError::InvalidAddress)? {
        ProxyAddress::PrimarySmtp(mail) | ProxyAddress::SecondarySmtp(mail) => {
            Ok(mail.to_ascii_lowercase())
        }
        ProxyAddress::X500(dn) => Ok(format!("x500:{}", dn.trim().to_ascii_lowercase())),
        _ => Err(PlanError::InvalidAddress),
    }
}

fn proxy(raw: &str) -> Result<String, PlanError> {
    let value = bounded(raw)?;
    let Some((kind, payload)) = value.split_once(':') else {
        return smtp(value, false);
    };
    if kind.eq_ignore_ascii_case("smtp") {
        return smtp(payload.trim(), kind == "SMTP");
    }
    if kind.eq_ignore_ascii_case("x500") {
        ProxyAddress::parse(value).map_err(|_| PlanError::InvalidAddress)?;
    }
    // Preserve non-SMTP proxies in their own namespace (e.g. X500 DNs).
    let payload = payload.trim();
    if kind.is_empty() || !kind.bytes().all(|b| b.is_ascii_alphanumeric()) || payload.is_empty() {
        return Err(PlanError::InvalidAddress);
    }
    Ok(format!("{kind}:{payload}").to_ascii_lowercase())
}

fn bounded(raw: &str) -> Result<&str, PlanError> {
    if raw.len() > MAX_ADDRESS_BYTES {
        return Err(PlanError::LimitExceeded);
    }
    if !raw.is_ascii() || raw.bytes().any(|b| b.is_ascii_control()) {
        return Err(PlanError::InvalidAddress);
    }
    Ok(raw.trim())
}

#[cfg(test)]
mod tests {
    use super::*;
    use AdBatch::{FullSnapshot, Incremental};

    fn entry(n: u8) -> AdEntry {
        AdEntry {
            object_guid: [n; 16],
            identity: Identity {
                upn: Some(format!("login{n}@example.org")),
                primary_smtp: format!("mail{n}@example.org"),
                proxy_addresses: vec![format!("alias{n}@example.org")],
            },
            disabled: false,
        }
    }

    fn account(n: u8) -> SetjoinAccount {
        SetjoinAccount {
            user_id: 100 + i64::from(n),
            object_guid: Some([n; 16]),
            identity: entry(n).identity,
            disabled: false,
            local_aliases: vec![],
        }
    }

    #[test]
    fn delta_is_sorted_and_omission_is_not_removal() {
        let current = [account(3), account(1), account(2)];
        let mut rename = entry(1);
        rename.identity.upn = Some("new@example.org".into());
        let mut update = entry(2);
        update.identity.proxy_addresses.clear();
        let rows = [entry(4), update.clone(), rename.clone()];
        let delta = Incremental {
            upserts: &rows,
            deleted: &[],
        };
        assert_eq!(
            plan_ad_diff(&current, delta, 0),
            Ok(vec![
                Change::Rename {
                    user_id: 101,
                    entry: rename
                },
                Change::Update {
                    user_id: 102,
                    entry: update
                },
                Change::Create(entry(4)),
            ])
        );
        assert_eq!(
            plan_ad_diff(&current, FullSnapshot(&rows), 33),
            Err(PlanError::DeleteLimitExceeded {
                deleting: 1,
                active: 3,
                max_delete_pct: 33
            })
        );
    }

    #[test]
    fn primary_rename_preserves_user_and_replay_is_empty() {
        let mut row = entry(1);
        row.identity.primary_smtp = "new@example.org".into();
        row.identity
            .proxy_addresses
            .push("mail1@example.org".into());
        let batch = FullSnapshot(std::slice::from_ref(&row));
        assert_eq!(
            plan_ad_diff(&[account(1)], batch, 0),
            Ok(vec![Change::Rename {
                user_id: 101,
                entry: row.clone()
            }])
        );
        let mut applied = account(1);
        applied.identity = row.identity.clone();
        assert_eq!(plan_ad_diff(&[applied], batch, 0), Ok(vec![]));
    }

    #[test]
    fn case_whitespace_proxy_order_and_duplicates_are_noops() {
        let mut row = entry(1);
        row.identity.upn = Some(" LOGIN1@EXAMPLE.ORG ".into());
        row.identity.proxy_addresses = vec![
            "X500:/o=Example/cn=One".into(),
            "SmTp: Alias1@EXAMPLE.ORG".into(),
            "SMTP:MAIL1@example.org".into(),
            "smtp:alias1@example.org".into(),
        ];
        let mut old = account(1);
        old.identity
            .proxy_addresses
            .push("x500:/o=example/cn=one".into());
        old.local_aliases.push("local@example.org".into());
        assert_eq!(plan_ad_diff(&[old], FullSnapshot(&[row]), 0), Ok(vec![]));
    }

    #[test]
    fn historical_dn_and_encapsulated_alias_share_one_reservation() {
        let mut old = account(1);
        old.disabled = true;
        old.local_aliases.push("X500:/O=Org/CN=Old Name".into());
        let mut row = entry(2);
        row.identity.proxy_addresses = vec![
            "smtp:IMCEAEX-_o=Org_cn=Old+20Name@relay.example.org".into(),
            "imceaex-_O=ORG_CN=OLD+20NAME@other.example.org".into(),
        ];
        let batch = Incremental {
            upserts: std::slice::from_ref(&row),
            deleted: &[],
        };
        assert_eq!(
            plan_ad_diff(&[old], batch, 0),
            Err(PlanError::AddressCollision {
                owner: Owner::Managed([1; 16]),
                claimant: Owner::Managed([2; 16]),
            })
        );
        let mut applied = account(2);
        applied.identity.proxy_addresses = vec!["x500:/o=org/cn=old name".into()];
        assert_eq!(plan_ad_diff(&[applied], batch, 0), Ok(vec![]));
    }

    #[test]
    fn encapsulated_primary_and_invalid_exchange_aliases_abort_the_plan() {
        let mut row = entry(2);
        row.identity.primary_smtp = "IMCEAEX-_CN=A@example.org".into();
        assert_eq!(
            plan_ad_diff(&[], FullSnapshot(&[entry(1), row]), 0),
            Err(PlanError::InvalidAddress)
        );
        for alias in [
            "SMTP:IMCEAEX-_CN=A@example.org",
            "smtp:IMCEAEX-_CN=A+0@example.org",
            "X500:/cn=",
            "X500:bad",
        ] {
            let mut row = entry(2);
            row.identity.proxy_addresses.push(alias.into());
            assert_eq!(
                plan_ad_diff(&[], FullSnapshot(&[entry(1), row]), 0),
                Err(PlanError::InvalidAddress)
            );
        }
    }

    #[test]
    fn recreation_cannot_take_addresses_from_a_tombstone_or_rename() {
        let mut recreated = entry(1);
        recreated.object_guid = [2; 16];
        let mut renamed = entry(3);
        renamed.object_guid = [1; 16];
        let conflict = Err(PlanError::AddressCollision {
            owner: Owner::Managed([1; 16]),
            claimant: Owner::Managed([2; 16]),
        });
        let current = [account(1)];
        let delta = Incremental {
            upserts: std::slice::from_ref(&recreated),
            deleted: &[[1; 16]],
        };
        assert_eq!(plan_ad_diff(&current, delta, 100), conflict);
        assert_eq!(
            plan_ad_diff(&current, FullSnapshot(&[renamed, recreated]), 100),
            conflict
        );
        assert_eq!(
            plan_ad_diff(&current, FullSnapshot(&[entry(2)]), 100),
            Ok(vec![
                Change::Disable {
                    user_id: 101,
                    object_guid: [1; 16]
                },
                Change::Create(entry(2)),
            ])
        );
    }

    #[test]
    fn all_address_fields_share_ownership_across_both_inventories() {
        for name in ["login1", "mail1", "alias1"] {
            let address = format!("{name}@EXAMPLE.ORG");
            for field in 0..3 {
                let mut other = entry(2);
                match field {
                    0 => other.identity.upn = Some(address.clone()),
                    1 => other.identity.primary_smtp = address.clone(),
                    _ => other
                        .identity
                        .proxy_addresses
                        .push(format!("sMtP:{address}")),
                }
                let conflict = Err(PlanError::AddressCollision {
                    owner: Owner::Managed([1; 16]),
                    claimant: Owner::Managed([2; 16]),
                });
                let mut old = account(2);
                old.identity = other.identity.clone();
                assert_eq!(
                    plan_ad_diff(&[account(1), old], FullSnapshot(&[]), 100),
                    conflict
                );
                assert_eq!(
                    plan_ad_diff(&[account(1)], FullSnapshot(&[other.clone()]), 100),
                    conflict
                );
                assert_eq!(
                    plan_ad_diff(&[], FullSnapshot(&[entry(1), other]), 100),
                    conflict
                );
            }
        }
    }

    #[test]
    fn unmanaged_and_disabled_owners_keep_their_local_aliases() {
        let mut owner = account(1);
        owner.local_aliases.push("SMTP:ALIAS2@example.org".into());
        owner.disabled = true;
        for guid in [Some([1; 16]), None] {
            owner.object_guid = guid;
            assert!(matches!(
                plan_ad_diff(std::slice::from_ref(&owner), FullSnapshot(&[entry(2)]), 100),
                Err(PlanError::AddressCollision { .. })
            ));
        }
    }

    #[test]
    fn only_new_disables_of_managed_accounts_count() {
        let mut local = account(3);
        local.object_guid = None;
        let mut inactive = account(4);
        inactive.disabled = true;
        let current = [account(1), account(2), local, inactive];
        let mut disabled = entry(1);
        disabled.disabled = true;
        let delta = Incremental {
            upserts: &[disabled, entry(5)],
            deleted: &[[4; 16], [9; 16]],
        };
        assert_eq!(
            plan_ad_diff(&current, delta, 49),
            Err(PlanError::DeleteLimitExceeded {
                deleting: 1,
                active: 2,
                max_delete_pct: 49
            })
        );
        assert_eq!(
            plan_ad_diff(&current, delta, 50),
            Ok(vec![
                Change::Disable {
                    user_id: 101,
                    object_guid: [1; 16]
                },
                Change::Create(entry(5)),
            ])
        );
        assert_eq!(
            plan_ad_diff(&current, FullSnapshot(&[]), 0),
            Err(PlanError::DeleteLimitExceeded {
                deleting: 2,
                active: 2,
                max_delete_pct: 0
            })
        );
    }

    #[test]
    fn explicit_deletion_and_reactivation_are_idempotent() {
        let delta = Incremental {
            upserts: &[],
            deleted: &[[1; 16]],
        };
        let mut old = account(1);
        assert_eq!(
            plan_ad_diff(&[old.clone()], delta, 100),
            Ok(vec![Change::Disable {
                user_id: 101,
                object_guid: [1; 16]
            }])
        );
        old.disabled = true;
        assert_eq!(
            plan_ad_diff(std::slice::from_ref(&old), delta, 0),
            Ok(vec![])
        );
        assert_eq!(
            plan_ad_diff(&[old], FullSnapshot(&[entry(1)]), 0),
            Ok(vec![Change::Update {
                user_id: 101,
                entry: entry(1)
            }])
        );
    }

    #[test]
    fn exact_percentage_at_machine_limits_and_empty_baseline() {
        assert_eq!(check_delete_limit(usize::MAX, usize::MAX, 100), Ok(()));
        let half = usize::MAX / 2;
        assert_eq!(check_delete_limit(half, usize::MAX, 50), Ok(()));
        assert!(check_delete_limit(half + 1, usize::MAX, 50).is_err());
        assert_eq!(plan_ad_diff(&[], FullSnapshot(&[]), 0), Ok(vec![]));
        assert_eq!(
            plan_ad_diff(&[], FullSnapshot(&[]), 101),
            Err(PlanError::InvalidDeletePct)
        );
    }

    #[test]
    fn nil_duplicate_and_contradictory_anchors_are_errors() {
        assert_eq!(
            plan_ad_diff(&[], FullSnapshot(&[entry(0)]), 0),
            Err(PlanError::NilGuid)
        );
        let mut duplicate = account(2);
        duplicate.object_guid = Some([1; 16]);
        let err = Err(PlanError::DuplicateGuid([1; 16]));
        assert_eq!(
            plan_ad_diff(&[account(1), duplicate], FullSnapshot(&[]), 100),
            err
        );
        assert_eq!(
            plan_ad_diff(&[], FullSnapshot(&[entry(1), entry(1)]), 0),
            err
        );
        let delta = Incremental {
            upserts: &[entry(1)],
            deleted: &[[1; 16]],
        };
        assert_eq!(plan_ad_diff(&[], delta, 0), err);
        assert_eq!(
            plan_ad_diff(&[account(1), account(1)], FullSnapshot(&[]), 100),
            Err(PlanError::InvalidUserId(101))
        );
    }

    #[test]
    fn ambiguous_primary_and_malformed_addresses_fail_closed() {
        let mut row = entry(1);
        row.identity
            .proxy_addresses
            .push("SMTP:other@example.org".into());
        assert_eq!(
            plan_ad_diff(&[], FullSnapshot(&[row]), 0),
            Err(PlanError::ConflictingPrimary)
        );
        for raw in [
            "smtp:",
            "a@@example.org",
            "a b@example.org",
            "smtp :a@example.org",
            "a@b\n",
        ] {
            let mut row = entry(1);
            row.identity.proxy_addresses.push(raw.into());
            assert_eq!(
                plan_ad_diff(&[], FullSnapshot(&[row]), 0),
                Err(PlanError::InvalidAddress)
            );
        }
    }

    #[test]
    fn upsert_must_fit_alongside_retained_local_aliases() {
        let mut old = account(1);
        old.local_aliases.push("local@example.org".into());
        let mut row = entry(1);
        row.identity.proxy_addresses = (0..MAX_PROXIES_PER_USER)
            .map(|i| format!("proxy{i:03}@example.org"))
            .collect();
        assert_eq!(
            plan_ad_diff(
                std::slice::from_ref(&old),
                FullSnapshot(std::slice::from_ref(&row)),
                0
            ),
            Err(PlanError::LimitExceeded)
        );
        row.identity.proxy_addresses.pop();
        let batch = FullSnapshot(std::slice::from_ref(&row));
        assert_eq!(
            plan_ad_diff(std::slice::from_ref(&old), batch, 0),
            Ok(vec![Change::Update {
                user_id: old.user_id,
                entry: row.clone(),
            }])
        );
        old.identity = row.identity.clone();
        assert_eq!(plan_ad_diff(&[old], batch, 0), Ok(vec![]));
    }

    #[test]
    fn tombstones_do_not_free_inventory_slots_for_creates() {
        let mut current = vec![account(1)];
        current.extend((2..=MAX_ROWS).map(|id| SetjoinAccount {
            user_id: 100 + id as i64,
            object_guid: None,
            identity: Identity {
                upn: None,
                primary_smtp: format!("local{id}@example.org"),
                proxy_addresses: vec![],
            },
            disabled: false,
            local_aliases: vec![],
        }));
        let delta = Incremental {
            upserts: &[entry(2)],
            deleted: &[[1; 16]],
        };
        assert_eq!(
            plan_ad_diff(&current, delta, 100),
            Err(PlanError::LimitExceeded)
        );
    }

    #[test]
    fn limits_reject_input_before_trimming_or_deduplication() {
        let err = Err(PlanError::LimitExceeded);
        let deleted = vec![[1; 16]; MAX_ROWS];
        let delta = Incremental {
            upserts: &[entry(1)],
            deleted: &deleted,
        };
        assert_eq!(plan_ad_diff(&[], delta, 0), err);
        let mut row = entry(1);
        row.identity.proxy_addresses = vec!["a@example.org".into(); MAX_PROXIES_PER_USER + 1];
        assert_eq!(plan_ad_diff(&[], FullSnapshot(&[row]), 0), err);
        let mut row = entry(1);
        row.identity
            .primary_smtp
            .push_str(&" ".repeat(MAX_ADDRESS_BYTES));
        assert_eq!(plan_ad_diff(&[], FullSnapshot(&[row]), 0), err);
        let mut claims = Claims {
            owners: BTreeMap::new(),
            remaining: 1,
        };
        let owner = Owner::Managed([1; 16]);
        assert!(claims.reserve(owner, &entry(1).identity, &[]).is_ok());
        assert_eq!(
            claims.reserve(owner, &entry(1).identity, &[]),
            Err(PlanError::LimitExceeded)
        );
    }
}
