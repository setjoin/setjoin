//! Offline preflight of decoded Exchange Public Folder and PST inventories.
//! No file access, writes, address registration or permission grants. Callers
//! supply a single authorized scope and a current snapshot of destination use.
#![forbid(unsafe_code)]

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub struct Inventory {
    pub folders: Vec<PublicFolder>,
    pub archives: Vec<PstArchive>,
    pub mailboxes: Vec<Mailbox>,
    pub reserved_aliases: Vec<String>,
    pub reserved_addresses: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MailboxKind {
    PublicFolders,
    Archive,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Mailbox {
    pub id: i64,
    pub kind: MailboxKind,
    pub quota_bytes: u64,
    pub used_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicFolder {
    pub id: String,
    pub parent_id: Option<String>,
    pub name: String,
    /// Direct content only. Descendants are charged separately.
    pub bytes: u64,
    pub mail: Option<MailIdentity>,
    pub permissions: Vec<LegacyPermission>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MailIdentity {
    pub alias: String,
    pub primary_smtp: String,
    /// Preserve spelling, prefixes and non-SMTP proxies from Exchange.
    pub proxy_addresses: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct LegacyPermission {
    pub principal: String,
    /// Original role or custom rights expression, including unknown rights.
    pub rights: String,
    pub inherited: bool,
    pub deny: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PstArchive {
    /// Stable inventory ID, independent of the local file name.
    pub id: String,
    pub target_mailbox_id: i64,
    /// Estimated imported bytes, including expansion.
    pub bytes: u64,
}

#[derive(Debug, Eq, PartialEq)]
pub struct FolderPlacement<'a> {
    /// Source metadata only. Never copy its ACL onto the target.
    pub folder: &'a PublicFolder,
    pub depth: usize,
    pub mailbox_id: i64,
    /// When different, recreate the ancestor path locally using parent_id.
    /// A foreign mailbox's tag cannot be used as the local parent.
    pub parent_mailbox_id: Option<i64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum MailField {
    Alias,
    Address,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum PermissionReview {
    PreserveDeny,
    VerifyInheritance,
    RestrictDefault,
    RestrictAnonymous,
    ResolvePrincipalAndRights,
}

impl LegacyPermission {
    fn review(&self) -> PermissionReview {
        let principal = self.principal.trim();
        if self.deny {
            PermissionReview::PreserveDeny
        } else if self.inherited {
            PermissionReview::VerifyInheritance
        } else if principal.eq_ignore_ascii_case("default") {
            PermissionReview::RestrictDefault
        } else if principal.eq_ignore_ascii_case("anonymous") {
            PermissionReview::RestrictAnonymous
        } else {
            PermissionReview::ResolvePrincipalAndRights
        }
    }
}

/// All findings block the plan. An ACL review always retains the entire
/// source entry, even for malformed, duplicated or unplaceable folders.
#[derive(Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Remediation<'a> {
    InvalidMailbox(i64),
    DuplicateMailbox(i64),
    MailboxOverQuota(i64),
    InvalidFolder(&'a str),
    DuplicateFolder(&'a str),
    MissingParent {
        folder: &'a str,
        parent: &'a str,
    },
    Cycle(&'a str),
    DepthExceeded {
        folder: &'a str,
        depth: usize,
    },
    ParentUnavailable(&'a str),
    NoFolderCapacity {
        folder: &'a str,
        bytes: u64,
    },
    InvalidArchive(&'a str),
    DuplicateArchive(&'a str),
    ArchiveTargetUnavailable {
        archive: &'a str,
        mailbox: i64,
    },
    ArchiveQuotaExceeded {
        archive: &'a str,
        mailbox: i64,
        bytes: u64,
        remaining_bytes: u64,
    },
    InvalidMailValue {
        folder: &'a str,
        field: MailField,
        value: &'a str,
    },
    MailConflict {
        field: MailField,
        normalized: String,
        folders: Vec<&'a str>,
        reserved: bool,
    },
    ReviewPermission {
        folder: &'a str,
        entry: &'a LegacyPermission,
        action: PermissionReview,
    },
}

#[derive(Debug, Default, Eq, PartialEq)]
#[must_use]
pub struct ImportPlan<'a> {
    pub folders: Vec<FolderPlacement<'a>>,
    /// Each accepted archive retains its explicitly selected destination.
    pub archives: Vec<&'a PstArchive>,
    pub remaining_bytes: BTreeMap<i64, u64>,
    pub remediation: Vec<Remediation<'a>>,
}

impl ImportPlan<'_> {
    /// Placements are provisional until every blocker has been addressed.
    pub fn is_ready(&self) -> bool {
        self.remediation.is_empty()
    }
}

/// Roots have depth one. IDs are opaque and case-sensitive. Place parents
/// first, then larger siblings/peers first, breaking ties by source ID.
/// Best fit chooses the least free space that suffices, then lowest mailbox
/// ID. This is a deterministic heuristic, not an optimal packing guarantee.
/// PSTs are considered in ID order, are indivisible and never spill into
/// another user's mailbox. Rejected items consume no capacity.
pub fn plan(inventory: &Inventory, max_depth: usize) -> ImportPlan<'_> {
    let mut result = ImportPlan::default();
    review_folders(inventory, &mut result.remediation);

    let mut shards = BTreeSet::new();
    let mut archives = BTreeMap::new();
    for (id, mailbox) in unique_by(&inventory.mailboxes, |m| m.id) {
        let Some(mailbox) = mailbox else {
            result.remediation.push(Remediation::DuplicateMailbox(id));
            continue;
        };
        if id <= 0 {
            result.remediation.push(Remediation::InvalidMailbox(id));
            continue;
        }
        let Some(free) = mailbox.quota_bytes.checked_sub(mailbox.used_bytes) else {
            result.remediation.push(Remediation::MailboxOverQuota(id));
            continue;
        };
        match mailbox.kind {
            MailboxKind::PublicFolders => {
                shards.insert((free, id));
            }
            MailboxKind::Archive => {
                archives.insert(id, free);
            }
        }
    }

    let folders = hierarchy(&inventory.folders, max_depth, &mut result.remediation);
    place_folders(folders, &mut shards, &mut result);
    place_archives(&inventory.archives, &mut archives, &mut result);
    result.remaining_bytes = archives;
    result
        .remaining_bytes
        .extend(shards.into_iter().map(|(free, id)| (id, free)));
    result.remediation.sort();
    result
}

fn place_folders<'a>(
    folders: Vec<(usize, &'a PublicFolder)>,
    shards: &mut BTreeSet<(u64, i64)>,
    result: &mut ImportPlan<'a>,
) {
    let mut placed = BTreeMap::new();
    for (depth, folder) in folders {
        let parent_mailbox_id = folder
            .parent_id
            .as_deref()
            .and_then(|id| placed.get(id).copied());
        if folder.parent_id.is_some() && parent_mailbox_id.is_none() {
            result
                .remediation
                .push(Remediation::ParentUnavailable(&folder.id));
            continue;
        }
        let Some(&(free, mailbox_id)) = shards.range((folder.bytes, 0)..).next() else {
            result.remediation.push(Remediation::NoFolderCapacity {
                folder: &folder.id,
                bytes: folder.bytes,
            });
            continue;
        };
        shards.remove(&(free, mailbox_id));
        shards.insert((free - folder.bytes, mailbox_id));
        placed.insert(folder.id.as_str(), mailbox_id);
        result.folders.push(FolderPlacement {
            folder,
            depth,
            mailbox_id,
            parent_mailbox_id,
        });
    }
}

fn place_archives<'a>(
    archives: &'a [PstArchive],
    capacity: &mut BTreeMap<i64, u64>,
    result: &mut ImportPlan<'a>,
) {
    for (id, archive) in unique_by(archives, |a| a.id.as_str()) {
        let Some(archive) = archive else {
            result.remediation.push(Remediation::DuplicateArchive(id));
            continue;
        };
        if id.trim().is_empty() {
            result.remediation.push(Remediation::InvalidArchive(id));
            continue;
        }
        let mailbox = archive.target_mailbox_id;
        let Some(free) = capacity.get_mut(&mailbox) else {
            result
                .remediation
                .push(Remediation::ArchiveTargetUnavailable {
                    archive: id,
                    mailbox,
                });
            continue;
        };
        if let Some(left) = free.checked_sub(archive.bytes) {
            *free = left;
            result.archives.push(archive);
        } else {
            result.remediation.push(Remediation::ArchiveQuotaExceeded {
                archive: id,
                mailbox,
                bytes: archive.bytes,
                remaining_bytes: *free,
            });
        }
    }
}

// Keep an ambiguous ID as a tombstone so no input ordering can select a winner.
fn unique_by<'a, T, K: Ord>(
    items: &'a [T],
    key: impl Fn(&'a T) -> K,
) -> BTreeMap<K, Option<&'a T>> {
    let mut index = BTreeMap::new();
    for item in items {
        index
            .entry(key(item))
            .and_modify(|slot| *slot = None)
            .or_insert(Some(item));
    }
    index
}

// Walk parent chains iteratively. Cache failures too, so a deep broken tree
// is visited once and descendants of a cycle aren't reported as cycle members.
fn hierarchy<'a>(
    folders: &'a [PublicFolder],
    max_depth: usize,
    issues: &mut Vec<Remediation<'a>>,
) -> Vec<(usize, &'a PublicFolder)> {
    let index = unique_by(folders, |f| f.id.as_str());
    let mut depths = BTreeMap::new();
    for (&id, row) in &index {
        match row {
            None => issues.push(Remediation::DuplicateFolder(id)),
            Some(f) if id.trim().is_empty() || f.name.trim().is_empty() => {
                issues.push(Remediation::InvalidFolder(id));
            }
            Some(_) => continue,
        }
        depths.insert(id, None);
    }

    let mut ordered = Vec::new();
    for &start in index.keys() {
        let mut path: Vec<&PublicFolder> = Vec::new();
        let mut visiting = BTreeSet::new();
        let mut id = start;
        let mut depth = loop {
            if let Some(&known) = depths.get(id) {
                break known;
            }
            if !visiting.insert(id) {
                while let Some(member) = path.pop() {
                    issues.push(Remediation::Cycle(&member.id));
                    depths.insert(&member.id, None);
                    if member.id == id {
                        break;
                    }
                }
                break None;
            }
            let Some(&Some(folder)) = index.get(id) else {
                if let Some(child) = path.pop() {
                    issues.push(Remediation::MissingParent {
                        folder: &child.id,
                        parent: id,
                    });
                    depths.insert(&child.id, None);
                }
                break None;
            };
            path.push(folder);
            let Some(parent) = folder.parent_id.as_deref() else {
                break Some(0_usize);
            };
            id = parent;
        };
        for folder in path.into_iter().rev() {
            let id = folder.id.as_str();
            // Depth is bounded by the number of distinct inventory rows.
            depth = depth.map(|d| d + 1);
            depths.insert(id, depth);
            match depth {
                None => issues.push(Remediation::ParentUnavailable(id)),
                Some(d) if d > max_depth => {
                    issues.push(Remediation::DepthExceeded {
                        folder: id,
                        depth: d,
                    });
                }
                Some(d) => ordered.push((d, folder)),
            }
        }
    }
    ordered.sort_unstable_by_key(|(depth, f)| (*depth, Reverse(f.bytes), f.id.as_str()));
    ordered
}

fn review_folders<'a>(inventory: &'a Inventory, issues: &mut Vec<Remediation<'a>>) {
    let mut claims = BTreeMap::<(MailField, String), BTreeSet<&str>>::new();
    for folder in &inventory.folders {
        let id = folder.id.as_str();
        for entry in &folder.permissions {
            issues.push(Remediation::ReviewPermission {
                folder: id,
                entry,
                action: entry.review(),
            });
        }
        let Some(mail) = &folder.mail else { continue };
        let mut claim = |field, value: &'a str, primary: bool| {
            let raw = value.trim();
            let valid = match field {
                MailField::Alias => {
                    !raw.is_empty()
                        && !raw.contains(['@', ':'])
                        && !raw.contains(char::is_whitespace)
                }
                MailField::Address => match raw.split_once(':') {
                    Some(_) if primary => false,
                    Some((kind, address)) if kind.eq_ignore_ascii_case("smtp") => {
                        bare_smtp(address.trim())
                    }
                    Some((kind, address)) => {
                        !kind.is_empty()
                            && !kind.contains(char::is_whitespace)
                            && !address.trim().is_empty()
                    }
                    None => bare_smtp(raw),
                },
            };
            if !valid || value.chars().any(char::is_control) {
                issues.push(Remediation::InvalidMailValue {
                    folder: id,
                    field,
                    value,
                });
            }
            let key = normalized(field, value);
            claims.entry((field, key)).or_default().insert(id);
        };
        claim(MailField::Alias, &mail.alias, false);
        claim(MailField::Address, &mail.primary_smtp, true);
        for proxy in &mail.proxy_addresses {
            claim(MailField::Address, proxy, false);
        }
    }

    let mut reserved = BTreeSet::new();
    for (field, values) in [
        (MailField::Alias, &inventory.reserved_aliases),
        (MailField::Address, &inventory.reserved_addresses),
    ] {
        for value in values {
            reserved.insert((field, normalized(field, value)));
        }
    }
    for (key, owners) in claims {
        let reserved = reserved.contains(&key);
        if reserved || owners.len() > 1 {
            issues.push(Remediation::MailConflict {
                field: key.0,
                normalized: key.1,
                folders: owners.into_iter().collect(),
                reserved,
            });
        }
    }
}

fn bare_smtp(address: &str) -> bool {
    address.split_once('@').is_some_and(|(local, domain)| {
        !local.is_empty()
            && domain.split('.').all(|label| !label.is_empty())
            && !domain.contains('@')
            && !address.contains(':')
            && !address.contains(char::is_whitespace)
            && setjoin_mime::parse_address(address.as_bytes()).is_ok_and(|parsed| {
                parsed.name.is_empty()
                    && (parsed.address == address.as_bytes()
                        || (local.starts_with('"')
                            && local.ends_with('"')
                            && parsed.address.ends_with(&address.as_bytes()[local.len()..])))
            })
    })
}

// Exchange may repeat the primary SMTP address in the proxy list. Compare
// those together while retaining the original values and other protocol tags.
fn normalized(field: MailField, value: &str) -> String {
    let key = value.trim().to_lowercase();
    if field == MailField::Address {
        let address = key.strip_prefix("smtp:").unwrap_or(&key).trim();
        if address.starts_with('"') && !address.contains(':') {
            if let Some(decoded) = setjoin_mime::parse_address(address.as_bytes())
                .ok()
                .filter(|parsed| parsed.name.is_empty())
                .and_then(|parsed| String::from_utf8(parsed.address).ok())
            {
                return decoded;
            }
        }
        return address.to_owned();
    }
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(id: &str, parent: Option<&str>, bytes: u64) -> PublicFolder {
        PublicFolder {
            id: id.into(),
            parent_id: parent.map(str::to_owned),
            name: id.into(),
            bytes,
            mail: None,
            permissions: vec![],
        }
    }

    fn mailbox(id: i64, quota_bytes: u64, used_bytes: u64) -> Mailbox {
        Mailbox {
            id,
            kind: MailboxKind::PublicFolders,
            quota_bytes,
            used_bytes,
        }
    }

    fn archive(id: &str, target_mailbox_id: i64, bytes: u64) -> PstArchive {
        PstArchive {
            id: id.into(),
            target_mailbox_id,
            bytes,
        }
    }

    #[test]
    fn best_fit_preserves_hierarchy_across_shards_and_breaks_ties_by_id() {
        let inventory = Inventory {
            folders: vec![
                folder("child", Some("root"), 5),
                folder("other", None, 2),
                folder("root", None, 6),
            ],
            mailboxes: vec![mailbox(3, 8, 1), mailbox(2, 6, 0), mailbox(1, 10, 4)],
            ..Inventory::default()
        };
        let result = plan(&inventory, 2);
        assert!(result.is_ready());
        let targets: Vec<_> = result
            .folders
            .iter()
            .map(|p| {
                (
                    p.folder.id.as_str(),
                    p.depth,
                    p.mailbox_id,
                    p.parent_mailbox_id,
                )
            })
            .collect();
        assert_eq!(
            targets,
            [
                ("root", 1, 1, None),
                ("other", 1, 2, None),
                ("child", 2, 3, Some(1)),
            ]
        );
        assert_eq!(
            result.remaining_bytes,
            BTreeMap::from([(1, 0), (2, 4), (3, 2)])
        );
    }

    #[test]
    fn distinguishes_cycles_descendants_orphans_and_depth_limit() {
        let inventory = Inventory {
            folders: vec![
                folder("a", Some("b"), 1),
                folder("b", Some("c"), 1),
                folder("c", Some("b"), 1),
                folder("self", Some("self"), 1),
                folder("child", Some("orphan"), 1),
                folder("orphan", Some("gone"), 1),
                folder("leaf", Some("root"), 1),
                folder("root", None, 1),
            ],
            mailboxes: vec![mailbox(1, 1, 0)],
            ..Inventory::default()
        };
        let result = plan(&inventory, 1);
        assert_eq!(result.folders.len(), 1);
        assert_eq!(result.folders[0].folder.id, "root");
        assert_eq!(
            result.remediation,
            [
                Remediation::MissingParent {
                    folder: "orphan",
                    parent: "gone"
                },
                Remediation::Cycle("b"),
                Remediation::Cycle("c"),
                Remediation::Cycle("self"),
                Remediation::DepthExceeded {
                    folder: "leaf",
                    depth: 2
                },
                Remediation::ParentUnavailable("a"),
                Remediation::ParentUnavailable("child"),
            ]
        );
    }

    #[test]
    fn deep_chain_with_zero_limit_is_iterative() {
        let mut folders = vec![];
        for i in 0..10_000 {
            let parent = (i < 9999).then(|| (i + 1).to_string());
            folders.push(folder(&i.to_string(), parent.as_deref(), 0));
        }
        let inventory = Inventory {
            folders,
            ..Inventory::default()
        };
        let result = plan(&inventory, 0);
        assert!(result.folders.is_empty());
        assert_eq!(result.remediation.len(), 10_000);
        assert!(result.remediation.contains(&Remediation::DepthExceeded {
            folder: "0",
            depth: 10_000
        }));
    }

    #[test]
    fn overfull_and_duplicate_targets_cannot_supply_capacity_or_orphan_a_child() {
        let inventory = Inventory {
            folders: vec![folder("root", None, 6), folder("child", Some("root"), 1)],
            mailboxes: vec![
                mailbox(1, 0, 1),
                mailbox(2, 6, 0),
                mailbox(2, 99, 0),
                mailbox(3, 5, 0),
            ],
            ..Inventory::default()
        };
        let result = plan(&inventory, 2);
        assert!(result.folders.is_empty());
        assert_eq!(result.remaining_bytes, BTreeMap::from([(3, 5)]));
        assert_eq!(
            result.remediation,
            [
                Remediation::DuplicateMailbox(2),
                Remediation::MailboxOverQuota(1),
                Remediation::ParentUnavailable("child"),
                Remediation::NoFolderCapacity {
                    folder: "root",
                    bytes: 6
                },
            ]
        );
    }

    #[test]
    fn pst_capacity_is_cumulative_and_pinned_even_at_integer_limits() {
        let inventory = Inventory {
            mailboxes: vec![
                Mailbox {
                    kind: MailboxKind::Archive,
                    ..mailbox(1, u64::MAX, u64::MAX - 5)
                },
                Mailbox {
                    kind: MailboxKind::Archive,
                    ..mailbox(2, u64::MAX, 0)
                },
                mailbox(3, 10, 0),
            ],
            archives: vec![
                archive("c", 1, 2),
                archive("b", 1, u64::MAX),
                archive("a", 1, 3),
                archive("d", 3, 1),
                archive("e", 4, 1),
                archive("f", 2, u64::MAX),
            ],
            ..Inventory::default()
        };
        let result = plan(&inventory, 1);
        assert_eq!(
            result.archives,
            [
                &inventory.archives[2],
                &inventory.archives[0],
                &inventory.archives[5]
            ]
        );
        assert_eq!(
            result.remaining_bytes,
            BTreeMap::from([(1, 0), (2, 0), (3, 10)])
        );
        assert_eq!(
            result.remediation,
            [
                Remediation::ArchiveTargetUnavailable {
                    archive: "d",
                    mailbox: 3
                },
                Remediation::ArchiveTargetUnavailable {
                    archive: "e",
                    mailbox: 4
                },
                Remediation::ArchiveQuotaExceeded {
                    archive: "b",
                    mailbox: 1,
                    bytes: u64::MAX,
                    remaining_bytes: 2
                },
            ]
        );
    }

    fn mail(alias: &str, primary: &str, proxies: &[&str]) -> MailIdentity {
        MailIdentity {
            alias: alias.into(),
            primary_smtp: primary.into(),
            proxy_addresses: proxies.iter().map(|s| (*s).into()).collect(),
        }
    }

    #[test]
    fn repeated_primary_and_legacy_proxy_round_trip_without_self_conflict() {
        let identity = mail(
            "Team",
            "Team@example.org",
            &["SMTP:team@EXAMPLE.org", "X500:/o=Old Org/cn=Team"],
        );
        let inventory = Inventory {
            folders: vec![PublicFolder {
                mail: Some(identity.clone()),
                ..folder("a", None, 1)
            }],
            mailboxes: vec![mailbox(1, 1, 0)],
            ..Inventory::default()
        };
        let result = plan(&inventory, 1);
        assert!(result.is_ready());
        assert_eq!(result.folders[0].folder.mail.as_ref(), Some(&identity));
    }

    #[test]
    fn quoted_smtp_local_cannot_bypass_a_reserved_address() {
        for (primary, reserved) in [
            ("\"Team\"@example.org", "SMTP:team@example.org"),
            ("team@example.org", "smtp:\"Team\"@example.org"),
        ] {
            let inventory = Inventory {
                folders: vec![PublicFolder {
                    mail: Some(mail("team", primary, &[])),
                    ..folder("a", None, 1)
                }],
                reserved_addresses: vec![reserved.into()],
                mailboxes: vec![mailbox(1, 1, 0)],
                ..Inventory::default()
            };
            let result = plan(&inventory, 1);
            assert!(!result.is_ready());
            assert_eq!(
                result.remediation,
                [Remediation::MailConflict {
                    field: MailField::Address,
                    normalized: "team@example.org".into(),
                    folders: vec!["a"],
                    reserved: true,
                }]
            );
        }
    }

    #[test]
    fn empty_smtp_domain_labels_block_public_folder_migration() {
        let primary = "team@example..org";
        let proxies = ["smtp:team@.example.org", "SMTP:team@example.org."];
        let inventory = Inventory {
            folders: vec![PublicFolder {
                mail: Some(mail("team", primary, &proxies)),
                ..folder("a", None, 1)
            }],
            mailboxes: vec![mailbox(1, 1, 0)],
            ..Inventory::default()
        };
        let result = plan(&inventory, 1);
        assert!(!result.is_ready());
        assert_eq!(result.remediation.len(), 1 + proxies.len());
        for value in std::iter::once(primary).chain(proxies) {
            assert!(result.remediation.contains(&Remediation::InvalidMailValue {
                folder: "a",
                field: MailField::Address,
                value,
            }));
        }
    }

    #[test]
    fn malformed_or_wrapped_smtp_addresses_block_public_folder_migration() {
        let primary = "te..am@example.org";
        let proxies = [
            "smtp:.team@example.org",
            "SMTP:team.@example.org",
            "smtp:<team@example.org>",
        ];
        let inventory = Inventory {
            folders: vec![PublicFolder {
                mail: Some(mail("team", primary, &proxies)),
                ..folder("a", None, 1)
            }],
            mailboxes: vec![mailbox(1, 1, 0)],
            reserved_addresses: vec!["team@example.org".into()],
            ..Inventory::default()
        };
        let result = plan(&inventory, 1);
        assert!(!result.is_ready());
        for value in std::iter::once(primary).chain(proxies) {
            assert!(result.remediation.contains(&Remediation::InvalidMailValue {
                folder: "a",
                field: MailField::Address,
                value,
            }));
        }
        assert!(bare_smtp("te.am@example.org"));
        assert!(bare_smtp("\"te..am\"@example.org"));
    }

    #[test]
    fn mail_validation_checks_prefixes_before_normalizing_claims() {
        let primary = " SMTP:alice@example.org ";
        let proxies = [
            "smtp:smtp:alice@example.org",
            " SmTp:x500:/o=Old Org/cn=Alice ",
            "X 500:/o=Old Org/cn=Alice",
            "smtp :alice@example.org",
        ];
        let inventory = Inventory {
            folders: vec![PublicFolder {
                mail: Some(mail("alice", primary, &proxies)),
                ..folder("a", None, 1)
            }],
            mailboxes: vec![mailbox(1, 1, 0)],
            ..Inventory::default()
        };
        let result = plan(&inventory, 1);
        assert_eq!(result.remediation.len(), 1 + proxies.len());
        for value in std::iter::once(primary).chain(proxies) {
            assert!(result.remediation.contains(&Remediation::InvalidMailValue {
                folder: "a",
                field: MailField::Address,
                value,
            }));
        }
    }

    #[test]
    fn conflicts_include_every_claimant_and_reserved_recipient() {
        let inventory = Inventory {
            folders: vec![
                PublicFolder {
                    mail: Some(mail("team", "new@example.org", &["smtp:Old@example.org"])),
                    ..folder("b", None, 1)
                },
                PublicFolder {
                    mail: Some(mail("TEAM", "Old@EXAMPLE.org", &[])),
                    ..folder("a", None, 1)
                },
            ],
            reserved_aliases: vec![" Team ".into()],
            reserved_addresses: vec!["SMTP:NEW@example.org".into()],
            mailboxes: vec![mailbox(1, 2, 0)],
            ..Inventory::default()
        };
        let result = plan(&inventory, 1);
        assert!(!result.is_ready());
        assert_eq!(
            result.remediation,
            [
                Remediation::MailConflict {
                    field: MailField::Alias,
                    normalized: "team".into(),
                    folders: vec!["a", "b"],
                    reserved: true
                },
                Remediation::MailConflict {
                    field: MailField::Address,
                    normalized: "new@example.org".into(),
                    folders: vec!["b"],
                    reserved: true
                },
                Remediation::MailConflict {
                    field: MailField::Address,
                    normalized: "old@example.org".into(),
                    folders: vec!["a", "b"],
                    reserved: false
                },
            ]
        );
    }

    #[test]
    fn every_acl_entry_blocks_even_if_repeated_or_the_folder_is_invalid() {
        use PermissionReview::*;
        let entries = [
            ("Anonymous", "ReadItems", false, false, RestrictAnonymous),
            ("DEFAULT", "None", false, false, RestrictDefault),
            ("team", "Editor", true, false, VerifyInheritance),
            ("user", "Owner", true, true, PreserveDeny),
            ("?", "Custom(0x80)", false, false, ResolvePrincipalAndRights),
            ("?", "Custom(0x80)", false, false, ResolvePrincipalAndRights),
        ];
        let mut source = folder("pf", None, 1);
        for (principal, rights, inherited, deny, _) in entries {
            source.permissions.push(LegacyPermission {
                principal: principal.into(),
                rights: rights.into(),
                inherited,
                deny,
            });
        }
        let mut inventory = Inventory {
            folders: vec![source],
            mailboxes: vec![mailbox(1, 1, 0)],
            ..Inventory::default()
        };
        for duplicate in [false, true] {
            if duplicate {
                inventory.folders.push(folder("pf", None, 0));
            }
            let result = plan(&inventory, 1);
            assert!(!result.is_ready());
            let mut expected = vec![];
            if duplicate {
                assert!(result.folders.is_empty());
                expected.push(Remediation::DuplicateFolder("pf"));
            }
            for (entry, (_, _, _, _, action)) in
                inventory.folders[0].permissions.iter().zip(entries)
            {
                expected.push(Remediation::ReviewPermission {
                    folder: "pf",
                    entry,
                    action,
                });
            }
            expected.sort();
            assert_eq!(result.remediation, expected);
        }
    }

    #[test]
    fn input_order_does_not_decide_placements_or_hide_bad_rows() {
        let inventory = Inventory {
            folders: vec![
                folder("b", None, 1),
                folder("a", None, 1),
                PublicFolder {
                    mail: Some(mail("", "broken", &["smtp:"])),
                    ..folder("c", None, 0)
                },
            ],
            mailboxes: vec![
                mailbox(2, 1, 0),
                mailbox(1, 1, 0),
                Mailbox {
                    kind: MailboxKind::Archive,
                    ..mailbox(3, 8, 0)
                },
            ],
            archives: vec![
                archive("z", 3, 1),
                archive("dup", 3, 8),
                archive("dup", 3, 2),
                archive("a", 3, 7),
            ],
            ..Inventory::default()
        };
        let reversed = Inventory {
            folders: inventory.folders.iter().rev().cloned().collect(),
            mailboxes: inventory.mailboxes.iter().rev().cloned().collect(),
            archives: inventory.archives.iter().rev().cloned().collect(),
            ..Inventory::default()
        };
        let result = plan(&inventory, 1);
        assert_eq!(result, plan(&reversed, 1));
        assert_eq!(result.archives.len(), 2);
        assert_eq!(result.folders[0].folder.id, "a");
        assert_eq!(result.remediation.len(), 4);
        assert!(result
            .remediation
            .contains(&Remediation::DuplicateArchive("dup")));
        assert_eq!(
            result
                .remediation
                .iter()
                .filter(|r| matches!(r, Remediation::InvalidMailValue { .. }))
                .count(),
            3
        );
    }
}
