//! Offline Exchange SE CU1 Public Folder placement for one authorized snapshot.
//! Supply complete effective ACLs and dedicated, empty destinations with no
//! other readers. Address/proxy checks and capacity belong to the inventory
//! preflight. This planner neither registers mail routes nor applies grants.
#![forbid(unsafe_code)]

use super::microsoft::MAX_FOLDERS;
use setjoin_mailboxes::pf_pst_migrator::{LegacyPermission, PublicFolder};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

// Match the Microsoft connector's one-based depth and folder limits.
pub const MAX_DEPTH: usize = 32;
pub const MAX_ACL_ENTRIES: usize = 100_000;
pub const MAX_FOLDER_ACL_ENTRIES: usize = 4096;
const MAX_TAG_BYTES: usize = 1024;

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub enum Destination {
    /// The existing owner must already have Owner rights on every source folder.
    Mailbox {
        mailbox_id: i64,
        owner_user_id: i64,
    },
    SharedMailbox {
        mailbox_id: i64,
    },
    DriveSpace {
        space_id: i64,
    },
}

/// The operator chooses a destination for every folder, including containers.
#[derive(Clone, Copy)]
pub struct Mapping<'a> {
    pub folder: &'a PublicFolder,
    pub destination: Destination,
}

#[derive(Eq, PartialEq)]
pub struct Placement<'a> {
    pub folder_id: &'a str,
    pub source_parent_id: Option<&'a str>,
    /// Only a parent in the same destination can be linked locally.
    pub local_parent_id: Option<&'a str>,
    pub depth: usize,
    pub mail_enabled: bool,
    pub destination: Destination,
    /// Non-exclusive user tag or Drive node name. Never a system location.
    pub name: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanError {
    EmptyInventory,
    LimitExceeded,
    InvalidFolder,
    DuplicateFolder,
    MissingParent,
    Cycle,
    DepthExceeded,
    InvalidDestination,
    MailRequiresMailbox,
    NameConflict,
    InvalidPrincipalMap,
    Overflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReviewReason {
    MissingAcl,
    UnmappedPrincipal,
    DuplicatePrincipal,
    BroadPrincipal,
    Deny,
    Inherited,
    UnsupportedRights,
    OwnerMismatch,
    DifferentReaders,
}

/// Private review evidence retains the exact source right, including denies.
#[derive(Eq, PartialEq)]
pub struct OwnerReview<'a> {
    pub folder_id: &'a str,
    pub entry: Option<&'a LegacyPermission>,
    pub reason: ReviewReason,
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
pub enum Grant {
    MailboxRead(i64),
    DriveViewer(i64),
}

/// No partial grants are available when any folder needs review.
#[derive(Eq, PartialEq)]
pub enum AccessPlan<'a> {
    Ready(BTreeMap<Destination, BTreeSet<Grant>>),
    OwnerReview(Vec<OwnerReview<'a>>),
}

/// Aggregate-only diagnostics. A single entry can need several reviews.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Report {
    pub folders: usize,
    pub mail_enabled: usize,
    pub mailbox_tags: usize,
    pub drive_folders: usize,
    pub bytes: u64,
    pub acl_entries: usize,
    pub unmapped_principals: usize,
    pub owner_reviews: usize,
}

#[derive(Eq, PartialEq)]
#[must_use]
pub struct PublicFolderPlan<'a> {
    /// Provisional until all owner reviews have been resolved.
    pub placements: Vec<Placement<'a>>,
    pub access: AccessPlan<'a>,
    pub report: Report,
}

impl fmt::Debug for PublicFolderPlan<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicFolderPlan")
            .field("report", &self.report)
            .finish_non_exhaustive()
    }
}

fn valid(value: &str, limit: usize) -> bool {
    !value.is_empty()
        && value.len() <= limit
        && value.trim() == value
        && !matches!(value, "." | "..")
        && !value.contains(char::is_control)
}

fn broad(principal: &str) -> bool {
    principal.eq_ignore_ascii_case("Default") || principal.eq_ignore_ascii_case("Anonymous")
}

fn validate_destination(
    destination: Destination,
    mail_enabled: bool,
    mailboxes: &mut BTreeMap<i64, Destination>,
) -> Result<(), PlanError> {
    let id = match destination {
        Destination::Mailbox {
            mailbox_id,
            owner_user_id,
        } if owner_user_id > 0 => mailbox_id,
        Destination::SharedMailbox { mailbox_id } => mailbox_id,
        Destination::DriveSpace { space_id } if space_id > 0 => {
            return if mail_enabled {
                Err(PlanError::MailRequiresMailbox)
            } else {
                Ok(())
            };
        }
        _ => return Err(PlanError::InvalidDestination),
    };
    // A mailbox ID cannot acquire a second owner or masquerade as shared.
    if id <= 0 || *mailboxes.entry(id).or_insert(destination) != destination {
        return Err(PlanError::InvalidDestination);
    }
    Ok(())
}

fn place<'a>(
    mapping: Mapping<'a>,
    parent: Option<&Placement<'a>>,
) -> Result<Placement<'a>, PlanError> {
    let Mapping {
        folder,
        destination,
    } = mapping;
    let depth = parent
        .map_or(0, |p| p.depth)
        .checked_add(1)
        .ok_or(PlanError::Overflow)?;
    if depth > MAX_DEPTH {
        return Err(PlanError::DepthExceeded);
    }
    let local = parent.filter(|p| p.destination == destination);
    let name = match destination {
        Destination::DriveSpace { .. } => {
            if folder.name.contains('/') || folder.name.chars().count() > 255 {
                return Err(PlanError::InvalidFolder);
            }
            folder.name.clone()
        }
        _ => {
            // Match microsoft::tag_path escaping. Even a localized Inbox is
            // literal Public Folder content and must bypass folder_i18n.
            let prefix = local.map_or("Public Folders", |p| p.name.as_str());
            let segment = folder.name.replace('%', "%25").replace('/', "%2F");
            let tag = format!("{prefix}/{segment}");
            if tag.len() > MAX_TAG_BYTES {
                return Err(PlanError::LimitExceeded);
            }
            tag
        }
    };
    Ok(Placement {
        folder_id: &folder.id,
        source_parent_id: folder.parent_id.as_deref(),
        local_parent_id: local.map(|p| p.folder_id),
        depth,
        mail_enabled: folder.mail.is_some(),
        destination,
        name,
    })
}

fn resolve_acl<'a>(
    mapping: Mapping<'a>,
    principals: &BTreeMap<String, i64>,
    reviews: &mut Vec<OwnerReview<'a>>,
) -> BTreeSet<Grant> {
    use ReviewReason::*;

    let Mapping {
        folder,
        destination,
    } = mapping;
    let mut review = |entry, reason| {
        reviews.push(OwnerReview {
            folder_id: &folder.id,
            entry,
            reason,
        })
    };
    let mut grants = BTreeSet::new();
    if folder.permissions.is_empty() {
        review(None, MissingAcl);
        return grants;
    }
    let owner = match destination {
        Destination::Mailbox { owner_user_id, .. } => Some(owner_user_id),
        _ => None,
    };
    let mut owner_seen = false;
    let mut seen = BTreeSet::new();
    let mut entries: Vec<_> = folder.permissions.iter().collect();
    entries.sort_unstable();
    for entry in entries {
        let principal = &entry.principal;
        let rights = &entry.rights;
        if !seen.insert(principal.to_lowercase()) {
            review(Some(entry), DuplicatePrincipal);
        }
        if entry.deny {
            review(Some(entry), Deny);
        }
        if entry.inherited {
            review(Some(entry), Inherited);
        }
        if broad(principal) {
            if !rights.eq_ignore_ascii_case("None") {
                review(Some(entry), BroadPrincipal);
            }
            continue;
        }
        let Some(&user) = principals.get(principal) else {
            review(Some(entry), UnmappedPrincipal);
            continue;
        };
        if entry.deny || entry.inherited {
            continue;
        }
        if owner == Some(user) {
            owner_seen = true;
            if !rights.eq_ignore_ascii_case("Owner") {
                review(Some(entry), OwnerMismatch);
            }
        } else if rights.eq_ignore_ascii_case("Reviewer") {
            grants.insert(match destination {
                Destination::DriveSpace { .. } => Grant::DriveViewer(user),
                _ => Grant::MailboxRead(user),
            });
        } else if !rights.eq_ignore_ascii_case("None") {
            // Mapping Author, Editor, Owner or custom folder rights to
            // full_access would extend them to the entire mailbox.
            review(Some(entry), UnsupportedRights);
        }
    }
    if owner.is_some() && !owner_seen {
        review(None, OwnerMismatch);
    }
    grants
}

fn index_folders<'a>(
    mappings: &[Mapping<'a>],
    report: &mut Report,
) -> Result<BTreeMap<&'a str, Mapping<'a>>, PlanError> {
    let mut index = BTreeMap::new();
    let mut mailboxes = BTreeMap::new();
    for &mapping in mappings {
        let folder = mapping.folder;
        if !valid(&folder.id, 4096)
            || folder.parent_id.as_ref().is_some_and(|id| !valid(id, 4096))
            || !valid(&folder.name, 1024)
        {
            return Err(PlanError::InvalidFolder);
        }
        if index.insert(folder.id.as_str(), mapping).is_some() {
            return Err(PlanError::DuplicateFolder);
        }
        validate_destination(mapping.destination, folder.mail.is_some(), &mut mailboxes)?;
        report.bytes = report
            .bytes
            .checked_add(folder.bytes)
            .ok_or(PlanError::Overflow)?;
        report.acl_entries = report
            .acl_entries
            .checked_add(folder.permissions.len())
            .ok_or(PlanError::Overflow)?;
        if report.acl_entries > MAX_ACL_ENTRIES
            || folder.permissions.len() > MAX_FOLDER_ACL_ENTRIES
            || folder
                .permissions
                .iter()
                .any(|e| e.principal.len() > 1024 || e.rights.len() > 1024)
        {
            return Err(PlanError::LimitExceeded);
        }
    }
    Ok(index)
}

/// Keys are exact, trusted individual trustee IDs. Never infer a match from
/// display names or collapse two source identities into a single user.
/// Walk the forest breadth first, breaking sibling ties by opaque source ID.
pub fn plan_public_folders<'a>(
    mappings: &[Mapping<'a>],
    principals: &BTreeMap<String, i64>,
) -> Result<PublicFolderPlan<'a>, PlanError> {
    if mappings.is_empty() {
        return Err(PlanError::EmptyInventory);
    }
    if mappings.len() > MAX_FOLDERS || principals.len() > MAX_ACL_ENTRIES {
        return Err(PlanError::LimitExceeded);
    }
    let mut users = BTreeSet::new();
    for (key, &user) in principals {
        if !valid(key, 1024) || broad(key) || user <= 0 || !users.insert(user) {
            return Err(PlanError::InvalidPrincipalMap);
        }
    }

    let mut report = Report {
        folders: mappings.len(),
        ..Report::default()
    };
    let index = index_folders(mappings, &mut report)?;
    let mut children = BTreeMap::<_, Vec<_>>::new();
    let mut queue = VecDeque::new();
    for &mapping in index.values() {
        if let Some(parent) = mapping.folder.parent_id.as_deref() {
            if !index.contains_key(parent) {
                return Err(PlanError::MissingParent);
            }
            children.entry(parent).or_default().push(mapping);
        } else {
            queue.push_back((mapping, None));
        }
    }

    let mut placements = Vec::with_capacity(mappings.len());
    let mut names = BTreeSet::new();
    let mut reviews = Vec::new();
    let mut access = BTreeMap::new();
    while let Some((mapping, parent_index)) = queue.pop_front() {
        let parent = parent_index
            .map(|i| placements.get(i).ok_or(PlanError::MissingParent))
            .transpose()?;
        let row = place(mapping, parent)?;
        if !names.insert((
            row.destination,
            row.local_parent_id,
            row.name.to_lowercase(),
        )) {
            return Err(PlanError::NameConflict);
        }
        // A tag isn't an ACL boundary. Propose a single reader set per
        // dedicated destination, never the union of differing folder ACLs.
        let readers = resolve_acl(mapping, principals, &mut reviews);
        if let Some(first) = access.get(&row.destination) {
            if first != &readers {
                reviews.push(OwnerReview {
                    folder_id: row.folder_id,
                    entry: None,
                    reason: ReviewReason::DifferentReaders,
                });
            }
        } else {
            access.insert(row.destination, readers);
        }
        if let Some(descendants) = children.remove(row.folder_id) {
            queue.extend(
                descendants
                    .into_iter()
                    .map(|child| (child, Some(placements.len()))),
            );
        }
        placements.push(row);
    }
    // With every parent accounted for, only a cycle can strand nodes.
    if placements.len() != mappings.len() {
        return Err(PlanError::Cycle);
    }
    report.mail_enabled = placements.iter().filter(|p| p.mail_enabled).count();
    report.drive_folders = placements
        .iter()
        .filter(|p| matches!(p.destination, Destination::DriveSpace { .. }))
        .count();
    report.mailbox_tags = report
        .folders
        .checked_sub(report.drive_folders)
        .ok_or(PlanError::Overflow)?;
    report.owner_reviews = reviews.len();
    report.unmapped_principals = reviews
        .iter()
        .filter(|r| r.reason == ReviewReason::UnmappedPrincipal)
        .filter_map(|r| r.entry.map(|e| e.principal.as_str()))
        .collect::<BTreeSet<_>>()
        .len();
    let access = if reviews.is_empty() {
        AccessPlan::Ready(access)
    } else {
        AccessPlan::OwnerReview(reviews)
    };
    Ok(PublicFolderPlan {
        placements,
        access,
        report,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_mailboxes::pf_pst_migrator::MailIdentity;

    const SHARED: Destination = Destination::SharedMailbox { mailbox_id: 17 };
    const DRIVE: Destination = Destination::DriveSpace { space_id: 17 };
    const PERSONAL: Destination = Destination::Mailbox {
        mailbox_id: 18,
        owner_user_id: 23,
    };

    fn permission(principal: &str, rights: &str) -> LegacyPermission {
        LegacyPermission {
            principal: principal.into(),
            rights: rights.into(),
            inherited: false,
            deny: false,
        }
    }

    fn folder(id: &str, parent: Option<&str>) -> PublicFolder {
        PublicFolder {
            id: id.into(),
            name: id.into(),
            parent_id: parent.map(str::to_owned),
            bytes: 7,
            mail: None,
            permissions: vec![permission("trustee", "Reviewer")],
        }
    }

    fn mail() -> MailIdentity {
        MailIdentity {
            alias: "private-alias".into(),
            primary_smtp: "private@example.invalid".into(),
            proxy_addresses: vec![],
        }
    }

    fn to(folder: &PublicFolder, destination: Destination) -> Mapping<'_> {
        Mapping {
            folder,
            destination,
        }
    }

    fn plan<'a>(rows: &[Mapping<'a>]) -> Result<PublicFolderPlan<'a>, PlanError> {
        plan_public_folders(rows, &BTreeMap::from([("trustee".into(), 23)]))
    }

    #[test]
    fn parent_first_qualified_tags_and_private_destination_boundaries() -> Result<(), PlanError> {
        let mut root = folder("z", None);
        root.name = "收件箱".into();
        root.mail = Some(mail());
        let mut child = folder("b", Some("z"));
        child.name = "a/%2F".into();
        let docs = folder("docs", Some("b"));
        let mut personal = folder("private", Some("docs"));
        personal.permissions = vec![permission("trustee", "Owner")];
        let mut rows = [
            to(&personal, PERSONAL),
            to(&docs, DRIVE),
            to(&child, SHARED),
            to(&root, SHARED),
        ];
        let result = plan(&rows)?;
        rows.reverse();
        assert_eq!(result, plan(&rows)?);
        let summary: Vec<_> = result
            .placements
            .iter()
            .map(|p| {
                (
                    p.name.as_str(),
                    p.depth,
                    p.source_parent_id,
                    p.local_parent_id,
                )
            })
            .collect();
        assert_eq!(
            summary,
            [
                ("Public Folders/收件箱", 1, None, None),
                ("Public Folders/收件箱/a%2F%252F", 2, Some("z"), Some("z")),
                ("docs", 3, Some("b"), None),
                ("Public Folders/private", 4, Some("docs"), None),
            ]
        );
        assert!(
            result.access
                == AccessPlan::Ready(BTreeMap::from([
                    (SHARED, BTreeSet::from([Grant::MailboxRead(23)])),
                    (DRIVE, BTreeSet::from([Grant::DriveViewer(23)])),
                    (PERSONAL, BTreeSet::new()),
                ]))
        );
        assert_eq!(
            result.report,
            Report {
                folders: 4,
                mail_enabled: 1,
                mailbox_tags: 3,
                drive_folders: 1,
                bytes: 28,
                acl_entries: 4,
                ..Report::default()
            }
        );
        assert_eq!(
            plan(&[to(&root, DRIVE)]),
            Err(PlanError::MailRequiresMailbox)
        );
        Ok(())
    }

    #[test]
    fn rejects_invalid_forests_including_disconnected_cycles() {
        let root = folder("root", None);
        let a = folder("a", Some("b"));
        let b = folder("b", Some("a"));
        let r = to(&root, SHARED);
        assert_eq!(plan(&[]), Err(PlanError::EmptyInventory));
        assert_eq!(plan(&[r, r]), Err(PlanError::DuplicateFolder));
        assert_eq!(plan(&[r, to(&a, DRIVE)]), Err(PlanError::MissingParent));
        assert_eq!(
            plan(&[r, to(&a, DRIVE), to(&b, SHARED)]),
            Err(PlanError::Cycle)
        );
        assert_eq!(
            plan(&[to(&folder("a", Some("a")), SHARED)]),
            Err(PlanError::Cycle)
        );
    }

    #[test]
    fn bounds_depth_even_across_destinations() -> Result<(), PlanError> {
        let mut folders = vec![folder("0", None)];
        for i in 1..=MAX_DEPTH {
            folders.push(folder(&i.to_string(), Some(&(i - 1).to_string())));
        }
        let mut rows: Vec<_> = folders
            .iter()
            .enumerate()
            .map(|(i, f)| to(f, if i % 2 == 0 { DRIVE } else { SHARED }))
            .collect();
        assert_eq!(plan(&rows), Err(PlanError::DepthExceeded));
        rows.pop();
        assert_eq!(
            plan(&rows)?.placements.last().map(|p| p.depth),
            Some(MAX_DEPTH)
        );
        Ok(())
    }

    #[test]
    fn rejects_collisions_and_conflicting_mailbox_identities() {
        let first = folder("First", None);
        let second = folder("first", None);
        for dest in [DRIVE, SHARED] {
            assert_eq!(
                plan(&[to(&first, dest), to(&second, dest)]),
                Err(PlanError::NameConflict)
            );
        }
        let alias = Destination::SharedMailbox { mailbox_id: 18 };
        assert_eq!(
            plan(&[to(&first, alias), to(&second, PERSONAL)]),
            Err(PlanError::InvalidDestination)
        );
        assert_eq!(
            plan(&[to(&first, Destination::DriveSpace { space_id: 0 })]),
            Err(PlanError::InvalidDestination)
        );
    }

    #[test]
    fn no_grants_or_private_data_escape_unmapped_acl() -> Result<(), PlanError> {
        let mut f = folder("private-folder", None);
        f.mail = Some(mail());
        f.permissions
            .push(permission("private-trustee", "Reviewer"));
        let clean = folder("other", None);
        let result = plan(&[to(&f, SHARED), to(&clean, DRIVE)])?;
        assert!(
            matches!(&result.access, AccessPlan::OwnerReview(rows) if matches!(
                rows.as_slice(), [row] if row.reason == ReviewReason::UnmappedPrincipal
                    && row.entry == f.permissions.last() && row.folder_id == f.id
            ))
        );
        assert_eq!(result.report.unmapped_principals, 1);
        assert_eq!(format!("{result:?}"),
            "PublicFolderPlan { report: Report { folders: 2, mail_enabled: 1, mailbox_tags: 1, drive_folders: 1, bytes: 14, acl_entries: 3, unmapped_principals: 1, owner_reviews: 1 }, .. }");
        Ok(())
    }

    #[test]
    fn unresolved_denies_keep_all_findings_and_count_distinct_trustees() -> Result<(), PlanError> {
        let mut first = folder("one", None);
        first.permissions = vec![LegacyPermission {
            deny: true,
            inherited: true,
            ..permission("unknown", "Reviewer")
        }];
        let mut second = folder("two", None);
        second.permissions = vec![permission("unknown", "None")];
        let result = plan(&[to(&first, DRIVE), to(&second, SHARED)])?;
        assert_eq!(result.report.unmapped_principals, 1);
        assert_eq!(result.report.owner_reviews, 4);
        assert!(matches!(result.access, AccessPlan::OwnerReview(rows)
        if rows.iter().map(|r| r.reason).eq([
            ReviewReason::Deny,
            ReviewReason::Inherited,
            ReviewReason::UnmappedPrincipal,
            ReviewReason::UnmappedPrincipal,
        ])));
        Ok(())
    }

    #[test]
    fn unsafe_or_incomplete_acl_is_held_for_owner_review() -> Result<(), PlanError> {
        use ReviewReason::*;
        let reader = permission("trustee", "Reviewer");
        for (entries, reason) in [
            (vec![], MissingAcl),
            (vec![permission("Default", "Reviewer")], BroadPrincipal),
            (vec![permission("ANONYMOUS", "Contributor")], BroadPrincipal),
            (vec![permission("trustee", "Editor")], UnsupportedRights),
            (vec![permission("trustee", "Owner")], UnsupportedRights),
            (vec![permission("trustee", "Custom")], UnsupportedRights),
            (
                vec![LegacyPermission {
                    deny: true,
                    ..reader.clone()
                }],
                Deny,
            ),
            (
                vec![LegacyPermission {
                    inherited: true,
                    ..reader.clone()
                }],
                Inherited,
            ),
            (vec![reader.clone(), reader.clone()], DuplicatePrincipal),
        ] {
            let mut f = folder("a", None);
            f.permissions = entries;
            let result = plan(&[to(&f, SHARED)])?;
            assert!(matches!(result.access, AccessPlan::OwnerReview(rows)
                if rows.iter().any(|r| r.reason == reason)));
        }
        Ok(())
    }

    #[test]
    fn no_reader_union_or_implicit_owner_access() -> Result<(), PlanError> {
        let root = folder("root", None);
        let mut child = folder("child", Some("root"));
        child.permissions = vec![
            permission("Default", "None"),
            permission("Anonymous", "None"),
        ];
        for dest in [SHARED, DRIVE] {
            let result = plan(&[to(&root, dest), to(&child, dest)])?;
            assert!(matches!(result.access, AccessPlan::OwnerReview(rows)
                if rows.iter().any(|r| r.reason == ReviewReason::DifferentReaders)));
        }
        assert!(matches!(
            plan(&[to(&root, SHARED), to(&child, DRIVE)])?.access,
            AccessPlan::Ready(_)
        ));
        assert!(
            matches!(plan(&[to(&root, PERSONAL)])?.access, AccessPlan::OwnerReview(rows)
            if rows.iter().any(|r| r.reason == ReviewReason::OwnerMismatch))
        );
        Ok(())
    }

    #[test]
    fn invalid_identity_maps_and_excess_input_fail_closed() {
        let f = folder("a", None);
        let row = to(&f, SHARED);
        for users in [
            BTreeMap::from([("trustee".into(), 0)]),
            BTreeMap::from([("Default".into(), 1)]),
            BTreeMap::from([("trustee".into(), 1), ("other".into(), 1)]),
        ] {
            assert_eq!(
                plan_public_folders(&[row], &users),
                Err(PlanError::InvalidPrincipalMap)
            );
        }
        assert_eq!(
            plan(&vec![row; MAX_FOLDERS + 1]),
            Err(PlanError::LimitExceeded)
        );
        let mut other = folder("b", None);
        other.bytes = u64::MAX;
        assert_eq!(plan(&[row, to(&other, SHARED)]), Err(PlanError::Overflow));
        other.name = "x".repeat(MAX_TAG_BYTES);
        assert_eq!(plan(&[to(&other, SHARED)]), Err(PlanError::LimitExceeded));
        other.name = "invalid\nname".into();
        assert_eq!(plan(&[to(&other, DRIVE)]), Err(PlanError::InvalidFolder));
        other.name = "valid".into();
        other.permissions = vec![permission("trustee", "Reviewer"); MAX_FOLDER_ACL_ENTRIES + 1];
        assert_eq!(plan(&[to(&other, DRIVE)]), Err(PlanError::LimitExceeded));
    }
}
