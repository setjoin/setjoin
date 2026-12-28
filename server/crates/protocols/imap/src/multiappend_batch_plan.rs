//! RFC 3502 preflight for one resolved APPEND destination. No UID allocation,
//! quota reservation or writes occur here. The caller must verify the literal
//! lengths and commit the entire ordered batch in one transaction, rechecking
//! authority and quota under the mailbox lock before reporting success.
#![forbid(unsafe_code)]

use crate::acl_rights_matrix::EffectiveRights;
use crate::idle_notify::FolderKey;
use crate::quota_move::{QuotaResource, QuotaRoot};
use crate::shared_namespace::Permission;

pub const MAX_MESSAGES: usize = 1024;
/// Same ceiling as the single-message APPEND handler.
pub const MAX_LITERAL_BYTES: u64 = 50_000_000;
pub const MAX_BATCH_BYTES: u64 = 100_000_000;
pub const MAX_FLAGS: usize = 64;
pub const MAX_FLAG_BYTES: usize = 64;
const MAX_ROOTS: usize = 64;
const MAX_ROOT_NAME_BYTES: usize = 4096;

/// Trusted, complete snapshot for the authenticated principal and destination.
/// Missing byte quota or unresolved ACLs must never be treated as unlimited.
#[derive(Clone, Copy, Debug)]
pub struct Snapshot<'a> {
    pub key: FolderKey,
    pub rights: &'a EffectiveRights,
    pub read_only: bool,
    pub used_bytes: u64,
    pub limit_bytes: u64,
    /// All additional RFC 9208 limits. Empty means explicitly no other roots.
    pub quota_roots: &'a [QuotaRoot<'a>],
    /// Keywords and client-settable system flags accepted by this destination.
    pub allowed_flags: &'a [&'a str],
}

/// Metadata in literal order. The key comes from destination resolution,
/// never from a client-supplied identity or a display name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Entry<'a> {
    pub key: FolderKey,
    pub literal_bytes: u64,
    /// Every flag must be allowlisted and authorized for this principal.
    pub flags: &'a [&'a str],
    /// Decoded RFC 3501 date-time without quotes. None uses delivery time.
    pub internal_date: Option<&'a str>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct BatchPlan<'a> {
    entries: &'a [Entry<'a>],
    total_bytes: u64,
}

impl<'a> BatchPlan<'a> {
    pub fn entries(&self) -> &'a [Entry<'a>] {
        self.entries
    }

    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    AccessDenied,
    InvalidCount,
    InvalidLiteralSize,
    BatchTooLarge,
    InvalidFlag,
    InvalidInternalDate,
    InvalidQuota,
    Overflow,
    OverQuota(QuotaResource),
}

/// Validate every entry before releasing any part of the plan. A zero-length
/// literal cancels the entire MULTIAPPEND, including earlier valid literals.
pub fn plan_multiappend<'a>(
    snapshot: Snapshot<'_>,
    entries: &'a [Entry<'a>],
) -> Result<BatchPlan<'a>, Error> {
    let key = snapshot.key;
    if key.user_id <= 0 || key.mailbox_id <= 0 || key.tag_id <= 0 {
        return Err(Error::InvalidScope);
    }
    if snapshot.read_only || !snapshot.rights.allows(Permission::Insert) {
        return Err(Error::AccessDenied);
    }
    if entries.is_empty() || entries.len() > MAX_MESSAGES {
        return Err(Error::InvalidCount);
    }
    validate_flags(snapshot.allowed_flags)?;
    let mut total_bytes = 0_u64;
    for entry in entries {
        if entry.key != key {
            return Err(Error::InvalidScope);
        }
        if !(1..=MAX_LITERAL_BYTES).contains(&entry.literal_bytes) {
            return Err(Error::InvalidLiteralSize);
        }
        total_bytes = total_bytes
            .checked_add(entry.literal_bytes)
            .ok_or(Error::Overflow)?;
        if total_bytes > MAX_BATCH_BYTES {
            return Err(Error::BatchTooLarge);
        }
        validate_flags(entry.flags)?;
        for flag in entry.flags {
            let permission = if flag.eq_ignore_ascii_case(r"\Seen") {
                Permission::SetSeen
            } else if flag.eq_ignore_ascii_case(r"\Deleted") {
                Permission::SetDeleted
            } else {
                Permission::WriteFlags
            };
            if !snapshot.rights.allows(permission) {
                return Err(Error::AccessDenied);
            }
            if !snapshot
                .allowed_flags
                .iter()
                .any(|f| f.eq_ignore_ascii_case(flag))
            {
                return Err(Error::InvalidFlag);
            }
        }
        if let Some(date) = entry.internal_date {
            validate_internal_date(date)?;
        }
    }
    let count = u64::try_from(entries.len()).map_err(|_| Error::Overflow)?;
    check_quota(snapshot, total_bytes, count)?;
    Ok(BatchPlan {
        entries,
        total_bytes,
    })
}

fn check_quota(snapshot: Snapshot<'_>, bytes: u64, count: u64) -> Result<(), Error> {
    if snapshot
        .used_bytes
        .checked_add(bytes)
        .ok_or(Error::Overflow)?
        > snapshot.limit_bytes
    {
        return Err(Error::OverQuota(QuotaResource::Storage));
    }
    let mut roots = snapshot.quota_roots;
    if roots.len() > MAX_ROOTS {
        return Err(Error::InvalidQuota);
    }
    while let Some((root, rest)) = roots.split_first() {
        // The default quota root may have an empty name.
        if root.name.len() > MAX_ROOT_NAME_BYTES
            || root.name.chars().any(char::is_control)
            || rest.iter().any(|other| other.name == root.name)
            || root.resources.len() > 4
        {
            return Err(Error::InvalidQuota);
        }
        let mut resources = root.resources;
        while let Some((quota, others)) = resources.split_first() {
            if others.iter().any(|other| other.resource == quota.resource) {
                return Err(Error::InvalidQuota);
            }
            let charge = match quota.resource {
                // Round once for the entire command, never down for small literals.
                QuotaResource::Storage => bytes.div_ceil(1024),
                QuotaResource::Message => count,
                QuotaResource::Mailbox | QuotaResource::AnnotationStorage => 0,
            };
            if quota.usage.checked_add(charge).ok_or(Error::Overflow)? > quota.limit {
                return Err(Error::OverQuota(quota.resource));
            }
            resources = others;
        }
        roots = rest;
    }
    Ok(())
}

// RFC 3501 §2.3.2. Only the server may set \Recent.
const SYSTEM_FLAGS: [&str; 5] = [r"\Seen", r"\Answered", r"\Flagged", r"\Deleted", r"\Draft"];

fn validate_flags(mut flags: &[&str]) -> Result<(), Error> {
    if flags.len() > MAX_FLAGS {
        return Err(Error::InvalidFlag);
    }
    while let Some((flag, rest)) = flags.split_first() {
        if flag.is_empty()
            || flag.len() > MAX_FLAG_BYTES
            || rest.iter().any(|other| other.eq_ignore_ascii_case(flag))
        {
            return Err(Error::InvalidFlag);
        }
        let valid = if flag.starts_with('\\') {
            SYSTEM_FLAGS
                .iter()
                .any(|name| name.eq_ignore_ascii_case(flag))
        } else {
            flag.bytes()
                .all(|b| b.is_ascii_graphic() && !b"(){%*\"\\]".contains(&b))
        };
        if !valid {
            return Err(Error::InvalidFlag);
        }
        flags = rest;
    }
    Ok(())
}

fn decimal(field: &str, width: usize) -> Result<u16, Error> {
    if field.len() != width || !field.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidInternalDate);
    }
    field.parse().map_err(|_| Error::InvalidInternalDate)
}

pub(crate) fn validate_internal_date(value: &str) -> Result<(), Error> {
    let invalid = Error::InvalidInternalDate;
    // Fixed-width " 7-Feb-2024 09:08:07 -0330" or "07-Feb-2024 09:08:07 -0330".
    if value.len() != 26 {
        return Err(invalid);
    }
    let (day, rest) = value.split_once('-').ok_or(invalid)?;
    let (month, rest) = rest.split_once('-').ok_or(invalid)?;
    let (year, rest) = rest.split_once(' ').ok_or(invalid)?;
    let (clock, zone) = rest.split_once(' ').ok_or(invalid)?;
    let day = match day.strip_prefix(' ') {
        Some(digit) => decimal(digit, 1)?,
        None => decimal(day, 2)?,
    };
    let year = decimal(year, 4)?;
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let mut month: [u8; 3] = month.as_bytes().try_into().map_err(|_| invalid)?;
    month.make_ascii_lowercase();
    let days = match &month {
        b"feb" if leap => 29,
        b"feb" => 28,
        b"apr" | b"jun" | b"sep" | b"nov" => 30,
        b"jan" | b"mar" | b"may" | b"jul" | b"aug" | b"oct" | b"dec" => 31,
        _ => return Err(invalid),
    };
    if year == 0 || day == 0 || day > days {
        return Err(invalid);
    }
    let (hour, rest) = clock.split_once(':').ok_or(invalid)?;
    let (minute, second) = rest.split_once(':').ok_or(invalid)?;
    let offset = zone.strip_prefix(['+', '-']).ok_or(invalid)?;
    let (zh, zm) = offset.split_at_checked(2).ok_or(invalid)?;
    if decimal(hour, 2)? > 23
        || decimal(minute, 2)? > 59
        || decimal(second, 2)? > 59
        || decimal(zh, 2)? > 23
        || decimal(zm, 2)? > 59
    {
        return Err(invalid);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl_rights_matrix::{evaluate, DelegateRole};
    use crate::quota_move::Quota;
    use crate::shared_namespace::Grant;

    const KEY: FolderKey = FolderKey {
        user_id: 1,
        mailbox_id: 2,
        tag_id: 3,
    };
    const ENTRY: Entry<'static> = Entry {
        key: KEY,
        literal_bytes: 512,
        flags: &[],
        internal_date: None,
    };

    fn snapshot(rights: &EffectiveRights) -> Snapshot<'_> {
        Snapshot {
            key: KEY,
            rights,
            read_only: false,
            used_bytes: 0,
            limit_bytes: MAX_BATCH_BYTES,
            quota_roots: &[],
            allowed_flags: &["$Forwarded", "project"],
        }
    }

    #[test]
    fn ordered_batch_fits_exact_byte_and_root_limits() -> Result<(), Error> {
        let rights = evaluate(DelegateRole::Editor.grant(), "");
        let mut dest = snapshot(&rights);
        dest.used_bytes = 100;
        dest.limit_bytes = 1124;
        dest.quota_roots = &[QuotaRoot {
            name: "",
            resources: &[
                Quota {
                    resource: QuotaResource::Storage,
                    usage: 1,
                    limit: 2,
                },
                Quota {
                    resource: QuotaResource::Message,
                    usage: 7,
                    limit: 9,
                },
            ],
        }];
        let entries = [
            ENTRY,
            Entry {
                flags: &["$FORWARDED", "Project"],
                internal_date: Some("29-fEB-2000 23:59:59 -0330"),
                ..ENTRY
            },
        ];
        let plan = plan_multiappend(dest, &entries)?;
        assert_eq!(plan.entries(), entries);
        assert_eq!(plan.total_bytes(), 1024);
        Ok(())
    }

    #[test]
    fn insert_is_mandatory_and_does_not_imply_flag_rights() {
        for rights in [
            evaluate(Grant::Revoked, ""),
            evaluate(DelegateRole::Reviewer.grant(), ""),
            evaluate(DelegateRole::Owner.grant(), "-i"),
            evaluate(DelegateRole::Editor.grant(), "-?"),
        ] {
            assert_eq!(
                plan_multiappend(snapshot(&rights), &[ENTRY]),
                Err(Error::AccessDenied)
            );
        }
        let insert = evaluate(Grant::Active(&[Permission::Insert]), "");
        let mut dest = snapshot(&insert);
        assert!(plan_multiappend(dest, &[ENTRY]).is_ok());
        let flagged = Entry {
            flags: &["project"],
            ..ENTRY
        };
        assert_eq!(
            plan_multiappend(dest, &[ENTRY, flagged]),
            Err(Error::AccessDenied)
        );
        dest.read_only = true;
        assert_eq!(plan_multiappend(dest, &[ENTRY]), Err(Error::AccessDenied));
    }

    #[test]
    fn rejects_mixed_or_invalid_principal_mailbox_and_tag() {
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let dest = snapshot(&rights);
        for key in [
            FolderKey { user_id: 9, ..KEY },
            FolderKey {
                mailbox_id: 9,
                ..KEY
            },
            FolderKey { tag_id: 9, ..KEY },
        ] {
            let other = Entry { key, ..ENTRY };
            assert_eq!(
                plan_multiappend(dest, &[ENTRY, other]),
                Err(Error::InvalidScope)
            );
        }
        for key in [
            FolderKey { user_id: 0, ..KEY },
            FolderKey {
                mailbox_id: -1,
                ..KEY
            },
            FolderKey { tag_id: 0, ..KEY },
        ] {
            assert_eq!(
                plan_multiappend(Snapshot { key, ..dest }, &[Entry { key, ..ENTRY }]),
                Err(Error::InvalidScope)
            );
        }
    }

    #[test]
    fn count_and_literal_boundaries_include_late_cancellation() {
        let rights = evaluate(DelegateRole::Author.grant(), "");
        let dest = snapshot(&rights);
        assert_eq!(plan_multiappend(dest, &[]), Err(Error::InvalidCount));
        let mut many = vec![ENTRY; MAX_MESSAGES];
        assert!(plan_multiappend(dest, &many).is_ok());
        many.push(ENTRY);
        assert_eq!(plan_multiappend(dest, &many), Err(Error::InvalidCount));
        for literal_bytes in [0, MAX_LITERAL_BYTES + 1, u64::MAX] {
            let last = Entry {
                literal_bytes,
                ..ENTRY
            };
            assert_eq!(
                plan_multiappend(dest, &[ENTRY, last]),
                Err(Error::InvalidLiteralSize)
            );
        }
        let max = Entry {
            literal_bytes: MAX_LITERAL_BYTES,
            ..ENTRY
        };
        assert!(plan_multiappend(dest, &[max, max]).is_ok());
        let one = Entry {
            literal_bytes: 1,
            ..ENTRY
        };
        assert_eq!(
            plan_multiappend(dest, &[max, max, one]),
            Err(Error::BatchTooLarge)
        );
    }

    #[test]
    fn two_individually_affordable_literals_can_exceed_byte_quota() {
        let rights = evaluate(DelegateRole::Author.grant(), "");
        let mut dest = snapshot(&rights);
        dest.used_bytes = 1;
        dest.limit_bytes = 1024;
        assert!(plan_multiappend(dest, &[ENTRY]).is_ok());
        assert_eq!(
            plan_multiappend(dest, &[ENTRY; 2]),
            Err(Error::OverQuota(QuotaResource::Storage))
        );
        dest.used_bytes = u64::MAX;
        dest.limit_bytes = u64::MAX;
        assert_eq!(plan_multiappend(dest, &[ENTRY]), Err(Error::Overflow));
    }

    #[test]
    fn last_root_can_veto_the_entire_charge() {
        let rights = evaluate(DelegateRole::Author.grant(), "");
        let entries = [
            ENTRY,
            Entry {
                literal_bytes: 513,
                ..ENTRY
            },
        ];
        for resource in [QuotaResource::Storage, QuotaResource::Message] {
            let quota = Quota {
                resource,
                usage: 1,
                limit: 2,
            };
            let roots = [
                QuotaRoot {
                    name: "",
                    resources: &[Quota { limit: 3, ..quota }],
                },
                QuotaRoot {
                    name: "shared",
                    resources: &[quota],
                },
            ];
            let dest = Snapshot {
                quota_roots: &roots,
                ..snapshot(&rights)
            };
            assert!(plan_multiappend(dest, &[ENTRY]).is_ok());
            assert_eq!(
                plan_multiappend(dest, &entries),
                Err(Error::OverQuota(resource))
            );
        }
    }

    #[test]
    fn invalid_or_overflowing_quota_data_is_never_ignored() {
        let rights = evaluate(DelegateRole::Author.grant(), "");
        let check = |quota_roots: &[QuotaRoot<'_>]| {
            plan_multiappend(
                Snapshot {
                    quota_roots,
                    ..snapshot(&rights)
                },
                &[ENTRY],
            )
        };
        let quota = Quota {
            resource: QuotaResource::Message,
            usage: u64::MAX,
            limit: u64::MAX,
        };
        let root = QuotaRoot {
            name: "",
            resources: &[quota],
        };
        assert_eq!(check(&[root]), Err(Error::Overflow));
        assert_eq!(check(&[root, root]), Err(Error::InvalidQuota));
        for name in ["bad\r\n", &"x".repeat(MAX_ROOT_NAME_BYTES + 1)] {
            assert_eq!(
                check(&[QuotaRoot { name, ..root }]),
                Err(Error::InvalidQuota)
            );
        }
        assert_eq!(
            check(&[QuotaRoot {
                name: "",
                resources: &[quota, quota],
            }]),
            Err(Error::InvalidQuota)
        );
    }

    #[test]
    fn system_flags_require_destination_support_and_individual_rights() {
        let rights = evaluate(DelegateRole::Editor.grant(), "");
        let mut dest = snapshot(&rights);
        dest.allowed_flags = &SYSTEM_FLAGS;
        let entry = Entry {
            flags: &[r"\seen", r"\ANSWERED", r"\Flagged", r"\Deleted", r"\Draft"],
            ..ENTRY
        };
        assert!(plan_multiappend(dest, &[ENTRY, entry]).is_ok());
        for (flag, removed) in [(r"\Seen", "-s"), (r"\Deleted", "-t"), (r"\Draft", "-w")] {
            let entries = [
                ENTRY,
                Entry {
                    flags: &[flag],
                    ..ENTRY
                },
            ];
            assert_eq!(
                plan_multiappend(snapshot(&rights), &entries),
                Err(Error::InvalidFlag)
            );
            let limited = evaluate(DelegateRole::Editor.grant(), removed);
            let denied = Snapshot {
                rights: &limited,
                ..dest
            };
            assert_eq!(plan_multiappend(denied, &entries), Err(Error::AccessDenied));
        }
        let duplicate = Entry {
            flags: &[r"\Seen", r"\SEEN"],
            ..ENTRY
        };
        assert_eq!(
            plan_multiappend(dest, &[duplicate]),
            Err(Error::InvalidFlag)
        );
    }

    #[test]
    fn only_distinct_allowlisted_flags_are_accepted() {
        let rights = evaluate(DelegateRole::Editor.grant(), "");
        let dest = snapshot(&rights);
        for flag in [
            "",
            r"\Unknown",
            r"\Recent",
            r"\*",
            r"a\b",
            "a b",
            "a\r\n",
            "a]",
            "(a)",
            "a*",
        ] {
            let flags = &[flag];
            let entry = Entry { flags, ..ENTRY };
            assert_eq!(
                plan_multiappend(
                    Snapshot {
                        allowed_flags: flags,
                        ..dest
                    },
                    &[ENTRY, entry]
                ),
                Err(Error::InvalidFlag)
            );
        }
        for flags in [&["other"][..], &["project", "PROJECT"]] {
            assert_eq!(
                plan_multiappend(dest, &[ENTRY, Entry { flags, ..ENTRY }]),
                Err(Error::InvalidFlag)
            );
        }
        assert_eq!(
            validate_flags(&["project"; MAX_FLAGS + 1]),
            Err(Error::InvalidFlag)
        );
        assert_eq!(
            validate_flags(&[&"x".repeat(MAX_FLAG_BYTES + 1)]),
            Err(Error::InvalidFlag)
        );
    }

    #[test]
    fn internal_date_requires_a_real_calendar_date_and_fixed_time_and_zone() {
        let rights = evaluate(DelegateRole::Author.grant(), "");
        let dest = snapshot(&rights);
        for date in [" 1-Jan-0001 00:00:00 +0000", "31-Dec-9999 23:59:59 +2359"] {
            assert_eq!(validate_internal_date(date), Ok(()));
        }
        for date in [
            "1-Jan-2024 00:00:00 +0000",
            "00-Jan-2024 00:00:00 +0000",
            "01-Jan-0000 00:00:00 +0000",
            "31-Apr-2024 00:00:00 +0000",
            "29-Feb-1900 00:00:00 +0000",
            "01-Bad-2024 00:00:00 +0000",
            "01-Jan-2024 24:00:00 +0000",
            "01-Jan-2024 00:60:00 +0000",
            "01-Jan-2024 00:00:60 +0000",
            "01-Jan-2024 00:00:00  0000",
            "01-Jan-2024 00:00:00 -2400",
            "01-Jan-2024 00:00:00 +0060",
            "01-Jan-2024 00:00:00 +0é0",
            "01-Jan-2024 00:00:00 +0000\r\n",
        ] {
            let last = Entry {
                internal_date: Some(date),
                ..ENTRY
            };
            assert_eq!(
                plan_multiappend(dest, &[ENTRY, last]),
                Err(Error::InvalidInternalDate),
                "{date:?}"
            );
        }
    }
}
