//! Offline preflight for all archive attachments of one immutable message.
//! The trusted scanner must enforce limits while decoding, verify sizes and
//! disjoint spans, reconcile headers and report incomplete scans as uninspected.
//! Serialize retries and lifecycle observations on one guard per binding.
//! The caller owns durable stops, policy floors and cross-process replay checks.
//! Only Ok(()) clears this check. Extraction and delivery require separate checks.
#![forbid(unsafe_code)]

use crate::zip_slip_archive_path_guard as archive;
pub use archive::{
    Archive, Denial as ArchiveDenial, Entry, EntryKind, Policy as Limits, Protection,
    MAX_ARCHIVE_DEPTH, MAX_COMPRESSED_BYTES, MAX_COMPRESSION_RATIO, MAX_ENTRIES,
    MAX_EXPANDED_BYTES,
};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_RECEIPTS: usize = 256;

#[derive(Clone, Copy)]
pub struct Binding {
    pub tenant_id: i64,
    pub message_id: i64,
    pub generation: Generation,
    /// Server-computed digest over the complete message.
    pub sha256: [u8; 32],
}

impl Binding {
    fn digest(self) -> CtOutput<Sha256> {
        CtOutput::new(self.sha256.into())
    }

    fn matches(self, other: Self) -> bool {
        self.tenant_id == other.tenant_id
            && self.message_id == other.message_id
            && self.generation == other.generation
            && self.digest() == other.digest()
    }
}

/// Declaration order sets permanent stop precedence across observations.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Terminal {
    Disabled,
    Revoked,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    Stopped(Terminal),
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub limits: Limits,
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    /// Deliver known stops even if policy lookup failed.
    pub policy: Option<Policy>,
}

#[derive(Clone, Copy)]
pub struct Attachment<'a> {
    /// Strictly decoded basename before any cleanup.
    pub filename: &'a str,
    /// Measured length of the decoded attachment, including headers.
    pub compressed_bytes: u64,
    pub archive: Archive<'a>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Unique server-issued scan identifier and its immutable exclusive expiry.
    pub scan_id: i64,
    pub expires_at: i64,
    /// Independently counted archive attachments, before filtering.
    pub attachment_count: usize,
    pub attachments: &'a [Attachment<'a>],
}

/// Fixed internal codes only. Keep all scanner inputs out of diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Stopped(Terminal),
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidScan,
    Replay,
    Capacity,
    Archive(ArchiveDenial),
}

fn validate(limits: Limits) -> Result<(), Denial> {
    if !(1..=MAX_ARCHIVE_DEPTH).contains(&limits.max_depth)
        || !(1..=MAX_ENTRIES).contains(&limits.max_entries)
        || !(1..=MAX_COMPRESSED_BYTES).contains(&limits.max_compressed_bytes)
        || !(1..=MAX_EXPANDED_BYTES).contains(&limits.max_expanded_bytes)
        || !(1..=MAX_COMPRESSION_RATIO).contains(&limits.max_compression_ratio)
    {
        return Err(Denial::InvalidPolicy);
    }
    Ok(())
}

fn tighten(held: Limits, live: Limits) -> Limits {
    Limits {
        max_depth: held.max_depth.min(live.max_depth),
        max_entries: held.max_entries.min(live.max_entries),
        max_compressed_bytes: held.max_compressed_bytes.min(live.max_compressed_bytes),
        max_expanded_bytes: held.max_expanded_bytes.min(live.max_expanded_bytes),
        max_compression_ratio: held.max_compression_ratio.min(live.max_compression_ratio),
        allow_protected: held.allow_protected && live.allow_protected,
    }
}

pub struct EmailArchiveBombRatioGuard {
    binding: Binding,
    terminal: Option<Terminal>,
    held_floor: Limits,
    last_now: Option<i64>,
    // Successful scan IDs and expiries are local to this exact message.
    receipts: Vec<(i64, i64)>,
}

impl EmailArchiveBombRatioGuard {
    pub fn new(binding: Binding, floor: Limits) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.message_id <= 0
            || binding.generation == Generation(0)
            || binding.digest() == CtOutput::new([0; 32].into())
        {
            return Err(Denial::InvalidBinding);
        }
        validate(floor)?;
        Ok(Self {
            binding,
            terminal: None,
            held_floor: floor,
            last_now: None,
            receipts: Vec::new(),
        })
    }

    /// Clockless trusted evidence only. Quarantine is reversible and is
    /// disclosed only during an authorized inspection.
    pub fn observe(&mut self, live: &Live) -> Result<(), Denial> {
        if !self.binding.matches(live.binding) {
            return Err(Denial::InvalidBinding);
        }
        if let State::Stopped(reason) = live.state {
            self.terminal = self.terminal.max(Some(reason));
        }
        match self.terminal {
            Some(reason) => Err(Denial::Stopped(reason)),
            None => Ok(()),
        }
    }

    /// Use sealed principals from the same admission and trusted UTC seconds.
    pub fn inspect(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, request, now, |tenant| {
            require_direct_user(tenant, user, admin)
        })
    }

    fn check(
        &mut self,
        live: &Live,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if !self.binding.matches(request.binding) {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;
        // A valid tightening during quarantine must survive its release.
        let update = self.update_policy(live.policy, now);
        if matches!(live.state, State::Quarantined) {
            return Err(Denial::Quarantined);
        }
        update?;
        if request.scan_id <= 0
            || request.expires_at <= now
            || request.expires_at > MAX_UNIX_SECONDS
        {
            return Err(Denial::InvalidScan);
        }
        if self.receipts.iter().any(|&(id, _)| id == request.scan_id) {
            return Err(Denial::Replay);
        }
        if self.receipts.len() >= MAX_RECEIPTS {
            return Err(Denial::Capacity);
        }
        screen(self.held_floor, request).map_err(Denial::Archive)?;
        self.receipts.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.receipts.push((request.scan_id, request.expires_at));
        Ok(())
    }

    fn update_policy(&mut self, policy: Option<Policy>, now: i64) -> Result<(), Denial> {
        let policy = policy.ok_or(Denial::InvalidPolicy)?;
        if policy.tenant_id != self.binding.tenant_id {
            return Err(Denial::InvalidPolicy);
        }
        validate(policy.limits)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || self.last_now.is_some_and(|t| now < t) {
            return Err(Denial::InvalidClock);
        }
        // Even a rejected scan cannot undo a valid tightening or revive a receipt.
        self.held_floor = tighten(self.held_floor, policy.limits);
        self.last_now = Some(now);
        self.receipts.retain(|&(_, end)| now < end);
        Ok(())
    }
}

#[derive(Default)]
struct Totals {
    entries: usize,
    compressed: u64,
    expanded: u64,
}

impl Totals {
    // Only walk trees already bounded by the shared depth and member checks.
    fn charge(&mut self, tree: Archive<'_>, limits: Limits) -> Result<(), ArchiveDenial> {
        self.entries = self
            .entries
            .checked_add(tree.entry_count)
            .filter(|&n| n <= limits.max_entries)
            .ok_or(ArchiveDenial::EntryLimit)?;
        for entry in tree.entries {
            self.compressed = self
                .compressed
                .checked_add(entry.compressed_bytes)
                .filter(|&n| n <= limits.max_compressed_bytes)
                .ok_or(ArchiveDenial::CompressedLimit)?;
            self.expanded = self
                .expanded
                .checked_add(entry.expanded_bytes)
                .filter(|&n| n <= limits.max_expanded_bytes)
                .ok_or(ArchiveDenial::ExpandedLimit)?;
            if let EntryKind::Archive(child) = entry.kind {
                self.charge(child, limits)?;
            }
        }
        Ok(())
    }
}

fn screen(limits: Limits, request: Request<'_>) -> Result<(), ArchiveDenial> {
    if request.attachment_count == 0 || request.attachment_count != request.attachments.len() {
        return Err(ArchiveDenial::InvalidInventory);
    }
    // Each inspected archive must contain at least one entry.
    if request.attachment_count > limits.max_entries {
        return Err(ArchiveDenial::EntryLimit);
    }
    let mut attachment_bytes = 0_u64;
    let mut totals = Totals::default();
    for attachment in request.attachments {
        let bytes = attachment.compressed_bytes;
        attachment_bytes = attachment_bytes
            .checked_add(bytes)
            .filter(|&n| n <= limits.max_compressed_bytes)
            .ok_or(ArchiveDenial::CompressedLimit)?;
        if attachment.filename.len() > 255 || attachment.filename.contains('/') {
            return Err(ArchiveDenial::UnsafePath);
        }
        // Includes checked per-member and whole-subtree ratios, so neither
        // padding nor repeated nesting can dilute a bomb. Zero may expand to zero only.
        archive::inspect(limits, bytes, attachment.archive)?;
        let before = totals.expanded;
        totals.charge(attachment.archive, limits)?;
        // Check the MIME basename and the entire expansion against the
        // measured attachment, without charging an extra archive level.
        let root = Entry {
            name: attachment.filename,
            kind: EntryKind::File,
            protection: attachment.archive.protection,
            compressed_bytes: bytes,
            expanded_bytes: totals
                .expanded
                .checked_sub(before)
                .ok_or(ArchiveDenial::InvalidInventory)?,
        };
        archive::inspect(
            limits,
            bytes,
            Archive {
                protection: Protection::Plain,
                entry_count: 1,
                entries: &[root],
            },
        )?;
    }
    Ok(())
}

// Exact security projection of admin-identity's private PERM_CLASSES. The
// parity test below includes permissions shared between multiple classes.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    "compliance.write",
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

fn require_direct_user(
    tenant: i64,
    user: &UserPrincipal,
    admin: &AdminPrincipal,
) -> Result<(), Denial> {
    if user.domain_id() != Some(tenant)
        || user.user() != admin.actor()
        || user.generation() == Generation(0)
        || user.generation() != admin.generation()
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
    {
        return Err(Denial::Forbidden);
    }
    require_security(
        tenant,
        admin.enforced_domain_scope(),
        admin.role_group_ids().len(),
        admin.is_unconfined(),
        admin.sod_enforced().then(|| admin.active_sod_classes()),
        admin.permissions(),
        |wanted| admin.global_any(wanted),
    )
}

fn require_security(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&BTreeSet<String>>,
    permissions: &BTreeSet<String>,
    global_any: impl FnOnce(&[&str]) -> bool,
) -> Result<(), Denial> {
    if admin_scope.is_some_and(|id| id != tenant)
        || roles == 0
        || !unconfined
        || classes.is_none_or(|c| c.len() != 1 || !c.contains("security"))
        || permissions.len() > SECURITY_PERMISSIONS.len()
        || !permissions.contains("mail.security")
        || permissions.contains("users.impersonate")
        || permissions.iter().any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        // An unrelated unrestricted role cannot widen a scoped permission.
        || ((roles > 1 || admin_scope.is_none()) && !global_any(&["mail.security"]))
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: Binding = Binding {
        tenant_id: 7,
        message_id: 9,
        generation: Generation(1),
        sha256: [3; 32],
    };
    const LIMITS: Limits = Limits {
        max_depth: MAX_ARCHIVE_DEPTH,
        max_entries: MAX_ENTRIES,
        max_compressed_bytes: MAX_COMPRESSED_BYTES,
        max_expanded_bytes: MAX_EXPANDED_BYTES,
        max_compression_ratio: 5,
        allow_protected: false,
    };
    const LIVE: Live = Live {
        binding: KEY,
        state: State::Active,
        policy: Some(Policy {
            tenant_id: KEY.tenant_id,
            limits: LIMITS,
        }),
    };
    const FILE: Entry<'static> = Entry {
        name: "docs/report",
        kind: EntryKind::File,
        protection: Protection::Plain,
        compressed_bytes: 2,
        expanded_bytes: 3,
    };
    const ATTACHMENT: Attachment<'static> = Attachment {
        filename: "archive.zip",
        compressed_bytes: 4,
        archive: Archive {
            protection: Protection::Plain,
            entry_count: 1,
            entries: &[FILE],
        },
    };
    const REQUEST: Request<'static> = Request {
        binding: KEY,
        scan_id: 1,
        expires_at: 100,
        attachment_count: 1,
        attachments: &[ATTACHMENT],
    };

    fn guard() -> EmailArchiveBombRatioGuard {
        EmailArchiveBombRatioGuard::new(KEY, LIMITS).unwrap()
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, KEY.tenant_id);
        Ok(())
    }

    fn live(limits: Limits) -> Live {
        Live {
            policy: Some(Policy {
                tenant_id: KEY.tenant_id,
                limits,
            }),
            ..LIVE
        }
    }

    fn tree<'a>(entries: &'a [Entry<'a>]) -> Archive<'a> {
        Archive {
            entries,
            entry_count: entries.len(),
            protection: Protection::Plain,
        }
    }

    fn nested<'a>(entries: &'a [Entry<'a>]) -> Entry<'a> {
        Entry {
            kind: EntryKind::Archive(tree(entries)),
            ..FILE
        }
    }

    fn check(entries: &[Entry<'_>]) -> Result<(), ArchiveDenial> {
        let attachment = Attachment {
            archive: tree(entries),
            ..ATTACHMENT
        };
        screen(
            LIMITS,
            Request {
                attachments: &[attachment],
                ..REQUEST
            },
        )
    }

    #[test]
    fn exact_ratios_do_not_round_down_or_multiply_through_nesting() {
        let empty = Entry {
            compressed_bytes: 0,
            expanded_bytes: 0,
            ..FILE
        };
        assert_eq!(check(&[empty]), Ok(()));
        assert_eq!(
            check(&[Entry {
                expanded_bytes: 1,
                ..empty
            }]),
            Err(ArchiveDenial::RatioLimit)
        );
        assert_eq!(
            check(&[Entry {
                expanded_bytes: 10,
                ..FILE
            }]),
            Ok(())
        );
        let padding = Entry {
            name: "other",
            ..FILE
        };
        assert_eq!(
            check(&[
                padding,
                Entry {
                    expanded_bytes: 11,
                    ..FILE
                }
            ]),
            Err(ArchiveDenial::RatioLimit)
        );
        // 3 + 8 exceeds the parent allowance of 2 * 5, even with a sibling.
        let inner = [Entry {
            expanded_bytes: 8,
            ..FILE
        }];
        assert_eq!(
            check(&[padding, nested(&inner)]),
            Err(ArchiveDenial::RatioLimit)
        );
        let second = [nested(&[FILE])];
        let third = [nested(&second)];
        assert_eq!(check(&third), Ok(()));
        assert_eq!(check(&[nested(&third)]), Err(ArchiveDenial::DepthLimit));
    }

    #[test]
    fn count_and_byte_budgets_include_all_trees_and_containers() {
        let outer = [nested(&[FILE])];
        let pair = [
            Attachment {
                archive: tree(&outer),
                ..ATTACHMENT
            },
            ATTACHMENT,
        ];
        let request = Request {
            attachment_count: 2,
            attachments: &pair,
            ..REQUEST
        };
        let exact = Limits {
            max_entries: 3,
            max_expanded_bytes: 9,
            max_compressed_bytes: 8,
            ..LIMITS
        };
        assert_eq!(screen(exact, request), Ok(()));
        for (limits, denial) in [
            (
                Limits {
                    max_entries: 2,
                    ..exact
                },
                ArchiveDenial::EntryLimit,
            ),
            (
                Limits {
                    max_expanded_bytes: 8,
                    ..exact
                },
                ArchiveDenial::ExpandedLimit,
            ),
            (
                Limits {
                    max_compressed_bytes: 7,
                    ..exact
                },
                ArchiveDenial::CompressedLimit,
            ),
        ] {
            assert_eq!(screen(limits, request), Err(denial));
        }
        assert_eq!(
            check(&[FILE; MAX_ENTRIES + 1]),
            Err(ArchiveDenial::EntryLimit)
        );
        assert_eq!(
            check(&[Entry {
                expanded_bytes: u64::MAX,
                ..FILE
            }]),
            Err(ArchiveDenial::ExpandedLimit)
        );
        assert_eq!(
            check(&[Entry {
                compressed_bytes: u64::MAX,
                ..FILE
            }]),
            Err(ArchiveDenial::CompressedLimit)
        );
        let huge = Attachment {
            compressed_bytes: u64::MAX,
            ..ATTACHMENT
        };
        assert_eq!(
            screen(
                LIMITS,
                Request {
                    attachments: &[ATTACHMENT, huge],
                    ..request
                }
            ),
            Err(ArchiveDenial::CompressedLimit)
        );
    }

    #[test]
    fn incomplete_inventories_and_link_kinds_fail_closed() {
        for attachment_count in [0, 2, usize::MAX] {
            assert_eq!(
                screen(
                    LIMITS,
                    Request {
                        attachment_count,
                        ..REQUEST
                    }
                ),
                Err(ArchiveDenial::InvalidInventory)
            );
        }
        assert_eq!(check(&[]), Err(ArchiveDenial::InvalidInventory));
        let incomplete = Archive {
            entry_count: 2,
            ..ATTACHMENT.archive
        };
        assert_eq!(
            check(&[Entry {
                kind: EntryKind::Archive(incomplete),
                ..FILE
            }]),
            Err(ArchiveDenial::InvalidInventory)
        );
        for kind in [
            EntryKind::Symlink,
            EntryKind::Hardlink,
            EntryKind::Device,
            EntryKind::Unsupported,
        ] {
            assert_eq!(
                check(&[nested(&[Entry { kind, ..FILE }])]),
                Err(ArchiveDenial::UnsafeKind)
            );
        }
    }

    #[test]
    fn opaque_path_refusals_cover_mime_and_nested_names() {
        let reject = |name: &str| {
            let a = Attachment {
                filename: name,
                ..ATTACHMENT
            };
            let result = guard().check(
                &LIVE,
                Request {
                    attachments: &[a],
                    ..REQUEST
                },
                0,
                allow,
            );
            assert_eq!(result, Err(Denial::Archive(ArchiveDenial::UnsafePath)));
            assert_eq!(format!("{result:?}"), "Err(Archive(UnsafePath))");
            assert_eq!(
                check(&[nested(&[Entry { name, ..FILE }])]),
                Err(ArchiveDenial::UnsafePath)
            );
        };
        for name in [
            "",
            "../private",
            "a/../b",
            "/root",
            r"a\..\b",
            r"\\share\x",
            "C:/a",
            "NUL.txt",
        ] {
            reject(name);
        }
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{c}', '\u{a0}', '\u{34f}', '\u{61c}', '\u{115f}', '\u{1160}', '\u{200b}',
                '\u{202e}', '\u{2066}', '\u{3000}', '\u{3164}', '\u{ffa0}',
            ])
        {
            reject(&format!("a{c}b"));
        }
        assert_eq!(
            check(&[Entry {
                name: "docs/报告 1.txt",
                ..FILE
            }]),
            Ok(())
        );
    }

    #[test]
    fn encrypted_opt_in_requires_complete_inspection_and_cannot_return_after_tightening() {
        let permissive = Limits {
            allow_protected: true,
            ..LIMITS
        };
        for protection in [Protection::Encrypted, Protection::PasswordProtected] {
            let child = [Entry { protection, ..FILE }];
            let entries = [nested(&child)];
            for archive in [
                tree(&entries),
                Archive {
                    protection,
                    ..ATTACHMENT.archive
                },
            ] {
                let attachments = [Attachment {
                    archive,
                    ..ATTACHMENT
                }];
                let req = Request {
                    attachments: &attachments,
                    ..REQUEST
                };
                let mut g = EmailArchiveBombRatioGuard::new(KEY, permissive).unwrap();
                assert_eq!(g.check(&live(permissive), req, 0, allow), Ok(()));
                let next = Request { scan_id: 2, ..req };
                for snapshot in [LIVE, live(permissive)] {
                    assert_eq!(
                        g.check(&snapshot, next, 1, allow),
                        Err(Denial::Archive(ArchiveDenial::Protected))
                    );
                }
                assert_eq!(
                    guard().check(&live(permissive), req, 0, allow),
                    Err(Denial::Archive(ArchiveDenial::Protected))
                );
            }
        }
        let unknown = Archive {
            protection: Protection::Uninspected,
            ..ATTACHMENT.archive
        };
        let attachments = [Attachment {
            archive: unknown,
            ..ATTACHMENT
        }];
        assert_eq!(
            screen(
                permissive,
                Request {
                    attachments: &attachments,
                    ..REQUEST
                }
            ),
            Err(ArchiveDenial::InvalidInventory)
        );
    }

    #[test]
    fn binding_precedes_observation_and_hides_all_stops() {
        let mut g = guard();
        let stop = Live {
            state: State::Stopped(Terminal::LegalHold),
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..KEY
            },
            Binding {
                message_id: 10,
                ..KEY
            },
            Binding {
                generation: Generation(2),
                ..KEY
            },
            Binding {
                sha256: [0; 32],
                ..KEY
            },
            Binding {
                sha256: [4; 32],
                ..KEY
            },
        ] {
            assert_eq!(
                g.observe(&Live { binding, ..stop }),
                Err(Denial::InvalidBinding)
            );
            let wrong = Request { binding, ..REQUEST };
            for state in [stop.state, State::Quarantined] {
                let snapshot = Live { state, ..LIVE };
                assert_eq!(
                    g.check(&snapshot, wrong, -1, |_| unreachable!()),
                    Err(Denial::InvalidBinding)
                );
            }
            assert_eq!(g.observe(&LIVE), Ok(()));
        }
        for binding in [
            Binding {
                tenant_id: 0,
                ..KEY
            },
            Binding {
                message_id: -1,
                ..KEY
            },
            Binding {
                generation: Generation(0),
                ..KEY
            },
            Binding {
                sha256: [0; 32],
                ..KEY
            },
        ] {
            assert_eq!(
                EmailArchiveBombRatioGuard::new(binding, LIMITS).err(),
                Some(Denial::InvalidBinding)
            );
        }
        assert_eq!(g.observe(&stop), Err(Denial::Stopped(Terminal::LegalHold)));
        let binding = Binding {
            message_id: 10,
            ..KEY
        };
        assert_eq!(
            g.check(&LIVE, Request { binding, ..REQUEST }, 0, |_| unreachable!()),
            Err(Denial::InvalidBinding)
        );
        assert_eq!(
            g.observe(&Live { binding, ..LIVE }),
            Err(Denial::InvalidBinding)
        );
    }

    #[test]
    fn terminal_evidence_only_escalates_and_needs_no_clock_policy_or_grant() {
        use Terminal::*;
        let mut g = guard();
        for reason in [Disabled, Revoked, Compromised, Locked, Immutable, LegalHold] {
            let stopped = Live {
                state: State::Stopped(reason),
                policy: None,
                ..LIVE
            };
            let expected = Err(Denial::Stopped(reason));
            assert_eq!(
                g.check(&stopped, REQUEST, i64::MAX, |_| unreachable!()),
                expected
            );
            assert_eq!(
                g.observe(&Live {
                    state: State::Stopped(Disabled),
                    ..LIVE
                }),
                expected
            );
            assert_eq!(g.check(&LIVE, REQUEST, 0, |_| unreachable!()), expected);
        }
        assert_eq!(g.last_now, None);
    }

    #[test]
    fn authorize_before_quarantine_clock_policy_replay_or_inventory() {
        let mut g = guard();
        let quarantine = Live {
            state: State::Quarantined,
            policy: None,
            ..LIVE
        };
        assert_eq!(g.observe(&quarantine), Ok(()));
        for snapshot in [
            quarantine,
            Live {
                policy: None,
                ..LIVE
            },
            LIVE,
        ] {
            let invalid = Request {
                attachment_count: usize::MAX,
                ..REQUEST
            };
            assert_eq!(
                g.check(&snapshot, invalid, i64::MAX, |_| Err(Denial::Forbidden)),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(
            g.check(&quarantine, REQUEST, 0, allow),
            Err(Denial::Quarantined)
        );
        assert_eq!(g.last_now, None);
        assert_eq!(g.check(&LIVE, REQUEST, 0, allow), Ok(()));
        assert_eq!(
            g.check(&LIVE, REQUEST, 1, |_| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
    }

    #[test]
    fn released_quarantine_keeps_only_authorized_valid_tightenings() {
        let permissive = Limits {
            allow_protected: true,
            ..LIMITS
        };
        let mut g = EmailArchiveBombRatioGuard::new(KEY, permissive).unwrap();
        let quarantine = Live {
            state: State::Quarantined,
            ..LIVE
        };
        assert_eq!(
            g.check(&quarantine, REQUEST, 0, |_| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            g.check(&quarantine, REQUEST, i64::MAX, allow),
            Err(Denial::Quarantined)
        );
        assert!(g.held_floor.allow_protected);
        assert_eq!(g.last_now, None);
        assert_eq!(
            g.check(&quarantine, REQUEST, 1, allow),
            Err(Denial::Quarantined)
        );
        let archive = Archive {
            protection: Protection::Encrypted,
            ..ATTACHMENT.archive
        };
        let attachments = [Attachment {
            archive,
            ..ATTACHMENT
        }];
        let req = Request {
            attachments: &attachments,
            ..REQUEST
        };
        assert_eq!(
            g.check(&live(permissive), req, 2, allow),
            Err(Denial::Archive(ArchiveDenial::Protected))
        );
    }

    #[test]
    fn bad_policy_and_clock_never_poison_valid_floor_or_time() {
        let mut g = guard();
        assert_eq!(g.check(&LIVE, REQUEST, 1, allow), Ok(()));
        let tight = Limits {
            max_expanded_bytes: 2,
            ..LIMITS
        };
        for now in [-1, 0, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.check(&live(tight), REQUEST, now, allow),
                Err(Denial::InvalidClock)
            );
        }
        for limits in [
            Limits {
                max_depth: MAX_ARCHIVE_DEPTH + 1,
                ..tight
            },
            Limits {
                max_entries: usize::MAX,
                ..tight
            },
            Limits {
                max_compressed_bytes: 0,
                ..tight
            },
            Limits {
                max_expanded_bytes: u64::MAX,
                ..tight
            },
            Limits {
                max_compression_ratio: 0,
                ..tight
            },
        ] {
            assert_eq!(
                EmailArchiveBombRatioGuard::new(KEY, limits).err(),
                Some(Denial::InvalidPolicy)
            );
            assert_eq!(
                g.check(&live(limits), REQUEST, 90, allow),
                Err(Denial::InvalidPolicy)
            );
        }
        for policy in [
            None,
            Some(Policy {
                tenant_id: 8,
                limits: tight,
            }),
        ] {
            assert_eq!(
                g.check(&Live { policy, ..LIVE }, REQUEST, 90, allow),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!(g.last_now, Some(1));
        let next = Request {
            scan_id: 2,
            ..REQUEST
        };
        assert_eq!(g.check(&LIVE, next, 2, allow), Ok(()));
        for snapshot in [live(tight), LIVE] {
            let retry = Request {
                scan_id: 3,
                ..REQUEST
            };
            assert_eq!(
                g.check(&snapshot, retry, 3, allow),
                Err(Denial::Archive(ArchiveDenial::ExpandedLimit))
            );
        }
    }

    #[test]
    fn replay_receipts_are_local_bounded_and_reclaimed_at_expiry() {
        let mut g = guard();
        for id in 1..=MAX_RECEIPTS {
            let request = Request {
                scan_id: i64::try_from(id).unwrap(),
                ..REQUEST
            };
            assert_eq!(g.check(&LIVE, request, 0, allow), Ok(()));
        }
        assert_eq!(g.check(&LIVE, REQUEST, 99, allow), Err(Denial::Replay));
        let other = Binding {
            generation: Generation(2),
            ..KEY
        };
        let mut second = EmailArchiveBombRatioGuard::new(other, LIMITS).unwrap();
        assert_eq!(
            second.check(
                &Live {
                    binding: other,
                    ..LIVE
                },
                Request {
                    binding: other,
                    ..REQUEST
                },
                0,
                allow
            ),
            Ok(())
        );
        let next = Request {
            scan_id: 1000,
            expires_at: 110,
            ..REQUEST
        };
        assert_eq!(g.check(&LIVE, next, 99, allow), Err(Denial::Capacity));
        assert_eq!(
            g.check(&LIVE, REQUEST, 100, allow),
            Err(Denial::InvalidScan)
        );
        assert_eq!(g.check(&LIVE, next, 100, allow), Ok(()));
        assert_eq!(g.receipts.len(), 1);
        assert_eq!(
            g.check(&LIVE, REQUEST, 99, allow),
            Err(Denial::InvalidClock)
        );
    }

    #[test]
    fn security_permissions_match_the_canonical_sod_table() {
        let source = include_str!("../../domains/admin-identity/src/roles.rs");
        let (_, tail) = source.split_once("const PERM_CLASSES:").unwrap();
        let (table, _) = tail.split_once("];").unwrap();
        let expected: Vec<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(expected, SECURITY_PERMISSIONS);
    }

    #[test]
    fn require_enforced_security_class_and_unambiguous_mail_grant() {
        let classes = BTreeSet::from(["security".to_owned()]);
        let all = SECURITY_PERMISSIONS.iter().map(|p| p.to_string()).collect();
        let mail = BTreeSet::from(["mail.security".to_owned()]);
        let grant = |scope,
                     roles,
                     unconfined,
                     sod: Option<&BTreeSet<String>>,
                     perms: &BTreeSet<String>,
                     global| {
            require_security(7, scope, roles, unconfined, sod, perms, |wanted| {
                assert_eq!(wanted, ["mail.security"]);
                global
            })
        };
        assert_eq!(grant(Some(7), 1, true, Some(&classes), &all, false), Ok(()));
        assert_eq!(grant(None, 2, true, Some(&classes), &mail, true), Ok(()));
        for (scope, roles, unconfined, global) in [
            (Some(8), 1, true, true),
            (None, 1, true, false),
            (Some(7), 2, true, false),
            (Some(7), 0, true, true),
            (Some(7), 1, false, true),
        ] {
            assert_eq!(
                grant(scope, roles, unconfined, Some(&classes), &mail, global),
                Err(Denial::Forbidden)
            );
        }
        let mixed = BTreeSet::from(["security".to_owned(), "audit".to_owned()]);
        let audit = BTreeSet::from(["audit".to_owned()]);
        for sod in [None, Some(&audit), Some(&mixed)] {
            assert_eq!(
                grant(Some(7), 1, true, sod, &mail, true),
                Err(Denial::Forbidden)
            );
        }
        for permission in [
            "users.impersonate",
            "audit.read",
            "users.create",
            "mail.*",
            "unknown",
        ] {
            let mut perms = mail.clone();
            perms.insert(permission.to_owned());
            assert_eq!(
                grant(Some(7), 1, true, Some(&classes), &perms, true),
                Err(Denial::Forbidden)
            );
        }
    }
}
