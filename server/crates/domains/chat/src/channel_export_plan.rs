//! Plan one complete, ordered channel snapshot without fetching blobs or writing
//! an archive. Supply current server decisions for this actor and snapshot,
//! including Chat entitlement, history visibility, case scope and DLP. Never
//! accept grants or scanner results from the export request. The caller owns
//! auditing, reauthorization at delivery and verification of actual blob bytes.
#![forbid(unsafe_code)]

use crate::{
    channel_federation_policy::{DlpVerdict, MAX_ATTACHMENTS, MAX_ATTACHMENT_BYTES},
    message_edit_ledger::{
        Access, Evidence, MemberAccess, MemberView, MessageEditLedger, MessageKey,
    },
    reaction_pin_policy::{Actor, Channel},
};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::HashMap;

pub const MAX_MESSAGES: usize = 4_096;
pub const MAX_ROWS: usize = 8_192;
pub const MAX_MANIFEST_ENTRIES: usize = 4_096;
pub const MAX_EXPORT_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExportMode {
    /// Effective access for the entire visible snapshot. Read-only access
    /// alone does not grant bulk export.
    Member(Access),
    /// A current, audited case authorization for this exact channel.
    EDiscovery { case_id: i64 },
}

#[derive(Clone, Copy)]
pub struct ExportGrant {
    pub channel: Channel,
    pub actor_id: i64,
    pub mode: ExportMode,
    /// Positive release decision covering all text exported in this mode.
    pub dlp_allowed: bool,
}

#[derive(Clone, Copy)]
pub struct Attachment {
    pub tenant_id: i64,
    pub target: MessageKey,
    pub sha256: [u8; 32],
    pub bytes: u64,
    pub dlp: DlpVerdict,
}

pub struct Message<'a> {
    pub tenant_id: i64,
    pub target: MessageKey,
    pub ledger: &'a MessageEditLedger,
    pub attachments: &'a [Attachment],
}

/// No ledger references escape through the member projection.
pub enum ExportRow<'a> {
    Member {
        target: MessageKey,
        view: MemberView<'a>,
    },
    Evidence(Evidence<'a>),
}

/// One link per exported attachment, independent of the number of edits.
pub struct ManifestEntry {
    pub target: MessageKey,
    pub sha256: [u8; 32],
    pub bytes: u64,
}

pub struct ExportPlan<'a> {
    pub channel: Channel,
    pub mode: ExportMode,
    pub rows: Vec<ExportRow<'a>>,
    pub manifest: Vec<ManifestEntry>,
    /// Typed records plus raw UTF-8 and referenced blob bytes, counting each
    /// occurrence. A serializer must separately bound its encoding overhead.
    pub total_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExportError {
    AccessDenied,
    InvalidSnapshot,
    InvalidAttachment,
    DlpDenied,
    LimitExceeded,
    AllocationFailed,
}

impl ExportGrant {
    fn authorize(
        self,
        actor: Actor,
        has_global: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), ExportError> {
        if actor.guest
            || actor.user_id <= 0
            || actor.user_id != self.actor_id
            || actor.tenant_id <= 0
            || actor.tenant_id != self.channel.tenant_id
            || self.channel.channel_id <= 0
        {
            return Err(ExportError::AccessDenied);
        }
        match self.mode {
            ExportMode::Member(Access::Member | Access::Moderator) => {}
            ExportMode::EDiscovery { case_id }
                if case_id > 0 && has_global(&["chat.ediscovery"]) => {}
            _ => return Err(ExportError::AccessDenied),
        }
        if !self.dlp_allowed {
            return Err(ExportError::DlpDenied);
        }
        Ok(())
    }
}

// Only the administrator's own session can exercise eDiscovery authority.
fn matches_admin_session(
    admin: (ActorId, Generation),
    user: (ActorId, Generation),
    impersonator: Option<ActorId>,
    agent_grant_id: Option<&str>,
) -> bool {
    admin == user && impersonator.is_none() && agent_grant_id.is_none()
}

/// Use the verified user's domain as the tenant. A global grant never widens
/// the selected tenant or implies channel membership. Check even empty exports.
/// Supply messages in strictly increasing message ID order.
pub fn plan_channel_export<'a>(
    user: &UserPrincipal,
    admin: Option<&'a AdminPrincipal>,
    grant: ExportGrant,
    messages: &[Message<'a>],
) -> Result<ExportPlan<'a>, ExportError> {
    let actor = Actor {
        tenant_id: user.domain_id().ok_or(ExportError::AccessDenied)?,
        user_id: user.user().get(),
        guest: user.is_guest(),
    };
    let admin = admin.filter(|a| {
        matches_admin_session(
            (a.actor(), a.generation()),
            (user.user(), user.generation()),
            user.impersonator(),
            user.agent_grant_id(),
        )
    });
    grant.authorize(actor, |required| {
        admin.is_some_and(|a| a.require_global_permission(required).is_ok())
    })?;
    let mut plan = ExportPlan::new(grant, messages)?;
    for message in messages {
        match grant.mode {
            ExportMode::Member(access) => {
                let member = MemberAccess::for_user(user, message.target, access);
                let view = message
                    .ledger
                    .member_view(member)
                    .map_err(|_| ExportError::AccessDenied)?;
                plan.member(message, view)?;
            }
            ExportMode::EDiscovery { .. } => {
                let evidence = message
                    .ledger
                    .ediscovery(admin.ok_or(ExportError::AccessDenied)?)
                    .map_err(|_| ExportError::AccessDenied)?;
                plan.evidence(message, evidence)?;
            }
        }
    }
    plan.finish()
}

impl<'a> ExportPlan<'a> {
    fn new(grant: ExportGrant, messages: &[Message<'_>]) -> Result<Self, ExportError> {
        if messages.len() > MAX_MESSAGES {
            return Err(ExportError::LimitExceeded);
        }
        let mut previous = 0;
        for message in messages {
            if message.tenant_id != grant.channel.tenant_id
                || message.target.channel_id != grant.channel.channel_id
            {
                return Err(ExportError::AccessDenied);
            }
            if message.target.message_id <= previous {
                return Err(ExportError::InvalidSnapshot);
            }
            previous = message.target.message_id;
        }
        Ok(Self {
            channel: grant.channel,
            mode: grant.mode,
            rows: Vec::new(),
            manifest: Vec::new(),
            total_bytes: 0,
        })
    }

    fn finish(self) -> Result<Self, ExportError> {
        // Preserve every message link, but one immutable blob cannot have
        // conflicting lengths. Check only links visible in this export.
        let mut sizes = HashMap::new();
        sizes
            .try_reserve(self.manifest.len())
            .map_err(|_| ExportError::AllocationFailed)?;
        for entry in &self.manifest {
            if sizes
                .insert(entry.sha256, entry.bytes)
                .is_some_and(|prior| prior != entry.bytes)
            {
                return Err(ExportError::InvalidAttachment);
            }
        }
        Ok(self)
    }

    fn charge<T>(&mut self, bytes: u64) -> Result<(), ExportError> {
        let record = u64::try_from(size_of::<T>()).map_err(|_| ExportError::LimitExceeded)?;
        self.total_bytes = self
            .total_bytes
            .checked_add(record)
            .and_then(|n| n.checked_add(bytes))
            .filter(|&n| n <= MAX_EXPORT_BYTES)
            .ok_or(ExportError::LimitExceeded)?;
        Ok(())
    }

    fn push(&mut self, row: ExportRow<'a>) -> Result<(), ExportError> {
        if self.rows.len() >= MAX_ROWS {
            return Err(ExportError::LimitExceeded);
        }
        let len = match &row {
            ExportRow::Member {
                view: MemberView::Tombstone { .. },
                ..
            } => 0,
            ExportRow::Member {
                view: MemberView::Live { body, .. },
                ..
            } => body.len(),
            ExportRow::Evidence(item) => item.body.len(),
        };
        self.charge::<ExportRow<'a>>(u64::try_from(len).map_err(|_| ExportError::LimitExceeded)?)?;
        self.rows
            .try_reserve(1)
            .map_err(|_| ExportError::AllocationFailed)?;
        self.rows.push(row);
        Ok(())
    }

    fn member(&mut self, message: &Message<'_>, view: MemberView<'a>) -> Result<(), ExportError> {
        // A tombstone never reveals attachment existence, lengths or digests.
        if matches!(view, MemberView::Live { .. }) {
            self.attachments(message)?;
        }
        self.push(ExportRow::Member {
            target: message.target,
            view,
        })
    }

    fn evidence(
        &mut self,
        message: &Message<'_>,
        history: impl Iterator<Item = Evidence<'a>>,
    ) -> Result<(), ExportError> {
        for item in history {
            if item.revision.target != message.target {
                return Err(ExportError::InvalidSnapshot);
            }
            self.push(ExportRow::Evidence(item))?;
        }
        self.attachments(message)
    }

    fn attachments(&mut self, message: &Message<'_>) -> Result<(), ExportError> {
        if message.attachments.len() > MAX_ATTACHMENTS {
            return Err(ExportError::LimitExceeded);
        }
        let mut remaining = MAX_ATTACHMENT_BYTES;
        for file in message.attachments {
            if file.tenant_id != message.tenant_id || file.target != message.target {
                return Err(ExportError::AccessDenied);
            }
            if file.bytes == 0 || file.sha256 == [0; 32] {
                return Err(ExportError::InvalidAttachment);
            }
            if !matches!(file.dlp, DlpVerdict::Clean { sha256 } if sha256 == file.sha256) {
                return Err(ExportError::DlpDenied);
            }
            remaining = remaining
                .checked_sub(file.bytes)
                .ok_or(ExportError::LimitExceeded)?;
            if self.manifest.len() >= MAX_MANIFEST_ENTRIES {
                return Err(ExportError::LimitExceeded);
            }
            self.charge::<ManifestEntry>(file.bytes)?;
            self.manifest
                .try_reserve(1)
                .map_err(|_| ExportError::AllocationFailed)?;
            self.manifest.push(ManifestEntry {
                target: file.target,
                sha256: file.sha256,
                bytes: file.bytes,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        message_edit_ledger::{Action, HoldSnapshot, Revision},
        retention_purge_plan::Holds,
    };

    const ACTOR: Actor = Actor {
        tenant_id: 1,
        user_id: 2,
        guest: false,
    };
    const TARGET: MessageKey = MessageKey {
        channel_id: 3,
        message_id: 4,
    };
    const GRANT: ExportGrant = ExportGrant {
        channel: Channel {
            tenant_id: 1,
            channel_id: 3,
        },
        actor_id: 2,
        mode: ExportMode::Member(Access::Member),
        dlp_allowed: true,
    };
    const CASE: ExportGrant = ExportGrant {
        mode: ExportMode::EDiscovery { case_id: 5 },
        ..GRANT
    };
    const HOLDS: HoldSnapshot = HoldSnapshot {
        conversation: Holds {
            legal: true,
            litigation: false,
        },
        message: Holds {
            legal: false,
            litigation: true,
        },
    };
    const FILE: Attachment = Attachment {
        tenant_id: 1,
        target: TARGET,
        sha256: [7; 32],
        bytes: 42,
        dlp: DlpVerdict::Clean { sha256: [7; 32] },
    };

    fn ledger() -> MessageEditLedger {
        MessageEditLedger::new(TARGET, 6, 10, "original", 60, HOLDS).unwrap()
    }

    fn message<'a>(ledger: &'a MessageEditLedger, attachments: &'a [Attachment]) -> Message<'a> {
        Message {
            tenant_id: 1,
            target: TARGET,
            ledger,
            attachments,
        }
    }

    #[test]
    fn guest_scope_and_dlp_denials_apply_to_both_modes() {
        for grant in [GRANT, CASE] {
            for actor in [
                Actor {
                    guest: true,
                    ..ACTOR
                },
                Actor {
                    user_id: 9,
                    ..ACTOR
                },
                Actor {
                    tenant_id: 9,
                    ..ACTOR
                },
            ] {
                assert_eq!(
                    grant.authorize(actor, |_| true),
                    Err(ExportError::AccessDenied)
                );
            }
            let denied = ExportGrant {
                dlp_allowed: false,
                ..grant
            };
            assert_eq!(
                denied.authorize(ACTOR, |_| true),
                Err(ExportError::DlpDenied)
            );
        }
    }

    #[test]
    fn discovery_requires_a_matching_direct_admin_session() {
        let actor = ActorId::new(ACTOR.user_id).unwrap();
        let other = ActorId::new(9).unwrap();
        let admin = (actor, Generation(1));
        assert!(matches_admin_session(admin, admin, None, None));
        for (user, impersonator, grant) in [
            ((other, Generation(1)), None, None),
            ((actor, Generation(2)), None, None),
            (admin, Some(other), None),
            (admin, None, Some("agent")),
        ] {
            assert!(!matches_admin_session(admin, user, impersonator, grant));
        }
    }

    #[test]
    fn case_and_global_discovery_are_both_required() {
        for permission in [crate::VIEW, crate::MANAGE, ""] {
            assert_eq!(
                CASE.authorize(ACTOR, |required| required.contains(&permission)),
                Err(ExportError::AccessDenied)
            );
        }
        assert_eq!(CASE.authorize(ACTOR, |p| p == ["chat.ediscovery"]), Ok(()));
        for mode in [
            ExportMode::EDiscovery { case_id: 0 },
            ExportMode::Member(Access::ReadOnly),
            ExportMode::Member(Access::Denied),
        ] {
            assert_eq!(
                ExportGrant { mode, ..GRANT }.authorize(ACTOR, |_| true),
                Err(ExportError::AccessDenied)
            );
        }
        for access in [Access::Member, Access::Moderator] {
            let member = ExportGrant {
                mode: ExportMode::Member(access),
                ..GRANT
            };
            assert_eq!(member.authorize(ACTOR, |_| false), Ok(()));
        }
    }

    #[test]
    fn reject_mixed_scopes_and_duplicate_or_unordered_ids() {
        let ledger = ledger();
        for (tenant, channel, id, error) in [
            (9, 3, 5, ExportError::AccessDenied),
            (1, 9, 5, ExportError::AccessDenied),
            (1, 3, 4, ExportError::InvalidSnapshot),
            (1, 3, 1, ExportError::InvalidSnapshot),
        ] {
            let mut other = message(&ledger, &[]);
            other.tenant_id = tenant;
            other.target = MessageKey {
                channel_id: channel,
                message_id: id,
            };
            let rows = [message(&ledger, &[]), other];
            assert_eq!(ExportPlan::new(GRANT, &rows).err(), Some(error));
        }
        let rows: Vec<_> = (0..=MAX_MESSAGES).map(|_| message(&ledger, &[])).collect();
        assert_eq!(
            ExportPlan::new(CASE, &rows).err(),
            Some(ExportError::LimitExceeded)
        );
    }

    #[test]
    fn members_get_only_current_text_or_a_content_free_tombstone() -> Result<(), ExportError> {
        let ledger = ledger();
        let row = message(&ledger, &[FILE]);
        let mut live = ExportPlan::new(GRANT, &[])?;
        live.member(
            &row,
            MemberView::Live {
                revision: 2,
                body: "edited",
            },
        )?;
        assert!(matches!(
            live.rows.as_slice(),
            [ExportRow::Member {
                target: TARGET,
                view: MemberView::Live {
                    revision: 2,
                    body: "edited"
                }
            }]
        ));
        assert!(
            matches!(live.manifest.as_slice(), [entry] if entry.target == TARGET
            && entry.sha256 == FILE.sha256 && entry.bytes == FILE.bytes)
        );

        let mut deleted = ExportPlan::new(GRANT, &[])?;
        deleted.member(&row, MemberView::Tombstone { revision: 3 })?;
        assert!(matches!(
            deleted.rows.as_slice(),
            [ExportRow::Member {
                target: TARGET,
                view: MemberView::Tombstone { revision: 3 }
            }]
        ));
        assert!(deleted.manifest.is_empty());
        assert_eq!(deleted.total_bytes, size_of::<ExportRow>() as u64);
        Ok(())
    }

    #[test]
    fn discovery_keeps_every_revision_and_one_attachment_link() -> Result<(), ExportError> {
        let ledger = ledger();
        let row = message(&ledger, &[FILE]);
        let history = [
            (1, Action::Created, 6, "original"),
            (2, Action::Edited, 6, " edited "),
            (3, Action::Deleted, 7, " edited "),
        ];
        let evidence = history
            .into_iter()
            .map(|(number, action, actor_id, body)| Evidence {
                revision: Revision {
                    target: TARGET,
                    number,
                    action,
                    actor_id,
                    at_secs: 10,
                    holds: HOLDS,
                },
                body,
            });
        let mut plan = ExportPlan::new(CASE, &[])?;
        plan.evidence(&row, evidence.clone())?;
        assert_eq!(plan.rows.len(), history.len());
        for (actual, expected) in plan.rows.iter().zip(evidence.clone()) {
            let ExportRow::Evidence(item) = actual else {
                panic!("missing evidence")
            };
            assert_eq!(item.revision, expected.revision);
            assert_eq!(item.body, expected.body);
        }
        assert_eq!(plan.manifest.len(), 1);
        let mut other = message(&ledger, &[]);
        other.target.message_id = 9;
        assert_eq!(
            plan.evidence(&other, evidence),
            Err(ExportError::InvalidSnapshot)
        );
        Ok(())
    }

    #[test]
    fn every_exported_blob_needs_a_matching_clean_scan_and_binding() {
        let ledger = ledger();
        let check = |files: &[Attachment]| {
            let mut plan = ExportPlan::new(CASE, &[])?;
            plan.attachments(&message(&ledger, files))?;
            plan.finish().map(|_| ())
        };
        for dlp in [
            DlpVerdict::Blocked,
            DlpVerdict::Pending,
            DlpVerdict::Unavailable,
            DlpVerdict::Clean { sha256: [8; 32] },
        ] {
            assert_eq!(
                check(&[FILE, Attachment { dlp, ..FILE }]),
                Err(ExportError::DlpDenied)
            );
        }
        for file in [
            Attachment {
                tenant_id: 9,
                ..FILE
            },
            Attachment {
                target: MessageKey {
                    message_id: 9,
                    ..TARGET
                },
                ..FILE
            },
        ] {
            assert_eq!(check(&[file]), Err(ExportError::AccessDenied));
        }
        for file in [
            Attachment { bytes: 0, ..FILE },
            Attachment {
                sha256: [0; 32],
                dlp: DlpVerdict::Clean { sha256: [0; 32] },
                ..FILE
            },
        ] {
            assert_eq!(check(&[file]), Err(ExportError::InvalidAttachment));
        }
        let full = Attachment {
            bytes: MAX_ATTACHMENT_BYTES,
            ..FILE
        };
        assert_eq!(check(&[full]), Ok(()));
        assert_eq!(check(&[FILE, FILE]), Ok(()));
        assert_eq!(
            check(&[FILE, Attachment { bytes: 1, ..FILE }]),
            Err(ExportError::InvalidAttachment)
        );
        for files in [
            &[full, FILE][..],
            &[Attachment {
                bytes: u64::MAX,
                ..FILE
            }],
            &[FILE; MAX_ATTACHMENTS + 1],
        ] {
            assert_eq!(check(files), Err(ExportError::LimitExceeded));
        }
    }

    #[test]
    fn row_and_manifest_counts_are_bounded_even_for_tiny_payloads() -> Result<(), ExportError> {
        let ledger = ledger();
        let row = message(&ledger, &[FILE]);
        let mut plan = ExportPlan::new(CASE, &[])?;
        for _ in 0..MAX_MANIFEST_ENTRIES {
            plan.attachments(&row)?;
        }
        assert_eq!(plan.attachments(&row), Err(ExportError::LimitExceeded));
        let mut plan = ExportPlan::new(GRANT, &[])?;
        let tombstone = || MemberView::Tombstone { revision: 2 };
        for _ in 0..MAX_ROWS {
            plan.member(&row, tombstone())?;
        }
        assert_eq!(
            plan.member(&row, tombstone()),
            Err(ExportError::LimitExceeded)
        );
        Ok(())
    }

    #[test]
    fn budget_counts_utf8_metadata_and_blobs_without_truncation() -> Result<(), ExportError> {
        let ledger = ledger();
        let row = message(&ledger, &[FILE]);
        let mut plan = ExportPlan::new(GRANT, &[])?;
        let cost = (size_of::<ExportRow>() + size_of::<ManifestEntry>()) as u64 + FILE.bytes + 2;
        plan.total_bytes = MAX_EXPORT_BYTES - cost;
        plan.member(
            &row,
            MemberView::Live {
                revision: 1,
                body: "é",
            },
        )?;
        assert_eq!(plan.total_bytes, MAX_EXPORT_BYTES);
        assert_eq!(
            plan.member(&row, MemberView::Tombstone { revision: 2 }),
            Err(ExportError::LimitExceeded)
        );
        assert_eq!(
            plan.charge::<ManifestEntry>(u64::MAX),
            Err(ExportError::LimitExceeded)
        );
        Ok(())
    }
}
