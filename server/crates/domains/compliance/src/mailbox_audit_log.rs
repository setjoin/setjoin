//! In-memory Exchange mailbox audit policy. The caller supplies verified
//! identities and access mode. These decisions confer no mailbox permissions.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

pub use crate::mailbox_audit_query::LogonType;
use crate::mailbox_audit_query::{AuditRow, Cursor};

pub const MAX_BYPASS_IDENTITIES: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Action {
    Copy,
    Create,
    FolderBind,
    HardDelete,
    MailboxLogin,
    MailItemsAccessed,
    Move,
    MoveToDeletedItems,
    Send,
    SendAs,
    SendOnBehalf,
    SoftDelete,
    Update,
    UpdateCalendarDelegation,
    UpdateFolderPermissions,
    UpdateInboxRules,
}

impl Action {
    /// Stable operation codes for audit search, independent of Debug formatting.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Copy => "Copy",
            Self::Create => "Create",
            Self::FolderBind => "FolderBind",
            Self::HardDelete => "HardDelete",
            Self::MailboxLogin => "MailboxLogin",
            Self::MailItemsAccessed => "MailItemsAccessed",
            Self::Move => "Move",
            Self::MoveToDeletedItems => "MoveToDeletedItems",
            Self::Send => "Send",
            Self::SendAs => "SendAs",
            Self::SendOnBehalf => "SendOnBehalf",
            Self::SoftDelete => "SoftDelete",
            Self::Update => "Update",
            Self::UpdateCalendarDelegation => "UpdateCalendarDelegation",
            Self::UpdateFolderPermissions => "UpdateFolderPermissions",
            Self::UpdateInboxRules => "UpdateInboxRules",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidIdentity,
    BypassListFull,
    InvalidTimestamp,
    InvalidMessageId,
    InvalidEventId,
}

/// Bypass follows the authenticated actor across mailboxes within a tenant.
#[derive(Clone, Default)]
pub struct BypassList {
    identities: BTreeSet<(i64, i64)>,
}

impl BypassList {
    /// Duplicate additions are idempotent even at capacity.
    pub fn insert(&mut self, tenant_id: i64, actor_user_id: i64) -> Result<bool, Error> {
        if tenant_id <= 0 || actor_user_id <= 0 {
            return Err(Error::InvalidIdentity);
        }
        let identity = (tenant_id, actor_user_id);
        if self.identities.contains(&identity) {
            return Ok(false);
        }
        if self.identities.len() >= MAX_BYPASS_IDENTITIES {
            return Err(Error::BypassListFull);
        }
        Ok(self.identities.insert(identity))
    }

    pub fn remove(&mut self, tenant_id: i64, actor_user_id: i64) -> bool {
        self.identities.remove(&(tenant_id, actor_user_id))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditPolicy {
    pub enabled: bool,
    pub owner: BTreeSet<Action>,
    pub delegate: BTreeSet<Action>,
    pub admin: BTreeSet<Action>,
}

impl Default for AuditPolicy {
    fn default() -> Self {
        use Action::*;
        let common = BTreeSet::from([
            HardDelete,
            MailItemsAccessed,
            MoveToDeletedItems,
            Send,
            SoftDelete,
            Update,
            UpdateFolderPermissions,
            UpdateInboxRules,
        ]);
        let mut owner = common.clone();
        owner.extend([MailboxLogin, UpdateCalendarDelegation]);
        let mut delegate = common;
        delegate.extend([Create, SendAs, SendOnBehalf]);
        let mut admin = delegate.clone();
        admin.insert(Copy);
        Self {
            enabled: true,
            owner,
            delegate,
            admin,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MailboxAccess {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub owner_user_id: i64,
    pub actor_user_id: i64,
    /// True only when the operation used administrative access. Holding an
    /// admin role alone does not turn ordinary owner or delegate use into Admin.
    pub admin_access: bool,
    pub action: Action,
    pub message_id: Option<i64>,
    /// UTC Unix microseconds.
    pub occurred_at_us: i64,
}

impl MailboxAccess {
    pub fn logon_type(&self) -> LogonType {
        if self.admin_access {
            LogonType::Admin
        } else if self.actor_user_id == self.owner_user_id {
            LogonType::Owner
        } else {
            LogonType::Delegate
        }
    }
}

/// Fixed metadata only. There is no text, header, credential or details input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditEvent {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub actor_user_id: i64,
    pub logon_type: LogonType,
    pub action: Action,
    pub message_id: Option<i64>,
    pub occurred_at_us: i64,
}

impl AuditEvent {
    fn validate(&self) -> Result<(), Error> {
        if self.tenant_id <= 0 || self.mailbox_id <= 0 || self.actor_user_id <= 0 {
            return Err(Error::InvalidIdentity);
        }
        if self.occurred_at_us < 0 {
            return Err(Error::InvalidTimestamp);
        }
        if self.message_id.is_some_and(|id| id <= 0) {
            return Err(Error::InvalidMessageId);
        }
        Ok(())
    }

    /// Attach the assigned audit ID for the mailbox audit query projector.
    pub fn into_row(self, id: i64) -> Result<AuditRow<'static>, Error> {
        if id <= 0 {
            return Err(Error::InvalidEventId);
        }
        self.validate()?;
        Ok(AuditRow {
            key: Cursor {
                occurred_at_us: self.occurred_at_us,
                id,
            },
            tenant_id: self.tenant_id,
            mailbox_id: self.mailbox_id,
            actor_user_id: Some(self.actor_user_id),
            logon_type: self.logon_type,
            action: self.action.as_str(),
            message_id: self.message_id,
            details: None,
        })
    }
}

#[must_use = "record audited events and surface administrative bypass warnings"]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Audit(AuditEvent),
    Disabled,
    NotSelected,
    Bypassed,
    /// The actor bypassed administrative auditing. Alert the operator separately.
    AdminBypassWarning,
}

impl AuditPolicy {
    /// Validate before suppression. With auditing enabled, surface an admin
    /// bypass match even when the action was omitted from the selected set.
    pub fn evaluate(&self, access: MailboxAccess, bypass: &BypassList) -> Result<Decision, Error> {
        if access.owner_user_id <= 0 {
            return Err(Error::InvalidIdentity);
        }
        let event = AuditEvent {
            tenant_id: access.tenant_id,
            mailbox_id: access.mailbox_id,
            actor_user_id: access.actor_user_id,
            logon_type: access.logon_type(),
            action: access.action,
            message_id: access.message_id,
            occurred_at_us: access.occurred_at_us,
        };
        event.validate()?;
        if !self.enabled {
            return Ok(Decision::Disabled);
        }
        if bypass
            .identities
            .contains(&(event.tenant_id, event.actor_user_id))
        {
            return Ok(if event.logon_type == LogonType::Admin {
                Decision::AdminBypassWarning
            } else {
                Decision::Bypassed
            });
        }
        let selected = match event.logon_type {
            LogonType::Owner => &self.owner,
            LogonType::Delegate => &self.delegate,
            LogonType::Admin => &self.admin,
        };
        if !selected.contains(&event.action) {
            return Ok(Decision::NotSelected);
        }
        Ok(Decision::Audit(event))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mailbox_audit_query::{plan, Query, Scope};
    use Action::*;
    use LogonType::{Admin, Delegate, Owner};

    const ACCESS: MailboxAccess = MailboxAccess {
        tenant_id: 7,
        mailbox_id: 31,
        owner_user_id: 42,
        actor_user_id: 93,
        admin_access: false,
        action: SendAs,
        message_id: Some(88),
        occurred_at_us: 15,
    };

    #[test]
    fn defaults_select_actions_by_verified_logon() {
        let policy = AuditPolicy::default();
        let bypass = BypassList::default();
        for (action, expected) in [
            (Copy, [false, false, true]),
            (Create, [false, true, true]),
            (FolderBind, [false, false, false]),
            (HardDelete, [true, true, true]),
            (MailboxLogin, [true, false, false]),
            (MailItemsAccessed, [true, true, true]),
            (Move, [false, false, false]),
            (MoveToDeletedItems, [true, true, true]),
            (Send, [true, true, true]),
            (SendAs, [false, true, true]),
            (SendOnBehalf, [false, true, true]),
            (SoftDelete, [true, true, true]),
            (Update, [true, true, true]),
            (UpdateCalendarDelegation, [true, false, false]),
            (UpdateFolderPermissions, [true, true, true]),
            (UpdateInboxRules, [true, true, true]),
        ] {
            for (role, selected) in [Owner, Delegate, Admin].into_iter().zip(expected) {
                let access = MailboxAccess {
                    action,
                    actor_user_id: if role == Delegate { 93 } else { 42 },
                    admin_access: role == Admin,
                    ..ACCESS
                };
                assert_eq!(access.logon_type(), role);
                let decision = policy.evaluate(access, &bypass).unwrap();
                if selected {
                    let Decision::Audit(event) = decision else {
                        panic!("missing {role:?} {action:?}");
                    };
                    assert_eq!((event.logon_type, event.action), (role, action));
                } else {
                    assert_eq!(decision, Decision::NotSelected);
                }
            }
        }
    }

    #[test]
    fn overrides_are_independent_and_disabled_policy_suppresses_events() {
        let mut policy = AuditPolicy::default();
        let bypass = BypassList::default();
        policy.delegate.clear();
        assert_eq!(policy.evaluate(ACCESS, &bypass), Ok(Decision::NotSelected));
        let admin = MailboxAccess {
            admin_access: true,
            ..ACCESS
        };
        assert!(matches!(
            policy.evaluate(admin, &bypass),
            Ok(Decision::Audit(_))
        ));
        policy.delegate.insert(FolderBind);
        let folder = MailboxAccess {
            action: FolderBind,
            message_id: None,
            ..ACCESS
        };
        assert!(matches!(
            policy.evaluate(folder, &bypass),
            Ok(Decision::Audit(_))
        ));
        policy.enabled = false;
        assert_eq!(policy.evaluate(folder, &bypass), Ok(Decision::Disabled));
    }

    #[test]
    fn bypass_tracks_the_actor_within_one_tenant_and_flags_admin_access() {
        let policy = AuditPolicy::default();
        let mut bypass = BypassList::default();
        assert_eq!(bypass.insert(7, 42), Ok(true));
        assert!(matches!(
            policy.evaluate(ACCESS, &bypass),
            Ok(Decision::Audit(_))
        ));
        let owner = MailboxAccess {
            actor_user_id: 42,
            action: MailboxLogin,
            message_id: None,
            ..ACCESS
        };
        assert_eq!(policy.evaluate(owner, &bypass), Ok(Decision::Bypassed));
        assert_eq!(bypass.insert(7, 93), Ok(true));
        assert_eq!(policy.evaluate(ACCESS, &bypass), Ok(Decision::Bypassed));
        let other_tenant = MailboxAccess {
            tenant_id: 8,
            ..ACCESS
        };
        assert!(matches!(
            policy.evaluate(other_tenant, &bypass),
            Ok(Decision::Audit(_))
        ));
        let admin = MailboxAccess {
            admin_access: true,
            mailbox_id: 32,
            ..ACCESS
        };
        for action in [HardDelete, Move] {
            assert_eq!(
                policy.evaluate(MailboxAccess { action, ..admin }, &bypass),
                Ok(Decision::AdminBypassWarning)
            );
        }
        assert!(bypass.remove(7, 93));
        assert!(matches!(
            policy.evaluate(admin, &bypass),
            Ok(Decision::Audit(_))
        ));
    }

    #[test]
    fn full_list_preserves_existing_entries_and_allows_revocation() {
        let mut bypass = BypassList::default();
        assert_eq!(bypass.insert(0, 1), Err(Error::InvalidIdentity));
        assert_eq!(bypass.insert(7, -1), Err(Error::InvalidIdentity));
        for id in 1..=i64::try_from(MAX_BYPASS_IDENTITIES).unwrap() {
            assert_eq!(bypass.insert(7, id), Ok(true));
        }
        assert_eq!(bypass.insert(7, 1), Ok(false));
        assert_eq!(bypass.insert(8, 1), Err(Error::BypassListFull));
        assert!(!bypass.remove(8, 1));
        assert!(bypass.remove(7, 1));
        assert_eq!(bypass.insert(8, 1), Ok(true));
    }

    #[test]
    fn malformed_metadata_is_rejected_before_bypass() {
        let policy = AuditPolicy::default();
        let mut bypass = BypassList::default();
        assert_eq!(bypass.insert(7, 93), Ok(true));
        for access in [
            MailboxAccess {
                tenant_id: 0,
                ..ACCESS
            },
            MailboxAccess {
                mailbox_id: -1,
                ..ACCESS
            },
            MailboxAccess {
                owner_user_id: 0,
                ..ACCESS
            },
            MailboxAccess {
                actor_user_id: 0,
                ..ACCESS
            },
        ] {
            assert_eq!(
                policy.evaluate(access, &bypass),
                Err(Error::InvalidIdentity)
            );
        }
        let bad_time = MailboxAccess {
            occurred_at_us: -1,
            ..ACCESS
        };
        let bad_message = MailboxAccess {
            message_id: Some(0),
            ..ACCESS
        };
        assert_eq!(
            policy.evaluate(bad_time, &bypass),
            Err(Error::InvalidTimestamp)
        );
        assert_eq!(
            policy.evaluate(bad_message, &bypass),
            Err(Error::InvalidMessageId)
        );
    }

    #[test]
    fn into_row_revalidates_public_event_fields() {
        let event = AuditEvent {
            tenant_id: 7,
            mailbox_id: 31,
            actor_user_id: 93,
            logon_type: Delegate,
            action: SendAs,
            message_id: None,
            occurred_at_us: 0,
        };
        assert!(event.into_row(1).is_ok());
        for invalid in [
            AuditEvent {
                tenant_id: 0,
                ..event
            },
            AuditEvent {
                mailbox_id: -1,
                ..event
            },
            AuditEvent {
                actor_user_id: 0,
                ..event
            },
        ] {
            assert_eq!(invalid.into_row(1).err(), Some(Error::InvalidIdentity));
        }
        let bad_time = AuditEvent {
            occurred_at_us: -1,
            ..event
        };
        let bad_message = AuditEvent {
            message_id: Some(0),
            ..event
        };
        assert_eq!(bad_time.into_row(1).err(), Some(Error::InvalidTimestamp));
        assert_eq!(bad_message.into_row(1).err(), Some(Error::InvalidMessageId));
    }

    #[test]
    fn event_projects_only_fixed_metadata_and_canonical_action() {
        let decision = AuditPolicy::default()
            .evaluate(ACCESS, &BypassList::default())
            .unwrap();
        let Decision::Audit(event) = decision else {
            panic!("expected a delegate event");
        };
        assert!(matches!(event.into_row(0), Err(Error::InvalidEventId)));
        let row = event.into_row(9).unwrap();
        assert_eq!(row.details, None);
        let scope = Scope::Mailbox {
            tenant_id: 7,
            mailbox_id: 31,
        };
        let query = Query {
            scope,
            start_us: 10,
            end_us: 20,
            logon_types: &[Delegate],
            limit: 1,
            before: None,
        };
        let projected = plan(scope, query).unwrap().project_row(&row).unwrap();
        assert_eq!(
            projected.key,
            Cursor {
                occurred_at_us: 15,
                id: 9
            }
        );
        assert_eq!(projected.actor_user_id, Some(93));
        assert_eq!(projected.message_id, Some(88));
        assert_eq!(projected.action, "SendAs");
        assert!(!projected.details_redacted);
    }
}
