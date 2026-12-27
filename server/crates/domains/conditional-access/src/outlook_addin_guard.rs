//! Outlook Web add-in preflight (#1156, I09 Stage A). No Office.js replies or delivery.
//!
//! The host resolves the active item and effective rights independently of the
//! request. Serialize the final check with changes to the live context.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{ActorId, Digest, MailboxId, MessageId};
use std::num::NonZeroU64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Host {
    Outlook,
    Other,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mailbox {
    Personal(MailboxId),
    Shared(MailboxId),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Entry {
    Read,
    /// Exact From identity, including the selected alias or delegated sender.
    Compose {
        sender: NonZeroU64,
    },
}

/// Use a fresh revision per session and on sender, item, grant or review changes.
/// Never reuse it after switching back, restoring a grant or editing a draft.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant: NonZeroU64,
    pub user: ActorId,
    pub mailbox: Mailbox,
    pub item: MessageId,
    pub entry: Entry,
    pub addin_digest: Digest,
    pub revision: NonZeroU64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    ReadItem,
    EditDraft,
    ListAttachments,
    /// Inspect the host's send review only. Never submits a message.
    CheckSend,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Capability {
    Read,
    Compose,
    Attachments,
    SharedMailbox,
    SendReview,
}

/// Fixed set of normalized capabilities. No implicit permission hierarchy.
#[derive(Clone, Copy, Default)]
pub struct Capabilities {
    pub read: bool,
    pub compose: bool,
    pub attachments: bool,
    pub shared_mailbox: bool,
    pub send_review: bool,
}

impl Capabilities {
    fn supports(self, capability: Capability) -> bool {
        match capability {
            Capability::Read => self.read,
            Capability::Compose => self.compose,
            Capability::Attachments => self.attachments,
            Capability::SharedMailbox => self.shared_mailbox,
            Capability::SendReview => self.send_review,
        }
    }
}

/// Actual host activation. Pending, missing and rejected reviews have no approval.
#[derive(Clone, Copy)]
pub enum Activation {
    ReadCommand,
    ComposeCommand,
    OnMessageSend { approval: Option<Scope> },
}

/// Trusted snapshot for one isolated original and authenticated mailbox scope.
/// Only populate the manifest after checking the original's approval and digest.
/// The grant includes current user, mailbox, item and sender authorization.
pub struct Context {
    pub host: Host,
    pub scope: Scope,
    pub approved_manifest: Option<Capabilities>,
    pub grant: Option<Capabilities>,
    pub mailbox_service: Option<Capabilities>,
    pub activation: Option<Activation>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    SignedOut,
    WrongHost,
    ScopeChanged,
    UnapprovedAddin,
    Revoked,
    MissingMailboxService,
    WrongEntry,
    Undeclared(Capability),
    Forbidden(Capability),
    Unsupported(Capability),
    MissingEvent,
    WrongEvent,
    ReviewRequired,
    StaleReview,
}

/// A single pending action. The plan alone confers no authority.
#[must_use]
pub struct Plan {
    scope: Scope,
    action: Action,
}

/// The requested scope identifies the target only. A missing context means logout.
pub fn plan(scope: Scope, action: Action, current: Option<&Context>) -> Result<Plan, Denial> {
    let pending = Plan { scope, action };
    pending.verify(current)?;
    Ok(pending)
}

impl Plan {
    /// Consume the plan and repeat all checks against freshly resolved host state.
    pub fn recheck(self, current: Option<&Context>) -> Result<Action, Denial> {
        self.verify(current)?;
        Ok(self.action)
    }

    fn verify(&self, current: Option<&Context>) -> Result<(), Denial> {
        let live = current.ok_or(Denial::SignedOut)?;
        if live.host != Host::Outlook {
            return Err(Denial::WrongHost);
        }
        if live.scope != self.scope {
            return Err(Denial::ScopeChanged);
        }
        if live.scope.addin_digest == Digest([0; 32]) {
            return Err(Denial::UnapprovedAddin);
        }
        let declared = live.approved_manifest.ok_or(Denial::UnapprovedAddin)?;
        let granted = live.grant.ok_or(Denial::Revoked)?;
        let supported = live.mailbox_service.ok_or(Denial::MissingMailboxService)?;
        let require = |capability| {
            if !declared.supports(capability) {
                Err(Denial::Undeclared(capability))
            } else if !granted.supports(capability) {
                Err(Denial::Forbidden(capability))
            } else if !supported.supports(capability) {
                Err(Denial::Unsupported(capability))
            } else {
                Ok(())
            }
        };

        match (self.scope.entry, self.action) {
            (Entry::Read, Action::ReadItem | Action::ListAttachments) => require(Capability::Read)?,
            (
                Entry::Compose { .. },
                Action::EditDraft | Action::ListAttachments | Action::CheckSend,
            ) => {
                require(Capability::Compose)?;
            }
            _ => return Err(Denial::WrongEntry),
        }
        if matches!(self.scope.mailbox, Mailbox::Shared(_)) {
            require(Capability::SharedMailbox)?;
        }
        if self.action == Action::ListAttachments {
            require(Capability::Attachments)?;
        }
        let event = live.activation.ok_or(Denial::MissingEvent)?;
        if self.action == Action::CheckSend {
            require(Capability::SendReview)?;
            let Activation::OnMessageSend { approval } = event else {
                return Err(Denial::WrongEvent);
            };
            if approval.ok_or(Denial::ReviewRequired)? != self.scope {
                return Err(Denial::StaleReview);
            }
            return Ok(());
        }
        match (self.scope.entry, event) {
            (Entry::Read, Activation::ReadCommand)
            | (Entry::Compose { .. }, Activation::ComposeCommand) => Ok(()),
            _ => Err(Denial::WrongEvent),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(value: u64) -> NonZeroU64 {
        NonZeroU64::new(value).unwrap()
    }

    fn compose() -> Entry {
        Entry::Compose { sender: id(6) }
    }

    fn context(entry: Entry) -> Context {
        let all = Capabilities {
            read: true,
            compose: true,
            attachments: true,
            shared_mailbox: true,
            send_review: true,
        };
        Context {
            host: Host::Outlook,
            scope: Scope {
                tenant: id(1),
                user: ActorId::new(2).unwrap(),
                mailbox: Mailbox::Personal(MailboxId::new(3).unwrap()),
                item: MessageId::new(4).unwrap(),
                entry,
                addin_digest: Digest([5; 32]),
                revision: id(7),
            },
            approved_manifest: Some(all),
            grant: Some(all),
            mailbox_service: Some(all),
            activation: Some(match entry {
                Entry::Read => Activation::ReadCommand,
                Entry::Compose { .. } => Activation::ComposeCommand,
            }),
        }
    }

    #[test]
    fn base_permission_is_entry_specific_and_attachments_are_additive() -> Result<(), Denial> {
        for (entry, allowed, wrong, base) in [
            (
                Entry::Read,
                Action::ReadItem,
                Action::EditDraft,
                Capability::Read,
            ),
            (
                compose(),
                Action::EditDraft,
                Action::ReadItem,
                Capability::Compose,
            ),
        ] {
            let mut live = context(entry);
            let scope = live.scope;
            let mut rights = Capabilities {
                read: entry == Entry::Read,
                compose: entry == compose(),
                ..Capabilities::default()
            };
            live.grant = Some(rights);
            let pending = plan(scope, allowed, Some(&live))?;
            assert_eq!(pending.recheck(Some(&live)), Ok(allowed));
            assert_eq!(
                plan(scope, wrong, Some(&live)).err(),
                Some(Denial::WrongEntry)
            );
            assert_eq!(
                plan(scope, Action::ListAttachments, Some(&live)).err(),
                Some(Denial::Forbidden(Capability::Attachments))
            );
            rights.attachments = true;
            live.grant = Some(rights);
            let listing = plan(scope, Action::ListAttachments, Some(&live))?;
            live.grant = Some(Capabilities {
                attachments: true,
                ..Default::default()
            });
            assert_eq!(listing.recheck(Some(&live)), Err(Denial::Forbidden(base)));
        }
        Ok(())
    }

    #[test]
    fn shared_mailbox_requires_declaration_grant_and_service_support() -> Result<(), Denial> {
        for entry in [Entry::Read, compose()] {
            let mut live = context(entry);
            live.scope.mailbox = Mailbox::Shared(MailboxId::new(8).unwrap());
            let scope = live.scope;
            let action = Action::ListAttachments;
            let all = live.grant.unwrap();
            let personal = Some(Capabilities {
                shared_mailbox: false,
                ..all
            });
            let pending = plan(scope, action, Some(&live))?;
            assert_eq!(pending.recheck(Some(&live)), Ok(action));
            live.approved_manifest = personal;
            assert_eq!(
                plan(scope, action, Some(&live)).err(),
                Some(Denial::Undeclared(Capability::SharedMailbox))
            );
            live.approved_manifest = Some(all);
            live.grant = personal;
            assert_eq!(
                plan(scope, action, Some(&live)).err(),
                Some(Denial::Forbidden(Capability::SharedMailbox))
            );
            live.grant = Some(all);
            live.mailbox_service = personal;
            assert_eq!(
                plan(scope, action, Some(&live)).err(),
                Some(Denial::Unsupported(Capability::SharedMailbox))
            );
        }
        Ok(())
    }

    #[test]
    fn only_an_approved_outlook_original_can_plan() {
        let mut live = context(Entry::Read);
        let read = |ctx: &Context| plan(ctx.scope, Action::ReadItem, Some(ctx)).err();
        live.host = Host::Other;
        assert_eq!(read(&live), Some(Denial::WrongHost));
        live.host = Host::Outlook;
        live.scope.addin_digest = Digest([0; 32]);
        assert_eq!(read(&live), Some(Denial::UnapprovedAddin));
        live.scope.addin_digest = Digest([5; 32]);
        live.approved_manifest = None;
        assert_eq!(read(&live), Some(Denial::UnapprovedAddin));
    }

    #[test]
    fn unavailable_service_or_activation_never_yields_a_result() -> Result<(), Denial> {
        let mut live = context(Entry::Read);
        let read = |ctx: &Context| plan(ctx.scope, Action::ReadItem, Some(ctx));
        let pending = read(&live)?;
        let service = live.mailbox_service.take();
        assert_eq!(read(&live).err(), Some(Denial::MissingMailboxService));
        assert_eq!(
            pending.recheck(Some(&live)),
            Err(Denial::MissingMailboxService)
        );
        live.mailbox_service = service;
        let pending = read(&live)?;
        live.activation = None;
        assert_eq!(read(&live).err(), Some(Denial::MissingEvent));
        assert_eq!(pending.recheck(Some(&live)), Err(Denial::MissingEvent));
        live.activation = Some(Activation::ComposeCommand);
        assert_eq!(read(&live).err(), Some(Denial::WrongEvent));
        Ok(())
    }

    #[test]
    fn request_and_pending_plan_are_bound_to_the_entire_scope() -> Result<(), Denial> {
        let mut live = context(compose());
        let scope = live.scope;
        for changed in [
            Scope {
                tenant: id(9),
                ..scope
            },
            Scope {
                user: ActorId::new(9).unwrap(),
                ..scope
            },
            Scope {
                mailbox: Mailbox::Personal(MailboxId::new(9).unwrap()),
                ..scope
            },
            Scope {
                mailbox: Mailbox::Shared(MailboxId::new(3).unwrap()),
                ..scope
            },
            Scope {
                item: MessageId::new(9).unwrap(),
                ..scope
            },
            Scope {
                entry: Entry::Compose { sender: id(9) },
                ..scope
            },
            Scope {
                addin_digest: Digest([9; 32]),
                ..scope
            },
            Scope {
                revision: id(9),
                ..scope
            },
        ] {
            live.scope = scope;
            assert_eq!(
                plan(changed, Action::EditDraft, Some(&live)).err(),
                Some(Denial::ScopeChanged)
            );
            let pending = plan(scope, Action::EditDraft, Some(&live))?;
            live.scope = changed;
            assert_eq!(pending.recheck(Some(&live)), Err(Denial::ScopeChanged));
        }
        Ok(())
    }

    #[test]
    fn logout_revocation_and_regrant_invalidate_old_work() -> Result<(), Denial> {
        let mut live = context(compose());
        let edit = |ctx: &Context| plan(ctx.scope, Action::EditDraft, Some(ctx));
        assert_eq!(edit(&live)?.recheck(None), Err(Denial::SignedOut));
        let pending = edit(&live)?;
        let older = edit(&live)?;
        let grant = live.grant.take();
        assert_eq!(pending.recheck(Some(&live)), Err(Denial::Revoked));
        live.grant = grant;
        live.scope.revision = id(10);
        assert_eq!(older.recheck(Some(&live)), Err(Denial::ScopeChanged));
        assert_eq!(edit(&live)?.recheck(Some(&live)), Ok(Action::EditDraft));
        Ok(())
    }

    #[test]
    fn compose_grant_alone_cannot_check_send_even_with_approval() {
        let mut live = context(compose());
        live.activation = Some(Activation::OnMessageSend {
            approval: Some(live.scope),
        });
        live.grant = Some(Capabilities {
            compose: true,
            ..Default::default()
        });
        assert_eq!(
            plan(live.scope, Action::CheckSend, Some(&live)).err(),
            Some(Denial::Forbidden(Capability::SendReview))
        );
    }

    #[test]
    fn send_review_requires_a_current_approval_and_its_own_event() -> Result<(), Denial> {
        let mut live = context(compose());
        let review = |ctx: &Context| plan(ctx.scope, Action::CheckSend, Some(ctx));
        assert_eq!(review(&live).err(), Some(Denial::WrongEvent));
        let edit = plan(live.scope, Action::EditDraft, Some(&live))?;
        live.activation = Some(Activation::OnMessageSend { approval: None });
        assert_eq!(edit.recheck(Some(&live)), Err(Denial::WrongEvent));
        assert_eq!(review(&live).err(), Some(Denial::ReviewRequired));
        let approved = live.scope;
        live.activation = Some(Activation::OnMessageSend {
            approval: Some(approved),
        });
        assert_eq!(review(&live)?.recheck(Some(&live)), Ok(Action::CheckSend));
        let pending = review(&live)?;
        live.activation = Some(Activation::OnMessageSend { approval: None });
        assert_eq!(pending.recheck(Some(&live)), Err(Denial::ReviewRequired));
        live.activation = Some(Activation::OnMessageSend {
            approval: Some(approved),
        });
        live.scope.entry = Entry::Compose { sender: id(11) };
        assert_eq!(review(&live).err(), Some(Denial::StaleReview));
        live.scope.entry = compose();
        live.scope.revision = id(12);
        assert_eq!(review(&live).err(), Some(Denial::StaleReview));
        Ok(())
    }
}
