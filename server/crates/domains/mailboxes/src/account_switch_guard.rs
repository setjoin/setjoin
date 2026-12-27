//! U10 Stage A. Serialize switch intent, logout and each check plus its effect
//! through one guard per tenant-bound client session. Keep the original ticket
//! with a draft, request or cached value. Never retag it on arrival or retry.
//! This checks isolation only. Live grants and final submission remain external.
#![forbid(unsafe_code)]

pub use crate::delegate_inbox_guard::Folder;
pub use crate::mailbox_quota_warn_guard::{Binding, State};
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use std::sync::Arc;

/// Primary identities use the actor ID. An alias never selects a mailbox.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Sender {
    Primary(ActorId),
    Alias(i64),
}

/// Explicit selection, independent of addresses and folder display names.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Selection {
    pub binding: Binding,
    pub sender: Sender,
    pub folder_id: i64,
}

impl Selection {
    fn valid_for(self, tenant_id: i64) -> bool {
        self.binding.tenant_id == tenant_id
            && self.binding.generation != Generation(0)
            && self.folder_id > 0
            && match self.sender {
                Sender::Primary(actor) => actor == self.binding.actor_id,
                Sender::Alias(id) => id > 0,
            }
    }
}

/// One independently resolved, authorized sender and visible folder. Active
/// includes live session and mail entitlement checks. Omit the row on doubt.
pub struct DirectoryEntry {
    pub binding: Binding,
    pub state: State,
    pub sender: Sender,
    pub folder: Folder,
}

/// Project fresh, sealed owner principals and directory evidence at each use.
pub struct Live {
    domain: Option<i64>,
    user: (ActorId, Generation),
    owner: (ActorId, Generation),
    mailbox: MailboxId,
    direct: bool,
    entry: Option<DirectoryEntry>,
}

impl Live {
    pub fn new(
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        entry: Option<DirectoryEntry>,
    ) -> Self {
        Self {
            domain: user.domain_id(),
            user: (user.user(), user.generation()),
            owner: (mailbox.actor(), mailbox.generation()),
            mailbox: mailbox.mailbox(),
            direct: mailbox.authority().is_owner()
                && !user.is_guest()
                && user.impersonator().is_none()
                && mailbox.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.agent_grant_id().is_none(),
            entry,
        }
    }

    fn require(self, target: Selection) -> Result<(), Denial> {
        let binding = target.binding;
        let entry = self.entry.ok_or(Denial::Unavailable)?;
        if !self.direct
            || self.domain != Some(binding.tenant_id)
            || self.user != (binding.actor_id, binding.generation)
            || self.owner != self.user
            || self.mailbox != binding.mailbox_id
            || entry.binding != binding
            || entry.state != State::Active
            || entry.sender != target.sender
            || entry.folder.tenant_id != binding.tenant_id
            || entry.folder.mailbox_id != binding.mailbox_id.get()
            || entry.folder.folder_id != target.folder_id
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Surface {
    Folder,
    Autocomplete,
    Cache,
    Send,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidSelection,
    Unavailable,
    Forbidden,
    Stale,
    SignedOut,
}

/// Allocation identity distinguishes even identical A → B → A selections
/// and fresh guards. Outstanding handles prevent allocation reuse.
pub struct PendingSwitch(Arc<Selection>);

/// In-memory namespace for one surface. Equality alone never grants access.
pub struct Ticket {
    scope: Arc<Selection>,
    surface: Surface,
}

impl PartialEq for Ticket {
    fn eq(&self, other: &Self) -> bool {
        self.surface == other.surface && Arc::ptr_eq(&self.scope, &other.scope)
    }
}

impl Eq for Ticket {}

enum Phase {
    Idle,
    Switching(Arc<Selection>),
    Active(Arc<Selection>),
    SignedOut,
}

pub struct AccountSwitchGuard {
    tenant_id: i64,
    phase: Phase,
}

impl AccountSwitchGuard {
    /// Pin the trusted tenant for the lifetime of this guard.
    pub fn new(tenant_id: i64) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::InvalidSelection);
        }
        Ok(Self {
            tenant_id,
            phase: Phase::Idle,
        })
    }

    /// Retire the old view before starting asynchronous resolution. A failed
    /// switch must never fall back to sending from the previous identity.
    pub fn begin_switch(&mut self, target: Selection) -> Result<PendingSwitch, Denial> {
        if matches!(self.phase, Phase::SignedOut) {
            return Err(Denial::SignedOut);
        }
        self.phase = Phase::Idle;
        if !target.valid_for(self.tenant_id) {
            return Err(Denial::InvalidSelection);
        }
        let scope = Arc::new(target);
        self.phase = Phase::Switching(Arc::clone(&scope));
        Ok(PendingSwitch(scope))
    }

    pub fn finish_switch(&mut self, pending: PendingSwitch, live: Live) -> Result<(), Denial> {
        match &self.phase {
            Phase::Switching(scope) if Arc::ptr_eq(scope, &pending.0) => {}
            Phase::SignedOut => return Err(Denial::SignedOut),
            _ => return Err(Denial::Stale),
        }
        self.phase = Phase::Idle;
        live.require(*pending.0)?;
        self.phase = Phase::Active(pending.0);
        Ok(())
    }

    /// Display metadata only. Hide the previous view during a switch.
    pub fn current(&self) -> Option<Selection> {
        match &self.phase {
            Phase::Active(scope) => Some(**scope),
            _ => None,
        }
    }

    /// Capture when work originates, before dispatch or draft editing.
    pub fn plan(&self, target: Selection, surface: Surface, live: Live) -> Result<Ticket, Denial> {
        let scope = self.active()?;
        if **scope != target {
            return Err(Denial::Forbidden);
        }
        live.require(target)?;
        Ok(Ticket {
            scope: Arc::clone(scope),
            surface,
        })
    }

    /// Check at the point of display, cache read/write or send. Supply the
    /// actual resource or outgoing sender scope independently of the ticket.
    pub fn verify(
        &self,
        ticket: &Ticket,
        actual: Selection,
        surface: Surface,
        live: Live,
    ) -> Result<(), Denial> {
        let scope = self.active()?;
        if !Arc::ptr_eq(scope, &ticket.scope) {
            return Err(Denial::Stale);
        }
        if ticket.surface != surface || **scope != actual {
            return Err(Denial::Forbidden);
        }
        live.require(actual)
    }

    fn active(&self) -> Result<&Arc<Selection>, Denial> {
        match &self.phase {
            Phase::Active(scope) => Ok(scope),
            Phase::SignedOut => Err(Denial::SignedOut),
            _ => Err(Denial::Unavailable),
        }
    }

    /// Terminal, including for outstanding switch completions.
    pub fn logout(&mut self) {
        self.phase = Phase::SignedOut;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Two synthetic owners deliberately share every local selector, including
    // the folder ID for "Inbox" and the numeric alias ID.
    fn account(id: i64) -> Result<Selection, Denial> {
        Ok(Selection {
            binding: Binding {
                tenant_id: 1,
                actor_id: ActorId::new(id).map_err(|_| Denial::InvalidSelection)?,
                mailbox_id: MailboxId::new(id).map_err(|_| Denial::InvalidSelection)?,
                generation: Generation(7),
            },
            sender: Sender::Alias(10),
            folder_id: 3,
        })
    }

    fn live(target: Selection) -> Live {
        let binding = target.binding;
        let user = (binding.actor_id, binding.generation);
        Live {
            domain: Some(binding.tenant_id),
            user,
            owner: user,
            mailbox: binding.mailbox_id,
            direct: true,
            entry: Some(DirectoryEntry {
                binding,
                state: State::Active,
                sender: target.sender,
                folder: Folder {
                    tenant_id: binding.tenant_id,
                    mailbox_id: binding.mailbox_id.get(),
                    folder_id: target.folder_id,
                },
            }),
        }
    }

    fn activate(guard: &mut AccountSwitchGuard, target: Selection) -> Result<(), Denial> {
        let pending = guard.begin_switch(target)?;
        guard.finish_switch(pending, live(target))
    }

    #[test]
    fn equal_numeric_mailbox_primary_and_alias_ids_are_distinct() -> Result<(), Denial> {
        let alias = account(10)?;
        let primary = Selection {
            sender: Sender::Primary(alias.binding.actor_id),
            ..alias
        };
        let mut guard = AccountSwitchGuard::new(1)?;
        activate(&mut guard, primary)?;
        assert!(guard.current() == Some(primary));
        let draft = guard.plan(primary, Surface::Send, live(primary))?;
        assert_eq!(
            guard.verify(&draft, alias, Surface::Send, live(alias)),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            guard.verify(&draft, primary, Surface::Send, live(alias)),
            Err(Denial::Forbidden)
        );
        activate(&mut guard, alias)?;
        assert!(guard.current() == Some(alias));
        assert_eq!(
            guard.verify(&draft, alias, Surface::Send, live(alias)),
            Err(Denial::Stale)
        );
        let send = guard.plan(alias, Surface::Send, live(alias))?;
        guard.verify(&send, alias, Surface::Send, live(alias))
    }

    #[test]
    fn same_named_folders_and_late_work_stay_isolated_across_round_trip() -> Result<(), Denial> {
        let a = account(10)?;
        let b = account(20)?;
        let mut guard = AccountSwitchGuard::new(1)?;
        for surface in [
            Surface::Folder,
            Surface::Autocomplete,
            Surface::Cache,
            Surface::Send,
        ] {
            activate(&mut guard, a)?;
            let old = guard.plan(a, surface, live(a))?;
            assert!(old == guard.plan(a, surface, live(a))?);
            guard.verify(&old, a, surface, live(a))?;
            let pending = guard.begin_switch(b)?;
            assert!(guard.current().is_none());
            assert_eq!(
                guard.verify(&old, a, surface, live(a)),
                Err(Denial::Unavailable)
            );
            guard.finish_switch(pending, live(b))?;
            assert!(guard.current() == Some(b));
            assert!(matches!(
                guard.plan(a, surface, live(a)),
                Err(Denial::Forbidden)
            ));
            let new = guard.plan(b, surface, live(b))?;
            assert!(new != old);
            assert_eq!(guard.verify(&old, b, surface, live(b)), Err(Denial::Stale));
            assert_eq!(
                guard.verify(&new, a, surface, live(b)),
                Err(Denial::Forbidden)
            );
            guard.verify(&new, b, surface, live(b))?;
            activate(&mut guard, a)?;
            assert_eq!(guard.verify(&old, a, surface, live(a)), Err(Denial::Stale));
        }
        Ok(())
    }

    #[test]
    fn superseded_switch_cannot_displace_pending_or_active_view() -> Result<(), Denial> {
        let a = account(10)?;
        let b = account(20)?;
        let mut guard = AccountSwitchGuard::new(1)?;
        let early = guard.begin_switch(a)?;
        let late = guard.begin_switch(b)?;
        let latest = guard.begin_switch(a)?;
        assert_eq!(guard.finish_switch(early, live(a)), Err(Denial::Stale));
        guard.finish_switch(latest, live(a))?;
        assert_eq!(guard.finish_switch(late, live(b)), Err(Denial::Stale));
        assert!(guard.current() == Some(a));
        let failed = guard.begin_switch(b)?;
        assert_eq!(guard.finish_switch(failed, live(a)), Err(Denial::Forbidden));
        assert!(guard.current().is_none());
        assert!(matches!(
            guard.plan(a, Surface::Send, live(a)),
            Err(Denial::Unavailable)
        ));
        Ok(())
    }

    #[test]
    fn malformed_or_foreign_switch_never_falls_back() -> Result<(), Denial> {
        assert!(AccountSwitchGuard::new(0).is_err());
        let a = account(10)?;
        let mut guard = AccountSwitchGuard::new(1)?;
        let invalid: [fn(&mut Selection); 6] = [
            |s| s.binding.tenant_id = 2,
            |s| s.binding.generation = Generation(0),
            |s| s.folder_id = 0,
            |s| s.sender = Sender::Alias(0),
            |s| s.sender = Sender::Alias(-1),
            |s| s.binding.tenant_id = -1,
        ];
        for change in invalid {
            activate(&mut guard, a)?;
            let mut bad = a;
            change(&mut bad);
            assert!(matches!(
                guard.begin_switch(bad),
                Err(Denial::InvalidSelection)
            ));
            assert!(guard.current().is_none());
        }
        let foreign = Sender::Primary(account(20)?.binding.actor_id);
        assert!(guard
            .begin_switch(Selection {
                sender: foreign,
                ..a
            })
            .is_err());
        Ok(())
    }

    #[test]
    fn recheck_owner_directory_and_purpose_at_use() -> Result<(), Denial> {
        let a = account(10)?;
        let b = account(20)?;
        let mut guard = AccountSwitchGuard::new(1)?;
        activate(&mut guard, a)?;
        let ticket = guard.plan(a, Surface::Cache, live(a))?;
        assert!(ticket != guard.plan(a, Surface::Autocomplete, live(a))?);
        assert_eq!(
            guard.verify(&ticket, a, Surface::Send, live(a)),
            Err(Denial::Forbidden)
        );
        let check = |proof| guard.verify(&ticket, a, Surface::Cache, proof);
        assert_eq!(
            check(Live {
                entry: None,
                ..live(a)
            }),
            Err(Denial::Unavailable)
        );
        let changes: [fn(&mut Live, Live); 10] = [
            |p, _| p.domain = None,
            |p, _| p.domain = Some(2),
            |p, _| p.direct = false,
            |p, _| p.user.1 = Generation(8),
            |p, _| p.owner.1 = Generation(8),
            |p, _| {
                p.user.1 = Generation(8);
                p.owner.1 = Generation(8);
            },
            |p, other| p.user = other.user,
            |p, other| p.owner = other.owner,
            |p, other| p.mailbox = other.mailbox,
            |p, other| p.entry = other.entry,
        ];
        for change in changes {
            let mut proof = live(a);
            change(&mut proof, live(b));
            assert_eq!(check(proof), Err(Denial::Forbidden));
        }
        let changes: [fn(&mut DirectoryEntry); 9] = [
            |e| e.binding.tenant_id = 2,
            |e| e.binding.generation = Generation(8),
            |e| e.state = State::Revoked,
            |e| e.state = State::Unavailable,
            |e| e.state = State::Quarantined,
            |e| e.sender = Sender::Alias(11),
            |e| e.folder.tenant_id = 2,
            |e| e.folder.mailbox_id = 20,
            |e| e.folder.folder_id = 4,
        ];
        for change in changes {
            let mut proof = live(a);
            change(proof.entry.as_mut().ok_or(Denial::Unavailable)?);
            assert_eq!(check(proof), Err(Denial::Forbidden));
        }
        Ok(())
    }

    #[test]
    fn logout_revokes_cache_and_pending_switch_even_on_identical_login() -> Result<(), Denial> {
        let a = account(10)?;
        let mut guard = AccountSwitchGuard::new(1)?;
        activate(&mut guard, a)?;
        let cache = guard.plan(a, Surface::Cache, live(a))?;
        guard.logout();
        guard.logout();
        assert!(guard.current().is_none());
        assert_eq!(
            guard.verify(&cache, a, Surface::Cache, live(a)),
            Err(Denial::SignedOut)
        );
        assert!(matches!(guard.begin_switch(a), Err(Denial::SignedOut)));

        let mut next = AccountSwitchGuard::new(1)?;
        activate(&mut next, a)?;
        assert_eq!(
            next.verify(&cache, a, Surface::Cache, live(a)),
            Err(Denial::Stale)
        );
        let pending = next.begin_switch(a)?;
        next.logout();
        assert_eq!(next.finish_switch(pending, live(a)), Err(Denial::SignedOut));
        assert!(next.current().is_none());
        Ok(())
    }
}
