//! Collaboration app and bot preflight (#1168, G20 Stage A). Serialize admin
//! changes and dispatch through one process-local gate per tenant. Use trusted
//! installation records, authenticated caller identity, resolved targets and
//! server prices. The dispatcher still owns live ACL and approval checks.
//! Restore revocations and outstanding charges before admitting after restart.
#![forbid(unsafe_code)]

use crate::agent_rate_budget_guard::{MAX_TENANT_EVENTS, MAX_WINDOW_MS};
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::Digest;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Client {
    App(i64),
    Bot(i64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub installation_id: i64,
    pub client: Client,
}

/// Each action is its own scope. Local posting excludes federated destinations.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Action {
    ReadMessages,
    PostLocalMessage,
    DeleteMessage,
    ExternalEgress,
}

impl Action {
    fn requires_confirmation(self) -> bool {
        match self {
            Self::ReadMessages | Self::PostLocalMessage => false,
            Self::DeleteMessage | Self::ExternalEgress => true,
        }
    }
}

#[derive(Clone, Copy)]
pub struct Budget {
    pub calls: usize,
    pub cost_micros: u64,
}

impl Budget {
    fn debit(&mut self, cost_micros: u64) -> Result<(), Denial> {
        self.calls = self.calls.checked_sub(1).ok_or(Denial::RateLimit)?;
        self.cost_micros = self
            .cost_micros
            .checked_sub(cost_micros)
            .ok_or(Denial::CostLimit)?;
        Ok(())
    }
}

pub struct Installation {
    pub binding: Binding,
    pub scopes: BTreeSet<Action>,
    pub budget: Budget,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Request {
    pub caller: Binding,
    pub target_tenant_id: i64,
    pub action: Action,
    /// Digest of the canonical operation including target, destination and arguments.
    pub payload_digest: Digest,
    pub cost_micros: u64,
}

/// Move-only evidence from a single-use human approval of an immutable request.
pub struct HumanConfirmation(Request);

impl HumanConfirmation {
    /// Call only after claiming a fresh approval on the human HTTP surface.
    pub fn from_approval(user: &UserPrincipal, approved: Request) -> Result<Self, Denial> {
        if user.domain_id() != Some(approved.caller.tenant_id)
            || user.is_guest()
            || user.impersonator().is_some()
            || user.agent_grant_id().is_some()
        {
            return Err(Denial::ConfirmationRequired);
        }
        Ok(Self(approved))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    WrongTenant,
    NotInstalled,
    ScopeDenied,
    ConfirmationRequired,
    InvalidTime,
    RateLimit,
    CostLimit,
}

struct Charge {
    installation_id: i64,
    at_ms: i64,
    cost_micros: u64,
}

pub struct CollabBotPolicy {
    tenant_id: i64,
    window_ms: i64,
    budget: Budget,
    installations: BTreeMap<i64, Installation>,
    charges: VecDeque<Charge>,
    last_ms: i64,
}

impl CollabBotPolicy {
    /// Pin the tenant's installation allowlist. An empty roster grants nothing.
    pub fn new(
        tenant_id: i64,
        window_ms: i64,
        budget: Budget,
        allowlist: impl IntoIterator<Item = Installation>,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0
            || !(1..=MAX_WINDOW_MS).contains(&window_ms)
            || !(1..=MAX_TENANT_EVENTS).contains(&budget.calls)
            || budget.cost_micros == 0
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut installations = BTreeMap::new();
        for installation in allowlist {
            let binding = installation.binding;
            let (Client::App(id) | Client::Bot(id)) = binding.client;
            if binding.tenant_id != tenant_id
                || binding.installation_id <= 0
                || id <= 0
                || installation.budget.calls == 0
                || installation.budget.cost_micros == 0
            {
                return Err(Denial::InvalidPolicy);
            }
            if installations
                .insert(binding.installation_id, installation)
                .is_some()
            {
                return Err(Denial::InvalidPolicy);
            }
        }
        Ok(Self {
            tenant_id,
            window_ms,
            budget,
            installations,
            charges: VecDeque::new(),
            last_ms: 0,
        })
    }

    fn installation(&self, caller: Binding) -> Result<&Installation, Denial> {
        if caller.tenant_id != self.tenant_id {
            return Err(Denial::WrongTenant);
        }
        self.installations
            .get(&caller.installation_id)
            .filter(|installation| installation.binding == caller)
            .ok_or(Denial::NotInstalled)
    }

    /// Apply an authorized admin revocation immediately. Retain tenant charges.
    pub fn revoke(&mut self, binding: Binding) -> Result<(), Denial> {
        self.installation(binding)?;
        self.installations.remove(&binding.installation_id);
        Ok(())
    }

    /// Terminal admin kill switch for every app and bot in this tenant.
    pub fn kill_switch(&mut self, tenant_id: i64) -> Result<(), Denial> {
        if tenant_id != self.tenant_id {
            return Err(Denial::WrongTenant);
        }
        self.installations.clear();
        Ok(())
    }

    /// Reserve one dispatch in both rolling budgets. Sample monotonic time
    /// under the gate lock. Failed admissions never consume either budget.
    pub fn admit(
        &mut self,
        request: Request,
        confirmation: Option<HumanConfirmation>,
        now_ms: i64,
    ) -> Result<(), Denial> {
        if request.target_tenant_id != self.tenant_id {
            return Err(Denial::WrongTenant);
        }
        let installation = self.installation(request.caller)?;
        if !installation.scopes.contains(&request.action) {
            return Err(Denial::ScopeDenied);
        }
        if request.action.requires_confirmation()
            && (request.payload_digest == Digest([0; 32])
                || confirmation.map(|proof| proof.0) != Some(request))
        {
            return Err(Denial::ConfirmationRequired);
        }
        if now_ms < self.last_ms {
            return Err(Denial::InvalidTime);
        }
        let mut local = installation.budget;
        let mut tenant = self.budget;
        self.last_ms = now_ms;
        let cutoff = now_ms - self.window_ms;
        while self.charges.front().is_some_and(|c| c.at_ms <= cutoff) {
            self.charges.pop_front();
        }
        // Only debit scratch copies. The shared log records both reservations
        // together and cannot exceed the tenant's call limit.
        for charge in &self.charges {
            tenant.debit(charge.cost_micros)?;
            if charge.installation_id == request.caller.installation_id {
                local.debit(charge.cost_micros)?;
            }
        }
        tenant.debit(request.cost_micros)?;
        local.debit(request.cost_micros)?;
        self.charges.push_back(Charge {
            installation_id: request.caller.installation_id,
            at_ms: now_ms,
            cost_micros: request.cost_micros,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::*;

    const BOT: Binding = Binding {
        tenant_id: 1,
        installation_id: 10,
        client: Client::Bot(7),
    };
    const APP: Binding = Binding {
        tenant_id: 1,
        installation_id: 11,
        client: Client::App(7),
    };
    const BUDGET: Budget = Budget {
        calls: 2,
        cost_micros: 10,
    };

    fn install(binding: Binding, scopes: &[Action]) -> Installation {
        Installation {
            binding,
            scopes: scopes.iter().copied().collect(),
            budget: BUDGET,
        }
    }

    fn request(caller: Binding, action: Action) -> Request {
        Request {
            caller,
            target_tenant_id: 1,
            action,
            payload_digest: Digest([1; 32]),
            cost_micros: 1,
        }
    }

    #[test]
    fn installation_and_scopes_default_deny() -> Result<(), Denial> {
        let read = request(BOT, ReadMessages);
        let mut empty = CollabBotPolicy::new(1, 100, BUDGET, [])?;
        assert_eq!(empty.admit(read, None, 0), Err(Denial::NotInstalled));

        let mut gate = CollabBotPolicy::new(
            1,
            100,
            BUDGET,
            [install(BOT, &[]), install(APP, &[ReadMessages])],
        )?;
        assert_eq!(gate.admit(read, None, 0), Err(Denial::ScopeDenied));
        let delete = request(APP, DeleteMessage);
        assert_eq!(
            gate.admit(delete, Some(HumanConfirmation(delete)), 0),
            Err(Denial::ScopeDenied)
        );
        let swapped = Binding {
            client: BOT.client,
            ..APP
        };
        assert_eq!(
            gate.admit(request(swapped, ReadMessages), None, 0),
            Err(Denial::NotInstalled)
        );
        gate.admit(request(APP, ReadMessages), None, 0)
    }

    #[test]
    fn foreign_caller_target_and_admin_cannot_cross_tenants() -> Result<(), Denial> {
        let foreign = Binding {
            tenant_id: 2,
            ..BOT
        };
        let mut gate = CollabBotPolicy::new(1, 100, BUDGET, [install(BOT, &[ReadMessages])])?;
        let read = request(BOT, ReadMessages);
        for wrong in [
            Request {
                caller: foreign,
                ..read
            },
            Request {
                target_tenant_id: 2,
                ..read
            },
        ] {
            assert_eq!(gate.admit(wrong, None, 0), Err(Denial::WrongTenant));
        }
        assert_eq!(gate.revoke(foreign), Err(Denial::WrongTenant));
        assert_eq!(gate.kill_switch(2), Err(Denial::WrongTenant));
        gate.admit(read, None, 0)
    }

    #[test]
    fn allowlist_rejects_foreign_or_duplicate_installations() {
        for other in [
            Binding {
                tenant_id: 2,
                ..APP
            },
            Binding {
                client: APP.client,
                ..BOT
            },
        ] {
            assert!(matches!(
                CollabBotPolicy::new(
                    1,
                    100,
                    BUDGET,
                    [install(BOT, &[]), install(other, &[ReadMessages])]
                ),
                Err(Denial::InvalidPolicy)
            ));
        }
        assert!(matches!(
            CollabBotPolicy::new(1, 0, BUDGET, []),
            Err(Denial::InvalidPolicy)
        ));
    }

    #[test]
    fn revocation_and_kill_switch_override_prior_approval() -> Result<(), Denial> {
        let mut gate = CollabBotPolicy::new(
            1,
            100,
            BUDGET,
            [
                install(BOT, &[DeleteMessage]),
                install(APP, &[PostLocalMessage]),
            ],
        )?;
        let delete = request(BOT, DeleteMessage);
        let post = request(APP, PostLocalMessage);
        let approval = HumanConfirmation(delete);
        gate.revoke(BOT)?;
        assert_eq!(
            gate.admit(delete, Some(approval), 0),
            Err(Denial::NotInstalled)
        );
        gate.admit(post, None, 0)?;
        gate.kill_switch(1)?;
        assert_eq!(gate.admit(post, None, 0), Err(Denial::NotInstalled));
        assert_eq!(gate.admit(post, None, 100), Err(Denial::NotInstalled));
        Ok(())
    }

    #[test]
    fn destructive_and_external_actions_require_exact_human_confirmation() -> Result<(), Denial> {
        let mut gate = CollabBotPolicy::new(
            1,
            100,
            BUDGET,
            [install(BOT, &[DeleteMessage, ExternalEgress])],
        )?;
        for action in [DeleteMessage, ExternalEgress] {
            let req = request(BOT, action);
            let missing = Request {
                payload_digest: Digest([0; 32]),
                ..req
            };
            assert_eq!(
                gate.admit(missing, Some(HumanConfirmation(missing)), 0),
                Err(Denial::ConfirmationRequired)
            );
            let changed = Request {
                payload_digest: Digest([2; 32]),
                ..req
            };
            for proof in [
                None,
                Some(HumanConfirmation(changed)),
                Some(HumanConfirmation(request(APP, action))),
                Some(HumanConfirmation(request(BOT, ReadMessages))),
            ] {
                assert_eq!(gate.admit(req, proof, 0), Err(Denial::ConfirmationRequired));
            }
            gate.admit(req, Some(HumanConfirmation(req)), 0)?;
        }
        Ok(())
    }

    #[test]
    fn rolling_rate_limits_apply_to_each_installation_and_the_tenant() -> Result<(), Denial> {
        let tenant = Budget { calls: 3, ..BUDGET };
        let mut gate = CollabBotPolicy::new(
            1,
            100,
            tenant,
            [install(BOT, &[ReadMessages]), install(APP, &[ReadMessages])],
        )?;
        let bot = request(BOT, ReadMessages);
        let app = request(APP, ReadMessages);
        gate.admit(bot, None, 0)?;
        gate.admit(bot, None, 50)?;
        assert_eq!(gate.admit(bot, None, 99), Err(Denial::RateLimit));
        gate.admit(app, None, 99)?;
        gate.revoke(BOT)?;
        assert_eq!(gate.admit(app, None, 99), Err(Denial::RateLimit));
        assert_eq!(gate.admit(app, None, 98), Err(Denial::InvalidTime));
        gate.admit(app, None, 100)?;
        assert_eq!(gate.admit(app, None, 150), Err(Denial::RateLimit));
        Ok(())
    }

    #[test]
    fn cost_denials_do_not_spend_calls_or_wrap() -> Result<(), Denial> {
        let tenant = Budget {
            calls: 4,
            cost_micros: 11,
        };
        let mut gate = CollabBotPolicy::new(
            1,
            100,
            tenant,
            [install(BOT, &[ReadMessages]), install(APP, &[ReadMessages])],
        )?;
        let read = request(BOT, ReadMessages);
        gate.admit(read, None, 0)?;
        for cost_micros in [10, u64::MAX] {
            let costly = Request {
                cost_micros,
                ..read
            };
            assert_eq!(gate.admit(costly, None, 1), Err(Denial::CostLimit));
        }
        gate.admit(
            Request {
                cost_micros: 9,
                ..read
            },
            None,
            1,
        )?;
        let other = request(APP, ReadMessages);
        gate.admit(other, None, 1)?;
        assert_eq!(gate.admit(other, None, 1), Err(Denial::CostLimit));
        gate.admit(read, None, 100)
    }
}
