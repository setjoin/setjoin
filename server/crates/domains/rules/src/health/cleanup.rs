//! Rule Health (#804) cleanup preflight. Callers supply the live primary
//! mailbox owner and a complete, independently scoped personal rule snapshot.
//! A plan describes user intent only. It neither edits rules nor grants access.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{ActorId, MailboxId};

use super::{check_count, diagnose, Finding, InvalidSnapshot, PersonalRule};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope {
    pub tenant_id: i64,
    pub owner: ActorId,
    pub mailbox: MailboxId,
}

/// Store this key per rule, independent of the finding or the Rule state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dismissal {
    pub scope: Scope,
    pub rule_id: i64,
}

pub struct Snapshot<'a> {
    pub scope: Scope,
    /// Trusted positive revision covering the rule set and its evidence.
    pub revision: i64,
    pub rules: &'a [PersonalRule<'a>],
    /// Active keys reloaded for this owner's current rules.
    pub dismissals: &'a [Dismissal],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Narrow,
    ExcludeProtected,
    Disable,
    Delete,
    Reorder,
    Merge,
    Dismiss,
}

impl Finding {
    fn rule_id(self) -> i64 {
        match self {
            Self::HighRegret { rule_id }
            | Self::Dead { rule_id }
            | Self::Shadowed { rule_id, .. } => rule_id,
        }
    }

    fn actions(self) -> [Action; 3] {
        match self {
            Self::HighRegret { .. } => [Action::Narrow, Action::ExcludeProtected, Action::Dismiss],
            Self::Dead { .. } => [Action::Disable, Action::Delete, Action::Dismiss],
            Self::Shadowed { .. } => [Action::Reorder, Action::Merge, Action::Dismiss],
        }
    }
}

/// The shadowing rule ID is part of the offer, including for a merge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Offer {
    pub scope: Scope,
    pub revision: i64,
    pub finding: Finding,
    pub action: Action,
}

// Delivery breaks priority ties by ID. Only a strictly higher priority qualifies
// for cleanup. The engine returns the first covering stop in delivery order, so
// a tie cannot hide a qualifying earlier stop.
fn eligible(finding: Finding, rules: &[PersonalRule<'_>]) -> bool {
    let Finding::Shadowed { rule_id, by } = finding else {
        return true;
    };
    let priority = |id| rules.iter().find(|r| r.id == id).map(|r| r.priority);
    priority(by)
        .zip(priority(rule_id))
        .is_some_and(|(stop, target)| stop < target)
}

/// Rebuild on confirmation from current evidence. Unlike the diagnostic
/// projection, a mixed snapshot cannot yield even a partial set of offers.
pub fn offers(scope: Scope, snapshot: &Snapshot<'_>) -> Result<Vec<Offer>, InvalidSnapshot> {
    if scope.tenant_id <= 0 || snapshot.scope != scope || snapshot.revision <= 0 {
        return Err(InvalidSnapshot);
    }
    check_count(snapshot.rules.len())?;
    check_count(snapshot.dismissals.len())?;
    if snapshot.rules.iter().any(|r| r.mailbox != scope.mailbox) {
        return Err(InvalidSnapshot);
    }

    // PersonalRule borrows its program. Only the local dismissal flags change.
    let mut rows = snapshot.rules.to_vec();
    for key in snapshot.dismissals {
        if key.scope != scope {
            return Err(InvalidSnapshot);
        }
        let row = rows
            .iter_mut()
            .find(|r| r.id == key.rule_id)
            .ok_or(InvalidSnapshot)?;
        if row.dismissed {
            return Err(InvalidSnapshot);
        }
        row.dismissed = true;
    }

    // At most two findings per rule (regret and dead are mutually exclusive).
    let mut result = Vec::new();
    for finding in diagnose(scope.mailbox, &rows)? {
        if !eligible(finding, &rows) {
            continue;
        }
        for action in finding.actions() {
            result.push(Offer {
                scope,
                revision: snapshot.revision,
                finding,
                action,
            });
        }
    }
    Ok(result)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plan {
    Dismiss(Dismissal),
    Change(Offer),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    Unconfirmed,
    InvalidSnapshot,
    Unavailable,
}

/// Supply an independent explicit user confirmation of the displayed offer.
/// An edit still needs the concrete change reviewed before any future write.
pub fn plan(
    scope: Scope,
    current: &Snapshot<'_>,
    requested: Offer,
    confirmed: Option<Offer>,
) -> Result<Plan, Rejection> {
    if confirmed != Some(requested) {
        return Err(Rejection::Unconfirmed);
    }
    let available = offers(scope, current).map_err(|_| Rejection::InvalidSnapshot)?;
    if !available.contains(&requested) {
        return Err(Rejection::Unavailable);
    }
    Ok(if requested.action == Action::Dismiss {
        Plan::Dismiss(Dismissal {
            scope,
            rule_id: requested.finding.rule_id(),
        })
    } else {
        Plan::Change(requested)
    })
}
