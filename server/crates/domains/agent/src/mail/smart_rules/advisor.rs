//! Human-only projection over the existing #770 evidence classifier.
use super::{Denial, Human};
use crate::oauth::ALL_SUPPORTED_SCOPES;
use crate::recommendations::{observe, Grant, GrantKey, History, Signals};
use setjoin_authz::policy_gate::ProtocolSurface;
use setjoin_contracts::ids::Generation;
use std::time::SystemTime;

/// Server-verified subject and grant revision. For an administrator the caller
/// must also verify target reach, sensitive-read permission and audit policy.
#[derive(Clone, Copy)]
pub struct Access<'a> {
    pub viewer: Human,
    pub target: GrantKey<'a>,
    pub revision: Generation,
    pub admin_review_allowed: bool,
}

pub struct Advice<'a> {
    access: Access<'a>,
    as_of: SystemTime,
    unused: Vec<&'static str>,
    repeated: Vec<Signals>,
    keep: Vec<&'static str>,
}

/// Distinct events only. Denials and rejections are independent review
/// signals, including for formerly granted scopes. Neither confers access.
pub fn advise<'a>(
    access: Access<'a>,
    now: SystemTime,
    grant: Grant<'_>,
    history: History<'_>,
) -> Result<Advice<'a>, Denial> {
    let viewer = access.viewer;
    if viewer.surface != ProtocolSurface::Http
        || !viewer.interactive
        || viewer.domain_id != grant.key.domain_id
        || (viewer.actor != grant.key.owner && !access.admin_review_allowed)
        || access.revision == Generation(0)
        || !super::canonical_uuid(access.target.grant_id)
        || access.target != grant.key
    {
        return Err(Denial::Forbidden);
    }
    let observed = observe(now, grant, history).ok_or(Denial::InvalidSnapshot)?;
    // observe bounds and validates every stored scope and emits at most one
    // entry per supported scope. Preserve catalog order across retries.
    let repeated = observed
        .signals
        .into_iter()
        .filter(|s| s.denials >= 2 || s.rejections >= 2)
        .collect();
    let keep = ALL_SUPPORTED_SCOPES
        .iter()
        .copied()
        .filter(|s| grant.stored_scopes.contains(s) && !observed.unused.contains(s))
        .collect();
    Ok(Advice {
        access,
        as_of: now,
        unused: observed.unused,
        repeated,
        keep,
    })
}

/// Caller supplies a fresh, dedicated grant-narrowing step-up for this
/// viewer, grant and revision. The eventual reducer must consume it atomically.
pub struct StepUp<'a> {
    pub access: Access<'a>,
    pub narrowing_authorized: bool,
}

impl Advice<'_> {
    pub fn unused(&self) -> &[&'static str] {
        &self.unused
    }

    pub fn repeated(&self) -> &[Signals] {
        &self.repeated
    }

    /// Recompute from live evidence before returning a strict, nonempty
    /// subset. Never accept a caller-supplied list of replacement scopes.
    pub fn plan_narrowing(
        &self,
        step_up: StepUp<'_>,
        now: SystemTime,
        grant: Grant<'_>,
        history: History<'_>,
    ) -> Result<Vec<&'static str>, Denial> {
        let current = step_up.access;
        if !step_up.narrowing_authorized
            || now < self.as_of
            || current.viewer.actor != self.access.viewer.actor
            || current.target != self.access.target
            || current.revision != self.access.revision
            || self.unused.is_empty()
            || self.keep.is_empty()
        {
            return Err(Denial::Forbidden);
        }
        let fresh = advise(current, now, grant, history)?;
        if fresh.unused != self.unused
            || fresh.keep != self.keep
            || fresh.keep.len() >= grant.stored_scopes.len()
        {
            return Err(Denial::InvalidSnapshot);
        }
        Ok(fresh.keep)
    }
}
