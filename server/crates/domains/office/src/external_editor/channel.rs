//! P05 existing-provider admission and exit for one pinned editing base.
//! The host resolves all facts independently of the callback. No I/O or grants.
#![forbid(unsafe_code)]

use super::{
    valid_generation, valid_provider, Access, Action, Binding, Disposition, Environment,
    Observation, Refusal,
};
use setjoin_contracts::ids::{Digest, Generation, MailboxId};
use std::time::SystemTime;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Revision<'a> {
    pub tenant_id: i64,
    pub provider: &'a str,
    pub generation: Generation,
    pub config_sha256: Digest,
}

/// Independently resolved passed qualification. Supply None on loss or revocation.
/// An isolated QualificationReceipt cannot be supplied here.
#[derive(Clone, Copy)]
pub struct Qualification<'a> {
    pub environment: Environment,
    pub id: [u8; 16],
    pub revision: Revision<'a>,
    pub issued_at: SystemTime,
    pub expires_at: SystemTime,
}

/// Latest observation only. Never fall back to an older healthy sample.
#[derive(Clone, Copy)]
pub struct Health<'a> {
    pub revision: Revision<'a>,
    pub observed_at: SystemTime,
    pub expires_at: SystemTime,
    pub healthy_and_available: bool,
}

#[derive(Clone, Copy)]
pub struct Channel<'a> {
    pub revision: Revision<'a>,
    pub admin_enabled: bool,
    pub draining: bool,
    pub active_qualification_id: Option<[u8; 16]>,
    pub qualification: Option<Qualification<'a>>,
    pub health: Option<Health<'a>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Blocker {
    InvalidRevision,
    InvalidEvidence,
    Disabled,
    Draining,
    Unqualified,
    Unhealthy,
}

impl Channel<'_> {
    /// Assess only the provider gate. The host must also check route,
    /// entitlement, file policy and live user authority.
    pub fn admission(&self, now: SystemTime) -> Result<(), Blocker> {
        self.check(now).map(|_| ())
    }

    fn check(&self, now: SystemTime) -> Result<[u8; 16], Blocker> {
        let active = self.revision;
        if active.tenant_id <= 0
            || !valid_provider(active.provider)
            || !valid_generation(active.generation)
            || active.config_sha256 == Digest([0; 32])
        {
            return Err(Blocker::InvalidRevision);
        }
        // office_provider_activate advances the generation once. Health
        // belongs to the resulting revision, qualification to its predecessor.
        if let Some(q) = self.qualification {
            let Generation(current) = active.generation;
            let previous = Revision {
                generation: Generation(current.checked_sub(1).ok_or(Blocker::InvalidRevision)?),
                ..active
            };
            if q.environment != Environment::Production
                || q.id == [0; 16]
                || Some(q.id) != self.active_qualification_id
                || q.revision != previous
                || !valid_generation(q.revision.generation)
                || q.issued_at >= q.expires_at
                || q.issued_at > now
            {
                return Err(Blocker::InvalidEvidence);
            }
        }
        if self.health.is_some_and(|h| {
            h.revision != active
                || h.observed_at >= h.expires_at
                || h.observed_at > now
                || self
                    .qualification
                    .is_some_and(|q| h.observed_at < q.issued_at)
        }) {
            return Err(Blocker::InvalidEvidence);
        }
        if !self.admin_enabled {
            return Err(Blocker::Disabled);
        }
        if self.draining {
            return Err(Blocker::Draining);
        }
        let qualification = self
            .qualification
            .filter(|q| now < q.expires_at)
            .ok_or(Blocker::Unqualified)?;
        if self
            .health
            .is_none_or(|h| !h.healthy_and_available || now >= h.expires_at)
        {
            return Err(Blocker::Unhealthy);
        }
        Ok(qualification.id)
    }
}

/// Trusted launch identity, independent of URL or callback fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope {
    pub tenant_id: i64,
    pub account: MailboxId,
    pub launch_id: [u8; 16],
    pub fence: Generation,
}

/// Resolve anew at the time of each decision. Use Revoked for unknown
/// authority and the earlier of the launch and session lease deadlines.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub now: SystemTime,
    pub scope: Scope,
    pub binding: Binding<'a>,
    pub expires_at: SystemTime,
    pub access: Access,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Provider(Blocker),
    AccessDenied,
    Callback(Refusal),
}

/// One open, at most one proposed save and a close against the same base.
/// A decision never confirms a durable save or advances the base.
pub struct Session<'a> {
    revision: Revision<'a>,
    qualification_id: [u8; 16],
    scope: Scope,
    pin: Binding<'a>,
    expires_at: SystemTime,
    checked_at: SystemTime,
    disposition: Disposition,
    expected_size: u64,
    save_proposed: bool,
}

impl<'a> Session<'a> {
    pub fn open(
        channel: &Channel<'a>,
        live: Live<'a>,
        observation: &Observation<'_>,
    ) -> Result<Self, Denial> {
        let qualification_id = channel.check(live.now).map_err(Denial::Provider)?;
        if live.access != Access::Write
            || live.now >= live.expires_at
            || live.scope.tenant_id != channel.revision.tenant_id
            || live.scope.launch_id == [0; 16]
            || !valid_generation(live.scope.fence)
            || live.binding.provider != channel.revision.provider
            || live.binding.generation != channel.revision.generation
        {
            return Err(Denial::AccessDenied);
        }
        if observation.at != live.now || observation.callback.action != Action::Open {
            return Err(Denial::Callback(Refusal::CallbackOrder));
        }
        live.binding
            .verify_callback(observation)
            .map_err(Denial::Callback)?;
        Ok(Self {
            revision: channel.revision,
            qualification_id,
            scope: live.scope,
            pin: live.binding,
            expires_at: live.expires_at.min(live.binding.lock_expires_at),
            checked_at: live.now,
            disposition: Disposition::Continue,
            expected_size: observation.measured_size,
            save_proposed: false,
        })
    }

    /// Recheck on expiry or a policy change, even without a callback.
    /// Recovery permits a new launch but cannot undo an exit or downgrade.
    pub fn review(&mut self, channel: &Channel<'_>, live: Live<'_>) -> Disposition {
        self.expires_at = self.expires_at.min(live.expires_at);
        if live.scope != self.scope
            || channel.revision != self.revision
            || channel
                .active_qualification_id
                .is_some_and(|id| id != self.qualification_id)
            || live.binding != self.pin
            || live.now < self.checked_at
            || live.now >= self.expires_at
        {
            self.disposition = Disposition::Evict;
        } else {
            let next = match channel.admission(live.now) {
                Err(Blocker::InvalidRevision | Blocker::InvalidEvidence) => Disposition::Evict,
                gate => Disposition::decide(gate.is_ok(), live.access),
            };
            self.disposition = match (self.disposition, next) {
                (Disposition::Evict, _) | (_, Disposition::Evict) => Disposition::Evict,
                (Disposition::ForceReadOnly, _) => Disposition::ForceReadOnly,
                (prior, Disposition::Continue) => prior,
                (_, exit) => exit,
            };
        }
        self.checked_at = live.now;
        self.disposition
    }

    /// Verify a proposed save or close. A draining writer may only flush
    /// the original file. Recheck authority atomically before any real write.
    pub fn verify_callback(
        &mut self,
        channel: &Channel<'_>,
        live: Live<'_>,
        observation: &Observation<'_>,
    ) -> Result<Disposition, Denial> {
        let disposition = self.review(channel, live);
        if disposition == Disposition::Evict {
            return Err(Denial::AccessDenied);
        }
        let action = observation.callback.action;
        if observation.at != live.now
            || action == Action::Open
            || (self.save_proposed && action != Action::Close)
        {
            return Err(Denial::Callback(Refusal::CallbackOrder));
        }
        if (disposition == Disposition::ForceReadOnly && action != Action::Close)
            || (disposition == Disposition::FlushAndClose && action == Action::SaveAs)
        {
            return Err(Denial::AccessDenied);
        }
        self.pin
            .verify_callback(observation)
            .map_err(Denial::Callback)?;
        if action == Action::Close {
            if self.expected_size != observation.measured_size {
                return Err(Denial::Callback(Refusal::SizeMismatch));
            }
            self.disposition = Disposition::Evict;
        } else {
            self.expected_size = observation.measured_size;
            self.save_proposed = true;
        }
        Ok(self.disposition)
    }
}
