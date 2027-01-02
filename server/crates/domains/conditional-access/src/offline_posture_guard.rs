//! J05 / EX13-04 Stage B (#1055, #1552). This gate covers one operation.
//! Serialize checks per verified session. After state loss require fresh sign-in.
//! The host still owns Exchange transport and mechanism checks, durable
//! revocation, enrollment lookup and attestation verification. Resolve each
//! binding independently from trusted records, never from request fields.
//!
//! Offline refers to the workload. Even offline use requires live authority.
//! Recheck with trusted Unix seconds at every use, wake and heartbeat.
#![forbid(unsafe_code)]

pub use crate::device_trust_floor_guard::{OsVersion, MAX_ATTESTATION_TTL_SECS};
pub use crate::mam_policy_floor_guard::MAX_OFFLINE_GRACE_SECS;
pub use crate::platform_comparison::Platform;
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
use std::fmt;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// The session ID is a stable server handle for the verified credential.
/// Profile generation covers the effective platform policy for this enrollment.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub owner: ActorId,
    pub user_generation: Generation,
    pub device_id: i64,
    pub enrollment_id: i64,
    pub enrollment_generation: Generation,
    pub profile_id: i64,
    pub profile_generation: Generation,
    pub platform: Platform,
    pub session_id: [u8; 16],
}

impl fmt::Debug for Binding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Binding([redacted])")
    }
}

/// Single-use projection of the sealed principal for the checked session.
pub struct Actor {
    tenant_id: Option<i64>,
    owner: ActorId,
    generation: Generation,
    session_id: [u8; 16],
    direct: bool,
}

impl Actor {
    /// Resolve the session handle from the credential that minted this principal.
    pub fn from_principal(user: &UserPrincipal, session_id: [u8; 16]) -> Self {
        Self {
            tenant_id: user.domain_id(),
            owner: user.user(),
            generation: user.generation(),
            session_id,
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

/// Effective policy for exactly one platform. Zero grace disables offline use.
#[derive(Clone, Copy)]
pub struct Policy {
    pub binding: Binding,
    pub min_os_version: OsVersion,
    pub attestation_ttl_secs: i64,
    pub offline_grace_secs: i64,
}

/// Supply only verified, complete claims for the enrolled platform.
#[derive(Clone, Copy)]
pub struct Attestation {
    pub binding: Binding,
    pub attested_at: i64,
    pub os_version: OsVersion,
    pub encrypted: bool,
    pub screen_lock_enabled: bool,
    pub compromised: bool,
}

/// Fresh authority read. Zero watermark and absent password change mean
/// confirmed absence. Pass no live record if a required lookup fails.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub checked_at: i64,
    pub account_enabled: bool,
    pub enrollment_active: bool,
    pub profile_enabled: bool,
    pub session_revoked: bool,
    pub revocation_watermark: i64,
    pub password_changed_at: Option<i64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access {
    /// Only after fresh online authentication for this session. The host
    /// selects this mode independently of the client's requested operation.
    Online,
    Offline,
}

/// Internal reasons only. Return a uniform refusal externally.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Forbidden,
    InvalidSession,
    Revoked,
    InvalidClock,
    Unavailable,
    InvalidPolicy,
    InvalidAttestation,
    Noncompliant,
    OfflineExpired,
}

pub struct OfflinePostureGuard {
    binding: Binding,
    issued_at: i64,
    expires_at: i64,
    last_now: i64,
    last_online_at: Option<i64>,
    failed_posture_at: Option<i64>,
    revoked: bool,
    floor: Option<Policy>,
}

impl OfflinePostureGuard {
    /// Pin the original session lifetime across refreshes and retries.
    pub fn new(binding: Binding, issued_at: i64, expires_at: i64) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.device_id <= 0
            || binding.enrollment_id <= 0
            || binding.profile_id <= 0
            || binding.user_generation == Generation(0)
            || binding.enrollment_generation == Generation(0)
            || binding.profile_generation == Generation(0)
            || binding.session_id == [0; 16]
            || binding.platform == Platform::Unknown
        {
            return Err(Denial::BindingMismatch);
        }
        if issued_at <= 0 || issued_at >= expires_at || expires_at > MAX_UNIX_SECONDS {
            return Err(Denial::InvalidSession);
        }
        Ok(Self {
            binding,
            issued_at,
            expires_at,
            last_now: issued_at,
            last_online_at: None,
            failed_posture_at: None,
            revoked: false,
            floor: None,
        })
    }

    /// Observe terminal stops before checking time, policy or posture. A
    /// later clear cannot revive the same session. This alone never admits.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        if self.revoked
            || live.session_revoked
            || !live.account_enabled
            || !live.enrollment_active
            || !live.profile_enabled
            || live.revocation_watermark >= self.issued_at
            || live
                .password_changed_at
                .is_some_and(|at| at >= self.issued_at)
        {
            self.revoked = true;
            return Err(Denial::Revoked);
        }
        Ok(())
    }

    fn tighten(&mut self, mut policy: Policy) -> Result<Policy, Denial> {
        if policy.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        if policy.min_os_version[0] == 0
            || !(1..=MAX_ATTESTATION_TTL_SECS).contains(&policy.attestation_ttl_secs)
            || !(0..=MAX_OFFLINE_GRACE_SECS).contains(&policy.offline_grace_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        if let Some(old) = self.floor {
            policy.min_os_version = policy.min_os_version.max(old.min_os_version);
            policy.attestation_ttl_secs = policy.attestation_ttl_secs.min(old.attestation_ttl_secs);
            policy.offline_grace_secs = policy.offline_grace_secs.min(old.offline_grace_secs);
        }
        self.floor = Some(policy);
        Ok(policy)
    }

    fn check_posture(&mut self, proof: Attestation) -> Result<(), Denial> {
        if proof.compromised {
            self.revoked = true;
            return Err(Denial::Revoked);
        }
        if self
            .floor
            .is_some_and(|p| proof.os_version < p.min_os_version)
            || !proof.encrypted
            || !proof.screen_lock_enabled
        {
            self.failed_posture_at = self.failed_posture_at.max(Some(proof.attested_at));
            self.last_online_at = None;
            return Err(Denial::Noncompliant);
        }
        Ok(())
    }

    /// Only Ok admits. Missing authority, policy or evidence never starts grace.
    pub fn evaluate(
        &mut self,
        actor: Actor,
        live: Option<Live>,
        policy: Option<Policy>,
        attestation: Option<Attestation>,
        access: Access,
        now: i64,
    ) -> Result<(), Denial> {
        if self.revoked {
            return Err(Denial::Revoked);
        }
        let authority = match live {
            Some(record) if record.binding != self.binding => Err(Denial::BindingMismatch),
            Some(record) => {
                self.observe(record)?;
                Ok(record)
            }
            None => Err(Denial::Unavailable),
        };
        if !actor.direct
            || actor.tenant_id != Some(self.binding.tenant_id)
            || actor.owner != self.binding.owner
            || actor.generation != self.binding.user_generation
            || actor.session_id != self.binding.session_id
        {
            return Err(Denial::Forbidden);
        }
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        self.last_now = now;
        if now >= self.expires_at {
            return Err(Denial::InvalidSession);
        }
        let policy = match policy
            .ok_or(Denial::InvalidPolicy)
            .and_then(|p| self.tighten(p))
        {
            Ok(policy) => policy,
            Err(reason) => {
                // A matching proof from this second is fresh under every valid TTL.
                if let Some(proof) =
                    attestation.filter(|p| p.binding == self.binding && p.attested_at == now)
                {
                    self.check_posture(proof)?;
                }
                return Err(reason);
            }
        };
        let proof = attestation.ok_or(Denial::InvalidAttestation)?;
        if proof.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        if !(self.issued_at..=now).contains(&proof.attested_at)
            || now - proof.attested_at >= policy.attestation_ttl_secs
        {
            return Err(Denial::InvalidAttestation);
        }
        self.check_posture(proof)?;
        // An authority outage cannot erase a verified posture failure or renew grace.
        let live = authority?;
        if live.checked_at != now
            || live.revocation_watermark < 0
            || live.password_changed_at.is_some_and(|at| at < 0)
        {
            return Err(Denial::Unavailable);
        }
        if self
            .failed_posture_at
            .is_some_and(|at| proof.attested_at <= at)
        {
            return Err(Denial::InvalidAttestation);
        }
        match access {
            Access::Online => self.last_online_at = Some(now),
            Access::Offline => {
                let anchor = self.last_online_at.ok_or(Denial::OfflineExpired)?;
                if now - anchor >= policy.offline_grace_secs {
                    return Err(Denial::OfflineExpired);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
