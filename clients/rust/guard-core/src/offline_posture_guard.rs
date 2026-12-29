//! Client mirror of the Stage B offline posture guard (#1552, #1055).
//!
//! Keep one guard per authenticated session across retries and refreshes. Serialize
//! checks at every use, wake and heartbeat with trusted, nondecreasing Unix seconds.
//! Even offline work requires same-second live authority. Only `evaluate` returning
//! `Ok(())` admits the current operation.
//!
//! The native host authenticates the caller, resolves each binding independently,
//! verifies attestations and owns durable revocation. Never use renderer claims.
//! Require fresh sign-in with a new session ID after revocation or loss of state.
#![forbid(unsafe_code)]

use std::fmt;

pub const MAX_ATTESTATION_TTL_SECS: i64 = 86_400;
pub const MAX_OFFLINE_GRACE_SECS: i64 = 86_400;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Numeric major, minor, patch and build. Zero-pad omitted trailing components.
pub type OsVersion = [u32; 4];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Platform {
    Web,
    Windows,
    Mac,
    Mobile,
    VirtualDesktop,
    IsolatedNetwork,
    Unknown,
}

/// The session ID is a stable server handle for the verified credential.
/// Profile generation covers the effective platform policy for this enrollment.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub owner: i64,
    pub user_generation: u64,
    pub device_id: i64,
    pub enrollment_id: i64,
    pub enrollment_generation: u64,
    pub profile_id: i64,
    pub profile_generation: u64,
    pub platform: Platform,
    pub session_id: [u8; 16],
}

impl fmt::Debug for Binding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Binding([redacted])")
    }
}

/// Single-use facts from the authenticated credential presented for this operation.
/// Resolve these independently of the guard's pinned enrollment.
pub struct Actor {
    pub tenant_id: Option<i64>,
    pub owner: i64,
    pub generation: u64,
    pub session_id: [u8; 16],
    /// True only for the direct owner. Guests, impersonators and agents must be denied.
    pub direct: bool,
}

impl fmt::Debug for Actor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Actor([redacted])")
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

impl fmt::Debug for OfflinePostureGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OfflinePostureGuard([redacted])")
    }
}

impl OfflinePostureGuard {
    /// Pin the original session lifetime across refreshes and retries.
    pub fn new(binding: Binding, issued_at: i64, expires_at: i64) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.owner <= 0
            || binding.device_id <= 0
            || binding.enrollment_id <= 0
            || binding.profile_id <= 0
            || binding.user_generation == 0
            || binding.enrollment_generation == 0
            || binding.profile_generation == 0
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

    fn check_live(&mut self, live: Option<Live>, now: i64) -> Result<(), Denial> {
        let live = live.ok_or(Denial::Unavailable)?;
        self.observe(live)?;
        if live.checked_at != now
            || live.revocation_watermark < 0
            || live.password_changed_at.is_some_and(|at| at < 0)
        {
            return Err(Denial::Unavailable);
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
        // A live revocation is terminal. Other lookup failures must still let
        // independently verified posture end grace or revoke the session.
        let authority = self.check_live(live, now);
        if self.revoked {
            return Err(Denial::Revoked);
        }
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
        // Retain the high-water mark even if expiry or missing evidence denies this check.
        self.last_now = now;
        if now >= self.expires_at {
            return Err(Denial::InvalidSession);
        }
        let policy = policy
            .ok_or(Denial::InvalidPolicy)
            .and_then(|p| self.tighten(p));
        let proof = attestation.ok_or(Denial::InvalidAttestation)?;
        if proof.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        // Same-second evidence is current under every valid TTL. Even without
        // policy it can end grace or revoke, but it can never admit.
        let ttl = policy.as_ref().map_or(1, |p| p.attestation_ttl_secs);
        if !(self.issued_at..=now).contains(&proof.attested_at) || now - proof.attested_at >= ttl {
            return Err(Denial::InvalidAttestation);
        }
        // Only a current, session-bound proof can permanently revoke this session.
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
        let policy = policy?;
        if self
            .failed_posture_at
            .is_some_and(|at| proof.attested_at <= at)
        {
            return Err(Denial::InvalidAttestation);
        }
        authority?;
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
