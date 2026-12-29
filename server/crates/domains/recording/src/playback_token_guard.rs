//! Server-side state for one authenticated recording playback token. Keep one
//! grant per token and serialize checks through it. Resolve the token separately,
//! then supply fresh policy for the authenticated request and the server's
//! Unix time in seconds on every delivery. Never trust client-supplied facts.
//! Hold that authorization through use and stop streaming on any denial.
#![forbid(unsafe_code)]

use crate::transcript_retention_plan::Consent;
use crate::watermark_burn_policy::Scope;
use std::fmt;

/// Maximum playback lifetime in seconds. Validation never extends it.
pub const MAX_TTL: i64 = 300;

/// Trusted generations for this tenant, recording and viewer. Advance the
/// corresponding positive BIGINT on each change, including withdrawal followed
/// by renewed consent and revocation followed by a new permission.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PlaybackBinding {
    pub scope: Scope,
    pub watermark_epoch: u64,
    pub revocation_epoch: u64,
    pub consent_epoch: u64,
}

#[derive(Clone, Copy)]
pub struct PlaybackPolicy {
    pub binding: PlaybackBinding,
    /// Requires affirmative current authorization for the exact requested media.
    pub may_play: bool,
    pub consent: Consent,
    /// Inclusive, nondecreasing Unix-second cutoff. None means no prior revocation.
    pub revoked_through_secs: Option<i64>,
}

/// Diagnostic categories carry no token, identity, epoch or time values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantError {
    InvalidPolicy,
    ScopeMismatch,
    Denied,
    InvalidTime,
    Expired,
}

impl PlaybackPolicy {
    pub(super) fn check(&self, issued_at_secs: i64) -> Result<(), GrantError> {
        let binding = self.binding;
        let epochs = [
            binding.watermark_epoch,
            binding.revocation_epoch,
            binding.consent_epoch,
        ];
        if binding.scope.tenant_id <= 0
            || epochs.iter().any(|e| !(1..=i64::MAX as u64).contains(e))
            || self.revoked_through_secs.is_some_and(|cutoff| cutoff < 0)
        {
            return Err(GrantError::InvalidPolicy);
        }
        if !self.may_play
            || self.consent != Consent::Granted
            || self
                .revoked_through_secs
                .is_some_and(|cutoff| issued_at_secs <= cutoff)
        {
            return Err(GrantError::Denied);
        }
        Ok(())
    }
}

pub struct PlaybackGrant {
    binding: PlaybackBinding,
    issued_at_secs: i64,
    expires_at_secs: i64,
    last_checked_secs: i64,
    revoked_through_secs: Option<i64>,
    invalidated: bool,
}

impl fmt::Debug for PlaybackGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PlaybackGrant([redacted])")
    }
}

impl PlaybackGrant {
    /// Require a positive duration and cap it at MAX_TTL at issuance only.
    pub fn issue(
        policy: PlaybackPolicy,
        now_secs: i64,
        requested_ttl_secs: i64,
    ) -> Result<Self, GrantError> {
        if now_secs < 0 || requested_ttl_secs <= 0 {
            return Err(GrantError::InvalidTime);
        }
        policy.check(now_secs)?;
        let expires_at_secs = now_secs
            .checked_add(requested_ttl_secs.min(MAX_TTL))
            .ok_or(GrantError::InvalidTime)?;
        Ok(Self {
            binding: policy.binding,
            issued_at_secs: now_secs,
            expires_at_secs,
            last_checked_secs: now_secs,
            revoked_through_secs: policy.revoked_through_secs,
            invalidated: false,
        })
    }

    /// Exclusive Unix-second deadline for the enclosing token and stream.
    pub fn expires_at_secs(&self) -> i64 {
        self.expires_at_secs
    }

    /// Check the live authenticated scope independently of the token. A wrong
    /// viewer cannot revoke another viewer's grant. Within the same scope, a
    /// policy denial or generation change permanently retires this grant.
    pub fn validate(&mut self, current: PlaybackPolicy, now_secs: i64) -> Result<(), GrantError> {
        if current.binding.scope != self.binding.scope {
            return Err(GrantError::ScopeMismatch);
        }
        let access = current.check(self.issued_at_secs);
        let regressed = now_secs < self.last_checked_secs;
        self.last_checked_secs = self.last_checked_secs.max(now_secs);
        // None sorts before every cutoff, so losing revocation history also fails.
        if access.is_err()
            || current.binding != self.binding
            || current.revoked_through_secs < self.revoked_through_secs
        {
            self.invalidated = true;
        }
        access?;
        if self.invalidated {
            return Err(GrantError::Denied);
        }
        self.revoked_through_secs = current.revoked_through_secs;
        if regressed {
            return Err(GrantError::InvalidTime);
        }
        if now_secs >= self.expires_at_secs {
            return Err(GrantError::Expired);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::{ActorId, RecordingId};

    fn policy() -> PlaybackPolicy {
        PlaybackPolicy {
            binding: PlaybackBinding {
                scope: Scope {
                    tenant_id: 11,
                    recording: RecordingId::new(22).unwrap(),
                    viewer: ActorId::new(33).unwrap(),
                },
                watermark_epoch: 44,
                revocation_epoch: 55,
                consent_epoch: 66,
            },
            may_play: true,
            consent: Consent::Granted,
            revoked_through_secs: None,
        }
    }

    #[test]
    fn rejects_nonpositive_ttls() {
        for ttl in [i64::MIN, -1, 0] {
            assert_eq!(
                PlaybackGrant::issue(policy(), 100, ttl).unwrap_err(),
                GrantError::InvalidTime
            );
        }
    }

    #[test]
    fn clamps_once_and_expires_at_the_exclusive_deadline() {
        for (requested, ttl) in [
            (1, 1),
            (29, 29),
            (MAX_TTL, MAX_TTL),
            (MAX_TTL + 1, MAX_TTL),
            (i64::MAX, MAX_TTL),
        ] {
            let mut grant = PlaybackGrant::issue(policy(), 0, requested).unwrap();
            assert_eq!(grant.expires_at_secs(), ttl);
            assert_eq!(grant.validate(policy(), 0), Ok(()));
            assert_eq!(grant.validate(policy(), ttl - 1), Ok(()));
            assert_eq!(grant.validate(policy(), ttl), Err(GrantError::Expired));
            assert_eq!(grant.validate(policy(), ttl + 1), Err(GrantError::Expired));
        }
    }

    #[test]
    fn refuses_clock_rollback_even_within_the_ttl_or_after_expiry() {
        let mut grant = PlaybackGrant::issue(policy(), 100, 10).unwrap();
        for now in [i64::MIN, -1, 99] {
            assert_eq!(grant.validate(policy(), now), Err(GrantError::InvalidTime));
        }
        assert_eq!(grant.validate(policy(), 105), Ok(()));
        assert_eq!(grant.validate(policy(), 104), Err(GrantError::InvalidTime));
        assert_eq!(grant.validate(policy(), 105), Ok(()));
        assert_eq!(grant.validate(policy(), 110), Err(GrantError::Expired));
        assert_eq!(grant.validate(policy(), 109), Err(GrantError::InvalidTime));
    }

    #[test]
    fn issuance_rejects_negative_time_and_overflow_after_clamping() {
        let mut revoked = policy();
        revoked.revoked_through_secs = Some(0);
        assert_eq!(
            PlaybackGrant::issue(revoked, -1, 10).unwrap_err(),
            GrantError::InvalidTime
        );
        for (now, ttl) in [(i64::MIN, 1), (-1, 10), (i64::MAX, 1), (i64::MAX - 1, 2)] {
            assert_eq!(
                PlaybackGrant::issue(policy(), now, ttl).unwrap_err(),
                GrantError::InvalidTime
            );
        }
        let grant = PlaybackGrant::issue(policy(), i64::MAX - MAX_TTL, i64::MAX).unwrap();
        assert_eq!(grant.expires_at_secs(), i64::MAX);
    }

    #[test]
    fn scope_mismatches_cannot_advance_the_real_viewers_clock() {
        let mut grant = PlaybackGrant::issue(policy(), 100, 10).unwrap();
        let future = grant.expires_at_secs().checked_add(100).unwrap();
        let scope = policy().binding.scope;
        for other in [
            Scope {
                tenant_id: 12,
                ..scope
            },
            Scope {
                recording: RecordingId::new(23).unwrap(),
                ..scope
            },
            Scope {
                viewer: ActorId::new(34).unwrap(),
                ..scope
            },
        ] {
            let mut current = policy();
            current.binding.scope = other;
            assert_eq!(grant.validate(current, -1), Err(GrantError::ScopeMismatch));
            assert_eq!(
                grant.validate(current, future),
                Err(GrantError::ScopeMismatch)
            );
        }
        assert_eq!(grant.validate(policy(), 101), Ok(()));
    }

    #[test]
    fn every_epoch_must_match_even_after_reauthorization_in_the_same_second() {
        let binding = policy().binding;
        for changed in [
            PlaybackBinding {
                watermark_epoch: 45,
                ..binding
            },
            PlaybackBinding {
                revocation_epoch: 56,
                ..binding
            },
            PlaybackBinding {
                consent_epoch: 67,
                ..binding
            },
            PlaybackBinding {
                consent_epoch: 65,
                ..binding
            },
        ] {
            let mut grant = PlaybackGrant::issue(policy(), 100, 10).unwrap();
            let current = PlaybackPolicy {
                binding: changed,
                ..policy()
            };
            assert_eq!(grant.validate(current, 100), Err(GrantError::Denied));
            assert_eq!(grant.validate(policy(), 100), Err(GrantError::Denied));
            assert!(PlaybackGrant::issue(current, 100, 10).is_ok());
        }
    }

    fn assert_refused(current: PlaybackPolicy, error: GrantError) {
        assert_eq!(PlaybackGrant::issue(current, 100, 10).unwrap_err(), error);
        let mut grant = PlaybackGrant::issue(policy(), 100, 10).unwrap();
        assert_eq!(grant.validate(current, 100), Err(error));
        assert_eq!(grant.validate(policy(), 100), Err(GrantError::Denied));
    }

    #[test]
    fn requires_live_permission_and_affirmative_consent() {
        let mut revoked = policy();
        revoked.may_play = false;
        assert_refused(revoked, GrantError::Denied);
        for consent in [Consent::Unknown, Consent::Withdrawn] {
            assert_refused(
                PlaybackPolicy {
                    consent,
                    ..policy()
                },
                GrantError::Denied,
            );
        }
    }

    #[test]
    fn cutoff_includes_the_entire_revocation_second() {
        let mut current = policy();
        current.revoked_through_secs = Some(99);
        let mut grant = PlaybackGrant::issue(current, 100, 10).unwrap();
        assert_eq!(grant.validate(current, 101), Ok(()));
        current.revoked_through_secs = Some(100);
        assert_refused(current, GrantError::Denied);
        assert_eq!(grant.validate(current, 102), Err(GrantError::Denied));
        assert!(PlaybackGrant::issue(current, 101, 10).is_ok());
        current.revoked_through_secs = Some(101);
        assert_refused(current, GrantError::Denied);
        current.revoked_through_secs = Some(-1);
        assert_refused(current, GrantError::InvalidPolicy);
    }

    #[test]
    fn cannot_roll_back_or_forget_an_observed_cutoff() {
        for older in [None, Some(98)] {
            let mut grant = PlaybackGrant::issue(policy(), 100, 10).unwrap();
            let mut current = policy();
            current.revoked_through_secs = Some(99);
            assert_eq!(grant.validate(current, 101), Ok(()));
            current.revoked_through_secs = older;
            assert_eq!(grant.validate(current, 102), Err(GrantError::Denied));
        }
    }

    #[test]
    fn a_regressed_clock_cannot_hide_a_withdrawal() {
        let mut grant = PlaybackGrant::issue(policy(), 100, 10).unwrap();
        let mut current = policy();
        current.binding.consent_epoch = 67;
        assert_eq!(grant.validate(current, 99), Err(GrantError::Denied));
        assert_eq!(grant.validate(policy(), 101), Err(GrantError::Denied));
    }

    #[test]
    fn validates_tenant_and_positive_bigint_epochs_before_granting_access() {
        for tenant in [0, -1] {
            let mut invalid = policy();
            invalid.binding.scope.tenant_id = tenant;
            assert_eq!(
                PlaybackGrant::issue(invalid, 100, 10).unwrap_err(),
                GrantError::InvalidPolicy
            );
        }
        for epoch in [0, i64::MAX as u64 + 1, u64::MAX] {
            let mut current = policy();
            current.binding.watermark_epoch = epoch;
            assert_refused(current, GrantError::InvalidPolicy);
            current = policy();
            current.binding.revocation_epoch = epoch;
            assert_refused(current, GrantError::InvalidPolicy);
            current = policy();
            current.binding.consent_epoch = epoch;
            assert_refused(current, GrantError::InvalidPolicy);
        }
    }

    #[test]
    fn diagnostics_are_constant_and_payload_free() {
        let mut grant = PlaybackGrant::issue(policy(), 123456, 10).unwrap();
        assert_eq!(format!("{grant:?}"), "PlaybackGrant([redacted])");
        assert_eq!(format!("{grant:#?}"), "PlaybackGrant([redacted])");
        let mut current = policy();
        current.binding.watermark_epoch = 987654;
        let err = grant.validate(current, 123456).unwrap_err();
        assert_eq!(format!("{err:?}"), "Denied");
    }
}
