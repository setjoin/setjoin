//! Exchange conditional access (#1552, #1530). Evaluate every operation, wake
//! and heartbeat under the host's identity fence with trusted UTC Unix seconds.
//! The host verifies TLS, credentials and tenant mechanism opt-in first. Derive
//! the client and route from trusted state, never from a user agent string.
//! Reject unknown or ambiguous classifications before constructing a binding.
//! Only `Ok(())` passes this check. Keep denials internal and recheck mailbox
//! and device grants separately. The authority owns durable revocation.

use setjoin_contracts::ids::ActorId;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
pub const MAX_WATERMARK_TTL_SECS: i64 = 300;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Client {
    Outlook2024Ltsc,
    EasMobile,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protocol {
    Autodiscover,
    MapiHttp,
    Ews,
    Nspi,
    Oab,
    Eas,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mechanism {
    OAuth2Bearer,
    BasicOverTls,
    NegotiateNtlm,
}

/// Effective tenant policy for one client. Disabling the legacy block still
/// requires the host's explicit mechanism listing and Basic opt-in.
#[derive(Clone, Copy)]
pub struct AuthProfile {
    pub tenant_id: i64,
    pub client: Client,
    pub block_legacy_auth: bool,
    /// Exclusive age limit for the revocation feeds, in `1..=MAX_WATERMARK_TTL_SECS`.
    pub watermark_ttl_secs: i64,
}

/// Compare the original verified scope with the independently resolved
/// request scope. The opaque server handle identifies the token or session.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub user_id: ActorId,
    pub session_id: [u8; 16],
    pub client: Client,
    pub protocol: Protocol,
    pub mechanism: Mechanism,
}

/// Independent, positive generations. Reserve the exhausted counter value.
#[derive(Clone, Copy)]
pub struct Epochs {
    pub ad: i64,
    pub token: i64,
}

/// Pin these values at authentication, including for non-bearer sessions.
#[derive(Clone, Copy)]
pub struct VerifiedSession {
    pub binding: Binding,
    pub epochs: Epochs,
    pub issued_at: i64,
    pub expires_at: i64,
}

/// Pass `None` to [`evaluate`] on any incomplete, ambiguous or failed live lookup.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub epochs: Epochs,
    pub ad_enabled: bool,
    pub session_revoked: bool,
    /// The authority read must be from the current UTC second.
    pub checked_at: i64,
    /// Minimum of the AD and token feeds' complete-through timestamps.
    /// Both must cover issuance and still be within the profile's TTL.
    pub watermark_at: i64,
    /// Inclusive account cutoff, including password changes. Zero means the
    /// authority confirmed there has been no revocation.
    pub revoked_through: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidProfile,
    BindingMismatch,
    UnsupportedProfile,
    LegacyAuthBlocked,
    InvalidTime,
    Expired,
    Unavailable,
    StaleWatermark,
    AccountDisabled,
    Revoked,
    InvalidEpoch,
    AdEpochMismatch,
    TokenEpochMismatch,
}

impl AuthProfile {
    fn check_binding(&self, binding: Binding) -> Result<(), Denial> {
        if self.tenant_id <= 0 || !(1..=MAX_WATERMARK_TTL_SECS).contains(&self.watermark_ttl_secs) {
            return Err(Denial::InvalidProfile);
        }
        if self.tenant_id != binding.tenant_id
            || self.client != binding.client
            || binding.session_id == [0; 16]
        {
            return Err(Denial::BindingMismatch);
        }

        let supported = match self.client {
            Client::Outlook2024Ltsc => matches!(
                binding.protocol,
                Protocol::Autodiscover
                    | Protocol::MapiHttp
                    | Protocol::Ews
                    | Protocol::Nspi
                    | Protocol::Oab
            ),
            Client::EasMobile => {
                matches!(binding.protocol, Protocol::Autodiscover | Protocol::Eas)
                    && binding.mechanism != Mechanism::NegotiateNtlm
            }
        };
        if !supported {
            return Err(Denial::UnsupportedProfile);
        }
        if self.block_legacy_auth && binding.mechanism != Mechanism::OAuth2Bearer {
            return Err(Denial::LegacyAuthBlocked);
        }
        Ok(())
    }
}

/// One decision for the original session lifetime `[issued_at, expires_at)`.
/// A current lookup cannot make an old revocation watermark fresh.
pub fn evaluate(
    profile: &AuthProfile,
    session: &VerifiedSession,
    live: Option<&Live>,
    now_utc: i64,
) -> Result<(), Denial> {
    profile.check_binding(session.binding)?;
    if !(1..=MAX_UNIX_SECONDS).contains(&now_utc)
        || !(1..=now_utc).contains(&session.issued_at)
        || session.expires_at <= session.issued_at
        || session.expires_at > MAX_UNIX_SECONDS
    {
        return Err(Denial::InvalidTime);
    }
    if now_utc >= session.expires_at {
        return Err(Denial::Expired);
    }

    let live = live.ok_or(Denial::Unavailable)?;
    if live.binding != session.binding {
        return Err(Denial::BindingMismatch);
    }
    if live.checked_at != now_utc {
        return Err(Denial::Unavailable);
    }
    if !live.ad_enabled {
        return Err(Denial::AccountDisabled);
    }
    if !(0..=now_utc).contains(&live.revoked_through) {
        return Err(Denial::InvalidTime);
    }
    if live.session_revoked || live.revoked_through >= session.issued_at {
        return Err(Denial::Revoked);
    }
    if !(session.issued_at..=now_utc).contains(&live.watermark_at)
        || now_utc
            .checked_sub(live.watermark_at)
            .is_none_or(|age| age >= profile.watermark_ttl_secs)
    {
        return Err(Denial::StaleWatermark);
    }

    for epochs in [session.epochs, live.epochs] {
        if !(1..i64::MAX).contains(&epochs.ad) || !(1..i64::MAX).contains(&epochs.token) {
            return Err(Denial::InvalidEpoch);
        }
    }
    // Reject both an advance (revoked) and a rollback (inconsistent authority).
    if session.epochs.ad != live.epochs.ad {
        return Err(Denial::AdEpochMismatch);
    }
    if session.epochs.token != live.epochs.token {
        return Err(Denial::TokenEpochMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::InvalidId;
    use Client::{EasMobile, Outlook2024Ltsc};
    use Mechanism::{BasicOverTls, NegotiateNtlm, OAuth2Bearer};
    use Protocol::{Autodiscover, Eas, Ews, MapiHttp, Nspi, Oab};

    const ISSUED: i64 = 100;
    const NOW: i64 = 120;
    const EXPIRES: i64 = 160;

    #[derive(Clone, Copy)]
    struct Fixture {
        profile: AuthProfile,
        session: VerifiedSession,
        live: Live,
    }

    impl Fixture {
        fn new(
            client: Client,
            protocol: Protocol,
            mechanism: Mechanism,
        ) -> Result<Self, InvalidId> {
            let binding = Binding {
                tenant_id: 1,
                user_id: ActorId::new(7)?,
                session_id: [1; 16],
                client,
                protocol,
                mechanism,
            };
            let epochs = Epochs { ad: 3, token: 7 };
            Ok(Self {
                profile: AuthProfile {
                    tenant_id: 1,
                    client,
                    block_legacy_auth: true,
                    watermark_ttl_secs: 10,
                },
                session: VerifiedSession {
                    binding,
                    epochs,
                    issued_at: ISSUED,
                    expires_at: EXPIRES,
                },
                live: Live {
                    binding,
                    epochs,
                    ad_enabled: true,
                    session_revoked: false,
                    checked_at: NOW,
                    watermark_at: NOW,
                    revoked_through: 0,
                },
            })
        }

        fn check(&self) -> Result<(), Denial> {
            evaluate(&self.profile, &self.session, Some(&self.live), NOW)
        }
    }

    #[test]
    fn modern_auth_is_limited_to_the_client_routes() -> Result<(), InvalidId> {
        for (client, allowed) in [
            (
                Outlook2024Ltsc,
                &[Autodiscover, MapiHttp, Ews, Nspi, Oab][..],
            ),
            (EasMobile, &[Autodiscover, Eas][..]),
        ] {
            for protocol in [Autodiscover, MapiHttp, Ews, Nspi, Oab, Eas] {
                let f = Fixture::new(client, protocol, OAuth2Bearer)?;
                let expected = if allowed.contains(&protocol) {
                    Ok(())
                } else {
                    Err(Denial::UnsupportedProfile)
                };
                assert_eq!(f.check(), expected, "{client:?} {protocol:?}");
            }
        }
        Ok(())
    }

    #[test]
    fn legacy_opt_in_never_bypasses_profile_or_revocation() -> Result<(), InvalidId> {
        for (client, protocol, mechanism) in [
            (Outlook2024Ltsc, Ews, BasicOverTls),
            (Outlook2024Ltsc, MapiHttp, NegotiateNtlm),
            (EasMobile, Eas, BasicOverTls),
        ] {
            let mut f = Fixture::new(client, protocol, mechanism)?;
            assert_eq!(f.check(), Err(Denial::LegacyAuthBlocked));
            f.profile.block_legacy_auth = false;
            assert_eq!(f.check(), Ok(()));
            f.live.epochs.token += 1;
            assert_eq!(f.check(), Err(Denial::TokenEpochMismatch));
        }
        let mut mobile = Fixture::new(EasMobile, Eas, NegotiateNtlm)?;
        mobile.profile.block_legacy_auth = false;
        assert_eq!(mobile.check(), Err(Denial::UnsupportedProfile));
        Ok(())
    }

    #[test]
    fn both_clients_recheck_live_authority_on_each_use() -> Result<(), InvalidId> {
        for (client, protocol) in [(Outlook2024Ltsc, MapiHttp), (EasMobile, Eas)] {
            let f = Fixture::new(client, protocol, OAuth2Bearer)?;
            assert_eq!(f.check(), Ok(()));
            assert_eq!(
                evaluate(&f.profile, &f.session, None, NOW),
                Err(Denial::Unavailable)
            );
            for checked_at in [NOW - 1, NOW + 1] {
                let mut stale = f;
                stale.live.checked_at = checked_at;
                assert_eq!(stale.check(), Err(Denial::Unavailable));
            }
            let mut disabled = f;
            disabled.live.ad_enabled = false;
            assert_eq!(disabled.check(), Err(Denial::AccountDisabled));
            let mut revoked = f;
            revoked.live.session_revoked = true;
            assert_eq!(revoked.check(), Err(Denial::Revoked));
            for delta in [-1, 1] {
                let mut changed = f;
                changed.live.epochs.ad += delta;
                assert_eq!(changed.check(), Err(Denial::AdEpochMismatch));
                let mut changed = f;
                changed.live.epochs.token += delta;
                assert_eq!(changed.check(), Err(Denial::TokenEpochMismatch));
            }
        }
        Ok(())
    }

    #[test]
    fn matching_invalid_epochs_cannot_pass() -> Result<(), InvalidId> {
        let mut f = Fixture::new(EasMobile, Eas, OAuth2Bearer)?;
        for bad in [i64::MIN, -1, 0, i64::MAX] {
            for epochs in [Epochs { ad: bad, token: 1 }, Epochs { ad: 1, token: bad }] {
                f.session.epochs = epochs;
                f.live.epochs = epochs;
                assert_eq!(f.check(), Err(Denial::InvalidEpoch));
            }
        }
        Ok(())
    }

    #[test]
    fn every_binding_field_must_match_the_live_scope() -> Result<(), InvalidId> {
        let mut f = Fixture::new(Outlook2024Ltsc, MapiHttp, OAuth2Bearer)?;
        let b = f.session.binding;
        for binding in [
            Binding { tenant_id: 2, ..b },
            Binding {
                user_id: ActorId::new(8)?,
                ..b
            },
            Binding {
                session_id: [2; 16],
                ..b
            },
            Binding {
                client: EasMobile,
                ..b
            },
            Binding { protocol: Ews, ..b },
            Binding {
                mechanism: BasicOverTls,
                ..b
            },
        ] {
            f.live.binding = binding;
            assert_eq!(f.check(), Err(Denial::BindingMismatch));
        }
        f.session.binding.session_id = [0; 16];
        f.live.binding = f.session.binding;
        assert_eq!(f.check(), Err(Denial::BindingMismatch));
        Ok(())
    }

    #[test]
    fn policy_must_be_valid_and_scoped_to_the_session() -> Result<(), InvalidId> {
        let f = Fixture::new(EasMobile, Autodiscover, OAuth2Bearer)?;
        for ttl in [i64::MIN, 0, MAX_WATERMARK_TTL_SECS + 1, i64::MAX] {
            let mut invalid = f;
            invalid.profile.watermark_ttl_secs = ttl;
            assert_eq!(invalid.check(), Err(Denial::InvalidProfile));
        }
        let mut wrong = f;
        wrong.profile.client = Outlook2024Ltsc;
        assert_eq!(wrong.check(), Err(Denial::BindingMismatch));
        let mut wrong = f;
        wrong.profile.tenant_id = 2;
        assert_eq!(wrong.check(), Err(Denial::BindingMismatch));
        wrong.profile.tenant_id = 0;
        assert_eq!(wrong.check(), Err(Denial::InvalidProfile));
        Ok(())
    }

    #[test]
    fn current_lookup_requires_fresh_complete_revocation_data() -> Result<(), InvalidId> {
        let mut f = Fixture::new(EasMobile, Eas, OAuth2Bearer)?;
        let boundary = NOW - f.profile.watermark_ttl_secs;
        f.live.watermark_at = boundary + 1;
        assert_eq!(f.check(), Ok(()));
        for at in [boundary, boundary - 1, 0, i64::MIN, NOW + 1, i64::MAX] {
            f.live.watermark_at = at;
            assert_eq!(f.check(), Err(Denial::StaleWatermark));
        }
        f.profile.watermark_ttl_secs = MAX_WATERMARK_TTL_SECS;
        f.live.watermark_at = ISSUED - 1;
        assert_eq!(f.check(), Err(Denial::StaleWatermark));
        f.live.watermark_at = ISSUED;
        assert_eq!(f.check(), Ok(()));
        f.profile.watermark_ttl_secs = 1;
        f.live.watermark_at = NOW;
        assert_eq!(f.check(), Ok(()));
        f.live.watermark_at = NOW - 1;
        assert_eq!(f.check(), Err(Denial::StaleWatermark));
        Ok(())
    }

    #[test]
    fn account_revocation_includes_the_issue_second() -> Result<(), InvalidId> {
        let mut f = Fixture::new(Outlook2024Ltsc, Oab, OAuth2Bearer)?;
        f.live.revoked_through = ISSUED - 1;
        assert_eq!(f.check(), Ok(()));
        for at in [ISSUED, ISSUED + 1, NOW] {
            f.live.revoked_through = at;
            assert_eq!(f.check(), Err(Denial::Revoked));
        }
        for at in [-1, NOW + 1, i64::MAX] {
            f.live.revoked_through = at;
            assert_eq!(f.check(), Err(Denial::InvalidTime));
        }
        Ok(())
    }

    #[test]
    fn session_lifetime_is_half_open_and_timestamps_are_bounded() -> Result<(), InvalidId> {
        let f = Fixture::new(Outlook2024Ltsc, Ews, OAuth2Bearer)?;
        let at = |now| {
            let live = Live {
                checked_at: now,
                watermark_at: now,
                ..f.live
            };
            evaluate(&f.profile, &f.session, Some(&live), now)
        };
        for now in [i64::MIN, 0, ISSUED - 1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(at(now), Err(Denial::InvalidTime));
        }
        assert_eq!(at(ISSUED), Ok(()));
        assert_eq!(at(EXPIRES - 1), Ok(()));
        assert_eq!(at(EXPIRES), Err(Denial::Expired));
        for (issued, expires) in [(0, EXPIRES), (ISSUED, ISSUED), (ISSUED, i64::MAX)] {
            let mut invalid = f;
            invalid.session.issued_at = issued;
            invalid.session.expires_at = expires;
            assert_eq!(invalid.check(), Err(Denial::InvalidTime));
        }
        Ok(())
    }

    #[test]
    fn repeated_checks_are_deterministic_even_with_multiple_denials() -> Result<(), InvalidId> {
        let allowed = Fixture::new(EasMobile, Eas, OAuth2Bearer)?;
        let mut denied = allowed;
        denied.live.epochs.ad += 1;
        denied.live.epochs.token += 1;
        for _ in 0..3 {
            assert_eq!(allowed.check(), Ok(()));
            assert_eq!(denied.check(), Err(Denial::AdEpochMismatch));
        }
        Ok(())
    }
}
