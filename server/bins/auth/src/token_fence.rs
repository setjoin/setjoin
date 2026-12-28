//! Stage B in-memory checks. Serialize each fence with revocation and each account's
//! budget with attempt admission. Restore authoritative state after loss or deny use.
//! Signature, expiry, factor verification and durable accounting remain with the host.
#![forbid(unsafe_code)]

use sha2::{digest::CtOutput, Digest, Sha256};
use std::fmt;

/// Internal outcomes. Expose a uniform refusal to the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    MissingScope,
    WrongBinding,
    StaleGeneration,
    StaleEpoch,
    Revoked,
    InvalidToken,
    InvalidBudget,
    Exhausted,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    tenant_id: i64,
    owner_id: i64,
    generation: u64,
}

impl Scope {
    pub fn new(tenant_id: i64, owner_id: i64, generation: u64) -> Result<Self, Denial> {
        if tenant_id <= 0 || owner_id <= 0 || generation == 0 {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            owner_id,
            generation,
        })
    }

    fn require_owner(self, live: Self) -> Result<(), Denial> {
        if self.tenant_id != live.tenant_id || self.owner_id != live.owner_id {
            return Err(Denial::WrongBinding);
        }
        Ok(())
    }
}

impl fmt::Debug for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Scope([redacted])")
    }
}

/// Server-assigned row identities and their exact versions at issuance or live lookup.
#[derive(Clone, Copy)]
pub struct TokenStamp {
    pub scope: Scope,
    pub session_id: i64,
    pub token_id: i64,
    pub session_epoch: u64,
    pub token_epoch: u64,
}

impl fmt::Debug for TokenStamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenStamp([redacted])")
    }
}

/// Resolve independently of request fields. Supply the effective grants for this token.
pub struct LiveToken<'a> {
    pub stamp: TokenStamp,
    pub revoked: bool,
    pub scopes: &'a [&'a str],
}

impl fmt::Debug for LiveToken<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LiveToken([redacted])")
    }
}

// CtOutput's PartialEq delegates to ConstantTimeEq over the full SHA-256 output.
fn constant_time_digest_eq(left: &[u8; 32], right: &[u8; 32]) -> bool {
    CtOutput::<Sha256>::new((*left).into()) == CtOutput::new((*right).into())
}

/// One fence per immutable issuance record. Never seed it from the presented credential.
pub struct TokenFence {
    issued: TokenStamp,
    digest: [u8; 32],
    revoked: bool,
}

impl fmt::Debug for TokenFence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenFence([redacted])")
    }
}

impl TokenFence {
    pub fn new(issued: TokenStamp, token_sha256: [u8; 32]) -> Result<Self, Denial> {
        if issued.session_id <= 0
            || issued.token_id <= 0
            || issued.session_epoch == 0
            || issued.token_epoch == 0
        {
            return Err(Denial::InvalidBinding);
        }
        if constant_time_digest_eq(&token_sha256, &[0; 32])
            || constant_time_digest_eq(&token_sha256, &Sha256::digest([]).into())
        {
            return Err(Denial::InvalidToken);
        }
        Ok(Self {
            issued,
            digest: token_sha256,
            revoked: false,
        })
    }

    /// Hash the entire presented credential server-side. The route supplies one required
    /// scope. Retain terminal observations even when this request fails another check.
    pub fn check(
        &mut self,
        live: Option<LiveToken<'_>>,
        presented_sha256: &[u8; 32],
        required_scope: Option<&str>,
    ) -> Result<(), Denial> {
        if self.revoked {
            return Err(Denial::Revoked);
        }
        let live = live.ok_or(Denial::MissingScope)?;
        let current = live.stamp;
        let issued = self.issued;
        issued.scope.require_owner(current.scope)?;
        if current.session_id != issued.session_id || current.token_id != issued.token_id {
            return Err(Denial::WrongBinding);
        }

        // An advance retires this issuance permanently. A revocation for an older
        // generation or version cannot retire a newer credential.
        if current.scope.generation != issued.scope.generation {
            self.revoked = current.scope.generation > issued.scope.generation;
            return Err(Denial::StaleGeneration);
        }
        if current.session_epoch != issued.session_epoch
            || current.token_epoch != issued.token_epoch
        {
            self.revoked = current.session_epoch > issued.session_epoch
                || current.token_epoch > issued.token_epoch;
            return Err(Denial::StaleEpoch);
        }
        if live.revoked {
            self.revoked = true;
            return Err(Denial::Revoked);
        }
        let required = required_scope.ok_or(Denial::MissingScope)?;
        if required.is_empty()
            || !required.bytes().all(|byte| byte.is_ascii_graphic())
            || !live.scopes.contains(&required)
        {
            return Err(Denial::MissingScope);
        }
        if !constant_time_digest_eq(&self.digest, presented_sha256) {
            return Err(Denial::InvalidToken);
        }
        Ok(())
    }
}

/// Selected by the server's verification path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Attempt {
    Login,
    Mfa,
}

/// One account generation shares these counters across all sessions and devices for
/// the authority's retry window. Limits include the first attempt. Only the authority
/// may start a fresh window. Token rotation and success never refill either counter.
pub struct RetryBudget {
    scope: Scope,
    login_left: u8,
    mfa_left: u8,
}

impl fmt::Debug for RetryBudget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RetryBudget([redacted])")
    }
}

impl RetryBudget {
    pub fn new(scope: Scope, login_limit: u8, mfa_limit: u8) -> Result<Self, Denial> {
        if login_limit == 0 || mfa_limit == 0 {
            return Err(Denial::InvalidBudget);
        }
        Ok(Self {
            scope,
            login_left: login_limit,
            mfa_left: mfa_limit,
        })
    }

    /// Charge before evaluating a proof, including on verifier error or cancellation.
    /// A successful charge only permits one verification. Supply fresh account authority.
    pub fn charge(&mut self, live: Option<Scope>, attempt: Attempt) -> Result<(), Denial> {
        let live = live.ok_or(Denial::MissingScope)?;
        self.scope.require_owner(live)?;
        if live.generation > self.scope.generation {
            self.login_left = 0;
            self.mfa_left = 0;
        }
        if live.generation != self.scope.generation {
            return Err(Denial::StaleGeneration);
        }
        let remaining = match attempt {
            Attempt::Login => &mut self.login_left,
            Attempt::Mfa => &mut self.mfa_left,
        };
        *remaining = remaining.checked_sub(1).ok_or(Denial::Exhausted)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Attempt::{Login, Mfa};
    use Denial::*;

    const DIGEST: [u8; 32] = [0xa5; 32];
    const READ: Option<&str> = Some("mail:read");

    fn issued() -> Result<TokenStamp, Denial> {
        Ok(TokenStamp {
            scope: Scope::new(11, 12, 13)?,
            session_id: 14,
            token_id: 15,
            session_epoch: 16,
            token_epoch: 17,
        })
    }

    fn active(stamp: TokenStamp) -> LiveToken<'static> {
        LiveToken {
            stamp,
            revoked: false,
            scopes: &["mail:read", "mail:send"],
        }
    }

    #[test]
    fn binding_and_issuance_require_positive_values() -> Result<(), Denial> {
        let stamp = issued()?;
        for id in [i64::MIN, -1, 0] {
            assert_eq!(Scope::new(id, 1, 1), Err(InvalidBinding));
            assert_eq!(Scope::new(1, id, 1), Err(InvalidBinding));
            for invalid in [
                TokenStamp {
                    session_id: id,
                    ..stamp
                },
                TokenStamp {
                    token_id: id,
                    ..stamp
                },
            ] {
                assert!(matches!(
                    TokenFence::new(invalid, DIGEST),
                    Err(InvalidBinding)
                ));
            }
        }
        assert_eq!(Scope::new(1, 1, 0), Err(InvalidBinding));
        for invalid in [
            TokenStamp {
                session_epoch: 0,
                ..stamp
            },
            TokenStamp {
                token_epoch: 0,
                ..stamp
            },
        ] {
            assert!(matches!(
                TokenFence::new(invalid, DIGEST),
                Err(InvalidBinding)
            ));
        }
        for invalid in [[0; 32], Sha256::digest([]).into()] {
            assert!(matches!(TokenFence::new(stamp, invalid), Err(InvalidToken)));
        }
        Ok(())
    }

    #[test]
    fn exact_digest_required_at_every_byte() -> Result<(), Denial> {
        let stamp = issued()?;
        let mut fence = TokenFence::new(stamp, DIGEST)?;
        for index in 0..DIGEST.len() {
            let mut different = DIGEST;
            different[index] ^= 1;
            assert_eq!(
                fence.check(Some(active(stamp)), &different, READ),
                Err(InvalidToken)
            );
        }
        fence.check(Some(active(stamp)), &DIGEST, READ)
    }

    #[test]
    fn missing_or_inexact_permissions_never_authorize() -> Result<(), Denial> {
        let stamp = issued()?;
        let mut fence = TokenFence::new(stamp, DIGEST)?;
        assert_eq!(fence.check(None, &DIGEST, READ), Err(MissingScope));
        for required in [None, Some(""), Some(" "), Some("mail:read mail:send")] {
            let live = LiveToken {
                scopes: &["", " ", "mail:read mail:send"],
                ..active(stamp)
            };
            assert_eq!(
                fence.check(Some(live), &DIGEST, required),
                Err(MissingScope)
            );
        }
        for scopes in [
            &[][..],
            &["*"],
            &["mail"],
            &["MAIL:READ"],
            &["mail:read:all"],
        ] {
            let live = LiveToken {
                scopes,
                ..active(stamp)
            };
            assert_eq!(fence.check(Some(live), &DIGEST, READ), Err(MissingScope));
        }
        fence.check(Some(active(stamp)), &DIGEST, Some("mail:send"))
    }

    #[test]
    fn foreign_revocations_cannot_poison_the_issued_record() -> Result<(), Denial> {
        let stamp = issued()?;
        let mut fence = TokenFence::new(stamp, DIGEST)?;
        for foreign in [
            TokenStamp {
                scope: Scope::new(21, 12, 14)?,
                ..stamp
            },
            TokenStamp {
                scope: Scope::new(11, 22, 14)?,
                ..stamp
            },
            TokenStamp {
                session_id: 24,
                ..stamp
            },
            TokenStamp {
                token_id: 25,
                ..stamp
            },
        ] {
            let mut live = active(foreign);
            live.revoked = true;
            assert_eq!(fence.check(Some(live), &DIGEST, READ), Err(WrongBinding));
        }
        fence.check(Some(active(stamp)), &DIGEST, READ)
    }

    #[test]
    fn older_authority_and_zero_epochs_fail_closed() -> Result<(), Denial> {
        let stamp = issued()?;
        let mut fence = TokenFence::new(stamp, DIGEST)?;
        let older = TokenStamp {
            scope: Scope::new(11, 12, 12)?,
            token_epoch: u64::MAX,
            ..stamp
        };
        let mut stale = active(older);
        stale.revoked = true;
        assert_eq!(
            fence.check(Some(stale), &DIGEST, READ),
            Err(StaleGeneration)
        );
        for older in [
            TokenStamp {
                session_epoch: 0,
                ..stamp
            },
            TokenStamp {
                session_epoch: 15,
                ..stamp
            },
            TokenStamp {
                token_epoch: 0,
                ..stamp
            },
            TokenStamp {
                token_epoch: 16,
                ..stamp
            },
        ] {
            let mut stale = active(older);
            stale.revoked = true;
            assert_eq!(fence.check(Some(stale), &DIGEST, READ), Err(StaleEpoch));
        }
        fence.check(Some(active(stamp)), &DIGEST, READ)
    }

    #[test]
    fn revocation_and_advances_survive_denial_and_snapshot_rollback() -> Result<(), Denial> {
        let stamp = issued()?;
        let mut revoked = active(stamp);
        revoked.revoked = true;
        let generation = TokenStamp {
            scope: Scope::new(11, 12, 14)?,
            ..stamp
        };
        let session = TokenStamp {
            session_epoch: 17,
            ..stamp
        };
        let token = TokenStamp {
            token_epoch: u64::MAX,
            ..stamp
        };
        for (live, reason) in [
            (revoked, Revoked),
            (active(generation), StaleGeneration),
            (active(session), StaleEpoch),
            (active(token), StaleEpoch),
        ] {
            let mut fence = TokenFence::new(stamp, DIGEST)?;
            fence.check(Some(active(stamp)), &DIGEST, READ)?;
            assert_eq!(fence.check(Some(live), &[0; 32], None), Err(reason));
            assert_eq!(
                fence.check(Some(active(stamp)), &DIGEST, READ),
                Err(Revoked)
            );
        }
        Ok(())
    }

    #[test]
    fn maximum_ids_and_versions_compare_without_arithmetic() -> Result<(), Denial> {
        let stamp = TokenStamp {
            scope: Scope::new(i64::MAX, i64::MAX, u64::MAX)?,
            session_id: i64::MAX,
            token_id: i64::MAX,
            session_epoch: u64::MAX,
            token_epoch: u64::MAX,
        };
        TokenFence::new(stamp, DIGEST)?.check(Some(active(stamp)), &DIGEST, READ)
    }

    #[test]
    fn retry_limits_are_mandatory_and_never_underflow_or_borrow() -> Result<(), Denial> {
        let scope = issued()?.scope;
        for (login, mfa) in [(0, 0), (0, 1), (1, 0)] {
            assert!(matches!(
                RetryBudget::new(scope, login, mfa),
                Err(InvalidBudget)
            ));
        }
        for (first, second) in [(Login, Mfa), (Mfa, Login)] {
            let mut budget = RetryBudget::new(scope, u8::MAX, u8::MAX)?;
            for attempt in [first, second] {
                for _ in 0..u8::MAX {
                    budget.charge(Some(scope), attempt)?;
                }
                for _ in 0..2 {
                    assert_eq!(budget.charge(Some(scope), attempt), Err(Exhausted));
                }
            }
        }
        Ok(())
    }

    #[test]
    fn missing_foreign_and_older_scopes_cannot_charge_either_counter() -> Result<(), Denial> {
        let scope = issued()?.scope;
        let mut budget = RetryBudget::new(scope, 1, 2)?;
        for attempt in [Login, Mfa] {
            assert_eq!(budget.charge(None, attempt), Err(MissingScope));
            for other in [Scope::new(21, 12, 14)?, Scope::new(11, 22, 14)?] {
                assert_eq!(budget.charge(Some(other), attempt), Err(WrongBinding));
            }
            let older = Scope::new(11, 12, 12)?;
            assert_eq!(budget.charge(Some(older), attempt), Err(StaleGeneration));
        }
        budget.charge(Some(scope), Login)?;
        assert_eq!(budget.charge(Some(scope), Login), Err(Exhausted));
        budget.charge(Some(scope), Mfa)?;
        budget.charge(Some(scope), Mfa)?;
        assert_eq!(budget.charge(Some(scope), Mfa), Err(Exhausted));
        Ok(())
    }

    #[test]
    fn generation_advance_retires_both_counters() -> Result<(), Denial> {
        let scope = issued()?.scope;
        let mut budget = RetryBudget::new(scope, 2, 2)?;
        let newer = Scope::new(11, 12, 14)?;
        assert_eq!(budget.charge(Some(newer), Mfa), Err(StaleGeneration));
        for attempt in [Login, Mfa] {
            assert_eq!(budget.charge(Some(scope), attempt), Err(Exhausted));
        }
        Ok(())
    }

    #[test]
    fn debug_only_discloses_the_type() -> Result<(), Denial> {
        let stamp = issued()?;
        let live = active(stamp);
        let fence = TokenFence::new(stamp, DIGEST)?;
        let budget = RetryBudget::new(stamp.scope, 2, 3)?;
        let cases: [(&dyn fmt::Debug, &str); 5] = [
            (&stamp.scope, "Scope"),
            (&stamp, "TokenStamp"),
            (&live, "LiveToken"),
            (&fence, "TokenFence"),
            (&budget, "RetryBudget"),
        ];
        for (value, name) in cases {
            let expected = format!("{name}([redacted])");
            assert_eq!(format!("{value:?}"), expected);
            assert_eq!(format!("{value:#?}"), expected);
        }
        Ok(())
    }
}
