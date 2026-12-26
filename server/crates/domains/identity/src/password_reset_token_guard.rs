//! Process-local opaque reset tokens. Serialize one guard per tenant with
//! credential changes, using fresh server account projections and Unix seconds.
//! Restart invalidates outstanding tokens and loses rate history. Multiple
//! writers need a shared atomic store before this can be used across processes.
//! This guard neither verifies JWTs nor replaces the credential transaction.
#![forbid(unsafe_code)]

use ring::rand::{SecureRandom, SystemRandom};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};

/// Match the recovery reset lifetime. The rolling window covers every TTL.
pub const MAX_TTL_SECS: i64 = 300;
pub const WINDOW_SECS: i64 = 900;
pub const MAX_ACCOUNT_ISSUES: usize = 30;
pub const MAX_TENANT_ISSUES: usize = 4_096;

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_ttl_secs: i64,
    pub account_limit: usize,
    pub tenant_limit: usize,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub user_id: ActorId,
    pub generation: Generation,
}

/// Resolve on the server. Only a local, non-guest user acting for themselves
/// is a direct user. Never populate these fields from the reset request.
#[derive(Clone, Copy)]
pub struct Account {
    pub binding: Binding,
    pub enabled: bool,
    pub direct_user: bool,
}

impl Account {
    fn require_direct_user(self, tenant_id: i64) -> Option<Binding> {
        (self.enabled
            && self.direct_user
            && self.binding.tenant_id == tenant_id
            && self.binding.generation != Generation(0))
        .then_some(self.binding)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Pending,
    Consumed,
    Revoked,
    Superseded,
    Expired,
}

struct Receipt {
    binding: Binding,
    token_sha256: CtOutput<Sha256>,
    expires_at: i64,
    counted_until: i64,
    state: State,
}

pub struct PasswordResetTokenGuard {
    tenant_id: i64,
    policy: Policy,
    receipts: Vec<Receipt>,
    last_seen: i64,
    sequence: u64,
}

fn nonzero(bytes: &[u8; 32]) -> bool {
    CtOutput::<Sha256>::new((*bytes).into()) != CtOutput::new([0; 32].into())
}

impl PasswordResetTokenGuard {
    /// Reject invalid configuration and reserve the whole tenant budget up
    /// front. No request can allocate another bucket or evict a live receipt.
    pub fn new(tenant_id: i64, policy: Policy) -> Option<Self> {
        if tenant_id <= 0
            || !(1..=MAX_TTL_SECS).contains(&policy.max_ttl_secs)
            || !(1..=MAX_ACCOUNT_ISSUES).contains(&policy.account_limit)
            || !(1..=MAX_TENANT_ISSUES).contains(&policy.tenant_limit)
            || policy.account_limit > policy.tenant_limit
        {
            return None;
        }
        let mut receipts = Vec::new();
        receipts.try_reserve_exact(policy.tenant_limit).ok()?;
        Some(Self {
            tenant_id,
            policy,
            receipts,
            last_seen: 0,
            sequence: 0,
        })
    }

    /// Pass None for an unresolved account. Always send the same delayed
    /// public acknowledgement. The callback only queues private delivery to
    /// the verified destination. Never log the token or expose delivery status.
    pub fn issue(
        &mut self,
        account: Option<Account>,
        ttl_secs: i64,
        now: i64,
        deliver: impl FnOnce(&[u8; 32]),
    ) {
        if let Some(token) = self.mint(account, ttl_secs, now) {
            deliver(&token);
        }
    }

    fn mint(&mut self, account: Option<Account>, ttl_secs: i64, now: i64) -> Option<[u8; 32]> {
        let binding = account?.require_direct_user(self.tenant_id)?;
        if now < 0 || now < self.last_seen || !(1..=self.policy.max_ttl_secs).contains(&ttl_secs) {
            return None;
        }
        let expires_at = now.checked_add(ttl_secs)?;
        let counted_until = now.checked_add(WINDOW_SECS)?;
        let sequence = self.sequence.checked_add(1)?;

        // Every successful issue counts, including spent and superseded ones.
        // Generation changes cannot reset the account's rolling budget.
        // Fence rollback even on a full bucket. A receipt outside the window
        // has already exceeded the longest permitted token lifetime.
        self.last_seen = now;
        self.receipts.retain(|r| now < r.counted_until);
        if self.receipts.len() >= self.policy.tenant_limit {
            return None;
        }
        let mut account_count = 0_usize;
        for receipt in &self.receipts {
            if receipt.binding.user_id != binding.user_id {
                continue;
            }
            account_count = account_count.checked_add(1)?;
            if receipt.binding.generation > binding.generation
                || account_count >= self.policy.account_limit
            {
                return None;
            }
        }

        // Never import a caller-selected token. Even repeated entropy is
        // separated by the non-wrapping sequence after old receipts age out.
        let mut entropy = [0; 32];
        SystemRandom::new().fill(&mut entropy).ok()?;
        if !nonzero(&entropy) {
            return None;
        }
        let token: [u8; 32] = Sha256::new()
            .chain_update(b"setjoin/identity/password-reset/v1\0")
            .chain_update(sequence.to_be_bytes())
            .chain_update(entropy)
            .finalize()
            .into();
        if !nonzero(&token) {
            return None;
        }
        let token_sha256 = CtOutput::new(Sha256::digest(token));

        // No fallible work remains. Replace all pending generations for this
        // account only. Terminal states never change, even on a later issue.
        for receipt in &mut self.receipts {
            if receipt.binding.user_id == binding.user_id && receipt.state == State::Pending {
                receipt.state = State::Superseded;
            }
        }
        self.receipts.push(Receipt {
            binding,
            token_sha256,
            expires_at,
            counted_until,
            state: State::Pending,
        });
        self.sequence = sequence;
        Some(token)
    }

    fn pending(&mut self, binding: Binding, presented: &[u8]) -> Option<&mut Receipt> {
        if binding.tenant_id != self.tenant_id || binding.generation == Generation(0) {
            return None;
        }
        let token: &[u8; 32] = presented.try_into().ok()?;
        if !nonzero(token) {
            return None;
        }
        let digest = CtOutput::<Sha256>::new(Sha256::digest(token));
        let mut matched = None;
        for receipt in &mut self.receipts {
            // Compare all digests even for missing users or earlier matches.
            if (receipt.token_sha256 == digest) & (receipt.binding == binding) {
                matched = Some(receipt);
            }
        }
        matched.filter(|r| r.state == State::Pending)
    }

    /// Trusted revocation evidence is independent of eligibility and time.
    /// Unknown, mismatched and already terminal tokens have the same outcome.
    pub fn revoke(&mut self, binding: Binding, presented: &[u8]) {
        if let Some(receipt) = self.pending(binding, presented) {
            receipt.state = State::Revoked;
        }
    }

    /// Only true authorizes a reset attempt. Spend an exact match before
    /// clock and downstream policy checks, including on rollback or failure.
    /// Never retry a failed credential write with the same token.
    #[must_use]
    pub fn consume(&mut self, account: Option<Account>, presented: &[u8], now: i64) -> bool {
        let Some(binding) = account.and_then(|a| a.require_direct_user(self.tenant_id)) else {
            return false;
        };
        let last_seen = self.last_seen;
        let Some(receipt) = self.pending(binding, presented) else {
            return false;
        };
        let expired = now >= receipt.expires_at;
        receipt.state = if expired {
            State::Expired
        } else {
            State::Consumed
        };
        if now < 0 || now < last_seen {
            return false;
        }
        self.last_seen = now;
        !expired
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Policy = Policy {
        max_ttl_secs: MAX_TTL_SECS,
        account_limit: 3,
        tenant_limit: 4,
    };

    fn account(user: i64, generation: u64) -> Account {
        Account {
            binding: Binding {
                tenant_id: 1,
                user_id: ActorId::new(user).unwrap(),
                generation: Generation(generation),
            },
            enabled: true,
            direct_user: true,
        }
    }

    fn guard() -> PasswordResetTokenGuard {
        PasswordResetTokenGuard::new(1, POLICY).unwrap()
    }

    fn issue(guard: &mut PasswordResetTokenGuard, user: Account, now: i64) -> [u8; 32] {
        let mut delivered = None;
        guard.issue(Some(user), MAX_TTL_SECS, now, |token| {
            delivered = Some(*token)
        });
        delivered.unwrap()
    }

    fn refused(guard: &mut PasswordResetTokenGuard, user: Option<Account>, ttl: i64, now: i64) {
        guard.issue(user, ttl, now, |_| panic!("unexpected delivery"));
    }

    #[test]
    fn rejects_bad_policy_instead_of_clamping() {
        for tenant in [-1, 0] {
            assert!(PasswordResetTokenGuard::new(tenant, POLICY).is_none());
        }
        for max_ttl_secs in [-1, 0, MAX_TTL_SECS + 1, i64::MAX] {
            assert!(PasswordResetTokenGuard::new(
                1,
                Policy {
                    max_ttl_secs,
                    ..POLICY
                }
            )
            .is_none());
        }
        for (account_limit, tenant_limit) in [
            (0, 1),
            (1, 0),
            (2, 1),
            (MAX_ACCOUNT_ISSUES + 1, MAX_TENANT_ISSUES),
            (1, MAX_TENANT_ISSUES + 1),
            (usize::MAX, usize::MAX),
        ] {
            let policy = Policy {
                account_limit,
                tenant_limit,
                ..POLICY
            };
            assert!(PasswordResetTokenGuard::new(1, policy).is_none());
        }
    }

    #[test]
    fn unresolved_ineligible_or_foreign_requests_have_no_effect() {
        let mut guard = guard();
        let user = account(1, 1);
        let token = issue(&mut guard, user, 0);
        let mut foreign = user;
        foreign.binding.tenant_id = 2;
        for invalid in [
            None,
            Some(foreign),
            Some(account(1, 0)),
            Some(Account {
                enabled: false,
                ..user
            }),
            Some(Account {
                direct_user: false,
                ..user
            }),
        ] {
            refused(&mut guard, invalid, 1, 10);
            assert!(!guard.consume(invalid, &token, 10));
        }
        assert_eq!(guard.last_seen, 0);
        assert_eq!(guard.receipts.len(), 1);
        assert!(guard.consume(Some(user), &token, 0));
    }

    #[test]
    fn both_operations_require_the_exact_binding_and_full_secret() {
        let mut guard = guard();
        let user = account(1, 1);
        let token = issue(&mut guard, user, 0);
        let other = issue(&mut guard, account(2, 1), 0);
        let mut foreign = user;
        foreign.binding.tenant_id = 2;
        for wrong in [foreign, account(1, 0), account(1, 2), account(2, 1)] {
            guard.revoke(wrong.binding, &token);
            assert!(!guard.consume(Some(wrong), &token, i64::MAX));
        }
        let mut altered = token;
        altered[31] ^= 1;
        for wrong in [&[][..], &token[..31], &[0; 32], &[1; 33], &altered, &other] {
            guard.revoke(user.binding, wrong);
            assert!(!guard.consume(Some(user), wrong, i64::MAX));
        }
        assert!(guard.consume(Some(user), &token, 1));
        assert!(!guard.consume(Some(user), &token, 1));
        guard.revoke(user.binding, &token);
        assert_eq!(guard.receipts[0].state, State::Consumed);
        assert!(guard.consume(Some(account(2, 1)), &other, 1));
    }

    #[test]
    fn failed_issue_neither_spends_nor_supersedes() {
        let mut guard = guard();
        let user = account(1, 1);
        let token = issue(&mut guard, user, 10);
        for (ttl, now) in [
            (1, -1),
            (1, 9),
            (0, 11),
            (-1, 11),
            (MAX_TTL_SECS + 1, 11),
            (1, i64::MAX),
            (1, i64::MAX - 1),
        ] {
            refused(&mut guard, Some(user), ttl, now);
        }
        assert_eq!(guard.sequence, 1);
        guard.sequence = u64::MAX;
        refused(&mut guard, Some(user), 1, 11);
        assert_eq!(guard.last_seen, 10);
        assert_eq!(guard.receipts.len(), 1);
        assert!(guard.consume(Some(user), &token, 10));
    }

    #[test]
    fn ttl_is_exclusive_and_expiry_is_terminal() {
        let policy = Policy {
            max_ttl_secs: 2,
            ..POLICY
        };
        let mut guard = PasswordResetTokenGuard::new(1, policy).unwrap();
        let user = account(1, 1);
        refused(&mut guard, Some(user), 3, 0);
        let token = guard.mint(Some(user), 2, 0).unwrap();
        assert!(!guard.consume(Some(user), &token, 2));
        guard.revoke(user.binding, &token);
        assert!(!guard.consume(Some(user), &token, 1));
        let next = guard.mint(Some(user), 2, 2).unwrap();
        assert_eq!(guard.receipts[0].state, State::Expired);
        assert!(guard.consume(Some(user), &next, 3));
    }

    #[test]
    fn bad_clocks_cannot_undo_a_matching_spend_or_revoke() {
        for now in [-1, 9] {
            let mut guard = guard();
            let user = account(1, 1);
            let token = issue(&mut guard, user, 10);
            assert!(!guard.consume(Some(user), &token, now));
            assert!(!guard.consume(Some(user), &token, 10));
            let revoked = issue(&mut guard, user, 10);
            guard.revoke(user.binding, &revoked);
            for retry in [now, i64::MAX, 10] {
                assert!(!guard.consume(Some(user), &revoked, retry));
            }
            let fresh = issue(&mut guard, user, 10);
            assert_eq!(guard.receipts[0].state, State::Consumed);
            assert_eq!(guard.receipts[1].state, State::Revoked);
            assert!(guard.consume(Some(user), &fresh, 10));
        }
    }

    #[test]
    fn replacement_covers_same_and_older_generations_for_one_account() {
        let mut guard = guard();
        let user = account(1, 1);
        let next = account(1, 2);
        let first = issue(&mut guard, user, 0);
        let other = issue(&mut guard, account(2, 1), 0);
        let second = issue(&mut guard, user, 1);
        let latest = issue(&mut guard, next, 2);
        for old in [first, second] {
            assert!(!guard.consume(Some(user), &old, -1));
            guard.revoke(user.binding, &old);
            assert!(!guard.consume(Some(user), &old, 2));
        }
        assert_eq!(guard.receipts[0].state, State::Superseded);
        assert_eq!(guard.receipts[2].state, State::Superseded);
        assert!(guard.consume(Some(next), &latest, 2));
        assert!(guard.consume(Some(account(2, 1)), &other, 2));
    }

    #[test]
    fn stale_generation_cannot_replace_the_current_token() {
        let mut guard = guard();
        let current = account(1, 2);
        let token = issue(&mut guard, current, 1);
        refused(&mut guard, Some(account(1, 1)), 1, 2);
        assert!(guard.consume(Some(current), &token, 2));
    }

    #[test]
    fn rolling_account_budget_survives_spend_revoke_and_generation_change() {
        let mut guard = guard();
        let user = account(1, 1);
        let spent = issue(&mut guard, user, 1);
        assert!(guard.consume(Some(user), &spent, 1));
        let revoked = issue(&mut guard, user, 5);
        guard.revoke(user.binding, &revoked);
        let current = issue(&mut guard, user, WINDOW_SECS);
        let next = account(1, 2);
        refused(&mut guard, Some(next), 1, WINDOW_SECS);
        assert!(guard.consume(Some(user), &current, WINDOW_SECS));
        issue(&mut guard, next, WINDOW_SECS + 1);
        refused(&mut guard, Some(next), 1, WINDOW_SECS + 4);
        issue(&mut guard, next, WINDOW_SECS + 5);
        assert_eq!(guard.receipts.len(), 3);
    }

    #[test]
    fn rolling_tenant_budget_counts_superseded_tokens_and_is_isolated() {
        let policy = Policy {
            account_limit: 2,
            tenant_limit: 2,
            ..POLICY
        };
        let mut first = PasswordResetTokenGuard::new(1, policy).unwrap();
        let mut second = PasswordResetTokenGuard::new(2, policy).unwrap();
        let user = account(1, 1);
        let other = account(2, 1);
        let mut foreign = user;
        foreign.binding.tenant_id = 2;
        let old = issue(&mut first, user, 0);
        issue(&mut first, user, 10);
        refused(&mut first, Some(other), 1, WINDOW_SECS - 1);
        issue(&mut second, foreign, 0);
        let fresh = issue(&mut first, other, WINDOW_SECS);
        refused(&mut first, Some(user), 1, WINDOW_SECS + 9);
        assert!(!first.consume(Some(user), &old, 0));
        assert!(first.consume(Some(other), &fresh, WINDOW_SECS + 9));
        issue(&mut first, user, WINDOW_SECS + 10);
        assert_eq!(first.receipts.len(), policy.tenant_limit);
    }
}
