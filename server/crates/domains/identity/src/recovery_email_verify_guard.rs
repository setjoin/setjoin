//! Serialize all recovery address changes through one guard per tenant. Use
//! trusted Unix seconds and strictly increasing, server-issued token IDs within
//! that tenant. A terminal notice also reserves its serial against later issue.
//! Persist revocations and consumption even on denial. Invalidate
//! outstanding tokens on state loss. The durable authority still owns delivery,
//! the final address change and cross-process exclusion.
#![forbid(unsafe_code)]

use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};

pub const MAX_USERS_PER_TENANT: usize = 4096;
pub const MAX_ALIASES: usize = 255;
pub const MAX_BLOCKED_DOMAINS: usize = 256;
pub const MAX_TTL_SECS: i64 = 900;
pub const MAX_COOLDOWN_SECS: i64 = 86_400;
pub const MAX_ATTEMPTS: u8 = 5;

type Hash = CtOutput<Sha256>;

/// Uniform failure. Never log the address, OTP, digest or token identity.
#[derive(Debug, Eq, PartialEq)]
pub struct Denied;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub user_id: ActorId,
    pub generation: Generation,
    pub token_id: i64,
}

/// Fresh, independent server evidence. The token ID identifies one immutable
/// challenge, including its destination, within this account generation.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Status {
    Pending,
    Consumed,
    Expired,
    Revoked,
}

/// Use only complete directory and tenant policy reads for this binding.
/// The recovery address is the proposed bare mailbox at issue and the stored
/// destination at verification. Blocks cover whole DNS labels and descendants.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub status: Status,
    pub enabled: bool,
    pub recovery: &'a str,
    pub primary: &'a str,
    pub aliases: &'a [&'a str],
    pub blocked_domains: &'a [&'a str],
}

/// Fixed for the guard's lifetime. The cooldown applies to the account across
/// changes of address, token and session generation.
#[derive(Clone, Copy)]
pub struct Policy {
    pub ttl_secs: i64,
    pub resend_cooldown_secs: i64,
    pub max_attempts: u8,
    pub capacity: usize,
}

#[derive(Clone, Copy)]
struct Actor {
    tenant_id: Option<i64>,
    user_id: ActorId,
    generation: Generation,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            tenant_id: user.domain_id(),
            user_id: user.user(),
            generation: user.generation(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
        }
    }
}

impl Actor {
    fn require_direct_user(&self, binding: Binding) -> Result<(), Denied> {
        if self.guest
            || self.impersonated
            || self.agent
            || self.tenant_id != Some(binding.tenant_id)
            || self.user_id != binding.user_id
            || self.generation == Generation(0)
            || self.generation != binding.generation
        {
            return Err(Denied);
        }
        Ok(())
    }
}

// Check before IDNA mapping can discard characters. Some invisible fillers
// are classified as letters. Controls, whitespace and bidi formatting are
// already outside the alphanumeric allowlist.
fn domain_char(c: char) -> bool {
    match c {
        '.' | '-' => true,
        '\u{034f}'
        | '\u{115f}'
        | '\u{1160}'
        | '\u{17b4}'
        | '\u{17b5}'
        | '\u{180b}'..='\u{180f}'
        | '\u{3164}'
        | '\u{ffa0}'
        | '\u{fe00}'..='\u{fe0f}'
        | '\u{e0000}'..='\u{e0fff}' => false,
        _ => c.is_alphanumeric(),
    }
}

fn domain(raw: &str) -> Result<String, Denied> {
    if raw.len() > 253 || !raw.chars().all(domain_char) {
        return Err(Denied);
    }
    let url::Host::Domain(host) = url::Host::parse(raw).map_err(|_| Denied)? else {
        return Err(Denied);
    };
    if host.len() > 253
        || !host.contains('.')
        || !host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(Denied);
    }
    Ok(host)
}

fn canonical(raw: &str) -> Result<String, Denied> {
    if raw.len() > 254 {
        return Err(Denied);
    }
    let (local, host) = raw.split_once('@').ok_or(Denied)?;
    if local.len() > 64
        || !local.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
    {
        return Err(Denied);
    }
    let host = domain(host)?;
    let size = local
        .len()
        .checked_add(1)
        .and_then(|n| n.checked_add(host.len()))
        .filter(|&n| n <= 254)
        .ok_or(Denied)?;
    let mut address = String::new();
    address.try_reserve_exact(size).map_err(|_| Denied)?;
    address.push_str(local);
    address.make_ascii_lowercase();
    address.push('@');
    address.push_str(&host);
    Ok(address)
}

impl Live<'_> {
    fn destination(&self) -> Result<Hash, Denied> {
        if !self.enabled
            || self.aliases.len() > MAX_ALIASES
            || self.blocked_domains.len() > MAX_BLOCKED_DOMAINS
        {
            return Err(Denied);
        }
        let recovery = canonical(self.recovery)?;
        for mailbox in std::iter::once(self.primary).chain(self.aliases.iter().copied()) {
            if canonical(mailbox)? == recovery {
                return Err(Denied);
            }
        }
        let (_, host) = recovery.split_once('@').ok_or(Denied)?;
        for raw in self.blocked_domains {
            let blocked = domain(raw)?;
            if host == blocked
                || host
                    .strip_suffix(&blocked)
                    .is_some_and(|prefix| prefix.ends_with('.'))
            {
                return Err(Denied);
            }
        }
        nonzero(Sha256::digest(recovery).into())
    }
}

fn nonzero(bytes: [u8; 32]) -> Result<Hash, Denied> {
    let hash = Hash::new(bytes.into());
    if hash == Hash::new([0; 32].into()) {
        return Err(Denied);
    }
    Ok(hash)
}

struct Pending {
    destination: Hash,
    otp: Hash,
    expires_at: i64,
    attempts_left: u8,
}

struct Slot {
    binding: Binding,
    resend_at: i64,
    // All terminal outcomes discard the verifier and share one irreversible
    // latch. Preserve the cooldown even after the verifier is gone.
    pending: Option<Pending>,
}

pub struct RecoveryEmailVerifyGuard {
    tenant_id: i64,
    policy: Policy,
    last_seen: i64,
    highest_serial: i64,
    slots: Vec<Slot>,
}

impl RecoveryEmailVerifyGuard {
    pub fn new(tenant_id: i64, policy: Policy) -> Result<Self, Denied> {
        if tenant_id <= 0
            || !(1..=MAX_TTL_SECS).contains(&policy.ttl_secs)
            || !(1..=MAX_COOLDOWN_SECS).contains(&policy.resend_cooldown_secs)
            || !(1..=MAX_ATTEMPTS).contains(&policy.max_attempts)
            || !(1..=MAX_USERS_PER_TENANT).contains(&policy.capacity)
        {
            return Err(Denied);
        }
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(policy.capacity)
            .map_err(|_| Denied)?;
        Ok(Self {
            tenant_id,
            policy,
            last_seen: 0,
            highest_serial: 0,
            slots,
        })
    }

    /// Apply trusted terminal evidence without needing a user session, policy
    /// lookup or working clock. Only an exact match can close a live token.
    pub fn observe(&mut self, binding: Binding, status: Status) {
        if status != Status::Pending
            && binding.tenant_id == self.tenant_id
            && binding.generation != Generation(0)
            && binding.token_id > 0
        {
            // A terminal notification can race ahead of local issuance.
            // Serial numbers are tenant-wide, so one watermark is sufficient.
            self.highest_serial = self.highest_serial.max(binding.token_id);
            if let Some(slot) = self.slots.iter_mut().find(|s| s.binding == binding) {
                slot.pending = None;
            }
        }
    }

    fn check_binding(&mut self, actor: Actor, live: &Live<'_>) -> Result<(), Denied> {
        self.observe(live.binding, live.status);
        if live.status != Status::Pending
            || live.binding.tenant_id != self.tenant_id
            || live.binding.token_id <= 0
        {
            return Err(Denied);
        }
        actor.require_direct_user(live.binding)
    }

    /// Supply a fresh server-generated OTP's keyed SHA-256 digest bound to this
    /// challenge. Never accept a digest directly from a client. Send only after
    /// admission. A successful resend supersedes the previous challenge.
    pub fn issue(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        otp_digest: [u8; 32],
        now: i64,
    ) -> Result<(), Denied> {
        self.issue_for(user.into(), live, otp_digest, now)
    }

    fn issue_for(
        &mut self,
        actor: Actor,
        live: Live<'_>,
        otp_digest: [u8; 32],
        now: i64,
    ) -> Result<(), Denied> {
        self.check_binding(actor, &live)?;
        let binding = live.binding;
        if binding.token_id <= self.highest_serial || now < 0 || now < self.last_seen {
            return Err(Denied);
        }
        let expires_at = now.checked_add(self.policy.ttl_secs).ok_or(Denied)?;
        let resend_at = now
            .checked_add(self.policy.resend_cooldown_secs)
            .ok_or(Denied)?;
        let otp = nonzero(otp_digest)?;
        if self
            .slots
            .iter()
            .any(|s| s.binding.user_id == binding.user_id && now < s.resend_at)
        {
            return Err(Denied);
        }
        let destination = live.destination()?;
        // Advance only after validation. The serial watermark prevents replay
        // even after reclaiming a slot with no live token or cooldown.
        self.slots.retain(|s| {
            s.binding.user_id != binding.user_id
                && (now < s.resend_at || s.pending.as_ref().is_some_and(|p| now < p.expires_at))
        });
        if self.slots.len() >= self.policy.capacity {
            return Err(Denied);
        }
        self.slots.push(Slot {
            binding,
            resend_at,
            pending: Some(Pending {
                destination,
                otp,
                expires_at,
                attempts_left: self.policy.max_attempts,
            }),
        });
        self.last_seen = now;
        self.highest_serial = binding.token_id;
        Ok(())
    }

    /// Compute the presented digest server-side with the same key and binding.
    /// A malformed presentation (including an all-zero digest) costs an attempt.
    pub fn verify(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        presented: [u8; 32],
        now: i64,
    ) -> Result<(), Denied> {
        self.verify_for(user.into(), live, presented, now)
    }

    fn verify_for(
        &mut self,
        actor: Actor,
        live: Live<'_>,
        presented: [u8; 32],
        now: i64,
    ) -> Result<(), Denied> {
        self.check_binding(actor, &live)?;
        // The exact binding's terminal latch precedes clock validation.
        // No directory, policy or OTP checks until the clock is valid.
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.binding == live.binding)
            .ok_or(Denied)?;
        let pending = slot.pending.as_mut().ok_or(Denied)?;
        if now < 0 || now < self.last_seen {
            return Err(Denied);
        }
        if now >= pending.expires_at {
            slot.pending = None;
            return Err(Denied);
        }
        if pending.destination != live.destination()? {
            return Err(Denied);
        }
        let remaining = pending.attempts_left.checked_sub(1).ok_or(Denied)?;
        self.last_seen = now;
        let digest = Hash::new(presented.into());
        if (digest != Hash::new([0; 32].into())) & (digest == pending.otp) {
            slot.pending = None;
            return Ok(());
        }
        if remaining == 0 {
            slot.pending = None;
        } else {
            pending.attempts_left = remaining;
        }
        Err(Denied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Policy = Policy {
        ttl_secs: 60,
        resend_cooldown_secs: 10,
        max_attempts: 2,
        capacity: 1,
    };
    const DIGEST: [u8; 32] = [7; 32];

    fn live() -> Live<'static> {
        Live {
            binding: Binding {
                tenant_id: 1,
                user_id: ActorId::new(2).unwrap(),
                generation: Generation(3),
                token_id: 4,
            },
            status: Status::Pending,
            enabled: true,
            recovery: "Rescue+Tag@Mail.Example",
            primary: "main@home.example",
            aliases: &["other@home.example"],
            blocked_domains: &["blocked.example"],
        }
    }

    fn actor() -> Actor {
        let binding = live().binding;
        Actor {
            tenant_id: Some(binding.tenant_id),
            user_id: binding.user_id,
            generation: binding.generation,
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn issued() -> RecoveryEmailVerifyGuard {
        let mut guard = RecoveryEmailVerifyGuard::new(1, POLICY).unwrap();
        guard.issue_for(actor(), live(), DIGEST, 10).unwrap();
        guard
    }

    #[test]
    fn canonical_dot_atoms_and_idna_share_one_namespace() {
        assert_eq!(
            canonical("A.B+T@B\u{dc}CHER.Example").unwrap(),
            "a.b+t@xn--bcher-kva.example"
        );
        let idn = Live {
            primary: "a.b+t@xn--bcher-kva.example",
            recovery: "A.B+T@B\u{dc}CHER.Example",
            ..live()
        };
        assert!(idn.destination().is_err());
        let mut guard = issued();
        let folded = Live {
            recovery: "rescue+tag@mail.example",
            ..live()
        };
        assert_eq!(guard.verify_for(actor(), folded, DIGEST, 69), Ok(()));
        assert_eq!(guard.verify_for(actor(), live(), DIGEST, 69), Err(Denied));
        assert_eq!(guard.issue_for(actor(), live(), DIGEST, 100), Err(Denied));
    }

    #[test]
    fn reject_ambiguous_mailboxes_and_invisible_input_before_mapping() {
        for raw in [
            "",
            "x",
            "@a.test",
            "a.@a.test",
            ".a@a.test",
            "a..b@a.test",
            "a@@a.test",
            " X@a.test",
            "x@a.test ",
            "<x@a.test>",
            "\"x\"@a.test",
            "\u{e9}@a.test",
            "x@localhost",
            "x@a.test.",
            "x@-a.test",
            "x@a-.test",
            "x@a..test",
            "x@a_b.test",
            "x@xn--.test",
            "x@127.0.0.1",
            "x@0x7f.1",
            "x@[::1]",
            "x@%61.test",
            "x@a.test:443",
            "x@a.test/path",
        ] {
            assert!(canonical(raw).is_err());
        }
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{7f}',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{180b}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{200b}',
            '\u{200d}',
            '\u{202e}',
            '\u{2066}',
            '\u{feff}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            assert!(canonical(&format!("a{c}b@example.test")).is_err());
            assert!(canonical(&format!("a@ex{c}ample.test")).is_err());
        }
        assert!(canonical(&format!("{}@a.test", "x".repeat(65))).is_err());
        assert!(canonical(&format!("x@{}.test", "a".repeat(64))).is_err());
        let longest = format!(
            "{}@{}{}{}",
            "a".repeat(64),
            "b".repeat(63),
            ".c".repeat(62),
            ".d"
        );
        assert_eq!(longest.len(), 254);
        assert!(canonical(&longest).is_ok());
        assert!(canonical(&format!("{longest}e")).is_err());
    }

    #[test]
    fn refuse_self_alias_and_blocked_descendants_at_both_boundaries() {
        let mut guard = issued();
        for bad in [
            Live {
                primary: "RESCUE+tag@mail.example",
                ..live()
            },
            Live {
                aliases: &["a@b.example", "rescue+tag@MAIL.example"],
                ..live()
            },
            Live {
                blocked_domains: &["MAIL.example"],
                ..live()
            },
            Live {
                primary: "",
                ..live()
            },
            Live {
                aliases: &["invalid"],
                ..live()
            },
            Live {
                blocked_domains: &["invalid"],
                ..live()
            },
            Live {
                enabled: false,
                ..live()
            },
            Live {
                aliases: &["a@b.example"; MAX_ALIASES + 1],
                ..live()
            },
            Live {
                blocked_domains: &["a.example"; MAX_BLOCKED_DOMAINS + 1],
                ..live()
            },
        ] {
            let mut fresh = RecoveryEmailVerifyGuard::new(1, POLICY).unwrap();
            assert_eq!(fresh.issue_for(actor(), bad, DIGEST, 0), Err(Denied));
            assert!(fresh.slots.is_empty());
            assert_eq!(guard.verify_for(actor(), bad, DIGEST, 11), Err(Denied));
        }
        assert!(Live {
            recovery: "x@sub.Blocked.Example",
            ..live()
        }
        .destination()
        .is_err());
        assert!(Live {
            recovery: "x@unblocked.example",
            ..live()
        }
        .destination()
        .is_ok());
        let changed = Live {
            recovery: "different@mail.example",
            ..live()
        };
        assert_eq!(guard.verify_for(actor(), changed, DIGEST, 11), Err(Denied));
        assert_eq!(guard.verify_for(actor(), live(), DIGEST, 11), Ok(()));
    }

    #[test]
    fn no_impersonation_guests_agents_or_stale_scope() {
        let mut guard = issued();
        for bad in [
            Actor {
                guest: true,
                ..actor()
            },
            Actor {
                impersonated: true,
                ..actor()
            },
            Actor {
                agent: true,
                ..actor()
            },
            Actor {
                tenant_id: None,
                ..actor()
            },
            Actor {
                tenant_id: Some(2),
                ..actor()
            },
            Actor {
                user_id: ActorId::new(3).unwrap(),
                ..actor()
            },
            Actor {
                generation: Generation(0),
                ..actor()
            },
            Actor {
                generation: Generation(4),
                ..actor()
            },
        ] {
            let mut fresh = RecoveryEmailVerifyGuard::new(1, POLICY).unwrap();
            assert_eq!(fresh.issue_for(bad, live(), DIGEST, 0), Err(Denied));
            assert_eq!(guard.verify_for(bad, live(), [1; 32], 30), Err(Denied));
        }
        let mut zero = live();
        zero.binding.generation = Generation(0);
        zero.binding.token_id = 5;
        let invalid = Actor {
            generation: Generation(0),
            ..actor()
        };
        assert_eq!(guard.issue_for(invalid, zero, DIGEST, 20), Err(Denied));
        assert_eq!(guard.verify_for(actor(), live(), DIGEST, 10), Ok(()));
    }

    #[test]
    fn only_matching_authoritative_evidence_can_latch() {
        let mut guard = issued();
        let b = live().binding;
        for binding in [
            Binding { tenant_id: 2, ..b },
            Binding {
                user_id: ActorId::new(1).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                generation: Generation(4),
                ..b
            },
            Binding { token_id: 5, ..b },
        ] {
            guard.observe(binding, Status::Revoked);
            assert_eq!(
                guard.verify_for(actor(), Live { binding, ..live() }, DIGEST, 11),
                Err(Denied)
            );
        }
        assert_eq!(guard.verify_for(actor(), live(), DIGEST, 10), Ok(()));
    }

    #[test]
    fn early_terminal_notices_cannot_be_undone_by_stale_issuance() {
        for status in [Status::Revoked, Status::Expired, Status::Consumed] {
            let mut guard = RecoveryEmailVerifyGuard::new(1, POLICY).unwrap();
            let binding = live().binding;
            guard.observe(
                Binding {
                    tenant_id: 2,
                    token_id: i64::MAX,
                    ..binding
                },
                status,
            );
            guard.observe(
                Binding {
                    generation: Generation(0),
                    token_id: i64::MAX,
                    ..binding
                },
                status,
            );
            guard.observe(binding, status);
            assert_eq!(guard.issue_for(actor(), live(), DIGEST, 0), Err(Denied));
            let mut fresh = live();
            fresh.binding.token_id = 5;
            assert_eq!(guard.issue_for(actor(), fresh, DIGEST, 0), Ok(()));
        }
    }

    #[test]
    fn terminal_evidence_precedes_clock_actor_and_live_policy() {
        for status in [Status::Consumed, Status::Revoked, Status::Expired] {
            for now in [-1, 9, 10, i64::MAX] {
                let terminal = Live {
                    status,
                    enabled: false,
                    blocked_domains: &[""],
                    ..live()
                };
                for issue in [true, false] {
                    let mut guard = issued();
                    let bad = Actor {
                        guest: true,
                        ..actor()
                    };
                    let result = if issue {
                        guard.issue_for(bad, terminal, [0; 32], now)
                    } else {
                        guard.verify_for(bad, terminal, [0; 32], now)
                    };
                    assert_eq!(result, Err(Denied));
                    guard.observe(live().binding, Status::Pending);
                    assert_eq!(guard.verify_for(actor(), live(), DIGEST, 11), Err(Denied));
                    assert_eq!(guard.issue_for(actor(), live(), DIGEST, 30), Err(Denied));
                }
            }
        }
    }

    #[test]
    fn exclusive_expiry_and_spent_attempts_survive_rollback() {
        let mut guard = issued();
        assert_eq!(guard.verify_for(actor(), live(), DIGEST, 70), Err(Denied));
        assert_eq!(guard.verify_for(actor(), live(), DIGEST, 69), Err(Denied));
        let mut guard = issued();
        assert_eq!(guard.verify_for(actor(), live(), [0; 32], 12), Err(Denied));
        assert_eq!(guard.verify_for(actor(), live(), DIGEST, 11), Err(Denied));
        let mut wrong = DIGEST;
        wrong[31] ^= 1;
        let denied = guard.verify_for(actor(), live(), wrong, 12).unwrap_err();
        assert_eq!(format!("{denied:?}"), "Denied");
        assert_eq!(guard.verify_for(actor(), live(), DIGEST, 13), Err(Denied));
        let mut last = issued();
        assert_eq!(last.verify_for(actor(), live(), wrong, 10), Err(Denied));
        assert_eq!(last.verify_for(actor(), live(), DIGEST, 10), Ok(()));
    }

    #[test]
    fn resend_replaces_only_at_deadline_and_never_revives_old_serials() {
        let mut next = live();
        next.binding.token_id = 5;
        next.recovery = "new@another.example";
        for status in [
            Status::Pending,
            Status::Consumed,
            Status::Revoked,
            Status::Expired,
        ] {
            let mut guard = issued();
            guard.observe(live().binding, status);
            assert_eq!(guard.issue_for(actor(), next, [8; 32], 19), Err(Denied));
            assert_eq!(guard.issue_for(actor(), next, [8; 32], 20), Ok(()));
            guard.observe(live().binding, Status::Revoked);
            assert_eq!(guard.verify_for(actor(), live(), DIGEST, 20), Err(Denied));
            assert_eq!(guard.verify_for(actor(), next, DIGEST, 20), Err(Denied));
            assert_eq!(guard.verify_for(actor(), next, [8; 32], 20), Ok(()));
            assert_eq!(guard.issue_for(actor(), live(), DIGEST, 100), Err(Denied));
        }
    }

    #[test]
    fn cooldown_outlives_expiry_and_generation_changes() {
        let mut guard = RecoveryEmailVerifyGuard::new(
            1,
            Policy {
                ttl_secs: 5,
                ..POLICY
            },
        )
        .unwrap();
        guard.issue_for(actor(), live(), DIGEST, 0).unwrap();
        let mut changed = live();
        changed.binding.generation = Generation(4);
        changed.binding.token_id = 5;
        let fresh = Actor {
            generation: Generation(4),
            ..actor()
        };
        assert_eq!(guard.verify_for(actor(), live(), DIGEST, 5), Err(Denied));
        assert_eq!(guard.issue_for(fresh, changed, [8; 32], 9), Err(Denied));
        assert_eq!(guard.issue_for(fresh, changed, [8; 32], 10), Ok(()));
        assert_eq!(guard.verify_for(actor(), changed, [8; 32], 10), Err(Denied));
        assert_eq!(guard.verify_for(fresh, changed, [8; 32], 10), Ok(()));
    }

    #[test]
    fn capacity_keeps_live_tokens_and_unfinished_cooldowns() {
        let other = ActorId::new(6).unwrap();
        let mut next = live();
        next.binding.user_id = other;
        next.binding.token_id = 5;
        let second = || Actor {
            user_id: other,
            ..actor()
        };
        let mut guard = issued();
        assert_eq!(guard.issue_for(second(), next, [8; 32], 15), Err(Denied));
        assert_eq!(guard.verify_for(actor(), live(), DIGEST, 15), Ok(()));
        assert_eq!(guard.issue_for(second(), next, [8; 32], 19), Err(Denied));
        assert_eq!(guard.issue_for(second(), next, [8; 32], 20), Ok(()));
        let mut guard = issued();
        assert_eq!(guard.issue_for(second(), next, [8; 32], 69), Err(Denied));
        assert_eq!(guard.issue_for(second(), next, [8; 32], 70), Ok(()));
        assert_eq!(guard.slots.len(), 1);
    }

    #[test]
    fn invalid_policies_digests_and_time_do_not_allocate_or_spend() {
        assert!(RecoveryEmailVerifyGuard::new(0, POLICY).is_err());
        for policy in [
            Policy {
                ttl_secs: 0,
                ..POLICY
            },
            Policy {
                ttl_secs: MAX_TTL_SECS + 1,
                ..POLICY
            },
            Policy {
                resend_cooldown_secs: 0,
                ..POLICY
            },
            Policy {
                resend_cooldown_secs: MAX_COOLDOWN_SECS + 1,
                ..POLICY
            },
            Policy {
                max_attempts: 0,
                ..POLICY
            },
            Policy {
                max_attempts: MAX_ATTEMPTS + 1,
                ..POLICY
            },
            Policy {
                capacity: 0,
                ..POLICY
            },
            Policy {
                capacity: MAX_USERS_PER_TENANT + 1,
                ..POLICY
            },
        ] {
            assert!(RecoveryEmailVerifyGuard::new(1, policy).is_err());
        }
        let policy = Policy {
            resend_cooldown_secs: 90,
            ..POLICY
        };
        let mut guard = RecoveryEmailVerifyGuard::new(1, policy).unwrap();
        for now in [-1, i64::MAX - 89, i64::MAX] {
            assert_eq!(guard.issue_for(actor(), live(), DIGEST, now), Err(Denied));
        }
        assert_eq!(guard.issue_for(actor(), live(), [0; 32], 0), Err(Denied));
        assert!(guard.slots.is_empty());
        assert_eq!(guard.issue_for(actor(), live(), DIGEST, 0), Ok(()));
        assert_eq!(guard.verify_for(actor(), live(), DIGEST, -1), Err(Denied));
        assert_eq!(guard.verify_for(actor(), live(), DIGEST, 0), Ok(()));
    }
}
