//! Single-use delta links under the directory source lease. Keep one exclusive
//! guard per connector generation. Supply fresh owner evidence independently of
//! the link. The owner validates the endpoint before use and commits checkpoint
//! changes, resync charges and fences with the sync effects (including fences
//! on refusal). After state loss require a new generation and a full sync.
//!
//! The link is opaque visible ASCII, already URL-encoded. Never decode, log or
//! follow it here. Keep the seal local alongside the protected checkpoint.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

pub const MAX_CURSOR_BYTES: usize = 64 * 1024;
pub const MAX_TTL_SECONDS: i64 = 86_400;
pub const MAX_FULL_RESYNCS: usize = 64;
pub const MAX_WINDOW_SECONDS: i64 = 86_400;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub connector_id: i64,
    /// Source generation, independent of the direct session generation.
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    Suspended,
    Revoked,
    Wiped,
    Cloned,
    Replay,
}

#[derive(Clone, Copy)]
pub enum Protection {
    LegalHold,
    Immutable,
    Locked,
}

/// All four limits are positive and inclusive. Time is in Unix seconds.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_cursor_bytes: usize,
    pub ttl_seconds: i64,
    pub max_full_resyncs: usize,
    pub window_seconds: i64,
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub protection: Option<Protection>,
    pub policy: Policy,
}

/// Neither the guard nor the seal supports Debug or ordinary byte equality.
pub struct Seal {
    pub digest_sha256: [u8; 32],
    pub mac: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidKey,
    InvalidPolicy,
    InvalidClock,
    Forbidden,
    InvalidCursor,
    InvalidSeal,
    Outstanding,
    NoCheckpoint,
    Expired,
    Replay,
    HistoryFull,
    AllocationFailed,
    ResyncLimit,
    Quarantined,
    Suspended,
    Revoked,
    Wiped,
    Cloned,
    LegalHold,
    Immutable,
    Locked,
}

use Denial::*;

// Exact security rows (including shared reads) of admin-identity's private
// roles::PERM_CLASSES. Unknown and unclassifiable grants have no entry.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    "compliance.write",
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

// Only sealed principals can supply this private projection.
struct Writer<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Writer<'_> {
    fn require_direct_user(
        &self,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let expected = "security";
        let [permission] = crate::IDENTITY_WRITE;
        if self.domain != Some(tenant)
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || self.guest
            || self.impersonated
            || self.agent
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || self.classes.is_none()
            || self
                .classes
                .is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(permission)
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Forbidden);
        }
        // An unrelated unrestricted role cannot lift an OU-only write.
        if (self.roles > 1 || self.admin_scope.is_none()) && !global_any(&crate::IDENTITY_WRITE) {
            return Err(Forbidden);
        }
        Ok(())
    }
}

fn authorize(user: &UserPrincipal, admin: &AdminPrincipal, tenant: i64) -> Result<(), Denial> {
    Writer {
        user: (user.user(), user.generation()),
        admin: (admin.actor(), admin.generation()),
        domain: user.domain_id(),
        guest: user.is_guest(),
        impersonated: user.impersonator().is_some(),
        agent: user.agent_grant_id().is_some(),
        admin_scope: admin.enforced_domain_scope(),
        roles: admin.role_group_ids().len(),
        unconfined: admin.is_unconfined(),
        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        permissions: admin.permissions(),
    }
    .require_direct_user(tenant, |keys| admin.global_any(keys))
}

type Hash = CtOutput<Sha256>;

fn ct(bytes: [u8; 32]) -> Hash {
    Hash::new(bytes.into())
}

fn cursor_digest(cursor: &[u8], max_bytes: usize) -> Result<Hash, Denial> {
    if !(1..=max_bytes).contains(&cursor.len()) || !cursor.iter().all(u8::is_ascii_graphic) {
        return Err(InvalidCursor);
    }
    let digest = Hash::new(Sha256::digest(cursor));
    if digest == ct([0; 32]) {
        return Err(InvalidCursor);
    }
    Ok(digest)
}

struct Pin {
    digest: Hash,
    mac: Hash,
    issued_at: i64,
    expires_at: i64,
}

// Reclaim expired entries only when the new entry and clock can commit
// together. An expired slot already provides the capacity for one push.
fn push_live<T>(
    entries: &mut Vec<T>,
    entry: T,
    limit: usize,
    full: Denial,
    keep: impl Fn(&T) -> bool,
) -> Result<(), Denial> {
    let active = entries.iter().filter(|item| keep(item)).count();
    if active >= limit {
        return Err(full);
    }
    if active == entries.len() {
        entries.try_reserve(1).map_err(|_| AllocationFailed)?;
    } else {
        entries.retain(keep);
    }
    entries.push(entry);
    Ok(())
}

enum Phase {
    Initial,
    Pending,
    Consumed,
    Expired,
    FullResync,
}

pub struct Guard {
    binding: Binding,
    terminal: Option<Denial>,
    last_now: i64,
    inner: Sha256,
    outer: Sha256,
    sequence: u64,
    phase: Phase,
    // Only the last pin in Pending can be spent. Retain older pins until
    // expiry so neither a spent seal nor reissued bytes can advance the stream.
    pins: Vec<Pin>,
    resync_deadlines: Vec<i64>,
}

impl Guard {
    /// Supply a dedicated random key for a fresh source generation.
    pub fn new(binding: Binding, key: &[u8; 32]) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.connector_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(InvalidBinding);
        }
        if ct(*key) == ct([0; 32]) {
            return Err(InvalidKey);
        }
        // RFC 2104, fixed 32-byte key, as in ldap_delta_cookie_guard.
        let padded = |pad| {
            let mut block = [pad; 64];
            for (slot, byte) in block.iter_mut().zip(key) {
                *slot ^= byte;
            }
            Sha256::new().chain_update(block)
        };
        Ok(Self {
            binding,
            terminal: None,
            last_now: 0,
            inner: padded(0x36)
                .chain_update(b"setjoin/dirsync/delta-cursor/v1\0")
                .chain_update(binding.tenant_id.to_be_bytes())
                .chain_update(binding.connector_id.to_be_bytes())
                .chain_update(binding.generation.0.to_be_bytes()),
            outer: padded(0x5c),
            sequence: 0,
            phase: Phase::Initial,
            pins: Vec::new(),
            resync_deadlines: Vec::new(),
        })
    }

    fn mac(&self, sequence: u64, now: i64, expires_at: i64, digest: &Hash) -> Hash {
        let inner = self
            .inner
            .clone()
            .chain_update(sequence.to_be_bytes())
            .chain_update(now.to_be_bytes())
            .chain_update(expires_at.to_be_bytes())
            .chain_update(digest.clone().into_bytes())
            .finalize();
        Hash::new(self.outer.clone().chain_update(inner).finalize())
    }

    /// Clockless trusted observation. Success alone grants no access.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match (live.protection, live.state) {
            (Some(Protection::LegalHold), _) => LegalHold,
            (Some(Protection::Immutable), _) => Immutable,
            (Some(Protection::Locked), _) => Locked,
            (None, State::Revoked) => Revoked,
            (None, State::Suspended) => Suspended,
            (None, State::Wiped) => Wiped,
            (None, State::Cloned) => Cloned,
            (None, State::Replay) => Replay,
            (None, State::Active | State::Quarantined) => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    fn check(
        &mut self,
        live: Live,
        now: i64,
        access: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(InvalidClock);
        }
        let policy = live.policy;
        if !(1..=MAX_CURSOR_BYTES).contains(&policy.max_cursor_bytes)
            || !(1..=MAX_TTL_SECONDS).contains(&policy.ttl_seconds)
            || !(1..=MAX_FULL_RESYNCS).contains(&policy.max_full_resyncs)
            || !(1..=MAX_WINDOW_SECONDS).contains(&policy.window_seconds)
        {
            return Err(InvalidPolicy);
        }
        if matches!(live.state, State::Quarantined) {
            return Err(Quarantined);
        }
        access(self.binding.tenant_id)?;
        // A shorter live TTL may expire a pin even if the caller presents
        // malformed bytes. A later policy change must never revive it.
        if matches!(self.phase, Phase::Pending) {
            let pin = self.pins.last().ok_or(NoCheckpoint)?;
            let age = now.checked_sub(pin.issued_at).ok_or(InvalidClock)?;
            if now >= pin.expires_at || age >= policy.ttl_seconds {
                self.phase = Phase::Expired;
                self.last_now = now;
            }
        }
        Ok(())
    }

    /// Install only the link from a completed, authenticated sync. Issuing a
    /// link after a full sync does not by itself break a resync loop.
    pub fn issue(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        cursor: &[u8],
        now: i64,
    ) -> Result<Seal, Denial> {
        self.issue_with(live, cursor, now, |tenant| authorize(user, admin, tenant))
    }

    fn issue_with(
        &mut self,
        live: Live,
        cursor: &[u8],
        now: i64,
        access: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<Seal, Denial> {
        self.check(live, now, access)?;
        match self.phase {
            Phase::Pending => return Err(Outstanding),
            Phase::Expired => return Err(Expired),
            Phase::Initial | Phase::Consumed | Phase::FullResync => {}
        }
        let sequence = self.sequence.checked_add(1).ok_or(HistoryFull)?;
        let expires_at = now
            .checked_add(live.policy.ttl_seconds)
            .ok_or(InvalidClock)?;
        let digest = cursor_digest(cursor, live.policy.max_cursor_bytes)?;
        let mac = self.mac(sequence, now, expires_at, &digest);
        if mac == ct([0; 32]) {
            return Err(InvalidSeal);
        }

        let mut repeated = false;
        for pin in &self.pins {
            repeated |= (now < pin.expires_at) & (pin.digest == digest);
        }
        if repeated {
            self.terminal = Some(Replay);
            return Err(Replay);
        }
        let seal = Seal {
            digest_sha256: digest.clone().into_bytes().into(),
            mac: mac.clone().into_bytes().into(),
        };
        let pin = Pin {
            digest,
            mac,
            issued_at: now,
            expires_at,
        };
        push_live(
            &mut self.pins,
            pin,
            crate::delta_token_replay_guard::MAX_HISTORY,
            HistoryFull,
            |pin| now < pin.expires_at,
        )?;
        if matches!(self.phase, Phase::Consumed) {
            self.resync_deadlines.clear();
        }
        self.sequence = sequence;
        self.last_now = now;
        self.phase = Phase::Pending;
        Ok(seal)
    }

    /// Authenticate the exact stored bytes and spend the pin before resuming.
    /// Expiry requires a charged full resync. No denial triggers one implicitly.
    pub fn consume(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        seal: &Seal,
        cursor: &[u8],
        now: i64,
    ) -> Result<(), Denial> {
        self.consume_with(live, seal, cursor, now, |tenant| {
            authorize(user, admin, tenant)
        })
    }

    fn consume_with(
        &mut self,
        live: Live,
        seal: &Seal,
        cursor: &[u8],
        now: i64,
        access: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.check(live, now, access)?;
        let digest = cursor_digest(cursor, live.policy.max_cursor_bytes)?;
        let tag = ct(seal.mac);
        let supplied = ct(seal.digest_sha256);
        let valid = (tag != ct([0; 32])) & (supplied != ct([0; 32])) & (supplied == digest);
        let (current, previous) = self.pins.split_last().ok_or(NoCheckpoint)?;
        let matches_pin = |pin: &Pin| (pin.digest == digest) & (pin.mac == tag);
        let mut spent = false;
        for pin in previous {
            spent |= matches_pin(pin);
        }
        let latest = matches_pin(current);
        if !(valid & (spent | latest)) {
            return Err(InvalidSeal);
        }
        if spent || matches!(self.phase, Phase::Consumed | Phase::FullResync) {
            self.terminal = Some(Replay);
            return Err(Replay);
        }
        if !matches!(self.phase, Phase::Pending) {
            return Err(Expired);
        }
        self.last_now = now;
        self.phase = Phase::Consumed;
        Ok(())
    }

    /// Charge every attempted full sync before starting work, including retries.
    /// Each charge lasts for its original window, even if live policy changes.
    /// Only a completed incremental sync (consume then issue) resets the streak.
    pub fn trigger_full_resync(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        now: i64,
    ) -> Result<(), Denial> {
        self.resync_with(live, now, |tenant| authorize(user, admin, tenant))
    }

    fn resync_with(
        &mut self,
        live: Live,
        now: i64,
        access: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.check(live, now, access)?;
        let deadline = now
            .checked_add(live.policy.window_seconds)
            .ok_or(InvalidClock)?;
        push_live(
            &mut self.resync_deadlines,
            deadline,
            live.policy.max_full_resyncs,
            ResyncLimit,
            |&end| now < end,
        )?;
        self.phase = Phase::FullResync;
        self.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7; 32];
    const CURSOR: &[u8] = b"a%2F";
    const LIVE: Live = Live {
        binding: Binding {
            tenant_id: 11,
            connector_id: 22,
            generation: Generation(33),
        },
        state: State::Active,
        protection: None,
        policy: Policy {
            max_cursor_bytes: 4,
            ttl_seconds: 60,
            max_full_resyncs: 2,
            window_seconds: 10,
        },
    };

    fn guard() -> Guard {
        Guard::new(LIVE.binding, &KEY).unwrap()
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, LIVE.binding.tenant_id);
        Ok(())
    }

    fn pending() -> (Guard, Seal) {
        let mut g = guard();
        let seal = g.issue_with(LIVE, CURSOR, 100, allow).unwrap();
        (g, seal)
    }

    #[test]
    fn hmac_vector_and_single_use_at_exclusive_expiry() {
        let (mut g, seal) = pending();
        // Independent HMAC-SHA256 over the domain separator, six big-endian
        // integers (11, 22, 33, 1, 100, 160) and the raw digest of a%2F.
        assert_eq!(
            seal.mac,
            [
                97, 214, 218, 145, 70, 154, 192, 236, 120, 171, 6, 223, 157, 70, 36, 167, 7, 176,
                157, 29, 8, 21, 121, 170, 73, 176, 161, 169, 221, 6, 191, 40,
            ]
        );
        assert_eq!(
            g.issue_with(LIVE, b"next", 150, allow).err(),
            Some(Outstanding)
        );
        assert_eq!(g.consume_with(LIVE, &seal, CURSOR, 159, allow), Ok(()));
        assert_eq!(g.consume_with(LIVE, &seal, CURSOR, 159, allow), Err(Replay));
        assert_eq!(g.observe(LIVE), Err(Replay));
    }

    #[test]
    fn positive_ids_generation_and_nonzero_key() {
        for binding in [
            Binding {
                tenant_id: -1,
                ..LIVE.binding
            },
            Binding {
                connector_id: 0,
                ..LIVE.binding
            },
            Binding {
                generation: Generation(0),
                ..LIVE.binding
            },
        ] {
            assert!(matches!(Guard::new(binding, &KEY), Err(InvalidBinding)));
        }
        assert!(matches!(
            Guard::new(LIVE.binding, &[0; 32]),
            Err(InvalidKey)
        ));
    }

    #[test]
    fn binding_precedes_fences_and_seals_are_not_portable() {
        let (mut g, seal) = pending();
        for binding in [
            Binding {
                tenant_id: 12,
                ..LIVE.binding
            },
            Binding {
                connector_id: 23,
                ..LIVE.binding
            },
            Binding {
                generation: Generation(34),
                ..LIVE.binding
            },
        ] {
            let foreign = Live { binding, ..LIVE };
            let stop = Live {
                state: State::Suspended,
                ..foreign
            };
            assert_eq!(g.observe(stop), Err(InvalidBinding));
            let mut other = Guard::new(binding, &KEY).unwrap();
            other.issue_with(foreign, CURSOR, 100, |_| Ok(())).unwrap();
            assert_eq!(
                other.consume_with(foreign, &seal, CURSOR, 100, |_| Ok(())),
                Err(InvalidSeal)
            );
            assert_eq!(other.observe(stop), Err(Suspended));
            assert_eq!(other.observe(LIVE), Err(InvalidBinding));
        }
        assert_eq!(g.consume_with(LIVE, &seal, CURSOR, 100, allow), Ok(()));
    }

    #[test]
    fn matching_observations_latch_before_policy_time_and_principals() {
        for (state, protection, reason) in [
            (State::Suspended, None, Suspended),
            (State::Revoked, None, Revoked),
            (State::Wiped, None, Wiped),
            (State::Cloned, None, Cloned),
            (State::Replay, None, Replay),
            (State::Revoked, Some(Protection::LegalHold), LegalHold),
            (State::Revoked, Some(Protection::Immutable), Immutable),
            (State::Revoked, Some(Protection::Locked), Locked),
        ] {
            let (mut g, seal) = pending();
            let mut stop = Live {
                state,
                protection,
                ..LIVE
            };
            stop.policy.ttl_seconds = 0;
            assert_eq!(
                g.consume_with(stop, &seal, &[], -1, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(g.observe(LIVE), Err(reason));
            assert_eq!(
                g.issue_with(LIVE, &[], i64::MAX, |_| unreachable!()).err(),
                Some(reason)
            );
            let paused = Live {
                state: State::Quarantined,
                ..LIVE
            };
            assert_eq!(g.resync_with(paused, -1, |_| unreachable!()), Err(reason));
            assert_eq!(g.last_now, 100);
        }
    }

    #[test]
    fn invalid_seals_and_unauthorized_attempts_cannot_spend_or_fence() {
        let (mut g, seal) = pending();
        let mut wrong_mac = seal.mac;
        wrong_mac[31] ^= 1;
        let other = Guard::new(LIVE.binding, &[8; 32])
            .unwrap()
            .issue_with(LIVE, CURSOR, 100, allow)
            .unwrap();
        for invalid in [
            Seal {
                mac: [0; 32],
                ..seal
            },
            Seal {
                digest_sha256: [0; 32],
                ..seal
            },
            Seal {
                mac: wrong_mac,
                ..seal
            },
            Seal {
                digest_sha256: [1; 32],
                ..seal
            },
            other,
        ] {
            assert_eq!(
                g.consume_with(LIVE, &invalid, CURSOR, 150, allow),
                Err(InvalidSeal)
            );
        }
        assert_eq!(
            g.consume_with(LIVE, &seal, b"a/", 150, allow),
            Err(InvalidSeal)
        );
        assert_eq!(
            g.consume_with(LIVE, &seal, CURSOR, 160, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        let paused = Live {
            state: State::Quarantined,
            ..LIVE
        };
        assert_eq!(
            g.consume_with(paused, &seal, CURSOR, 150, allow),
            Err(Quarantined)
        );
        assert_eq!(g.consume_with(LIVE, &seal, CURSOR, 100, allow), Ok(()));
    }

    #[test]
    fn policy_and_clock_errors_preserve_pin_budget_and_watermark() {
        let (mut g, seal) = pending();
        let p = LIVE.policy;
        for policy in [
            Policy {
                max_cursor_bytes: 0,
                ..p
            },
            Policy {
                max_cursor_bytes: MAX_CURSOR_BYTES + 1,
                ..p
            },
            Policy {
                max_full_resyncs: 0,
                ..p
            },
            Policy {
                max_full_resyncs: MAX_FULL_RESYNCS + 1,
                ..p
            },
            Policy {
                ttl_seconds: -1,
                ..p
            },
            Policy {
                ttl_seconds: MAX_TTL_SECONDS + 1,
                ..p
            },
            Policy {
                window_seconds: 0,
                ..p
            },
            Policy {
                window_seconds: MAX_WINDOW_SECONDS + 1,
                ..p
            },
        ] {
            let invalid = Live { policy, ..LIVE };
            assert_eq!(
                g.resync_with(invalid, 200, |_| unreachable!()),
                Err(InvalidPolicy)
            );
            assert_eq!(
                g.consume_with(invalid, &seal, CURSOR, 200, allow),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 99, i64::MAX] {
            assert_eq!(
                g.resync_with(LIVE, now, |_| unreachable!()),
                Err(InvalidClock)
            );
            assert_eq!(
                g.consume_with(LIVE, &seal, CURSOR, now, allow),
                Err(InvalidClock)
            );
        }
        assert_eq!(g.last_now, 100);
        assert!(g.resync_deadlines.is_empty());
        assert_eq!(g.consume_with(LIVE, &seal, CURSOR, 100, allow), Ok(()));
        g.sequence = u64::MAX;
        assert_eq!(
            g.issue_with(LIVE, b"next", 101, allow).err(),
            Some(HistoryFull)
        );
        assert_eq!(g.last_now, 100);
    }

    #[test]
    fn encoded_links_have_inclusive_byte_limits_and_no_invisible_text() {
        let mut g = guard();
        for invalid in [
            b"".as_slice(),
            b"12345",
            b"a b",
            b"\x0c",
            b"\x7f",
            b"\x80",
            b"\t",
        ] {
            assert_eq!(
                g.issue_with(LIVE, invalid, 0, allow).err(),
                Some(InvalidCursor)
            );
        }
        let mut live = LIVE;
        live.policy.max_cursor_bytes = MAX_CURSOR_BYTES;
        for ch in [
            '\u{a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{202e}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let text = format!("a{ch}b");
            assert_eq!(
                g.issue_with(live, text.as_bytes(), 0, allow).err(),
                Some(InvalidCursor)
            );
        }
        let bytes = vec![b'x'; MAX_CURSOR_BYTES];
        let seal = g.issue_with(live, &bytes, 0, allow).unwrap();
        assert_eq!(
            g.consume_with(LIVE, &seal, &bytes, 0, allow),
            Err(InvalidCursor)
        );
        assert_eq!(g.consume_with(live, &seal, &bytes, 0, allow), Ok(()));
    }

    #[test]
    fn expiry_cannot_be_extended_or_undone_without_charging_a_resync() {
        for (ttl_seconds, now) in [(MAX_TTL_SECONDS, 160), (1, 101)] {
            let (mut g, seal) = pending();
            let mut live = LIVE;
            live.policy.ttl_seconds = ttl_seconds;
            assert_eq!(
                g.consume_with(live, &seal, CURSOR, now, allow),
                Err(Expired)
            );
            assert_eq!(
                g.consume_with(LIVE, &seal, CURSOR, now, allow),
                Err(Expired)
            );
            assert_eq!(g.issue_with(LIVE, b"next", now, allow).err(), Some(Expired));
            assert_eq!(g.resync_with(LIVE, now, allow), Ok(()));
            assert_eq!(g.resync_deadlines.len(), 1);
            assert!(g.issue_with(LIVE, b"next", now, allow).is_ok());
        }
    }

    #[test]
    fn full_history_refuses_atomically_then_reuses_expired_slots() {
        let (mut g, seal) = pending();
        g.consume_with(LIVE, &seal, CURSOR, 100, allow).unwrap();
        let limit = crate::delta_token_replay_guard::MAX_HISTORY;
        g.pins.resize_with(limit, || Pin {
            digest: ct([2; 32]),
            mac: ct([3; 32]),
            issued_at: 100,
            expires_at: 160,
        });
        assert_eq!(
            g.issue_with(LIVE, b"next", 159, allow).err(),
            Some(HistoryFull)
        );
        assert_eq!((g.last_now, g.sequence, g.pins.len()), (100, 1, limit));
        let next = g.issue_with(LIVE, b"next", 160, allow).unwrap();
        assert_eq!(g.pins.len(), 1);
        assert_eq!(g.consume_with(LIVE, &next, b"next", 160, allow), Ok(()));
    }

    #[test]
    fn tightened_ttl_survives_a_malformed_presentation() {
        let (mut g, seal) = pending();
        let mut short = LIVE;
        short.policy.ttl_seconds = 1;
        assert_eq!(
            g.consume_with(short, &seal, &[], 101, allow),
            Err(InvalidCursor)
        );
        assert_eq!(
            g.consume_with(LIVE, &seal, CURSOR, 100, allow),
            Err(InvalidClock)
        );
        assert_eq!(
            g.consume_with(LIVE, &seal, CURSOR, 101, allow),
            Err(Expired)
        );
    }

    #[test]
    fn only_a_completed_delta_breaks_a_resync_loop() {
        let mut g = guard();
        assert_eq!(g.resync_with(LIVE, 0, allow), Ok(()));
        g.issue_with(LIVE, b"one", 1, allow).unwrap();
        assert_eq!(g.resync_with(LIVE, 2, allow), Ok(()));
        let two = g.issue_with(LIVE, b"two", 3, allow).unwrap();
        assert_eq!(g.resync_with(LIVE, 3, allow), Err(ResyncLimit));
        assert_eq!(g.consume_with(LIVE, &two, b"two", 4, allow), Ok(()));
        assert_eq!(g.resync_with(LIVE, 4, allow), Err(ResyncLimit));
        assert_eq!(g.issue_with(LIVE, b"", 4, allow).err(), Some(InvalidCursor));
        assert_eq!(g.resync_with(LIVE, 4, allow), Err(ResyncLimit));
        g.issue_with(LIVE, b"done", 5, allow).unwrap();
        assert_eq!(g.resync_with(LIVE, 5, allow), Ok(()));
        assert_eq!(g.resync_deadlines.len(), 1);
    }

    #[test]
    fn sliding_window_expires_individual_charges_without_refresh_on_denial() {
        let mut g = guard();
        assert_eq!(g.resync_with(LIVE, 0, allow), Ok(()));
        assert_eq!(g.resync_with(LIVE, 9, allow), Ok(()));
        let mut shorter = LIVE;
        shorter.policy.window_seconds = 1;
        assert_eq!(g.resync_with(shorter, 9, allow), Err(ResyncLimit));
        assert_eq!(g.resync_with(shorter, 10, allow), Ok(()));
        assert_eq!(g.resync_with(LIVE, 10, allow), Err(ResyncLimit));
        assert_eq!(g.resync_with(LIVE, 11, allow), Ok(()));
        assert_eq!(g.resync_with(LIVE, 18, allow), Err(ResyncLimit));
        assert_eq!(g.resync_with(LIVE, 19, allow), Ok(()));
        assert_eq!(g.resync_deadlines.len(), 2);
    }

    #[test]
    fn spent_bytes_and_seals_are_fenced_locally_and_history_is_reclaimed() {
        let (mut g, seal) = pending();
        g.consume_with(LIVE, &seal, CURSOR, 101, allow).unwrap();
        g.issue_with(LIVE, b"next", 101, allow).unwrap();
        assert_eq!(g.consume_with(LIVE, &seal, CURSOR, 102, allow), Err(Replay));
        assert_eq!(g.resync_with(LIVE, 103, allow), Err(Replay));

        let (mut g, _) = pending();
        g.resync_with(LIVE, 101, allow).unwrap();
        assert_eq!(g.issue_with(LIVE, CURSOR, 101, allow).err(), Some(Replay));
        assert_eq!(g.observe(LIVE), Err(Replay));

        let (mut g, seal) = pending();
        g.resync_with(LIVE, 160, allow).unwrap();
        let fresh = g.issue_with(LIVE, CURSOR, 160, allow).unwrap();
        assert_eq!(g.pins.len(), 1);
        assert_eq!(
            g.consume_with(LIVE, &seal, CURSOR, 160, allow),
            Err(InvalidSeal)
        );
        assert_eq!(g.consume_with(LIVE, &fresh, CURSOR, 160, allow), Ok(()));
    }

    #[test]
    fn direct_same_tenant_actor_and_exact_security_grants_are_mandatory() {
        let tenant = LIVE.binding.tenant_id;
        let actor = ActorId::new(1).unwrap();
        let principal = (actor, Generation(5));
        let classes = BTreeSet::from(["security".to_owned()]);
        let permissions = BTreeSet::from(["identity.write".to_owned(), "users.read".to_owned()]);
        let base = || Writer {
            user: principal,
            admin: principal,
            domain: Some(tenant),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(tenant),
            roles: 1,
            unconfined: true,
            classes: Some(&classes),
            permissions: &permissions,
        };
        let zero = (actor, Generation(0));
        for invalid in [
            Writer {
                user: zero,
                admin: zero,
                ..base()
            },
            Writer {
                admin: (actor, Generation(6)),
                ..base()
            },
            Writer {
                admin: (ActorId::new(2).unwrap(), principal.1),
                ..base()
            },
            Writer {
                guest: true,
                ..base()
            },
            Writer {
                impersonated: true,
                ..base()
            },
            Writer {
                agent: true,
                ..base()
            },
            Writer {
                domain: None,
                ..base()
            },
            Writer {
                domain: Some(12),
                ..base()
            },
            Writer {
                admin_scope: Some(12),
                ..base()
            },
            Writer { roles: 0, ..base() },
            Writer {
                unconfined: false,
                ..base()
            },
            Writer {
                classes: None,
                ..base()
            },
        ] {
            assert_eq!(
                invalid.require_direct_user(tenant, |_| unreachable!()),
                Err(Forbidden)
            );
        }
        for names in [
            vec![],
            vec!["system"],
            vec!["Security"],
            vec!["security", "audit"],
        ] {
            let set = names.into_iter().map(String::from).collect();
            let bad = Writer {
                classes: Some(&set),
                ..base()
            };
            assert_eq!(bad.require_direct_user(tenant, |_| true), Err(Forbidden));
        }
        for grant in [
            "users.impersonate",
            "users.create",
            "identity.write.extra",
            "identity.*",
            "audit.read",
        ] {
            let set = BTreeSet::from(["identity.write".to_owned(), grant.to_owned()]);
            let bad = Writer {
                permissions: &set,
                ..base()
            };
            assert_eq!(bad.require_direct_user(tenant, |_| true), Err(Forbidden));
        }
        let reads = BTreeSet::from(["users.read".to_owned()]);
        let reader = Writer {
            permissions: &reads,
            ..base()
        };
        assert_eq!(reader.require_direct_user(tenant, |_| true), Err(Forbidden));
        assert_eq!(base().require_direct_user(tenant, |_| false), Ok(()));
        for (roles, admin_scope) in [(1, None), (2, Some(tenant)), (2, None)] {
            let mixed = Writer {
                roles,
                admin_scope,
                ..base()
            };
            assert_eq!(mixed.require_direct_user(tenant, |_| false), Err(Forbidden));
            assert_eq!(
                mixed.require_direct_user(tenant, |keys| keys == ["identity.write"]),
                Ok(())
            );
        }
    }
}
