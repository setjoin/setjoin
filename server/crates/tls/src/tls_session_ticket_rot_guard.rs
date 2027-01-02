//! Opt-in TLS 1.3 STEK rotation and single-use tickets (RFC 8446 §§4.6.1, 8.1).
//! Serialize all acceptors for a tenant through one guard. Supply trusted local
//! listener bindings, Unix seconds and independent SHA-256 fingerprints. The
//! host authenticates tickets and PSK binders and verifies fresh DHE before
//! resumption. Never use peer assertions as key or terminal evidence.
//!
//! Install only fresh keys. Record issuance before sending a ticket and consume
//! it before dispatch. The host owns key erasure and must mirror retirements,
//! discard outstanding tickets on state loss and start with fresh generations
//! and keys. This guard neither handles secrets nor changes rustls's Ticketer.
#![forbid(unsafe_code)]

use crate::session_resume_cap_guard::MAX_TICKETS_PER_TENANT;
use crate::tls13_zero_rtt_replay_guard::MAX_ENDPOINTS_PER_TENANT;
use crate::tls_session_ticket_key_guard::{Checks, MAX_EPOCHS_PER_TENANT};

/// Local ceiling, stricter than RFC 8446's seven days.
pub const MAX_TICKET_LIFETIME_SECS: u32 = 86_400;
/// Includes the issuer.
pub const MAX_DECRYPTION_KEYS: usize = 2;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Generation(pub u64);

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub listener_id: u64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_ticket_lifetime_secs: u32,
    pub max_decryption_keys: usize,
    /// Exclusive issuer age limit. Reloads cannot extend an installed key.
    pub rotation_secs: u32,
}

#[derive(Clone, Copy)]
pub struct Pins {
    pub key_id_sha256: [u8; 32],
    pub key_material_sha256: [u8; 32],
}

/// Hash the complete opaque identity. Authenticate the issuance timestamp
/// inside the ticket so reclaiming expired entries cannot reopen them.
#[derive(Clone, Copy)]
pub struct Ticket {
    pub pins: Pins,
    pub ticket_sha256: [u8; 32],
    pub issued_at: i64,
}

#[derive(Clone, Copy)]
pub enum Operation {
    Rotate(Pins),
    Issue { ticket: Ticket, lifetime_secs: u32 },
    Resume(Ticket),
}

#[derive(Clone, Copy, Default)]
pub enum State {
    Active,
    Quarantined,
    #[default]
    Unknown,
}

/// Independent trusted signals. Compromise and revocation cover the whole
/// listener generation. A replay report covers only the exact issued ticket.
#[derive(Clone, Copy, Default)]
pub struct Evidence {
    pub state: State,
    pub compromised: bool,
    pub revoked: bool,
    pub replayed: Option<Ticket>,
}

/// Internal only. Return a uniform refusal to peers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    InvalidBinding,
    InvalidPolicy,
    InvalidClock,
    Unavailable,
    InvalidKey,
    ReusedKey,
    RotationRequired,
    InvalidTicket,
    InvalidLifetime,
    Replayed,
    Revoked,
    Compromised,
    Capacity,
}

struct Entry {
    digest: [u8; 32],
    issued_at: i64,
    expires_at: i64,
    terminal: Option<Denial>,
}

struct Key {
    pins: Pins,
    installed_at: i64,
    rotate_at: i64,
    tickets: Vec<Entry>,
}

struct Listener {
    binding: Binding,
    terminal: Option<Denial>,
    last_now: i64,
    issuer: Option<Key>,
    previous: Option<Key>,
    history: Vec<Pins>,
}

pub struct Guard<C> {
    tenant_id: i64,
    checks: C,
    listeners: Vec<Listener>,
    tickets_per_key: usize,
    epochs_per_listener: usize,
}

impl<C: Checks> Guard<C> {
    /// Use [`crate::tls_session_ticket_key_checks!`] in the host for full-width
    /// RustCrypto `CtOutput<Sha256>` comparisons, including zero and reuse.
    /// Partition both tenant budgets up front. Never evict a key fingerprint.
    pub fn new(
        tenant_id: i64,
        bindings: &[Binding],
        tickets_per_key: usize,
        checks: C,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0
            || !(1..=MAX_ENDPOINTS_PER_TENANT).contains(&bindings.len())
            || tickets_per_key == 0
            || bindings
                .len()
                .checked_mul(MAX_DECRYPTION_KEYS)
                .and_then(|n| n.checked_mul(tickets_per_key))
                .ok_or(Denial::InvalidPolicy)?
                > MAX_TICKETS_PER_TENANT
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut listeners = Vec::<Listener>::new();
        listeners
            .try_reserve_exact(bindings.len())
            .map_err(|_| Denial::Capacity)?;
        for &binding in bindings {
            binding.validate(tenant_id)?;
            if listeners
                .iter()
                .any(|l| l.binding.listener_id == binding.listener_id)
            {
                return Err(Denial::InvalidBinding);
            }
            listeners.push(Listener {
                binding,
                terminal: None,
                last_now: 0,
                issuer: None,
                previous: None,
                history: Vec::new(),
            });
        }
        Ok(Self {
            tenant_id,
            checks,
            listeners,
            tickets_per_key,
            epochs_per_listener: MAX_EPOCHS_PER_TENANT
                .checked_div(bindings.len())
                .ok_or(Denial::InvalidPolicy)?,
        })
    }

    /// Apply terminal evidence even without a clock, policy or usable request.
    /// Success here alone never authorizes key use.
    pub fn observe(&mut self, binding: Binding, evidence: Evidence) -> Result<(), Denial> {
        self.observe_bound(binding, evidence, None).map(|_| ())
    }

    fn observe_bound(
        &mut self,
        binding: Binding,
        evidence: Evidence,
        presentation: Option<Ticket>,
    ) -> Result<usize, Denial> {
        binding.validate(self.tenant_id)?;
        let (index, listener) = self
            .listeners
            .iter_mut()
            .enumerate()
            .find(|(_, l)| l.binding == binding)
            .ok_or(Denial::InvalidBinding)?;
        if evidence.compromised {
            listener.terminal = Some(Denial::Compromised);
        } else if evidence.revoked {
            listener.terminal.get_or_insert(Denial::Revoked);
        }
        if let Some(reason) = listener.terminal {
            return Err(reason);
        }
        if let Some(ticket) = evidence.replayed {
            listener.entry(&self.checks, &ticket)?.terminal = Some(Denial::Replayed);
            return Err(Denial::Replayed);
        }
        if let Some(ticket) = presentation {
            listener.entry(&self.checks, &ticket)?;
        }
        if !matches!(evidence.state, State::Active) {
            return Err(Denial::Unavailable);
        }
        Ok(index)
    }

    /// Rotation replaces the issuer atomically. Only the immediate predecessor
    /// may continue decrypting. Once rotation is due, rotate before any use.
    pub fn authorize(
        &mut self,
        binding: Binding,
        evidence: Evidence,
        policy: Policy,
        operation: Operation,
        now: i64,
    ) -> Result<(), Denial> {
        let presentation = match operation {
            Operation::Resume(ticket) => Some(ticket),
            _ => None,
        };
        let index = self.observe_bound(binding, evidence, presentation)?;
        let listener = self
            .listeners
            .get_mut(index)
            .ok_or(Denial::InvalidBinding)?;
        policy.check_clock(listener.last_now, now)?;
        // A rejected operation cannot undo trusted time or policy tightening.
        listener.advance(policy, now)?;
        match operation {
            Operation::Rotate(pins) => {
                self.validate_fresh(&pins)?;
                let listener = self
                    .listeners
                    .get_mut(index)
                    .ok_or(Denial::InvalidBinding)?;
                if listener.history.len() >= self.epochs_per_listener {
                    return Err(Denial::Capacity);
                }
                let key = Key::new(pins, policy, self.tickets_per_key, now)?;
                listener
                    .history
                    .try_reserve(1)
                    .map_err(|_| Denial::Capacity)?;
                // Commit only after all fallible allocation and clock checks.
                listener.history.push(pins);
                let old = listener.issuer.replace(key);
                if policy.max_decryption_keys == MAX_DECRYPTION_KEYS {
                    listener.previous = old;
                }
            }
            Operation::Issue {
                ticket,
                lifetime_secs,
            } => {
                let entry =
                    listener.prepare_issue(&self.checks, ticket, lifetime_secs, policy, now)?;
                let issuer = listener.current_issuer(now)?;
                issuer.insert(&self.checks, entry, self.tickets_per_key)?;
            }
            Operation::Resume(ticket) => {
                listener.current_issuer(now)?;
                // Recheck after expiry and policy retirement, then consume exactly once.
                listener.entry(&self.checks, &ticket)?.terminal = Some(Denial::Replayed);
            }
        }
        Ok(())
    }

    fn validate_fresh(&self, pins: &Pins) -> Result<(), Denial> {
        let id = &pins.key_id_sha256;
        let material = &pins.key_material_sha256;
        let checks = &self.checks;
        if checks.same_digest(id, &[0; 32])
            | checks.same_digest(material, &[0; 32])
            | checks.same_digest(id, material)
        {
            return Err(Denial::InvalidKey);
        }
        let mut reused = false;
        for prior in self.listeners.iter().flat_map(|l| &l.history) {
            reused |= checks.same_digest(id, &prior.key_id_sha256)
                | checks.same_digest(material, &prior.key_material_sha256)
                | checks.same_digest(id, &prior.key_material_sha256)
                | checks.same_digest(material, &prior.key_id_sha256);
        }
        if reused {
            return Err(Denial::ReusedKey);
        }
        Ok(())
    }
}

impl Binding {
    fn validate(self, tenant_id: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant_id || self.listener_id == 0 || self.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(())
    }
}

impl Pins {
    fn matches(&self, checks: &impl Checks, other: &Self) -> bool {
        checks.same_digest(&self.key_id_sha256, &other.key_id_sha256)
            & checks.same_digest(&self.key_material_sha256, &other.key_material_sha256)
    }
}

impl Policy {
    fn check_clock(self, last_now: i64, now: i64) -> Result<(), Denial> {
        if !(1..=MAX_TICKET_LIFETIME_SECS).contains(&self.max_ticket_lifetime_secs)
            || !(1..=self.max_ticket_lifetime_secs).contains(&self.rotation_secs)
            || !(1..=MAX_DECRYPTION_KEYS).contains(&self.max_decryption_keys)
        {
            return Err(Denial::InvalidPolicy);
        }
        if now < 0 || now < last_now {
            return Err(Denial::InvalidClock);
        }
        now.checked_add(i64::from(self.max_ticket_lifetime_secs))
            .ok_or(Denial::InvalidClock)?;
        Ok(())
    }
}

impl Key {
    fn new(pins: Pins, policy: Policy, capacity: usize, now: i64) -> Result<Self, Denial> {
        let rotate_at = now
            .checked_add(i64::from(policy.rotation_secs))
            .ok_or(Denial::InvalidClock)?;
        let mut tickets = Vec::new();
        tickets
            .try_reserve_exact(capacity)
            .map_err(|_| Denial::Capacity)?;
        Ok(Self {
            pins,
            installed_at: now,
            rotate_at,
            tickets,
        })
    }

    fn insert(
        &mut self,
        checks: &impl Checks,
        ticket: Entry,
        capacity: usize,
    ) -> Result<(), Denial> {
        let mut duplicate = false;
        for entry in &self.tickets {
            duplicate |= checks.same_digest(&entry.digest, &ticket.digest);
        }
        if duplicate {
            return Err(Denial::Replayed);
        }
        if self.tickets.len() >= capacity {
            return Err(Denial::Capacity);
        }
        self.tickets.push(ticket);
        Ok(())
    }
}

impl Listener {
    fn current_issuer(&mut self, now: i64) -> Result<&mut Key, Denial> {
        let issuer = self.issuer.as_mut().ok_or(Denial::InvalidKey)?;
        if now >= issuer.rotate_at {
            return Err(Denial::RotationRequired);
        }
        Ok(issuer)
    }

    fn prepare_issue(
        &self,
        checks: &impl Checks,
        ticket: Ticket,
        lifetime_secs: u32,
        policy: Policy,
        now: i64,
    ) -> Result<Entry, Denial> {
        let issuer = self.issuer.as_ref().ok_or(Denial::InvalidKey)?;
        if !issuer.pins.matches(checks, &ticket.pins) {
            return Err(Denial::InvalidKey);
        }
        if !(1..=policy.max_ticket_lifetime_secs).contains(&lifetime_secs) {
            return Err(Denial::InvalidLifetime);
        }
        if ticket.issued_at != now || checks.same_digest(&ticket.ticket_sha256, &[0; 32]) {
            return Err(Denial::InvalidTicket);
        }
        Ok(Entry {
            digest: ticket.ticket_sha256,
            issued_at: now,
            expires_at: now
                .checked_add(i64::from(lifetime_secs))
                .ok_or(Denial::InvalidClock)?,
            terminal: None,
        })
    }

    // Scan both slots and all registered identities before reading a fence.
    fn entry(&mut self, checks: &impl Checks, ticket: &Ticket) -> Result<&mut Entry, Denial> {
        let mut found = None;
        for key in self.issuer.iter_mut().chain(&mut self.previous) {
            let matches = key.pins.matches(checks, &ticket.pins);
            for entry in &mut key.tickets {
                if matches
                    & checks.same_digest(&entry.digest, &ticket.ticket_sha256)
                    & (entry.issued_at == ticket.issued_at)
                {
                    found = Some(entry);
                }
            }
        }
        let entry = found.ok_or(Denial::InvalidTicket)?;
        match entry.terminal {
            Some(reason) => Err(reason),
            None => Ok(entry),
        }
    }

    fn advance(&mut self, policy: Policy, now: i64) -> Result<(), Denial> {
        if let Some(issuer) = &mut self.issuer {
            let deadline = issuer
                .installed_at
                .checked_add(i64::from(policy.rotation_secs))
                .ok_or(Denial::InvalidClock)?;
            issuer.rotate_at = issuer.rotate_at.min(deadline);
        }
        self.last_now = now;
        if policy.max_decryption_keys == 1 {
            self.previous = None;
        }
        for key in self.issuer.iter_mut().chain(&mut self.previous) {
            // Keep a withdrawn identity until its original expiry. A policy
            // change in the issuance second must not release a replay fence.
            key.tickets.retain(|t| t.expires_at > now);
            for ticket in &mut key.tickets {
                let lifetime = ticket.expires_at.checked_sub(ticket.issued_at);
                if lifetime.is_none_or(|ttl| ttl > i64::from(policy.max_ticket_lifetime_secs)) {
                    ticket.terminal.get_or_insert(Denial::InvalidTicket);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::Operation::{Issue, Resume, Rotate};
    use super::*;
    use std::cell::Cell;

    // Count calls to the host primitive. The production adapter is generated
    // by tls_session_ticket_key_checks! in the RustCrypto-enabled host.
    #[derive(Default)]
    struct TestChecks(Cell<usize>);

    impl Checks for TestChecks {
        fn same_digest(&self, a: &[u8; 32], b: &[u8; 32]) -> bool {
            self.0.set(self.0.get() + 1);
            a == b
        }

        fn sha256(&self, _: &[u8]) -> [u8; 32] {
            unreachable!("inputs are already hashed")
        }
    }

    const A: Binding = Binding {
        tenant_id: 7,
        listener_id: 19,
        generation: Generation(3),
    };
    const B: Binding = Binding {
        listener_id: 21,
        ..A
    };
    const LIVE: Evidence = Evidence {
        state: State::Active,
        revoked: false,
        compromised: false,
        replayed: None,
    };
    const POLICY: Policy = Policy {
        max_ticket_lifetime_secs: 30,
        rotation_secs: 10,
        max_decryption_keys: 2,
    };

    fn guard(limit: usize) -> Guard<TestChecks> {
        Guard::new(7, &[A, B], limit, TestChecks::default()).unwrap()
    }

    fn pins(id: u8, material: u8) -> Pins {
        Pins {
            key_id_sha256: [id; 32],
            key_material_sha256: [material; 32],
        }
    }

    fn ticket(pins: Pins, digest: u8, issued_at: i64) -> Ticket {
        Ticket {
            pins,
            ticket_sha256: [digest; 32],
            issued_at,
        }
    }

    fn issue(ticket: Ticket, lifetime_secs: u32) -> Operation {
        Issue {
            ticket,
            lifetime_secs,
        }
    }

    fn apply(g: &mut Guard<TestChecks>, op: Operation, now: i64) -> Result<(), Denial> {
        g.authorize(A, LIVE, POLICY, op, now)
    }

    #[test]
    fn registration_and_quotas_are_bounded() {
        let new = |bindings: &[Binding], n| Guard::new(7, bindings, n, TestChecks::default());
        for invalid in [
            Binding { tenant_id: 0, ..A },
            Binding { tenant_id: 8, ..A },
            Binding {
                listener_id: 0,
                ..A
            },
            Binding {
                generation: Generation(0),
                ..A
            },
        ] {
            assert!(matches!(new(&[invalid], 1), Err(Denial::InvalidBinding)));
        }
        let duplicate = Binding {
            generation: Generation(4),
            ..A
        };
        assert!(matches!(
            new(&[A, duplicate], 1),
            Err(Denial::InvalidBinding)
        ));
        assert!(matches!(new(&[], 1), Err(Denial::InvalidPolicy)));
        assert!(matches!(
            new(&[A; MAX_ENDPOINTS_PER_TENANT + 1], 1),
            Err(Denial::InvalidPolicy)
        ));
        let limit = MAX_TICKETS_PER_TENANT / 4;
        for n in [0, limit + 1, usize::MAX] {
            assert!(matches!(new(&[A, B], n), Err(Denial::InvalidPolicy)));
        }
        assert!(new(&[A, B], limit).is_ok());
    }

    #[test]
    fn binding_precedes_terminal_evidence_and_compromise_wins() {
        let bad = Policy {
            rotation_secs: 0,
            ..POLICY
        };
        let revoked = Evidence {
            revoked: true,
            ..Evidence::default()
        };
        let both = Evidence {
            compromised: true,
            ..revoked
        };
        let wrong = [
            Binding { tenant_id: 9, ..A },
            Binding {
                listener_id: 0,
                ..A
            },
            Binding {
                listener_id: 23,
                ..A
            },
            Binding {
                generation: Generation(0),
                ..A
            },
            Binding {
                generation: Generation(4),
                ..A
            },
        ];
        for (event, reason) in [(revoked, Denial::Revoked), (both, Denial::Compromised)] {
            let mut g = guard(1);
            for b in wrong {
                assert_eq!(g.observe(b, both), Err(Denial::InvalidBinding));
            }
            assert_eq!(g.observe(A, LIVE), Ok(()));
            assert_eq!(
                g.authorize(A, event, bad, Rotate(pins(0, 0)), -1),
                Err(reason)
            );
            assert_eq!(
                g.authorize(A, LIVE, bad, Rotate(pins(1, 2)), i64::MAX),
                Err(reason)
            );
            for b in wrong {
                assert_eq!(g.observe(b, LIVE), Err(Denial::InvalidBinding));
            }
            assert_eq!(g.observe(A, both), Err(Denial::Compromised));
            assert_eq!(g.observe(A, revoked), Err(Denial::Compromised));
            assert_eq!(g.observe(A, LIVE), Err(Denial::Compromised));
            assert_eq!(g.observe(B, LIVE), Ok(()));
        }
    }

    #[test]
    fn exact_policy_and_clock_limits_cannot_poison_state() {
        let mut g = guard(1);
        let k = pins(1, 2);
        apply(&mut g, Rotate(k), 5).unwrap();
        let t = ticket(k, 3, 6);
        for policy in [
            Policy {
                max_ticket_lifetime_secs: 0,
                ..POLICY
            },
            Policy {
                max_ticket_lifetime_secs: 86_401,
                ..POLICY
            },
            Policy {
                max_decryption_keys: 0,
                ..POLICY
            },
            Policy {
                max_decryption_keys: 3,
                ..POLICY
            },
            Policy {
                max_decryption_keys: usize::MAX,
                ..POLICY
            },
            Policy {
                rotation_secs: 0,
                ..POLICY
            },
            Policy {
                rotation_secs: 31,
                ..POLICY
            },
        ] {
            assert_eq!(
                g.authorize(A, LIVE, policy, Rotate(pins(4, 5)), 99),
                Err(Denial::InvalidPolicy)
            );
        }
        for now in [-1, 4, i64::MAX, i64::MAX - 29] {
            assert_eq!(
                apply(&mut g, Rotate(pins(4, 5)), now),
                Err(Denial::InvalidClock)
            );
        }
        for state in [State::Quarantined, State::Unknown] {
            let transient = Evidence { state, ..LIVE };
            assert_eq!(
                g.authorize(A, transient, POLICY, Rotate(pins(4, 5)), 100),
                Err(Denial::Unavailable)
            );
        }
        for ttl in [0, 31, u32::MAX] {
            assert_eq!(
                apply(&mut g, issue(t, ttl), 6),
                Err(Denial::InvalidLifetime)
            );
        }
        assert_eq!(apply(&mut g, issue(t, 30), 6), Ok(()));
        assert_eq!(
            apply(&mut g, Resume(t), i64::MAX),
            Err(Denial::InvalidClock)
        );
        assert_eq!(apply(&mut g, Resume(t), 5), Err(Denial::InvalidClock));
        assert_eq!(apply(&mut g, Resume(t), 6), Ok(()));
        let max = Policy {
            rotation_secs: 86_400,
            max_ticket_lifetime_secs: 86_400,
            max_decryption_keys: 2,
        };
        let k = pins(4, 5);
        assert_eq!(g.authorize(B, LIVE, max, Rotate(k), 0), Ok(()));
        assert_eq!(
            g.authorize(B, LIVE, max, issue(ticket(k, 6, 0), 86_400), 0),
            Ok(())
        );
    }

    #[test]
    fn both_pins_are_checked_and_retired_digests_cannot_be_reinstalled() {
        let mut g = guard(2);
        for candidate in [pins(0, 2), pins(1, 0), pins(2, 2)] {
            assert_eq!(apply(&mut g, Rotate(candidate), 0), Err(Denial::InvalidKey));
        }
        let key = pins(1, 2);
        apply(&mut g, Rotate(key), 0).unwrap();
        let t = ticket(key, 7, 0);
        assert_eq!(
            apply(&mut g, issue(ticket(key, 0, 0), 1), 0),
            Err(Denial::InvalidTicket)
        );
        for wrong in [pins(1, 3), pins(4, 2), pins(0, 0)] {
            g.checks.0.set(0);
            let op = issue(Ticket { pins: wrong, ..t }, 1);
            assert_eq!(apply(&mut g, op, 0), Err(Denial::InvalidKey));
            assert_eq!(g.checks.0.get(), 2);
        }
        apply(&mut g, issue(t, 30), 0).unwrap();
        for wrong in [pins(1, 3), pins(4, 2)] {
            let forged = Ticket { pins: wrong, ..t };
            assert_eq!(apply(&mut g, Resume(forged), 0), Err(Denial::InvalidTicket));
        }
        apply(&mut g, Rotate(pins(3, 4)), 10).unwrap();
        apply(&mut g, Rotate(pins(5, 6)), 20).unwrap();
        assert_eq!(apply(&mut g, Resume(t), 20), Err(Denial::InvalidTicket));
        for candidate in [pins(1, 8), pins(9, 2), pins(2, 1), pins(9, 6)] {
            for b in [A, B] {
                g.checks.0.set(0);
                assert_eq!(
                    g.authorize(b, LIVE, POLICY, Rotate(candidate), 30),
                    Err(Denial::ReusedKey)
                );
                assert_eq!(g.checks.0.get(), 3 + 4 * 3);
            }
        }
    }

    #[test]
    fn failed_rotation_cannot_reopen_issuance_or_undo_a_shorter_deadline() {
        let mut g = guard(1);
        let first = pins(1, 2);
        apply(&mut g, Rotate(first), 0).unwrap();
        let old = ticket(first, 7, 0);
        apply(&mut g, issue(old, 30), 0).unwrap();
        let tight = Policy {
            rotation_secs: 3,
            ..POLICY
        };
        assert_eq!(
            g.authorize(A, LIVE, tight, Rotate(first), 3),
            Err(Denial::ReusedKey)
        );
        assert_eq!(apply(&mut g, Resume(old), 2), Err(Denial::InvalidClock));
        assert_eq!(
            apply(&mut g, issue(ticket(first, 8, 3), 1), 3),
            Err(Denial::RotationRequired)
        );
        apply(&mut g, Rotate(pins(3, 4)), 3).unwrap();
        assert_eq!(apply(&mut g, Resume(old), 3), Ok(()));
    }

    #[test]
    fn rotation_deadline_cannot_slide_or_promote_old_issuers() {
        let mut g = guard(2);
        let first = pins(1, 2);
        let next = pins(3, 4);
        apply(&mut g, Rotate(first), 10).unwrap();
        let old = ticket(first, 7, 19);
        apply(&mut g, issue(old, 30), 19).unwrap();
        let extended = Policy {
            rotation_secs: 20,
            ..POLICY
        };
        assert_eq!(
            g.authorize(A, LIVE, extended, Resume(old), 20),
            Err(Denial::RotationRequired)
        );
        assert_eq!(
            apply(&mut g, issue(ticket(first, 8, 20), 1), 20),
            Err(Denial::RotationRequired)
        );
        assert_eq!(apply(&mut g, Resume(old), 19), Err(Denial::InvalidClock));
        apply(&mut g, Rotate(next), 20).unwrap();
        assert_eq!(
            apply(&mut g, issue(ticket(first, 8, 20), 1), 20),
            Err(Denial::InvalidKey)
        );
        assert_eq!(apply(&mut g, Resume(old), 20), Ok(()));
        let tight = Policy {
            rotation_secs: 3,
            ..POLICY
        };
        let op = issue(ticket(next, 9, 23), 1);
        assert_eq!(
            g.authorize(A, LIVE, tight, op, 23),
            Err(Denial::RotationRequired)
        );
        assert_eq!(apply(&mut g, op, 23), Err(Denial::RotationRequired));
    }

    #[test]
    fn stricter_policy_retires_previous_key_and_oversize_tickets_permanently() {
        for policy in [
            Policy {
                max_decryption_keys: 1,
                ..POLICY
            },
            Policy {
                max_ticket_lifetime_secs: 29,
                ..POLICY
            },
        ] {
            let mut g = guard(1);
            let t = ticket(pins(1, 2), 7, 0);
            apply(&mut g, Rotate(t.pins), 0).unwrap();
            apply(&mut g, issue(t, 30), 0).unwrap();
            apply(&mut g, Rotate(pins(3, 4)), 10).unwrap();
            assert_eq!(
                g.authorize(A, LIVE, policy, Resume(t), 10),
                Err(Denial::InvalidTicket)
            );
            assert_eq!(apply(&mut g, Resume(t), 10), Err(Denial::InvalidTicket));
        }
    }

    #[test]
    fn policy_reload_cannot_reopen_a_consumed_identity_in_the_same_second() {
        let mut g = guard(1);
        let t = ticket(pins(1, 2), 7, 0);
        apply(&mut g, Rotate(t.pins), 0).unwrap();
        apply(&mut g, issue(t, 30), 0).unwrap();
        apply(&mut g, Resume(t), 0).unwrap();
        let tight = Policy {
            max_ticket_lifetime_secs: 10,
            ..POLICY
        };
        assert_eq!(
            g.authorize(A, LIVE, tight, issue(t, 10), 0),
            Err(Denial::Replayed)
        );
        assert_eq!(apply(&mut g, Resume(t), 0), Err(Denial::Replayed));
    }

    #[test]
    fn clockless_replay_is_exact_and_precedes_policy_and_clock() {
        let mut g = guard(2);
        let t = ticket(pins(1, 2), 7, 0);
        let other = ticket(t.pins, 8, 0);
        apply(&mut g, Rotate(t.pins), 0).unwrap();
        apply(&mut g, issue(t, 30), 0).unwrap();
        apply(&mut g, issue(other, 30), 0).unwrap();
        let report = |ticket| Evidence {
            replayed: Some(ticket),
            ..Evidence::default()
        };
        for wrong in [
            Ticket { issued_at: 1, ..t },
            Ticket {
                pins: pins(1, 3),
                ..t
            },
            Ticket {
                ticket_sha256: [0; 32],
                ..t
            },
        ] {
            assert_eq!(g.observe(A, report(wrong)), Err(Denial::InvalidTicket));
        }
        assert_eq!(g.observe(B, report(t)), Err(Denial::InvalidTicket));
        let bad = Policy {
            max_decryption_keys: 3,
            ..POLICY
        };
        assert_eq!(
            g.authorize(A, report(t), bad, Resume(other), -1),
            Err(Denial::Replayed)
        );
        assert_eq!(
            g.authorize(A, Evidence::default(), bad, Resume(t), i64::MAX),
            Err(Denial::Replayed)
        );
        assert_eq!(apply(&mut g, Resume(other), 1), Ok(()));
        assert_eq!(apply(&mut g, Resume(other), -1), Err(Denial::Replayed));
        assert_eq!(
            g.observe(
                A,
                Evidence {
                    compromised: true,
                    ..report(t)
                }
            ),
            Err(Denial::Compromised)
        );
    }

    #[test]
    fn independent_key_slots_reclaim_at_exclusive_expiry_without_reopening() {
        let mut g = guard(1);
        let a = ticket(pins(1, 2), 7, 0);
        apply(&mut g, Rotate(a.pins), 0).unwrap();
        apply(&mut g, issue(a, 30), 0).unwrap();
        assert_eq!(apply(&mut g, issue(a, 30), 0), Err(Denial::Replayed));
        let extra = ticket(a.pins, 8, 1);
        assert_eq!(apply(&mut g, issue(extra, 30), 1), Err(Denial::Capacity));
        let b = ticket(pins(3, 4), 7, 10);
        apply(&mut g, Rotate(b.pins), 10).unwrap();
        apply(&mut g, issue(b, 2), 10).unwrap();
        let report = Evidence {
            replayed: Some(a),
            ..LIVE
        };
        assert_eq!(g.observe(A, report), Err(Denial::Replayed));
        assert_eq!(apply(&mut g, Resume(b), 11), Ok(()));
        assert_eq!(apply(&mut g, Resume(b), 11), Err(Denial::Replayed));
        let fresh = ticket(b.pins, 9, 12);
        apply(&mut g, issue(fresh, 1), 12).unwrap();
        assert_eq!(apply(&mut g, Resume(b), 12), Err(Denial::InvalidTicket));
        assert_eq!(apply(&mut g, Resume(fresh), 13), Err(Denial::InvalidTicket));
        assert_eq!(apply(&mut g, Resume(fresh), 12), Err(Denial::InvalidTicket));
        assert_eq!(apply(&mut g, Resume(a), 13), Err(Denial::Replayed));
    }

    #[test]
    fn exhausted_history_cannot_evict_pins_or_block_another_listener() {
        let mut g = guard(1);
        g.epochs_per_listener = 1;
        apply(&mut g, Rotate(pins(1, 2)), 0).unwrap();
        let next = Rotate(pins(3, 4));
        assert_eq!(apply(&mut g, next, 10), Err(Denial::Capacity));
        assert_eq!(g.authorize(B, LIVE, POLICY, next, 0), Ok(()));
        let denied = apply(&mut g, Rotate(pins(1, 2)), 10);
        assert_eq!(format!("{denied:?}"), "Err(ReusedKey)");
        assert_eq!(
            g.observe(
                A,
                Evidence {
                    revoked: true,
                    ..LIVE
                }
            ),
            Err(Denial::Revoked)
        );
    }
}
