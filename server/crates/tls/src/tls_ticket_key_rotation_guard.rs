//! Opt-in STEK admission for one trusted listener generation. Serialize the
//! key store and all admissions together. The host supplies authenticated
//! metadata, fresh random 256-bit keys and nondecreasing Unix seconds. It must
//! erase expired, displaced and withdrawn keys, including cached copies.
//!
//! Keep the guard across policy reloads. On state loss or history exhaustion,
//! invalidate all tickets and provision a new generation with fresh keys and
//! names. Never reconstruct the guard from peer claims. This module neither
//! receives secret keys nor changes the rustls Ticketer. The control plane
//! must use one direct tenant-scoped security.write grant for key operations.
#![forbid(unsafe_code)]

use std::collections::{BTreeSet, VecDeque};

pub use crate::tls_session_ticket_key_guard::MAX_EPOCHS_PER_TENANT as MAX_HISTORY;
pub use crate::tls_session_ticket_rot_guard::{
    Binding, Generation, MAX_DECRYPTION_KEYS as MAX_ACTIVE_KEYS,
    MAX_TICKET_LIFETIME_SECS as MAX_DECRYPT_TTL_SECS,
};

/// Absolute limits from installation. The active count includes the issuer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub max_encrypt_ttl_secs: u32,
    pub max_decrypt_ttl_secs: u32,
    pub max_active_keys: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        max_encrypt_ttl_secs: MAX_DECRYPT_TTL_SECS,
        max_decrypt_ttl_secs: MAX_DECRYPT_TTL_SECS,
        max_active_keys: MAX_ACTIVE_KEYS,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_encrypt_ttl_secs).contains(&self.max_encrypt_ttl_secs)
            || !(self.max_encrypt_ttl_secs..=ceiling.max_decrypt_ttl_secs)
                .contains(&self.max_decrypt_ttl_secs)
            || !(1..=ceiling.max_active_keys).contains(&self.max_active_keys)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(&mut self, live: Self) {
        self.max_encrypt_ttl_secs = self.max_encrypt_ttl_secs.min(live.max_encrypt_ttl_secs);
        self.max_decrypt_ttl_secs = self.max_decrypt_ttl_secs.min(live.max_decrypt_ttl_secs);
        self.max_active_keys = self.max_active_keys.min(live.max_active_keys);
    }
}

/// The RFC 5077 key name is a fixed-width opaque identifier. Compute the
/// material digest independently in the key store, including for lookups.
#[derive(Clone, Copy)]
pub struct Key {
    pub epoch: u64,
    pub key_name: [u8; 16],
    pub key_material_sha256: [u8; 32],
}

#[derive(Clone, Copy)]
pub enum Usage {
    Rotate {
        fresh_random: bool,
        encrypt_ttl_secs: u32,
        decrypt_ttl_secs: u32,
    },
    Encrypt,
    /// Only release a resumed session after verifying its binder and fresh DHE.
    Decrypt {
        fresh_dhe: bool,
    },
    Retire,
}

#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub key: Key,
    pub usage: Usage,
}

#[derive(Clone, Copy, Default)]
pub struct Evidence {
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
}

#[derive(Clone, Copy, Default)]
pub enum State {
    Active,
    Quarantined,
    #[default]
    Unknown,
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub evidence: Evidence,
    pub state: State,
    pub policy: Policy,
}

/// Internal diagnostics only. Give peers a uniform refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Forbidden,
    Quarantined,
    Unknown,
    InvalidPolicy,
    InvalidClock,
    InvalidKey,
    StaleEpoch,
    ReusedKey,
    InvalidLifetime,
    RotationRequired,
    ForwardSecrecyRequired,
    Replayed,
    Capacity,
}

// The security column of admin-identity's PERM_CLASSES, including shared reads.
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

/// Projection used only by the trusted host adapter.
#[doc(hidden)]
#[derive(Clone, Copy)]
pub struct Access<'a> {
    pub user: (i64, u64),
    pub admin: (i64, u64),
    pub domain: Option<i64>,
    pub direct: bool,
    pub admin_scope: Option<i64>,
    pub roles: usize,
    pub unconfined: bool,
    pub global_any: bool,
    pub classes: Option<&'a BTreeSet<String>>,
    pub permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        // Only one unambiguous tenant grant. An unrelated unrestricted role
        // cannot lift an OU restriction on the security.write assignment.
        if !self.direct
            || self.domain != Some(tenant)
            || self.user.0 <= 0
            || self.user.1 == 0
            || self.user != self.admin
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.admin_scope.is_none()
            || self.roles != 1
            || !self.unconfined
            || self.global_any
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains("security.write")
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Host integration point for sealed principals and constant-time equality.
/// Use [`crate::tls_ticket_key_rotation_host!`] in the trusted host. The host
/// type is part of the trusted configuration and must never be request-selected.
pub trait Host {
    type User;
    type Admin;
    type Digest: Eq;

    fn access<'a>(user: &Self::User, admin: &'a Self::Admin) -> Access<'a>;
    fn ct_output(bytes: [u8; 32]) -> Self::Digest;
    fn sha256(bytes: &[u8]) -> Self::Digest;
}

/// Invoke `setjoin_tls::tls_ticket_key_rotation_host!(TicketHost)` in a host
/// with setjoin-authz and sha2 0.10 (digest's mac feature via hmac). Construct
/// `Guard::<TicketHost>::new(binding, ceiling)` once per listener generation.
#[macro_export]
macro_rules! tls_ticket_key_rotation_host {
    ($vis:vis $name:ident) => {
        $vis struct $name;

        impl $crate::tls_ticket_key_rotation_guard::Host for $name {
            type User = ::setjoin_authz::principals::UserPrincipal;
            type Admin = ::setjoin_authz::principals::AdminPrincipal;
            type Digest = ::sha2::digest::CtOutput<::sha2::Sha256>;

            fn access<'a>(
                user: &Self::User,
                admin: &'a Self::Admin,
            ) -> $crate::tls_ticket_key_rotation_guard::Access<'a> {
                $crate::tls_ticket_key_rotation_guard::Access {
                    user: (user.user().get(), user.generation().0),
                    admin: (admin.actor().get(), admin.generation().0),
                    domain: user.domain_id(),
                    direct: !user.is_guest()
                        && user.impersonator().is_none()
                        && user.agent_grant_id().is_none(),
                    admin_scope: admin.enforced_domain_scope(),
                    roles: admin.role_group_ids().len(),
                    unconfined: admin.is_unconfined(),
                    global_any: admin.global_any(&["security.write", "users.impersonate"]),
                    classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                    permissions: admin.permissions(),
                }
            }

            fn ct_output(bytes: [u8; 32]) -> Self::Digest {
                Self::Digest::new(bytes.into())
            }

            fn sha256(bytes: &[u8]) -> Self::Digest {
                use ::sha2::{Digest, Sha256};
                Self::Digest::new(Sha256::digest(bytes))
            }
        }
    };
}

struct Pins<D> {
    epoch: u64,
    name: D,
    material: D,
}

struct Slot {
    epoch: u64,
    installed_at: i64,
    encrypt_until: i64,
    decrypt_until: i64,
    replayed: bool,
}

pub struct Guard<H: Host> {
    binding: Binding,
    ceiling: Policy,
    held_floor: Policy,
    last_now: i64,
    terminal: Option<Denial>,
    history: Vec<Pins<H::Digest>>,
    active: VecDeque<Slot>,
}

impl<H: Host> Guard<H> {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.listener_id == 0 || binding.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(Policy::MAX)?;
        Ok(Self {
            binding,
            ceiling,
            held_floor: ceiling,
            last_now: 0,
            terminal: None,
            history: Vec::new(),
            active: VecDeque::new(),
        })
    }

    /// Clockless, authoritative listener evidence. Success alone grants no use.
    pub fn observe(&mut self, binding: Binding, evidence: Evidence) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        for (present, reason) in [
            (evidence.legal_hold, Denial::LegalHold),
            (evidence.immutable, Denial::Immutable),
            (evidence.locked, Denial::Locked),
            (evidence.compromised, Denial::Compromised),
            (evidence.revoked, Denial::Revoked),
            (evidence.disabled, Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// A trusted replay report fences only the exact installed key, even
    /// without a clock. It cannot make an earlier issuer current again.
    pub fn observe_replay(&mut self, binding: Binding, key: Key) -> Result<(), Denial> {
        self.observe(binding, Evidence::default())?;
        self.slot(&Self::pins(key)?)?.replayed = true;
        Err(Denial::Replayed)
    }

    /// Check before each store operation. Neither a foreign request nor
    /// foreign live evidence may inspect or change the listener latch.
    pub fn authorize(
        &mut self,
        user: &H::User,
        admin: &H::Admin,
        live: Live,
        request: Request,
        now: i64,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live.binding, live.evidence)?;
        H::access(user, admin).require_direct_user(self.binding.tenant_id)?;
        match live.state {
            State::Active => {}
            State::Quarantined => return Err(Denial::Quarantined),
            State::Unknown => return Err(Denial::Unknown),
        }
        self.advance(live.policy, now)?;
        let pins = Self::pins(request.key)?;
        match request.usage {
            Usage::Rotate {
                fresh_random,
                encrypt_ttl_secs,
                decrypt_ttl_secs,
            } => {
                if !fresh_random {
                    return Err(Denial::InvalidKey);
                }
                self.rotate(pins, encrypt_ttl_secs, decrypt_ttl_secs, now)
            }
            Usage::Retire => {
                self.slot(&pins)?;
                self.active.retain(|slot| slot.epoch != pins.epoch);
                Ok(())
            }
            Usage::Encrypt | Usage::Decrypt { .. } => {
                let issuer = self.history.last().is_some_and(|p| p.epoch == pins.epoch);
                let slot = self.slot(&pins)?;
                if slot.replayed {
                    return Err(Denial::Replayed);
                }
                match request.usage {
                    Usage::Encrypt if !issuer || now >= slot.encrypt_until => {
                        Err(Denial::RotationRequired)
                    }
                    Usage::Decrypt { fresh_dhe: false } => Err(Denial::ForwardSecrecyRequired),
                    _ => Ok(()),
                }
            }
        }
    }

    fn advance(&mut self, policy: Policy, now: i64) -> Result<(), Denial> {
        policy.validate(self.ceiling)?;
        if now < 0
            || now < self.last_now
            || now
                .checked_add(i64::from(policy.max_decrypt_ttl_secs))
                .is_none()
        {
            return Err(Denial::InvalidClock);
        }
        // Valid tightening and observed expiry survive a denied operation.
        self.held_floor.tighten(policy);
        self.last_now = now;
        let floor = self.held_floor;
        self.active.retain_mut(|slot| {
            let Some(encrypt) = slot
                .installed_at
                .checked_add(i64::from(floor.max_encrypt_ttl_secs))
            else {
                return false;
            };
            let Some(decrypt) = slot
                .installed_at
                .checked_add(i64::from(floor.max_decrypt_ttl_secs))
            else {
                return false;
            };
            slot.encrypt_until = slot.encrypt_until.min(encrypt);
            slot.decrypt_until = slot.decrypt_until.min(decrypt);
            now < slot.decrypt_until
        });
        while self.active.len() > floor.max_active_keys {
            self.active.pop_front();
        }
        Ok(())
    }

    fn pins(key: Key) -> Result<Pins<H::Digest>, Denial> {
        let name = H::sha256(&key.key_name);
        let material = H::ct_output(key.key_material_sha256);
        let zero = H::ct_output([0; 32]);
        if (key.epoch == 0)
            | (name == zero)
            | (name == H::sha256(&[0; 16]))
            | (material == zero)
            | (material == H::sha256(&[0; 32]))
            | (material == H::sha256(&[]))
            | (name == material)
        {
            return Err(Denial::InvalidKey);
        }
        Ok(Pins {
            epoch: key.epoch,
            name,
            material,
        })
    }

    fn slot(&mut self, pins: &Pins<H::Digest>) -> Result<&mut Slot, Denial> {
        let index = self
            .history
            .binary_search_by_key(&pins.epoch, |p| p.epoch)
            .map_err(|_| Denial::InvalidKey)?;
        let held = self.history.get(index).ok_or(Denial::InvalidKey)?;
        if (pins.name != held.name) | (pins.material != held.material) {
            return Err(Denial::InvalidKey);
        }
        self.active
            .iter_mut()
            .find(|s| s.epoch == pins.epoch)
            .ok_or(Denial::InvalidKey)
    }

    fn rotate(
        &mut self,
        pins: Pins<H::Digest>,
        encrypt: u32,
        decrypt: u32,
        now: i64,
    ) -> Result<(), Denial> {
        let floor = self.held_floor;
        if !(1..=floor.max_encrypt_ttl_secs).contains(&encrypt)
            || !(encrypt..=floor.max_decrypt_ttl_secs).contains(&decrypt)
        {
            return Err(Denial::InvalidLifetime);
        }
        if self.history.last().is_some_and(|p| pins.epoch <= p.epoch) {
            return Err(Denial::StaleEpoch);
        }
        let mut reused = false;
        for old in &self.history {
            reused |= (pins.name == old.name)
                | (pins.material == old.material)
                | (pins.name == old.material)
                | (pins.material == old.name);
        }
        if reused {
            return Err(Denial::ReusedKey);
        }
        if self.active.len() >= floor.max_active_keys || self.history.len() >= MAX_HISTORY {
            return Err(Denial::Capacity);
        }
        let slot = Slot {
            epoch: pins.epoch,
            installed_at: now,
            encrypt_until: now
                .checked_add(i64::from(encrypt))
                .ok_or(Denial::InvalidClock)?,
            decrypt_until: now
                .checked_add(i64::from(decrypt))
                .ok_or(Denial::InvalidClock)?,
            replayed: false,
        };
        self.history.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.active.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.history.push(pins);
        self.active.push_back(slot);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use Usage::{Decrypt, Encrypt, Retire, Rotate};

    const BINDING: Binding = Binding {
        tenant_id: 17,
        listener_id: 23,
        generation: Generation(4),
    };
    const POLICY: Policy = Policy {
        max_encrypt_ttl_secs: 10,
        max_decrypt_ttl_secs: 30,
        max_active_keys: 2,
    };
    const STRICT: Policy = Policy {
        max_encrypt_ttl_secs: 3,
        max_decrypt_ttl_secs: 7,
        max_active_keys: 1,
    };
    const OPEN: Evidence = Evidence {
        legal_hold: false,
        immutable: false,
        locked: false,
        compromised: false,
        revoked: false,
        disabled: false,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        evidence: OPEN,
        state: State::Active,
        policy: POLICY,
    };
    const ROTATE: Usage = rotate(10, 30);
    const DECRYPT: Usage = Decrypt { fresh_dhe: true };

    const fn rotate(encrypt: u32, decrypt: u32) -> Usage {
        Rotate {
            fresh_random: true,
            encrypt_ttl_secs: encrypt,
            decrypt_ttl_secs: decrypt,
        }
    }

    fn key(id: u8) -> Key {
        Key {
            epoch: u64::from(id),
            key_name: [id; 16],
            key_material_sha256: TestHost::sha256(&[id; 32]),
        }
    }

    fn request(key: Key, usage: Usage) -> Request {
        Request {
            binding: BINDING,
            key,
            usage,
        }
    }

    fn names(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|v| v.to_string()).collect()
    }

    struct TestHost;
    type TestGuard = Guard<TestHost>;

    // Use the TLS provider for test vectors. The host macro stores CtOutput.
    impl Host for TestHost {
        type User = ();
        type Admin = Access<'static>;
        type Digest = [u8; 32];

        fn access<'a>(_: &(), admin: &'a Self::Admin) -> Access<'a> {
            *admin
        }

        fn ct_output(bytes: [u8; 32]) -> Self::Digest {
            bytes
        }

        fn sha256(bytes: &[u8]) -> Self::Digest {
            rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
                .tls13()
                .unwrap()
                .common
                .hash_provider
                .hash(bytes)
                .as_ref()
                .try_into()
                .unwrap()
        }
    }

    fn admin() -> Access<'static> {
        static CLASSES: std::sync::LazyLock<BTreeSet<String>> =
            std::sync::LazyLock::new(|| names(&["security"]));
        static GRANTS: std::sync::LazyLock<BTreeSet<String>> =
            std::sync::LazyLock::new(|| names(&["security.write"]));
        Access {
            user: (3, 8),
            admin: (3, 8),
            domain: Some(17),
            direct: true,
            admin_scope: Some(17),
            roles: 1,
            unconfined: true,
            global_any: false,
            classes: Some(&CLASSES),
            permissions: &GRANTS,
        }
    }

    fn guard() -> TestGuard {
        TestGuard::new(BINDING, POLICY).unwrap()
    }

    fn check(g: &mut TestGuard, key: Key, usage: Usage, now: i64) -> Result<(), Denial> {
        g.authorize(&(), &admin(), LIVE, request(key, usage), now)
    }

    #[test]
    fn foreign_binding_neither_observes_nor_discloses_state() {
        let denied = Live {
            state: State::Quarantined,
            evidence: Evidence {
                revoked: true,
                ..OPEN
            },
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                tenant_id: -1,
                ..BINDING
            },
            Binding {
                listener_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                TestGuard::new(binding, POLICY),
                Err(InvalidBinding)
            ));
        }
        for binding in [
            Binding {
                tenant_id: 1,
                ..BINDING
            },
            Binding {
                listener_id: 2,
                ..BINDING
            },
            Binding {
                generation: Generation(5),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let req = request(key(1), ROTATE);
            let foreign = Request { binding, ..req };
            let quarantine = Live {
                evidence: OPEN,
                ..denied
            };
            assert_eq!(
                g.authorize(&(), &admin(), quarantine, foreign, 0),
                Err(InvalidBinding)
            );
            assert_eq!(
                g.authorize(&(), &admin(), denied, foreign, 0),
                Err(InvalidBinding)
            );
            assert_eq!(
                g.authorize(&(), &admin(), Live { binding, ..denied }, req, 0),
                Err(InvalidBinding)
            );
            assert_eq!(check(&mut g, key(1), ROTATE, 0), Ok(()));
            assert_eq!(g.observe(BINDING, denied.evidence), Err(Revoked));
            assert_eq!(g.observe(binding, OPEN), Err(InvalidBinding));
            assert_eq!(g.observe_replay(binding, key(1)), Err(InvalidBinding));
            assert_eq!(
                g.authorize(&(), &admin(), LIVE, foreign, -1),
                Err(InvalidBinding)
            );
        }
    }

    #[test]
    fn clockless_terminal_precedence_survives_bad_requests_and_upgrades() {
        let mut g = guard();
        let actor = Access {
            direct: false,
            ..admin()
        };
        for (evidence, reason) in [
            (
                Evidence {
                    disabled: true,
                    ..OPEN
                },
                Disabled,
            ),
            (
                Evidence {
                    revoked: true,
                    ..OPEN
                },
                Revoked,
            ),
            (
                Evidence {
                    compromised: true,
                    revoked: true,
                    ..OPEN
                },
                Compromised,
            ),
            (
                Evidence {
                    locked: true,
                    ..OPEN
                },
                Locked,
            ),
            (
                Evidence {
                    immutable: true,
                    ..OPEN
                },
                Immutable,
            ),
            (
                Evidence {
                    legal_hold: true,
                    ..OPEN
                },
                LegalHold,
            ),
        ] {
            let live = Live {
                evidence,
                policy: Policy {
                    max_active_keys: 0,
                    ..POLICY
                },
                state: State::Quarantined,
                ..LIVE
            };
            assert_eq!(
                g.authorize(&(), &actor, live, request(key(0), ROTATE), -1),
                Err(reason)
            );
            assert_eq!(g.observe(BINDING, OPEN), Err(reason));
            assert_eq!(
                g.observe(
                    BINDING,
                    Evidence {
                        disabled: true,
                        ..OPEN
                    }
                ),
                Err(reason)
            );
            assert_eq!(check(&mut g, key(1), ROTATE, i64::MAX), Err(reason));
        }
        assert!(g.history.is_empty());
    }

    #[test]
    fn security_subset_matches_the_permission_catalog() {
        let source = include_str!("../../domains/admin-identity/src/roles.rs");
        let (_, catalog) = source.split_once("const PERM_CLASSES:").unwrap();
        let (table, _) = catalog.split_once("];").unwrap();
        let permissions: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(name, _)| name.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(permissions, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn direct_scoped_security_only_and_exact_permission_subset() {
        let a = admin();
        for invalid in [
            Access { direct: false, ..a },
            Access {
                user: (3, 0),
                admin: (3, 0),
                ..a
            },
            Access {
                user: (0, 8),
                admin: (0, 8),
                ..a
            },
            Access { admin: (4, 8), ..a },
            Access { admin: (3, 9), ..a },
            Access { domain: None, ..a },
            Access {
                domain: Some(1),
                ..a
            },
            Access {
                admin_scope: Some(1),
                ..a
            },
            Access {
                admin_scope: None,
                ..a
            },
            Access { roles: 0, ..a },
            Access { roles: 2, ..a },
            Access {
                global_any: true,
                ..a
            },
            Access {
                unconfined: false,
                ..a
            },
            Access { classes: None, ..a },
            Access {
                classes: Some(&names(&["system"])),
                ..a
            },
            Access {
                classes: Some(&names(&["security", "audit"])),
                ..a
            },
            Access {
                permissions: &names(&["users.read"]),
                ..a
            },
            Access {
                permissions: &names(&["security.write", "users.impersonate"]),
                ..a
            },
            Access {
                permissions: &names(&["security.write", "audit.read"]),
                ..a
            },
        ] {
            assert_eq!(invalid.require_direct_user(17), Err(Forbidden));
        }
        let grants = names(SECURITY_PERMISSIONS);
        assert_eq!(
            Access {
                permissions: &grants,
                ..a
            }
            .require_direct_user(17),
            Ok(())
        );
    }

    #[test]
    fn authorization_precedes_transient_state_policy_clock_and_inventory() {
        let mut g = guard();
        let actor = Access {
            direct: false,
            ..admin()
        };
        for state in [State::Quarantined, State::Unknown, State::Active] {
            let live = Live {
                state,
                policy: Policy {
                    max_active_keys: 0,
                    ..STRICT
                },
                ..LIVE
            };
            assert_eq!(
                g.authorize(&(), &actor, live, request(key(0), Encrypt), -1),
                Err(Forbidden)
            );
        }
        let quarantine = Live {
            state: State::Quarantined,
            policy: STRICT,
            ..LIVE
        };
        assert_eq!(
            g.authorize(&(), &admin(), quarantine, request(key(0), Encrypt), 50),
            Err(Quarantined)
        );
        assert_eq!(
            g.authorize(&(), &actor, LIVE, request(key(1), DECRYPT), 50),
            Err(Forbidden)
        );
        assert_eq!(check(&mut g, key(1), ROTATE, 0), Ok(()));
    }

    #[test]
    fn invalid_policy_or_unrepresentable_deadline_never_advances_floor_or_clock() {
        let mut g = guard();
        assert_eq!(check(&mut g, key(1), ROTATE, 11), Ok(()));
        for policy in [
            Policy {
                max_encrypt_ttl_secs: 0,
                ..STRICT
            },
            Policy {
                max_decrypt_ttl_secs: 0,
                ..STRICT
            },
            Policy {
                max_encrypt_ttl_secs: 8,
                ..STRICT
            },
            Policy {
                max_encrypt_ttl_secs: 11,
                ..POLICY
            },
            Policy {
                max_decrypt_ttl_secs: 31,
                ..STRICT
            },
            Policy {
                max_active_keys: 0,
                ..STRICT
            },
            Policy {
                max_active_keys: usize::MAX,
                ..STRICT
            },
        ] {
            assert_eq!(
                g.authorize(
                    &(),
                    &admin(),
                    Live { policy, ..LIVE },
                    request(key(1), Encrypt),
                    90
                ),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 10, i64::MAX - 6, i64::MAX] {
            let live = Live {
                policy: STRICT,
                ..LIVE
            };
            assert_eq!(
                g.authorize(&(), &admin(), live, request(key(1), Encrypt), now),
                Err(InvalidClock)
            );
        }
        assert_eq!((g.held_floor, g.last_now), (POLICY, 11));
        assert_eq!(check(&mut g, key(1), Encrypt, 20), Ok(()));
        let too_long = Policy {
            max_decrypt_ttl_secs: MAX_DECRYPT_TTL_SECS + 1,
            ..POLICY
        };
        assert!(matches!(
            TestGuard::new(BINDING, too_long),
            Err(InvalidPolicy)
        ));
        assert!(TestGuard::new(BINDING, Policy::MAX).is_ok());
    }

    #[test]
    fn reject_static_keys_and_zero_placeholders_without_spending_epoch() {
        let mut g = guard();
        let k = key(1);
        for bad in [
            Key { epoch: 0, ..k },
            Key {
                key_name: [0; 16],
                ..k
            },
            Key {
                key_material_sha256: [0; 32],
                ..k
            },
            Key {
                key_material_sha256: TestHost::sha256(&[0; 32]),
                ..k
            },
            Key {
                key_material_sha256: TestHost::sha256(&[]),
                ..k
            },
            Key {
                key_material_sha256: TestHost::sha256(&k.key_name),
                ..k
            },
        ] {
            assert_eq!(check(&mut g, bad, ROTATE, 0), Err(InvalidKey));
        }
        let fixed = Rotate {
            fresh_random: false,
            encrypt_ttl_secs: 1,
            decrypt_ttl_secs: 1,
        };
        assert_eq!(check(&mut g, k, fixed, 0), Err(InvalidKey));
        assert_eq!(check(&mut g, k, ROTATE, 0), Ok(()));
    }

    #[test]
    fn lifetimes_are_not_clamped_and_deadlines_are_exclusive() {
        let mut g = guard();
        let k = key(1);
        for (encrypt, decrypt) in [(0, 1), (1, 0), (10, 9), (11, 30), (1, 31), (1, u32::MAX)] {
            assert_eq!(
                check(&mut g, k, rotate(encrypt, decrypt), 5),
                Err(InvalidLifetime)
            );
        }
        assert_eq!(check(&mut g, k, rotate(3, 8), 5), Ok(()));
        assert_eq!(check(&mut g, k, Encrypt, 7), Ok(()));
        assert_eq!(check(&mut g, k, Encrypt, 8), Err(RotationRequired));
        assert_eq!(
            check(&mut g, k, Decrypt { fresh_dhe: false }, 8),
            Err(ForwardSecrecyRequired)
        );
        assert_eq!(check(&mut g, k, DECRYPT, 12), Ok(()));
        assert_eq!(check(&mut g, k, DECRYPT, 13), Err(InvalidKey));
        assert_eq!(check(&mut g, k, DECRYPT, 12), Err(InvalidClock));
        assert_eq!(check(&mut g, key(2), rotate(1, 1), 13), Ok(()));
    }

    #[test]
    fn tightening_applies_to_installed_and_future_keys_even_after_denial() {
        let mut g = guard();
        assert_eq!(check(&mut g, key(1), ROTATE, 0), Ok(()));
        assert_eq!(check(&mut g, key(2), ROTATE, 1), Ok(()));
        let live = Live {
            policy: STRICT,
            ..LIVE
        };
        assert_eq!(
            g.authorize(&(), &admin(), live, request(key(2), Encrypt), 4),
            Err(RotationRequired)
        );
        assert_eq!(check(&mut g, key(1), DECRYPT, 4), Err(InvalidKey));
        assert_eq!(check(&mut g, key(2), Encrypt, 4), Err(RotationRequired));
        assert_eq!(check(&mut g, key(2), DECRYPT, 7), Ok(()));
        assert_eq!(check(&mut g, key(3), rotate(3, 7), 7), Err(Capacity));
        assert_eq!(check(&mut g, key(2), DECRYPT, 8), Err(InvalidKey));
        assert_eq!(check(&mut g, key(3), ROTATE, 8), Err(InvalidLifetime));
        assert_eq!(check(&mut g, key(3), rotate(3, 7), 8), Ok(()));
        assert_eq!(g.held_floor, STRICT);
    }

    #[test]
    fn reclaim_out_of_order_expiry_without_promoting_the_predecessor() {
        let mut g = guard();
        assert_eq!(check(&mut g, key(1), ROTATE, 0), Ok(()));
        assert_eq!(check(&mut g, key(2), rotate(1, 2), 1), Ok(()));
        assert_eq!(check(&mut g, key(1), Encrypt, 1), Err(RotationRequired));
        assert_eq!(check(&mut g, key(3), ROTATE, 2), Err(Capacity));
        assert_eq!(check(&mut g, key(2), DECRYPT, 2), Ok(()));
        assert_eq!(check(&mut g, key(1), Encrypt, 3), Err(RotationRequired));
        assert_eq!(check(&mut g, key(3), ROTATE, 3), Ok(()));
        assert_eq!(check(&mut g, key(3), Retire, 3), Ok(()));
        assert_eq!(check(&mut g, key(1), Encrypt, 3), Err(RotationRequired));
        assert_eq!(check(&mut g, key(1), DECRYPT, 3), Ok(()));
    }

    #[test]
    fn epoch_and_both_pins_remain_spent_after_retirement_and_expiry() {
        let mut g = guard();
        assert_eq!(check(&mut g, key(1), ROTATE, 0), Ok(()));
        assert_eq!(check(&mut g, key(3), ROTATE, 1), Ok(()));
        assert_eq!(check(&mut g, key(1), Retire, 1), Ok(()));
        for stale in [key(2), key(3)] {
            assert_eq!(check(&mut g, stale, ROTATE, 31), Err(StaleEpoch));
        }
        for old in [key(1), key(3)] {
            let reused_name = Key {
                key_name: old.key_name,
                ..key(4)
            };
            let reused_material = Key {
                key_material_sha256: old.key_material_sha256,
                ..key(4)
            };
            for candidate in [reused_name, reused_material] {
                assert_eq!(check(&mut g, candidate, ROTATE, 31), Err(ReusedKey));
            }
        }
        let last = Key {
            epoch: u64::MAX,
            ..key(4)
        };
        assert_eq!(check(&mut g, last, ROTATE, 31), Ok(()));
        assert_eq!(check(&mut g, key(5), ROTATE, 61), Err(StaleEpoch));
    }

    #[test]
    fn replay_is_bound_to_epoch_name_and_material_and_expires_with_the_slot() {
        let mut g = guard();
        let k = key(1);
        assert_eq!(check(&mut g, k, ROTATE, 0), Ok(()));
        assert_eq!(check(&mut g, key(2), ROTATE, 1), Ok(()));
        for wrong in [
            Key { epoch: 2, ..k },
            Key {
                key_name: key(2).key_name,
                ..k
            },
            Key {
                key_material_sha256: key(2).key_material_sha256,
                ..k
            },
        ] {
            assert_eq!(g.observe_replay(BINDING, wrong), Err(InvalidKey));
            assert_eq!(check(&mut g, wrong, Retire, 1), Err(InvalidKey));
        }
        assert_eq!(check(&mut g, k, DECRYPT, 1), Ok(()));
        assert_eq!(g.observe_replay(BINDING, k), Err(Replayed));
        assert_eq!(check(&mut g, k, DECRYPT, 1), Err(Replayed));
        assert_eq!(check(&mut g, key(2), Encrypt, 1), Ok(()));
        assert_eq!(check(&mut g, key(3), ROTATE, 30), Ok(()));
        assert_eq!(g.observe_replay(BINDING, k), Err(InvalidKey));
        assert_eq!(check(&mut g, key(3), DECRYPT, 30), Ok(()));
    }

    #[test]
    fn full_history_fails_closed_without_dropping_oldest_name() {
        let mut g = guard();
        for epoch in 1..=MAX_HISTORY {
            let id = u64::try_from(epoch).unwrap();
            let pins = Key {
                epoch: id,
                key_name: u128::from(id).to_be_bytes(),
                key_material_sha256: TestHost::sha256(&id.to_be_bytes()),
            };
            let now = i64::try_from(epoch).unwrap();
            assert_eq!(check(&mut g, pins, rotate(1, 1), now), Ok(()));
        }
        let now = i64::try_from(MAX_HISTORY).unwrap() + 1;
        let next = Key {
            epoch: u64::MAX,
            ..key(1)
        };
        assert_eq!(check(&mut g, next, ROTATE, now), Err(Capacity));
        let reused = Key {
            key_name: 1_u128.to_be_bytes(),
            ..next
        };
        assert_eq!(check(&mut g, reused, ROTATE, now), Err(ReusedKey));
        assert!(g.active.is_empty());
        assert_eq!(g.history.len(), MAX_HISTORY);
    }
}
