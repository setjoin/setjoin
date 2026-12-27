//! Additional admission for a workload assertion sponsored by a live tenant
//! identity administrator. The operator and the non-human subject are distinct.
//! Obtain the tenant independently and additionally require sealed domain parity.
//! Verify possession, issuer, audience and the assertion's binding to this key,
//! request and validity interval upstream. Never accept client-supplied pins.
//!
//! Serialize checks and events per registration. Preserve the floor, clock,
//! terminal evidence and consumed assertions across replicas and restarts,
//! including changes on refusal. Rotate the generation on key replacement,
//! expiry extension or policy relaxation. Resource authorization stays separate.
//! All times are Unix seconds with exclusive expiry. Return uniform wire errors.
#![forbid(unsafe_code)]

use crate::principals::{perm_sod_classes, AdminPrincipal, UserPrincipal};
use crate::scope_token_binding_guard::{MAX_SCOPES, MAX_SCOPE_BYTES};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

pub const MAX_KEYS: usize = 2;
pub const MAX_KEY_TTL_SECS: i64 = 398 * 86_400;
pub const MAX_ASSERTION_TTL_SECS: i64 = 300;
pub const MAX_REPLAYS_PER_KEY: usize = 4096;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const SECURITY: &str = "security";
const WRITE: &str = "identity.write";
const APPLICATION: &[&str] = &["mail.read", "mail.send", "calendar.read", "drive.read"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    Expired,
    InvalidPin,
    CertRequired,
    Replay,
    Capacity,
    Quarantined,
    Disabled,
    Revoked,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub sp_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy, Default)]
pub struct Evidence {
    pub active: bool,
    pub quarantined: bool,
    pub disabled: bool,
    pub revoked: bool,
    pub compromised: bool,
    pub locked: bool,
    pub immutable: bool,
    pub legal_hold: bool,
}

/// The complete grant must fit the intersection of all admitted allowlists.
/// Application permissions use the direct API scope catalog. A security
/// permission additionally requires a certificate and that exact operator grant.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub allowed_permissions: &'a [&'a str],
    pub cert_only: bool,
    pub max_key_ttl_secs: i64,
    pub max_assertion_ttl_secs: i64,
    pub max_replays_per_key: usize,
}

/// Complete authority snapshot, independent of the assertion and route.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub evidence: Evidence,
    pub actor: ActorId,
    pub granted_permissions: &'a [&'a str],
    pub policy: Policy<'a>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Method {
    CertificateSpki,
    ClientSecret,
}

/// For certificates supply the SHA-256 of DER SubjectPublicKeyInfo and the
/// validity of that same verified certificate. For a verified static secret
/// use its opaque registration ID digest and lifetime. Never pass the secret.
#[derive(Clone, Copy)]
pub struct Credential {
    pub method: Method,
    pub pin_sha256: [u8; 32],
    pub not_before: i64,
    pub expires_at: i64,
}

/// One authenticated assertion. Hash its nonempty, issuer-assigned unique
/// identifier upstream. Resolve the required permissions from the route.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub credential: Credential,
    pub assertion_id_sha256: [u8; 32],
    pub issued_at: i64,
    pub expires_at: i64,
    pub requested_permissions: &'a [&'a str],
}

// Exact PERM_CLASSES membership, including shared reads. Never classify an
// unknown or unclassifiable permission as an ordinary workload operation.
fn security_permission(name: &str) -> bool {
    name.len() <= MAX_SCOPE_BYTES
        && name != "users.impersonate"
        && perm_sod_classes(name).contains(&SECURITY)
}

fn valid_permissions(mut permissions: &[&str]) -> bool {
    if !(1..=MAX_SCOPES).contains(&permissions.len()) {
        return false;
    }
    while let Some((&name, rest)) = permissions.split_first() {
        if !(APPLICATION.contains(&name) || security_permission(name)) || rest.contains(&name) {
            return false;
        }
        permissions = rest;
    }
    true
}

fn subset(requested: &[&str], granted: &[&str]) -> bool {
    if requested.len() > granted.len() {
        return false;
    }
    requested.iter().all(|p| granted.contains(p))
}

impl Policy<'_> {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_KEY_TTL_SECS).contains(&self.max_key_ttl_secs)
            || !(1..=MAX_ASSERTION_TTL_SECS).contains(&self.max_assertion_ttl_secs)
            || !(1..=MAX_REPLAYS_PER_KEY).contains(&self.max_replays_per_key)
            || !valid_permissions(self.allowed_permissions)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

struct Floor<'a> {
    permissions: Vec<&'a str>,
    cert_only: bool,
    max_key_ttl_secs: i64,
    max_assertion_ttl_secs: i64,
    max_replays_per_key: usize,
}

impl Floor<'_> {
    fn tighten(&mut self, policy: Policy<'_>) {
        self.permissions
            .retain(|p| policy.allowed_permissions.contains(p));
        self.cert_only |= policy.cert_only;
        self.max_key_ttl_secs = self.max_key_ttl_secs.min(policy.max_key_ttl_secs);
        self.max_assertion_ttl_secs = self
            .max_assertion_ttl_secs
            .min(policy.max_assertion_ttl_secs);
        self.max_replays_per_key = self.max_replays_per_key.min(policy.max_replays_per_key);
    }
}

fn require_direct_user(user: &UserPrincipal, live: Live<'_>) -> Result<(), Denial> {
    if user.domain_id() != Some(live.binding.tenant_id)
        || user.user() != live.actor
        || user.generation() == Generation(0)
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

// Private projection of the sealed operator. Its session generation is
// independent of the service principal's credential generation.
struct Authority<'a> {
    user: &'a UserPrincipal,
    admin: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: &'a [i64],
    unconfined: bool,
    has_global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl<'a> Authority<'a> {
    fn sealed(user: &'a UserPrincipal, admin: &'a AdminPrincipal) -> Self {
        Self {
            user,
            admin: (admin.actor(), admin.generation()),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids(),
            unconfined: admin.is_unconfined(),
            has_global: !admin.global_permissions().is_empty(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
    }

    fn authorize(&self, live: Live<'_>, requested: &[&str]) -> Result<(), Denial> {
        require_direct_user(self.user, live)?;
        let tenant = live.binding.tenant_id;
        // A second role could lend unconfined reach to an OU-only grant.
        if self.admin != (self.user.user(), self.user.generation())
            || self.admin_scope != Some(tenant)
            || self.roles.len() != 1
            || self.roles.first().is_none_or(|id| *id <= 0)
            || !self.unconfined
            || self.has_global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains(SECURITY))
            || self.permissions.len() > MAX_SCOPES
            || !self.permissions.contains(WRITE)
            || !self.permissions.iter().all(|p| security_permission(p))
        {
            return Err(Denial::Forbidden);
        }
        let granted = live.granted_permissions;
        if !live.evidence.active
            || !valid_permissions(requested)
            || !valid_permissions(granted)
            || !subset(requested, granted)
            || granted
                .iter()
                .any(|&p| security_permission(p) && !self.permissions.contains(p))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

type Pin = CtOutput<Sha256>;

fn pin(bytes: [u8; 32]) -> Result<Pin, Denial> {
    let digest = Pin::new(bytes.into());
    if digest == Pin::new([0; 32].into()) || digest == Pin::new(Sha256::digest([])) {
        return Err(Denial::InvalidPin);
    }
    Ok(digest)
}

fn check_lifetime(start: i64, end: i64, cap: i64) -> Result<(), Denial> {
    let ttl = end.checked_sub(start).ok_or(Denial::InvalidTime)?;
    if start < 0 || end > MAX_UNIX_SECONDS || !(1..=cap).contains(&ttl) {
        return Err(Denial::InvalidTime);
    }
    Ok(())
}

struct Used {
    id: Pin,
    expires_at: i64,
}

struct Key {
    pin: Pin,
    method: Method,
    not_before: i64,
    expires_at: i64,
    used: Vec<Used>,
}

impl Key {
    fn consume(&mut self, request: Request<'_>, floor: &Floor<'_>, now: i64) -> Result<(), Denial> {
        let credential = request.credential;
        if credential.method != self.method
            || credential.not_before != self.not_before
            || credential.expires_at != self.expires_at
        {
            return Err(Denial::InvalidPin);
        }
        check_lifetime(self.not_before, self.expires_at, floor.max_key_ttl_secs)?;
        check_lifetime(
            request.issued_at,
            request.expires_at,
            floor.max_assertion_ttl_secs,
        )?;
        if request.issued_at < self.not_before
            || request.issued_at > now
            || request.expires_at > self.expires_at
        {
            return Err(Denial::InvalidTime);
        }
        if now >= request.expires_at {
            return Err(Denial::Expired);
        }

        let id = pin(request.assertion_id_sha256)?;
        if self.used.iter().any(|entry| entry.id == id) {
            return Err(Denial::Replay);
        }
        if self.used.len() >= floor.max_replays_per_key {
            return Err(Denial::Capacity);
        }
        self.used.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.used.push(Used {
            id,
            expires_at: request.expires_at,
        });
        Ok(())
    }
}

pub struct AuthzServicePrincipalPinGuard<'a> {
    binding: Binding,
    expires_at: i64,
    held_floor: Floor<'a>,
    last_now: i64,
    terminal: Option<Denial>,
    keys: Vec<Key>,
}

impl<'a> AuthzServicePrincipalPinGuard<'a> {
    /// Provision an immutable roster from trusted storage. Two keys permit
    /// rotation overlap without sharing replay slots.
    pub fn new(
        binding: Binding,
        expires_at: i64,
        credentials: &[Credential],
        policy: Policy<'a>,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.sp_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        policy.validate()?;
        if !(1..=MAX_UNIX_SECONDS).contains(&expires_at) {
            return Err(Denial::InvalidTime);
        }
        if !(1..=MAX_KEYS).contains(&credentials.len()) {
            return Err(Denial::InvalidPin);
        }
        let mut keys = Vec::<Key>::new();
        keys.try_reserve_exact(credentials.len())
            .map_err(|_| Denial::Capacity)?;
        for credential in credentials {
            let pin = pin(credential.pin_sha256)?;
            if keys.iter().any(|key| key.pin == pin) {
                return Err(Denial::InvalidPin);
            }
            if policy.cert_only && credential.method == Method::ClientSecret {
                return Err(Denial::CertRequired);
            }
            check_lifetime(
                credential.not_before,
                credential.expires_at,
                policy.max_key_ttl_secs,
            )?;
            keys.push(Key {
                pin,
                method: credential.method,
                not_before: credential.not_before,
                expires_at: credential.expires_at,
                used: Vec::new(),
            });
        }
        let mut permissions = Vec::new();
        permissions
            .try_reserve_exact(policy.allowed_permissions.len())
            .map_err(|_| Denial::Capacity)?;
        permissions.extend_from_slice(policy.allowed_permissions);
        Ok(Self {
            binding,
            expires_at,
            held_floor: Floor {
                permissions,
                cert_only: policy.cert_only,
                max_key_ttl_secs: policy.max_key_ttl_secs,
                max_assertion_ttl_secs: policy.max_assertion_ttl_secs,
                max_replays_per_key: policy.max_replays_per_key,
            },
            last_now: 0,
            terminal: None,
            keys,
        })
    }

    /// Clockless lifecycle input. Success only means no terminal evidence.
    pub fn observe(&mut self, binding: Binding, evidence: Evidence) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        self.terminal = [
            (evidence.legal_hold, Denial::LegalHold),
            (evidence.immutable, Denial::Immutable),
            (evidence.locked, Denial::Locked),
            (evidence.compromised, Denial::Compromised),
            (evidence.revoked, Denial::Revoked),
            (evidence.disabled, Denial::Disabled),
        ]
        .into_iter()
        .find_map(|(present, reason)| (present || self.terminal == Some(reason)).then_some(reason));
        self.terminal.map_or(Ok(()), Err)
    }

    /// Supply fresh operator principals from the same direct session with one
    /// tenant-scoped security role granting `identity.write`. Success consumes
    /// the assertion for exactly this key through its signed expiry.
    pub fn check(
        &mut self,
        live: Live<'_>,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_with(live, || Authority::sealed(user, admin), request, now)
    }

    fn check_with<'operator>(
        &mut self,
        live: Live<'_>,
        authority: impl FnOnce() -> Authority<'operator>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        if request.binding != self.binding || live.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        self.observe(live.binding, live.evidence)?;
        authority().authorize(live, request.requested_permissions)?;
        if live.evidence.quarantined {
            return Err(Denial::Quarantined);
        }

        live.policy.validate()?;
        if !self
            .held_floor
            .permissions
            .iter()
            .any(|p| live.policy.allowed_permissions.contains(p))
        {
            return Err(Denial::InvalidPolicy);
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidTime);
        }

        // Commit trusted restrictions even when the credential is refused.
        // Advance before eviction so rollback cannot revive a consumed proof.
        self.held_floor.tighten(live.policy);
        self.last_now = now;
        for key in &mut self.keys {
            key.used.retain(|entry| now < entry.expires_at);
        }
        let floor = &self.held_floor;
        if !subset(live.granted_permissions, &floor.permissions) {
            return Err(Denial::Forbidden);
        }
        if request.credential.method == Method::ClientSecret
            && (floor.cert_only
                || live
                    .granted_permissions
                    .iter()
                    .any(|p| security_permission(p)))
        {
            return Err(Denial::CertRequired);
        }
        if now >= self.expires_at {
            return Err(Denial::Expired);
        }
        if request.expires_at > self.expires_at {
            return Err(Denial::InvalidTime);
        }
        let presented = pin(request.credential.pin_sha256)?;
        let key = self
            .keys
            .iter_mut()
            .find(|key| key.pin == presented)
            .ok_or(Denial::InvalidPin)?;
        key.consume(request, floor, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::principals::AuditMeta;
    use Denial::*;

    type Guard = AuthzServicePrincipalPinGuard<'static>;
    const BINDING: Binding = Binding {
        tenant_id: 7,
        sp_id: 42,
        generation: Generation(3),
    };
    const READ: &[&str] = &["mail.read"];
    const SEND: &[&str] = &["mail.send"];
    const POLICY: Policy<'static> = Policy {
        allowed_permissions: &["mail.read", "mail.send", "users.read", "security.write"],
        cert_only: false,
        max_key_ttl_secs: 200,
        max_assertion_ttl_secs: 60,
        max_replays_per_key: 3,
    };
    const CERT: Credential = Credential {
        method: Method::CertificateSpki,
        pin_sha256: [1; 32],
        not_before: 0,
        expires_at: 100,
    };
    const SECRET: Credential = Credential {
        method: Method::ClientSecret,
        pin_sha256: [2; 32],
        ..CERT
    };
    const REQUEST: Request<'static> = Request {
        binding: BINDING,
        credential: CERT,
        assertion_id_sha256: [3; 32],
        issued_at: 0,
        expires_at: 10,
        requested_permissions: READ,
    };

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn live() -> Live<'static> {
        Live {
            binding: BINDING,
            evidence: Evidence {
                active: true,
                ..Evidence::default()
            },
            actor: actor(23),
            granted_permissions: READ,
            policy: POLICY,
        }
    }

    fn guard() -> Guard {
        Guard::new(BINDING, 120, &[CERT, SECRET], POLICY).unwrap()
    }

    fn user(
        domain: Option<i64>,
        guest: bool,
        impersonator: Option<ActorId>,
        generation: Generation,
    ) -> UserPrincipal {
        UserPrincipal::new(
            actor(23),
            guest,
            domain,
            Default::default(),
            Default::default(),
            generation,
            impersonator,
            AuditMeta::new("", ""),
        )
    }

    // Project the DB-only admin mint at the private boundary. Use real sealed users.
    struct Fixture {
        user: UserPrincipal,
        classes: BTreeSet<String>,
        permissions: BTreeSet<String>,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                user: user(Some(7), false, None, Generation(4)),
                classes: BTreeSet::from([SECURITY.into()]),
                permissions: BTreeSet::from([WRITE.into(), "users.read".into()]),
            }
        }

        fn authority(&self) -> Authority<'_> {
            Authority {
                user: &self.user,
                admin: (actor(23), Generation(4)),
                admin_scope: Some(7),
                roles: &[5],
                unconfined: true,
                has_global: false,
                classes: Some(&self.classes),
                permissions: &self.permissions,
            }
        }
    }

    fn check(g: &mut Guard, live: Live<'_>, request: Request<'_>, now: i64) -> Result<(), Denial> {
        let fixture = Fixture::new();
        g.check_with(live, || fixture.authority(), request, now)
    }

    #[test]
    fn provisioning_rejects_invalid_bindings_and_ambiguous_or_empty_pins() {
        for b in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                sp_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(
                Guard::new(b, 120, &[CERT], POLICY).err(),
                Some(InvalidBinding)
            );
        }
        for keys in [&[][..], &[CERT, CERT], &[CERT, SECRET, CERT]] {
            assert_eq!(
                Guard::new(BINDING, 120, keys, POLICY).err(),
                Some(InvalidPin)
            );
        }
        for digest in [[0; 32], Sha256::digest([]).into()] {
            let key = Credential {
                pin_sha256: digest,
                ..CERT
            };
            assert_eq!(
                Guard::new(BINDING, 120, &[key], POLICY).err(),
                Some(InvalidPin)
            );
            let request = Request {
                assertion_id_sha256: digest,
                ..REQUEST
            };
            assert_eq!(check(&mut guard(), live(), request, 0), Err(InvalidPin));
        }
        let strict = Policy {
            cert_only: true,
            ..POLICY
        };
        assert_eq!(
            Guard::new(BINDING, 120, &[SECRET], strict).err(),
            Some(CertRequired)
        );
    }

    #[test]
    fn foreign_bindings_neither_read_nor_write_latches() {
        let mut revoked = live();
        revoked.evidence.revoked = true;
        revoked.evidence.quarantined = true;
        for foreign in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                sp_id: 43,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let r = Request {
                binding: foreign,
                ..REQUEST
            };
            let l = Live {
                binding: foreign,
                ..revoked
            };
            for latched in [false, true] {
                assert_eq!(check(&mut g, revoked, r, 0), Err(WrongBinding));
                assert_eq!(check(&mut g, l, REQUEST, 0), Err(WrongBinding));
                assert_eq!(
                    g.observe(
                        foreign,
                        Evidence {
                            legal_hold: true,
                            ..revoked.evidence
                        }
                    ),
                    Err(WrongBinding)
                );
                assert_eq!(
                    check(&mut g, live(), REQUEST, 0),
                    if latched { Err(Revoked) } else { Ok(()) }
                );
                assert_eq!(check(&mut g, revoked, REQUEST, i64::MAX), Err(Revoked));
            }
        }
    }

    #[test]
    fn clockless_terminal_priority_upgrades_even_without_authority() {
        let mut g = guard();
        let e = Evidence::default();
        let mut l = live();
        l.actor = actor(99);
        l.evidence = Evidence {
            revoked: true,
            disabled: true,
            ..e
        };
        assert_eq!(check(&mut g, l, REQUEST, -1), Err(Revoked));
        for (evidence, reason) in [
            (
                Evidence {
                    compromised: true,
                    revoked: true,
                    ..e
                },
                Compromised,
            ),
            (Evidence { locked: true, ..e }, Locked),
            (
                Evidence {
                    immutable: true,
                    ..e
                },
                Immutable,
            ),
            (
                Evidence {
                    legal_hold: true,
                    ..e
                },
                LegalHold,
            ),
        ] {
            assert_eq!(g.observe(BINDING, evidence), Err(reason));
            assert_eq!(g.observe(BINDING, l.evidence), Err(reason));
            assert_eq!(check(&mut g, live(), REQUEST, 0), Err(reason));
        }
        assert_eq!(
            guard().observe(
                BINDING,
                Evidence {
                    disabled: true,
                    ..e
                }
            ),
            Err(Disabled)
        );
    }

    #[test]
    fn sealed_direct_security_role_precedes_quarantine_policy_clock_and_inventory() {
        let f = Fixture::new();
        let mut g = guard();
        let mut l = live();
        l.policy.max_key_ttl_secs = 0;
        l.evidence.quarantined = true;
        let mut r = REQUEST;
        r.credential.pin_sha256 = [0; 32];
        let mut deny = |a: Authority<'_>| {
            assert_eq!(g.check_with(l, || a, r, i64::MAX), Err(Forbidden));
        };
        for invalid in [
            user(None, false, None, Generation(4)),
            user(Some(8), false, None, Generation(4)),
            user(Some(7), true, None, Generation(4)),
            user(Some(7), false, Some(actor(33)), Generation(4)),
            user(Some(7), false, None, Generation(0)),
            user(Some(7), false, None, Generation(4)).with_agent_grant_id(Some("agent".into())),
        ] {
            deny(Authority {
                user: &invalid,
                admin: (actor(23), invalid.generation()),
                ..f.authority()
            });
        }
        for authority in [
            Authority {
                admin: (actor(99), Generation(4)),
                ..f.authority()
            },
            Authority {
                admin: (actor(23), Generation(3)),
                ..f.authority()
            },
            Authority {
                admin_scope: None,
                ..f.authority()
            },
            Authority {
                admin_scope: Some(8),
                ..f.authority()
            },
            Authority {
                roles: &[],
                ..f.authority()
            },
            Authority {
                roles: &[0],
                ..f.authority()
            },
            Authority {
                roles: &[5, 6],
                ..f.authority()
            },
            Authority {
                unconfined: false,
                ..f.authority()
            },
            Authority {
                has_global: true,
                ..f.authority()
            },
            Authority {
                classes: None,
                ..f.authority()
            },
        ] {
            deny(authority);
        }
        for classes in [
            BTreeSet::new(),
            BTreeSet::from(["audit".into()]),
            BTreeSet::from(["security".into(), "system".into()]),
        ] {
            deny(Authority {
                classes: Some(&classes),
                ..f.authority()
            });
        }
        for name in [
            "users.impersonate",
            "users.create",
            "audit.read",
            "drive.manage",
            "identity.*",
            "Security.write",
        ] {
            let permissions = BTreeSet::from([WRITE.into(), name.into()]);
            deny(Authority {
                permissions: &permissions,
                ..f.authority()
            });
        }
        let missing = BTreeSet::from(["security.write".into()]);
        deny(Authority {
            permissions: &missing,
            ..f.authority()
        });
        assert_eq!(check(&mut g, l, r, i64::MAX), Err(Quarantined));
        l.evidence.quarantined = false;
        assert_eq!(check(&mut g, l, r, i64::MAX), Err(InvalidPolicy));
        assert_eq!(check(&mut g, live(), REQUEST, 0), Ok(()));
    }

    #[test]
    fn inactive_foreign_or_overbroad_grants_cannot_probe_or_change_state() {
        let mut g = guard();
        let mut l = live();
        l.policy.cert_only = true;
        l.evidence.active = false;
        assert_eq!(check(&mut g, l, REQUEST, 9), Err(Forbidden));
        l.evidence.active = true;
        l.actor = actor(99);
        assert_eq!(check(&mut g, l, REQUEST, 9), Err(Forbidden));
        l.actor = live().actor;
        l.evidence.quarantined = true;
        let overbroad = Request {
            requested_permissions: &["mail.read", "mail.send"],
            ..REQUEST
        };
        assert_eq!(check(&mut g, l, overbroad, 9), Err(Forbidden));
        let secret = Request {
            credential: SECRET,
            ..REQUEST
        };
        assert_eq!(check(&mut g, live(), secret, 0), Ok(()));
    }

    #[test]
    fn exact_grants_require_a_pinned_certificate_for_every_admin_permission() {
        let mut l = live();
        l.granted_permissions = &["mail.read", "users.read"];
        let mut r = REQUEST;
        r.requested_permissions = &["users.read", "mail.read"];
        assert_eq!(check(&mut guard(), l, r, 0), Ok(()));
        assert_eq!(check(&mut guard(), live(), r, 0), Err(Forbidden));
        assert_eq!(
            check(
                &mut guard(),
                live(),
                Request {
                    requested_permissions: SEND,
                    ..REQUEST
                },
                0
            ),
            Err(Forbidden)
        );
        r.credential = SECRET;
        assert_eq!(check(&mut guard(), l, r, 0), Err(CertRequired));
        r.requested_permissions = READ;
        assert_eq!(check(&mut guard(), l, r, 0), Err(CertRequired));
        assert_eq!(check(&mut guard(), live(), r, 0), Ok(()));
        l.granted_permissions = &["mail.read", "security.write"];
        assert_eq!(check(&mut guard(), l, REQUEST, 0), Err(Forbidden));
    }

    #[test]
    fn only_exact_catalog_names_in_all_three_permission_sets() {
        let reject = |names: &[&str]| {
            let policy = Policy {
                allowed_permissions: names,
                ..POLICY
            };
            assert_eq!(
                AuthzServicePrincipalPinGuard::new(BINDING, 120, &[CERT], policy).err(),
                Some(InvalidPolicy)
            );
            let l = Live {
                granted_permissions: names,
                ..live()
            };
            assert_eq!(check(&mut guard(), l, REQUEST, 0), Err(Forbidden));
            let r = Request {
                requested_permissions: names,
                ..REQUEST
            };
            assert_eq!(check(&mut guard(), live(), r, 0), Err(Forbidden));
        };
        reject(&[]);
        reject(&["mail.read", "mail.read"]);
        reject(&["mail.read"; MAX_SCOPES + 1]);
        for name in [
            "",
            "*",
            "mail.*",
            "users.impersonate",
            "audit.export",
            "admin.read",
            "Mail.read",
            "mail.read ",
            "-0.0",
        ] {
            reject(&["mail.read", name]);
        }
        for ch in [
            '\u{c}', '\u{a0}', '\u{034f}', '\u{115f}', '\u{1160}', '\u{3164}', '\u{ffa0}',
            '\u{3000}',
        ]
        .into_iter()
        .chain('\u{fe00}'..='\u{fe0f}')
        .chain('\u{e0100}'..='\u{e01ef}')
        {
            reject(&["mail.read", &format!("mail.{ch}send")]);
        }
    }

    #[test]
    fn stale_snapshots_cannot_undo_any_restriction_even_after_a_denial() {
        let mut g = guard();
        let mut l = live();
        l.policy = Policy {
            allowed_permissions: READ,
            cert_only: true,
            max_key_ttl_secs: 100,
            max_assertion_ttl_secs: 10,
            max_replays_per_key: 1,
        };
        let secret = Request {
            credential: SECRET,
            ..REQUEST
        };
        assert_eq!(check(&mut g, l, secret, 0), Err(CertRequired));
        assert_eq!(check(&mut g, live(), secret, 0), Err(CertRequired));
        let send = Request {
            requested_permissions: SEND,
            ..REQUEST
        };
        assert_eq!(
            check(
                &mut g,
                Live {
                    granted_permissions: SEND,
                    ..live()
                },
                send,
                0
            ),
            Err(Forbidden)
        );
        let long = Request {
            expires_at: 11,
            ..REQUEST
        };
        assert_eq!(check(&mut g, live(), long, 0), Err(InvalidTime));
        assert_eq!(check(&mut g, live(), REQUEST, 0), Ok(()));
        let next = Request {
            assertion_id_sha256: [5; 32],
            ..REQUEST
        };
        assert_eq!(check(&mut g, live(), next, 0), Err(Capacity));
        l.policy.max_key_ttl_secs = 99;
        assert_eq!(check(&mut g, l, next, 0), Err(InvalidTime));
        assert_eq!(check(&mut g, live(), next, 0), Err(InvalidTime));
    }

    #[test]
    fn invalid_or_disjoint_policy_and_invalid_clock_leave_floor_time_and_cache_untouched() {
        let mut g = guard();
        let mut l = live();
        l.policy.allowed_permissions = READ;
        assert_eq!(check(&mut g, l, REQUEST, 1), Ok(()));
        let strict = Policy {
            cert_only: true,
            max_key_ttl_secs: 1,
            max_assertion_ttl_secs: 1,
            max_replays_per_key: 1,
            ..POLICY
        };
        for policy in [
            Policy {
                allowed_permissions: SEND,
                ..strict
            },
            Policy {
                allowed_permissions: &[],
                ..strict
            },
            Policy {
                max_assertion_ttl_secs: i64::MAX,
                ..strict
            },
            Policy {
                max_key_ttl_secs: 0,
                ..strict
            },
            Policy {
                max_replays_per_key: usize::MAX,
                ..strict
            },
        ] {
            assert_eq!(
                check(&mut g, Live { policy, ..l }, REQUEST, 11),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 0, i64::MAX] {
            assert_eq!(
                check(
                    &mut g,
                    Live {
                        policy: strict,
                        ..l
                    },
                    REQUEST,
                    now
                ),
                Err(InvalidTime)
            );
        }
        assert_eq!(g.last_now, 1);
        assert_eq!(g.held_floor.permissions, READ);
        assert!(!g.held_floor.cert_only);
        assert_eq!(g.held_floor.max_replays_per_key, POLICY.max_replays_per_key);
        assert_eq!(g.held_floor.max_key_ttl_secs, POLICY.max_key_ttl_secs);
        assert_eq!(
            g.held_floor.max_assertion_ttl_secs,
            POLICY.max_assertion_ttl_secs
        );
        assert_eq!(check(&mut g, live(), REQUEST, 1), Err(Replay));
        assert_eq!(
            check(
                &mut g,
                live(),
                Request {
                    credential: SECRET,
                    ..REQUEST
                },
                1
            ),
            Ok(())
        );
    }

    #[test]
    fn pins_bind_method_digest_and_certificate_window() {
        let mut g = guard();
        for credential in [
            Credential {
                pin_sha256: [0; 32],
                ..CERT
            },
            Credential {
                pin_sha256: [9; 32],
                ..CERT
            },
            Credential {
                method: Method::ClientSecret,
                ..CERT
            },
            Credential {
                not_before: 1,
                ..CERT
            },
            Credential {
                expires_at: 101,
                ..CERT
            },
        ] {
            let result = check(
                &mut g,
                live(),
                Request {
                    credential,
                    ..REQUEST
                },
                0,
            );
            assert_eq!(result, Err(InvalidPin));
            assert_eq!(format!("{result:?}"), "Err(InvalidPin)");
        }
        assert_eq!(check(&mut g, live(), REQUEST, 0), Ok(()));
    }

    #[test]
    fn replay_quota_and_consumption_are_per_key_with_exclusive_expiry() {
        let other = Credential {
            pin_sha256: [7; 32],
            ..CERT
        };
        let mut g = Guard::new(BINDING, 120, &[CERT, other], POLICY).unwrap();
        let mut l = live();
        l.policy.max_replays_per_key = 1;
        let alternate = Request {
            credential: other,
            expires_at: 20,
            ..REQUEST
        };
        let fresh = Request {
            assertion_id_sha256: [4; 32],
            issued_at: 1,
            expires_at: 15,
            ..REQUEST
        };
        assert_eq!(check(&mut g, l, REQUEST, 0), Ok(()));
        assert_eq!(check(&mut g, l, fresh, 1), Err(Capacity));
        assert_eq!(check(&mut g, l, REQUEST, 1), Err(Replay));
        assert_eq!(check(&mut g, l, alternate, 1), Ok(()));
        assert_eq!(check(&mut g, l, REQUEST, 10), Err(Expired));
        assert_eq!(check(&mut g, l, REQUEST, 9), Err(InvalidTime));
        assert_eq!(check(&mut g, l, fresh, 10), Ok(()));
        assert_eq!(check(&mut g, l, alternate, 10), Err(Replay));
    }

    #[test]
    fn assertion_must_fit_both_credential_and_service_principal_lifetimes() {
        let key = Credential {
            not_before: 1,
            ..CERT
        };
        let mut delayed = Guard::new(BINDING, 120, &[key], POLICY).unwrap();
        let mut early = Request {
            credential: key,
            ..REQUEST
        };
        assert_eq!(check(&mut delayed, live(), early, 1), Err(InvalidTime));
        early.issued_at = 1;
        assert_eq!(check(&mut delayed, live(), early, 1), Ok(()));

        let mut g = guard();
        for (start, end, now) in [
            (i64::MIN, i64::MAX, 0),
            (-1, 9, 0),
            (0, 0, 0),
            (1, 10, 0),
            (90, 101, 90),
        ] {
            let r = Request {
                issued_at: start,
                expires_at: end,
                ..REQUEST
            };
            assert_eq!(check(&mut g, live(), r, now), Err(InvalidTime));
        }
        let end = Request {
            issued_at: 90,
            expires_at: 100,
            ..REQUEST
        };
        assert_eq!(check(&mut g, live(), end, 99), Ok(()));
        assert_eq!(check(&mut g, live(), end, 100), Err(Expired));
        let mut short = Guard::new(BINDING, 9, &[CERT], POLICY).unwrap();
        assert_eq!(check(&mut short, live(), REQUEST, 0), Err(InvalidTime));
        assert_eq!(check(&mut short, live(), REQUEST, 9), Err(Expired));
        assert_eq!(check(&mut short, live(), REQUEST, 8), Err(InvalidTime));
    }
}
