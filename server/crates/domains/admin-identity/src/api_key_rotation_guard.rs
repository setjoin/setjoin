//! In-memory admission for one tenant. Share the guard across all attempts.
//! The caller owns durable history, revocation and clock state across restarts.
//! Supply live key evidence and grants independently of request data. Translate
//! all refusals to a uniform external denial. Times are UTC Unix seconds.
#![forbid(unsafe_code)]

use crate::roles::ALL_PERMISSIONS;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};

pub const MAX_KEYS_PER_TENANT: usize = 256;
pub const MAX_ISSUES_PER_TENANT: usize = 4096;
pub const MAX_OVERLAP_SECS: i64 = 86_400;
pub const MAX_LIFETIME_SECS: i64 = 365 * 86_400;
pub const PREFIX_BYTES: usize = 12;
pub const ROTATE_PERMISSION: &str = "identity.write";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    Revoked,
    InvalidTime,
    InvalidLifetime,
    InvalidOverlap,
    InvalidCredential,
    InvalidScopes,
    Conflict,
    Capacity,
}

#[derive(Clone, Copy)]
pub enum Status {
    Active,
    Disabled,
    Revoked,
    Compromised,
}

/// Trusted status for the logical key, covering all of its generations.
/// Never resolve this binding from a presented prefix alone.
#[derive(Clone, Copy)]
pub struct LiveKey {
    pub tenant_id: i64,
    pub key_id: i64,
    pub status: Status,
}

/// One live, whole-tenant assignment projection for this request. Exclude
/// OU, scope-set, inactive and other tenants' grants. AdminPrincipal's union
/// of permissions alone cannot prove which assignment granted each scope.
pub struct TenantGrant<'a> {
    pub tenant_id: i64,
    pub actor: ActorId,
    pub generation: Generation,
    pub permissions: &'a [&'a str],
}

pub struct Access<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
    pub grant: TenantGrant<'a>,
}

/// Independent random 12-character lowercase hex identifier and random
/// 256-bit secret. Neither value is retained in plaintext or returned.
#[derive(Clone, Copy)]
pub struct Credential<'a> {
    pub prefix: &'a str,
    pub secret: &'a [u8; 32],
}

pub struct Issue<'a> {
    pub credential: Credential<'a>,
    pub scopes: &'a [&'a str],
    pub lifetime_secs: i64,
}

pub enum Change<'a> {
    Register(Issue<'a>),
    Rotate {
        expected_generation: u64,
        next: Issue<'a>,
        overlap_secs: i64,
    },
    Revoke,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Receipt {
    Issued {
        generation: u64,
        expires_at: i64,
        previous_until: Option<i64>,
    },
    Revoked,
}

// Process-local bits only. Never persist catalog positions as permission IDs.
#[derive(Clone, Copy)]
struct Scopes(u64);

impl Scopes {
    fn parse(names: &[&str]) -> Result<Self, Denial> {
        if names.is_empty() || names.len() > ALL_PERMISSIONS.len() {
            return Err(Denial::InvalidScopes);
        }
        let mut bits = 0;
        for &name in names {
            let index = ALL_PERMISSIONS
                .iter()
                .position(|&known| known == name)
                .and_then(|i| u32::try_from(i).ok())
                .ok_or(Denial::InvalidScopes)?;
            let bit = 1u64.checked_shl(index).ok_or(Denial::InvalidScopes)?;
            if bits & bit != 0 {
                return Err(Denial::InvalidScopes);
            }
            bits |= bit;
        }
        Ok(Self(bits))
    }

    fn subset_of(self, ceiling: Self) -> bool {
        self.0 & ceiling.0 == self.0
    }
}

fn require_direct_user(
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant: Option<&str>,
) -> Result<(), Denial> {
    if user.1 .0 == 0 || user != admin || guest || impersonator.is_some() || agent_grant.is_some() {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

impl Access<'_> {
    fn authorize(self, tenant: i64) -> Result<Scopes, Denial> {
        let Self { user, admin, grant } = self;
        require_direct_user(
            (user.user(), user.generation()),
            (admin.actor(), admin.generation()),
            user.is_guest(),
            user.impersonator(),
            user.agent_grant_id(),
        )?;
        require_tenant_writer(
            tenant,
            user.domain_id(),
            admin.enforced_domain_scope(),
            admin.is_unconfined(),
            admin.sod_enforced().then(|| admin.active_sod_classes()),
        )?;
        grant.validate(tenant, (user.user(), user.generation()), |permission| {
            admin.require_permission(permission).is_ok()
        })
    }
}

fn require_tenant_writer(
    tenant: i64,
    home: Option<i64>,
    enforced: Option<i64>,
    unconfined: bool,
    sod_classes: Option<&std::collections::BTreeSet<String>>,
) -> Result<(), Denial> {
    if home != Some(tenant)
        || enforced != Some(tenant)
        || !unconfined
        || sod_classes.is_some_and(|classes| classes.len() != 1 || !classes.contains("security"))
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

impl TenantGrant<'_> {
    fn validate(
        self,
        tenant: i64,
        session: (ActorId, Generation),
        allowed: impl Fn(&str) -> bool,
    ) -> Result<Scopes, Denial> {
        if self.tenant_id != tenant
            || self.generation.0 == 0
            || (self.actor, self.generation) != session
        {
            return Err(Denial::Forbidden);
        }
        let scopes = Scopes::parse(self.permissions)?;
        if !self.permissions.contains(&ROTATE_PERMISSION)
            || !self
                .permissions
                .iter()
                .all(|permission| allowed(permission))
        {
            return Err(Denial::Forbidden);
        }
        Ok(scopes)
    }
}

struct Fingerprint {
    prefix: CtOutput<Sha256>,
    secret: CtOutput<Sha256>,
}

impl Fingerprint {
    fn new(credential: Credential<'_>) -> Result<Self, Denial> {
        let Credential { prefix, secret } = credential;
        if prefix.len() != PREFIX_BYTES
            || !prefix
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            || CtOutput::<Sha256>::new((*secret).into()) == CtOutput::new([0; 32].into())
        {
            return Err(Denial::InvalidCredential);
        }
        Ok(Self {
            prefix: CtOutput::new(Sha256::digest(prefix.as_bytes())),
            secret: CtOutput::new(Sha256::digest(secret)),
        })
    }

    fn remember(self, history: &mut Vec<Self>) -> Result<(), Denial> {
        if history.len() >= MAX_ISSUES_PER_TENANT {
            return Err(Denial::Capacity);
        }
        let mut reused = false;
        for prior in history.iter() {
            reused |= (prior.secret == self.secret) | (prior.prefix == self.prefix);
        }
        if reused {
            return Err(Denial::InvalidCredential);
        }
        history.try_reserve(1).map_err(|_| Denial::Capacity)?;
        history.push(self);
        Ok(())
    }
}

struct Slot {
    fingerprint: usize,
    scopes: Scopes,
    expires_at: i64,
}

struct Active {
    generation: u64,
    last_now: i64,
    current: Slot,
    previous: Option<Slot>,
}

impl Active {
    // Even a denied attempt at a deadline must prevent clock rollback from
    // resurrecting a retired or expired credential.
    fn advance(&mut self, now: i64) -> Result<(), Denial> {
        if now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        self.last_now = now;
        Ok(())
    }
}

struct Record {
    key_id: i64,
    // None is a permanent tombstone, including for unseen terminal evidence.
    active: Option<Active>,
}

pub struct ApiKeyRotationGuard {
    tenant_id: i64,
    records: Vec<Record>,
    // Never recycle a prefix or secret, including after expiry or revocation.
    history: Vec<Fingerprint>,
}

impl ApiKeyRotationGuard {
    pub fn new(tenant_id: i64) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::Forbidden);
        }
        // A terminal observation must never need to allocate.
        let mut records = Vec::new();
        records
            .try_reserve_exact(MAX_KEYS_PER_TENANT)
            .map_err(|_| Denial::Capacity)?;
        Ok(Self {
            tenant_id,
            records,
            history: Vec::new(),
        })
    }

    /// Observe before any clock, policy, actor or non-terminal check. Only
    /// trusted evidence can set a latch without an authorized admin action.
    /// Success here does not authenticate a credential or prove registration.
    pub fn observe(&mut self, key: LiveKey) -> Result<(), Denial> {
        self.check_latch(key)?;
        if !matches!(key.status, Status::Active) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn check_latch(&mut self, key: LiveKey) -> Result<(), Denial> {
        if key.tenant_id != self.tenant_id || key.key_id <= 0 {
            return Err(Denial::Forbidden);
        }
        let terminal = matches!(key.status, Status::Revoked | Status::Compromised);
        if let Some(record) = self.records.iter_mut().find(|r| r.key_id == key.key_id) {
            if terminal {
                record.active = None;
            }
            if record.active.is_none() {
                return Err(Denial::Revoked);
            }
        } else if terminal {
            // Records are never evicted. A full tenant cannot admit this ID.
            if self.records.len() < MAX_KEYS_PER_TENANT {
                self.records.push(Record {
                    key_id: key.key_id,
                    active: None,
                });
            }
            return Err(Denial::Revoked);
        }
        Ok(())
    }

    /// Registration and rotation require a direct, live tenant writer.
    /// Authorized revocation takes effect even if the clock is unavailable.
    pub fn apply(
        &mut self,
        key: LiveKey,
        access: Access<'_>,
        change: Change<'_>,
        now: i64,
    ) -> Result<Receipt, Denial> {
        self.apply_with(key, |tenant| access.authorize(tenant), change, now)
    }

    fn apply_with(
        &mut self,
        key: LiveKey,
        authorize: impl FnOnce(i64) -> Result<Scopes, Denial>,
        change: Change<'_>,
        now: i64,
    ) -> Result<Receipt, Denial> {
        self.check_latch(key)?;
        let ceiling = authorize(self.tenant_id)?;
        let (issue, rotation) = match change {
            Change::Revoke => {
                let record = self
                    .records
                    .iter_mut()
                    .find(|r| r.key_id == key.key_id)
                    .ok_or(Denial::Forbidden)?;
                record.active = None;
                return Ok(Receipt::Revoked);
            }
            Change::Register(issue) => (issue, None),
            Change::Rotate {
                expected_generation,
                next,
                overlap_secs,
            } => (next, Some((expected_generation, overlap_secs))),
        };
        if !matches!(key.status, Status::Active) {
            return Err(Denial::Forbidden);
        }
        if now < 0 {
            return Err(Denial::InvalidTime);
        }
        if !(1..=MAX_LIFETIME_SECS).contains(&issue.lifetime_secs) {
            return Err(Denial::InvalidLifetime);
        }
        let expires_at = now
            .checked_add(issue.lifetime_secs)
            .ok_or(Denial::InvalidTime)?;
        let (generation, previous_until) = match rotation {
            None => (1, None),
            Some((expected, overlap)) => {
                if !(1..=MAX_OVERLAP_SECS).contains(&overlap) || overlap >= issue.lifetime_secs {
                    return Err(Denial::InvalidOverlap);
                }
                let until = now.checked_add(overlap).ok_or(Denial::InvalidTime)?;
                (
                    expected.checked_add(1).ok_or(Denial::Conflict)?,
                    Some(until),
                )
            }
        };
        let scopes = Scopes::parse(issue.scopes)?;
        if !scopes.subset_of(ceiling) {
            return Err(Denial::Forbidden);
        }
        let fingerprint = Fingerprint::new(issue.credential)?;
        let current = Slot {
            fingerprint: self.history.len(),
            scopes,
            expires_at,
        };
        let record = self.records.iter_mut().find(|r| r.key_id == key.key_id);
        if let Some(until) = previous_until {
            let active = record
                .and_then(|r| r.active.as_mut())
                .ok_or(Denial::Forbidden)?;
            if active.generation.checked_add(1) != Some(generation)
                || active.previous.as_ref().is_some_and(|p| now < p.expires_at)
            {
                return Err(Denial::Conflict);
            }
            if !scopes.subset_of(active.current.scopes) {
                return Err(Denial::Forbidden);
            }
            active.advance(now)?;
            if until > active.current.expires_at {
                return Err(Denial::InvalidTime);
            }
            fingerprint.remember(&mut self.history)?;
            let mut old = std::mem::replace(&mut active.current, current);
            old.expires_at = until;
            active.previous = Some(old);
            active.generation = generation;
        } else {
            if record.is_some() {
                return Err(Denial::Conflict);
            }
            if self.records.len() >= MAX_KEYS_PER_TENANT {
                return Err(Denial::Capacity);
            }
            fingerprint.remember(&mut self.history)?;
            self.records.push(Record {
                key_id: key.key_id,
                active: Some(Active {
                    generation,
                    last_now: now,
                    current,
                    previous: None,
                }),
            });
        }
        Ok(Receipt::Issued {
            generation,
            expires_at,
            previous_until,
        })
    }

    /// Require both components and an exact permission on the same live slot.
    /// Overlap and lifetime deadlines are exclusive.
    pub fn verify(
        &mut self,
        key: LiveKey,
        credential: Credential<'_>,
        permission: &str,
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(key)?;
        if now < 0 {
            return Err(Denial::InvalidTime);
        }
        let required = Scopes::parse(&[permission])?;
        let candidate = Fingerprint::new(credential)?;
        let active = self
            .records
            .iter_mut()
            .find(|r| r.key_id == key.key_id)
            .and_then(|r| r.active.as_mut())
            .ok_or(Denial::Forbidden)?;
        active.advance(now)?;
        let matches = |slot: &Slot| {
            self.history.get(slot.fingerprint).is_some_and(|stored| {
                (stored.prefix == candidate.prefix)
                    & (stored.secret == candidate.secret)
                    & required.subset_of(slot.scopes)
                    & (now < slot.expires_at)
            })
        };
        if matches(&active.current) | active.previous.as_ref().is_some_and(matches) {
            Ok(())
        } else {
            Err(Denial::Forbidden)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: LiveKey = LiveKey {
        tenant_id: 7,
        key_id: 1,
        status: Status::Active,
    };
    const OLD: Credential<'static> = Credential {
        prefix: "0123456789ab",
        secret: &[1; 32],
    };
    const NEW: Credential<'static> = Credential {
        prefix: "abcdef123456",
        secret: &[2; 32],
    };
    const THIRD: Credential<'static> = Credential {
        prefix: "9876543210ab",
        secret: &[3; 32],
    };
    const READ: &str = "users.read";
    const WRITE: &str = "users.create";

    fn writer(_: i64) -> Result<Scopes, Denial> {
        Scopes::parse(&[ROTATE_PERMISSION, READ, WRITE, "roles.manage"])
    }

    fn initial() -> Change<'static> {
        Change::Register(Issue {
            credential: OLD,
            scopes: &[READ, WRITE],
            lifetime_secs: MAX_LIFETIME_SECS,
        })
    }

    fn rotate<'a>(
        credential: Credential<'a>,
        scopes: &'a [&'a str],
        lifetime_secs: i64,
        overlap_secs: i64,
        expected_generation: u64,
    ) -> Change<'a> {
        Change::Rotate {
            expected_generation,
            next: Issue {
                credential,
                scopes,
                lifetime_secs,
            },
            overlap_secs,
        }
    }

    fn normal() -> Change<'static> {
        rotate(NEW, &[READ], 60, 5, 1)
    }

    fn registered() -> ApiKeyRotationGuard {
        let mut guard = ApiKeyRotationGuard::new(KEY.tenant_id).unwrap();
        assert_eq!(
            guard.apply_with(KEY, writer, initial(), 0),
            Ok(Receipt::Issued {
                generation: 1,
                expires_at: MAX_LIFETIME_SECS,
                previous_until: None,
            })
        );
        guard
    }

    fn overlapping() -> ApiKeyRotationGuard {
        let mut guard = registered();
        assert_eq!(
            guard.apply_with(KEY, writer, normal(), 10),
            Ok(Receipt::Issued {
                generation: 2,
                expires_at: 70,
                previous_until: Some(15),
            })
        );
        guard
    }

    #[test]
    fn direct_user_and_exact_tenant_permissions() {
        let actor = ActorId::new(1).unwrap();
        let other = ActorId::new(2).unwrap();
        let generation = Generation(3);
        let session = (actor, generation);
        assert!(require_direct_user(session, session, false, None, None).is_ok());
        for (admin, guest, impersonator, agent) in [
            ((other, generation), false, None, None),
            ((actor, Generation(4)), false, None, None),
            (session, true, None, None),
            (session, false, Some(other), None),
            (session, false, None, Some("")),
        ] {
            assert_eq!(
                require_direct_user(session, admin, guest, impersonator, agent),
                Err(Denial::Forbidden)
            );
        }
        let grant = || TenantGrant {
            tenant_id: 7,
            actor,
            generation,
            permissions: &[READ, "identity.write"],
        };
        assert!(grant().validate(7, session, |_| true).is_ok());
        assert!(grant().validate(8, session, |_| true).is_err());
        assert!(grant().validate(7, (other, generation), |_| true).is_err());
        assert!(grant()
            .validate(7, (actor, Generation(4)), |_| true)
            .is_err());
        assert!(grant().validate(7, session, |p| p == READ).is_err());
        assert!(grant()
            .validate(7, session, |p| p == ROTATE_PERMISSION)
            .is_err());
        let wrong = TenantGrant {
            permissions: &["security.write"],
            ..grant()
        };
        assert!(wrong.validate(7, session, |_| true).is_err());
    }

    #[test]
    fn only_whole_tenant_security_writers_are_eligible_under_sod() {
        let security = std::collections::BTreeSet::from(["security".to_owned()]);
        let mixed = std::collections::BTreeSet::from(["security".to_owned(), "audit".to_owned()]);
        let audit = std::collections::BTreeSet::from(["audit".to_owned()]);
        let tenant = Some(7);
        assert!(require_tenant_writer(7, tenant, tenant, true, None).is_ok());
        assert!(require_tenant_writer(7, tenant, tenant, true, Some(&security)).is_ok());
        for (home, scope, whole, classes) in [
            (None, tenant, true, &security),
            (Some(8), tenant, true, &security),
            (tenant, None, true, &security),
            (tenant, Some(8), true, &security),
            (tenant, tenant, false, &security),
            (tenant, tenant, true, &mixed),
            (tenant, tenant, true, &audit),
        ] {
            assert_eq!(
                require_tenant_writer(7, home, scope, whole, Some(classes)),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn scope_sets_are_exact_and_bounded_by_both_authorities() {
        assert!(Scopes::parse(ALL_PERMISSIONS).is_ok());
        let mut guard = registered();
        for scopes in [
            &[][..],
            &["*"],
            &["users"],
            &["Users.read"],
            &["users.read "],
            &[READ, READ],
            &["users.read\u{3164}"],
            &[READ; 65],
        ] {
            assert_eq!(
                guard.apply_with(KEY, writer, rotate(NEW, scopes, 60, 5, 1), 10),
                Err(Denial::InvalidScopes)
            );
        }
        let limited = |_| Scopes::parse(&[ROTATE_PERMISSION, READ]);
        assert_eq!(
            guard.apply_with(KEY, limited, rotate(NEW, &[WRITE], 60, 5, 1), 10),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            guard.apply_with(KEY, writer, rotate(NEW, &["roles.manage"], 60, 5, 1), 10),
            Err(Denial::Forbidden)
        );
        assert!(guard.apply_with(KEY, limited, normal(), 10).is_ok());
        assert_eq!(
            guard.apply_with(KEY, writer, rotate(THIRD, &[WRITE], 60, 5, 2), 15),
            Err(Denial::Forbidden)
        );
    }

    #[test]
    fn both_components_and_permission_must_match_one_unexpired_slot() {
        let mut guard = overlapping();
        assert_eq!(guard.verify(KEY, OLD, WRITE, 10), Ok(()));
        assert_eq!(guard.verify(KEY, NEW, READ, 10), Ok(()));
        assert_eq!(guard.verify(KEY, NEW, WRITE, 10), Err(Denial::Forbidden));
        for credential in [
            Credential {
                prefix: OLD.prefix,
                ..NEW
            },
            Credential {
                prefix: NEW.prefix,
                ..OLD
            },
        ] {
            assert_eq!(
                guard.verify(KEY, credential, READ, 10),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(guard.verify(KEY, OLD, READ, 14), Ok(()));
        assert_eq!(guard.verify(KEY, OLD, READ, 15), Err(Denial::Forbidden));
        assert_eq!(guard.verify(KEY, OLD, READ, 14), Err(Denial::InvalidTime));
        assert_eq!(guard.verify(KEY, NEW, READ, 69), Ok(()));
        assert_eq!(guard.verify(KEY, NEW, READ, 70), Err(Denial::Forbidden));
        assert_eq!(guard.verify(KEY, NEW, READ, 69), Err(Denial::InvalidTime));
    }

    #[test]
    fn cannot_restart_overlap_replay_generation_or_recycle_credentials() {
        let mut guard = overlapping();
        let next = || rotate(THIRD, &[READ], 60, 5, 2);
        assert_eq!(
            guard.apply_with(KEY, writer, next(), 14),
            Err(Denial::Conflict)
        );
        assert_eq!(
            guard.apply_with(KEY, writer, normal(), 15),
            Err(Denial::Conflict)
        );
        assert!(guard.apply_with(KEY, writer, next(), 15).is_ok());
        for credential in [
            OLD,
            NEW,
            THIRD,
            Credential {
                prefix: OLD.prefix,
                secret: &[4; 32],
            },
            Credential {
                prefix: "aaaaaaaaaaaa",
                ..OLD
            },
        ] {
            assert_eq!(
                guard.apply_with(KEY, writer, rotate(credential, &[READ], 60, 5, 3), 20),
                Err(Denial::InvalidCredential)
            );
        }
        assert_eq!(guard.verify(KEY, THIRD, READ, 20), Ok(()));
        assert_eq!(guard.history.len(), 3);
    }

    #[test]
    fn terminal_evidence_precedes_clock_policy_authorization_and_state() {
        for status in [Status::Revoked, Status::Compromised] {
            let terminal = LiveKey { status, ..KEY };
            for now in [-1, 0, i64::MAX] {
                let mut guard = overlapping();
                assert_eq!(
                    guard.apply_with(
                        terminal,
                        |_| unreachable!(),
                        rotate(OLD, &[], 0, -1, u64::MAX),
                        now
                    ),
                    Err(Denial::Revoked)
                );
                for credential in [OLD, NEW] {
                    assert_eq!(
                        guard.verify(KEY, credential, READ, 11),
                        Err(Denial::Revoked)
                    );
                }
                let disabled = LiveKey {
                    status: Status::Disabled,
                    ..KEY
                };
                assert_eq!(guard.verify(disabled, NEW, "", -1), Err(Denial::Revoked));
                assert_eq!(
                    guard.apply_with(KEY, writer, initial(), now),
                    Err(Denial::Revoked)
                );
                assert_eq!(
                    guard.apply_with(KEY, writer, normal(), 11),
                    Err(Denial::Revoked)
                );

                let mut guard = registered();
                assert_eq!(guard.verify(terminal, NEW, "", now), Err(Denial::Revoked));
                assert_eq!(guard.verify(KEY, OLD, READ, 1), Err(Denial::Revoked));
            }
        }
    }

    #[test]
    fn only_matching_evidence_or_authorized_revoke_can_disable_a_key() {
        let mut guard = overlapping();
        let terminal = LiveKey {
            status: Status::Compromised,
            ..KEY
        };
        assert_eq!(
            guard.observe(LiveKey {
                tenant_id: 8,
                ..terminal
            }),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            guard.observe(LiveKey {
                key_id: 0,
                ..terminal
            }),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            guard.observe(LiveKey {
                key_id: 2,
                ..terminal
            }),
            Err(Denial::Revoked)
        );
        assert_eq!(
            guard.apply_with(LiveKey { key_id: 2, ..KEY }, writer, initial(), 0),
            Err(Denial::Revoked)
        );
        let denied = |_| Err(Denial::Forbidden);
        assert_eq!(
            guard.apply_with(KEY, denied, Change::Revoke, 10),
            Err(Denial::Forbidden)
        );
        assert_eq!(guard.verify(KEY, NEW, READ, 10), Ok(()));
        assert_eq!(
            guard.apply_with(KEY, writer, Change::Revoke, -1),
            Ok(Receipt::Revoked)
        );
        assert_eq!(guard.verify(KEY, OLD, READ, 10), Err(Denial::Revoked));
        assert_eq!(guard.verify(KEY, NEW, READ, 10), Err(Denial::Revoked));
    }

    #[test]
    fn failed_rotation_cannot_reopen_an_expired_window() {
        let mut guard = overlapping();
        let reuse = rotate(OLD, &[READ], 60, 5, 2);
        assert_eq!(
            guard.apply_with(KEY, writer, reuse, 15),
            Err(Denial::InvalidCredential)
        );
        assert_eq!(guard.verify(KEY, OLD, READ, 14), Err(Denial::InvalidTime));
        let too_late = || rotate(THIRD, &[READ], 60, 2, 2);
        assert_eq!(
            guard.apply_with(KEY, writer, too_late(), 69),
            Err(Denial::InvalidTime)
        );
        assert_eq!(guard.verify(KEY, NEW, READ, 69), Ok(()));
        assert_eq!(
            guard.apply_with(KEY, writer, too_late(), 70),
            Err(Denial::InvalidTime)
        );
        assert_eq!(guard.verify(KEY, NEW, READ, 69), Err(Denial::InvalidTime));
        assert_eq!(guard.history.len(), 2);
    }

    #[test]
    fn lifetime_overlap_and_counter_errors_do_not_consume_a_generation() {
        let mut guard = registered();
        for (now, lifetime, overlap, generation, error) in [
            (-1, 60, 1, 1, Denial::InvalidTime),
            (i64::MAX, 60, 1, 1, Denial::InvalidTime),
            (0, -1, 1, 1, Denial::InvalidLifetime),
            (0, 0, 1, 1, Denial::InvalidLifetime),
            (0, MAX_LIFETIME_SECS + 1, 1, 1, Denial::InvalidLifetime),
            (0, 60, -1, 1, Denial::InvalidOverlap),
            (0, 60, 0, 1, Denial::InvalidOverlap),
            (0, 60, 60, 1, Denial::InvalidOverlap),
            (
                0,
                MAX_LIFETIME_SECS,
                MAX_OVERLAP_SECS + 1,
                1,
                Denial::InvalidOverlap,
            ),
            (0, 60, 1, u64::MAX, Denial::Conflict),
        ] {
            let change = rotate(NEW, &[READ], lifetime, overlap, generation);
            assert_eq!(guard.apply_with(KEY, writer, change, now), Err(error));
        }
        assert_eq!(guard.history.len(), 1);
        assert_eq!(guard.verify(KEY, OLD, READ, -1), Err(Denial::InvalidTime));
        assert_eq!(guard.verify(KEY, OLD, READ, 0), Ok(()));
        let change = rotate(NEW, &[READ], MAX_LIFETIME_SECS, MAX_OVERLAP_SECS, 1);
        let start = MAX_LIFETIME_SECS - MAX_OVERLAP_SECS;
        assert!(guard.apply_with(KEY, writer, change, start).is_ok());
        assert_eq!(
            guard.verify(KEY, OLD, READ, MAX_LIFETIME_SECS),
            Err(Denial::Forbidden)
        );
        assert_eq!(guard.verify(KEY, NEW, READ, MAX_LIFETIME_SECS), Ok(()));
    }

    #[test]
    fn prefix_is_canonical_and_errors_and_receipts_are_opaque() {
        let mut guard = registered();
        for prefix in [
            "",
            "0123456789a",
            "0123456789abc",
            "0123456789Ab",
            "0123456789ag",
            "0123456789a ",
            "0123456789a\n",
            "0123456789\u{85}",
            "012345678\u{202e}",
            "012345678\u{115f}",
            "012345678\u{1160}",
            "012345678\u{3164}",
            "012345678\u{ffa0}",
            "012345678\u{fe0f}",
            "01234567\u{e0100}",
            "01234567\u{e0fff}",
        ] {
            let bad = Credential { prefix, ..NEW };
            let result = guard.apply_with(KEY, writer, rotate(bad, &[READ], 60, 5, 1), 0);
            assert_eq!(result, Err(Denial::InvalidCredential));
            assert_eq!(format!("{result:?}"), "Err(InvalidCredential)");
        }
        let zero = Credential {
            secret: &[0; 32],
            ..NEW
        };
        assert_eq!(
            guard.apply_with(KEY, writer, rotate(zero, &[READ], 60, 5, 1), 0),
            Err(Denial::InvalidCredential)
        );
        let receipt = guard.apply_with(KEY, writer, normal(), 10).unwrap();
        assert_eq!(
            format!("{receipt:?}"),
            "Issued { generation: 2, expires_at: 70, previous_until: Some(15) }"
        );
    }

    #[test]
    fn capacity_is_per_tenant_and_never_evicts_a_tombstone() {
        assert!(ApiKeyRotationGuard::new(0).is_err());
        let mut guard = registered();
        for id in 2..=i64::try_from(MAX_KEYS_PER_TENANT).unwrap() {
            assert_eq!(
                guard.observe(LiveKey {
                    key_id: id,
                    status: Status::Revoked,
                    ..KEY
                }),
                Err(Denial::Revoked)
            );
        }
        let extra = LiveKey {
            key_id: i64::MAX,
            ..KEY
        };
        assert_eq!(
            guard.apply_with(extra, writer, initial(), 1),
            Err(Denial::Capacity)
        );
        assert_eq!(
            guard.observe(LiveKey { key_id: 2, ..KEY }),
            Err(Denial::Revoked)
        );
        let mut other = ApiKeyRotationGuard::new(8).unwrap();
        assert!(other
            .apply_with(
                LiveKey {
                    tenant_id: 8,
                    ..extra
                },
                writer,
                initial(),
                1
            )
            .is_ok());
        guard
            .history
            .resize_with(MAX_ISSUES_PER_TENANT, || Fingerprint::new(OLD).unwrap());
        assert_eq!(
            guard.apply_with(KEY, writer, normal(), 10),
            Err(Denial::Capacity)
        );
        assert_eq!(guard.verify(KEY, OLD, READ, 10), Ok(()));
        assert_eq!(
            guard.observe(LiveKey {
                status: Status::Compromised,
                ..KEY
            }),
            Err(Denial::Revoked)
        );
        assert_eq!(guard.verify(KEY, OLD, READ, 10), Err(Denial::Revoked));
    }
}
