//! LDAPv3 extended request preflight only. The GAL listener stays read-only.
//! Share one budget per provisioned tenant and retain one guard per connection,
//! including across rebinds. Serialize admission with terminal observations.
//! Use only the admitted operation for dispatch. A password writer must still
//! enforce the password policy, verify credentials and recheck authority.
#![forbid(unsafe_code)]

use crate::control_allowlist::MAX_OID_BYTES;
use crate::password_modify_policy_guard::{Account, MAX_ATTEMPTS, MAX_WINDOW_SECONDS};
use crate::sasl_ssf_floor_guard::{Tls, MIN_SENSITIVE_SSF};
use ldap3_proto::proto::{OID_PASSWORD_MODIFY, OID_WHOAMI};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use std::collections::{BTreeSet, VecDeque};
use std::sync::Mutex;

pub const OID_START_TLS: &str = "1.3.6.1.4.1.1466.20037";
pub const MAX_VALUE_BYTES: usize = 16 * 1024;
const RESET_PERMISSION: &str = "users.password_reset";

/// All limits are inclusive. A session exceeding its sliding window is
/// aborted. Tenant exhaustion alone is temporary and never refunds attempts.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_value_bytes: usize,
    pub max_per_session: usize,
    pub max_per_tenant: usize,
    pub window_seconds: i64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    /// Unique, nonzero connection ID from the server, never an LDAP message ID.
    pub session_id: u64,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub aborted: bool,
    pub revoked: bool,
    pub tls: Tls,
    pub user: Option<&'a UserPrincipal>,
    pub admin: Option<&'a AdminPrincipal>,
}

/// Borrow the original requestName and requestValue. Never log either field.
/// For an explicit RFC 3062 userIdentity supply its unambiguous, server-resolved
/// account in this tenant. Missing resolution must never imply self-service.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub oid: &'a str,
    pub value: Option<&'a [u8]>,
    pub resolved: Option<ResolvedIdentity<'a>>,
}

/// The exact lookup key (before normalization) and its authoritative result.
#[derive(Clone, Copy)]
pub struct ResolvedIdentity<'a> {
    pub identity: &'a [u8],
    pub account: Account,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    StartTls,
    WhoAmI,
    PasswordModify { admin_reset: bool },
}

/// Internal only. Close on Aborted or Revoked. Never echo request data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denied {
    BindingMismatch,
    Aborted,
    Revoked,
    InvalidPolicy,
    InvalidTime,
    InvalidOid,
    NotAllowed,
    ValueTooLarge,
    InvalidValue,
    TlsActive,
    StrongTlsRequired,
    AccessDenied,
    TenantBusy,
    Unavailable,
}

struct Attempt {
    session_id: u64,
    until: i64,
}

struct Window {
    last_now: i64,
    attempts: VecDeque<Attempt>,
}

pub struct TenantBudget {
    tenant_id: i64,
    policy: Policy,
    window: Mutex<Window>,
}

impl TenantBudget {
    pub fn new(tenant_id: i64, policy: Policy) -> Result<Self, Denied> {
        if tenant_id <= 0 {
            return Err(Denied::BindingMismatch);
        }
        if !(1..=MAX_VALUE_BYTES).contains(&policy.max_value_bytes)
            || !(1..=MAX_ATTEMPTS).contains(&policy.max_per_tenant)
            || !(1..=policy.max_per_tenant).contains(&policy.max_per_session)
            || !(1..=MAX_WINDOW_SECONDS).contains(&policy.window_seconds)
        {
            return Err(Denied::InvalidPolicy);
        }
        let mut attempts = VecDeque::new();
        attempts
            .try_reserve_exact(policy.max_per_tenant)
            .map_err(|_| Denied::Unavailable)?;
        Ok(Self {
            tenant_id,
            policy,
            window: Mutex::new(Window {
                last_now: 0,
                attempts,
            }),
        })
    }

    pub fn bind(&self, binding: Binding) -> Result<ExtopAllowlistGuard<'_>, Denied> {
        if binding.tenant_id != self.tenant_id || binding.session_id == 0 {
            return Err(Denied::BindingMismatch);
        }
        Ok(ExtopAllowlistGuard {
            budget: self,
            binding,
            terminal: None,
        })
    }
}

pub struct ExtopAllowlistGuard<'a> {
    budget: &'a TenantBudget,
    binding: Binding,
    terminal: Option<Denied>,
}

impl ExtopAllowlistGuard<'_> {
    /// Also call between requests, even if principal refresh or time sampling
    /// failed. Only a matching connection can set or see its first terminal cause.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denied> {
        if live.binding != self.binding {
            return Err(Denied::BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = if live.aborted {
            Denied::Aborted
        } else if live.revoked {
            Denied::Revoked
        } else {
            return Ok(());
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Use trusted monotonic seconds and the current negotiated transport.
    /// Anonymous WhoAmI is allowed only with the RFC 4532 empty authzID reply.
    pub fn check(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Operation, Denied> {
        self.observe(live)?;
        let policy = self.budget.policy;
        let until = now
            .checked_add(policy.window_seconds)
            .filter(|_| now >= 0)
            .ok_or(Denied::InvalidTime)?;
        let tenant = self.binding.tenant_id;
        let user = live.user.map(|user| Actor {
            id: user.user().get(),
            generation: user.generation().0,
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        });
        let decision = classify(
            request,
            policy.max_value_bytes,
            live.tls,
            tenant,
            user,
            |actor| {
                let admin = live.admin.ok_or(Denied::AccessDenied)?;
                ResetGrant {
                    actor: admin.actor().get(),
                    generation: admin.generation().0,
                    admin_scope: admin.enforced_domain_scope(),
                    unconfined: admin.is_unconfined(),
                    roles: admin.role_group_ids().len(),
                    sod: admin.sod_enforced().then(|| admin.active_sod_classes()),
                }
                .authorize(actor, tenant, |global| {
                    (!global || admin.global_any(&[RESET_PERMISSION]))
                        && admin.require_permission(RESET_PERMISSION).is_ok()
                })
            },
        );
        // Invalid authority must never touch another session's budget. Count
        // malformed, unknown and oversized requests as well as admitted ones.
        if decision == Err(Denied::AccessDenied) {
            return decision;
        }
        self.charge(now, until)?;
        decision
    }

    fn charge(&mut self, now: i64, until: i64) -> Result<(), Denied> {
        let mut window = self.budget.window.lock().map_err(|_| Denied::Unavailable)?;
        if now < window.last_now {
            return Err(Denied::InvalidTime);
        }
        window.last_now = now;
        let attempts = &mut window.attempts;
        while attempts.front().is_some_and(|a| a.until <= now) {
            attempts.pop_front();
        }
        let session_id = self.binding.session_id;
        let policy = self.budget.policy;
        if attempts
            .iter()
            .filter(|a| a.session_id == session_id)
            .count()
            >= policy.max_per_session
        {
            self.terminal = Some(Denied::Aborted);
            return Err(Denied::Aborted);
        }
        if attempts.len() >= policy.max_per_tenant {
            return Err(Denied::TenantBusy);
        }
        // The fixed policy and reservation guarantee a free slot.
        attempts.push_back(Attempt { session_id, until });
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Actor {
    id: i64,
    generation: u64,
    domain: Option<i64>,
    direct: bool,
}

impl Actor {
    fn require_direct_user(self, tenant: i64) -> Result<(), Denied> {
        if self.id <= 0 || self.generation == 0 || self.domain != Some(tenant) || !self.direct {
            return Err(Denied::AccessDenied);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct ResetGrant<'a> {
    actor: i64,
    generation: u64,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    sod: Option<&'a BTreeSet<String>>,
}

impl ResetGrant<'_> {
    fn authorize(
        self,
        actor: Actor,
        tenant: i64,
        has_reset: impl FnOnce(bool) -> bool,
    ) -> Result<(), Denied> {
        // Multiple roles must not splice an OU-only grant onto unrelated
        // unrestricted reach. users.password_reset is a security-class grant.
        if self.actor != actor.id
            || self.generation != actor.generation
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self
                .sod
                .is_some_and(|classes| classes.len() != 1 || !classes.contains("security"))
            || !has_reset(self.roles > 1)
        {
            return Err(Denied::AccessDenied);
        }
        Ok(())
    }
}

fn classify(
    request: Request<'_>,
    cap: usize,
    tls: Tls,
    tenant: i64,
    user: Option<Actor>,
    require_reset: impl FnOnce(Actor) -> Result<(), Denied>,
) -> Result<Operation, Denied> {
    if let Some(actor) = user {
        actor.require_direct_user(tenant)?;
    }
    let oid = request.oid;
    if oid.len() > MAX_OID_BYTES
        || !oid.contains('.')
        || !oid.split('.').all(|arc| {
            !arc.is_empty()
                && (arc.len() == 1 || !arc.starts_with('0'))
                && arc.bytes().all(|b| b.is_ascii_digit())
        })
    {
        return Err(Denied::InvalidOid);
    }
    if request.value.is_some_and(|bytes| bytes.len() > cap) {
        return Err(Denied::ValueTooLarge);
    }
    match oid {
        OID_START_TLS | OID_WHOAMI if request.value.is_some() || request.resolved.is_some() => {
            Err(Denied::InvalidValue)
        }
        OID_START_TLS if tls != Tls::Absent => Err(Denied::TlsActive),
        OID_START_TLS => Ok(Operation::StartTls),
        OID_WHOAMI => Ok(Operation::WhoAmI),
        OID_PASSWORD_MODIFY => {
            let actor = user.ok_or(Denied::AccessDenied)?;
            if !matches!(
                tls,
                Tls::Verified {
                    ssf: MIN_SENSITIVE_SSF..=256
                }
            ) {
                return Err(Denied::StrongTlsRequired);
            }
            let explicit = password_identity(request.value.ok_or(Denied::InvalidValue)?)?;
            let admin_reset = match (explicit, request.resolved) {
                (None, None) => false,
                (Some(key), Some(target))
                    if key == target.identity
                        && target.account.tenant_id == tenant
                        && target.account.user_id > 0 =>
                {
                    target.account.user_id != actor.id
                }
                _ => return Err(Denied::AccessDenied),
            };
            if admin_reset {
                require_reset(actor)?;
            }
            Ok(Operation::PasswordModify { admin_reset })
        }
        _ => Err(Denied::NotAllowed),
    }
}

// Walk only the RFC 3062 envelope. Reject duplicate, reordered or trailing
// fields so a second identity cannot change the authorization decision.
// Password octets are never decoded, copied or compared here.
fn password_identity(value: &[u8]) -> Result<Option<&[u8]>, Denied> {
    let (mut fields, tail) = take(value, 0x30)?;
    if !tail.is_empty() {
        return Err(Denied::InvalidValue);
    }
    let explicit = if fields.first() == Some(&0x80) {
        let (identity, rest) = take(fields, 0x80)?;
        if identity.is_empty() {
            return Err(Denied::InvalidValue);
        }
        fields = rest;
        Some(identity)
    } else {
        None
    };
    if fields.first() == Some(&0x81) {
        (_, fields) = take(fields, 0x81)?;
    }
    // As in password_modify_policy_guard, server generation is unsupported.
    let (new, rest) = take(fields, 0x82)?;
    if new.is_empty() || !rest.is_empty() {
        return Err(Denied::InvalidValue);
    }
    Ok(explicit)
}

fn take(input: &[u8], tag: u8) -> Result<(&[u8], &[u8]), Denied> {
    let [actual, lead, rest @ ..] = input else {
        return Err(Denied::InvalidValue);
    };
    if *actual != tag {
        return Err(Denied::InvalidValue);
    }
    let (len, rest) = match *lead {
        0..=127 => (usize::from(*lead), rest),
        0x81..=0x84 => {
            let (length, rest) = rest
                .split_at_checked(usize::from(lead & 0x7f))
                .ok_or(Denied::InvalidValue)?;
            let len = length
                .iter()
                .try_fold(0usize, |n, &b| {
                    n.checked_mul(256)?.checked_add(usize::from(b))
                })
                .ok_or(Denied::InvalidValue)?;
            (len, rest)
        }
        _ => return Err(Denied::InvalidValue),
    };
    rest.split_at_checked(len).ok_or(Denied::InvalidValue)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denied::*;
    use Operation::*;

    const POLICY: Policy = Policy {
        max_value_bytes: 8,
        max_per_session: 2,
        max_per_tenant: 3,
        window_seconds: 10,
    };
    const LIVE: Live<'static> = Live {
        binding: Binding {
            tenant_id: 1,
            session_id: 7,
        },
        aborted: false,
        revoked: false,
        tls: Tls::Absent,
        user: None,
        admin: None,
    };
    const USER: Actor = Actor {
        id: 11,
        generation: 2,
        domain: Some(1),
        direct: true,
    };
    const ADMIN: ResetGrant<'static> = ResetGrant {
        actor: USER.id,
        generation: USER.generation,
        admin_scope: Some(1),
        unconfined: true,
        roles: 1,
        sod: None,
    };
    const TLS: Tls = Tls::Verified { ssf: 128 };
    const WHO: Request<'static> = Request {
        oid: "1.3.6.1.4.1.4203.1.11.3",
        value: None,
        resolved: None,
    };
    const START: Request<'static> = Request {
        oid: "1.3.6.1.4.1.1466.20037",
        ..WHO
    };
    const CHANGE: Request<'static> = Request {
        oid: "1.3.6.1.4.1.4203.1.11.1",
        value: Some(b"\x30\x06\x81\x01a\x82\x01b"),
        resolved: None,
    };
    const OTHER: ResolvedIdentity<'static> = ResolvedIdentity {
        identity: b"x",
        account: Account {
            tenant_id: 1,
            user_id: 12,
        },
    };
    const RESET: Request<'static> = Request {
        value: Some(b"\x30\x06\x80\x01x\x82\x01b"),
        resolved: Some(OTHER),
        ..CHANGE
    };

    fn no_reset(_: Actor) -> Result<(), Denied> {
        panic!("unexpected permission lookup")
    }

    fn check(request: Request<'_>, tls: Tls) -> Result<Operation, Denied> {
        classify(
            request,
            POLICY.max_value_bytes,
            tls,
            1,
            Some(USER),
            no_reset,
        )
    }

    #[test]
    fn exact_numeric_allowlist_only() {
        assert_eq!(check(START, Tls::Absent), Ok(StartTls));
        assert_eq!(check(WHO, TLS), Ok(WhoAmI));
        for oid in [
            "",
            "1",
            ".",
            ".1.2",
            "1..2",
            "1.2.",
            "01.2",
            "1.00",
            "1.+2",
            " 1.2",
            "1.2\n",
            "1.\t2",
            "1.2\0",
            "1.２",
            "1.2\u{115f}",
            "1.\u{fe00}2",
            "1.3.6.1.4.1.4203.1.11.03",
            &format!("1.{}", "9".repeat(MAX_OID_BYTES - 1)),
        ] {
            assert_eq!(check(Request { oid, ..WHO }, TLS), Err(InvalidOid));
        }
        for oid in [
            "0.0",
            "1.3.6.1.1.8",
            "1.3.6.1.4.1.4203.1.11.3.0",
            "1.3.6.1.4.1.1466.200370",
            &format!("1.{}", "9".repeat(MAX_OID_BYTES - 2)),
        ] {
            assert_eq!(check(Request { oid, ..WHO }, TLS), Err(NotAllowed));
        }
    }

    #[test]
    fn valueless_operations_require_absence_and_tls_cannot_restart() {
        for request in [START, WHO] {
            for value in [Some(&b""[..]), Some(&b"x"[..])] {
                assert_eq!(
                    check(Request { value, ..request }, Tls::Absent),
                    Err(InvalidValue)
                );
            }
        }
        for tls in [TLS, Tls::Unverified, Tls::Verified { ssf: 0 }] {
            assert_eq!(check(START, tls), Err(TlsActive));
        }
    }

    #[test]
    fn password_requires_strong_verified_tls_and_direct_local_principal() {
        for tls in [
            Tls::Absent,
            Tls::Unverified,
            Tls::Verified { ssf: 127 },
            Tls::Verified { ssf: 257 },
        ] {
            assert_eq!(check(RESET, tls), Err(StrongTlsRequired));
        }
        for actor in [
            None,
            Some(Actor {
                domain: None,
                ..USER
            }),
            Some(Actor {
                domain: Some(2),
                ..USER
            }),
            Some(Actor {
                generation: 0,
                ..USER
            }),
            Some(Actor { id: 0, ..USER }),
            Some(Actor {
                direct: false,
                ..USER
            }),
        ] {
            assert_eq!(
                classify(RESET, 8, TLS, 1, actor, no_reset),
                Err(AccessDenied)
            );
        }
        for tls in [TLS, Tls::Verified { ssf: 256 }] {
            assert_eq!(
                check(CHANGE, tls),
                Ok(PasswordModify { admin_reset: false })
            );
        }
    }

    #[test]
    fn target_resolution_cannot_fall_back_to_self_or_cross_tenants() {
        for resolved in [
            None,
            Some(ResolvedIdentity {
                account: Account {
                    tenant_id: 2,
                    user_id: USER.id,
                },
                ..OTHER
            }),
            Some(ResolvedIdentity {
                account: Account {
                    tenant_id: 1,
                    user_id: 0,
                },
                ..OTHER
            }),
        ] {
            assert_eq!(check(Request { resolved, ..RESET }, TLS), Err(AccessDenied));
        }
        assert_eq!(
            check(
                Request {
                    resolved: RESET.resolved,
                    ..CHANGE
                },
                TLS
            ),
            Err(AccessDenied)
        );
        let own = Some(ResolvedIdentity {
            account: Account {
                tenant_id: 1,
                user_id: USER.id,
            },
            ..OTHER
        });
        assert_eq!(
            check(
                Request {
                    resolved: own,
                    ..RESET
                },
                TLS
            ),
            Ok(PasswordModify { admin_reset: false })
        );
        assert_eq!(
            classify(RESET, 8, TLS, 1, Some(USER), |_| Err(AccessDenied)),
            Err(AccessDenied)
        );
        assert_eq!(
            classify(RESET, 8, TLS, 1, Some(USER), |actor| ADMIN.authorize(
                actor,
                1,
                |global| !global
            )),
            Ok(PasswordModify { admin_reset: true })
        );
    }

    #[test]
    fn a_resolution_for_another_identity_cannot_authorize_this_request() {
        let swapped = Request {
            value: Some(b"\x30\x06\x80\x01y\x82\x01b"),
            ..RESET
        };
        assert_eq!(check(swapped, TLS), Err(AccessDenied));
    }

    #[test]
    fn reset_requires_exact_security_class_and_unconfined_grant() {
        for grant in [
            ResetGrant { actor: 12, ..ADMIN },
            ResetGrant {
                generation: 0,
                ..ADMIN
            },
            ResetGrant {
                generation: 3,
                ..ADMIN
            },
            ResetGrant {
                admin_scope: Some(2),
                ..ADMIN
            },
            ResetGrant {
                unconfined: false,
                ..ADMIN
            },
            ResetGrant { roles: 0, ..ADMIN },
        ] {
            assert_eq!(
                grant.authorize(USER, 1, |_| panic!("unexpected grant lookup")),
                Err(AccessDenied)
            );
        }
        for classes in [
            vec![],
            vec!["audit"],
            vec!["system"],
            vec!["Security"],
            vec!["security", "system"],
        ] {
            let set = classes.into_iter().map(String::from).collect();
            let grant = ResetGrant {
                sod: Some(&set),
                ..ADMIN
            };
            assert_eq!(grant.authorize(USER, 1, |_| true), Err(AccessDenied));
        }
        let security = BTreeSet::from([String::from("security")]);
        let grant = ResetGrant {
            sod: Some(&security),
            ..ADMIN
        };
        assert_eq!(grant.authorize(USER, 1, |_| false), Err(AccessDenied));
        assert_eq!(grant.authorize(USER, 1, |global| !global), Ok(()));
        let multi = ResetGrant {
            roles: 2,
            admin_scope: None,
            ..grant
        };
        assert_eq!(
            multi.authorize(USER, 1, |global| !global),
            Err(AccessDenied)
        );
        assert_eq!(multi.authorize(USER, 1, |global| global), Ok(()));
    }

    #[test]
    fn byte_ceiling_is_inclusive_and_password_envelope_is_unambiguous() {
        assert_eq!(
            classify(CHANGE, 7, TLS, 1, Some(USER), no_reset),
            Err(ValueTooLarge)
        );
        assert_eq!(
            check(
                Request {
                    value: None,
                    ..CHANGE
                },
                TLS
            ),
            Err(InvalidValue)
        );
        assert_eq!(password_identity(b"\x30\x81\x03\x82\x01x"), Ok(None));
        for value in [
            &b""[..],
            b"\x30\x80",
            b"\x30\x00",
            b"\x30\x81",
            b"\x30\x84\xff\xff\xff\xff",
            b"\x30\x03\x82\x02x",
            b"\x30\x03\x82\x01x\x00",
            b"\x30\x02\x82\x00",
            b"\x30\x05\x80\x00\x82\x01x",
            b"\x30\x09\x80\x01a\x80\x01b\x82\x01x",
            b"\x30\x06\x82\x01x\x80\x01a",
            b"\x30\x06\x82\x01x\x82\x01y",
        ] {
            assert_eq!(password_identity(value), Err(InvalidValue));
        }
    }

    #[test]
    fn rejects_invalid_policy_and_binding_without_clamping() {
        for policy in [
            Policy {
                max_value_bytes: 0,
                ..POLICY
            },
            Policy {
                max_value_bytes: MAX_VALUE_BYTES + 1,
                ..POLICY
            },
            Policy {
                window_seconds: 0,
                ..POLICY
            },
            Policy {
                window_seconds: MAX_WINDOW_SECONDS + 1,
                ..POLICY
            },
            Policy {
                max_per_session: 0,
                ..POLICY
            },
            Policy {
                max_per_session: 4,
                ..POLICY
            },
            Policy {
                max_per_tenant: 0,
                ..POLICY
            },
            Policy {
                max_per_tenant: MAX_ATTEMPTS + 1,
                ..POLICY
            },
        ] {
            assert!(matches!(TenantBudget::new(1, policy), Err(InvalidPolicy)));
        }
        assert!(TenantBudget::new(0, POLICY).is_err());
        let budget = TenantBudget::new(1, POLICY).unwrap();
        assert!(budget
            .bind(Binding {
                session_id: 0,
                ..LIVE.binding
            })
            .is_err());
        assert!(budget
            .bind(Binding {
                tenant_id: 2,
                ..LIVE.binding
            })
            .is_err());
    }

    #[test]
    fn matching_terminal_evidence_precedes_clock_auth_and_request_checks() {
        for (aborted, revoked, reason) in [
            (true, false, Aborted),
            (false, true, Revoked),
            (true, true, Aborted),
        ] {
            let budget = TenantBudget::new(1, POLICY).unwrap();
            let mut guard = budget.bind(LIVE.binding).unwrap();
            let terminal = Live {
                aborted,
                revoked,
                ..LIVE
            };
            let wrong = Live {
                binding: Binding {
                    tenant_id: 2,
                    ..LIVE.binding
                },
                ..terminal
            };
            assert_eq!(guard.check(wrong, CHANGE, -1), Err(BindingMismatch));
            assert_eq!(guard.observe(LIVE), Ok(()));
            assert_eq!(guard.check(terminal, CHANGE, -1), Err(reason));
            assert_eq!(guard.observe(wrong), Err(BindingMismatch));
            assert_eq!(
                guard.observe(Live {
                    aborted: !aborted,
                    revoked: !revoked,
                    ..LIVE
                }),
                Err(reason)
            );
            assert_eq!(guard.check(LIVE, START, i64::MAX), Err(reason));
            assert_eq!(guard.check(LIVE, WHO, 100), Err(reason));
            assert!(budget.window.lock().unwrap().attempts.is_empty());
        }
    }

    #[test]
    fn out_of_band_revocation_survives_healthy_snapshots() {
        let budget = TenantBudget::new(1, POLICY).unwrap();
        let mut guard = budget.bind(LIVE.binding).unwrap();
        let other = Binding {
            session_id: 8,
            ..LIVE.binding
        };
        assert_eq!(
            guard.observe(Live {
                revoked: true,
                ..LIVE
            }),
            Err(Revoked)
        );
        assert_eq!(
            guard.check(
                Live {
                    binding: other,
                    ..LIVE
                },
                WHO,
                0
            ),
            Err(BindingMismatch)
        );
        assert_eq!(guard.check(LIVE, WHO, 0), Err(Revoked));
    }

    #[test]
    fn invalid_time_and_missing_authority_cannot_spend_or_advance_the_window() {
        let budget = TenantBudget::new(1, POLICY).unwrap();
        let mut guard = budget.bind(LIVE.binding).unwrap();
        assert_eq!(guard.check(LIVE, WHO, 5), Ok(WhoAmI));
        for now in [-1, 4, i64::MAX] {
            assert_eq!(guard.check(LIVE, WHO, now), Err(InvalidTime));
        }
        assert_eq!(guard.check(LIVE, CHANGE, 999), Err(AccessDenied));
        assert_eq!(
            guard.check(Live { tls: TLS, ..LIVE }, CHANGE, 999),
            Err(AccessDenied)
        );
        assert_eq!(guard.check(LIVE, WHO, 5), Ok(WhoAmI));
        assert_eq!(guard.check(LIVE, WHO, 15), Ok(WhoAmI));
    }

    #[test]
    fn malformed_and_oversize_attempts_share_the_permanent_abuse_cutoff() {
        let budget = TenantBudget::new(1, POLICY).unwrap();
        let mut guard = budget.bind(LIVE.binding).unwrap();
        let malformed = Request { oid: "1..2", ..WHO };
        let oversize = Request {
            value: Some(b"123456789"),
            ..CHANGE
        };
        assert_eq!(guard.check(LIVE, malformed, 1), Err(InvalidOid));
        assert_eq!(guard.check(LIVE, oversize, 2), Err(ValueTooLarge));
        assert_eq!(guard.check(LIVE, WHO, 10), Err(Aborted));
        assert_eq!(guard.check(LIVE, WHO, 100), Err(Aborted));
        assert_eq!(
            guard.observe(Live {
                revoked: true,
                ..LIVE
            }),
            Err(Aborted)
        );
    }

    #[test]
    fn tenant_window_slides_across_sessions_without_aborting_other_connections() {
        let budget = TenantBudget::new(1, POLICY).unwrap();
        let other = Live {
            binding: Binding {
                session_id: 8,
                ..LIVE.binding
            },
            ..LIVE
        };
        let mut a = budget.bind(LIVE.binding).unwrap();
        let mut b = budget.bind(other.binding).unwrap();
        assert_eq!(a.check(LIVE, WHO, 0), Ok(WhoAmI));
        assert_eq!(a.check(LIVE, WHO, 2), Ok(WhoAmI));
        assert_eq!(b.check(other, WHO, 3), Ok(WhoAmI));
        assert_eq!(b.check(other, WHO, 9), Err(TenantBusy));
        assert_eq!(b.check(other, WHO, 10), Ok(WhoAmI));
        assert_eq!(a.check(LIVE, WHO, 10), Err(TenantBusy));
        assert_eq!(a.check(LIVE, WHO, 12), Ok(WhoAmI));
    }
}
