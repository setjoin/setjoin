//! In-memory UPN preflight under the source lease. Keep one guard per binding.
//! Supply current verification and terminal evidence from the trusted owner,
//! never from the incoming directory rows. Persist fences even on refusal and
//! restore them before reuse. Recheck target reach and apply the exact batch
//! atomically. A UPN never establishes account ownership.
//!
//! The strict floor is ASCII only, including the local part. No IDNA aliases,
//! wildcard grants, implicit subdomains, trimming or address-list decoding.
#![forbid(unsafe_code)]

use crate::ad_diff_planner::{MAX_ADDRESS_BYTES, MAX_ROWS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashSet};

pub const MAX_DOMAINS: usize = 128;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub connector_id: i64,
    pub actor_id: ActorId,
    /// Authority generation shared by the direct user and administrator.
    pub generation: Generation,
}

/// One entry in the connector's allowlist, joined to live tenant verification.
#[derive(Clone, Copy)]
pub struct Domain<'a> {
    pub tenant_id: i64,
    pub name: &'a str,
    pub verified: bool,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub allowlist: &'a [Domain<'a>],
    /// Inclusive, 1..=MAX_ROWS.
    pub max_rows: usize,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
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

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    /// Independent of connector state, including simultaneous revocation.
    pub protection: Option<Protection>,
    pub policy: Policy<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    InvalidBatch,
    InvalidUpn,
    DuplicateUpn,
    AllocationFailed,
    Quarantined,
    Revoked,
    Wiped,
    Cloned,
    Replay,
    LegalHold,
    Immutable,
    Locked,
}

use Denial::*;

// Security-compatible entries of admin-identity's private roles::PERM_CLASSES,
// including the shared reads. No unknown or unclassifiable permission qualifies.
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

// Private projection so no caller can substitute request claims for principals.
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
    enforced_classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Writer<'_> {
    fn require_direct_user(
        &self,
        binding: Binding,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        let expected = "security";
        if self.user != (binding.actor_id, binding.generation)
            || self.user != self.admin
            || self.domain != Some(tenant)
            || self.guest
            || self.impersonated
            || self.agent
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || self.enforced_classes.is_none()
            || self
                .enforced_classes
                .is_some_and(|c| c.len() != 1 || !c.contains(expected))
        {
            return Err(Forbidden);
        }
        let [permission] = crate::IDENTITY_WRITE;
        if self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(permission)
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Forbidden);
        }
        // An unconfined read role must never lift an OU-only write grant.
        if (self.roles > 1 || self.admin_scope.is_none()) && !global_any(&crate::IDENTITY_WRITE) {
            return Err(Forbidden);
        }
        Ok(())
    }
}

pub struct UpnSuffixAllowGuard {
    binding: Binding,
    terminal: Option<Denial>,
    last_now: i64,
}

impl UpnSuffixAllowGuard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.connector_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            last_now: 0,
        })
    }

    /// Clockless observation only. Success does not authorize synchronization.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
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
            (None, State::Wiped) => Wiped,
            (None, State::Cloned) => Cloned,
            (None, State::Replay) => Replay,
            (None, State::Active | State::Quarantined) => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Pass the complete unmodified UPNs and trusted Unix seconds. Neither
    /// success nor failure returns or retains any address or domain text.
    pub fn check_batch(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        upns: &[&str],
        now: i64,
    ) -> Result<(), Denial> {
        self.check_with(live, upns, now, |binding| {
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
                enforced_classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(binding, |keys| admin.global_any(keys))
        })
    }

    fn check_with(
        &mut self,
        live: Live<'_>,
        upns: &[&str],
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(InvalidClock);
        }
        authorize(self.binding)?;
        if matches!(live.state, State::Quarantined) {
            return Err(Quarantined);
        }
        live.policy.validate_batch(self.binding.tenant_id, upns)?;
        self.last_now = now;
        Ok(())
    }
}

impl Policy<'_> {
    fn validate_batch(self, tenant_id: i64, upns: &[&str]) -> Result<(), Denial> {
        if !(1..=MAX_ROWS).contains(&self.max_rows)
            || !(1..=MAX_DOMAINS).contains(&self.allowlist.len())
        {
            return Err(InvalidPolicy);
        }
        if upns.is_empty() || upns.len() > self.max_rows {
            return Err(InvalidBatch);
        }
        let mut domains = HashSet::new();
        domains
            .try_reserve(self.allowlist.len())
            .map_err(|_| AllocationFailed)?;
        for entry in self.allowlist {
            if entry.tenant_id != tenant_id || !entry.verified || entry.name.len() > 253 {
                return Err(InvalidPolicy);
            }
            let domain = lowercase(entry.name)?;
            validate_domain(&domain)?;
            if !domains.insert(domain) {
                return Err(InvalidPolicy);
            }
        }
        let mut seen = HashSet::new();
        seen.try_reserve(upns.len()).map_err(|_| AllocationFailed)?;
        for raw in upns {
            if !seen.insert(canonical_upn(raw, &domains)?) {
                return Err(DuplicateUpn);
            }
        }
        Ok(())
    }
}

fn canonical_upn(raw: &str, domains: &HashSet<String>) -> Result<String, Denial> {
    if raw.len() > MAX_ADDRESS_BYTES || !raw.is_ascii() {
        return Err(InvalidUpn);
    }
    let canonical = lowercase(raw)?;
    let (local, domain) = canonical.split_once('@').ok_or(InvalidUpn)?;
    // Exact membership inherits every DNS check and excludes extra @s.
    if local.len() > 64
        || local.split('.').any(|part| {
            part.is_empty()
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'\''))
        })
        || !domains.contains(domain)
    {
        return Err(InvalidUpn);
    }
    Ok(canonical)
}

fn lowercase(raw: &str) -> Result<String, Denial> {
    let mut value = String::new();
    value
        .try_reserve_exact(raw.len())
        .map_err(|_| AllocationFailed)?;
    value.push_str(raw);
    value.make_ascii_lowercase();
    Ok(value)
}

// Input is already bounded and ASCII-case folded. Reject all non-LDH bytes
// before URL processing, so no decoding, mapping or authority repair is possible.
fn validate_domain(name: &str) -> Result<(), Denial> {
    let (_, last) = name.rsplit_once('.').ok_or(InvalidPolicy)?;
    if name.split('.').any(|label| {
        !(1..=63).contains(&label.len())
            || label.starts_with('-')
            || label.ends_with('-')
            || label.starts_with("xn--")
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        return Err(InvalidPolicy);
    }
    // Authz accepts public IPs. Exclude all WHATWG numeric endings first,
    // including shortened, octal, hexadecimal, bare 0x and overflow forms.
    if last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(InvalidPolicy);
    }
    // HTTPS invokes the same special-host parser as url::Host::parse via
    // the existing authz dependency. This is local parsing, never a fetch.
    let prefix = "https://";
    let mut url = String::new();
    url.try_reserve_exact(prefix.len().checked_add(name.len()).ok_or(InvalidPolicy)?)
        .map_err(|_| AllocationFailed)?;
    url.push_str(prefix);
    url.push_str(name);
    if !setjoin_authz::ssrf::valid_url(&url) {
        return Err(InvalidPolicy);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOMAIN: Domain<'_> = Domain {
        tenant_id: 7,
        name: "Example.test",
        verified: true,
    };
    const ROWS: &[&str] = &["Login@EXAMPLE.TEST"];

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            connector_id: 11,
            actor_id: ActorId::new(23).unwrap(),
            generation: Generation(3),
        }
    }

    fn live() -> Live<'static> {
        Live {
            binding: binding(),
            state: State::Active,
            protection: None,
            policy: Policy {
                allowlist: &[DOMAIN],
                max_rows: 2,
            },
        }
    }

    fn guard() -> UpnSuffixAllowGuard {
        UpnSuffixAllowGuard::new(binding()).unwrap()
    }

    fn check(
        g: &mut UpnSuffixAllowGuard,
        snapshot: Live<'_>,
        rows: &[&str],
        now: i64,
    ) -> Result<(), Denial> {
        g.check_with(snapshot, rows, now, |_| Ok(()))
    }

    #[test]
    fn positive_exact_binding_before_any_fence_or_authority() {
        let b = binding();
        for bad in [
            Binding { tenant_id: 0, ..b },
            Binding {
                connector_id: -1,
                ..b
            },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(matches!(UpnSuffixAllowGuard::new(bad), Err(InvalidBinding)));
        }
        for foreign in [
            Binding { tenant_id: 8, ..b },
            Binding {
                connector_id: 12,
                ..b
            },
            Binding {
                actor_id: ActorId::new(24).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(4),
                ..b
            },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            let mut g = guard();
            let bad = Live {
                binding: foreign,
                state: State::Revoked,
                ..live()
            };
            assert_eq!(
                g.check_with(bad, &[], -1, |_| unreachable!()),
                Err(InvalidBinding)
            );
            assert_eq!(check(&mut g, live(), ROWS, 0), Ok(()));
            assert_eq!(
                g.observe(Live {
                    state: State::Replay,
                    ..live()
                }),
                Err(Replay)
            );
            assert_eq!(g.observe(bad), Err(InvalidBinding));
            assert_eq!(g.observe(live()), Err(Replay));
        }
    }

    #[test]
    fn terminal_evidence_survives_failed_attempts_and_is_per_binding() {
        for (state, protection, reason) in [
            (State::Revoked, None, Revoked),
            (State::Wiped, None, Wiped),
            (State::Cloned, None, Cloned),
            (State::Replay, None, Replay),
            (State::Revoked, Some(Protection::LegalHold), LegalHold),
            (State::Revoked, Some(Protection::Immutable), Immutable),
            (State::Revoked, Some(Protection::Locked), Locked),
        ] {
            let mut g = guard();
            let event = Live {
                state,
                protection,
                policy: Policy {
                    allowlist: &[],
                    max_rows: usize::MAX,
                },
                ..live()
            };
            assert_eq!(
                g.check_with(event, &[], -1, |_| unreachable!()),
                Err(reason)
            );
            let paused = Live {
                state: State::Quarantined,
                ..live()
            };
            assert_eq!(
                g.check_with(paused, ROWS, i64::MAX, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(g.observe(live()), Err(reason));
            assert_eq!(check(&mut g, live(), ROWS, 1), Err(reason));
            let other = Binding {
                connector_id: 12,
                ..binding()
            };
            let mut separate = UpnSuffixAllowGuard::new(other).unwrap();
            assert_eq!(
                check(
                    &mut separate,
                    Live {
                        binding: other,
                        ..live()
                    },
                    ROWS,
                    1
                ),
                Ok(())
            );
        }
    }

    #[test]
    fn transient_denials_and_invalid_policy_never_advance_time() {
        let mut g = guard();
        assert_eq!(check(&mut g, live(), ROWS, 0), Ok(()));
        assert_eq!(check(&mut g, live(), ROWS, 9), Ok(()));
        for now in [-1, 8, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.check_with(live(), ROWS, now, |_| unreachable!()),
                Err(InvalidClock)
            );
        }
        let paused = Live {
            state: State::Quarantined,
            ..live()
        };
        assert_eq!(g.observe(paused), Ok(()));
        assert_eq!(check(&mut g, paused, ROWS, 12), Err(Quarantined));
        assert_eq!(
            g.check_with(live(), ROWS, 13, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        for max_rows in [0, MAX_ROWS + 1, usize::MAX] {
            let mut bad = live();
            bad.policy.max_rows = max_rows;
            assert_eq!(
                check(&mut g, bad, ROWS, MAX_UNIX_SECONDS),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(check(&mut g, live(), &[], 14), Err(InvalidBatch));
        assert_eq!(check(&mut g, live(), &["a"; 3], 15), Err(InvalidBatch));
        assert_eq!(check(&mut g, live(), &["invalid"], 16), Err(InvalidUpn));
        assert_eq!(check(&mut g, live(), ROWS, 9), Ok(()));
    }

    fn writer<'a>(classes: &'a BTreeSet<String>, perms: &'a BTreeSet<String>) -> Writer<'a> {
        let b = binding();
        let session = (b.actor_id, b.generation);
        Writer {
            user: session,
            admin: session,
            domain: Some(b.tenant_id),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(b.tenant_id),
            roles: 1,
            unconfined: true,
            enforced_classes: Some(classes),
            permissions: perms,
        }
    }

    #[test]
    fn only_direct_bound_sessions_and_unconfined_writers() {
        let classes = BTreeSet::from(["security".into()]);
        let perms = BTreeSet::from(["identity.write".into()]);
        let base = writer(&classes, &perms);
        let b = binding();
        let foreign = (ActorId::new(24).unwrap(), b.generation);
        let stale = (b.actor_id, Generation(4));
        let zero = (b.actor_id, Generation(0));
        assert_eq!(base.require_direct_user(b, |_| false), Ok(()));
        for bad in [
            Writer {
                domain: None,
                ..base
            },
            Writer {
                domain: Some(8),
                ..base
            },
            Writer {
                guest: true,
                ..base
            },
            Writer {
                impersonated: true,
                ..base
            },
            Writer {
                agent: true,
                ..base
            },
            Writer {
                admin: foreign,
                ..base
            },
            Writer {
                admin: foreign,
                user: foreign,
                ..base
            },
            Writer {
                admin: stale,
                ..base
            },
            Writer {
                admin: stale,
                user: stale,
                ..base
            },
            Writer {
                admin: zero,
                user: zero,
                ..base
            },
            Writer {
                admin_scope: Some(8),
                ..base
            },
            Writer {
                unconfined: false,
                ..base
            },
            Writer { roles: 0, ..base },
            Writer {
                enforced_classes: None,
                ..base
            },
        ] {
            assert_eq!(
                bad.require_direct_user(b, |_| unreachable!()),
                Err(Forbidden)
            );
        }
        for mixed in [
            Writer { roles: 2, ..base },
            Writer {
                admin_scope: None,
                ..base
            },
        ] {
            assert_eq!(mixed.require_direct_user(b, |_| false), Err(Forbidden));
            assert_eq!(
                mixed.require_direct_user(b, |keys| keys == ["identity.write"]),
                Ok(())
            );
        }
    }

    #[test]
    fn exact_sod_class_and_permission_catalog() {
        let perms = BTreeSet::from(["identity.write".into()]);
        for names in [
            &[][..],
            &["Security"],
            &["security.write"],
            &["audit"],
            &["system"],
            &["security", "audit"],
        ] {
            let classes = names.iter().map(|n| n.to_string()).collect();
            assert_eq!(
                writer(&classes, &perms).require_direct_user(binding(), |_| true),
                Err(Forbidden)
            );
        }
        let classes = BTreeSet::from(["security".into()]);
        for other in [
            "users.impersonate",
            "identity.write.extra",
            "identity",
            "audit.read",
            "users.create",
            "Identity.Write",
        ] {
            for perms in [
                BTreeSet::from([other.into()]),
                BTreeSet::from(["identity.write".into(), other.into()]),
            ] {
                assert_eq!(
                    writer(&classes, &perms).require_direct_user(binding(), |_| true),
                    Err(Forbidden)
                );
            }
        }
        let reads = BTreeSet::from(["users.read".into(), "compliance.read".into()]);
        assert_eq!(
            writer(&classes, &reads).require_direct_user(binding(), |_| true),
            Err(Forbidden)
        );
        let all = SECURITY_PERMISSIONS.iter().map(|p| p.to_string()).collect();
        assert_eq!(
            writer(&classes, &all).require_direct_user(binding(), |_| false),
            Ok(())
        );
    }

    #[test]
    fn exact_matches_only_and_case_folded_local_collisions() {
        let mut g = guard();
        let both = Live {
            policy: Policy {
                allowlist: &[
                    DOMAIN,
                    Domain {
                        name: "west-1.example.test",
                        ..DOMAIN
                    },
                ],
                max_rows: 2,
            },
            ..live()
        };
        assert_eq!(
            check(
                &mut g,
                both,
                &["a.b+1@Example.Test", "A.B+1@West-1.EXAMPLE.TEST"],
                1
            ),
            Ok(())
        );
        assert_eq!(
            check(&mut g, both, &["A.B@Example.test", "a.b@EXAMPLE.TEST"], 2),
            Err(DuplicateUpn)
        );
        for bad in [
            "",
            "no-at",
            "@example.test",
            "a@",
            "a@@example.test",
            "a@b@example.test",
            ".a@example.test",
            "a.@example.test",
            "a..b@example.test",
            " a@example.test",
            "a@example.test ",
            "a@example.test.",
            "a@west-1.example.test",
            "a@notexample.test",
            "a@example.test.other",
            "a@EXAMPLE%2etest",
            "a@example.test:443",
            "a@*.test",
            "a@ex\u{430}mple.test",
            "\u{430}@example.test",
            "a@xn--bcher-kva.test",
            "Display <a@example.test>",
            "\"a\"@example.test",
            "a\t@example.test",
        ] {
            let result = check(&mut g, live(), &["ok@example.test", bad], 2);
            assert_eq!(result, Err(InvalidUpn));
            assert_eq!(format!("{result:?}"), "Err(InvalidUpn)");
        }
        assert_eq!(check(&mut g, live(), ROWS, 1), Ok(()));
    }

    fn with_domains(g: &mut UpnSuffixAllowGuard, allowlist: &[Domain<'_>]) -> Result<(), Denial> {
        let snapshot = Live {
            policy: Policy {
                allowlist,
                max_rows: 1,
            },
            ..live()
        };
        check(g, snapshot, ROWS, 20)
    }

    #[test]
    fn entire_current_tenant_allowlist_must_be_verified_and_unambiguous() {
        let mut g = guard();
        assert_eq!(with_domains(&mut g, &[]), Err(InvalidPolicy));
        for row in [
            Domain {
                name: "other.test",
                verified: false,
                ..DOMAIN
            },
            Domain {
                name: "other.test",
                tenant_id: 8,
                ..DOMAIN
            },
            Domain {
                name: "EXAMPLE.TEST",
                ..DOMAIN
            },
        ] {
            assert_eq!(with_domains(&mut g, &[DOMAIN, row]), Err(InvalidPolicy));
        }
        assert_eq!(
            with_domains(
                &mut g,
                &[Domain {
                    verified: false,
                    ..DOMAIN
                }]
            ),
            Err(InvalidPolicy)
        );
        assert_eq!(check(&mut g, live(), ROWS, 1), Ok(()));
        assert_eq!(
            with_domains(
                &mut g,
                &[Domain {
                    name: "replacement.test",
                    ..DOMAIN
                }]
            ),
            Err(InvalidUpn)
        );
        let names: Vec<_> = (0..MAX_DOMAINS).map(|i| format!("d{i}.test")).collect();
        let mut rows = vec![DOMAIN];
        rows.extend(names.iter().map(|name| Domain { name, ..DOMAIN }));
        assert_eq!(with_domains(&mut g, &rows), Err(InvalidPolicy));
        rows.pop();
        assert_eq!(with_domains(&mut g, &rows), Ok(()));
    }

    #[test]
    fn reject_ips_url_syntax_and_idns_even_after_a_valid_match() {
        for name in [
            "",
            "localhost",
            ".test",
            "a..test",
            "a.test.",
            "*.test",
            "a_b.test",
            "-a.test",
            "a-.test",
            "a.test:80",
            "a@test.test",
            "a.test/path",
            "a.test?x",
            "a.test#x",
            "a%2etest",
            "8.8.8.8",
            "8.8",
            "010.010.010.010",
            "0x8.0X08",
            "8.0x",
            "0x08080808",
            "134744072",
            "8.134744072",
            "a.123",
            "a.0xFFFFFFFFF",
            "[::1]",
            "::ffff:8.8.8.8",
            "XN--bcher-kva.test",
            "a.xn--p1ai",
            "a.Xn--bcher-kva.test",
            "ex\u{430}mple.test",
            "b\u{fc}cher.test",
            "example\u{3002}test",
            "\u{ff45}xample.test",
        ] {
            assert_eq!(
                with_domains(&mut guard(), &[DOMAIN, Domain { name, ..DOMAIN }]),
                Err(InvalidPolicy)
            );
        }
    }

    #[test]
    fn controls_fillers_and_invisible_characters_fail_on_both_sides() {
        for c in [
            '\0',
            '\t',
            '\n',
            '\r',
            '\u{c}',
            '\u{1f}',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{200d}',
            '\u{202e}',
            '\u{2066}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let name = format!("ex{c}ample.test");
            assert_eq!(
                with_domains(
                    &mut guard(),
                    &[Domain {
                        name: &name,
                        ..DOMAIN
                    }]
                ),
                Err(InvalidPolicy)
            );
            for raw in [format!("a{c}b@example.test"), format!("ab@{name}")] {
                assert_eq!(check(&mut guard(), live(), &[&raw], 1), Err(InvalidUpn));
            }
        }
    }

    #[test]
    fn inclusive_dns_label_domain_and_local_limits() {
        let label = "a".repeat(63);
        let name = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        let snapshot = Live {
            policy: Policy {
                allowlist: &[Domain {
                    name: &name,
                    ..DOMAIN
                }],
                max_rows: MAX_ROWS,
            },
            ..live()
        };
        let max = format!("{}@{name}", "a".repeat(64));
        assert_eq!(check(&mut guard(), snapshot, &[&max], 0), Ok(()));
        for bad in [format!("a{max}"), "a".repeat(MAX_ADDRESS_BYTES + 1)] {
            assert_eq!(check(&mut guard(), snapshot, &[&bad], 0), Err(InvalidUpn));
        }
        for bad in [format!("{label}a.test"), format!("{name}a")] {
            assert_eq!(
                with_domains(
                    &mut guard(),
                    &[Domain {
                        name: &bad,
                        ..DOMAIN
                    }]
                ),
                Err(InvalidPolicy)
            );
        }
    }
}
