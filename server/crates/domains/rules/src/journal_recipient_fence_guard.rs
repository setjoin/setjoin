//! Preflight a change to one group-scoped journaling rule under its write lock.
//! Keep one guard per stable tenant/rule binding across edits and actors. The
//! caller owns durable lock and floor state, directory resolution and atomic publication.
//! Recheck when membership, aliases or routes change. Transport must still
//! suppress journal reports and enforce the approved encryption plan.
#![forbid(unsafe_code)]

use crate::encrypt_policy_gate::{CipherFloor, MAX_RECIPIENTS};
use crate::sender_domain_guard::{DomainRule, Policy as DomainPolicy};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashSet};

const DAY_MS: i64 = 86_400_000;
const WRITERS: &[&str] = &["compliance.write", "security.write"];

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub rule_id: i64,
}

#[derive(Clone, Copy)]
pub struct Mailbox<'a> {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub address: &'a str,
}

/// Guaranteed minimums. Opportunistic TLS, signing and unknown ciphers do
/// not establish a guarantee.
#[derive(Clone, Copy)]
pub struct Protection {
    pub mandatory_tls: bool,
    pub encryption: Option<CipherFloor>,
}

#[derive(Clone, Copy)]
pub struct Rule<'a> {
    pub scope: Scope,
    pub recipient_group_id: i64,
    pub sink: Mailbox<'a>,
    pub protection: Protection,
}

/// Trusted facts for this rule, including the approved dedicated archive
/// and its effective connector guarantees. Times are Unix milliseconds.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub valid_from_ms: i64,
    pub valid_until_ms: i64,
    pub sink: Mailbox<'a>,
    pub minimum_cipher: CipherFloor,
    pub route: Protection,
    pub recipient_group_id: i64,
    pub group_address: &'a str,
    /// Independent count of distinct primary mailboxes after full nested
    /// expansion and alias resolution. Include all members before filtering.
    pub member_count: usize,
    pub members: &'a [Mailbox<'a>],
}

/// Supply lock evidence even if resolution failed. Use None for missing,
/// ambiguous or partial policy, including an unverified archive binding.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub scope: Scope,
    pub locked: bool,
    pub immutable: bool,
    pub policy: Option<Policy<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidScope,
    Locked,
    InvalidClock,
    InvalidPolicy,
    InvalidAddress,
    RecipientMismatch,
    JournalLoop,
    EncryptionRequired,
    Capacity,
}

fn require_direct_user(
    tenant_id: i64,
    domain_id: Option<i64>,
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant: Option<&str>,
) -> Result<(), Denial> {
    if tenant_id <= 0
        || domain_id != Some(tenant_id)
        || user.1 == Generation(0)
        || user != admin
        || guest
        || impersonator.is_some()
        || agent_grant.is_some()
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn require_writer(
    domain_scope: Option<i64>,
    classes: Option<&BTreeSet<String>>,
    global_any: impl FnOnce(&[&str]) -> bool,
) -> Result<(), Denial> {
    // An unrelated unrestricted role cannot widen an OU-only write grant.
    if domain_scope.is_some()
        || classes.is_some_and(|set| set.len() != 1 || !set.contains("security"))
        || !global_any(WRITERS)
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn canonical(tenant_id: i64, address: &str) -> Result<String, Denial> {
    if address.len() > 254 {
        return Err(Denial::InvalidAddress);
    }
    let (local, domain) = address.split_once('@').ok_or(Denial::InvalidAddress)?;
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_~".contains(&b))
        })
    {
        return Err(Denial::InvalidAddress);
    }
    // The rules validator rejects numeric hosts and non-DNS syntax before
    // invoking the same special-host parser as url::Host::parse via authz.
    DomainPolicy::new(tenant_id, &[DomainRule::Exact(domain)], &[], &[])
        .map_err(|_| Denial::InvalidAddress)?;
    let mut key = String::new();
    key.try_reserve_exact(address.len())
        .map_err(|_| Denial::Capacity)?;
    key.push_str(address);
    key.make_ascii_lowercase();
    Ok(key)
}

/// Constant state for one rule. No addresses or directory data are retained.
pub struct Guard {
    scope: Scope,
    locked: bool,
    held_floor: CipherFloor,
    last_approved_ms: Option<i64>,
}

impl Guard {
    pub fn new(scope: Scope) -> Result<Self, Denial> {
        if scope.tenant_id <= 0 || scope.rule_id <= 0 {
            return Err(Denial::InvalidScope);
        }
        Ok(Self {
            scope,
            locked: false,
            held_floor: CipherFloor::Aes256,
            last_approved_ms: None,
        })
    }

    /// Feed trusted durable lock/immutable evidence independently of any write
    /// request. Matching evidence latches unconditionally and never clears.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.scope != self.scope {
            return Err(Denial::InvalidScope);
        }
        if live.locked || live.immutable {
            self.locked = true;
        }
        if self.locked {
            return Err(Denial::Locked);
        }
        Ok(())
    }

    /// Use fresh sealed principals from the same request on every attempt.
    /// Success covers only this exact proposal and snapshot.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        rule: &Rule<'_>,
        live: Option<&Snapshot<'_>>,
        now_ms: i64,
    ) -> Result<(), Denial> {
        if live.is_some_and(|s| s.scope == self.scope && (s.locked || s.immutable)) {
            self.locked = true;
        }
        require_direct_user(
            self.scope.tenant_id,
            user.domain_id(),
            (user.user(), user.generation()),
            (admin.actor(), admin.generation()),
            user.is_guest(),
            user.impersonator(),
            user.agent_grant_id(),
        )?;
        require_writer(
            admin.enforced_domain_scope(),
            admin.sod_enforced().then(|| admin.active_sod_classes()),
            |wanted| admin.global_any(wanted),
        )?;
        self.check_authorized(rule, live, now_ms)
    }

    fn check_authorized(
        &mut self,
        rule: &Rule<'_>,
        live: Option<&Snapshot<'_>>,
        now_ms: i64,
    ) -> Result<(), Denial> {
        // Only the stable identity binds the lock. Neither a broken proposed
        // replacement nor unavailable or stale policy can erase that evidence.
        if self.locked {
            return Err(Denial::Locked);
        }
        let live = live
            .filter(|state| state.scope == self.scope)
            .ok_or(Denial::InvalidScope)?;
        if live.locked || live.immutable {
            self.locked = true;
            return Err(Denial::Locked);
        }
        if rule.scope != self.scope || rule.recipient_group_id <= 0 {
            return Err(Denial::InvalidScope);
        }
        if now_ms < 0
            || now_ms.checked_add(DAY_MS).is_none()
            || self.last_approved_ms.is_some_and(|last| now_ms < last)
        {
            return Err(Denial::InvalidClock);
        }
        let policy = live.policy.as_ref().ok_or(Denial::InvalidPolicy)?;
        if policy.valid_from_ms < 0
            || !(policy.valid_from_ms..policy.valid_until_ms).contains(&now_ms)
        {
            return Err(Denial::InvalidPolicy);
        }
        // A stale snapshot cannot relax a previously approved minimum.
        // Never retain a caller's preference or a failed resolution.
        let floor = self.held_floor.max(policy.minimum_cipher);
        policy.validate(rule, floor)?;
        self.held_floor = floor;
        self.last_approved_ms = Some(now_ms);
        Ok(())
    }
}

impl Policy<'_> {
    fn validate(&self, rule: &Rule<'_>, floor: CipherFloor) -> Result<(), Denial> {
        let tenant_id = rule.scope.tenant_id;
        if !(1..=MAX_RECIPIENTS).contains(&self.member_count)
            || self.member_count != self.members.len()
        {
            return Err(Denial::InvalidPolicy);
        }
        if self.recipient_group_id != rule.recipient_group_id
            || [self.sink, rule.sink]
                .iter()
                .chain(self.members)
                .any(|m| m.tenant_id != tenant_id || m.mailbox_id <= 0)
        {
            return Err(Denial::InvalidScope);
        }
        let requested = rule
            .protection
            .encryption
            .ok_or(Denial::EncryptionRequired)?;
        if !rule.protection.mandatory_tls
            || !self.route.mandatory_tls
            || requested < floor
            || self
                .route
                .encryption
                .is_none_or(|cipher| cipher < requested)
        {
            return Err(Denial::EncryptionRequired);
        }
        let sink = canonical(tenant_id, self.sink.address)?;
        if rule.sink.mailbox_id != self.sink.mailbox_id
            || canonical(tenant_id, rule.sink.address)? != sink
        {
            return Err(Denial::RecipientMismatch);
        }
        let group = canonical(tenant_id, self.group_address)?;
        if group == sink {
            return Err(Denial::JournalLoop);
        }

        let mut ids = HashSet::new();
        let mut addresses = HashSet::new();
        ids.try_reserve(self.member_count)
            .map_err(|_| Denial::Capacity)?;
        addresses
            .try_reserve(self.member_count)
            .map_err(|_| Denial::Capacity)?;
        for member in self.members {
            let key = canonical(tenant_id, member.address)?;
            if member.mailbox_id == self.sink.mailbox_id || key == sink {
                return Err(Denial::JournalLoop);
            }
            if key == group || !ids.insert(member.mailbox_id) || !addresses.insert(key) {
                return Err(Denial::InvalidPolicy);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use CipherFloor::{Aes256, Aes256Gcm};

    const SCOPE: Scope = Scope {
        tenant_id: 7,
        rule_id: 1,
    };
    const MEMBER: Mailbox<'static> = Mailbox {
        tenant_id: 7,
        mailbox_id: 2,
        address: "member@example.test",
    };
    const SINK: Mailbox<'static> = Mailbox {
        tenant_id: 7,
        mailbox_id: 3,
        address: "Vault+Mail@Archive.test",
    };
    const STRONG: Protection = Protection {
        mandatory_tls: true,
        encryption: Some(Aes256Gcm),
    };
    const RULE: Rule<'static> = Rule {
        scope: SCOPE,
        recipient_group_id: 8,
        sink: Mailbox {
            address: "vault+mail@ARCHIVE.TEST",
            ..SINK
        },
        protection: STRONG,
    };
    const POLICY: Policy<'static> = Policy {
        valid_from_ms: 10,
        valid_until_ms: 50,
        sink: SINK,
        minimum_cipher: Aes256Gcm,
        route: STRONG,
        recipient_group_id: 8,
        group_address: "team@example.test",
        member_count: 1,
        members: &[MEMBER],
    };
    const LIVE: Snapshot<'static> = Snapshot {
        scope: SCOPE,
        locked: false,
        immutable: false,
        policy: Some(POLICY),
    };

    fn check(rule: Rule<'_>, policy: Policy<'_>) -> Result<(), Denial> {
        Guard::new(SCOPE)?.check_authorized(
            &rule,
            Some(&Snapshot {
                policy: Some(policy),
                ..LIVE
            }),
            10,
        )
    }

    #[test]
    fn direct_user_matches_tenant_actor_and_positive_generation() {
        let actor = ActorId::new(1).unwrap();
        let session = (actor, Generation(2));
        for domain in [None, Some(0), Some(-1), Some(8)] {
            assert_eq!(
                require_direct_user(7, domain, session, session, false, None, None),
                Err(Denial::Forbidden)
            );
        }
        let direct = |user, admin, guest, impersonator, grant| {
            require_direct_user(7, Some(7), user, admin, guest, impersonator, grant)
        };
        assert_eq!(direct(session, session, false, None, None), Ok(()));
        let zero = (actor, Generation(0));
        assert_eq!(
            direct(zero, zero, false, None, None),
            Err(Denial::Forbidden)
        );
        for (admin, guest, impersonator, grant) in [
            (session, true, None, None),
            (session, false, Some(actor), None),
            (session, false, None, Some("")),
            ((actor, Generation(1)), false, None, None),
            ((ActorId::new(2).unwrap(), Generation(2)), false, None, None),
        ] {
            assert_eq!(
                direct(session, admin, guest, impersonator, grant),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn only_exact_unrestricted_writers_and_exact_enforced_class() {
        let security = BTreeSet::from(["security".to_owned()]);
        for permission in ["compliance.write", "security.write"] {
            let global = |wanted: &[&str]| wanted.contains(&permission);
            assert_eq!(require_writer(None, Some(&security), global), Ok(()));
            assert_eq!(require_writer(None, None, global), Ok(()));
            assert_eq!(
                require_writer(Some(7), Some(&security), global),
                Err(Denial::Forbidden)
            );
            for classes in [
                BTreeSet::new(),
                BTreeSet::from(["audit".into()]),
                BTreeSet::from(["system".into()]),
                BTreeSet::from(["Security".into()]),
                BTreeSet::from(["security".into(), "audit".into()]),
            ] {
                assert_eq!(
                    require_writer(None, Some(&classes), global),
                    Err(Denial::Forbidden)
                );
            }
        }
        // A scoped writer also has a global read or unrelated admin grant.
        for other in [
            "compliance.read",
            "mail.security",
            "security.write.extra",
            "users.create",
            "*",
        ] {
            assert_eq!(
                require_writer(None, Some(&security), |wanted| wanted.contains(&other)),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn exact_recipient_and_group_binding_is_required() {
        assert_eq!(check(RULE, POLICY), Ok(()));
        for sink in [
            Mailbox {
                mailbox_id: 4,
                ..SINK
            },
            Mailbox {
                address: "other@archive.test",
                ..SINK
            },
            Mailbox {
                address: "vault+mail@sub.archive.test",
                ..SINK
            },
        ] {
            let result = check(Rule { sink, ..RULE }, POLICY);
            assert_eq!(result, Err(Denial::RecipientMismatch));
            assert_eq!(format!("{result:?}"), "Err(RecipientMismatch)");
        }
        for mailbox in [
            Mailbox {
                tenant_id: 9,
                ..SINK
            },
            Mailbox {
                mailbox_id: 0,
                ..SINK
            },
        ] {
            assert_eq!(
                check(
                    Rule {
                        sink: mailbox,
                        ..RULE
                    },
                    POLICY
                ),
                Err(Denial::InvalidScope)
            );
            assert_eq!(
                check(
                    RULE,
                    Policy {
                        sink: mailbox,
                        ..POLICY
                    }
                ),
                Err(Denial::InvalidScope)
            );
            assert_eq!(
                check(
                    RULE,
                    Policy {
                        members: &[mailbox],
                        ..POLICY
                    }
                ),
                Err(Denial::InvalidScope)
            );
        }
        for group in [0, -1, 9] {
            assert_eq!(
                check(
                    Rule {
                        recipient_group_id: group,
                        ..RULE
                    },
                    POLICY
                ),
                Err(Denial::InvalidScope)
            );
        }
    }

    #[test]
    fn rejects_group_itself_and_expanded_sink_by_id_or_address() {
        assert_eq!(
            check(
                RULE,
                Policy {
                    group_address: RULE.sink.address,
                    ..POLICY
                }
            ),
            Err(Denial::JournalLoop)
        );
        for alias in [
            Mailbox {
                mailbox_id: SINK.mailbox_id,
                address: "alias@example.test",
                ..MEMBER
            },
            Mailbox {
                mailbox_id: 4,
                address: RULE.sink.address,
                ..MEMBER
            },
        ] {
            assert_eq!(
                check(
                    RULE,
                    Policy {
                        members: &[MEMBER, alias],
                        member_count: 2,
                        ..POLICY
                    }
                ),
                Err(Denial::JournalLoop)
            );
        }
    }

    #[test]
    fn no_partial_ambiguous_or_oversized_membership() {
        for duplicate in [
            Mailbox {
                address: "other@example.test",
                ..MEMBER
            },
            Mailbox {
                mailbox_id: 4,
                address: "MEMBER@Example.test",
                ..MEMBER
            },
            Mailbox {
                mailbox_id: 4,
                address: POLICY.group_address,
                ..MEMBER
            },
        ] {
            assert_eq!(
                check(
                    RULE,
                    Policy {
                        members: &[MEMBER, duplicate],
                        member_count: 2,
                        ..POLICY
                    }
                ),
                Err(Denial::InvalidPolicy)
            );
        }
        for policy in [
            Policy {
                members: &[],
                member_count: 0,
                ..POLICY
            },
            Policy {
                member_count: 2,
                ..POLICY
            },
            Policy {
                member_count: usize::MAX,
                ..POLICY
            },
            Policy {
                member_count: MAX_RECIPIENTS + 1,
                members: &[MEMBER; MAX_RECIPIENTS + 1],
                ..POLICY
            },
        ] {
            assert_eq!(check(RULE, policy), Err(Denial::InvalidPolicy));
        }
    }

    #[test]
    fn canonical_ascii_only_and_dns_host_validation() {
        assert_eq!(
            canonical(7, SINK.address).as_deref(),
            Ok("vault+mail@archive.test")
        );
        assert!(canonical(7, "A@xn--bcher-kva.test").is_ok());
        for bad in [
            "",
            "a..b@example.test",
            ".a@example.test",
            "a.@example.test",
            "a@@example.test",
            "a@localhost",
            "a@a..test",
            "a@-bad.test",
            "a@xn--a.test",
            "a@a.test.",
            "a@a%2etest.test",
            "a@8.8.8.8",
            "a@0x08080808",
            "a@0X08.0x8",
            "a@[::1]",
            "a@a.test:25",
            "a@a.test/other",
            " a@example.test",
            "a@example.test ",
            "a@example.test,b@example.test",
            "A <a@example.test>",
            "a\r\n@example.test",
        ] {
            assert_eq!(canonical(7, bad), Err(Denial::InvalidAddress));
        }
        for hidden in [
            '\0',
            '\u{85}',
            '\u{202e}',
            '\u{200d}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            for bad in [
                format!("a{hidden}@example.test"),
                format!("a@ex{hidden}ample.test"),
            ] {
                assert_eq!(canonical(7, &bad), Err(Denial::InvalidAddress));
            }
        }
        let local = "x".repeat(64);
        let label = "a".repeat(63);
        let full = format!("{local}@{label}.{label}.{}", "b".repeat(61));
        assert!(canonical(7, &full).is_ok());
        assert!(canonical(7, &format!("{full}b")).is_err());
        assert!(canonical(7, &format!("{local}x@example.test")).is_err());
    }

    #[test]
    fn both_proposal_and_route_must_enforce_both_floors() {
        let weaker = Protection {
            encryption: Some(Aes256),
            ..STRONG
        };
        for protection in [
            Protection {
                mandatory_tls: false,
                ..STRONG
            },
            Protection {
                encryption: None,
                ..STRONG
            },
            weaker,
        ] {
            assert_eq!(
                check(Rule { protection, ..RULE }, POLICY),
                Err(Denial::EncryptionRequired)
            );
            assert_eq!(
                check(
                    RULE,
                    Policy {
                        route: protection,
                        ..POLICY
                    }
                ),
                Err(Denial::EncryptionRequired)
            );
        }
        let policy = Policy {
            minimum_cipher: Aes256,
            route: weaker,
            ..POLICY
        };
        assert_eq!(check(RULE, policy), Err(Denial::EncryptionRequired));
        assert_eq!(
            check(
                Rule {
                    protection: weaker,
                    ..RULE
                },
                policy
            ),
            Ok(())
        );
    }

    #[test]
    fn only_validated_policy_can_raise_the_floor_and_it_cannot_regress() {
        let mut guard = Guard::new(SCOPE).unwrap();
        let incomplete = Snapshot {
            policy: Some(Policy {
                member_count: 2,
                ..POLICY
            }),
            ..LIVE
        };
        assert_eq!(
            guard.check_authorized(&RULE, Some(&incomplete), 40),
            Err(Denial::InvalidPolicy)
        );
        let lower = Snapshot {
            policy: Some(Policy {
                minimum_cipher: Aes256,
                ..POLICY
            }),
            ..LIVE
        };
        let compatible = Rule {
            protection: Protection {
                encryption: Some(Aes256),
                ..STRONG
            },
            ..RULE
        };
        assert_eq!(
            guard.check_authorized(&compatible, Some(&lower), 10),
            Ok(())
        );
        assert_eq!(guard.check_authorized(&RULE, Some(&LIVE), 11), Ok(()));
        assert_eq!(
            guard.check_authorized(&compatible, Some(&lower), 12),
            Err(Denial::EncryptionRequired)
        );
    }

    #[test]
    fn terminal_evidence_precedes_clocks_policy_and_replacement_fields() {
        for (locked, immutable) in [(true, false), (false, true)] {
            for (now, policy) in [
                (-1, None),
                (i64::MAX, Some(POLICY)),
                (9, Some(POLICY)),
                (50, Some(POLICY)),
                (20, None),
                (20, Some(POLICY)),
            ] {
                let mut guard = Guard::new(SCOPE).unwrap();
                guard.check_authorized(&RULE, Some(&LIVE), 15).unwrap();
                let lock = Snapshot {
                    locked,
                    immutable,
                    policy,
                    ..LIVE
                };
                let invalid = Rule {
                    recipient_group_id: 0,
                    ..RULE
                };
                assert_eq!(
                    guard.check_authorized(&invalid, Some(&lock), now),
                    Err(Denial::Locked)
                );
                assert_eq!(guard.check_authorized(&RULE, None, -1), Err(Denial::Locked));
                assert_eq!(
                    guard.check_authorized(&RULE, Some(&LIVE), 20),
                    Err(Denial::Locked)
                );
            }
        }
    }

    #[test]
    fn unrelated_lock_and_failed_checks_do_not_poison_guard() {
        assert!(Guard::new(Scope {
            tenant_id: 0,
            ..SCOPE
        })
        .is_err());
        assert!(Guard::new(Scope {
            rule_id: 0,
            ..SCOPE
        })
        .is_err());
        let mut guard = Guard::new(SCOPE).unwrap();
        for scope in [
            Scope {
                tenant_id: 8,
                ..SCOPE
            },
            Scope {
                rule_id: 2,
                ..SCOPE
            },
        ] {
            let foreign = Snapshot {
                scope,
                locked: true,
                immutable: true,
                ..LIVE
            };
            assert_eq!(
                guard.check_authorized(&RULE, Some(&foreign), 40),
                Err(Denial::InvalidScope)
            );
            assert_eq!(
                guard.check_authorized(&Rule { scope, ..RULE }, Some(&LIVE), 40),
                Err(Denial::InvalidScope)
            );
        }
        assert_eq!(
            guard.check_authorized(&RULE, None, 20),
            Err(Denial::InvalidScope)
        );
        assert_eq!(
            guard.check_authorized(
                &RULE,
                Some(&Snapshot {
                    policy: None,
                    ..LIVE
                }),
                20
            ),
            Err(Denial::InvalidPolicy)
        );
        for now in [-1, i64::MAX - DAY_MS + 1, i64::MAX] {
            assert_eq!(
                guard.check_authorized(&RULE, Some(&LIVE), now),
                Err(Denial::InvalidClock)
            );
        }
        for now in [9, 50] {
            assert_eq!(
                guard.check_authorized(&RULE, Some(&LIVE), now),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!(guard.check_authorized(&RULE, Some(&LIVE), 10), Ok(()));
        assert_eq!(guard.check_authorized(&RULE, Some(&LIVE), 49), Ok(()));
        assert_eq!(
            guard.check_authorized(&RULE, Some(&LIVE), 48),
            Err(Denial::InvalidClock)
        );
    }

    #[test]
    fn observe_latches_lock_and_rejects_foreign_scope() -> Result<(), Denial> {
        let mut guard = Guard::new(SCOPE)?;
        let foreign = Snapshot {
            scope: Scope {
                tenant_id: 99,
                ..SCOPE
            },
            locked: true,
            ..LIVE
        };
        assert_eq!(guard.observe(&foreign), Err(Denial::InvalidScope));
        assert_eq!(guard.observe(&LIVE), Ok(()));
        assert_eq!(
            guard.observe(&Snapshot {
                immutable: true,
                ..LIVE
            }),
            Err(Denial::Locked)
        );
        assert_eq!(guard.observe(&LIVE), Err(Denial::Locked));
        Ok(())
    }
}
