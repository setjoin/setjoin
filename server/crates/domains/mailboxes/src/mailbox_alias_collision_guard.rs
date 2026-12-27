//! Preflight a complete SMTP proxy replacement. Keep one guard per trusted
//! binding across retries and restore durable fences before serving writes.
//! Serialize the directory read and replacement under the tenant write lock.
//! The reducer must recheck reach, generation and uniqueness across writers.
//! This guard neither reserves addresses nor retains the directory.
#![forbid(unsafe_code)]

pub use crate::mailbox_alias_limit_guard::{
    Domain, MAX_ALIASES, MAX_DOMAINS, MAX_TENANT_ADDRESSES,
};
pub use crate::mailbox_quota_warn_guard::{Binding, State};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use std::collections::{BTreeSet, HashSet};

const MAX_TIME: i64 = 253_402_300_799; // Last Unix second of year 9999.
const MAX_ROLES: usize = 256;

// System column of admin-identity's private PERM_CLASSES, including shared
// reads. A parity test checks this projection against the canonical table.
const SYSTEM_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.create",
    "users.delete",
    "domains.read",
    "domains.write",
    "queue.read",
    "queue.write",
    "backup.read",
    "backup.write",
    "system.config",
    "system.upgrade",
    "mail.pipeline",
    "mail.offline_policy",
    "reports.read",
    "exchange.assessment.read",
    "exchange.assessment.run",
    "exchange.assessment.delete",
];

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: Binding,
    /// Target mailbox limit, excluding the primary.
    pub max_aliases: usize,
    pub verified_domains: &'a [Domain<'a>],
}

/// One complete directory entry, including disabled mailboxes.
#[derive(Clone, Copy)]
pub struct MailboxProxies<'a> {
    pub tenant_id: i64,
    pub mailbox_id: MailboxId,
    pub proxies: &'a [&'a str],
}

/// Trusted evidence. Forward known protections even on partial reads. Supply
/// None for a missing or truncated inventory, Some(&[]) for a sole mailbox.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub state: State,
    pub legal_hold: Option<bool>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub policy: Option<Policy<'a>>,
    pub other_mailboxes: Option<&'a [MailboxProxies<'a>]>,
}

/// Internal categories only. Use a uniform refusal outside the trust boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Unavailable,
    InvalidTime,
    InvalidPolicy,
    InvalidAddress,
    InvalidPrimary,
    DuplicateAddress,
    AliasLimit,
    TenantLimit,
    AllocationFailed,
}

#[derive(Clone, Copy)]
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(
        self,
        binding: Binding,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        let expected = "system";
        let [permission] = crate::USERS_CREATE;
        if !self.direct
            || self.user != (binding.actor_id, binding.generation)
            || self.admin != self.user
            || self.domain != Some(tenant)
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || !(1..=MAX_ROLES).contains(&self.roles)
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SYSTEM_PERMISSIONS.len()
            || self.permissions.iter().any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
            || !self.permissions.contains(permission)
            // Unconfined reach on an unrelated role cannot lift an OU restriction.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[permission]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct MailboxAliasCollisionGuard {
    binding: Binding,
    ceiling: usize,
    last_now: i64,
    terminal: Option<Denial>,
}

impl MailboxAliasCollisionGuard {
    /// Pin the independently provisioned maximum for this generation.
    pub fn new(binding: Binding, ceiling: usize) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        if !(1..=MAX_ALIASES).contains(&ceiling) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            binding,
            ceiling,
            last_now: 0,
            terminal: None,
        })
    }

    /// Record matching evidence without a session or clock. A stronger fence
    /// may supersede a previous reason. Only a new binding can reopen writes.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        for (present, reason) in [
            (live.legal_hold == Some(true), Denial::LegalHold),
            (live.immutable == Some(true), Denial::Immutable),
            (live.locked == Some(true), Denial::Locked),
            (live.state == State::Revoked, Denial::Revoked),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Use fresh sealed principals from the same direct session. Only the
    /// proposed proxy list is request data. Prefix case identifies the primary.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot<'_>,
        proposed: &[&str],
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, proposed, now, |binding| {
            Access {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                direct: !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none(),
                admin_scope: admin.enforced_domain_scope(),
                unconfined: admin.is_unconfined(),
                roles: admin.role_group_ids().len(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(binding, |keys| admin.global_any(keys))
        })
    }

    fn check(
        &mut self,
        live: &Snapshot<'_>,
        proposed: &[&str],
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        if !(self.last_now..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        authorize(self.binding)?;
        if live.state != State::Active
            || live.legal_hold != Some(false)
            || live.immutable != Some(false)
            || live.locked != Some(false)
        {
            return Err(Denial::Unavailable);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        if policy.binding != self.binding
            || !(1..=self.ceiling).contains(&policy.max_aliases)
            || !(1..=MAX_DOMAINS).contains(&policy.verified_domains.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        let others = live.other_mailboxes.ok_or(Denial::Unavailable)?;
        policy.check_replacement(proposed, others)?;
        self.last_now = now;
        Ok(())
    }
}

impl Policy<'_> {
    fn check_replacement(
        &self,
        proposed: &[&str],
        others: &[MailboxProxies<'_>],
    ) -> Result<(), Denial> {
        check_count(proposed.len(), self.max_aliases)?;
        if others.len() > MAX_TENANT_ADDRESSES {
            return Err(Denial::TenantLimit);
        }
        let tenant = self.binding.tenant_id;
        let mut total = proposed.len();
        for entry in others {
            if entry.tenant_id != tenant || entry.mailbox_id == self.binding.mailbox_id {
                return Err(Denial::Forbidden);
            }
            // Other mailboxes may have different, independently set limits.
            check_count(entry.proxies.len(), MAX_ALIASES)?;
            total = total
                .checked_add(entry.proxies.len())
                .filter(|&n| n <= MAX_TENANT_ADDRESSES)
                .ok_or(Denial::TenantLimit)?;
        }

        let mut domains = HashSet::new();
        domains
            .try_reserve(self.verified_domains.len())
            .map_err(|_| Denial::AllocationFailed)?;
        for domain in self.verified_domains {
            if domain.tenant_id != tenant
                || !domain.verified
                || !domains.insert(verified_dns_name(domain.name)?)
            {
                return Err(Denial::InvalidPolicy);
            }
        }

        let mut claimed = HashSet::new();
        claimed
            .try_reserve(total)
            .map_err(|_| Denial::AllocationFailed)?;
        claim_mailbox(proposed, &domains, &mut claimed)?;
        let mut seen = HashSet::new();
        seen.try_reserve(others.len())
            .map_err(|_| Denial::AllocationFailed)?;
        for entry in others {
            if !seen.insert(entry.mailbox_id) {
                return Err(Denial::Unavailable);
            }
            claim_mailbox(entry.proxies, &domains, &mut claimed)?;
        }
        Ok(())
    }
}

fn check_count(count: usize, limit: usize) -> Result<(), Denial> {
    let aliases = count.checked_sub(1).ok_or(Denial::InvalidPrimary)?;
    if aliases > limit {
        return Err(Denial::AliasLimit);
    }
    Ok(())
}

fn folded(value: &str) -> Result<String, Denial> {
    let mut key = String::new();
    key.try_reserve_exact(value.len())
        .map_err(|_| Denial::AllocationFailed)?;
    key.push_str(value);
    key.make_ascii_lowercase();
    Ok(key)
}

fn verified_dns_name(name: &str) -> Result<String, Denial> {
    setjoin_http_wire::input::domain(name).map_err(|_| Denial::InvalidPolicy)?;
    let name = folded(name)?;
    let (_, last) = name.rsplit_once('.').ok_or(Denial::InvalidPolicy)?;
    // Authz uses the same HTTPS host parser as url::Host::parse. Exclude
    // its IP exception (including octal, hex and short forms) and all A-labels.
    if name.split('.').any(|label| label.starts_with("xn--"))
        || last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(Denial::InvalidPolicy);
    }
    let mut url = String::new();
    let size = "https://"
        .len()
        .checked_add(name.len())
        .ok_or(Denial::InvalidPolicy)?;
    url.try_reserve_exact(size)
        .map_err(|_| Denial::AllocationFailed)?;
    url.push_str("https://");
    url.push_str(&name);
    if !setjoin_authz::ssrf::valid_url(&url) {
        return Err(Denial::InvalidPolicy);
    }
    Ok(name)
}

// Proxy entries are directory values, never MIME headers. No trimming,
// encoded-word expansion, plus stripping or dot removal is permitted.
fn claim_mailbox(
    proxies: &[&str],
    domains: &HashSet<String>,
    claimed: &mut HashSet<String>,
) -> Result<(), Denial> {
    let mut primary = false;
    for raw in proxies {
        let address = if let Some(value) = raw.strip_prefix("SMTP:") {
            if primary {
                return Err(Denial::InvalidPrimary);
            }
            primary = true;
            value
        } else {
            raw.strip_prefix("smtp:").ok_or(Denial::InvalidAddress)?
        };
        if address.len() > 254 || !address.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(Denial::InvalidAddress);
        }
        let key = folded(address)?;
        let (local, domain) = key.split_once('@').ok_or(Denial::InvalidAddress)?;
        // Exact membership applies the verified DNS checks to both inventories.
        if local.len() > 64
            || !local.split('.').all(|atom| {
                !atom.is_empty()
                    && atom
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
            })
            || !domains.contains(domain)
        {
            return Err(Denial::InvalidAddress);
        }
        if !claimed.insert(key) {
            return Err(Denial::DuplicateAddress);
        }
    }
    if !primary {
        return Err(Denial::InvalidPrimary);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const DOMAIN: Domain<'static> = Domain {
        tenant_id: 7,
        name: "Example.TEST",
        verified: true,
    };
    const PRIMARY: &str = "SMTP:First.Last+Box@EXAMPLE.test";
    const PROPOSED: &[&str] = &["smtp:extra@example.test", PRIMARY];

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            mailbox_id: MailboxId::new(22).unwrap(),
            actor_id: ActorId::new(33).unwrap(),
            generation: Generation(4),
        }
    }

    fn foreign_bindings() -> [Binding; 4] {
        let b = binding();
        [
            Binding { tenant_id: 8, ..b },
            Binding {
                mailbox_id: MailboxId::new(23).unwrap(),
                ..b
            },
            Binding {
                actor_id: ActorId::new(34).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(5),
                ..b
            },
        ]
    }

    fn guard() -> MailboxAliasCollisionGuard {
        MailboxAliasCollisionGuard::new(binding(), 3).unwrap()
    }

    fn policy() -> Policy<'static> {
        Policy {
            binding: binding(),
            max_aliases: 2,
            verified_domains: &[DOMAIN],
        }
    }

    fn live() -> Snapshot<'static> {
        Snapshot {
            binding: binding(),
            state: State::Active,
            legal_hold: Some(false),
            immutable: Some(false),
            locked: Some(false),
            policy: Some(policy()),
            other_mailboxes: Some(&[]),
        }
    }

    fn other<'a>(proxies: &'a [&'a str]) -> MailboxProxies<'a> {
        MailboxProxies {
            tenant_id: 7,
            mailbox_id: MailboxId::new(23).unwrap(),
            proxies,
        }
    }

    fn allow(_: Binding) -> Result<(), Denial> {
        Ok(())
    }

    #[test]
    fn exact_one_primary_and_only_unambiguous_prefixes() {
        for proxies in [
            &[][..],
            &["smtp:x@example.test"],
            &[PRIMARY, "SMTP:x@example.test"],
        ] {
            assert_eq!(
                guard().check(&live(), proxies, 0, allow),
                Err(InvalidPrimary)
            );
        }
        for raw in [
            "x@example.test",
            "Smtp:x@example.test",
            "X500:x@example.test",
            "smtp:smtp:x@example.test",
        ] {
            assert_eq!(
                guard().check(&live(), &[PRIMARY, raw], 0, allow),
                Err(InvalidAddress)
            );
        }
        assert_eq!(guard().check(&live(), &[PRIMARY], 0, allow), Ok(()));
        assert_eq!(guard().check(&live(), PROPOSED, 0, allow), Ok(()));
        let entries = [other(&["smtp:x@example.test"])];
        let snapshot = Snapshot {
            other_mailboxes: Some(&entries),
            ..live()
        };
        assert_eq!(
            guard().check(&snapshot, PROPOSED, 0, allow),
            Err(InvalidPrimary)
        );
    }

    #[test]
    fn one_namespace_for_primaries_and_aliases_without_disclosing_the_owner() {
        let entries = [other(&[
            "SMTP:Taken@example.test",
            "smtp:Alias@example.test",
        ])];
        let snapshot = Snapshot {
            other_mailboxes: Some(&entries),
            ..live()
        };
        for proxies in [
            &["SMTP:TAKEN@EXAMPLE.TEST"][..],
            &["SMTP:ALIAS@example.test"],
            &[PRIMARY, "smtp:tAkEn@example.test"],
            &[PRIMARY, "smtp:ALIAS@EXAMPLE.TEST"],
            &[PRIMARY, "smtp:first.last+box@example.TEST"],
            &[PRIMARY, "smtp:X@example.test", "smtp:x@EXAMPLE.TEST"],
        ] {
            let result = guard().check(&snapshot, proxies, 0, allow);
            assert_eq!(result, Err(DuplicateAddress));
            assert_eq!(format!("{result:?}"), "Err(DuplicateAddress)");
        }
        let distinct = [
            PRIMARY,
            "smtp:firstlast+box@example.test",
            "smtp:first.last@example.test",
        ];
        assert_eq!(guard().check(&snapshot, &distinct, 0, allow), Ok(()));
        let entries = [
            entries[0],
            MailboxProxies {
                mailbox_id: MailboxId::new(24).unwrap(),
                ..other(&["SMTP:alias@EXAMPLE.test"])
            },
        ];
        let snapshot = Snapshot {
            other_mailboxes: Some(&entries),
            ..live()
        };
        assert_eq!(
            guard().check(&snapshot, PROPOSED, 0, allow),
            Err(DuplicateAddress)
        );
    }

    #[test]
    fn inventory_is_complete_tenant_scoped_and_bounded() {
        let entry = other(&["SMTP:y@example.test"]);
        for invalid in [
            MailboxProxies {
                tenant_id: 8,
                ..entry
            },
            MailboxProxies {
                mailbox_id: binding().mailbox_id,
                ..entry
            },
        ] {
            assert_eq!(
                policy().check_replacement(PROPOSED, &[invalid]),
                Err(Forbidden)
            );
        }
        assert_eq!(
            policy().check_replacement(PROPOSED, &[entry, entry]),
            Err(Unavailable)
        );
        let missing = Snapshot {
            other_mailboxes: None,
            ..live()
        };
        assert_eq!(
            guard().check(&missing, PROPOSED, 0, allow),
            Err(Unavailable)
        );
        let over = vec![entry; MAX_TENANT_ADDRESSES];
        assert_eq!(
            policy().check_replacement(PROPOSED, &over),
            Err(TenantLimit)
        );
        let oversized = other(&[PRIMARY; MAX_ALIASES + 2]);
        assert_eq!(
            policy().check_replacement(PROPOSED, &[oversized]),
            Err(AliasLimit)
        );
    }

    #[test]
    fn invalid_bindings_or_policy_cannot_move_the_clock() {
        let b = binding();
        for bad in [
            Binding { tenant_id: 0, ..b },
            Binding { tenant_id: -1, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(
                MailboxAliasCollisionGuard::new(bad, 1).err(),
                Some(Forbidden)
            );
        }
        for limit in [0, MAX_ALIASES + 1, usize::MAX] {
            assert_eq!(
                MailboxAliasCollisionGuard::new(b, limit).err(),
                Some(InvalidPolicy)
            );
        }
        let mut guard = guard();
        for max_aliases in [0, 4, usize::MAX] {
            let bad = Snapshot {
                policy: Some(Policy {
                    max_aliases,
                    ..policy()
                }),
                ..live()
            };
            assert_eq!(
                guard.check(&bad, PROPOSED, MAX_TIME, allow),
                Err(InvalidPolicy)
            );
        }
        for binding in foreign_bindings() {
            let bad = Snapshot {
                policy: Some(Policy {
                    binding,
                    ..policy()
                }),
                ..live()
            };
            assert_eq!(
                guard.check(&bad, PROPOSED, MAX_TIME, allow),
                Err(InvalidPolicy)
            );
        }
        let missing = Snapshot {
            policy: None,
            ..live()
        };
        assert_eq!(
            guard.check(&missing, PROPOSED, MAX_TIME, allow),
            Err(InvalidPolicy)
        );
        for now in [-1, i64::MIN, MAX_TIME + 1, i64::MAX] {
            assert_eq!(
                guard.check(&live(), PROPOSED, now, |_| unreachable!()),
                Err(InvalidTime)
            );
        }
        let at_limit = [PRIMARY, "smtp:x@example.test", "smtp:y@example.test"];
        let over = [
            PRIMARY,
            "smtp:x@example.test",
            "smtp:y@example.test",
            "smtp:z@example.test",
        ];
        assert_eq!(
            guard.check(&live(), &over, MAX_TIME, allow),
            Err(AliasLimit)
        );
        assert_eq!(guard.check(&live(), &at_limit, 1, allow), Ok(()));
        assert_eq!(guard.check(&live(), PROPOSED, 0, allow), Err(InvalidTime));
        assert_eq!(guard.check(&live(), PROPOSED, 1, allow), Ok(()));
    }

    #[test]
    fn binding_precedes_latches_which_precede_clock_access_and_policy() {
        let mut guard = guard();
        let mut evidence = Snapshot {
            state: State::Revoked,
            policy: None,
            other_mailboxes: None,
            ..live()
        };
        for binding in foreign_bindings() {
            assert_eq!(
                guard.observe(&Snapshot {
                    binding,
                    ..evidence
                }),
                Err(Forbidden)
            );
        }
        assert_eq!(guard.check(&live(), PROPOSED, 1, allow), Ok(()));
        for reason in [Revoked, Locked, Immutable, LegalHold] {
            match reason {
                Locked => evidence.locked = Some(true),
                Immutable => evidence.immutable = Some(true),
                LegalHold => evidence.legal_hold = Some(true),
                _ => {}
            }
            assert_eq!(
                guard.check(&evidence, &[], -1, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(guard.observe(&live()), Err(reason));
            let transient = Snapshot {
                state: State::Quarantined,
                ..live()
            };
            assert_eq!(
                guard.check(&transient, &[], i64::MAX, |_| unreachable!()),
                Err(reason)
            );
            for binding in foreign_bindings() {
                assert_eq!(
                    guard.observe(&Snapshot {
                        binding,
                        ..evidence
                    }),
                    Err(Forbidden)
                );
            }
        }
        let mut fresh = MailboxAliasCollisionGuard::new(binding(), 3).unwrap();
        assert_eq!(fresh.observe(&evidence), Err(LegalHold));
        assert_eq!(fresh.check(&live(), PROPOSED, 0, allow), Err(LegalHold));
    }

    #[test]
    fn transient_failures_and_denied_access_neither_latch_nor_advance_time() {
        let mut guard = guard();
        for partial in [
            Snapshot {
                state: State::Quarantined,
                ..live()
            },
            Snapshot {
                state: State::Unavailable,
                ..live()
            },
            Snapshot {
                locked: None,
                ..live()
            },
            Snapshot {
                immutable: None,
                ..live()
            },
            Snapshot {
                legal_hold: None,
                ..live()
            },
        ] {
            assert_eq!(
                guard.check(&partial, PROPOSED, MAX_TIME, allow),
                Err(Unavailable)
            );
        }
        assert_eq!(
            guard.check(&live(), &[], MAX_TIME, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(guard.check(&live(), PROPOSED, 0, allow), Ok(()));
    }

    #[test]
    fn policy_requires_exact_verified_ascii_dns_names() {
        for name in [
            "xn--bcher-kva.test",
            "foo.XN--bcher-kva.test",
            "x.xn--a",
            "a..test",
            "example.test.",
            "localhost",
            "-x.test",
            "example%2etest",
            "example.test:80",
            "8.8.8.8",
            "8.8",
            "010.010.010.010",
            "0x08080808",
            "0x8.0X80808",
            "8.0x",
            "[::1]",
            "example.\u{ff54}est",
        ] {
            let domains = [Domain { name, ..DOMAIN }];
            let policy = Policy {
                verified_domains: &domains,
                ..policy()
            };
            assert_eq!(policy.check_replacement(PROPOSED, &[]), Err(InvalidPolicy));
        }
        for domains in [
            &[][..],
            &[Domain {
                tenant_id: 8,
                ..DOMAIN
            }],
            &[Domain {
                verified: false,
                ..DOMAIN
            }],
            &[
                DOMAIN,
                Domain {
                    name: "EXAMPLE.test",
                    ..DOMAIN
                },
            ],
            &[DOMAIN; MAX_DOMAINS + 1],
        ] {
            let bad = Snapshot {
                policy: Some(Policy {
                    verified_domains: domains,
                    ..policy()
                }),
                ..live()
            };
            let mut guard = guard();
            assert_eq!(
                guard.check(&bad, PROPOSED, MAX_TIME, allow),
                Err(InvalidPolicy)
            );
            assert_eq!(guard.check(&live(), PROPOSED, 0, allow), Ok(()));
        }
    }

    #[test]
    fn exact_length_limits_and_dot_atoms() {
        let domain = format!("{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(62));
        let domains = [
            Domain {
                name: &domain,
                ..DOMAIN
            },
            DOMAIN,
        ];
        let policy = Policy {
            verified_domains: &domains,
            ..policy()
        };
        for (len, host, expected) in [
            (63, domain.as_str(), Ok(())),
            (64, domain.as_str(), Err(InvalidAddress)),
            (64, "example.test", Ok(())),
            (65, "example.test", Err(InvalidAddress)),
        ] {
            let raw = format!("SMTP:{}@{host}", "a".repeat(len));
            assert_eq!(policy.check_replacement(&[&raw], &[]), expected);
        }
        for raw in [
            "SMTP:@example.test",
            "SMTP:x",
            "SMTP:x@",
            "SMTP:x@@example.test",
            "SMTP:.x@example.test",
            "SMTP:x.@example.test",
            "SMTP:x..y@example.test",
            "SMTP:<x@example.test>",
            "SMTP:x y@example.test",
            "SMTP:x@example.test ",
            "SMTP:x@sub.example.test",
            "SMTP:x@xn--bcher-kva.test",
            "SMTP:x@elsewhere.test",
        ] {
            assert_eq!(policy.check_replacement(&[raw], &[]), Err(InvalidAddress));
        }
    }

    #[test]
    fn rejects_controls_whitespace_bidi_fillers_and_variation_selectors() {
        for c in [
            '\0',
            '\t',
            '\n',
            '\u{c}',
            '\r',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{ad}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            for raw in [
                format!("SMTP:x{c}@example.test"),
                format!("SMTP:x@example{c}.test"),
            ] {
                assert_eq!(
                    policy().check_replacement(&[&raw], &[]),
                    Err(InvalidAddress)
                );
                assert_eq!(
                    policy().check_replacement(PROPOSED, &[other(&[&raw])]),
                    Err(InvalidAddress)
                );
            }
        }
    }

    #[test]
    fn permissions_match_canonical_system_column() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let canonical: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.split('"').any(|class| class == "system"))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(canonical, SYSTEM_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn direct_bound_system_writer_requires_exact_grants_and_unconfined_reach() {
        let b = binding();
        let set = |values: &[&str]| {
            values
                .iter()
                .map(|v| v.to_string())
                .collect::<BTreeSet<_>>()
        };
        let valid = Access {
            user: (b.actor_id, b.generation),
            admin: (b.actor_id, b.generation),
            domain: Some(b.tenant_id),
            direct: true,
            admin_scope: Some(b.tenant_id),
            unconfined: true,
            roles: 1,
            classes: Some(&set(&["system"])),
            permissions: &set(&["users.create", "users.read"]),
        };
        let check = |a: Access<'_>| a.require_direct_user(b, |_| unreachable!());
        assert_eq!(check(valid), Ok(()));
        let foreign = (ActorId::new(34).unwrap(), b.generation);
        for bad in [
            Access {
                user: foreign,
                admin: foreign,
                ..valid
            },
            Access {
                admin: foreign,
                ..valid
            },
            Access {
                user: (b.actor_id, Generation(0)),
                ..valid
            },
            Access {
                admin: (b.actor_id, Generation(5)),
                ..valid
            },
            Access {
                domain: None,
                ..valid
            },
            Access {
                domain: Some(8),
                ..valid
            },
            Access {
                direct: false,
                ..valid
            },
            Access {
                admin_scope: Some(8),
                ..valid
            },
            Access {
                unconfined: false,
                ..valid
            },
            Access { roles: 0, ..valid },
            Access {
                roles: MAX_ROLES + 1,
                ..valid
            },
            Access {
                classes: None,
                ..valid
            },
            Access {
                classes: Some(&set(&[])),
                ..valid
            },
            Access {
                classes: Some(&set(&["security"])),
                ..valid
            },
            Access {
                classes: Some(&set(&["system", "audit"])),
                ..valid
            },
            Access {
                permissions: &set(&["users.read"]),
                ..valid
            },
            Access {
                permissions: &set(&["users.create.extra"]),
                ..valid
            },
            Access {
                permissions: &set(&["users.create", "users.impersonate"]),
                ..valid
            },
            Access {
                permissions: &set(&["users.create", "mail.security"]),
                ..valid
            },
            Access {
                permissions: &set(&["users.create", "users.create.extra"]),
                ..valid
            },
        ] {
            assert_eq!(check(bad), Err(Forbidden));
        }
        for access in [
            Access { roles: 2, ..valid },
            Access {
                admin_scope: None,
                ..valid
            },
        ] {
            assert_eq!(access.require_direct_user(b, |_| false), Err(Forbidden));
            assert_eq!(
                access.require_direct_user(b, |keys| keys == ["users.create"]),
                Ok(())
            );
        }
    }
}
