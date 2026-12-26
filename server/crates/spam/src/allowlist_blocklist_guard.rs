//! Construct one guard per verified tenant with
//! `setjoin_spam::spam_allowlist_blocklist_guard!(tenant_id, policy)` in the host
//! that owns the URL parser. Install complete lists, including an
//! explicit empty tenant list when applicable. A missing personal list is empty.
//! Supply live authorization facts, verified sender and enforced scanner floors
//! from trusted services. Never expose membership as a public lookup.
//! Stop delivery on error, including a failed policy refresh.
#![forbid(unsafe_code)]

use crate::header_score_cap_guard::{Floor, SecurityFloors};

pub const MAX_ENTRIES_PER_TENANT: usize = 4096;
pub const MAX_ENTRIES_PER_USER: usize = 1024;
pub const MAX_WILDCARDS_PER_TENANT: usize = 100;

#[derive(Clone, Copy)]
pub struct Policy {
    /// Aggregate across both actions, the tenant list and all personal lists.
    pub max_entries: usize,
    pub max_per_user: usize,
    /// Zero disables wildcard entries.
    pub max_wildcards: usize,
}

#[derive(Clone, Copy)]
pub struct Actor<'a> {
    pub tenant_id: i64,
    pub user_id: i64,
    pub generation: u64,
    pub active: bool,
    pub guest: bool,
    pub impersonated: bool,
    pub agent: bool,
    /// Exclusive expiration of this authorization, in Unix seconds.
    pub valid_until: i64,
    pub admin: Option<AdminGrant<'a>>,
}

/// Live permission evidence bound to the same authenticated session.
#[derive(Clone, Copy)]
pub struct AdminGrant<'a> {
    pub actor_id: i64,
    pub tenant_id: i64,
    pub generation: u64,
    pub permission: &'a str,
    /// Result of `admin.global_any(&["security.write"])` for this permission.
    /// An unrelated global role cannot extend an OU-only grant.
    pub global_any: bool,
    pub sod_enforced: bool,
    pub active_class: Option<&'a str>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Scope {
    Tenant,
    User(i64),
}

impl Actor<'_> {
    fn require_direct_user(self, tenant_id: i64, now: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant_id
            || self.user_id <= 0
            || self.generation == 0
            || !self.active
            || self.guest
            || self.impersonated
            || self.agent
            || now < 0
            || now >= self.valid_until
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize_write(self, scope: Scope) -> Result<(), Denial> {
        match scope {
            Scope::User(owner) if owner == self.user_id => Ok(()),
            Scope::Tenant
                if self.admin.is_some_and(|grant| {
                    grant.actor_id == self.user_id
                        && grant.tenant_id == self.tenant_id
                        && grant.generation == self.generation
                        && grant.permission == "security.write"
                        && grant.global_any
                        && (!grant.sod_enforced || grant.active_class == Some("security"))
                }) =>
            {
                Ok(())
            }
            _ => Err(Denial::Forbidden),
        }
    }
}

/// Bare mailbox, exact DNS name or `*.example.test` for descendants only.
#[derive(Clone, Copy)]
pub enum Entry<'a> {
    Allow(&'a str),
    Block(&'a str),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    MissingTenantList,
    InvalidEntry,
    InvalidSender,
    EntryLimit,
    WildcardLimit,
    Allocation,
}

#[must_use = "enforce blocks and security floors before ordinary spam scoring"]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Continue,
    /// Only bypass ordinary junk scoring, never quarantine or rejection.
    Allow,
    /// Explicit block. Refuse delivery.
    Block,
    Quarantine,
    Reject,
}

/// Construct in the mail-security host, which owns the url dependency.
/// Supply DNS names as ASCII, including IDNA A-labels.
#[macro_export]
macro_rules! spam_allowlist_blocklist_guard {
    ($tenant:expr, $policy:expr $(,)?) => {
        $crate::allowlist_blocklist_guard::AllowlistBlocklistGuard::new(
            $tenant,
            $policy,
            |name| {
                matches!(::url::Host::parse(name), Ok(::url::Host::Domain(host)) if host == name)
            },
        )
    };
}

struct Rule {
    scope: Scope,
    block: bool,
    pattern: String,
}

impl Rule {
    fn matches(&self, sender: &str, domain: &str) -> bool {
        match self.pattern.strip_prefix('*') {
            // Keep the dot so a sibling with a similar suffix cannot match.
            Some(suffix) => domain.ends_with(suffix),
            None => self.pattern == sender || self.pattern == domain,
        }
    }
}

pub struct AllowlistBlocklistGuard {
    tenant_id: i64,
    policy: Policy,
    is_domain: fn(&str) -> bool,
    tenant_loaded: bool,
    rules: Vec<Rule>,
}

impl AllowlistBlocklistGuard {
    /// Implementation hook for the constructor macro. The trusted parser
    /// must reject IPs, invalid A-labels and any further normalization.
    #[doc(hidden)]
    pub fn new(
        tenant_id: i64,
        policy: Policy,
        is_domain: fn(&str) -> bool,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::Forbidden);
        }
        if !(1..=MAX_ENTRIES_PER_TENANT).contains(&policy.max_entries)
            || !(1..=MAX_ENTRIES_PER_USER).contains(&policy.max_per_user)
            || policy.max_per_user > policy.max_entries
            || policy.max_wildcards > MAX_WILDCARDS_PER_TENANT
            || policy.max_wildcards > policy.max_entries
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            policy,
            is_domain,
            tenant_loaded: false,
            rules: Vec::new(),
        })
    }

    /// Atomically replace one scope. Count duplicates before matching and
    /// validate the entire replacement before removing any active block.
    pub fn replace(
        &mut self,
        actor: Actor<'_>,
        scope: Scope,
        entries: &[Entry<'_>],
        now: i64,
    ) -> Result<(), Denial> {
        actor.require_direct_user(self.tenant_id, now)?;
        actor.authorize_write(scope)?;
        if entries.len() > self.policy.max_entries
            || (matches!(scope, Scope::User(_)) && entries.len() > self.policy.max_per_user)
        {
            return Err(Denial::EntryLimit);
        }

        let retained = self.rules.iter().filter(|rule| rule.scope != scope);
        let total = retained
            .clone()
            .count()
            .checked_add(entries.len())
            .filter(|&n| n <= self.policy.max_entries)
            .ok_or(Denial::EntryLimit)?;
        let mut wildcards = retained
            .filter(|rule| rule.pattern.starts_with("*."))
            .count();
        let mut next = Vec::new();
        next.try_reserve(entries.len())
            .map_err(|_| Denial::Allocation)?;
        for &entry in entries {
            let (block, raw) = match entry {
                Entry::Allow(raw) => (false, raw),
                Entry::Block(raw) => (true, raw),
            };
            let pattern = self.canonical(raw, false)?;
            if pattern.starts_with("*.") {
                wildcards = wildcards
                    .checked_add(1)
                    .filter(|&n| n <= self.policy.max_wildcards)
                    .ok_or(Denial::WildcardLimit)?;
            }
            next.push(Rule {
                scope,
                block,
                pattern,
            });
        }

        if let Some(extra) = total.checked_sub(self.rules.len()) {
            self.rules
                .try_reserve(extra)
                .map_err(|_| Denial::Allocation)?;
        }
        self.rules.retain(|rule| rule.scope != scope);
        self.rules.append(&mut next);
        if scope == Scope::Tenant {
            self.tenant_loaded = true;
        }
        Ok(())
    }

    /// Apply the mandatory tenant policy and only the recipient's own rules.
    /// The recipient needs no administrative grant to be subject to a block.
    pub fn evaluate(
        &self,
        recipient: Actor<'_>,
        sender: &str,
        floors: SecurityFloors,
        now: i64,
    ) -> Result<Decision, Denial> {
        recipient.require_direct_user(self.tenant_id, now)?;
        if !self.tenant_loaded {
            return Err(Denial::MissingTenantList);
        }
        let sender = self.canonical(sender, true)?;
        let (_, domain) = sender.split_once('@').ok_or(Denial::InvalidSender)?;
        let floor = floors.malware.max(floors.dmarc).max(floors.dkim);
        let mut decision = match floor {
            Floor::Reject => return Ok(Decision::Reject),
            Floor::Quarantine => Decision::Quarantine,
            Floor::Clear => Decision::Continue,
        };
        for rule in &self.rules {
            if (rule.scope == Scope::Tenant || rule.scope == Scope::User(recipient.user_id))
                && rule.matches(&sender, domain)
            {
                if rule.block {
                    return Ok(Decision::Block);
                }
                if floor == Floor::Clear {
                    decision = Decision::Allow;
                }
            }
        }
        Ok(decision)
    }

    fn canonical(&self, raw: &str, sender: bool) -> Result<String, Denial> {
        let invalid = if sender {
            Denial::InvalidSender
        } else {
            Denial::InvalidEntry
        };
        if raw.len() > 254 || !raw.is_ascii() {
            return Err(invalid);
        }
        let mut value = String::new();
        value
            .try_reserve(raw.len())
            .map_err(|_| Denial::Allocation)?;
        value.push_str(raw);
        value.make_ascii_lowercase();
        let domain = match value.split_once('@') {
            Some((local, domain)) if valid_local(local) => domain,
            None if !sender && value.len() <= 253 => value.strip_prefix("*.").unwrap_or(&value),
            _ => return Err(invalid),
        };
        if !valid_labels(domain) || !(self.is_domain)(domain) {
            return Err(invalid);
        }
        Ok(value)
    }
}

// ASCII dot-atoms only. Reserve '*' exclusively for leading wildcard labels.
fn valid_local(local: &str) -> bool {
    local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'+-/=?^_`{|}~".contains(&b))
        })
}

fn valid_labels(domain: &str) -> bool {
    domain.len() <= 253
        && domain.contains('.')
        && domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use Entry::{Allow, Block};
    use Scope::{Tenant, User};

    const POLICY: Policy = Policy {
        max_entries: 5,
        max_per_user: 3,
        max_wildcards: 2,
    };
    const OWNER: Actor<'static> = Actor {
        tenant_id: 1,
        user_id: 7,
        generation: 2,
        active: true,
        guest: false,
        agent: false,
        impersonated: false,
        valid_until: 100,
        admin: None,
    };
    const GRANT: AdminGrant<'static> = AdminGrant {
        actor_id: 9,
        tenant_id: 1,
        generation: 2,
        permission: "security.write",
        global_any: true,
        sod_enforced: true,
        active_class: Some("security"),
    };
    const ADMIN: Actor<'static> = Actor {
        user_id: 9,
        admin: Some(GRANT),
        ..OWNER
    };
    const CLEAR: SecurityFloors = SecurityFloors {
        malware: Floor::Clear,
        dmarc: Floor::Clear,
        dkim: Floor::Clear,
    };
    const SENDER: &str = "Private+tag@Mail.Example.test";

    // Only admit test DNS fixtures. The production parser runs in the host.
    fn fixture_domain(name: &str) -> bool {
        name.ends_with(".test") && !name.contains("xn--")
    }

    fn guard(tenant: &[Entry<'_>]) -> Result<AllowlistBlocklistGuard, Denial> {
        let mut guard = AllowlistBlocklistGuard::new(1, POLICY, fixture_domain)?;
        guard.replace(ADMIN, Tenant, tenant, 0)?;
        Ok(guard)
    }

    #[test]
    fn authorization_precedes_parser_limits_and_state() -> Result<(), Denial> {
        let mut guard = AllowlistBlocklistGuard::new(1, POLICY, |_| panic!("unexpected parse"))?;
        assert_eq!(
            guard.evaluate(OWNER, SENDER, CLEAR, 0),
            Err(MissingTenantList)
        );
        for (actor, now) in [
            (
                Actor {
                    user_id: 0,
                    ..OWNER
                },
                0,
            ),
            (
                Actor {
                    tenant_id: 2,
                    ..OWNER
                },
                0,
            ),
            (
                Actor {
                    generation: 0,
                    ..OWNER
                },
                0,
            ),
            (
                Actor {
                    active: false,
                    ..OWNER
                },
                0,
            ),
            (
                Actor {
                    guest: true,
                    ..OWNER
                },
                0,
            ),
            (
                Actor {
                    agent: true,
                    ..OWNER
                },
                0,
            ),
            (
                Actor {
                    impersonated: true,
                    ..OWNER
                },
                0,
            ),
            (OWNER, -1),
            (OWNER, OWNER.valid_until),
            (OWNER, i64::MAX),
        ] {
            assert_eq!(guard.evaluate(actor, SENDER, CLEAR, now), Err(Forbidden));
            assert_eq!(
                guard.replace(actor, User(actor.user_id), &[Allow(SENDER)], now),
                Err(Forbidden)
            );
        }
        for (actor, scope) in [(OWNER, Tenant), (OWNER, User(8)), (ADMIN, User(7))] {
            assert_eq!(
                guard.replace(actor, scope, &[Block("*"); 6], 0),
                Err(Forbidden)
            );
        }
        assert!(guard.rules.is_empty() && !guard.tenant_loaded);
        Ok(())
    }

    #[test]
    fn tenant_changes_require_the_same_live_unconfined_security_grant() -> Result<(), Denial> {
        let mut guard = guard(&[Block(SENDER)])?;
        for grant in [
            AdminGrant {
                actor_id: 7,
                ..GRANT
            },
            AdminGrant {
                tenant_id: 2,
                ..GRANT
            },
            AdminGrant {
                generation: 0,
                ..GRANT
            },
            AdminGrant {
                generation: 3,
                ..GRANT
            },
            AdminGrant {
                permission: "security.read",
                ..GRANT
            },
            AdminGrant {
                permission: "security.write.extra",
                ..GRANT
            },
            AdminGrant {
                permission: "mail.security",
                ..GRANT
            },
            AdminGrant {
                global_any: false,
                ..GRANT
            },
            AdminGrant {
                active_class: Some("system"),
                ..GRANT
            },
            AdminGrant {
                active_class: Some("security.extra"),
                ..GRANT
            },
            AdminGrant {
                active_class: None,
                ..GRANT
            },
        ] {
            let actor = Actor {
                admin: Some(grant),
                ..ADMIN
            };
            assert_eq!(guard.replace(actor, Tenant, &[], 0), Err(Forbidden));
        }
        assert_eq!(
            guard.replace(
                Actor {
                    guest: true,
                    ..ADMIN
                },
                Tenant,
                &[],
                0
            ),
            Err(Forbidden)
        );
        assert_eq!(guard.evaluate(OWNER, SENDER, CLEAR, 0)?, Decision::Block);
        Ok(())
    }

    #[test]
    fn block_beats_allow_in_either_scope_and_order() -> Result<(), Denial> {
        for (tenant, personal) in [
            (Block("*.example.test"), Allow(SENDER)),
            (Allow(SENDER), Block("mail.example.test")),
        ] {
            let mut guard = guard(&[tenant])?;
            guard.replace(OWNER, User(7), &[personal], 0)?;
            assert_eq!(guard.evaluate(OWNER, SENDER, CLEAR, 0)?, Decision::Block);
        }
        for entries in [
            [Allow(SENDER), Block(SENDER)],
            [Block(SENDER), Allow(SENDER)],
        ] {
            let guard = guard(&entries)?;
            assert_eq!(guard.evaluate(OWNER, SENDER, CLEAR, 0)?, Decision::Block);
        }
        Ok(())
    }

    #[test]
    fn personal_mailboxes_fold_ascii_but_remain_exact_and_private() -> Result<(), Denial> {
        let mut guard = guard(&[])?;
        guard.replace(OWNER, User(7), &[Allow(SENDER)], 0)?;
        let result = guard.evaluate(OWNER, "PRIVATE+TAG@mail.example.TEST", CLEAR, 99);
        assert_eq!(result, Ok(Decision::Allow));
        assert_eq!(format!("{result:?}"), "Ok(Allow)");
        assert_eq!(guard.evaluate(ADMIN, SENDER, CLEAR, 0)?, Decision::Continue);
        assert_eq!(
            guard.evaluate(OWNER, "private@mail.example.test", CLEAR, 0)?,
            Decision::Continue
        );
        guard.replace(OWNER, User(7), &[], 0)?;
        assert_eq!(guard.evaluate(OWNER, SENDER, CLEAR, 0)?, Decision::Continue);
        Ok(())
    }

    #[test]
    fn wildcard_requires_a_complete_extra_label_and_exact_domains_do_not_expand(
    ) -> Result<(), Denial> {
        let guard = guard(&[Allow("*.Example.TEST"), Block("other.test")])?;
        for (sender, expected) in [
            ("a@example.test", Decision::Continue),
            ("a@notexample.test", Decision::Continue),
            ("a@example.test.other.test", Decision::Continue),
            ("a@other.test", Decision::Block),
            ("a@mail.other.test", Decision::Continue),
            (SENDER, Decision::Allow),
            ("a@sub.mail.example.test", Decision::Allow),
        ] {
            assert_eq!(guard.evaluate(OWNER, sender, CLEAR, 0)?, expected);
        }
        Ok(())
    }

    #[test]
    fn neither_allowlist_lowers_security_floors() -> Result<(), Denial> {
        let mut guard = guard(&[Allow(SENDER)])?;
        guard.replace(OWNER, User(7), &[Allow("*.example.test")], 0)?;
        for (floor, decision) in [
            (Floor::Reject, Decision::Reject),
            (Floor::Quarantine, Decision::Quarantine),
        ] {
            for floors in [
                SecurityFloors {
                    malware: floor,
                    ..CLEAR
                },
                SecurityFloors {
                    dmarc: floor,
                    ..CLEAR
                },
                SecurityFloors {
                    dkim: floor,
                    ..CLEAR
                },
            ] {
                assert_eq!(guard.evaluate(OWNER, SENDER, floors, 0)?, decision);
            }
        }
        guard.replace(ADMIN, Tenant, &[Block(SENDER)], 0)?;
        let floors = SecurityFloors {
            malware: Floor::Quarantine,
            dmarc: Floor::Reject,
            ..CLEAR
        };
        assert_eq!(guard.evaluate(OWNER, SENDER, floors, 0)?, Decision::Reject);
        Ok(())
    }

    #[test]
    fn policy_limits_are_not_clamped() {
        assert!(matches!(
            AllowlistBlocklistGuard::new(0, POLICY, fixture_domain),
            Err(Forbidden)
        ));
        for policy in [
            Policy {
                max_entries: 0,
                ..POLICY
            },
            Policy {
                max_entries: MAX_ENTRIES_PER_TENANT + 1,
                ..POLICY
            },
            Policy {
                max_per_user: 0,
                ..POLICY
            },
            Policy {
                max_per_user: 6,
                ..POLICY
            },
            Policy {
                max_entries: MAX_ENTRIES_PER_TENANT,
                max_per_user: MAX_ENTRIES_PER_USER + 1,
                ..POLICY
            },
            Policy {
                max_wildcards: 6,
                ..POLICY
            },
            Policy {
                max_entries: MAX_ENTRIES_PER_TENANT,
                max_wildcards: MAX_WILDCARDS_PER_TENANT + 1,
                ..POLICY
            },
        ] {
            assert!(matches!(
                AllowlistBlocklistGuard::new(1, policy, fixture_domain),
                Err(InvalidPolicy)
            ));
        }
    }

    #[test]
    fn quotas_count_duplicates_across_actions_and_owners_and_release_on_replace(
    ) -> Result<(), Denial> {
        let wildcard = Allow("*.example.test");
        let mut guard = guard(&[Block(SENDER), wildcard])?;
        assert_eq!(
            guard.replace(OWNER, User(7), &[Allow(SENDER); 4], 0),
            Err(EntryLimit)
        );
        assert_eq!(
            guard.replace(OWNER, User(7), &[wildcard; 2], 0),
            Err(WildcardLimit)
        );
        let full = [wildcard, Block(SENDER), Block(SENDER)];
        guard.replace(OWNER, User(7), &full, 0)?;
        guard.replace(OWNER, User(7), &full, 0)?;
        assert_eq!(
            guard.replace(ADMIN, User(9), &[Allow(SENDER)], 0),
            Err(EntryLimit)
        );
        assert_eq!(
            guard.replace(ADMIN, Tenant, &[Allow(SENDER); 3], 0),
            Err(EntryLimit)
        );
        assert_eq!(guard.evaluate(ADMIN, SENDER, CLEAR, 0)?, Decision::Block);
        guard.replace(OWNER, User(7), &[], 0)?;
        guard.replace(ADMIN, User(9), &[wildcard], 0)?;
        let mut strict = AllowlistBlocklistGuard::new(
            2,
            Policy {
                max_wildcards: 0,
                ..POLICY
            },
            fixture_domain,
        )?;
        let other = Actor {
            tenant_id: 2,
            ..OWNER
        };
        assert_eq!(
            strict.replace(other, User(7), &[wildcard], 0),
            Err(WildcardLimit)
        );
        strict.replace(other, User(7), &[Allow(SENDER); 3], 0)?;
        Ok(())
    }

    #[test]
    fn mailbox_and_dns_limits_include_separators() -> Result<(), Denial> {
        let label = "a".repeat(63);
        let domain = format!("{label}.{label}.{}.test", "b".repeat(56));
        let sender = format!("{}@{domain}", "x".repeat(64));
        let longest = format!("{label}.{domain}");
        assert_eq!(sender.len(), 254);
        assert_eq!(longest.len(), 253);
        let mut guard = guard(&[Allow(&sender), Block(&longest)])?;
        assert_eq!(guard.evaluate(OWNER, &sender, CLEAR, 0)?, Decision::Allow);
        assert_eq!(
            guard.evaluate(OWNER, &sender.replace(".test", "x.test"), CLEAR, 0),
            Err(InvalidSender)
        );
        for raw in [longest.replace(".test", "x.test"), format!("*.{longest}")] {
            assert_eq!(
                guard.replace(ADMIN, Tenant, &[Allow(&raw)], 0),
                Err(InvalidEntry)
            );
        }
        Ok(())
    }

    #[test]
    fn malformed_tail_preserves_block_and_errors_omit_content() -> Result<(), Denial> {
        let mut guard = guard(&[Block(SENDER)])?;
        for raw in [
            "",
            "*",
            "*.test",
            "*.*.example.test",
            "*example.test",
            "example.*.test",
            "*@example.test",
            "x*@example.test",
            "a@*.example.test",
            "localhost",
            ".example.test",
            "example.test.",
            "a..test",
            "-a.test",
            "a-.test",
            "xn--a.test",
            "a_b.test",
            "a%2eb.test",
            "127.0.0.1",
            "0x7f.1",
            "[::1]",
            "x.test:443",
            "https://x.test",
            "x.test/path",
            "x.test ",
            "@x.test",
            "x@@x.test",
            ".x@x.test",
            "x.@x.test",
            "x..y@x.test",
            "x\t@x.test",
            "x\r\n@x.test",
            "x\u{85}@x.test",
            "x\u{202e}@x.test",
            "x\u{115f}.test",
            "x\u{1160}.test",
            "x\u{3164}.test",
            "x\u{ffa0}.test",
            "x\u{fe00}.test",
            "x\u{fe0f}.test",
            "x\u{e0100}.test",
            "x\u{e0fff}.test",
            &format!("{}@x.test", "a".repeat(65)),
            &format!("{}.test", "a".repeat(64)),
            &"x".repeat(255),
        ] {
            let result = guard.replace(ADMIN, Tenant, &[Allow(SENDER), Block(raw)], 0);
            assert_eq!(result, Err(InvalidEntry));
            assert_eq!(format!("{result:?}"), "Err(InvalidEntry)");
            let result = guard.evaluate(OWNER, raw, CLEAR, 0);
            assert_eq!(result, Err(InvalidSender));
            assert_eq!(format!("{result:?}"), "Err(InvalidSender)");
        }
        assert_eq!(guard.evaluate(OWNER, SENDER, CLEAR, 0)?, Decision::Block);
        Ok(())
    }
}
