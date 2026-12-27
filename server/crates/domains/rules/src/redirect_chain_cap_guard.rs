//! In-memory preflight for one tenant delivery, shared by inbox and transport
//! rules. Use one guard from ingress through all branches and retries. Never
//! reconstruct missing history from headers or restart a chain on denial.
//! Supply authorized rules, resolved primary envelope addresses after expansion,
//! and current server evidence. No rule can supply its own forwarding exception.
//! This guard does not enqueue mail or replace delivery authorization.
#![forbid(unsafe_code)]

use crate::authority::PIPELINE;
pub use crate::mailflow_loop_depth_guard::Scope;
pub use crate::rule_action_throttle::{
    Trigger, MAX_DELIVERIES_PER_TRIGGER as MAX_TARGETS, MAX_HOPS,
};
use crate::sender_domain_guard::{DomainRule, Policy as DomainPolicy, MAX_DOMAINS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{HashMap, HashSet};

/// Across all branches, excluding the original recipient.
pub const MAX_REDIRECTS: usize = crate::recipient_expand_cap::MAX_LIMITS.max_recipients;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Forbidden,
    InvalidScope,
    InvalidPolicy,
    InvalidAddress,
    UnknownSource,
    UnknownClassification,
    Protected,
    ExternalDenied,
    RuleLoop,
    AddressLoop,
    DuplicateTarget,
    HopLimit,
    TargetLimit,
    Capacity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Classification {
    Unknown,
    Normal,
    Confidential,
    LegalHold,
}

/// Only exact DNS names. An empty allowlist disables external redirects.
#[derive(Clone, Copy)]
pub struct Settings<'a> {
    pub tenant_id: i64,
    pub allowed_external_domains: &'a [&'a str],
    pub max_hops: usize,
    pub max_targets_per_rule: usize,
}

/// Only a direct tenant administrator can construct a policy. Transport and
/// inbox rules consume the same immutable snapshot, including admin rules.
pub struct Policy<'a>(Settings<'a>);

fn require_direct_user(
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    guest: bool,
    impersonator: Option<ActorId>,
    grant: Option<&str>,
) -> Result<(), Denial> {
    if user.1 .0 == 0 || user != admin || guest || impersonator.is_some() || grant.is_some() {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

impl<'a> Policy<'a> {
    /// Both principals must come from the same live, SoD-checked admission.
    pub fn new(
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        settings: Settings<'a>,
    ) -> Result<Self, Denial> {
        require_direct_user(
            (user.user(), user.generation()),
            (admin.actor(), admin.generation()),
            user.is_guest(),
            user.impersonator(),
            user.agent_grant_id(),
        )?;
        Self::validate(
            user.domain_id(),
            |required| admin.require_global_permission(required).is_ok(),
            settings,
        )
    }

    fn validate(
        tenant: Option<i64>,
        has_global: impl FnOnce(&[&str]) -> bool,
        settings: Settings<'a>,
    ) -> Result<Self, Denial> {
        if settings.tenant_id <= 0 || tenant != Some(settings.tenant_id) || !has_global(&PIPELINE) {
            return Err(Denial::Forbidden);
        }
        if !(1..=MAX_HOPS).contains(&settings.max_hops)
            || !(1..=MAX_TARGETS).contains(&settings.max_targets_per_rule)
        {
            return Err(Denial::InvalidPolicy);
        }
        validate_domains(settings.tenant_id, settings.allowed_external_domains)?;
        Ok(Self(settings))
    }
}

fn validate_domains(tenant: i64, domains: &[&str]) -> Result<(), Denial> {
    if domains.len() > MAX_DOMAINS {
        return Err(Denial::InvalidPolicy);
    }
    for (index, &name) in domains.iter().enumerate() {
        // The shared DNS validator excludes numeric hosts and runs the same
        // special-host parser as url::Host::parse through authz.
        DomainPolicy::new(tenant, &[DomainRule::Exact(name)], &[], &[])
            .map_err(|_| Denial::InvalidPolicy)?;
        if domains
            .iter()
            .take(index)
            .any(|d| d.eq_ignore_ascii_case(name))
        {
            return Err(Denial::InvalidPolicy);
        }
    }
    Ok(())
}

fn listed(names: &[&str], domain: &str) -> bool {
    names.iter().any(|name| domain.eq_ignore_ascii_case(name))
}

// Match forward_target_guard's ASCII dot-atom subset. A domain can only be
// admitted by exact match against one of the validated DNS inventories.
fn mailbox_domain(address: &str) -> Result<&str, Denial> {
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
        || domain.is_empty()
        || !domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return Err(Denial::InvalidAddress);
    }
    Ok(domain)
}

fn canonical(address: &str) -> Result<(String, &str), Denial> {
    let domain = mailbox_domain(address)?;
    let mut key = String::new();
    key.try_reserve_exact(address.len())
        .map_err(|_| Denial::Capacity)?;
    key.push_str(address);
    key.make_ascii_lowercase();
    Ok((key, domain))
}

/// One complete rule invocation. The source must already be on this delivery
/// tree. The guard derives depth itself, with the ingress recipient at zero.
pub struct Redirect<'a> {
    pub trigger: Trigger,
    pub source: &'a str,
    pub targets: &'a [&'a str],
}

/// Keep verified tenant ownership independent of changes to forwarding policy.
/// No Debug implementation for message, policy or address-bearing state.
pub struct Guard<'a> {
    scope: Scope,
    internal: &'a [&'a str],
    internal_only: bool,
    depths: HashMap<String, usize>,
    rules: HashSet<i64>,
}

impl<'a> Guard<'a> {
    /// Use the receiving tenant's verified directory, never a rule's domains.
    pub fn new(
        scope: Scope,
        directory_tenant: i64,
        internal: &'a [&'a str],
        original: &str,
    ) -> Result<Self, Denial> {
        if scope.tenant_id <= 0
            || scope.tenant_id != directory_tenant
            || scope.message_id == [0; 16]
        {
            return Err(Denial::InvalidScope);
        }
        validate_domains(directory_tenant, internal)?;
        let (key, domain) = canonical(original)?;
        if !listed(internal, domain) {
            return Err(Denial::InvalidScope);
        }
        let mut depths = HashMap::new();
        depths.try_reserve(1).map_err(|_| Denial::Capacity)?;
        depths.insert(key, 0);
        Ok(Self {
            scope,
            internal,
            internal_only: false,
            depths,
            rules: HashSet::new(),
        })
    }

    /// Record protection even when policy is unavailable or the rule fails.
    /// Later ordinary evidence cannot clear protection on any branch.
    pub fn observe(&mut self, scope: Scope, classification: Classification) -> Result<(), Denial> {
        if scope != self.scope {
            return Err(Denial::InvalidScope);
        }
        self.internal_only |= matches!(
            classification,
            Classification::Confidential | Classification::LegalHold
        );
        Ok(())
    }

    /// Preflight before any delivery. Pass None if current policy is unavailable.
    /// Success returns the new depth. A rejected batch records only protection.
    pub fn admit(
        &mut self,
        scope: Scope,
        classification: Classification,
        policy: Option<&Policy<'_>>,
        redirect: Redirect<'_>,
    ) -> Result<usize, Denial> {
        self.observe(scope, classification)?;
        let Redirect {
            trigger,
            source,
            targets,
        } = redirect;
        if trigger.tenant_id != scope.tenant_id || trigger.rule_id <= 0 {
            return Err(Denial::InvalidScope);
        }
        if targets.is_empty() || targets.len() > MAX_TARGETS {
            return Err(Denial::TargetLimit);
        }
        if self.internal_only {
            for &address in targets {
                if !listed(self.internal, mailbox_domain(address)?) {
                    return Err(Denial::Protected);
                }
            }
        }
        if classification == Classification::Unknown {
            return Err(Denial::UnknownClassification);
        }
        let settings = policy.ok_or(Denial::InvalidPolicy)?.0;
        if settings.tenant_id != scope.tenant_id {
            return Err(Denial::InvalidScope);
        }
        if targets.len() > settings.max_targets_per_rule
            || self
                .depths
                .len()
                .checked_add(targets.len())
                .is_none_or(|n| n > MAX_REDIRECTS + 1)
        {
            return Err(Denial::TargetLimit);
        }
        if settings
            .allowed_external_domains
            .iter()
            .any(|name| listed(self.internal, name))
        {
            return Err(Denial::InvalidPolicy);
        }
        if self.rules.contains(&trigger.rule_id) {
            return Err(Denial::RuleLoop);
        }
        let (source, _) = canonical(source)?;
        let depth = self
            .depths
            .get(&source)
            .ok_or(Denial::UnknownSource)?
            .checked_add(1)
            .filter(|&n| n <= settings.max_hops)
            .ok_or(Denial::HopLimit)?;

        let mut batch = HashSet::new();
        batch
            .try_reserve(targets.len())
            .map_err(|_| Denial::Capacity)?;
        for &address in targets {
            let (key, domain) = canonical(address)?;
            if !listed(self.internal, domain) && !listed(settings.allowed_external_domains, domain)
            {
                return Err(Denial::ExternalDenied);
            }
            if self.depths.contains_key(&key) {
                return Err(Denial::AddressLoop);
            }
            if !batch.insert(key) {
                return Err(Denial::DuplicateTarget);
            }
        }

        // Every recorded rule adds at least one distinct bounded destination.
        self.depths
            .try_reserve(batch.len())
            .map_err(|_| Denial::Capacity)?;
        self.rules.try_reserve(1).map_err(|_| Denial::Capacity)?;
        for key in batch {
            self.depths.insert(key, depth);
        }
        self.rules.insert(trigger.rule_id);
        Ok(depth)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Classification::*;
    use Denial::*;

    const SCOPE: Scope = Scope {
        tenant_id: 7,
        message_id: [1; 16],
    };
    const ROOT: &str = "Owner@Home.test";
    const LOCAL: &str = "other@HOME.test";
    const OUT: &str = "archive@Partner.test";
    const SETTINGS: Settings<'static> = Settings {
        tenant_id: 7,
        allowed_external_domains: &["PARTNER.test"],
        max_hops: 2,
        max_targets_per_rule: 2,
    };

    fn policy(settings: Settings<'_>) -> Result<Policy<'_>, Denial> {
        Policy::validate(Some(7), |required| required == ["mail.pipeline"], settings)
    }

    fn guard() -> Result<Guard<'static>, Denial> {
        Guard::new(SCOPE, 7, &["HOME.test"], ROOT)
    }

    fn rule<'a>(rule_id: i64, source: &'a str, targets: &'a [&'a str]) -> Redirect<'a> {
        Redirect {
            trigger: Trigger {
                tenant_id: 7,
                rule_id,
            },
            source,
            targets,
        }
    }

    #[test]
    fn only_a_direct_matching_global_pipeline_writer_can_set_policy() {
        let actor = ActorId::new(1).unwrap();
        let user = (actor, Generation(3));
        assert_eq!(require_direct_user(user, user, false, None, None), Ok(()));
        for admin in [
            (ActorId::new(2).unwrap(), Generation(3)),
            (actor, Generation(4)),
        ] {
            assert_eq!(
                require_direct_user(user, admin, false, None, None),
                Err(Forbidden)
            );
        }
        for (guest, impersonator, grant) in [
            (true, None, None),
            (false, Some(actor), None),
            (false, None, Some("")),
        ] {
            assert_eq!(
                require_direct_user(user, user, guest, impersonator, grant),
                Err(Forbidden)
            );
        }
        for tenant in [None, Some(0), Some(8)] {
            assert_eq!(
                Policy::validate(tenant, |_| true, SETTINGS).err(),
                Some(Forbidden)
            );
        }
        for grant in ["*", "mail.security", "domains.read", "mail.pipeline.read"] {
            assert_eq!(
                Policy::validate(Some(7), |required| required.contains(&grant), SETTINGS).err(),
                Some(Forbidden)
            );
        }
    }

    #[test]
    fn policy_limits_and_all_dns_rows_are_validated_without_clamping() -> Result<(), Denial> {
        for bad in [0, MAX_HOPS + 1, usize::MAX] {
            assert_eq!(
                policy(Settings {
                    max_hops: bad,
                    ..SETTINGS
                })
                .err(),
                Some(InvalidPolicy)
            );
        }
        for bad in [0, MAX_TARGETS + 1, usize::MAX] {
            assert_eq!(
                policy(Settings {
                    max_targets_per_rule: bad,
                    ..SETTINGS
                })
                .err(),
                Some(InvalidPolicy)
            );
        }
        let excess = ["unused.test"; MAX_DOMAINS + 1];
        for names in [
            &excess[..],
            &["a.test", "A.TEST"],
            &["*.test"],
            &["127.1"],
            &["a.0XFF"],
            &["a.test", "xn--a.test"],
            &["a.test."],
            &["a..test"],
            &["a.test:25"],
        ] {
            assert_eq!(
                policy(Settings {
                    allowed_external_domains: names,
                    ..SETTINGS
                })
                .err(),
                Some(InvalidPolicy)
            );
            assert_eq!(Guard::new(SCOPE, 7, names, ROOT).err(), Some(InvalidPolicy));
        }
        let overlapping = policy(Settings {
            allowed_external_domains: &["home.test"],
            ..SETTINGS
        })?;
        assert_eq!(
            guard()?.admit(SCOPE, Normal, Some(&overlapping), rule(1, ROOT, &[LOCAL])),
            Err(InvalidPolicy)
        );
        Ok(())
    }

    #[test]
    fn external_permission_is_exact_and_batches_are_atomic() -> Result<(), Denial> {
        let mut g = guard()?;
        let p = policy(SETTINGS)?;
        let closed = policy(Settings {
            allowed_external_domains: &[],
            ..SETTINGS
        })?;
        assert_eq!(
            g.admit(SCOPE, Normal, Some(&closed), rule(1, ROOT, &[OUT])),
            Err(ExternalDenied)
        );
        for target in [
            "a@sub.home.test",
            "a@notpartner.test",
            "a@sub.partner.test",
            "a@partner.test.evil",
        ] {
            assert_eq!(
                g.admit(SCOPE, Normal, Some(&p), rule(1, ROOT, &[LOCAL, target])),
                Err(ExternalDenied)
            );
        }
        assert_eq!(
            g.admit(SCOPE, Normal, Some(&p), rule(1, LOCAL, &[OUT])),
            Err(UnknownSource)
        );
        assert_eq!(
            g.admit(SCOPE, Normal, Some(&p), rule(1, ROOT, &[LOCAL, OUT])),
            Ok(1)
        );
        assert_eq!(
            g.admit(SCOPE, Normal, Some(&p), rule(1, ROOT, &["new@home.test"])),
            Err(RuleLoop)
        );
        Ok(())
    }

    #[test]
    fn hard_target_caps_are_inclusive_and_shared_by_branches() -> Result<(), Denial> {
        let mut g = guard()?;
        let p = policy(Settings {
            max_hops: MAX_HOPS,
            max_targets_per_rule: MAX_TARGETS,
            ..SETTINGS
        })?;
        let addresses: Vec<_> = (0..MAX_REDIRECTS)
            .map(|n| format!("box{n}@home.test"))
            .collect();
        let mut id = 1;
        for chunk in addresses.chunks(MAX_TARGETS) {
            let targets: Vec<_> = chunk.iter().map(String::as_str).collect();
            assert_eq!(
                g.admit(SCOPE, Normal, Some(&p), rule(id, ROOT, &targets)),
                Ok(1)
            );
            id += 1;
        }
        assert_eq!(
            g.admit(SCOPE, Normal, Some(&p), rule(id, ROOT, &[LOCAL])),
            Err(TargetLimit)
        );
        Ok(())
    }

    #[test]
    fn canonical_loops_and_duplicates_do_not_consume_depth_or_rule_slots() -> Result<(), Denial> {
        let mut g = guard()?;
        let p = policy(SETTINGS)?;
        for targets in [&[][..], &[LOCAL, OUT, OUT]] {
            assert_eq!(
                g.admit(SCOPE, Normal, Some(&p), rule(1, ROOT, targets)),
                Err(TargetLimit)
            );
        }
        assert_eq!(
            g.admit(SCOPE, Normal, Some(&p), rule(1, ROOT, &["OWNER@HOME.TEST"])),
            Err(AddressLoop)
        );
        assert_eq!(
            g.admit(
                SCOPE,
                Normal,
                Some(&p),
                rule(1, ROOT, &[LOCAL, "OTHER@home.test"])
            ),
            Err(DuplicateTarget)
        );
        assert_eq!(
            g.admit(
                SCOPE,
                Normal,
                Some(&p),
                rule(1, ROOT, &[LOCAL, "b@home.test"])
            ),
            Ok(1)
        );
        assert_eq!(
            g.admit(
                SCOPE,
                Normal,
                Some(&p),
                rule(2, LOCAL, &["owner@home.TEST"])
            ),
            Err(AddressLoop)
        );
        assert_eq!(
            g.admit(SCOPE, Normal, Some(&p), rule(2, "OTHER@home.test", &[OUT])),
            Ok(2)
        );
        assert_eq!(
            g.admit(SCOPE, Normal, Some(&p), rule(3, OUT, &["last@home.test"])),
            Err(HopLimit)
        );
        assert_eq!(
            g.admit(
                SCOPE,
                Normal,
                Some(&p),
                rule(3, "b@home.test", &["last@home.test"])
            ),
            Ok(2)
        );
        Ok(())
    }

    #[test]
    fn terminal_protection_precedes_policy_and_survives_failure_and_downgrade() -> Result<(), Denial>
    {
        let open = policy(SETTINGS)?;
        let closed = policy(Settings {
            allowed_external_domains: &[],
            ..SETTINGS
        })?;
        for evidence in [Confidential, LegalHold] {
            let mut g = guard()?;
            assert_eq!(
                g.admit(SCOPE, evidence, None, rule(1, ROOT, &[])),
                Err(TargetLimit)
            );
            for p in [None, Some(&closed), Some(&open)] {
                assert_eq!(
                    g.admit(SCOPE, Normal, p, rule(1, ROOT, &[LOCAL, OUT])),
                    Err(Protected)
                );
            }
            assert_eq!(
                g.admit(SCOPE, Normal, Some(&open), rule(1, ROOT, &[LOCAL])),
                Ok(1)
            );
            assert_eq!(
                g.admit(SCOPE, Unknown, None, rule(2, LOCAL, &[OUT])),
                Err(Protected)
            );
            assert_eq!(
                g.admit(SCOPE, Normal, Some(&open), rule(2, LOCAL, &[OUT])),
                Err(Protected)
            );
            let mut fresh = guard()?;
            assert_eq!(
                fresh.admit(SCOPE, evidence, Some(&open), rule(1, ROOT, &[OUT])),
                Err(Protected)
            );
        }
        Ok(())
    }

    #[test]
    fn foreign_evidence_cannot_charge_or_fence_this_message() -> Result<(), Denial> {
        let mut g = guard()?;
        let p = policy(SETTINGS)?;
        assert_eq!(
            Guard::new(SCOPE, 8, &["home.test"], ROOT).err(),
            Some(InvalidScope)
        );
        assert_eq!(
            Guard::new(
                Scope {
                    message_id: [0; 16],
                    ..SCOPE
                },
                7,
                &["home.test"],
                ROOT
            )
            .err(),
            Some(InvalidScope)
        );
        for other in [
            Scope {
                tenant_id: 8,
                ..SCOPE
            },
            Scope {
                message_id: [2; 16],
                ..SCOPE
            },
        ] {
            assert_eq!(
                g.admit(other, LegalHold, Some(&p), rule(1, ROOT, &[OUT])),
                Err(InvalidScope)
            );
        }
        let foreign = Policy::validate(
            Some(8),
            |_| true,
            Settings {
                tenant_id: 8,
                ..SETTINGS
            },
        )?;
        assert_eq!(
            g.admit(SCOPE, Normal, Some(&foreign), rule(1, ROOT, &[OUT])),
            Err(InvalidScope)
        );
        let targets = [OUT];
        let mut other = rule(1, ROOT, &targets);
        other.trigger.tenant_id = 8;
        assert_eq!(g.admit(SCOPE, Normal, Some(&p), other), Err(InvalidScope));
        assert_eq!(
            g.admit(SCOPE, Unknown, Some(&p), rule(1, ROOT, &[OUT])),
            Err(UnknownClassification)
        );
        assert_eq!(
            g.admit(SCOPE, Normal, None, rule(1, ROOT, &[OUT])),
            Err(InvalidPolicy)
        );
        assert_eq!(
            g.admit(SCOPE, Normal, Some(&p), rule(1, ROOT, &[OUT])),
            Ok(1)
        );
        Ok(())
    }

    #[test]
    fn unsafe_mailboxes_are_rejected_without_echoing_inputs() -> Result<(), Denial> {
        let mut g = guard()?;
        let p = policy(SETTINGS)?;
        for addr in [
            "a@@home.test",
            "a..b@home.test",
            "a@home.test ",
            "x <x@home.test>",
            "x@home.test,y@home.test",
            "a\r\n@home.test",
            "a\t@home.test",
            "a\u{85}@home.test",
            "a\u{202e}@home.test",
            "a\u{034f}@home.test",
            "a\u{115f}@home.test",
            "a\u{1160}@home.test",
            "a\u{3164}@home.test",
            "a\u{ffa0}@home.test",
            "a\u{fe00}@home.test",
            "a\u{fe0f}@home.test",
            "a\u{e0100}@home.test",
            "a@home\u{e0fff}.test",
        ] {
            let result = g.admit(SCOPE, Normal, Some(&p), rule(1, ROOT, &[addr]));
            assert_eq!(format!("{result:?}"), "Err(InvalidAddress)");
        }
        Ok(())
    }
}
