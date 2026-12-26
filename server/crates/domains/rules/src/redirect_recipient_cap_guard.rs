//! Preflight the complete expanded redirect batch for one inbox or transport
//! delivery. Refresh live principals, policy and transport evidence each time.
//! Resolve aliases to primary addresses first. Never infer authority, hops or
//! sender authentication from message headers. This guard sends no mail.
#![forbid(unsafe_code)]

pub use crate::recipient_expand_cap::MAX_ROOTS as MAX_RAW_RECIPIENTS;
pub use crate::rule_action_throttle::{MAX_DELIVERIES_PER_TRIGGER as MAX_RECIPIENTS, MAX_HOPS};
pub use crate::sender_domain_guard::MAX_DOMAINS;
use crate::sender_domain_guard::{DomainRule, Policy as DomainPolicy};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashSet};

const WRITE: &[&str] = &["security.write", "compliance.write"];

/// Exact ASCII DNS names only. Each list has its own per-tenant bound.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    pub internal_domains: &'a [&'a str],
    pub allow_external: bool,
    /// Empty denies all external redirects even when forwarding is enabled.
    pub allowed_external_domains: &'a [&'a str],
    /// Distinct mailboxes across all redirect actions, including internal ones.
    pub max_recipients: usize,
    /// Inclusive of this redirect.
    pub max_hops: usize,
}

#[derive(Clone, Copy)]
pub struct Redirect<'a> {
    pub tenant_id: i64,
    /// Current primary mailbox from the trusted delivery envelope.
    pub original_recipient: &'a str,
    /// Single resolved From mailbox to preserve on the redirect.
    pub from: &'a str,
    /// Independent transport proof for this message's exact author mailbox.
    /// A domain-only pass or an ambiguous author supplies None.
    pub verified_from: Option<&'a str>,
    pub hop_count: usize,
    /// One resolved forwarder per completed hop. Only an original has Some(&[]).
    pub prior_forwarders: Option<&'a [&'a str]>,
    pub recipients: &'a [&'a str],
}

/// Deliver only the first occurrence of each approved mailbox in the same
/// immutable batch. Append the current primary to every outgoing trace.
#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub struct Plan {
    pub recipient_indices: Vec<usize>,
    pub next_hop_count: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidScope,
    InvalidPolicy,
    InvalidSource,
    UnverifiedSender,
    InvalidTrace,
    HopLimit,
    RedirectLoop,
    NoRecipients,
    InvalidRecipient,
    RecipientLimit,
    ExternalDisabled,
    DomainDenied,
    Capacity,
}

struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    guest: bool,
    impersonated: bool,
    agent: bool,
    tenant: Option<i64>,
    scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    sod: Option<&'a BTreeSet<String>>,
}

impl Access<'_> {
    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        if self.guest
            || self.impersonated
            || self.agent
            || self.user.1 == Generation(0)
            || self.admin != self.user
            || tenant <= 0
            || self.tenant != Some(tenant)
            || self.scope.is_some_and(|id| id != tenant)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn evaluate(
        &self,
        request: Redirect<'_>,
        live: Option<&Policy<'_>>,
        has_write: impl FnOnce(&[&str], bool) -> bool,
    ) -> Result<Plan, Denial> {
        self.require_direct_user(request.tenant_id)?;
        // With multiple roles, an unrelated unconfined grant must never
        // broaden a write permission restricted to an OU or scope set.
        if self.roles == 0
            || !self.unconfined
            || self
                .sod
                .is_some_and(|classes| classes.len() != 1 || !classes.contains("security"))
            || !has_write(WRITE, self.roles > 1)
        {
            return Err(Denial::Forbidden);
        }
        let policy = live.ok_or(Denial::InvalidPolicy)?;
        if policy.tenant_id != request.tenant_id {
            return Err(Denial::InvalidScope);
        }
        let next_hop_count = request.hop_count.checked_add(1).ok_or(Denial::HopLimit)?;
        plan(request, policy, next_hop_count)
    }
}

/// Use both live principals from the same request. Require security.write
/// or compliance.write in addition to the caller's rule authorization.
/// Supply None for an unavailable or incomplete policy. A denial rejects
/// the entire batch.
pub fn evaluate(
    user: &UserPrincipal,
    admin: &AdminPrincipal,
    request: Redirect<'_>,
    live: Option<&Policy<'_>>,
) -> Result<Plan, Denial> {
    let access = Access {
        user: (user.user(), user.generation()),
        admin: (admin.actor(), admin.generation()),
        guest: user.is_guest(),
        impersonated: user.impersonator().is_some(),
        agent: user.agent_grant_id().is_some(),
        tenant: user.domain_id(),
        scope: admin.enforced_domain_scope(),
        unconfined: admin.is_unconfined(),
        roles: admin.role_group_ids().len(),
        sod: admin.sod_enforced().then(|| admin.active_sod_classes()),
    };
    access.evaluate(request, live, |required, global| {
        admin.require_any_permission(required).is_ok() && (!global || admin.global_any(required))
    })
}

fn valid_domain(tenant: i64, name: &str) -> bool {
    // Shared DNS grammar excludes escapes, literals and numeric endings, then
    // authz uses the same special-host parser as url::Host::parse for IDNA.
    DomainPolicy::new(tenant, &[DomainRule::Exact(name)], &[], &[]).is_ok()
}

fn listed(value: &str, names: &[&str]) -> bool {
    names.iter().any(|name| value.eq_ignore_ascii_case(name))
}

// The transport rules' bare ASCII dot-atom subset excludes all controls,
// bidi marks, fillers and selectors before any normalization.
fn mailbox_domain(tenant: i64, address: &str) -> Option<&str> {
    if address.len() > 254 {
        return None;
    }
    let (local, domain) = address.split_once('@')?;
    (local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_~".contains(&b))
        })
        && valid_domain(tenant, domain))
    .then_some(domain)
}

impl Policy<'_> {
    fn validate(&self) -> Result<(), Denial> {
        if !(1..=MAX_RECIPIENTS).contains(&self.max_recipients)
            || !(1..=MAX_HOPS).contains(&self.max_hops)
            || !(1..=MAX_DOMAINS).contains(&self.internal_domains.len())
            || self.allowed_external_domains.len() > MAX_DOMAINS
            || !self
                .internal_domains
                .iter()
                .chain(self.allowed_external_domains)
                .all(|name| valid_domain(self.tenant_id, name))
            || self
                .allowed_external_domains
                .iter()
                .any(|name| listed(name, self.internal_domains))
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn check_destination(&self, domain: &str) -> Result<(), Denial> {
        if listed(domain, self.internal_domains) {
            return Ok(());
        }
        if !self.allow_external {
            return Err(Denial::ExternalDisabled);
        }
        if !listed(domain, self.allowed_external_domains) {
            return Err(Denial::DomainDenied);
        }
        Ok(())
    }
}

fn plan(request: Redirect<'_>, policy: &Policy<'_>, next_hop_count: usize) -> Result<Plan, Denial> {
    use Denial::*;

    let tenant = request.tenant_id;
    policy.validate()?;
    if next_hop_count > policy.max_hops {
        return Err(HopLimit);
    }
    let prior = request
        .prior_forwarders
        .filter(|trace| trace.len() == request.hop_count)
        .ok_or(InvalidTrace)?;
    if request.recipients.is_empty() {
        return Err(NoRecipients);
    }
    if request.recipients.len() > MAX_RAW_RECIPIENTS {
        return Err(RecipientLimit);
    }
    let source = request.original_recipient;
    let domain = mailbox_domain(tenant, source).ok_or(InvalidSource)?;
    if !listed(domain, policy.internal_domains) {
        return Err(InvalidSource);
    }
    if mailbox_domain(tenant, request.from).is_none()
        || !request
            .verified_from
            .is_some_and(|verified| verified.eq_ignore_ascii_case(request.from))
    {
        return Err(UnverifiedSender);
    }
    // At most MAX_HOPS - 1 previous addresses. Refuse an already cyclic path.
    for (i, &address) in prior.iter().enumerate() {
        mailbox_domain(tenant, address).ok_or(InvalidTrace)?;
        if address.eq_ignore_ascii_case(source)
            || prior
                .iter()
                .take(i)
                .any(|p| address.eq_ignore_ascii_case(p))
        {
            return Err(RedirectLoop);
        }
    }

    let mut seen = HashSet::new();
    let mut recipient_indices = Vec::new();
    let capacity = request.recipients.len().min(policy.max_recipients);
    seen.try_reserve(capacity).map_err(|_| Capacity)?;
    recipient_indices
        .try_reserve_exact(capacity)
        .map_err(|_| Capacity)?;
    for (i, &address) in request.recipients.iter().enumerate() {
        let domain = mailbox_domain(tenant, address).ok_or(InvalidRecipient)?;
        if address.eq_ignore_ascii_case(source) || listed(address, prior) {
            return Err(RedirectLoop);
        }
        policy.check_destination(domain)?;
        let mut key = String::new();
        key.try_reserve_exact(address.len()).map_err(|_| Capacity)?;
        key.push_str(address);
        key.make_ascii_lowercase();
        if seen.contains(&key) {
            continue;
        }
        if seen.len() >= policy.max_recipients {
            return Err(RecipientLimit);
        }
        seen.insert(key);
        recipient_indices.push(i);
    }
    Ok(Plan {
        recipient_indices,
        next_hop_count,
    })
}

#[cfg(test)]
mod tests {
    use super::Denial::*;
    use super::*;

    const INTERNAL: &str = "Archive+Ops@EXAMPLE.test";
    const EXTERNAL: &str = "Outside@partner.test";
    const POLICY: Policy<'static> = Policy {
        tenant_id: 7,
        internal_domains: &["Example.test"],
        allow_external: true,
        allowed_external_domains: &["PARTNER.test"],
        max_recipients: 2,
        max_hops: 3,
    };
    const REQUEST: Redirect<'static> = Redirect {
        tenant_id: 7,
        original_recipient: "Owner@example.test",
        from: "Sender@other.test",
        verified_from: Some("sender@OTHER.test"),
        hop_count: 0,
        prior_forwarders: Some(&[]),
        recipients: &[INTERNAL, EXTERNAL],
    };

    fn authorized() -> Result<Access<'static>, Denial> {
        let actor = ActorId::new(1).map_err(|_| Forbidden)?;
        let principal = (actor, Generation(2));
        Ok(Access {
            user: principal,
            admin: principal,
            guest: false,
            impersonated: false,
            agent: false,
            tenant: Some(7),
            scope: Some(7),
            unconfined: true,
            roles: 1,
            sod: None,
        })
    }

    fn check(request: Redirect<'_>, live: Option<&Policy<'_>>) -> Result<Plan, Denial> {
        authorized()?.evaluate(request, live, |_, _| true)
    }

    #[test]
    fn check_identity_before_grants() -> Result<(), Denial> {
        let classes = BTreeSet::from(["security".to_owned()]);
        let access = Access {
            sod: Some(&classes),
            ..authorized()?
        };
        let actor = access.user.0;
        let zero = (actor, Generation(0));
        let mut called = false;
        let mut grant = |_: &[&str], _: bool| {
            called = true;
            true
        };
        let invalid_tenant = Access {
            tenant: Some(0),
            scope: None,
            ..access
        };
        let invalid = Redirect {
            tenant_id: 0,
            ..REQUEST
        };
        assert_eq!(
            invalid_tenant.evaluate(invalid, Some(&POLICY), &mut grant),
            Err(Forbidden)
        );
        for denied in [
            Access {
                guest: true,
                ..access
            },
            Access {
                impersonated: true,
                ..access
            },
            Access {
                agent: true,
                ..access
            },
            Access {
                user: zero,
                admin: zero,
                ..access
            },
            Access {
                admin: (actor, Generation(1)),
                ..access
            },
            Access {
                admin: (ActorId::new(2).map_err(|_| Forbidden)?, Generation(2)),
                ..access
            },
            Access {
                tenant: None,
                ..access
            },
            Access {
                tenant: Some(8),
                ..access
            },
            Access {
                scope: Some(8),
                ..access
            },
            Access {
                unconfined: false,
                ..access
            },
            Access { roles: 0, ..access },
        ] {
            assert_eq!(
                denied.evaluate(REQUEST, Some(&POLICY), &mut grant),
                Err(Forbidden)
            );
        }
        for wrong in [
            BTreeSet::new(),
            BTreeSet::from(["system".to_owned()]),
            BTreeSet::from(["Security".to_owned()]),
            BTreeSet::from(["security".to_owned(), "audit".to_owned()]),
        ] {
            let denied = Access {
                sod: Some(&wrong),
                ..access
            };
            assert_eq!(
                denied.evaluate(REQUEST, Some(&POLICY), &mut grant),
                Err(Forbidden)
            );
        }
        assert!(!called);
        let foreign = Policy {
            tenant_id: 8,
            ..POLICY
        };
        assert_eq!(
            access.evaluate(REQUEST, Some(&foreign), |_, _| true),
            Err(InvalidScope)
        );
        let overflow = Redirect {
            hop_count: usize::MAX,
            ..REQUEST
        };
        assert_eq!(
            access.evaluate(overflow, Some(&POLICY), |_, _| true),
            Err(HopLimit)
        );
        for denied in [
            Access { roles: 0, ..access },
            Access {
                unconfined: false,
                ..access
            },
        ] {
            for (req, pol) in [
                (REQUEST, None),
                (REQUEST, Some(&foreign)),
                (overflow, Some(&POLICY)),
            ] {
                assert_eq!(denied.evaluate(req, pol, |_, _| true), Err(Forbidden));
            }
        }
        for perm in [
            "security.write",
            "compliance.write",
            "security.read",
            "mail.security",
            "*",
        ] {
            let result = access.evaluate(REQUEST, Some(&POLICY), |wanted, global| {
                !global && wanted.contains(&perm)
            });
            assert_eq!(
                result.is_ok(),
                matches!(perm, "security.write" | "compliance.write")
            );
        }
        let multi = Access {
            roles: 2,
            scope: None,
            sod: None,
            ..access
        };
        assert_eq!(
            multi.evaluate(REQUEST, Some(&POLICY), |_, global| !global),
            Err(Forbidden)
        );
        assert!(multi
            .evaluate(REQUEST, Some(&POLICY), |wanted, global| global
                && wanted == ["security.write", "compliance.write"])
            .is_ok());
        Ok(())
    }

    #[test]
    fn complete_tenant_policy_required_even_for_internal_targets() {
        let request = Redirect {
            recipients: &[INTERNAL],
            ..REQUEST
        };
        assert_eq!(check(request, None), Err(InvalidPolicy));
        for tenant_id in [0, 8] {
            let foreign = Policy {
                tenant_id,
                max_hops: 0,
                ..POLICY
            };
            assert_eq!(check(request, Some(&foreign)), Err(InvalidScope));
        }
        let too_many = ["unused.test"; MAX_DOMAINS + 1];
        for policy in [
            Policy {
                max_hops: 0,
                ..POLICY
            },
            Policy {
                max_hops: MAX_HOPS + 1,
                ..POLICY
            },
            Policy {
                max_recipients: 0,
                ..POLICY
            },
            Policy {
                max_recipients: MAX_RECIPIENTS + 1,
                ..POLICY
            },
            Policy {
                internal_domains: &[],
                ..POLICY
            },
            Policy {
                internal_domains: &too_many,
                ..POLICY
            },
            Policy {
                allowed_external_domains: &too_many,
                ..POLICY
            },
            Policy {
                allowed_external_domains: &["EXAMPLE.TEST"],
                ..POLICY
            },
            Policy {
                allow_external: false,
                allowed_external_domains: &["partner.test", "*.test"],
                ..POLICY
            },
        ] {
            assert_eq!(check(request, Some(&policy)), Err(InvalidPolicy));
        }
    }

    #[test]
    fn count_distinct_destinations_across_the_batch_and_bound_raw_work() {
        let request = Redirect {
            recipients: &[
                INTERNAL,
                "archive+ops@example.TEST",
                EXTERNAL,
                "OUTSIDE@PARTNER.TEST",
            ],
            ..REQUEST
        };
        assert_eq!(
            check(request, Some(&POLICY)),
            Ok(Plan {
                recipient_indices: vec![0, 2],
                next_hop_count: 1
            })
        );
        let over = Redirect {
            recipients: &[INTERNAL, EXTERNAL, "archive@example.test"],
            ..REQUEST
        };
        assert_eq!(check(over, Some(&POLICY)), Err(RecipientLimit));
        let empty = Redirect {
            recipients: &[],
            ..REQUEST
        };
        assert_eq!(check(empty, Some(&POLICY)), Err(NoRecipients));
        let duplicates = [INTERNAL; MAX_RAW_RECIPIENTS];
        let at = Redirect {
            recipients: &duplicates,
            ..REQUEST
        };
        assert_eq!(
            check(at, Some(&POLICY)).map(|p| p.recipient_indices),
            Ok(vec![0])
        );
        let over = Redirect {
            recipients: &[INTERNAL; MAX_RAW_RECIPIENTS + 1],
            ..REQUEST
        };
        assert_eq!(check(over, Some(&POLICY)), Err(RecipientLimit));
    }

    #[test]
    fn hard_ceiling_is_inclusive_and_does_not_truncate_the_tail() {
        let policy = Policy {
            max_recipients: MAX_RECIPIENTS,
            max_hops: MAX_HOPS,
            ..POLICY
        };
        let addresses: Vec<_> = (0..MAX_RECIPIENTS)
            .map(|i| format!("box{i}@example.test"))
            .collect();
        let mut recipients: Vec<_> = addresses.iter().map(String::as_str).collect();
        recipients.push("BOX0@EXAMPLE.TEST");
        let evaluate_batch = |recipients: &[&str]| {
            check(
                Redirect {
                    recipients,
                    ..REQUEST
                },
                Some(&policy),
            )
        };
        assert_eq!(
            evaluate_batch(&recipients).map(|p| p.recipient_indices.len()),
            Ok(MAX_RECIPIENTS)
        );
        for (tail, denial) in [
            (EXTERNAL, RecipientLimit),
            ("bad", InvalidRecipient),
            ("unlisted@other.test", DomainDenied),
            ("owner@EXAMPLE.TEST", RedirectLoop),
        ] {
            recipients.push(tail);
            assert_eq!(evaluate_batch(&recipients), Err(denial));
            recipients.pop();
        }
    }

    #[test]
    fn tenant_switch_and_exact_allowlist_are_both_required() {
        let off = Policy {
            allow_external: false,
            ..POLICY
        };
        assert_eq!(check(REQUEST, Some(&off)), Err(ExternalDisabled));
        let local = Redirect {
            recipients: &[INTERNAL],
            ..REQUEST
        };
        assert!(check(local, Some(&off)).is_ok());
        let empty = Policy {
            allowed_external_domains: &[],
            ..POLICY
        };
        assert_eq!(check(REQUEST, Some(&empty)), Err(DomainDenied));
        for target in [
            "a@sub.example.test",
            "a@sub.partner.test",
            "a@notpartner.test",
            "a@partner.test.other.test",
            "a@xn--bcher-kva.test",
        ] {
            let request = Redirect {
                recipients: &[INTERNAL, target],
                ..REQUEST
            };
            assert_eq!(check(request, Some(&POLICY)), Err(DomainDenied));
        }
    }

    #[test]
    fn reject_spoofed_author_and_nonlocal_source() {
        for verified_from in [
            None,
            Some("another@other.test"),
            Some("sender@example.test"),
        ] {
            let request = Redirect {
                verified_from,
                ..REQUEST
            };
            assert_eq!(check(request, Some(&POLICY)), Err(UnverifiedSender));
        }
        let spoof = "Sender <sender@other.test>";
        let request = Redirect {
            from: spoof,
            verified_from: Some(spoof),
            ..REQUEST
        };
        assert_eq!(check(request, Some(&POLICY)), Err(UnverifiedSender));
        for original_recipient in ["invalid", EXTERNAL] {
            let request = Redirect {
                original_recipient,
                ..REQUEST
            };
            assert_eq!(check(request, Some(&POLICY)), Err(InvalidSource));
        }
    }

    #[test]
    fn count_proposed_hop_and_reject_partial_or_cyclic_traces() {
        let at = Redirect {
            hop_count: 2,
            prior_forwarders: Some(&["first@example.test", "second@example.test"]),
            ..REQUEST
        };
        assert_eq!(check(at, Some(&POLICY)).map(|p| p.next_hop_count), Ok(3));
        for hop_count in [3, MAX_HOPS, usize::MAX] {
            assert_eq!(
                check(Redirect { hop_count, ..at }, Some(&POLICY)),
                Err(HopLimit)
            );
        }
        for prior_forwarders in [
            None,
            Some([INTERNAL].as_slice()),
            Some([INTERNAL, "bad"].as_slice()),
        ] {
            assert_eq!(
                check(
                    Redirect {
                        prior_forwarders,
                        ..at
                    },
                    Some(&POLICY)
                ),
                Err(InvalidTrace)
            );
        }
        for request in [
            Redirect {
                recipients: &[EXTERNAL, "OWNER@EXAMPLE.test"],
                ..at
            },
            Redirect {
                recipients: &["FIRST@example.test"],
                ..at
            },
            Redirect {
                prior_forwarders: Some(&["owner@example.test", EXTERNAL]),
                ..at
            },
            Redirect {
                prior_forwarders: Some(&[EXTERNAL, "outside@PARTNER.test"]),
                ..at
            },
        ] {
            assert_eq!(check(request, Some(&POLICY)), Err(RedirectLoop));
        }
    }

    #[test]
    fn refuse_ambiguous_mailboxes_and_non_dns_hosts() {
        for address in [
            "",
            "a@@example.test",
            "@example.test",
            ".a@example.test",
            "a..b@example.test",
            "a.@example.test",
            "a@example.test ",
            "a@example.test,b@partner.test",
            "a\r\nBcc:b@example.test",
            "a@example.test.",
            "a@sub..test",
            "a@-bad.test",
            "a@partner%2etest",
            "a@xn--a.test",
            "a@localhost",
            "a@127.1",
            "a@0x8.0x8",
            "a@[::1]",
            "a@partner.test:25",
            "a@partner.test/path",
        ] {
            let request = Redirect {
                recipients: &[INTERNAL, address],
                ..REQUEST
            };
            assert_eq!(check(request, Some(&POLICY)), Err(InvalidRecipient));
        }
        let local = "a".repeat(64);
        assert!(mailbox_domain(7, &format!("{local}@example.test")).is_some());
        assert!(mailbox_domain(7, &format!("{local}a@example.test")).is_none());
        let label = "a".repeat(63);
        let full = format!("{local}@{label}.{label}.{}", "b".repeat(61));
        assert!(mailbox_domain(7, &full).is_some());
        assert!(mailbox_domain(7, &format!("{full}b")).is_none());
    }

    #[test]
    fn controls_fillers_bidi_and_selectors_never_disappear_during_host_parsing() {
        for c in [
            '\0',
            '\t',
            '\u{7f}',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            let domain = format!("partner{c}.test");
            let policy = Policy {
                allowed_external_domains: &[&domain],
                ..POLICY
            };
            assert_eq!(check(REQUEST, Some(&policy)), Err(InvalidPolicy));
            for address in [format!("a{c}@partner.test"), format!("a@{domain}")] {
                let request = Redirect {
                    recipients: &[&address],
                    ..REQUEST
                };
                assert_eq!(check(request, Some(&POLICY)), Err(InvalidRecipient));
            }
        }
    }

    #[test]
    fn results_contain_only_positions_counts_and_fixed_reasons() {
        assert_eq!(
            format!("{:?}", check(REQUEST, Some(&POLICY))),
            "Ok(Plan { recipient_indices: [0, 1], next_hop_count: 1 })"
        );
        let denied = Redirect {
            recipients: &["private@other.test"],
            ..REQUEST
        };
        assert_eq!(
            format!("{:?}", check(denied, Some(&POLICY))),
            "Err(DomainDenied)"
        );
    }
}
