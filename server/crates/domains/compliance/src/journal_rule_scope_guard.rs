//! Admission for a complete proposed tenant journal configuration. Include
//! disabled rules and revalidate under the publication lock when membership,
//! aliases or routes change. Transport must still suppress journal reports.
#![forbid(unsafe_code)]

pub use crate::journal_rule::JournalRule;
pub use crate::journal_wrap_policy::Mailbox;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashSet};

pub const MAX_RULES_PER_TENANT: usize = 100;
pub const MAX_SCOPE_MAILBOXES: usize = crate::journal_wrap_envelope::MAX_RECIPIENTS;

#[derive(Clone, Copy)]
pub struct Rule {
    pub tenant_id: i64,
    pub rule_id: i64,
    pub policy: JournalRule,
}

/// Effective archive route, independent of the rule's message direction.
/// Opportunistic TLS and signing alone are both insufficient.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Route {
    Internal,
    External {
        require_tls: bool,
        require_smime_encryption: bool,
    },
}

/// Authoritative directory and transport facts from one tenant snapshot.
/// Even an external destination needs a tenant-owned archive binding.
#[derive(Clone, Copy)]
pub struct Resolution<'a> {
    pub archive: Mailbox<'a>,
    pub route: Route,
    pub recipient_group_id: Option<i64>,
    /// Complete set after alias and nested group expansion, before direction
    /// filtering. For an unrestricted rule include all tenant participants.
    pub mailboxes: &'a [Mailbox<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Forbidden,
    InvalidRuleCount,
    InvalidRule,
    IncompleteResolution,
    InvalidArchive,
    InvalidScope,
    JournalLoop,
    EncryptionRequired,
    AllocationFailed,
}

fn require_direct_user(
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant: Option<&str>,
) -> Result<(), Error> {
    if user != admin || guest || impersonator.is_some() || agent_grant.is_some() {
        return Err(Error::Forbidden);
    }
    Ok(())
}

/// Use live principals from the same request. Resolve by verified tenant and
/// policy, returning None for missing, ambiguous or partial facts. Only resolve
/// dedicated archive targets. Never take route protections from request fields.
pub fn validate<'a>(
    user: &UserPrincipal,
    admin: &AdminPrincipal,
    rules: &[Rule],
    resolve: impl FnMut(i64, JournalRule) -> Option<Resolution<'a>>,
) -> Result<(), Error> {
    require_direct_user(
        (user.user(), user.generation()),
        (admin.actor(), admin.generation()),
        user.is_guest(),
        user.impersonator(),
        user.agent_grant_id(),
    )?;
    validate_for(
        user.domain_id(),
        |required| admin.require_global_permission(required).is_ok(),
        admin.sod_enforced().then(|| admin.active_sod_classes()),
        rules,
        resolve,
    )
}

fn validate_for<'a>(
    tenant: Option<i64>,
    has_global: impl FnOnce(&[&str]) -> bool,
    sod_classes: Option<&BTreeSet<String>>,
    rules: &[Rule],
    mut resolve: impl FnMut(i64, JournalRule) -> Option<Resolution<'a>>,
) -> Result<(), Error> {
    let tenant = tenant.filter(|id| *id > 0).ok_or(Error::Forbidden)?;
    if !has_global(&["compliance.write"])
        || sod_classes.is_some_and(|classes| classes.len() != 1 || !classes.contains("security"))
    {
        return Err(Error::Forbidden);
    }
    if !(1..=MAX_RULES_PER_TENANT).contains(&rules.len()) {
        return Err(Error::InvalidRuleCount);
    }
    // Reject a mixed or malformed batch before the first directory lookup.
    if rules.iter().any(|rule| rule.tenant_id != tenant) {
        return Err(Error::Forbidden);
    }
    let mut ids = HashSet::new();
    ids.try_reserve(rules.len())
        .map_err(|_| Error::AllocationFailed)?;
    for rule in rules {
        if rule.rule_id <= 0
            || rule.policy.journal_mailbox_id <= 0
            || rule.policy.recipient_group_id.is_some_and(|id| id <= 0)
            || !ids.insert(rule.rule_id)
        {
            return Err(Error::InvalidRule);
        }
    }
    let mut resolved = Vec::new();
    let mut archive_ids = HashSet::new();
    let mut archive_addresses = HashSet::new();
    resolved
        .try_reserve(rules.len())
        .map_err(|_| Error::AllocationFailed)?;
    archive_ids
        .try_reserve(rules.len())
        .map_err(|_| Error::AllocationFailed)?;
    archive_addresses
        .try_reserve(rules.len())
        .map_err(|_| Error::AllocationFailed)?;
    for rule in rules {
        let facts = resolve(tenant, rule.policy).ok_or(Error::IncompleteResolution)?;
        check_resolution(tenant, rule.policy, facts)?;
        archive_ids.insert(facts.archive.mailbox_id);
        archive_addresses.insert(facts.archive.address.to_ascii_lowercase());
        resolved.push((rule.policy, facts));
    }
    // Unrestricted rules cover every local archive, even one omitted
    // from the membership projection or introduced by a later rule.
    let any_unrestricted = resolved
        .iter()
        .any(|(policy, _)| policy.recipient_group_id.is_none());
    let any_internal_archive = resolved
        .iter()
        .any(|(_, facts)| facts.route == Route::Internal);
    if any_unrestricted && any_internal_archive {
        return Err(Error::JournalLoop);
    }
    for (_, facts) in resolved {
        check_scope(facts, &archive_ids, &archive_addresses)?;
    }
    Ok(())
}

fn check_resolution(tenant: i64, policy: JournalRule, facts: Resolution<'_>) -> Result<(), Error> {
    let archive = facts.archive;
    if archive.tenant_id != tenant {
        return Err(Error::Forbidden);
    }
    if facts.recipient_group_id != policy.recipient_group_id
        || archive.mailbox_id != policy.journal_mailbox_id
    {
        return Err(Error::IncompleteResolution);
    }
    if !(1..=MAX_SCOPE_MAILBOXES).contains(&facts.mailboxes.len()) {
        return Err(Error::InvalidScope);
    }
    if facts.mailboxes.iter().any(|m| m.tenant_id != tenant) {
        return Err(Error::Forbidden);
    }
    if !valid_mailbox(archive.address) {
        return Err(Error::InvalidArchive);
    }
    Ok(())
}

fn check_scope(
    facts: Resolution<'_>,
    archive_ids: &HashSet<i64>,
    archive_addresses: &HashSet<String>,
) -> Result<(), Error> {
    let mut ids = HashSet::new();
    let mut addresses = HashSet::new();
    ids.try_reserve(facts.mailboxes.len())
        .map_err(|_| Error::AllocationFailed)?;
    addresses
        .try_reserve(facts.mailboxes.len())
        .map_err(|_| Error::AllocationFailed)?;
    for member in facts.mailboxes {
        if archive_ids.contains(&member.mailbox_id) {
            return Err(Error::JournalLoop);
        }
        if !valid_mailbox(member.address) {
            return Err(Error::InvalidScope);
        }
        let address = member.address.to_ascii_lowercase();
        if archive_addresses.contains(&address) {
            return Err(Error::JournalLoop);
        }
        if member.mailbox_id <= 0 || !ids.insert(member.mailbox_id) || !addresses.insert(address) {
            return Err(Error::InvalidScope);
        }
    }
    if matches!(
        facts.route,
        Route::External {
            require_tls: false,
            require_smime_encryption: false
        }
    ) {
        return Err(Error::EncryptionRequired);
    }
    Ok(())
}

// Match journal_wrap_policy's bare ASCII dot-atom and DNS address contract.
fn valid_mailbox(address: &str) -> bool {
    if address.len() > 254 {
        return false;
    }
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
        || !domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return false;
    }
    let Some((_, last)) = domain.rsplit_once('.') else {
        return false;
    };
    // Authz uses the url::Host special-host parser for IDNA but allows public
    // IPs. Reject numeric endings, including shortened and hex IPv4, first.
    !last.bytes().all(|b| b.is_ascii_digit())
        && !last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
        && setjoin_authz::ssrf::valid_url(&format!("https://{domain}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal_rule::Scope;

    const RULE: Rule = Rule {
        tenant_id: 7,
        rule_id: 1,
        policy: JournalRule {
            enabled: true,
            scope: Scope::Global,
            recipient_group_id: Some(2),
            journal_mailbox_id: 9,
        },
    };
    const MEMBER: Mailbox<'static> = Mailbox {
        tenant_id: 7,
        mailbox_id: 3,
        address: "member@example.test",
    };
    const ARCHIVE: Mailbox<'static> = Mailbox {
        tenant_id: 7,
        mailbox_id: 9,
        address: "Archive@example.test",
    };
    const FACTS: Resolution<'static> = Resolution {
        archive: ARCHIVE,
        route: Route::Internal,
        recipient_group_id: Some(2),
        mailboxes: &[MEMBER],
    };

    fn writer(required: &[&str]) -> bool {
        required == ["compliance.write"]
    }

    fn check(rule: Rule, facts: Resolution<'_>) -> Result<(), Error> {
        validate_for(Some(7), writer, None, &[rule], |tenant, policy| {
            assert_eq!(tenant, 7);
            assert_eq!(policy, rule.policy);
            Some(facts)
        })
    }

    fn no_lookup(_: i64, _: JournalRule) -> Option<Resolution<'static>> {
        panic!("unexpected directory lookup")
    }

    #[test]
    fn direct_user_must_match_the_admin_session() {
        let actor = ActorId::new(1).unwrap();
        let user = (actor, Generation(1));
        assert_eq!(require_direct_user(user, user, false, None, None), Ok(()));
        for (admin, guest, impersonator, grant) in [
            (user, true, None, None),
            (user, false, Some(actor), None),
            (user, false, None, Some("")),
            ((actor, Generation(2)), false, None, None),
            ((ActorId::new(2).unwrap(), Generation(1)), false, None, None),
        ] {
            assert_eq!(
                require_direct_user(user, admin, guest, impersonator, grant),
                Err(Error::Forbidden)
            );
        }
    }

    #[test]
    fn exact_global_write_and_security_class_before_lookup() {
        for tenant in [None, Some(-1), Some(0), Some(8)] {
            assert_eq!(
                validate_for(tenant, writer, None, &[RULE], no_lookup),
                Err(Error::Forbidden)
            );
        }
        for permission in [
            "compliance.read",
            "audit.export",
            "mail.export",
            "security.write",
        ] {
            assert_eq!(
                validate_for(
                    Some(7),
                    |required| required.contains(&permission),
                    None,
                    &[RULE],
                    no_lookup
                ),
                Err(Error::Forbidden)
            );
        }
        for classes in [
            BTreeSet::new(),
            BTreeSet::from(["audit".into()]),
            BTreeSet::from(["security".into(), "system".into()]),
        ] {
            assert_eq!(
                validate_for(Some(7), writer, Some(&classes), &[RULE], no_lookup),
                Err(Error::Forbidden)
            );
        }
        let security = BTreeSet::from(["security".into()]);
        let resolve = |_, _| Some(FACTS);
        assert_eq!(
            validate_for(Some(7), writer, Some(&security), &[RULE], resolve),
            Ok(())
        );
    }

    #[test]
    fn preflight_the_entire_inventory_before_resolution() {
        let second = Rule { rule_id: 2, ..RULE };
        assert_eq!(
            validate_for(
                Some(7),
                writer,
                None,
                &[
                    RULE,
                    Rule {
                        tenant_id: 8,
                        ..second
                    }
                ],
                no_lookup
            ),
            Err(Error::Forbidden)
        );
        for invalid in [
            RULE,
            Rule { rule_id: 0, ..RULE },
            Rule {
                policy: JournalRule {
                    journal_mailbox_id: -1,
                    ..RULE.policy
                },
                ..second
            },
            Rule {
                policy: JournalRule {
                    recipient_group_id: Some(0),
                    ..RULE.policy
                },
                ..second
            },
        ] {
            assert_eq!(
                validate_for(Some(7), writer, None, &[RULE, invalid], no_lookup),
                Err(Error::InvalidRule)
            );
        }
        assert_eq!(
            validate_for(Some(7), writer, None, &[RULE, second], |_, _| None),
            Err(Error::IncompleteResolution)
        );
    }

    #[test]
    fn disabled_rules_count_and_tenants_have_independent_capacity() {
        assert_eq!(
            validate_for(Some(7), writer, None, &[], no_lookup),
            Err(Error::InvalidRuleCount)
        );
        for tenant_id in [7, 8] {
            let mut rules = [RULE; MAX_RULES_PER_TENANT];
            for (id, rule) in (1_i64..).zip(&mut rules) {
                rule.tenant_id = tenant_id;
                rule.rule_id = id;
                rule.policy.enabled = false;
            }
            let members = [Mailbox {
                tenant_id,
                ..MEMBER
            }];
            let facts = Resolution {
                archive: Mailbox {
                    tenant_id,
                    ..ARCHIVE
                },
                mailboxes: &members,
                ..FACTS
            };
            let mut calls = 0;
            assert_eq!(
                validate_for(Some(tenant_id), writer, None, &rules, |_, _| {
                    calls += 1;
                    Some(facts)
                }),
                Ok(())
            );
            assert_eq!(calls, MAX_RULES_PER_TENANT);
        }
        assert_eq!(
            validate_for(
                Some(7),
                writer,
                None,
                &[RULE; MAX_RULES_PER_TENANT + 1],
                no_lookup
            ),
            Err(Error::InvalidRuleCount)
        );
    }

    #[test]
    fn resolve_exact_target_and_group_in_the_same_tenant() {
        let mut facts = FACTS;
        facts.archive.tenant_id = 8;
        assert_eq!(check(RULE, facts), Err(Error::Forbidden));
        let foreign = Mailbox {
            tenant_id: 8,
            ..MEMBER
        };
        assert_eq!(
            check(
                RULE,
                Resolution {
                    mailboxes: &[ARCHIVE, foreign],
                    ..FACTS
                }
            ),
            Err(Error::Forbidden)
        );
        for facts in [
            Resolution {
                archive: MEMBER,
                ..FACTS
            },
            Resolution {
                recipient_group_id: None,
                ..FACTS
            },
            Resolution {
                recipient_group_id: Some(4),
                ..FACTS
            },
        ] {
            assert_eq!(check(RULE, facts), Err(Error::IncompleteResolution));
        }
    }

    #[test]
    fn every_direction_excludes_target_ids_and_case_folded_addresses_even_when_disabled() {
        let alias = Mailbox {
            address: "alias@example.test",
            ..ARCHIVE
        };
        let same_address = Mailbox {
            mailbox_id: 4,
            address: "aRCHIVE@EXAMPLE.TEST",
            ..ARCHIVE
        };
        for scope in [Scope::Internal, Scope::External, Scope::Global] {
            for enabled in [true, false] {
                let rule = Rule {
                    policy: JournalRule {
                        scope,
                        enabled,
                        ..RULE.policy
                    },
                    ..RULE
                };
                for route in [
                    Route::Internal,
                    Route::External {
                        require_tls: true,
                        require_smime_encryption: true,
                    },
                ] {
                    let facts = Resolution { route, ..FACTS };
                    assert_eq!(check(rule, facts), Ok(()));
                    for target in [alias, same_address] {
                        assert_eq!(
                            check(
                                rule,
                                Resolution {
                                    mailboxes: &[MEMBER, target],
                                    ..facts
                                }
                            ),
                            Err(Error::JournalLoop)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn every_scope_excludes_all_archive_routes_in_either_rule_order() {
        let archive = Mailbox {
            mailbox_id: 10,
            address: "second@example.test",
            ..ARCHIVE
        };
        let external = Resolution {
            archive,
            route: Route::External {
                require_tls: true,
                require_smime_encryption: false,
            },
            recipient_group_id: Some(4),
            ..FACTS
        };
        let check_pair = |first: Resolution<'_>, second: Resolution<'_>, expected| {
            let other = Rule {
                rule_id: 2,
                policy: JournalRule {
                    journal_mailbox_id: archive.mailbox_id,
                    recipient_group_id: second.recipient_group_id,
                    ..RULE.policy
                },
                ..RULE
            };
            for rules in [[RULE, other], [other, RULE]] {
                assert_eq!(
                    validate_for(Some(7), writer, None, &rules, |_, policy| {
                        Some(if policy.journal_mailbox_id == ARCHIVE.mailbox_id {
                            first
                        } else {
                            second
                        })
                    }),
                    expected
                );
            }
        };
        check_pair(FACTS, external, Ok(()));
        for member in [
            Mailbox {
                address: "alias@example.test",
                ..archive
            },
            Mailbox {
                address: "SECOND@EXAMPLE.TEST",
                ..MEMBER
            },
        ] {
            let members = [member];
            let chain = Resolution {
                mailboxes: &members,
                ..FACTS
            };
            check_pair(chain, external, Err(Error::JournalLoop));
            check_pair(
                chain,
                Resolution {
                    mailboxes: &[ARCHIVE],
                    ..external
                },
                Err(Error::JournalLoop),
            );
        }
        check_pair(
            FACTS,
            Resolution {
                recipient_group_id: None,
                ..external
            },
            Err(Error::JournalLoop),
        );
    }

    #[test]
    fn unrestricted_scope_cannot_omit_a_local_archive_or_truncate_membership() {
        let mut all = RULE;
        all.policy.recipient_group_id = None;
        let mut facts = Resolution {
            recipient_group_id: None,
            ..FACTS
        };
        assert_eq!(check(all, facts), Err(Error::JournalLoop));

        facts.route = Route::External {
            require_tls: true,
            require_smime_encryption: false,
        };
        let addresses: Vec<_> = (0..=MAX_SCOPE_MAILBOXES)
            .map(|id| format!("member{id}@example.test"))
            .collect();
        let members: Vec<_> = (10_i64..)
            .zip(&addresses)
            .map(|(mailbox_id, address)| Mailbox {
                mailbox_id,
                address,
                ..MEMBER
            })
            .collect();
        facts.mailboxes = &members;
        assert_eq!(check(all, facts), Err(Error::InvalidScope));
        facts.mailboxes = &members[..MAX_SCOPE_MAILBOXES];
        assert_eq!(check(all, facts), Ok(()));
    }

    #[test]
    fn external_route_needs_mandatory_tls_or_encryption_even_for_internal_mail() {
        let mut rule = RULE;
        rule.policy.scope = Scope::Internal;
        for require_tls in [false, true] {
            for require_smime_encryption in [false, true] {
                let route = Route::External {
                    require_tls,
                    require_smime_encryption,
                };
                let expected = if require_tls || require_smime_encryption {
                    Ok(())
                } else {
                    Err(Error::EncryptionRequired)
                };
                assert_eq!(check(rule, Resolution { route, ..FACTS }), expected);
            }
        }
    }

    #[test]
    fn scope_must_be_nonempty_bounded_and_unambiguous() {
        let duplicate = Mailbox {
            mailbox_id: 4,
            address: "MEMBER@Example.test",
            ..MEMBER
        };
        for mailboxes in [
            &[][..],
            &[Mailbox {
                mailbox_id: 0,
                ..MEMBER
            }],
            &[MEMBER, MEMBER],
            &[MEMBER, duplicate],
        ] {
            assert_eq!(
                check(RULE, Resolution { mailboxes, ..FACTS }),
                Err(Error::InvalidScope)
            );
        }
    }

    #[test]
    fn reject_invalid_addresses_without_echoing_pii() {
        assert!(valid_mailbox("user+archive@xn--bcher-kva.test"));
        for address in [
            "private@0x8.0X8.0x8.0X8",
            "private@8.0x080808",
            "private@xn--a.test",
            "private@8.8.8.8",
            "private@invalid",
            "a..b@example.test",
            "private@example.test\t",
            "private@example.test\r\n",
            "a\u{200b}@example.test",
            "a\u{034f}@example.test",
            "a\u{e0001}@example.test",
            "a@\u{202e}example.test",
            &"a".repeat(255),
        ] {
            let archive = Mailbox { address, ..ARCHIVE };
            let result = check(RULE, Resolution { archive, ..FACTS });
            assert_eq!(format!("{result:?}"), "Err(InvalidArchive)");
            let invalid = Mailbox { address, ..MEMBER };
            assert_eq!(
                check(
                    RULE,
                    Resolution {
                        mailboxes: &[invalid],
                        ..FACTS
                    }
                ),
                Err(Error::InvalidScope)
            );
        }
    }
}
