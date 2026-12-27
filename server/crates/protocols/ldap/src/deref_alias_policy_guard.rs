//! RFC 4511 §4.5.1.3 alias preflight for the GAL's public CN/UID leaves.
//! As in search_base_scope_guard, a leaf supports Base searches only.
//! OneLevel and Subtree searches here start at the granted public OU.
//! Use one authorized directory snapshot and a current, actor-specific OU
//! grant. This does not enable aliases on the listener. Apply visibility,
//! filter and attribute ACLs to the selected object before projection.
#![forbid(unsafe_code)]

use crate::modify_dn_scope_guard::check_read_base;
use ldap3_proto::proto::{LdapDerefAliases, LdapResultCode, LdapSearchRequest, LdapSearchScope};
use setjoin_authz::principals::UserPrincipal;
use LdapResultCode::{
    AdminLimitExceeded, AliasDereferencingProblem, InsufficentAccessRights, LoopDetect,
    UnwillingToPerform,
};

/// Inclusive edge count. The original entry costs no hop.
pub const MAX_HOPS: usize = 8;

/// Trusted policy for one live bind. The naming context and full public OU
/// DN come from directory policy, never from the client's search base.
#[derive(Clone, Copy)]
pub struct DerefAliasPolicyGuard<'a> {
    pub tenant_id: i64,
    pub user_id: i64,
    pub generation: u64,
    pub domain: &'a str,
    pub ou: &'a str,
    pub max_hops: usize,
}

/// Retain the tenant, stable directory identity and canonical DN on the
/// link itself, even if another tenant uses the same ID or naming context.
#[derive(Clone, Copy)]
pub struct ObjectRef<'a> {
    pub tenant_id: i64,
    pub object_id: i64,
    pub dn: &'a str,
}

/// Metadata only. Use None for target only on a proven non-alias.
/// Missing, ambiguous or incomplete records must fail the lookup.
#[derive(Clone, Copy)]
pub struct DirectoryEntry<'a> {
    pub object: ObjectRef<'a>,
    pub visible: bool,
    pub target: Option<ObjectRef<'a>>,
}

/// No entry values, names or filters leave the guard. Use the ID only
/// within the same tenant and snapshot. Never expose aliasedObjectName
/// or automatically chase a link when the alias itself was selected.
#[must_use]
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Resolution {
    KeepAlias,
    Object { object_id: i64 },
}

impl std::fmt::Debug for Resolution {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::KeepAlias => "KeepAlias",
            Self::Object { .. } => "Object(..)",
        })
    }
}

#[derive(Clone, Copy)]
struct Actor {
    user_id: i64,
    domain_id: Option<i64>,
    generation: u64,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl DerefAliasPolicyGuard<'_> {
    /// Pass the current sealed principal and a directory-authorized source.
    /// Look up exactly one object per call without chasing aliases. Never
    /// project an intermediate result or fall back to the source on error.
    pub fn resolve<'a>(
        &self,
        user: &UserPrincipal,
        request: &LdapSearchRequest,
        source: DirectoryEntry<'a>,
        lookup: impl FnMut(ObjectRef<'a>) -> Option<DirectoryEntry<'a>>,
    ) -> Result<Resolution, LdapResultCode> {
        let actor = Actor {
            user_id: user.user().get(),
            domain_id: user.domain_id(),
            generation: user.generation().0,
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
        };
        self.evaluate(actor, request, source, lookup)
    }

    fn require_direct_user(&self, actor: Actor) -> Result<(), LdapResultCode> {
        if actor.guest
            || actor.impersonated
            || actor.agent
            || actor.user_id <= 0
            || actor.user_id != self.user_id
            || actor.generation == 0
            || actor.generation != self.generation
            || self.tenant_id <= 0
            || actor.domain_id != Some(self.tenant_id)
        {
            return Err(InsufficentAccessRights);
        }
        Ok(())
    }

    fn evaluate<'a>(
        &self,
        actor: Actor,
        request: &LdapSearchRequest,
        mut entry: DirectoryEntry<'a>,
        mut lookup: impl FnMut(ObjectRef<'a>) -> Option<DirectoryEntry<'a>>,
    ) -> Result<Resolution, LdapResultCode> {
        self.require_direct_user(actor)?;
        if !(1..=MAX_HOPS).contains(&self.max_hops)
            || check_read_base(self.domain, self.ou).is_err()
            || !self
                .ou
                .split_once('=')
                .is_some_and(|(key, _)| key.eq_ignore_ascii_case("ou"))
        {
            return Err(UnwillingToPerform);
        }
        if !entry.visible || !self.contains(entry.object) {
            return Err(AliasDereferencingProblem);
        }
        // Derive the phase from the actual search window. In this flat
        // profile an alias is either the named base or a child of the OU.
        let follow = match request.scope {
            LdapSearchScope::Base if request.base.eq_ignore_ascii_case(entry.object.dn) => {
                matches!(
                    request.aliases,
                    LdapDerefAliases::FindingBaseObj | LdapDerefAliases::Always
                )
            }
            LdapSearchScope::OneLevel | LdapSearchScope::Subtree
                if request.base.eq_ignore_ascii_case(self.ou) =>
            {
                matches!(
                    request.aliases,
                    LdapDerefAliases::InSearching | LdapDerefAliases::Always
                )
            }
            _ => return Err(InsufficentAccessRights),
        };
        let mut seen = Vec::new();
        if entry.target.is_some() {
            if !follow {
                return Ok(Resolution::KeepAlias);
            }
            seen.try_reserve_exact(self.max_hops)
                .map_err(|_| AdminLimitExceeded)?;
        }
        while let Some(next) = entry.target {
            if seen.len() >= self.max_hops {
                return Err(AdminLimitExceeded);
            }
            if !self.contains(next) {
                return Err(AliasDereferencingProblem);
            }
            seen.push(entry.object);
            if seen.iter().any(|prior| {
                prior.object_id == next.object_id || prior.dn.eq_ignore_ascii_case(next.dn)
            }) {
                return Err(LoopDetect);
            }
            entry = lookup(next).ok_or(AliasDereferencingProblem)?;
            // A lookup cannot substitute a different row or silently move
            // an object across an ACL boundary. Missing and hidden look alike.
            if !entry.visible
                || entry.object.tenant_id != next.tenant_id
                || entry.object.object_id != next.object_id
                || !entry.object.dn.eq_ignore_ascii_case(next.dn)
            {
                return Err(AliasDereferencingProblem);
            }
        }
        Ok(Resolution::Object {
            object_id: entry.object.object_id,
        })
    }

    fn contains(&self, object: ObjectRef<'_>) -> bool {
        if object.tenant_id != self.tenant_id
            || object.object_id <= 0
            || check_read_base(self.domain, object.dn).is_err()
        {
            return false;
        }
        // check_read_base proves that only the leaf may contain escapes.
        // Compare from the DC end so an escaped comma cannot invent an OU.
        let mut parts = object.dn.rsplit(',');
        self.ou.rsplit(',').all(|rdn| {
            parts
                .next()
                .is_some_and(|part| part.eq_ignore_ascii_case(rdn))
        }) && parts.next().is_some()
            && safe_text(object.dn)
    }
}

// The shared GAL validator already checks length, syntax, UTF-8, controls,
// bidi and zero-width characters. Check additional invisible characters in
// escaped octets as well as literal text, without reparsing decoded escapes.
fn safe_text(dn: &str) -> bool {
    if !dn.contains('\\') {
        return !dn.chars().any(invisible);
    }
    let mut decoded = Vec::new();
    if decoded.try_reserve_exact(dn.len()).is_err() {
        return false;
    }
    let mut bytes = dn.bytes();
    while let Some(byte) = bytes.next() {
        if byte != b'\\' {
            decoded.push(byte);
            continue;
        }
        let Some(first) = bytes.next() else {
            return false;
        };
        if first.is_ascii_hexdigit() {
            let Some(second) = bytes.next() else {
                return false;
            };
            let pair = [first, second];
            let Some(value) = std::str::from_utf8(&pair)
                .ok()
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
            else {
                return false;
            };
            decoded.push(value);
        } else {
            decoded.push(first);
        }
    }
    std::str::from_utf8(&decoded).is_ok_and(|text| !text.chars().any(invisible))
}

fn invisible(c: char) -> bool {
    (c.is_whitespace() && c != ' ')
        || matches!(c,
            '\u{0600}'..='\u{0605}' | '\u{06dd}' | '\u{070f}' | '\u{0890}'..='\u{0891}'
            | '\u{08e2}' | '\u{115f}' | '\u{1160}' | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
            | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dn_depth_guard::MAX_DN_BYTES;
    use ldap3_proto::proto::{LdapDerefAliases::*, LdapFilter, LdapSearchScope::*};

    const POLICY: DerefAliasPolicyGuard<'static> = DerefAliasPolicyGuard {
        tenant_id: 7,
        user_id: 41,
        generation: 2,
        domain: "dc=example,dc=test",
        ou: "ou=People,dc=example,dc=test",
        max_hops: MAX_HOPS,
    };
    const USER: Actor = Actor {
        user_id: 41,
        domain_id: Some(7),
        generation: 2,
        guest: false,
        impersonated: false,
        agent: false,
    };
    const A: ObjectRef<'static> = ObjectRef {
        tenant_id: 7,
        object_id: 11,
        dn: "cn=first,ou=People,dc=example,dc=test",
    };
    const B: ObjectRef<'static> = ObjectRef {
        object_id: 12,
        dn: r"cn=second\, leaf,OU=PEOPLE,DC=example,dc=test",
        ..A
    };
    const C: ObjectRef<'static> = ObjectRef {
        object_id: 13,
        dn: "uid=last,ou=People,dc=example,dc=test",
        ..A
    };
    const SOURCE: DirectoryEntry<'static> = DirectoryEntry {
        object: A,
        visible: true,
        target: Some(B),
    };

    fn request(base: &str, scope: LdapSearchScope, aliases: LdapDerefAliases) -> LdapSearchRequest {
        LdapSearchRequest {
            base: base.into(),
            scope,
            aliases,
            sizelimit: 0,
            timelimit: 0,
            typesonly: false,
            filter: LdapFilter::Equality("cn".into(), "private assertion".into()),
            attrs: vec!["mail".into()],
        }
    }

    fn unexpected(_: ObjectRef<'_>) -> Option<DirectoryEntry<'_>> {
        panic!("unexpected directory lookup")
    }

    #[test]
    fn only_direct_current_tenant_user_before_lookup() {
        let req = request(A.dn, Base, Always);
        for actor in [
            Actor {
                guest: true,
                ..USER
            },
            Actor {
                impersonated: true,
                ..USER
            },
            Actor {
                agent: true,
                ..USER
            },
            Actor {
                domain_id: None,
                ..USER
            },
            Actor {
                domain_id: Some(8),
                ..USER
            },
            Actor {
                user_id: 42,
                ..USER
            },
            Actor {
                generation: 1,
                ..USER
            },
        ] {
            assert_eq!(
                POLICY.evaluate(actor, &req, SOURCE, unexpected),
                Err(InsufficentAccessRights)
            );
        }
        for (tenant_id, user_id, generation) in [(0, 41, 2), (7, -1, 2), (7, 41, 0)] {
            let policy = DerefAliasPolicyGuard {
                tenant_id,
                user_id,
                generation,
                ..POLICY
            };
            let actor = Actor {
                domain_id: Some(tenant_id),
                user_id,
                generation,
                ..USER
            };
            assert_eq!(
                policy.evaluate(actor, &req, SOURCE, unexpected),
                Err(InsufficentAccessRights)
            );
        }
    }

    #[test]
    fn rejects_bad_policy_even_when_no_links_would_be_followed() {
        let req = request(A.dn, Base, Never);
        for max_hops in [0, MAX_HOPS + 1, usize::MAX] {
            let policy = DerefAliasPolicyGuard { max_hops, ..POLICY };
            assert_eq!(
                policy.evaluate(USER, &req, SOURCE, unexpected),
                Err(UnwillingToPerform)
            );
        }
        for ou in [
            "",
            POLICY.domain,
            A.dn,
            "ou=People,dc=other",
            "ou=Private,dc=example,dc=test",
        ] {
            let policy = DerefAliasPolicyGuard { ou, ..POLICY };
            assert_eq!(
                policy.evaluate(USER, &req, SOURCE, unexpected),
                Err(UnwillingToPerform)
            );
        }
    }

    #[test]
    fn rfc_modes_distinguish_finding_base_from_searching() {
        for (aliases, finding, searching) in [
            (Never, false, false),
            (FindingBaseObj, true, false),
            (InSearching, false, true),
            (Always, true, true),
        ] {
            for (base, scope, follow) in [
                (A.dn, Base, finding),
                (POLICY.ou, OneLevel, searching),
                (POLICY.ou, Subtree, searching),
            ] {
                let req = request(base, scope, aliases.clone());
                let mut calls = 0;
                let result = POLICY.evaluate(USER, &req, SOURCE, |object| {
                    calls += 1;
                    Some(DirectoryEntry {
                        object,
                        visible: true,
                        target: None,
                    })
                });
                assert_eq!(calls, usize::from(follow));
                assert_eq!(
                    result,
                    Ok(if follow {
                        Resolution::Object {
                            object_id: B.object_id,
                        }
                    } else {
                        Resolution::KeepAlias
                    })
                );
                let ordinary = DirectoryEntry {
                    target: None,
                    ..SOURCE
                };
                assert_eq!(
                    POLICY.evaluate(USER, &req, ordinary, unexpected),
                    Ok(Resolution::Object {
                        object_id: A.object_id
                    })
                );
            }
        }
    }

    #[test]
    fn refuses_unrelated_base_unsupported_scope_and_ineligible_source() {
        for (base, scope) in [
            ("", Base),
            (B.dn, Base),
            (POLICY.ou, Base),
            (POLICY.domain, Subtree),
            (A.dn, OneLevel),
            (A.dn, Subtree),
            (POLICY.ou, Children),
            ("ou=Groups,dc=example,dc=test", OneLevel),
        ] {
            let req = request(base, scope, Always);
            assert_eq!(
                POLICY.evaluate(USER, &req, SOURCE, unexpected),
                Err(InsufficentAccessRights)
            );
        }
        let req = request(POLICY.ou, OneLevel, Never);
        for source in [
            DirectoryEntry {
                visible: false,
                ..SOURCE
            },
            DirectoryEntry {
                object: ObjectRef { tenant_id: 8, ..A },
                ..SOURCE
            },
            DirectoryEntry {
                object: ObjectRef { dn: POLICY.ou, ..A },
                ..SOURCE
            },
            DirectoryEntry {
                object: ObjectRef {
                    dn: "cn=first,ou=Groups,dc=example,dc=test",
                    ..A
                },
                ..SOURCE
            },
        ] {
            assert_eq!(
                POLICY.evaluate(USER, &req, source, unexpected),
                Err(AliasDereferencingProblem)
            );
        }
    }

    #[test]
    fn checks_every_edge_before_lookup_even_when_ids_or_names_look_local() {
        let req = request(POLICY.ou, Subtree, Always);
        for target in [
            ObjectRef { tenant_id: 8, ..C },
            ObjectRef { object_id: 0, ..C },
            ObjectRef {
                dn: "cn=x,ou=Groups,dc=example,dc=test",
                ..C
            },
            ObjectRef {
                dn: "cn=x,ou=People,dc=other,dc=test",
                ..C
            },
            ObjectRef {
                dn: "cn=x,ou=People,dc=child,dc=example,dc=test",
                ..C
            },
            ObjectRef {
                dn: r"cn=x\,ou=People,dc=example,dc=test",
                ..C
            },
            ObjectRef {
                dn: r"cn=x\,ou=People,ou=Groups,dc=example,dc=test",
                ..C
            },
            ObjectRef {
                dn: "cn=x+uid=y,ou=People,dc=example,dc=test",
                ..C
            },
        ] {
            let mut calls = 0;
            let result = POLICY.evaluate(USER, &req, SOURCE, |object| {
                calls += 1;
                Some(DirectoryEntry {
                    object,
                    visible: true,
                    target: Some(target),
                })
            });
            assert_eq!(result, Err(AliasDereferencingProblem));
            assert_eq!(calls, 1);
        }
    }

    #[test]
    fn refuses_invisible_literal_and_escaped_names_and_oversized_dns() {
        let req = request(A.dn, Base, Always);
        let oversized = "x".repeat(MAX_DN_BYTES);
        for name in [
            oversized.as_str(),
            "\0",
            "\u{85}",
            "\u{202e}",
            "\u{200b}",
            "\u{115f}",
            "\u{1160}",
            "\u{3164}",
            "\u{ffa0}",
            "\u{fe00}",
            "\u{fe0f}",
            "\u{e0100}",
            "\u{e0fff}",
            r"\E1\85\9F",
            r"\EF\B8\8F",
            r"\F3\A0\84\80",
            r"\00",
        ] {
            let dn = format!("cn=x{name},{}", POLICY.ou);
            let source = DirectoryEntry {
                target: Some(ObjectRef { dn: &dn, ..B }),
                ..SOURCE
            };
            assert_eq!(
                POLICY.evaluate(USER, &req, source, unexpected),
                Err(AliasDereferencingProblem)
            );
        }
    }

    #[test]
    fn missing_hidden_and_substituted_rows_have_one_data_free_failure() {
        let req = request(A.dn, Base, Always);
        let row = DirectoryEntry {
            object: B,
            target: Some(C),
            visible: true,
        };
        for response in [
            None,
            Some(DirectoryEntry {
                visible: false,
                ..row
            }),
            Some(DirectoryEntry {
                object: ObjectRef { tenant_id: 8, ..B },
                ..row
            }),
            Some(DirectoryEntry {
                object: ObjectRef { object_id: 13, ..B },
                ..row
            }),
            Some(DirectoryEntry {
                object: ObjectRef { dn: C.dn, ..B },
                ..row
            }),
        ] {
            let mut calls = 0;
            let result = POLICY.evaluate(USER, &req, SOURCE, |_| {
                calls += 1;
                response
            });
            assert_eq!(calls, 1);
            assert_eq!(format!("{result:?}"), "Err(AliasDereferencingProblem)");
        }
        let result = POLICY.evaluate(USER, &req, SOURCE, |object| {
            Some(DirectoryEntry {
                object,
                visible: true,
                target: None,
            })
        });
        assert_eq!(format!("{result:?}"), "Ok(Object(..))");
    }

    #[test]
    fn rejects_self_and_longer_cycles_before_revisiting_by_id_or_name() {
        let req = request(A.dn, Base, Always);
        let source = DirectoryEntry {
            target: Some(A),
            ..SOURCE
        };
        assert_eq!(
            POLICY.evaluate(USER, &req, source, unexpected),
            Err(LoopDetect)
        );
        for back in [
            A,
            ObjectRef {
                dn: r"cn=\66irst,ou=People,dc=example,dc=test",
                ..A
            },
            ObjectRef {
                dn: "CN=FIRST,OU=PEOPLE,DC=EXAMPLE,DC=TEST",
                ..C
            },
        ] {
            let mut calls = 0;
            let result = POLICY.evaluate(USER, &req, SOURCE, |object| {
                calls += 1;
                Some(DirectoryEntry {
                    object,
                    target: Some(back),
                    visible: true,
                })
            });
            assert_eq!(result, Err(LoopDetect));
            assert_eq!(calls, 1);
        }
    }

    #[test]
    fn exact_hop_limit_succeeds_and_next_edge_never_reaches_lookup() {
        let req = request(A.dn, Base, FindingBaseObj);
        let names: Vec<_> = (0..=MAX_HOPS)
            .map(|i| format!("cn=hop{i},{}", POLICY.ou))
            .collect();
        let targets: Vec<_> = names
            .iter()
            .enumerate()
            .map(|(i, dn)| ObjectRef {
                object_id: 100 + i as i64,
                dn,
                ..A
            })
            .collect();
        for max_hops in [1, MAX_HOPS] {
            let policy = DerefAliasPolicyGuard { max_hops, ..POLICY };
            for extra in [false, true] {
                let mut chain = targets.iter().copied().take(max_hops + usize::from(extra));
                let source = DirectoryEntry {
                    target: chain.next(),
                    ..SOURCE
                };
                let mut calls = 0;
                let result = policy.evaluate(USER, &req, source, |object| {
                    assert_eq!(object.object_id, targets[calls].object_id);
                    calls += 1;
                    Some(DirectoryEntry {
                        object,
                        visible: true,
                        target: chain.next(),
                    })
                });
                assert_eq!(calls, max_hops);
                if extra {
                    assert_eq!(result, Err(AdminLimitExceeded));
                } else {
                    assert_eq!(
                        result,
                        Ok(Resolution::Object {
                            object_id: targets[max_hops - 1].object_id
                        })
                    );
                }
            }
        }
    }
}
