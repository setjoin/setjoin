//! Stateless admission for replacing one tenant's password policy. Use fresh
//! principals from the same session. The writer must repeat the check against
//! locked policy and authority, then persist the change and audit atomically.
//! Never pass credentials here or include the optional note in diagnostics.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPermissionProof, AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;
use unicode_properties::{GeneralCategory, GeneralCategoryGroup, UnicodeGeneralCategory};

const WRITE: [&str; 2] = ["identity.write", "access.policy_write"];
pub const MAX_NOTE_BYTES: usize = 1024;

/// The account writer accepts at most 72 UTF-8 bytes. Even an ASCII password
/// cannot satisfy a longer minimum. History matches the LDAP change guard.
pub const MAX_MIN_LENGTH: i32 = 72;
pub const MAX_HISTORY_DEPTH: i32 = 24;

/// Mandatory baseline for both stored floors and requested replacements.
pub const PLATFORM_FLOOR: Policy = Policy {
    min_length: 12,
    history_depth: 5,
    lockout_threshold: 5,
    max_age_days: 90,
    breach_check: true,
};

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    /// Unicode scalar values.
    pub min_length: i32,
    pub history_depth: i32,
    /// Failed attempts until lockout. Zero would disable lockout.
    pub lockout_threshold: i32,
    /// Zero would disable expiry.
    pub max_age_days: i32,
    pub breach_check: bool,
}

impl Policy {
    fn valid(self) -> bool {
        (PLATFORM_FLOOR.min_length..=MAX_MIN_LENGTH).contains(&self.min_length)
            && (PLATFORM_FLOOR.history_depth..=MAX_HISTORY_DEPTH).contains(&self.history_depth)
            && (1..=PLATFORM_FLOOR.lockout_threshold).contains(&self.lockout_threshold)
            && (1..=PLATFORM_FLOOR.max_age_days).contains(&self.max_age_days)
            && self.breach_check
    }

    // Both operands must already be valid. A shorter lifetime or fewer
    // attempts strengthens policy. No dimension can compensate for another.
    fn meets(self, floor: Self) -> bool {
        self.min_length >= floor.min_length
            && self.history_depth >= floor.history_depth
            && self.lockout_threshold <= floor.lockout_threshold
            && self.max_age_days <= floor.max_age_days
    }
}

/// Complete, server-resolved policy for the stored tenant. The current
/// policy also acts as a floor so a prior strengthening cannot be undone.
pub struct Snapshot {
    pub tenant_id: i64,
    pub tenant_floor: Policy,
    pub current: Policy,
}

pub struct Change<'a> {
    pub tenant_id: i64,
    pub proposed: Policy,
    pub note: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    InvalidNote,
    Unavailable,
    Downgrade,
}

fn valid_note(note: &str) -> bool {
    if note.is_empty() || note.len() > MAX_NOTE_BYTES {
        return false;
    }
    let mut visible = false;
    for c in note.chars() {
        // Some default ignorables are letters or marks, outside Other.
        if matches!(
            c,
            '\u{034f}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
                | '\u{180b}'..='\u{180f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{ffa0}' | '\u{e0100}'..='\u{e0fff}'
        ) || matches!(
            c.general_category(),
            GeneralCategory::LineSeparator | GeneralCategory::ParagraphSeparator
        ) {
            return false;
        }
        match c.general_category_group() {
            GeneralCategoryGroup::Other => return false,
            GeneralCategoryGroup::Separator | GeneralCategoryGroup::Mark => {}
            _ => visible = true,
        }
    }
    visible
}

struct Writer<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    scope: Option<i64>,
    unconfined: bool,
    role_count: usize,
    enforced_classes: Option<&'a BTreeSet<String>>,
}

impl Writer<'_> {
    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        if tenant <= 0
            || self.domain != Some(tenant)
            || self.guest
            || self.impersonated
            || self.agent
            || self.user.1 == Generation(0)
            || self.user != self.admin
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize<P>(
        &self,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
        require_any: impl FnOnce(&[&str]) -> Option<P>,
    ) -> Result<P, Denial> {
        self.require_direct_user(tenant)?;
        if self.scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.role_count == 0
            || self
                .enforced_classes
                .is_some_and(|classes| classes.len() != 1 || !classes.contains("security"))
        {
            return Err(Denial::Forbidden);
        }
        // The permission union loses assignment reach. With multiple roles
        // an unrelated unconfined grant cannot lift an OU-only permission.
        let single_domain = self.scope.is_some() && self.role_count == 1;
        if !single_domain && !global_any(&WRITE) {
            return Err(Denial::Forbidden);
        }
        require_any(&WRITE).ok_or(Denial::Forbidden)
    }
}

/// Resolve the complete snapshot only after checking the target, writer and
/// proposal. Return None from the lookup on missing, partial or stale data.
/// Success approves exactly this proposal, without retaining the note.
pub fn admit(
    user: &UserPrincipal,
    admin: &AdminPrincipal,
    change: Change<'_>,
    lookup: impl FnOnce(&AdminPermissionProof, i64) -> Option<Snapshot>,
) -> Result<(), Denial> {
    let writer = Writer {
        user: (user.user(), user.generation()),
        admin: (admin.actor(), admin.generation()),
        domain: user.domain_id(),
        guest: user.is_guest(),
        impersonated: user.impersonator().is_some(),
        agent: user.agent_grant_id().is_some(),
        scope: admin.enforced_domain_scope(),
        unconfined: admin.is_unconfined(),
        role_count: admin.role_group_ids().len(),
        enforced_classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
    };
    let proof = writer.authorize(
        change.tenant_id,
        |keys| admin.global_any(keys),
        |keys| admin.require_any_permission(keys).ok(),
    )?;
    check(change, |tenant| lookup(&proof, tenant))
}

fn check(change: Change<'_>, lookup: impl FnOnce(i64) -> Option<Snapshot>) -> Result<(), Denial> {
    let proposed = change.proposed;
    if !proposed.valid() {
        return Err(Denial::InvalidPolicy);
    }
    if change.note.is_some_and(|note| !valid_note(note)) {
        return Err(Denial::InvalidNote);
    }
    let live = lookup(change.tenant_id).ok_or(Denial::Unavailable)?;
    if live.tenant_id != change.tenant_id {
        return Err(Denial::Forbidden);
    }
    if !live.tenant_floor.valid() || !live.current.valid() {
        return Err(Denial::Unavailable);
    }
    if !proposed.meets(live.tenant_floor) || !proposed.meets(live.current) {
        return Err(Denial::Downgrade);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TENANT: i64 = 17;
    const STRICT: Policy = Policy {
        min_length: 16,
        history_depth: 10,
        lockout_threshold: 3,
        max_age_days: 60,
        breach_check: true,
    };

    fn writer() -> Writer<'static> {
        let principal = (ActorId::new(7).unwrap(), Generation(2));
        Writer {
            user: principal,
            admin: principal,
            domain: Some(TENANT),
            guest: false,
            impersonated: false,
            agent: false,
            scope: Some(TENANT),
            unconfined: true,
            role_count: 1,
            enforced_classes: None,
        }
    }

    fn allowed(writer: &Writer<'_>, permission: &str, global: &str) -> bool {
        writer
            .authorize(
                TENANT,
                |keys| keys.contains(&global),
                |keys| keys.contains(&permission).then_some(()),
            )
            .is_ok()
    }

    #[test]
    fn direct_session_and_tenant_checked_before_permissions() {
        let (actor, generation) = writer().user;
        for invalid in [
            Writer {
                guest: true,
                ..writer()
            },
            Writer {
                impersonated: true,
                ..writer()
            },
            Writer {
                agent: true,
                ..writer()
            },
            Writer {
                domain: None,
                ..writer()
            },
            Writer {
                domain: Some(18),
                ..writer()
            },
            Writer {
                scope: Some(18),
                ..writer()
            },
            Writer {
                admin: (ActorId::new(8).unwrap(), generation),
                ..writer()
            },
            Writer {
                admin: (actor, Generation(1)),
                ..writer()
            },
            Writer {
                user: (actor, Generation(0)),
                admin: (actor, Generation(0)),
                ..writer()
            },
        ] {
            assert_eq!(
                invalid.authorize::<()>(
                    TENANT,
                    |_| panic!("global lookup"),
                    |_| panic!("permission lookup")
                ),
                Err(Denial::Forbidden)
            );
        }
        for tenant in [0, -1] {
            let invalid = Writer {
                domain: Some(tenant),
                scope: None,
                ..writer()
            };
            assert_eq!(
                invalid.authorize(tenant, |_| true, |_| Some(())),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn only_policy_writers_with_exact_enforced_security_class() {
        for key in [
            "users.password_reset",
            "users.create",
            "system.config",
            "system.upgrade",
            "access.policy_read",
            "identity.write.extra",
            "identity.*",
            "security.write",
            "Identity.write",
            "access.policy_write ",
            "audit.export",
            "",
        ] {
            assert!(!allowed(&writer(), key, key));
        }
        for key in ["identity.write", "access.policy_write"] {
            for (classes, expected) in [
                (vec!["security"], true),
                (vec![], false),
                (vec!["system"], false),
                (vec!["audit"], false),
                (vec!["Security"], false),
                (vec!["security", "system"], false),
            ] {
                let classes = classes.into_iter().map(String::from).collect();
                let admin = Writer {
                    enforced_classes: Some(&classes),
                    ..writer()
                };
                assert_eq!(allowed(&admin, key, key), expected);
            }
        }
    }

    #[test]
    fn an_unrelated_unrestricted_role_cannot_lift_an_ou_grant() {
        for key in ["identity.write", "access.policy_write"] {
            assert!(allowed(&writer(), key, ""));
            assert!(!allowed(
                &Writer {
                    unconfined: false,
                    ..writer()
                },
                key,
                ""
            ));
            assert!(!allowed(
                &Writer {
                    role_count: 0,
                    ..writer()
                },
                key,
                key
            ));
            for (scope, role_count) in [(None, 1), (None, 2), (Some(TENANT), 2)] {
                let admin = Writer {
                    scope,
                    role_count,
                    ..writer()
                };
                assert!(!allowed(&admin, key, "users.read"));
                assert!(allowed(&admin, key, key));
            }
        }
    }

    fn change(proposed: Policy) -> Change<'static> {
        Change {
            tenant_id: TENANT,
            proposed,
            note: None,
        }
    }

    fn live(tenant_floor: Policy, current: Policy) -> Snapshot {
        Snapshot {
            tenant_id: TENANT,
            tenant_floor,
            current,
        }
    }

    #[test]
    fn admits_equality_and_strengthening_to_the_limits() {
        let strongest = Policy {
            min_length: 72,
            history_depth: 24,
            lockout_threshold: 1,
            max_age_days: 1,
            breach_check: true,
        };
        for (floor, proposed) in [
            (PLATFORM_FLOOR, PLATFORM_FLOOR),
            (PLATFORM_FLOOR, STRICT),
            (STRICT, strongest),
            (strongest, strongest),
        ] {
            assert_eq!(
                check(change(proposed), |tenant| {
                    assert_eq!(tenant, TENANT);
                    Some(live(floor, floor))
                }),
                Ok(())
            );
        }
    }

    #[test]
    fn a_single_weaker_dimension_fails_against_either_floor() {
        for proposed in [
            Policy {
                min_length: 15,
                history_depth: 24,
                ..STRICT
            },
            Policy {
                history_depth: 9,
                ..STRICT
            },
            Policy {
                lockout_threshold: 4,
                ..STRICT
            },
            Policy {
                max_age_days: 61,
                ..STRICT
            },
        ] {
            for snapshot in [live(STRICT, PLATFORM_FLOOR), live(PLATFORM_FLOOR, STRICT)] {
                assert_eq!(
                    check(change(proposed), |_| Some(snapshot)),
                    Err(Denial::Downgrade)
                );
            }
        }
    }

    #[test]
    fn malformed_or_weak_inputs_never_clamp_or_fall_back() {
        for invalid in [
            Policy {
                min_length: 11,
                ..STRICT
            },
            Policy {
                min_length: 73,
                ..STRICT
            },
            Policy {
                history_depth: 4,
                ..STRICT
            },
            Policy {
                history_depth: 25,
                ..STRICT
            },
            Policy {
                lockout_threshold: 0,
                ..STRICT
            },
            Policy {
                lockout_threshold: 6,
                ..STRICT
            },
            Policy {
                max_age_days: 0,
                ..STRICT
            },
            Policy {
                max_age_days: 91,
                ..STRICT
            },
            Policy {
                max_age_days: i32::MIN,
                ..STRICT
            },
            Policy {
                history_depth: i32::MAX,
                ..STRICT
            },
            Policy {
                breach_check: false,
                ..STRICT
            },
        ] {
            assert_eq!(
                check(change(invalid), |_| panic!("policy lookup")),
                Err(Denial::InvalidPolicy)
            );
            for snapshot in [live(invalid, STRICT), live(STRICT, invalid)] {
                assert_eq!(
                    check(change(STRICT), |_| Some(snapshot)),
                    Err(Denial::Unavailable)
                );
            }
        }
        assert_eq!(check(change(STRICT), |_| None), Err(Denial::Unavailable));
        let foreign = Snapshot {
            tenant_id: 18,
            ..live(STRICT, STRICT)
        };
        assert_eq!(
            check(change(STRICT), |_| Some(foreign)),
            Err(Denial::Forbidden)
        );
    }

    #[test]
    fn optional_notes_are_single_line_byte_bounded_and_absent_from_outcomes() {
        fn with_note(note: &str) -> Change<'_> {
            Change {
                note: Some(note),
                ..change(STRICT)
            }
        }
        let full = "é".repeat(MAX_NOTE_BYTES / 2);
        for note in ["private note", "变更", &full] {
            let result = check(with_note(note), |_| Some(live(STRICT, STRICT)));
            assert_eq!(format!("{result:?}"), "Ok(())");
        }
        for note in ["", "   ", "\u{301}", &format!("{full}x")] {
            assert_eq!(
                check(with_note(note), |_| panic!("policy lookup")),
                Err(Denial::InvalidNote)
            );
        }
        for c in [
            '\0',
            '\t',
            '\n',
            '\r',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{200b}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{e0100}',
            '\u{e01ef}',
            '\u{e0fff}',
        ] {
            let note = format!("private{c}note");
            let result = check(with_note(&note), |_| panic!("policy lookup"));
            assert_eq!(format!("{result:?}"), "Err(InvalidNote)");
        }
    }
}
