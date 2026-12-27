//! Offline admission for a transport rule change. Serialize observations and
//! checks per binding. Supply the complete proposed tenant inventory under
//! the same lock as its independent count, policy and lifecycle evidence.
//! Persist fences, clock and reservations across retries. Publish only the
//! checked change against that revision and advance the inventory generation.
//! Delivery still enforces namespace grants, message budgets and signing.
#![forbid(unsafe_code)]

use crate::authority::PIPELINE;
use crate::header_size_cap_guard::{Error as HeaderError, HeaderBudget};
pub use crate::header_size_cap_guard::{HeaderModification, MAX_ACTIONS};
pub use crate::rule_eval_budget::MAX_RULES;
pub use crate::transport_header_stamp_cap_guard::Binding;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_REPLAYS: usize = 256;

pub const DKIM_SIGNATURE: u8 = 1;
pub const ARC: u8 = 2;
pub const RECEIVED: u8 = 4;
pub const AUTHENTICATION_RESULTS: u8 = 8;
pub const EXCHANGE_ORGANIZATION: u8 = 16;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    /// At least one protection must remain pinned across all snapshots.
    /// Omission never grants permission to edit a built-in protected field.
    pub protected_mask: u8,
    pub max_rules: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        protected_mask: DKIM_SIGNATURE
            | ARC
            | RECEIVED
            | AUTHENTICATION_RESULTS
            | EXCHANGE_ORGANIZATION,
        max_rules: MAX_RULES,
    };

    fn validate(self, ceiling: Self) -> Result<Self, Denial> {
        if self.protected_mask == 0
            || self.protected_mask & !ceiling.protected_mask != 0
            || !(1..=ceiling.max_rules).contains(&self.max_rules)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        Self {
            protected_mask: self.protected_mask & live.protected_mask,
            max_rules: self.max_rules.min(live.max_rules),
        }
        .validate(self)
    }
}

/// All expanded edits in order, including actions behind exceptions or stops.
/// Rules without header actions still count toward the inventory limit.
#[derive(Clone, Copy)]
pub struct Rule<'a> {
    pub binding: Binding,
    pub edits: &'a [HeaderModification<'a>],
}

#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub disabled: bool,
    pub revoked: bool,
    pub quarantined: bool,
    pub policy: Option<Policy>,
    pub rule_count: usize,
    pub rules: &'a [Rule<'a>],
}

#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    /// Server-issued identity bound to the exact proposal and immutable
    /// exclusive expiry. Keep both stable across retries.
    pub operation_sha256: [u8; 32],
    pub expires_at: i64,
}

/// Closed diagnostics only. No rule, field, actor or operation data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Disabled,
    Revoked,
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidRequest,
    RuleLimit,
    InvalidInventory,
    ProtectedHeader,
    InvalidHeader,
    Replay,
    Capacity,
}

// System column of admin-identity's private PERM_CLASSES, including shared
// reads. The parity test checks both additions and removals.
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
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global_pipeline: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        let [permission] = PIPELINE;
        if !self.direct
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || self.domain != Some(tenant)
            // Never combine an OU-only grant with another unrestricted role.
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global_pipeline
            || self.classes.is_none_or(|c| c.len() != 1 || !c.contains("system"))
            || self.permissions.len() > SYSTEM_PERMISSIONS.len()
            || !self.permissions.contains(permission)
            || self.permissions.contains("users.impersonate")
            || self.permissions.iter().any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn authorize(user: &UserPrincipal, admin: &AdminPrincipal, tenant: i64) -> Result<(), Denial> {
    Access {
        user: (user.user(), user.generation()),
        admin: (admin.actor(), admin.generation()),
        domain: user.domain_id(),
        direct: !user.is_guest()
            && user.impersonator().is_none()
            && user.agent_grant_id().is_none(),
        admin_scope: admin.enforced_domain_scope(),
        roles: admin.role_group_ids().len(),
        unconfined: admin.is_unconfined(),
        global_pipeline: admin.global_any(&PIPELINE),
        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        permissions: admin.permissions(),
    }
    .require_direct_user(tenant)
}

struct Reservation {
    key: CtOutput<Sha256>,
    expires_at: i64,
}

pub struct Guard {
    binding: Binding,
    ceiling: Policy,
    held_floor: Policy,
    terminal: Option<Denial>,
    last_now: i64,
    used: Vec<Reservation>,
}

impl Guard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.rule_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(Policy::MAX)?;
        Ok(Self {
            binding,
            ceiling,
            held_floor: ceiling,
            terminal: None,
            last_now: 0,
            used: Vec::new(),
        })
    }

    /// Clockless. Feed known stops even when the policy or inventory read fails.
    /// Only stronger evidence can supersede a stop within this generation.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.compromised, Denial::Compromised),
            (live.disabled, Denial::Disabled),
            (live.revoked, Denial::Revoked),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Use fresh sealed principals from one admission and trusted Unix seconds.
    /// Success reserves this operation until its expiry.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot<'_>,
        request: Request,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_with(live, request, now, |tenant| authorize(user, admin, tenant))
    }

    fn check_with(
        &mut self,
        live: &Snapshot<'_>,
        request: Request,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        let policy = live
            .policy
            .ok_or(Denial::InvalidPolicy)?
            .validate(self.ceiling)?;
        // A disjoint snapshot must neither tighten other limits nor evict keys.
        // Valid restrictions survive even a denied proposal.
        self.held_floor = self.held_floor.intersect(policy)?;
        self.last_now = now;
        self.used.retain(|entry| entry.expires_at > now);

        let key = CtOutput::<Sha256>::new(request.operation_sha256.into());
        if key == CtOutput::new([0; 32].into())
            || request.expires_at <= now
            || request.expires_at > MAX_UNIX_SECONDS
        {
            return Err(Denial::InvalidRequest);
        }
        if self.used.iter().any(|entry| entry.key == key) {
            return Err(Denial::Replay);
        }
        check_inventory(live, self.held_floor.max_rules)?;
        if self.used.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        self.used.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.used.push(Reservation {
            key,
            expires_at: request.expires_at,
        });
        Ok(())
    }
}

fn check_inventory(live: &Snapshot<'_>, max_rules: usize) -> Result<(), Denial> {
    if live.rule_count > max_rules || live.rules.len() > max_rules {
        return Err(Denial::RuleLimit);
    }
    if live.rules.len() != live.rule_count {
        return Err(Denial::InvalidInventory);
    }
    let mut found = false;
    for (index, rule) in live.rules.iter().enumerate() {
        let binding = rule.binding;
        if binding.tenant_id != live.binding.tenant_id
            || binding.generation != live.binding.generation
        {
            return Err(Denial::InvalidBinding);
        }
        if binding.rule_id <= 0 || live.rules.iter().take(index).any(|r| r.binding == binding) {
            return Err(Denial::InvalidInventory);
        }
        found |= binding == live.binding;
        check_edits(rule.edits)?;
    }
    if !found {
        return Err(Denial::InvalidInventory);
    }
    Ok(())
}

fn check_edits(edits: &[HeaderModification<'_>]) -> Result<(), Denial> {
    use HeaderModification::{Append, Remove, Set};
    // Enforce the shared, unconditional security and trace families even for
    // appends (a duplicate can shadow a trusted field). This also bounds the
    // action count and every name and value before further inspection.
    HeaderBudget::default()
        .admit(edits)
        .map_err(|error| match error {
            HeaderError::ForbiddenHeader => Denial::ProtectedHeader,
            _ => Denial::InvalidHeader,
        })?;
    for &edit in edits {
        let (name, value) = match edit {
            Set { name, value } | Append { name, value } => (name, value),
            Remove { name } => (name, ""),
        };
        let valid_name = name
            .split('-')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric()));
        if !valid_name || value.chars().any(ambiguous) {
            return Err(Denial::InvalidHeader);
        }
    }
    Ok(())
}

// HeaderBudget already rejects controls and bidi overrides. Also exclude
// non-ASCII whitespace, format controls, fillers and variation selectors.
fn ambiguous(c: char) -> bool {
    (!c.is_ascii() && c.is_whitespace())
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{06dd}' | '\u{070f}'
            | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}' | '\u{2060}'..='\u{206f}'
            | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
}

#[cfg(test)]
mod tests {
    use super::*;
    use HeaderModification::{Append, Remove, Set};

    const BINDING: Binding = Binding {
        tenant_id: 7,
        rule_id: 9,
        generation: Generation(11),
    };
    const SAFE: HeaderModification<'static> = Remove { name: "X-Team-Tag" };
    const RULE: Rule<'static> = Rule {
        binding: BINDING,
        edits: &[SAFE],
    };
    const OTHER: Rule<'static> = Rule {
        binding: Binding {
            rule_id: 10,
            ..BINDING
        },
        edits: &[],
    };
    const LIVE: Snapshot<'static> = Snapshot {
        binding: BINDING,
        legal_hold: false,
        immutable: false,
        locked: false,
        compromised: false,
        disabled: false,
        revoked: false,
        quarantined: false,
        policy: Some(Policy::MAX),
        rule_count: 1,
        rules: &[RULE],
    };
    const REQUEST: Request = Request {
        binding: BINDING,
        operation_sha256: [1; 32],
        expires_at: 20,
    };
    const NEXT: Request = Request {
        operation_sha256: [2; 32],
        expires_at: 40,
        ..REQUEST
    };

    fn run(
        guard: &mut Guard,
        live: Snapshot<'_>,
        request: Request,
        now: i64,
    ) -> Result<(), Denial> {
        guard.check_with(&live, request, now, |_| Ok(()))
    }

    #[test]
    fn invalid_bindings_and_ceiling_expansion_fail_closed() -> Result<(), Denial> {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                rule_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                Guard::new(binding, Policy::MAX),
                Err(Denial::InvalidBinding)
            ));
        }
        for (protected_mask, max_rules) in [(0, 1), (ARC | 128, 1), (ARC, 0), (ARC, MAX_RULES + 1)]
        {
            let policy = Policy {
                protected_mask,
                max_rules,
            };
            assert!(matches!(
                Guard::new(BINDING, policy),
                Err(Denial::InvalidPolicy)
            ));
        }
        let ceiling = Policy {
            protected_mask: DKIM_SIGNATURE | ARC,
            max_rules: 3,
        };
        let mut guard = Guard::new(BINDING, ceiling)?;
        for (protected_mask, max_rules) in [(ARC | RECEIVED, 1), (ARC, 4), (0, 1), (ARC, 0)] {
            let live = Snapshot {
                policy: Some(Policy {
                    protected_mask,
                    max_rules,
                }),
                ..LIVE
            };
            assert_eq!(
                run(&mut guard, live, REQUEST, 10),
                Err(Denial::InvalidPolicy)
            );
        }
        assert!(guard.held_floor == ceiling);
        run(
            &mut guard,
            Snapshot {
                policy: Some(ceiling),
                ..LIVE
            },
            REQUEST,
            0,
        )
    }

    #[test]
    fn foreign_request_or_snapshot_cannot_read_or_latch_stops() -> Result<(), Denial> {
        let stopped = Snapshot {
            disabled: true,
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            OTHER.binding,
            Binding {
                generation: Generation(12),
                ..BINDING
            },
        ] {
            let mut guard = Guard::new(BINDING, Policy::MAX)?;
            let foreign = Request { binding, ..REQUEST };
            assert_eq!(
                run(&mut guard, stopped, foreign, 0),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(
                guard.observe(&Snapshot { binding, ..stopped }),
                Err(Denial::InvalidBinding)
            );
            let quarantine = Snapshot {
                quarantined: true,
                ..LIVE
            };
            assert_eq!(
                run(&mut guard, quarantine, foreign, 0),
                Err(Denial::InvalidBinding)
            );
            run(&mut guard, LIVE, REQUEST, 0)?;
            assert_eq!(guard.observe(&stopped), Err(Denial::Disabled));
            assert_eq!(
                run(&mut guard, LIVE, foreign, 0),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(
                run(&mut guard, Snapshot { binding, ..LIVE }, REQUEST, 0),
                Err(Denial::InvalidBinding)
            );
        }
        Ok(())
    }

    #[test]
    fn clockless_observations_only_raise_terminal_priority() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        let stop = Snapshot {
            policy: None,
            revoked: true,
            quarantined: true,
            ..LIVE
        };
        assert_eq!(
            guard.check_with(&stop, REQUEST, -1, |_| Err(Denial::Forbidden)),
            Err(Denial::Revoked)
        );
        for (live, denial) in [
            (
                Snapshot {
                    disabled: true,
                    ..stop
                },
                Denial::Disabled,
            ),
            (
                Snapshot {
                    compromised: true,
                    ..stop
                },
                Denial::Compromised,
            ),
            (
                Snapshot {
                    locked: true,
                    ..stop
                },
                Denial::Locked,
            ),
            (
                Snapshot {
                    immutable: true,
                    ..stop
                },
                Denial::Immutable,
            ),
            (
                Snapshot {
                    legal_hold: true,
                    ..stop
                },
                Denial::LegalHold,
            ),
        ] {
            assert_eq!(guard.observe(&live), Err(denial));
            assert_eq!(guard.observe(&stop), Err(denial));
            assert_eq!(run(&mut guard, LIVE, REQUEST, 0), Err(denial));
        }
        Ok(())
    }

    #[test]
    fn authorization_precedes_quarantine_and_all_validation() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        let quarantine = Snapshot {
            quarantined: true,
            ..LIVE
        };
        for (live, now) in [
            (quarantine, 0),
            (LIVE, -1),
            (
                Snapshot {
                    policy: None,
                    ..LIVE
                },
                0,
            ),
            (
                Snapshot {
                    rule_count: usize::MAX,
                    ..LIVE
                },
                0,
            ),
            (
                Snapshot {
                    policy: Some(Policy {
                        max_rules: 1,
                        protected_mask: ARC,
                    }),
                    ..LIVE
                },
                5,
            ),
        ] {
            assert_eq!(
                guard.check_with(&live, REQUEST, now, |_| Err(Denial::Forbidden)),
                Err(Denial::Forbidden)
            );
        }
        guard.observe(&quarantine)?;
        assert_eq!(
            run(&mut guard, quarantine, REQUEST, 0),
            Err(Denial::Quarantined)
        );
        assert!(guard.held_floor == Policy::MAX);
        run(&mut guard, LIVE, REQUEST, 0)
    }

    #[test]
    fn stale_policy_cannot_restore_mask_or_rule_slots_after_denial() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        let two = Snapshot {
            rule_count: 2,
            rules: &[RULE, OTHER],
            ..LIVE
        };
        let tight = Policy {
            protected_mask: ARC | RECEIVED,
            max_rules: 1,
        };
        let live = Snapshot {
            policy: Some(tight),
            ..two
        };
        assert_eq!(run(&mut guard, live, REQUEST, 1), Err(Denial::RuleLimit));
        assert_eq!(run(&mut guard, two, REQUEST, 2), Err(Denial::RuleLimit));
        run(&mut guard, LIVE, REQUEST, 2)?;
        assert!(guard.held_floor == tight);
        let policy = Policy {
            protected_mask: RECEIVED | DKIM_SIGNATURE,
            ..Policy::MAX
        };
        run(
            &mut guard,
            Snapshot {
                policy: Some(policy),
                ..LIVE
            },
            NEXT,
            3,
        )?;
        assert_eq!(guard.held_floor.protected_mask, RECEIVED);
        assert_eq!(guard.held_floor.max_rules, 1);
        Ok(())
    }

    #[test]
    fn disjoint_policy_and_bad_clock_preserve_floor_clock_and_keys() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        let held = Policy {
            protected_mask: ARC | DKIM_SIGNATURE,
            max_rules: 2,
        };
        run(
            &mut guard,
            Snapshot {
                policy: Some(held),
                ..LIVE
            },
            REQUEST,
            5,
        )?;
        let tighter = Policy {
            protected_mask: ARC,
            max_rules: 1,
        };
        let disjoint = Policy {
            protected_mask: RECEIVED,
            max_rules: 1,
        };
        for (policy, now, denial) in [
            (Some(disjoint), 30, Denial::InvalidPolicy),
            (None, 30, Denial::InvalidPolicy),
            (Some(tighter), i64::MAX, Denial::InvalidClock),
            (Some(tighter), -1, Denial::InvalidClock),
            (Some(tighter), 4, Denial::InvalidClock),
        ] {
            let live = Snapshot { policy, ..LIVE };
            assert_eq!(run(&mut guard, live, NEXT, now), Err(denial));
            assert!(guard.held_floor == held);
            assert_eq!(guard.last_now, 5);
            assert_eq!(guard.used.len(), 1);
        }
        assert_eq!(run(&mut guard, LIVE, REQUEST, 5), Err(Denial::Replay));
        run(&mut guard, LIVE, NEXT, 5)
    }

    #[test]
    fn no_mask_permits_stripping_replacing_or_shadowing_protected_fields() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        for name in [
            "DkiM-SigNATure",
            "arc-seal",
            "ARC-Message-Signature",
            "aRc-AuThentication-Results",
            "ARC-Future-Extension",
            "rEcEiVeD",
            "Authentication-RESULTS",
            "X-ms-Exchange-Organization-AuthAs",
            "x-MS-exchange-organization-Classification",
        ] {
            for edit in [
                Remove { name },
                Set { name, value: "ok" },
                Append { name, value: "ok" },
            ] {
                let edits = [SAFE, edit];
                let rules = [
                    RULE,
                    Rule {
                        edits: &edits,
                        ..OTHER
                    },
                ];
                let live = Snapshot {
                    policy: Some(Policy {
                        protected_mask: ARC,
                        ..Policy::MAX
                    }),
                    rule_count: 2,
                    rules: &rules,
                    ..LIVE
                };
                assert_eq!(
                    run(&mut guard, live, REQUEST, 0),
                    Err(Denial::ProtectedHeader)
                );
            }
        }
        // No denied batch consumed the operation or published a partial edit.
        let edits = [
            Set {
                name: "X-Team-Label",
                value: "Review",
            },
            Append {
                name: "X-Team-Comment",
                value: "Prüfung",
            },
            SAFE,
        ];
        let rules = [Rule {
            edits: &edits,
            ..RULE
        }];
        run(
            &mut guard,
            Snapshot {
                rules: &rules,
                ..LIVE
            },
            REQUEST,
            0,
        )
    }

    #[test]
    fn malformed_or_ambiguous_edits_are_refused_without_normalization() {
        use crate::header_size_cap_guard::{MAX_LINE_BYTES, MAX_NAME_BYTES};
        for name in [
            "",
            " Received",
            "Received ",
            "DKIM-Signature:",
            "X-*",
            "X--Tag",
            "ARC_Seal",
            &"a".repeat(MAX_NAME_BYTES + 1),
        ] {
            assert_eq!(check_edits(&[Remove { name }]), Err(Denial::InvalidHeader));
        }
        for c in [
            '\r',
            '\n',
            '\u{000c}',
            '\u{00a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{2009}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let text = format!("X-{c}Tag");
            for edit in [
                Remove { name: &text },
                Set {
                    name: "X-Tag",
                    value: &text,
                },
                Append {
                    name: "X-Tag",
                    value: &text,
                },
            ] {
                assert_eq!(check_edits(&[edit]), Err(Denial::InvalidHeader));
            }
        }
        let oversized = Set {
            name: "X-A",
            value: &"a".repeat(MAX_LINE_BYTES),
        };
        assert_eq!(check_edits(&[oversized]), Err(Denial::InvalidHeader));
        assert_eq!(
            check_edits(&[SAFE; MAX_ACTIONS + 1]),
            Err(Denial::InvalidHeader)
        );
        assert_eq!(check_edits(&[SAFE; MAX_ACTIONS]), Ok(()));
    }

    #[test]
    fn full_inventory_must_cover_the_target_once_in_one_revision() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        for (rule_count, rules) in [
            (0, &[][..]),
            (1, &[OTHER]),
            (2, &[RULE]),
            (2, &[RULE, RULE]),
            (
                2,
                &[
                    RULE,
                    Rule {
                        binding: Binding {
                            rule_id: 0,
                            ..BINDING
                        },
                        ..OTHER
                    },
                ],
            ),
        ] {
            let live = Snapshot {
                rule_count,
                rules,
                ..LIVE
            };
            assert_eq!(
                run(&mut guard, live, REQUEST, 0),
                Err(Denial::InvalidInventory)
            );
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..OTHER.binding
            },
            Binding {
                generation: Generation(12),
                ..OTHER.binding
            },
        ] {
            let rules = [RULE, Rule { binding, ..OTHER }];
            let live = Snapshot {
                rule_count: 2,
                rules: &rules,
                ..LIVE
            };
            assert_eq!(
                run(&mut guard, live, REQUEST, 0),
                Err(Denial::InvalidBinding)
            );
        }
        run(
            &mut guard,
            Snapshot {
                rule_count: 2,
                rules: &[OTHER, RULE],
                ..LIVE
            },
            REQUEST,
            0,
        )
    }

    #[test]
    fn replay_is_per_key_and_expired_requests_stay_closed() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        for request in [
            Request {
                operation_sha256: [0; 32],
                ..REQUEST
            },
            Request {
                expires_at: i64::MAX,
                ..REQUEST
            },
            Request {
                expires_at: 0,
                ..REQUEST
            },
        ] {
            assert_eq!(
                run(&mut guard, LIVE, request, 0),
                Err(Denial::InvalidRequest)
            );
        }
        run(&mut guard, LIVE, REQUEST, 0)?;
        run(&mut guard, LIVE, NEXT, 0)?;
        assert_eq!(run(&mut guard, LIVE, REQUEST, 1), Err(Denial::Replay));
        assert_eq!(run(&mut guard, LIVE, NEXT, 20), Err(Denial::Replay));
        assert_eq!(guard.used.len(), 1);
        assert_eq!(
            run(&mut guard, LIVE, REQUEST, 19),
            Err(Denial::InvalidClock)
        );
        assert_eq!(
            run(&mut guard, LIVE, REQUEST, 20),
            Err(Denial::InvalidRequest)
        );
        Ok(())
    }

    #[test]
    fn full_cache_fails_closed_until_expiry() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        for n in 0..MAX_REPLAYS {
            let mut key = [3; 32];
            key[0] = u8::try_from(n).unwrap();
            run(
                &mut guard,
                LIVE,
                Request {
                    operation_sha256: key,
                    ..REQUEST
                },
                0,
            )?;
        }
        assert_eq!(run(&mut guard, LIVE, NEXT, 19), Err(Denial::Capacity));
        run(&mut guard, LIVE, NEXT, 20)?;
        assert_eq!(guard.used.len(), 1);
        Ok(())
    }

    #[test]
    fn only_one_direct_tenant_system_role_can_admit_a_rule() -> Result<(), Denial> {
        let user = (ActorId::new(1).unwrap(), Generation(2));
        let classes = BTreeSet::from(["system".into()]);
        let permissions = BTreeSet::from(["mail.pipeline".into()]);
        let access = Access {
            user,
            admin: user,
            domain: Some(BINDING.tenant_id),
            direct: true,
            admin_scope: Some(BINDING.tenant_id),
            roles: 1,
            unconfined: true,
            global_pipeline: false,
            classes: Some(&classes),
            permissions: &permissions,
        };
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        assert_ne!(user.1, BINDING.generation);
        guard.check_with(&LIVE, REQUEST, 0, |tenant| {
            access.require_direct_user(tenant)
        })?;
        let zero = (user.0, Generation(0));
        for bad in [
            Access {
                user: zero,
                admin: zero,
                ..access
            },
            Access {
                admin: (user.0, BINDING.generation),
                ..access
            },
            Access {
                admin: (ActorId::new(2).unwrap(), user.1),
                ..access
            },
            Access {
                domain: None,
                ..access
            },
            Access {
                domain: Some(8),
                ..access
            },
            Access {
                direct: false,
                ..access
            },
            Access {
                admin_scope: None,
                ..access
            },
            Access {
                admin_scope: Some(8),
                ..access
            },
            Access { roles: 0, ..access },
            Access { roles: 2, ..access },
            Access {
                unconfined: false,
                ..access
            },
            Access {
                global_pipeline: true,
                ..access
            },
            Access {
                classes: None,
                ..access
            },
            Access {
                classes: Some(&BTreeSet::new()),
                ..access
            },
            Access {
                classes: Some(&BTreeSet::from(["security".into()])),
                ..access
            },
            Access {
                classes: Some(&BTreeSet::from(["system".into(), "audit".into()])),
                ..access
            },
            Access {
                permissions: &BTreeSet::from(["users.read".into()]),
                ..access
            },
        ] {
            assert_eq!(
                bad.require_direct_user(BINDING.tenant_id),
                Err(Denial::Forbidden)
            );
        }
        for extra in ["users.impersonate", "mail.security", "*", "unknown"] {
            let permissions = BTreeSet::from(["mail.pipeline".into(), extra.into()]);
            let bad = Access {
                permissions: &permissions,
                ..access
            };
            assert_eq!(
                bad.require_direct_user(BINDING.tenant_id),
                Err(Denial::Forbidden)
            );
        }
        let all = SYSTEM_PERMISSIONS.iter().map(|p| (*p).to_owned()).collect();
        Access {
            permissions: &all,
            ..access
        }
        .require_direct_user(BINDING.tenant_id)
    }

    #[test]
    fn system_grants_match_the_canonical_permission_classes() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let system: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"system\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(system.len(), SYSTEM_PERMISSIONS.len());
        assert_eq!(system, SYSTEM_PERMISSIONS.iter().copied().collect());
    }
}
