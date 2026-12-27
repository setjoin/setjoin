//! Atomic transport header edits. Keep one guard per trusted rule generation
//! and one message across all rules for a delivery. Feed lifecycle evidence
//! even when no edits are pending. The caller owns durable fences, decoding
//! and unfolding, final wire checks and signing.
#![forbid(unsafe_code)]

use crate::authority::PIPELINE;
pub use crate::header_mod_allowlist::HeaderModification;
use crate::header_stamp_overwrite_guard as fields;
pub use crate::transport_header_stamp_cap_guard::Binding;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

pub const MAX_HEADERS: usize = fields::MAX_ACTIONS;
pub const MAX_BYTES: usize = fields::MAX_ADDED_BYTES;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Both limits include earlier edits on this delivery. Count every operation,
/// including removals, and charge every write in full, including ": " and CRLF.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: Binding,
    pub max_headers: usize,
    pub max_bytes: usize,
    /// Exact ASCII case-insensitive X- names. Only names pinned at creation
    /// can be granted live. Dropping a grant lasts for this generation.
    pub allowlist: &'a [&'a str],
}

#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub disabled: bool,
    pub revoked: bool,
    pub quarantined: bool,
    pub policy: Option<Policy<'a>>,
}

/// Supply one entire expanded rule. Never derive its binding from the message.
#[derive(Clone, Copy)]
pub struct Batch<'a> {
    pub binding: Binding,
    pub edits: &'a [HeaderModification<'a>],
}

/// Content-free diagnostics, including on allocation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Disabled,
    Revoked,
    Quarantined,
    InvalidClock,
    Forbidden,
    InvalidPolicy,
    HeaderCount,
    HeaderBytes,
    NotAllowed,
    InvalidValue,
    Capacity,
    Header(fields::Denial),
}

fn contains(names: &[&str], name: &str) -> bool {
    names.iter().any(|pin| pin.eq_ignore_ascii_case(name))
}

// Reject reserved/protected header families strictly via the shared stamp
// guard, allowing only the exact non-security Classification Exchange header.
fn valid_pin(binding: Binding, name: &str) -> bool {
    const ALLOWED_EXCHANGE: &[&str] = &["X-MS-Exchange-Organization-Classification"];
    if name.len() > fields::MAX_NAME_BYTES {
        return false;
    }
    if ALLOWED_EXCHANGE
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(name))
    {
        return true;
    }
    validate_fields(binding, &mut Vec::new(), &[name]).is_ok()
}

// Empty edits run the shared field-name, line, block, control and invisible
// checks without modifying or copying the block. HTAB is valid unfolded text.
fn validate_fields(
    binding: Binding,
    headers: &mut Vec<(String, String)>,
    allowlist: &[&str],
) -> Result<(), Denial> {
    let tenant_id = binding.tenant_id;
    let trigger = fields::Trigger {
        tenant_id,
        rule_id: binding.rule_id,
    };
    let policy = fields::Policy {
        tenant_id,
        allowlist,
    };
    fields::Guard::new(tenant_id, headers)
        .and_then(|mut guard| guard.apply(trigger, &policy, &[]))
        .map_err(Denial::Header)?;
    if headers
        .iter()
        .any(|(_, value)| value.chars().any(|c| !c.is_ascii() && c.is_whitespace()))
    {
        return Err(Denial::InvalidValue);
    }
    Ok(())
}

struct Floor<'a> {
    max_headers: usize,
    max_bytes: usize,
    pins: Vec<&'a str>,
}

pub struct Guard<'a> {
    ceiling: Policy<'a>,
    held_floor: Floor<'a>,
    terminal: Option<Denial>,
    last_now: Option<i64>,
}

impl<'a> Guard<'a> {
    /// The ceiling comes from independent trusted configuration. An invalid
    /// pin rejects the entire policy, even if no edit currently targets it.
    pub fn new(binding: Binding, ceiling: Policy<'a>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.rule_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(binding, MAX_HEADERS, MAX_BYTES, |name| {
            valid_pin(binding, name)
        })?;
        let mut pins = Vec::new();
        pins.try_reserve_exact(ceiling.allowlist.len())
            .map_err(|_| Denial::Capacity)?;
        pins.extend_from_slice(ceiling.allowlist);
        Ok(Self {
            ceiling,
            held_floor: Floor {
                max_headers: ceiling.max_headers,
                max_bytes: ceiling.max_bytes,
                pins,
            },
            terminal: None,
            last_now: None,
        })
    }

    /// Clockless. Matching terminal evidence can raise but never clear a fence.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.ceiling.binding {
            return Err(Denial::InvalidBinding);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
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

    /// Use fresh sealed principals from the same admission and UTC Unix seconds.
    /// A denial never publishes partial edits or spends message budget.
    pub fn apply(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot<'_>,
        message: &mut Message<'_>,
        batch: Batch<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.evaluate(live, message, batch, now, |tenant| {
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
            .require_direct_user(tenant, |wanted| admin.global_any(wanted))
        })
    }

    fn evaluate(
        &mut self,
        live: &Snapshot<'_>,
        message: &mut Message<'_>,
        batch: Batch<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        // A misrouted batch cannot suppress a matching stop or learn its reason.
        let observation = self.observe(live);
        let binding = self.ceiling.binding;
        if batch.binding != binding || message.tenant_id != binding.tenant_id {
            return Err(Denial::InvalidBinding);
        }
        observation?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || self.last_now.is_some_and(|last| now < last) {
            return Err(Denial::InvalidClock);
        }
        authorize(binding.tenant_id)?;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(
            binding,
            self.ceiling.max_headers,
            self.ceiling.max_bytes,
            |name| contains(self.ceiling.allowlist, name),
        )?;

        // Commit validated restrictions together, even if the batch is refused.
        let floor = &mut self.held_floor;
        floor.max_headers = floor.max_headers.min(policy.max_headers);
        floor.max_bytes = floor.max_bytes.min(policy.max_bytes);
        floor.pins.retain(|name| contains(policy.allowlist, name));
        self.last_now = Some(now);
        message.edit(batch, floor)
    }
}

impl Policy<'_> {
    fn validate(
        self,
        binding: Binding,
        headers: usize,
        bytes: usize,
        permitted: impl Fn(&str) -> bool,
    ) -> Result<(), Denial> {
        if self.binding != binding
            || !(1..=headers).contains(&self.max_headers)
            || !(1..=bytes).contains(&self.max_bytes)
            || !(1..=fields::MAX_ALLOWLIST_NAMES).contains(&self.allowlist.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        for (index, &name) in self.allowlist.iter().enumerate() {
            if name.len() > fields::MAX_NAME_BYTES
                || !permitted(name)
                || self
                    .allowlist
                    .iter()
                    .take(index)
                    .any(|prior| prior.eq_ignore_ascii_case(name))
            {
                return Err(Denial::InvalidPolicy);
            }
        }
        Ok(())
    }
}

/// Keep the decoded block exclusively borrowed until all rules have run.
pub struct Message<'a> {
    tenant_id: i64,
    headers: &'a mut Vec<(String, String)>,
    count: usize,
    bytes: usize,
}

impl<'a> Message<'a> {
    pub fn new(tenant_id: i64, headers: &'a mut Vec<(String, String)>) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            headers,
            count: 0,
            bytes: 0,
        })
    }

    fn edit(&mut self, batch: Batch<'_>, floor: &Floor<'_>) -> Result<(), Denial> {
        use HeaderModification::{Append, Remove, Set};

        let count = self
            .count
            .checked_add(batch.edits.len())
            .filter(|&n| n <= floor.max_headers && !batch.edits.is_empty())
            .ok_or(Denial::HeaderCount)?;
        // A tightened gross budget also applies to removal-only batches.
        if self.bytes > floor.max_bytes {
            return Err(Denial::HeaderBytes);
        }
        let mut bytes = self.bytes;
        // A removal must never conceal an invalid original field.
        validate_fields(batch.binding, self.headers, &[])?;
        let mut staged = Vec::new();
        staged
            .try_reserve_exact(fields::MAX_HEADERS)
            .map_err(|_| Denial::Capacity)?;
        for (name, value) in self.headers.iter() {
            staged.push((copy(name)?, copy(value)?));
        }
        for &edit in batch.edits {
            let name = match edit {
                Set { name, .. } | Append { name, .. } | Remove { name } => name,
            };
            // Exact membership also enforces the validated pin syntax and exclusions.
            if name.len() > fields::MAX_NAME_BYTES || !contains(&floor.pins, name) {
                return Err(Denial::NotAllowed);
            }
            let value = match edit {
                Remove { .. } => {
                    staged.retain(|(key, _)| !key.eq_ignore_ascii_case(name));
                    continue;
                }
                Set { value, .. } | Append { value, .. } => value,
            };
            bytes = bytes
                .checked_add(name.len())
                .and_then(|n| n.checked_add(value.len()))
                .and_then(|n| n.checked_add(b": \r\n".len()))
                .filter(|&n| n <= floor.max_bytes)
                .ok_or(Denial::HeaderBytes)?;
            if value.len() > fields::MAX_LINE_BYTES {
                return Err(Denial::Header(fields::Denial::Limit));
            }
            if value.trim().is_empty() {
                return Err(Denial::InvalidValue);
            }
            let mut field = Some((copy(name)?, copy(value)?));
            if matches!(edit, Set { .. }) {
                staged.retain_mut(|existing| {
                    if !existing.0.eq_ignore_ascii_case(name) {
                        return true;
                    }
                    let Some(first) = field.take() else {
                        return false;
                    };
                    *existing = first;
                    true
                });
            }
            if let Some(new) = field {
                if staged.len() >= fields::MAX_HEADERS {
                    return Err(Denial::HeaderCount);
                }
                staged.push(new);
            }
            // Check each intermediate block before a later set/remove can hide it.
            validate_fields(batch.binding, &mut staged, &[])?;
        }
        *self.headers = staged;
        self.count = count;
        self.bytes = bytes;
        Ok(())
    }
}

fn copy(text: &str) -> Result<String, Denial> {
    let mut result = String::new();
    result
        .try_reserve_exact(text.len())
        .map_err(|_| Denial::Capacity)?;
    result.push_str(text);
    Ok(result)
}

// System column of admin-identity's private PERM_CLASSES, including shared reads.
// The parity test checks this projection against the canonical table.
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
    unconfined: bool,
    roles: usize,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(
        self,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let expected = "system";
        let [permission] = PIPELINE;
        if self.user.1 == Generation(0)
            || self.user != self.admin
            || self.domain != Some(tenant)
            || !self.direct
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SYSTEM_PERMISSIONS.len()
            || !self.permissions.contains(permission)
            || self.permissions.iter().any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
            // Another unrestricted role cannot widen an OU-only grant.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&PIPELINE))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use HeaderModification::{Append, Remove, Set};

    const RULE: Binding = Binding {
        tenant_id: 7,
        rule_id: 3,
        generation: Generation(4),
    };
    const POLICY: Policy<'static> = Policy {
        binding: RULE,
        max_headers: MAX_HEADERS,
        max_bytes: MAX_BYTES,
        allowlist: &["X-Tag", "X-A"],
    };
    const LIVE: Snapshot<'static> = Snapshot {
        binding: RULE,
        legal_hold: false,
        immutable: false,
        locked: false,
        disabled: false,
        revoked: false,
        quarantined: false,
        policy: Some(POLICY),
    };
    const WRITE: HeaderModification<'static> = Append {
        name: "X-A",
        value: "b",
    };
    const BATCH: Batch<'static> = Batch {
        binding: RULE,
        edits: &[WRITE],
    };

    fn run(
        guard: &mut Guard<'_>,
        message: &mut Message<'_>,
        live: Snapshot<'_>,
        edits: &[HeaderModification<'_>],
        now: i64,
    ) -> Result<(), Denial> {
        guard.evaluate(
            &live,
            message,
            Batch {
                binding: RULE,
                edits,
            },
            now,
            |_| Ok(()),
        )
    }

    #[test]
    fn stops_precede_authority_time_policy_and_quarantine() -> Result<(), Denial> {
        let mut guard = Guard::new(RULE, POLICY)?;
        let mut headers = Vec::new();
        let mut message = Message::new(7, &mut headers)?;
        let stop = Snapshot {
            revoked: true,
            quarantined: true,
            policy: None,
            ..LIVE
        };
        for (live, reason) in [
            (stop, Denial::Revoked),
            (
                Snapshot {
                    disabled: true,
                    ..stop
                },
                Denial::Disabled,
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
                    locked: true,
                    ..stop
                },
                Denial::Immutable,
            ),
            (
                Snapshot {
                    legal_hold: true,
                    immutable: true,
                    ..stop
                },
                Denial::LegalHold,
            ),
        ] {
            assert_eq!(
                guard.evaluate(&live, &mut message, BATCH, -1, |_| panic!()),
                Err(reason)
            );
            assert_eq!(guard.observe(&LIVE), Err(reason));
            assert_eq!(
                run(&mut guard, &mut message, stop, &[], i64::MAX),
                Err(reason)
            );
            assert_eq!(guard.last_now, None);
        }
        let mut guard = Guard::new(RULE, POLICY)?;
        assert_eq!(
            guard.observe(&Snapshot {
                disabled: true,
                ..stop
            }),
            Err(Denial::Disabled)
        );
        assert_eq!(guard.observe(&stop), Err(Denial::Disabled));
        Ok(())
    }

    #[test]
    fn binding_precedes_latches_and_misrouted_edits_cannot_hide_a_stop() -> Result<(), Denial> {
        let mut headers = Vec::new();
        let mut message = Message::new(7, &mut headers)?;
        for binding in [
            Binding {
                tenant_id: 0,
                ..RULE
            },
            Binding {
                rule_id: -1,
                ..RULE
            },
            Binding {
                generation: Generation(0),
                ..RULE
            },
        ] {
            assert_eq!(
                Guard::new(binding, Policy { binding, ..POLICY }).err(),
                Some(Denial::InvalidBinding)
            );
        }
        let stop = Snapshot {
            disabled: true,
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..RULE
            },
            Binding { rule_id: 4, ..RULE },
            Binding {
                generation: Generation(3),
                ..RULE
            },
        ] {
            let mut guard = Guard::new(RULE, POLICY)?;
            let wrong = Snapshot { binding, ..stop };
            assert_eq!(guard.observe(&wrong), Err(Denial::InvalidBinding));
            guard.observe(&LIVE)?;
            assert_eq!(
                guard.evaluate(
                    &stop,
                    &mut message,
                    Batch { binding, ..BATCH },
                    -1,
                    |_| panic!()
                ),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(guard.observe(&wrong), Err(Denial::InvalidBinding));
            assert_eq!(guard.observe(&LIVE), Err(Denial::Disabled));
        }
        let mut other = Vec::new();
        let mut guard = Guard::new(RULE, POLICY)?;
        assert_eq!(
            run(
                &mut guard,
                &mut Message::new(8, &mut other)?,
                LIVE,
                &[WRITE],
                0
            ),
            Err(Denial::InvalidBinding)
        );
        assert!(other.is_empty());
        Ok(())
    }

    #[test]
    fn invalid_evidence_never_tightens_or_advances_time() -> Result<(), Denial> {
        let mut guard = Guard::new(RULE, POLICY)?;
        let mut headers = Vec::new();
        let mut message = Message::new(7, &mut headers)?;
        let tight = Policy {
            max_headers: 1,
            max_bytes: 1,
            allowlist: &["X-Tag"],
            ..POLICY
        };
        let valid = Snapshot {
            policy: Some(tight),
            ..LIVE
        };
        for now in [-1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                run(&mut guard, &mut message, valid, &[WRITE], now),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!(
            guard.evaluate(&valid, &mut message, BATCH, 8, |_| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            run(
                &mut guard,
                &mut message,
                Snapshot {
                    quarantined: true,
                    ..valid
                },
                &[WRITE],
                8
            ),
            Err(Denial::Quarantined)
        );
        for policy in [
            None,
            Some(Policy {
                binding: Binding {
                    generation: Generation(5),
                    ..RULE
                },
                ..tight
            }),
            Some(Policy {
                max_headers: 0,
                ..tight
            }),
            Some(Policy {
                max_headers: MAX_HEADERS + 1,
                ..tight
            }),
            Some(Policy {
                max_bytes: 0,
                ..tight
            }),
            Some(Policy {
                max_bytes: usize::MAX,
                ..tight
            }),
            Some(Policy {
                allowlist: &[],
                ..tight
            }),
            Some(Policy {
                allowlist: &["X-Tag", "X-TAG"],
                ..tight
            }),
            Some(Policy {
                allowlist: &["X-Tag", "X-Other"],
                ..tight
            }),
            Some(Policy {
                allowlist: &["X-A"; fields::MAX_ALLOWLIST_NAMES + 1],
                ..tight
            }),
        ] {
            assert_eq!(
                run(
                    &mut guard,
                    &mut message,
                    Snapshot { policy, ..LIVE },
                    &[WRITE],
                    9
                ),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!(guard.last_now, None);
        run(&mut guard, &mut message, LIVE, &[WRITE; 2], 0)?;
        run(&mut guard, &mut message, LIVE, &[WRITE], 1)?;
        assert_eq!(
            run(&mut guard, &mut message, LIVE, &[WRITE], 0),
            Err(Denial::InvalidClock)
        );
        assert_eq!(message.count, 3);
        Ok(())
    }

    #[test]
    fn exact_pins_exclude_standard_and_reserved_families_even_for_removal() -> Result<(), Denial> {
        let mut guard = Guard::new(RULE, POLICY)?;
        let mut headers = vec![("From".into(), "original".into())];
        let mut message = Message::new(7, &mut headers)?;
        for name in [
            "aUthentication-Results",
            "Dkim-Signature",
            "ARC-Seal",
            "arc-future",
            "rEcEivEd",
            "From",
            "sEnder",
            "Return-Path",
            "Bcc",
            "X-Setjoin-Trace",
            "X-Authentication-Results",
            "X-MS-Exchange-Organization-*",
            "X-MS-Exchange-Organization-",
            "X-MS-Exchange-Other",
            "X-MS-Exchange-Organization--a",
            "X-*",
            "X-Tag ",
            "X-Tag:",
            "X-Tag\r\nBcc",
            "X-\tA",
            "X-Tag\0",
            "",
        ] {
            let policy = Policy {
                allowlist: &[name],
                ..POLICY
            };
            assert_eq!(Guard::new(RULE, policy).err(), Some(Denial::InvalidPolicy));
            for edit in [
                Set { name, value: "v" },
                Append { name, value: "v" },
                Remove { name },
            ] {
                assert_eq!(
                    run(&mut guard, &mut message, LIVE, &[WRITE, edit], 0),
                    Err(Denial::NotAllowed)
                );
            }
        }
        assert_eq!(message.count, 0);
        assert_eq!(headers, [("From".into(), "original".into())]);
        Ok(())
    }

    #[test]
    fn exchange_pins_must_be_exact_and_cannot_be_restored() -> Result<(), Denial> {
        const NAME: &str = "X-MS-Exchange-Organization-Classification";
        let policy = Policy {
            allowlist: &["X-A", "X-Tag", NAME],
            ..POLICY
        };
        let live = Snapshot {
            policy: Some(policy),
            ..LIVE
        };
        let write = Append {
            name: "x-ms-exchange-ORGANIZATION-classification",
            value: "blue",
        };
        let mut headers = Vec::new();
        let mut message = Message::new(7, &mut headers)?;
        let mut guard = Guard::new(RULE, POLICY)?;
        assert_eq!(
            run(&mut guard, &mut message, live, &[write], 5),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(
            run(&mut guard, &mut message, LIVE, &[write], 0),
            Err(Denial::NotAllowed)
        );
        let mut guard = Guard::new(RULE, policy)?;
        run(&mut guard, &mut message, live, &[write], 0)?;
        let other = Remove {
            name: "X-MS-Exchange-Organization-Classification-Suffix",
        };
        assert_eq!(
            run(&mut guard, &mut message, live, &[other], 0),
            Err(Denial::NotAllowed)
        );
        assert_eq!(
            run(&mut guard, &mut message, LIVE, &[write], 1),
            Err(Denial::NotAllowed)
        );
        assert_eq!(
            run(&mut guard, &mut message, live, &[Remove { name: NAME }], 2),
            Err(Denial::NotAllowed)
        );
        assert_eq!(headers.len(), 1);
        for protected in [
            "X-MS-Exchange-Organization-AuthAs",
            "X-MS-Exchange-Organization-SCL",
            "X-MS-Exchange-Organization-AuthSource",
            "X-MS-Exchange-Organization-Antispam-Report",
        ] {
            let p = Policy {
                allowlist: &[protected],
                ..POLICY
            };
            assert!(matches!(Guard::new(RULE, p), Err(Denial::InvalidPolicy)));
            let op = Set {
                name: protected,
                value: "spoof",
            };
            assert_eq!(
                run(&mut guard, &mut message, live, &[op], 2),
                Err(Denial::NotAllowed)
            );
        }
        Ok(())
    }

    #[test]
    fn reject_controls_invisibles_and_unicode_spaces_without_echo() -> Result<(), Denial> {
        let mut guard = Guard::new(RULE, POLICY)?;
        let mut headers = Vec::new();
        let mut message = Message::new(7, &mut headers)?;
        for c in ('\0'..='\u{1f}')
            .filter(|&c| c != '\t')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{a0}', '\u{ad}', '\u{34f}', '\u{61c}', '\u{115f}', '\u{1160}', '\u{180e}',
                '\u{2002}', '\u{200b}', '\u{200d}', '\u{200e}', '\u{2028}', '\u{2029}', '\u{202e}',
                '\u{202f}', '\u{2060}', '\u{2066}', '\u{2069}', '\u{3000}', '\u{3164}', '\u{feff}',
                '\u{ffa0}',
            ])
        {
            let text = format!("X-{c}A");
            let invalid = Policy {
                allowlist: &[&text],
                ..POLICY
            };
            assert_eq!(Guard::new(RULE, invalid).err(), Some(Denial::InvalidPolicy));
            let write = Set {
                name: "X-A",
                value: &text,
            };
            assert!(matches!(
                run(
                    &mut guard,
                    &mut message,
                    LIVE,
                    &[WRITE, write, Remove { name: "X-A" }],
                    0
                ),
                Err(Denial::Header(fields::Denial::InvalidValue) | Denial::InvalidValue)
            ));
        }
        let secret = Append {
            name: "X-A",
            value: "private\r\nBcc: hidden@example.test",
        };
        let result = run(&mut guard, &mut message, LIVE, &[WRITE, secret], 0);
        assert_eq!(format!("{result:?}"), "Err(Header(InvalidValue))");
        for value in ["", " \t"] {
            assert_eq!(
                run(
                    &mut guard,
                    &mut message,
                    LIVE,
                    &[Set { name: "X-A", value }],
                    0
                ),
                Err(Denial::InvalidValue)
            );
        }
        assert_eq!((message.count, message.bytes), (0, 0));
        assert!(headers.is_empty());
        Ok(())
    }

    #[test]
    fn gross_caps_survive_failed_edits_and_policy_relaxation() -> Result<(), Denial> {
        let mut guard = Guard::new(RULE, POLICY)?;
        let tight = Policy {
            max_headers: 3,
            max_bytes: 18,
            ..POLICY
        };
        let live = Snapshot {
            policy: Some(tight),
            ..LIVE
        };
        let mut headers = vec![
            ("X-a".into(), "first".into()),
            ("X-A".into(), "second".into()),
        ];
        let mut message = Message::new(7, &mut headers)?;
        assert_eq!(
            run(&mut guard, &mut message, live, &[WRITE; 4], 0),
            Err(Denial::HeaderCount)
        );
        assert_eq!(
            run(&mut guard, &mut message, LIVE, &[WRITE; 4], 0),
            Err(Denial::HeaderCount)
        );
        assert_eq!(
            run(&mut guard, &mut message, LIVE, &[], 0),
            Err(Denial::HeaderCount)
        );
        let set = Set {
            name: "X-A",
            value: "é\t",
        }; // ten bytes on the wire
        assert_eq!(
            run(&mut guard, &mut message, LIVE, &[set, set], 1),
            Err(Denial::HeaderBytes)
        );
        assert_eq!(message.headers.len(), 2);
        run(&mut guard, &mut message, LIVE, &[set], 1)?;
        assert_eq!(*message.headers, [("X-A".into(), "é\t".into())]);
        run(&mut guard, &mut message, LIVE, &[WRITE], 1)?;
        assert_eq!((message.count, message.bytes), (2, 18));
        assert_eq!(message.headers.len(), 2);
        assert_eq!(
            run(&mut guard, &mut message, LIVE, &[WRITE], 1),
            Err(Denial::HeaderBytes)
        );
        run(&mut guard, &mut message, LIVE, &[Remove { name: "x-a" }], 1)?;
        assert_eq!((message.count, message.bytes), (3, 18));
        assert_eq!(
            run(&mut guard, &mut message, LIVE, &[WRITE], 1),
            Err(Denial::HeaderCount)
        );
        assert!(headers.is_empty());
        Ok(())
    }

    #[test]
    fn tighter_bytes_cover_prior_writes_even_for_removal() -> Result<(), Denial> {
        let mut guard = Guard::new(RULE, POLICY)?;
        let mut headers = Vec::new();
        let mut message = Message::new(7, &mut headers)?;
        run(&mut guard, &mut message, LIVE, &[WRITE], 0)?;
        let tight = Snapshot {
            policy: Some(Policy {
                max_bytes: 7,
                ..POLICY
            }),
            ..LIVE
        };
        let remove = Remove { name: "X-A" };
        for live in [tight, LIVE] {
            assert_eq!(
                run(&mut guard, &mut message, live, &[remove], 1),
                Err(Denial::HeaderBytes)
            );
        }
        assert_eq!((message.count, message.bytes), (1, 8));
        assert_eq!(headers, [("X-A".into(), "b".into())]);
        Ok(())
    }

    #[test]
    fn creation_ceiling_rejects_partial_tightening() -> Result<(), Denial> {
        let ceiling = Policy {
            max_headers: 2,
            max_bytes: 16,
            ..POLICY
        };
        let mut guard = Guard::new(RULE, ceiling)?;
        let mut headers = Vec::new();
        let mut message = Message::new(7, &mut headers)?;
        for (max_headers, max_bytes) in [(3, 1), (1, 17)] {
            let policy = Policy {
                max_headers,
                max_bytes,
                ..POLICY
            };
            assert_eq!(
                run(
                    &mut guard,
                    &mut message,
                    Snapshot {
                        policy: Some(policy),
                        ..LIVE
                    },
                    &[WRITE],
                    9
                ),
                Err(Denial::InvalidPolicy)
            );
        }
        run(
            &mut guard,
            &mut message,
            Snapshot {
                policy: Some(ceiling),
                ..LIVE
            },
            &[WRITE; 2],
            0,
        )
    }

    #[test]
    fn original_and_intermediate_fields_must_be_valid_before_removal() -> Result<(), Denial> {
        let mut guard = Guard::new(RULE, POLICY)?;
        let remove = Remove { name: "X-A" };
        for value in ["a\r\nb", "x\u{3000}y", "x\u{3164}y"] {
            let mut headers = vec![("X-A".into(), value.into())];
            assert!(run(
                &mut guard,
                &mut Message::new(7, &mut headers)?,
                LIVE,
                &[remove],
                0
            )
            .is_err());
            assert_eq!(headers, [("X-A".into(), value.into())]);
        }
        let mut headers = Vec::new();
        let mut message = Message::new(7, &mut headers)?;
        let full = "a".repeat(fields::MAX_LINE_BYTES - "X-A: ".len());
        let long = format!("{full}a");
        let invalid = Append {
            name: "X-A",
            value: &long,
        };
        assert_eq!(
            run(&mut guard, &mut message, LIVE, &[invalid, remove], 0),
            Err(Denial::Header(fields::Denial::Limit))
        );
        let write = Append {
            name: "X-A",
            value: &full,
        };
        run(&mut guard, &mut message, LIVE, &[write; 16], 0)?;
        assert_eq!(
            run(&mut guard, &mut message, LIVE, &[write], 0),
            Err(Denial::HeaderBytes)
        );
        assert_eq!((message.count, message.bytes), (16, 16000));
        Ok(())
    }

    #[test]
    fn system_permissions_match_canonical_perm_classes() {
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
        assert_eq!(system, SYSTEM_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn direct_same_tenant_actor_requires_exact_system_grants_and_scope() -> Result<(), Denial> {
        let user = (ActorId::new(1).unwrap(), Generation(1));
        let classes = BTreeSet::from(["system".to_owned()]);
        let permissions = BTreeSet::from(["mail.pipeline".to_owned(), "users.read".to_owned()]);
        let access = Access {
            user,
            admin: user,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            unconfined: true,
            roles: 1,
            classes: Some(&classes),
            permissions: &permissions,
        };
        access.require_direct_user(7, |_| false)?;
        for limited in [
            Access { roles: 2, ..access },
            Access {
                admin_scope: None,
                ..access
            },
        ] {
            assert_eq!(
                limited.require_direct_user(7, |_| false),
                Err(Denial::Forbidden)
            );
            limited.require_direct_user(7, |wanted| wanted == ["mail.pipeline"])?;
        }
        let zero = (user.0, Generation(0));
        for bad in [
            Access {
                user: zero,
                admin: zero,
                ..access
            },
            Access {
                admin: (ActorId::new(2).unwrap(), user.1),
                ..access
            },
            Access {
                admin: (user.0, Generation(2)),
                ..access
            },
            Access {
                direct: false,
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
                admin_scope: Some(8),
                ..access
            },
            Access {
                unconfined: false,
                ..access
            },
            Access { roles: 0, ..access },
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
        ] {
            assert_eq!(bad.require_direct_user(7, |_| true), Err(Denial::Forbidden));
        }
        for extra in [
            "users.impersonate",
            "mail.pipeline.extra",
            "mail.security",
            "*",
        ] {
            let permissions = BTreeSet::from(["mail.pipeline".into(), extra.into()]);
            let bad = Access {
                permissions: &permissions,
                ..access
            };
            assert_eq!(bad.require_direct_user(7, |_| true), Err(Denial::Forbidden));
        }
        let permissions = BTreeSet::from(["users.read".into()]);
        let missing = Access {
            permissions: &permissions,
            ..access
        };
        assert_eq!(
            missing.require_direct_user(7, |_| true),
            Err(Denial::Forbidden)
        );
        Ok(())
    }
}
