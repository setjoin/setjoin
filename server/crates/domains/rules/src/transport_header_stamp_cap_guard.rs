//! Atomic SetHeader for one complete, expanded transport rule. Keep a Guard per
//! trusted rule generation across attempts and a Message per delivery across
//! rules. Restore lifecycle, limit and clock evidence before reuse. The caller
//! owns MIME decoding/unfolding, final serialization, signing and publication.
//! Never infer bindings, live policy or permissions from message content.
#![forbid(unsafe_code)]

use crate::authority::PIPELINE;
use crate::header_stamp_overwrite_guard::{self as overwrite, HeaderAction, Trigger};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

pub const MAX_HEADERS: usize = overwrite::MAX_ACTIONS;
/// Leave room for the shortest allowed field name and separator.
pub const MAX_VALUE_BYTES: usize = overwrite::MAX_LINE_BYTES - "X-A: ".len();
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub rule_id: i64,
    pub generation: Generation,
}

/// Both caps must be positive. A valid tightening lasts for this generation,
/// even if the proposed batch fails. Grants are checked fresh on every call.
#[derive(Clone, Copy)]
pub struct Limits {
    /// Gross writes per rule invocation, including repeated targets.
    pub max_headers: usize,
    /// Per unfolded value in UTF-8 octets. The full line must also fit.
    pub max_value_bytes: usize,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: Binding,
    /// Exact, case-insensitive, unreserved X- names from trusted configuration.
    pub allowlist: &'a [&'a str],
    pub limits: Limits,
}

impl<'a> Policy<'a> {
    fn validate(self, binding: Binding) -> Result<(Trigger, overwrite::Policy<'a>), Denial> {
        if self.binding != binding
            || !(1..=MAX_HEADERS).contains(&self.limits.max_headers)
            || !(1..=MAX_VALUE_BYTES).contains(&self.limits.max_value_bytes)
            || self.allowlist.is_empty()
        {
            return Err(Denial::InvalidPolicy);
        }
        let trigger = Trigger {
            tenant_id: binding.tenant_id,
            rule_id: binding.rule_id,
        };
        let grants = overwrite::Policy {
            tenant_id: binding.tenant_id,
            allowlist: self.allowlist,
        };
        // Validate every grant independently of message content before recording
        // a tightening. An empty edit on an empty block allocates nothing.
        overwrite::Guard::new(trigger.tenant_id, &mut Vec::new())
            .and_then(|mut check| check.apply(trigger, &grants, &[]))
            .map_err(|_| Denial::InvalidPolicy)?;
        Ok((trigger, grants))
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Enabled,
    Disabled,
    Revoked,
    Quarantined,
}

/// Report terminal evidence even if other state or policy is unavailable.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub state: Option<State>,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub policy: Option<Policy<'a>>,
}

/// Supply the entire rule in order. Values must already be decoded and unfolded.
#[derive(Clone, Copy)]
pub struct Batch<'a> {
    pub binding: Binding,
    pub stamps: &'a [(&'a str, &'a str)],
}

/// Fixed diagnostics only. Keep message, rule and policy data out of logs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Disabled,
    NotEnabled,
    InvalidClock,
    Forbidden,
    InvalidPolicy,
    HeaderCount,
    ValueTooLong,
    Header(overwrite::Denial),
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

// The overwrite guard already rejects controls except HTAB, bidi controls,
// fillers and variation selectors. Also exclude non-ASCII whitespace.
fn check_whitespace(value: &str) -> Result<(), Denial> {
    if value.chars().any(|c| !c.is_ascii() && c.is_whitespace()) {
        return Err(Denial::Header(overwrite::Denial::InvalidValue));
    }
    Ok(())
}

/// Keeps the overwrite guard's gross wire-byte budget across all rules.
pub struct Message<'a> {
    tenant_id: i64,
    edits: overwrite::Guard<'a>,
}

impl<'a> Message<'a> {
    pub fn new(tenant_id: i64, headers: &'a mut Vec<(String, String)>) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::InvalidBinding);
        }
        if headers.len() > overwrite::MAX_HEADERS {
            return Err(Denial::Header(overwrite::Denial::Limit));
        }
        for (_, value) in headers.iter() {
            if value.len() > overwrite::MAX_LINE_BYTES {
                return Err(Denial::Header(overwrite::Denial::Limit));
            }
            check_whitespace(value)?;
        }
        Ok(Self {
            tenant_id,
            edits: overwrite::Guard::new(tenant_id, headers).map_err(Denial::Header)?,
        })
    }
}

pub struct Guard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Limits,
    last_now: Option<i64>,
}

impl Guard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.rule_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: Limits {
                max_headers: MAX_HEADERS,
                max_value_bytes: MAX_VALUE_BYTES,
            },
            last_now: None,
        })
    }

    /// Clockless lifecycle feed. Stronger evidence can supersede a stop,
    /// but only a new generation can clear it.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.state == Some(State::Revoked), Denial::Revoked),
            (live.state == Some(State::Disabled), Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Use fresh sealed principals from one admission and trusted Unix seconds.
    /// Replace the first matching field and drop duplicates, or append if absent.
    /// Any denial leaves the message and its byte charge unchanged.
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
        // Misrouted traffic must neither suppress nor discover a matching stop.
        let observation = self.observe(live);
        if batch.binding != self.binding || message.tenant_id != self.binding.tenant_id {
            return Err(Denial::InvalidBinding);
        }
        observation?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || self.last_now.is_some_and(|last| now < last) {
            return Err(Denial::InvalidClock);
        }
        authorize(self.binding.tenant_id)?;
        if live.state != Some(State::Enabled) {
            return Err(Denial::NotEnabled);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        let (trigger, grants) = policy.validate(self.binding)?;
        let limits = policy.limits;

        // Valid restrictions survive a bad batch and cannot be relaxed on retry.
        self.held_floor.max_headers = self.held_floor.max_headers.min(limits.max_headers);
        self.held_floor.max_value_bytes =
            self.held_floor.max_value_bytes.min(limits.max_value_bytes);
        self.last_now = Some(now);

        if batch.stamps.is_empty() || batch.stamps.len() > self.held_floor.max_headers {
            return Err(Denial::HeaderCount);
        }
        let mut actions = Vec::new();
        actions
            .try_reserve_exact(batch.stamps.len())
            .map_err(|_| Denial::Header(overwrite::Denial::Capacity))?;
        for &(name, value) in batch.stamps {
            if value.len() > self.held_floor.max_value_bytes {
                return Err(Denial::ValueTooLong);
            }
            check_whitespace(value)?;
            actions.push(HeaderAction::SetHeader { name, value });
        }
        message
            .edits
            .apply(trigger, &grants, &actions)
            .map_err(Denial::Header)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use overwrite::Denial as Field;

    const RULE: Binding = Binding {
        tenant_id: 7,
        rule_id: 3,
        generation: Generation(4),
    };
    const LIMITS: Limits = Limits {
        max_headers: MAX_HEADERS,
        max_value_bytes: MAX_VALUE_BYTES,
    };
    const POLICY: Policy<'static> = Policy {
        binding: RULE,
        allowlist: &["X-Tag", "X-A"],
        limits: LIMITS,
    };
    const LIVE: Snapshot<'static> = Snapshot {
        binding: RULE,
        state: Some(State::Enabled),
        legal_hold: false,
        immutable: false,
        locked: false,
        policy: Some(POLICY),
    };
    const STAMP: (&str, &str) = ("x-TAG", "ok");
    const BATCH: Batch<'static> = Batch {
        binding: RULE,
        stamps: &[STAMP],
    };

    fn apply(
        guard: &mut Guard,
        live: &Snapshot<'_>,
        headers: &mut Vec<(String, String)>,
        stamps: &[(&str, &str)],
        now: i64,
    ) -> Result<(), Denial> {
        guard.evaluate(
            live,
            &mut Message::new(7, headers)?,
            Batch {
                binding: RULE,
                stamps,
            },
            now,
            |_| Ok(()),
        )
    }

    #[test]
    fn binding_precedes_fences_and_only_matching_evidence_can_stop_a_rule() -> Result<(), Denial> {
        for invalid in [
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
            assert_eq!(Guard::new(invalid).err(), Some(Denial::InvalidBinding));
        }
        let mut headers = Vec::new();
        let mut message = Message::new(7, &mut headers)?;
        let revoked = Snapshot {
            state: Some(State::Revoked),
            policy: None,
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..RULE
            },
            Binding { rule_id: 4, ..RULE },
            Binding {
                generation: Generation(5),
                ..RULE
            },
            Binding {
                generation: Generation(0),
                ..RULE
            },
        ] {
            let mut guard = Guard::new(RULE)?;
            let other = Snapshot { binding, ..revoked };
            assert_eq!(guard.observe(&other), Err(Denial::InvalidBinding));
            guard.observe(&LIVE)?;
            let wrong = Batch { binding, ..BATCH };
            assert_eq!(
                guard.evaluate(&revoked, &mut message, wrong, -1, |_| Err(
                    Denial::Forbidden
                )),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(guard.observe(&other), Err(Denial::InvalidBinding));
            assert_eq!(guard.observe(&LIVE), Err(Denial::Revoked));
        }
        let mut guard = Guard::new(RULE)?;
        let mut other_headers = Vec::new();
        let mut other = Message::new(8, &mut other_headers)?;
        assert_eq!(
            guard.evaluate(&LIVE, &mut other, BATCH, 0, |_| Ok(())),
            Err(Denial::InvalidBinding)
        );
        assert!(other_headers.is_empty());
        Ok(())
    }

    #[test]
    fn clockless_terminal_evidence_beats_auth_clock_policy_and_quarantine() -> Result<(), Denial> {
        let mut headers = Vec::new();
        let mut message = Message::new(7, &mut headers)?;
        let mut guard = Guard::new(RULE)?;
        let revoked = Snapshot {
            state: Some(State::Revoked),
            policy: None,
            ..LIVE
        };
        for (live, reason) in [
            (
                Snapshot {
                    state: Some(State::Disabled),
                    ..revoked
                },
                Denial::Disabled,
            ),
            (revoked, Denial::Revoked),
            (
                Snapshot {
                    locked: true,
                    ..revoked
                },
                Denial::Locked,
            ),
            (
                Snapshot {
                    immutable: true,
                    locked: true,
                    ..revoked
                },
                Denial::Immutable,
            ),
            (
                Snapshot {
                    legal_hold: true,
                    immutable: true,
                    locked: true,
                    ..revoked
                },
                Denial::LegalHold,
            ),
        ] {
            assert_eq!(
                guard.evaluate(&live, &mut message, BATCH, i64::MAX, |_| panic!(
                    "authorized too early"
                )),
                Err(reason)
            );
            let transient = Snapshot {
                state: Some(State::Quarantined),
                ..LIVE
            };
            assert_eq!(
                guard.evaluate(&transient, &mut message, BATCH, -1, |_| Err(
                    Denial::Forbidden
                )),
                Err(reason)
            );
            assert_eq!(guard.observe(&LIVE), Err(reason));
            assert_eq!(guard.last_now, None);
        }
        assert!(headers.is_empty());
        Ok(())
    }

    #[test]
    fn transient_state_invalid_clocks_and_denied_actors_do_not_poison_time() -> Result<(), Denial> {
        let mut guard = Guard::new(RULE)?;
        let mut headers = Vec::new();
        for now in [-1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                apply(&mut guard, &LIVE, &mut headers, &[STAMP], now),
                Err(Denial::InvalidClock)
            );
        }
        for state in [None, Some(State::Quarantined)] {
            let live = Snapshot { state, ..LIVE };
            assert_eq!(
                apply(&mut guard, &live, &mut headers, &[STAMP], 9),
                Err(Denial::NotEnabled)
            );
        }
        assert_eq!(
            guard.evaluate(&LIVE, &mut Message::new(7, &mut headers)?, BATCH, 9, |_| {
                Err(Denial::Forbidden)
            }),
            Err(Denial::Forbidden)
        );
        assert_eq!(guard.last_now, None);
        apply(&mut guard, &LIVE, &mut headers, &[STAMP], 0)?;
        apply(&mut guard, &LIVE, &mut headers, &[STAMP], 1)?;
        assert_eq!(
            apply(&mut guard, &LIVE, &mut headers, &[STAMP], 0),
            Err(Denial::InvalidClock)
        );
        assert_eq!(guard.last_now, Some(1));
        Ok(())
    }

    #[test]
    fn invalid_policy_never_advances_clock_or_installs_partial_limits() -> Result<(), Denial> {
        let mut guard = Guard::new(RULE)?;
        let mut headers = Vec::new();
        let tight = Policy {
            limits: Limits {
                max_headers: 1,
                max_value_bytes: 1,
            },
            ..POLICY
        };
        let mut reject = |policy: Option<Policy<'_>>| {
            let live = Snapshot { policy, ..LIVE };
            assert_eq!(
                apply(&mut guard, &live, &mut headers, &[STAMP], 9),
                Err(Denial::InvalidPolicy)
            );
            assert_eq!(guard.last_now, None);
        };
        reject(None);
        for binding in [
            Binding {
                generation: Generation(5),
                ..RULE
            },
            Binding {
                tenant_id: 8,
                ..RULE
            },
            Binding { rule_id: 2, ..RULE },
        ] {
            reject(Some(Policy { binding, ..tight }));
        }
        let oversized = format!("X-{}", "a".repeat(overwrite::MAX_NAME_BYTES));
        for allowlist in [
            &[][..],
            &["X-Tag", "X-*"],
            &["X-Tag", "Sender"],
            &[oversized.as_str()],
            &["X-A"; overwrite::MAX_ALLOWLIST_NAMES + 1],
        ] {
            reject(Some(Policy { allowlist, ..tight }));
        }
        for (max_headers, max_value_bytes) in [
            (0, 1),
            (MAX_HEADERS + 1, 1),
            (1, 0),
            (1, MAX_VALUE_BYTES + 1),
            (1, usize::MAX),
        ] {
            let limits = Limits {
                max_headers,
                max_value_bytes,
            };
            reject(Some(Policy { limits, ..POLICY }));
        }
        let live = Snapshot {
            policy: Some(tight),
            ..LIVE
        };
        assert_eq!(
            apply(&mut guard, &live, &mut headers, &[STAMP], i64::MAX),
            Err(Denial::InvalidClock)
        );
        assert_eq!(guard.last_now, None);
        assert!(headers.is_empty());
        apply(&mut guard, &LIVE, &mut headers, &[STAMP; MAX_HEADERS], 0)
    }

    #[test]
    fn counts_writes_before_deduplication_and_utf8_bytes_before_overwrite() -> Result<(), Denial> {
        let mut guard = Guard::new(RULE)?;
        let mut headers = vec![
            ("Received".into(), "first\ttrace".into()),
            ("X-Tag".into(), "old".into()),
            ("x-tag".into(), "shadow".into()),
        ];
        let limits = Limits {
            max_headers: 2,
            max_value_bytes: 3,
        };
        let live = Snapshot {
            policy: Some(Policy { limits, ..POLICY }),
            ..LIVE
        };
        let original = headers.clone();
        assert_eq!(
            apply(&mut guard, &live, &mut headers, &[STAMP; 3], 1),
            Err(Denial::HeaderCount)
        );
        // A looser snapshot cannot undo a valid tightening even after a denied batch.
        assert_eq!(
            apply(&mut guard, &LIVE, &mut headers, &[STAMP; 3], 2),
            Err(Denial::HeaderCount)
        );
        assert_eq!(
            apply(&mut guard, &LIVE, &mut headers, &[], 2),
            Err(Denial::HeaderCount)
        );
        assert_eq!(
            apply(&mut guard, &LIVE, &mut headers, &[STAMP, ("X-A", "éé")], 2),
            Err(Denial::ValueTooLong)
        );
        assert_eq!(headers, original);
        apply(
            &mut guard,
            &LIVE,
            &mut headers,
            &[STAMP, ("X-tag", "é\t")],
            2,
        )?;
        assert_eq!(
            headers,
            [
                ("Received".into(), "first\ttrace".into()),
                ("X-tag".into(), "é\t".into())
            ]
        );
        Ok(())
    }

    #[test]
    fn exact_x_grants_cannot_override_protected_fields_or_invalid_names() -> Result<(), Denial> {
        let mut guard = Guard::new(RULE)?;
        let mut headers = vec![("From".into(), "original".into())];
        let original = headers.clone();
        for name in [
            "fRoM",
            "sENDER",
            "dkim-Signature",
            "Authentication-Results",
            "ArC-Seal",
            "arc-future",
            "RECEIVED",
            "Content-Type",
            "X-Authentication-Results",
            "X-Setjoin-Trace",
            "X-Loop",
            "X-MS-Exchange-Organization-AuthAs",
        ] {
            let policy = Policy {
                allowlist: &["X-Tag", name],
                ..POLICY
            };
            let bad = Snapshot {
                policy: Some(policy),
                ..LIVE
            };
            assert_eq!(
                apply(&mut guard, &bad, &mut headers, &[STAMP], 1),
                Err(Denial::InvalidPolicy)
            );
            assert_eq!(
                apply(&mut guard, &LIVE, &mut headers, &[STAMP, (name, "new")], 1),
                Err(Denial::Header(Field::ProtectedHeader))
            );
        }
        for name in [
            "",
            "X-",
            "X--A",
            "X-*",
            " X-A",
            "X-A ",
            "X:A",
            "X-A\r\nBcc",
            "X-\0",
            "X-Á",
            "X-\tA",
        ] {
            assert_eq!(
                apply(&mut guard, &LIVE, &mut headers, &[STAMP, (name, "new")], 1),
                Err(Denial::Header(Field::InvalidName))
            );
        }
        for name in ["X-Ta", "X-Tag-Other"] {
            assert_eq!(
                apply(&mut guard, &LIVE, &mut headers, &[STAMP, (name, "new")], 1),
                Err(Denial::Header(Field::NotAllowed))
            );
        }
        assert_eq!(headers, original);
        Ok(())
    }

    #[test]
    fn injection_and_invisibles_reject_the_whole_batch_without_echo() -> Result<(), Denial> {
        let mut guard = Guard::new(RULE)?;
        let mut headers = Vec::new();
        let mut reject = |value: &str| {
            let result = apply(&mut guard, &LIVE, &mut headers, &[STAMP, ("X-A", value)], 1);
            assert_eq!(format!("{result:?}"), "Err(Header(InvalidValue))");
            assert!(headers.is_empty());
        };
        for value in [
            "",
            " \t",
            "a\r\n\tb",
            "private-rule\r\nBcc: private@example.test",
        ] {
            reject(value);
        }
        for c in ('\0'..='\u{1f}')
            .filter(|&c| c != '\t')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{a0}',
                '\u{ad}',
                '\u{34f}',
                '\u{61c}',
                '\u{115f}',
                '\u{1160}',
                '\u{180e}',
                '\u{2003}',
                '\u{200b}',
                '\u{200d}',
                '\u{200f}',
                '\u{2028}',
                '\u{2029}',
                '\u{202e}',
                '\u{202f}',
                '\u{2060}',
                '\u{2066}',
                '\u{2069}',
                '\u{3000}',
                '\u{3164}',
                '\u{feff}',
                '\u{ffa0}',
                '\u{e0001}',
            ])
        {
            reject(&format!("x{c}y"));
        }
        for original in ["x\r\ny", "x\u{a0}y", "x\u{3164}y"] {
            let mut fields = vec![("X-Tag".into(), original.into())];
            assert_eq!(
                apply(&mut guard, &LIVE, &mut fields, &[STAMP], 1),
                Err(Denial::Header(Field::InvalidValue))
            );
            assert_eq!(fields, [("X-Tag".into(), original.into())]);
        }
        Ok(())
    }

    #[test]
    fn whole_line_and_message_limits_survive_overwrites_across_rules() -> Result<(), Denial> {
        let mut headers = Vec::new();
        let mut message = Message::new(7, &mut headers)?;
        let mut guard = Guard::new(RULE)?;
        let full = "a".repeat(MAX_VALUE_BYTES);
        let too_long = Batch {
            stamps: &[("X-Tag", &full)],
            ..BATCH
        };
        assert_eq!(
            guard.evaluate(&LIVE, &mut message, too_long, 1, |_| Ok(())),
            Err(Denial::Header(Field::Limit))
        );
        let writes = [("X-A", full.as_str()); 16];
        guard.evaluate(
            &LIVE,
            &mut message,
            Batch {
                stamps: &writes,
                ..BATCH
            },
            1,
            |_| Ok(()),
        )?;
        let binding = Binding { rule_id: 9, ..RULE };
        let mut other = Guard::new(binding)?;
        let live = Snapshot {
            binding,
            policy: Some(Policy { binding, ..POLICY }),
            ..LIVE
        };
        // Each full field costs 1000 bytes. Finish the 16 KiB budget exactly.
        let tail = "b".repeat(377);
        let batch = Batch {
            binding,
            stamps: &[("X-A", &tail)],
        };
        other.evaluate(&live, &mut message, batch, 1, |_| Ok(()))?;
        assert_eq!(
            guard.evaluate(&LIVE, &mut message, BATCH, 1, |_| Ok(())),
            Err(Denial::Header(Field::Limit))
        );
        assert_eq!(headers, [("X-A".into(), tail)]);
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
