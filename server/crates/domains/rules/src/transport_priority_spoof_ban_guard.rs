//! Apply to the complete decoded, unfolded header block after rule expansion,
//! before signing. Supply trusted envelope evidence and keep one serialized
//! guard per rule revision across deliveries and retries. The caller owns
//! durable reservations and lifecycle fences. Stop on lost history or denial.
#![forbid(unsafe_code)]

use crate::authority::PIPELINE;
use crate::header_stamp_guard;
use crate::rule_action_throttle::{
    MAX_DELIVERIES_PER_HOUR, MAX_DELIVERIES_PER_TRIGGER, WINDOW_SECONDS,
};
pub use crate::transport_header_stamp_cap_guard::Binding;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
pub const LOW: u8 = 1;
pub const NORMAL: u8 = 2;
pub const HIGH: u8 = 4;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    /// Bitmask of permitted *output* tiers. Absent priority means NORMAL.
    pub allowed_tiers: u8,
    pub max_urgent_recipients: usize,
    /// Expanded envelope deliveries in a rolling hour for this binding.
    pub max_urgent_per_hour: usize,
    pub allow_authenticated_external_urgent: bool,
}

impl Policy {
    pub const MAX: Self = Self {
        allowed_tiers: LOW | NORMAL | HIGH,
        max_urgent_recipients: MAX_DELIVERIES_PER_TRIGGER,
        max_urgent_per_hour: MAX_DELIVERIES_PER_HOUR,
        allow_authenticated_external_urgent: true,
    };

    fn validate(self, ceiling: Self) -> Result<Self, Denial> {
        if self.allowed_tiers == 0
            || self.allowed_tiers & !ceiling.allowed_tiers != 0
            || !(1..=ceiling.max_urgent_recipients).contains(&self.max_urgent_recipients)
            || !(1..=ceiling.max_urgent_per_hour).contains(&self.max_urgent_per_hour)
            || (self.allow_authenticated_external_urgent
                && !ceiling.allow_authenticated_external_urgent)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        Self {
            allowed_tiers: self.allowed_tiers & live.allowed_tiers,
            max_urgent_recipients: self.max_urgent_recipients.min(live.max_urgent_recipients),
            max_urgent_per_hour: self.max_urgent_per_hour.min(live.max_urgent_per_hour),
            allow_authenticated_external_urgent: self.allow_authenticated_external_urgent
                && live.allow_authenticated_external_urgent,
        }
        .validate(self)
    }
}

/// Classify unknown or unverified origins as unauthenticated. A purported
/// internal From or Authentication-Results header grants no trust.
#[derive(Clone, Copy)]
pub enum Sender {
    AuthenticatedInternal,
    AuthenticatedExternal,
    UnauthenticatedExternal,
}

#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub disabled: bool,
    pub revoked: bool,
    pub quarantined: bool,
    pub policy: Option<Policy>,
    pub sender: Sender,
    pub bulk: bool,
    /// Independent count before filtering or collapsing duplicates.
    pub header_count: usize,
    /// Expanded envelope count including blind copies and repeated destinations.
    pub recipient_count: usize,
}

#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    /// Server-issued digest bound to this message, binding and issue time.
    /// Retries must retain both fields. Operations expire after one hour.
    pub operation_sha256: [u8; 32],
    pub issued_at: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Disposition {
    Unchanged,
    StrippedUrgency,
}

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
    InvalidClock,
    InvalidPolicy,
    InvalidRequest,
    InvalidInventory,
    InvalidHeader,
    DuplicateHeader,
    ConflictingPriority,
    TierDenied,
    BulkLimit,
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
    urgent_deliveries: usize,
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

    /// Clockless lifecycle feed. Matching stops persist until a new revision.
    /// Quarantine is transient and only reported to authorized callers.
    pub fn observe(&mut self, live: &Snapshot) -> Result<(), Denial> {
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

    /// Supply fresh principals from one session and trusted Unix seconds.
    /// A denial leaves all headers intact. Success consumes the operation.
    pub fn apply(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot,
        request: Request,
        headers: &mut Vec<(String, String)>,
        now: i64,
    ) -> Result<Disposition, Denial> {
        self.apply_with(live, request, headers, now, |tenant| {
            authorize(user, admin, tenant)
        })
    }

    fn apply_with(
        &mut self,
        live: &Snapshot,
        request: Request,
        headers: &mut Vec<(String, String)>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<Disposition, Denial> {
        if request.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        let policy = live
            .policy
            .ok_or(Denial::InvalidPolicy)?
            .validate(self.ceiling)?;
        let floor = self.held_floor.intersect(policy)?;
        // Charge a full hour from admission, even for a delayed operation.
        let expires_at = now
            .checked_add(WINDOW_SECONDS)
            .filter(|&end| now >= self.last_now && now >= 0 && end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidClock)?;

        // Only a valid intersection and clock may tighten limits or evict keys.
        self.held_floor = floor;
        self.last_now = now;
        self.used.retain(|entry| entry.expires_at > now);

        let key = CtOutput::<Sha256>::new(request.operation_sha256.into());
        if key == CtOutput::new([0; 32].into())
            || !(0..=now).contains(&request.issued_at)
            || now
                .checked_sub(request.issued_at)
                .is_none_or(|age| age >= WINDOW_SECONDS)
        {
            return Err(Denial::InvalidRequest);
        }
        if self.used.iter().any(|entry| entry.key == key) {
            return Err(Denial::Replay);
        }
        if headers.len() != live.header_count
            || !(1..=MAX_DELIVERIES_PER_TRIGGER).contains(&live.recipient_count)
        {
            return Err(Denial::InvalidInventory);
        }
        let (tier, bulk) = inspect(headers)?;
        let trusted = match live.sender {
            Sender::AuthenticatedInternal => true,
            Sender::AuthenticatedExternal => floor.allow_authenticated_external_urgent,
            Sender::UnauthenticatedExternal => false,
        };
        let strip = tier == HIGH && (!trusted || live.bulk || bulk);
        let output = if strip { NORMAL } else { tier };
        if floor.allowed_tiers & output == 0 {
            return Err(Denial::TierDenied);
        }
        let urgent_deliveries = if output == HIGH {
            live.recipient_count
        } else {
            0
        };
        self.reserve(Reservation {
            key,
            expires_at,
            urgent_deliveries,
        })?;
        if strip {
            headers.retain(|(name, _)| priority_field(name).is_none());
            Ok(Disposition::StrippedUrgency)
        } else {
            Ok(Disposition::Unchanged)
        }
    }

    fn reserve(&mut self, entry: Reservation) -> Result<(), Denial> {
        if entry.urgent_deliveries > 0 {
            let total = self
                .used
                .iter()
                .try_fold(entry.urgent_deliveries, |sum, prior| {
                    sum.checked_add(prior.urgent_deliveries)
                        .ok_or(Denial::BulkLimit)
                })?;
            if entry.urgent_deliveries > self.held_floor.max_urgent_recipients
                || total > self.held_floor.max_urgent_per_hour
            {
                return Err(Denial::BulkLimit);
            }
        }
        if self.used.len() >= MAX_DELIVERIES_PER_HOUR {
            return Err(Denial::Capacity);
        }
        self.used.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.used.push(entry);
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Field {
    XPriority = 1,
    Importance = 2,
    Priority = 4,
    MsPriority = 8,
}

// Use the same list for validation and removal so no alternate urgent
// representation survives a downgrade.
fn priority_field(name: &str) -> Option<Field> {
    [
        ("X-Priority", Field::XPriority),
        ("Importance", Field::Importance),
        ("Priority", Field::Priority),
        ("X-MSMail-Priority", Field::MsPriority),
    ]
    .into_iter()
    .find_map(|(key, field)| key.eq_ignore_ascii_case(name).then_some(field))
}

fn parse_tier(field: Field, value: &str) -> Result<u8, Denial> {
    let choices: &[(&str, u8)] = match field {
        Field::XPriority => &[
            ("1", HIGH),
            ("1 (Highest)", HIGH),
            ("2", HIGH),
            ("2 (High)", HIGH),
            ("3", NORMAL),
            ("3 (Normal)", NORMAL),
            ("4", LOW),
            ("4 (Low)", LOW),
            ("5", LOW),
            ("5 (Lowest)", LOW),
        ],
        Field::Importance | Field::MsPriority => {
            &[("high", HIGH), ("normal", NORMAL), ("low", LOW)]
        }
        Field::Priority => &[("urgent", HIGH), ("normal", NORMAL), ("non-urgent", LOW)],
    };
    choices
        .iter()
        .find_map(|&(token, tier)| token.eq_ignore_ascii_case(value).then_some(tier))
        .ok_or(Denial::InvalidHeader)
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}'
            | '\u{06dd}' | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}'
            | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
}

fn inspect(headers: &mut Vec<(String, String)>) -> Result<(u8, bool), Denial> {
    // The shared empty edit validates the original block, including the field
    // count, serialized bytes, individual lines and RFC field names.
    header_stamp_guard::apply(headers, &[], &[]).map_err(|_| Denial::InvalidHeader)?;
    let mut seen = 0_u8;
    let mut tier = None;
    let mut sensitivity = false;
    let mut bulk = false;
    for (name, value) in headers.iter() {
        if value.chars().any(forbidden) {
            return Err(Denial::InvalidHeader);
        }
        let value = value.trim_matches(' ');
        if let Some(field) = priority_field(name) {
            let bit = field as u8;
            if seen & bit != 0 {
                return Err(Denial::DuplicateHeader);
            }
            seen |= bit;
            let next = parse_tier(field, value)?;
            if tier.replace(next).is_some_and(|prior| prior != next) {
                return Err(Denial::ConflictingPriority);
            }
        } else if name.eq_ignore_ascii_case("Sensitivity") {
            // A privacy marking neither grants urgency nor authenticates a label.
            if sensitivity {
                return Err(Denial::DuplicateHeader);
            }
            sensitivity = true;
            if !["normal", "personal", "private", "company-confidential"]
                .iter()
                .any(|token| token.eq_ignore_ascii_case(value))
            {
                return Err(Denial::InvalidHeader);
            }
        } else if name.eq_ignore_ascii_case("List-Id")
            || (name.eq_ignore_ascii_case("Precedence")
                && ["bulk", "list", "junk"]
                    .iter()
                    .any(|token| token.eq_ignore_ascii_case(value)))
        {
            bulk = true;
        }
    }
    Ok((tier.unwrap_or(NORMAL), bulk))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use Disposition::*;
    use Sender::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        rule_id: 9,
        generation: Generation(11),
    };
    const LIVE: Snapshot = Snapshot {
        binding: BINDING,
        legal_hold: false,
        immutable: false,
        locked: false,
        compromised: false,
        disabled: false,
        revoked: false,
        quarantined: false,
        policy: Some(Policy::MAX),
        sender: AuthenticatedInternal,
        bulk: false,
        header_count: 1,
        recipient_count: 1,
    };
    const REQUEST: Request = Request {
        binding: BINDING,
        operation_sha256: [1; 32],
        issued_at: 0,
    };

    fn field(name: &str, value: &str) -> (String, String) {
        (name.into(), value.into())
    }

    fn run(
        guard: &mut Guard,
        live: Snapshot,
        request: Request,
        now: i64,
        headers: &mut Vec<(String, String)>,
    ) -> Result<Disposition, Denial> {
        guard.apply_with(&live, request, headers, now, |_| Ok(()))
    }

    fn urgent(guard: &mut Guard, live: Snapshot, key: u8, now: i64) -> Result<Disposition, Denial> {
        let request = Request {
            operation_sha256: [key; 32],
            issued_at: now,
            ..REQUEST
        };
        run(
            guard,
            live,
            request,
            now,
            &mut vec![field("Importance", "High")],
        )
    }

    #[test]
    fn bindings_fence_both_observation_and_disclosure() -> Result<(), Denial> {
        for bad in [
            Binding {
                tenant_id: -1,
                ..BINDING
            },
            Binding {
                rule_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(Guard::new(bad, Policy::MAX), Err(InvalidBinding)));
        }
        let stop = Snapshot {
            disabled: true,
            revoked: true,
            quarantined: true,
            policy: None,
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                rule_id: 10,
                ..BINDING
            },
            Binding {
                generation: Generation(12),
                ..BINDING
            },
        ] {
            let mut guard = Guard::new(BINDING, Policy::MAX)?;
            let foreign = Request { binding, ..REQUEST };
            let wrong = Snapshot { binding, ..stop };
            let attempt = |g: &mut Guard, live: &Snapshot, req| {
                g.apply_with(live, req, &mut vec![], -1, |_| {
                    panic!("unexpected authorization")
                })
            };
            assert_eq!(attempt(&mut guard, &stop, foreign), Err(InvalidBinding));
            assert_eq!(attempt(&mut guard, &wrong, REQUEST), Err(InvalidBinding));
            guard.observe(&LIVE)?;
            assert_eq!(attempt(&mut guard, &stop, REQUEST), Err(Disabled));
            assert_eq!(attempt(&mut guard, &LIVE, foreign), Err(InvalidBinding));
            assert_eq!(guard.observe(&wrong), Err(InvalidBinding));
            assert_eq!(guard.observe(&LIVE), Err(Disabled));
        }
        Ok(())
    }

    #[test]
    fn clockless_stops_only_escalate() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        for (evidence, reason) in [
            (
                Snapshot {
                    revoked: true,
                    ..LIVE
                },
                Revoked,
            ),
            (
                Snapshot {
                    disabled: true,
                    ..LIVE
                },
                Disabled,
            ),
            (
                Snapshot {
                    compromised: true,
                    ..LIVE
                },
                Compromised,
            ),
            (
                Snapshot {
                    locked: true,
                    ..LIVE
                },
                Locked,
            ),
            (
                Snapshot {
                    immutable: true,
                    ..LIVE
                },
                Immutable,
            ),
            (
                Snapshot {
                    legal_hold: true,
                    ..LIVE
                },
                LegalHold,
            ),
        ] {
            assert_eq!(guard.observe(&evidence), Err(reason));
            assert_eq!(guard.observe(&LIVE), Err(reason));
            assert_eq!(
                guard.observe(&Snapshot {
                    revoked: true,
                    ..LIVE
                }),
                Err(reason)
            );
        }
        Ok(())
    }

    #[test]
    fn authorization_precedes_quarantine_and_untrusted_inputs() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        let quarantine = Snapshot {
            quarantined: true,
            ..LIVE
        };
        for live in [
            quarantine,
            Snapshot {
                policy: None,
                ..LIVE
            },
            LIVE,
        ] {
            assert_eq!(
                guard.apply_with(&live, REQUEST, &mut vec![], i64::MAX, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        assert_eq!(urgent(&mut guard, quarantine, 1, 0), Err(Quarantined));
        assert_eq!(urgent(&mut guard, LIVE, 1, 0), Ok(Unchanged));
        Ok(())
    }

    #[test]
    fn removes_all_untrusted_urgency_and_preserves_privacy_and_order() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        let mut headers = vec![
            field("From", "sender@example.test"),
            field("x-pRiOrity", " 1 (Highest) "),
            field("Authentication-Results", "untrusted"),
            field("Importance", "HIGH"),
            field("sensitivity", "Company-Confidential"),
            field("Priority", "Urgent"),
            field("X-MSMail-Priority", "High"),
        ];
        let live = Snapshot {
            sender: UnauthenticatedExternal,
            header_count: headers.len(),
            ..LIVE
        };
        assert_eq!(
            run(&mut guard, live, REQUEST, 0, &mut headers),
            Ok(StrippedUrgency)
        );
        assert_eq!(
            headers,
            [
                field("From", "sender@example.test"),
                field("Authentication-Results", "untrusted"),
                field("sensitivity", "Company-Confidential"),
            ]
        );
        Ok(())
    }

    #[test]
    fn consistent_tiers_and_independent_sensitivity() -> Result<(), Denial> {
        for (number, importance, priority, sender) in [
            ("1", "High", "urgent", AuthenticatedExternal),
            ("2 (High)", "HIGH", "Urgent", AuthenticatedInternal),
            ("3", "normal", "normal", UnauthenticatedExternal),
            ("4", "low", "non-urgent", UnauthenticatedExternal),
            ("5 (Lowest)", "Low", "Non-Urgent", AuthenticatedExternal),
        ] {
            let mut guard = Guard::new(BINDING, Policy::MAX)?;
            let mut headers = vec![
                field("X-Priority", number),
                field("IMPORTANCE", importance),
                field("Priority", priority),
                field("Sensitivity", "Private"),
            ];
            let before = headers.clone();
            let live = Snapshot {
                sender,
                header_count: headers.len(),
                ..LIVE
            };
            assert_eq!(
                run(&mut guard, live, REQUEST, 0, &mut headers),
                Ok(Unchanged)
            );
            assert_eq!(headers, before);
        }
        Ok(())
    }

    #[test]
    fn duplicates_conflicts_and_ambiguous_tokens_fail_before_stripping() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        for (mut headers, reason) in [
            (
                vec![field("X-Priority", "1"), field("x-priority", "1")],
                DuplicateHeader,
            ),
            (
                vec![field("Importance", "HIGH"), field("importance", "Low")],
                DuplicateHeader,
            ),
            (
                vec![
                    field("Sensitivity", "normal"),
                    field("SENSITIVITY", "private"),
                ],
                DuplicateHeader,
            ),
            (
                vec![field("X-Priority", "2"), field("Importance", "normal")],
                ConflictingPriority,
            ),
            (
                vec![
                    field("Priority", "urgent"),
                    field("X-MSMail-Priority", "low"),
                ],
                ConflictingPriority,
            ),
            (vec![field("X-Priority", "1 (Low)")], InvalidHeader),
            (vec![field("X-Priority", "01")], InvalidHeader),
            (vec![field("X-Priority", "-0.0")], InvalidHeader),
            (vec![field("X-Priority", "6")], InvalidHeader),
            (vec![field("Importance", "High, Low")], InvalidHeader),
            (vec![field("Importance ", "High")], InvalidHeader),
            (
                vec![field("Importance", "high"), field("Sensitivity", "urgent")],
                InvalidHeader,
            ),
        ] {
            let before = headers.clone();
            let live = Snapshot {
                sender: UnauthenticatedExternal,
                header_count: headers.len(),
                ..LIVE
            };
            assert_eq!(run(&mut guard, live, REQUEST, 0, &mut headers), Err(reason));
            assert_eq!(headers, before);
        }
        assert!(guard.used.is_empty());
        Ok(())
    }

    #[test]
    fn reject_invisible_characters_in_any_field_before_trimming() {
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{034f}',
            '\u{061c}',
            '\u{115f}',
            '\u{1160}',
            '\u{2003}',
            '\u{200b}',
            '\u{202e}',
            '\u{2069}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            for bad in [
                field(&format!("X-{c}Priority"), "1"),
                field("Importance", &format!("High{c}")),
                field("Subject", &format!("a{c}b")),
            ] {
                assert_eq!(inspect(&mut vec![bad]), Err(InvalidHeader));
            }
        }
    }

    #[test]
    fn bounded_inventory_and_field_bytes() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        for live in [
            Snapshot {
                header_count: 2,
                ..LIVE
            },
            Snapshot {
                recipient_count: 0,
                ..LIVE
            },
            Snapshot {
                recipient_count: usize::MAX,
                ..LIVE
            },
        ] {
            assert_eq!(urgent(&mut guard, live, 1, 0), Err(InvalidInventory));
        }
        let full = field("X", &"a".repeat(header_stamp_guard::MAX_LINE_BYTES - 3));
        assert_eq!(inspect(&mut vec![full.clone()]), Ok((NORMAL, false)));
        for mut headers in [
            vec![field("X", ""); header_stamp_guard::MAX_HEADERS + 1],
            vec![field("X", &"a".repeat(header_stamp_guard::MAX_LINE_BYTES))],
            vec![full; 66],
        ] {
            assert_eq!(inspect(&mut headers), Err(InvalidHeader));
        }
        Ok(())
    }

    #[test]
    fn bulk_markers_can_only_reduce_urgency() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        assert_eq!(
            urgent(&mut guard, Snapshot { bulk: true, ..LIVE }, 1, 0),
            Ok(StrippedUrgency)
        );
        for marker in [
            field("Precedence", " BULK "),
            field("List-ID", "list.example.test"),
        ] {
            let mut guard = Guard::new(BINDING, Policy::MAX)?;
            let mut headers = vec![marker.clone(), field("Priority", "urgent")];
            assert_eq!(
                run(
                    &mut guard,
                    Snapshot {
                        header_count: 2,
                        ..LIVE
                    },
                    REQUEST,
                    0,
                    &mut headers
                ),
                Ok(StrippedUrgency)
            );
            assert_eq!(headers, [marker]);
        }
        Ok(())
    }

    #[test]
    fn stale_policy_cannot_restore_any_limit_even_after_a_denial() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        let tight = Policy {
            allowed_tiers: NORMAL | HIGH,
            max_urgent_recipients: 2,
            max_urgent_per_hour: 3,
            allow_authenticated_external_urgent: false,
        };
        let three = Snapshot {
            recipient_count: 3,
            ..LIVE
        };
        assert_eq!(
            urgent(
                &mut guard,
                Snapshot {
                    policy: Some(tight),
                    ..three
                },
                1,
                0
            ),
            Err(BulkLimit)
        );
        assert_eq!(urgent(&mut guard, three, 1, 0), Err(BulkLimit));
        assert_eq!(
            run(
                &mut guard,
                LIVE,
                REQUEST,
                0,
                &mut vec![field("Importance", "low")]
            ),
            Err(TierDenied)
        );
        let external = Snapshot {
            sender: AuthenticatedExternal,
            ..LIVE
        };
        assert_eq!(urgent(&mut guard, external, 1, 0), Ok(StrippedUrgency));
        let two = Snapshot {
            recipient_count: 2,
            ..LIVE
        };
        assert_eq!(urgent(&mut guard, two, 2, 1), Ok(Unchanged));
        assert_eq!(urgent(&mut guard, LIVE, 3, 2), Ok(Unchanged));
        assert_eq!(urgent(&mut guard, LIVE, 4, WINDOW_SECONDS), Err(BulkLimit));
        assert_eq!(
            urgent(&mut guard, two, 4, WINDOW_SECONDS + 1),
            Ok(Unchanged)
        );
        assert!(guard.held_floor == tight);
        Ok(())
    }

    #[test]
    fn disjoint_or_invalid_policy_and_bad_clock_cannot_poison_state() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        let first = Policy {
            allowed_tiers: NORMAL | HIGH,
            ..Policy::MAX
        };
        let initial = Snapshot {
            policy: Some(first),
            ..LIVE
        };
        assert_eq!(urgent(&mut guard, initial, 1, 10), Ok(Unchanged));
        let disjoint = Policy {
            allowed_tiers: LOW,
            max_urgent_recipients: 1,
            max_urgent_per_hour: 1,
            allow_authenticated_external_urgent: false,
        };
        disjoint.validate(Policy::MAX)?;
        for policy in [
            None,
            Some(disjoint),
            Some(Policy {
                allowed_tiers: 0,
                ..Policy::MAX
            }),
            Some(Policy {
                allowed_tiers: HIGH | 8,
                ..Policy::MAX
            }),
            Some(Policy {
                max_urgent_recipients: 0,
                ..Policy::MAX
            }),
            Some(Policy {
                max_urgent_per_hour: usize::MAX,
                ..Policy::MAX
            }),
        ] {
            let live = Snapshot { policy, ..LIVE };
            assert_eq!(
                urgent(&mut guard, live, 2, WINDOW_SECONDS + 10),
                Err(InvalidPolicy)
            );
        }
        let tight = Policy {
            allowed_tiers: NORMAL,
            ..disjoint
        };
        let live = Snapshot {
            policy: Some(tight),
            ..LIVE
        };
        for now in [-1, 9, i64::MAX, MAX_UNIX_SECONDS] {
            assert_eq!(urgent(&mut guard, live, 2, now), Err(InvalidClock));
        }
        assert_eq!(guard.last_now, 10);
        assert!(guard.held_floor == first);
        assert_eq!(guard.used.len(), 1);
        assert_eq!(run(&mut guard, LIVE, REQUEST, 10, &mut vec![]), Err(Replay));
        assert_eq!(urgent(&mut guard, LIVE, 2, 11), Ok(Unchanged));
        Ok(())
    }

    #[test]
    fn stripping_cannot_bypass_the_output_policy() -> Result<(), Denial> {
        let policy = Policy {
            allowed_tiers: HIGH,
            ..Policy::MAX
        };
        let mut guard = Guard::new(BINDING, policy)?;
        let mut headers = vec![field("X-Priority", "1")];
        let live = Snapshot {
            policy: Some(policy),
            sender: UnauthenticatedExternal,
            ..LIVE
        };
        assert_eq!(
            run(&mut guard, live, REQUEST, 0, &mut headers),
            Err(TierDenied)
        );
        assert_eq!(headers, [field("X-Priority", "1")]);
        assert_eq!(urgent(&mut guard, LIVE, 1, 1), Err(InvalidPolicy));
        Ok(())
    }

    #[test]
    fn replay_keys_are_independent_and_expire_after_a_full_admission_window() -> Result<(), Denial>
    {
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        let mut headers = vec![field("Priority", "urgent")];
        for bad in [
            Request {
                operation_sha256: [0; 32],
                ..REQUEST
            },
            Request {
                issued_at: -1,
                ..REQUEST
            },
            Request {
                issued_at: 1,
                ..REQUEST
            },
        ] {
            assert_eq!(
                run(&mut guard, LIVE, bad, 0, &mut headers),
                Err(InvalidRequest)
            );
        }
        assert_eq!(
            run(&mut guard, LIVE, REQUEST, 1, &mut headers),
            Ok(Unchanged)
        );
        assert_eq!(run(&mut guard, LIVE, REQUEST, 2, &mut headers), Err(Replay));
        assert_eq!(urgent(&mut guard, LIVE, 2, 2), Ok(Unchanged));
        assert_eq!(
            run(&mut guard, LIVE, REQUEST, WINDOW_SECONDS, &mut headers),
            Err(InvalidRequest)
        );
        assert_eq!(urgent(&mut guard, LIVE, 1, WINDOW_SECONDS), Err(Replay));
        assert_eq!(
            urgent(&mut guard, LIVE, 1, WINDOW_SECONDS + 1),
            Ok(Unchanged)
        );
        assert_eq!(urgent(&mut guard, LIVE, 2, WINDOW_SECONDS + 1), Err(Replay));
        assert_eq!(guard.used.len(), 2);
        Ok(())
    }

    #[test]
    fn full_cache_denial_is_atomic_and_expired_entries_are_reclaimed() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, Policy::MAX)?;
        for i in 0..MAX_DELIVERIES_PER_HOUR {
            let mut digest = [2; 32];
            digest[..8].copy_from_slice(&u64::try_from(i).unwrap().to_be_bytes());
            guard.used.push(Reservation {
                key: CtOutput::new(digest.into()),
                expires_at: WINDOW_SECONDS,
                urgent_deliveries: 0,
            });
        }
        let mut headers = vec![field("Priority", "urgent")];
        let live = Snapshot { bulk: true, ..LIVE };
        assert_eq!(
            run(&mut guard, live, REQUEST, 0, &mut headers),
            Err(Capacity)
        );
        assert_eq!(headers, [field("Priority", "urgent")]);
        assert_eq!(
            urgent(&mut guard, live, 1, WINDOW_SECONDS),
            Ok(StrippedUrgency)
        );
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
        guard.apply_with(
            &LIVE,
            REQUEST,
            &mut vec![field("X-Priority", "1")],
            0,
            |tenant| access.require_direct_user(tenant),
        )?;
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
