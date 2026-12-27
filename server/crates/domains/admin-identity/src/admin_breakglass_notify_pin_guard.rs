//! Serialize one guard per approved emergency account generation. The writer
//! supplies fresh sealed principals, committed history, approved pins and live
//! facts under the same lock. Only Request can come from the caller. Times are
//! Unix seconds. Map internal denials to a uniform external refusal.
//!
//! Persist fences, clock and policy tightenings even on refusal. Commit the
//! audit, login consumption, cooldown and mandatory rotation together before
//! releasing access. A consumed generation cannot be reopened. Alert delivery
//! itself must never be throttled by this login admission check.
#![forbid(unsafe_code)]

pub use crate::admin_breakglass_alert_pin_guard::Binding;
pub use crate::break_glass_use_guard::MAX_COOLDOWN_SECS;
use crate::{just_in_time_approval_guard::Role, roles};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

const MANAGE: &str = "access.policy_write";
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
pub const MAX_LAG_SECS: i64 = 3_600;
pub const MAX_SINKS: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Channel {
    Email = 1,
    Sms = 2,
    Pager = 4,
    Push = 8,
}

pub const ALL_CHANNELS: u8 =
    Channel::Email as u8 | Channel::Sms as u8 | Channel::Pager as u8 | Channel::Push as u8;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    pub tenant_id: i64,
    pub allowed_channels: u8,
    pub max_delivery_lag_secs: i64,
    /// Total time from login through both acknowledgments and admission.
    pub max_ack_lag_secs: i64,
    pub cooldown_secs: i64,
    /// Also forbid disabling alerts when the account is idle.
    pub alerts_required: bool,
}

impl Policy {
    fn validate(self, tenant: i64) -> Result<Self, Denial> {
        if self.tenant_id != tenant
            || self.allowed_channels & !ALL_CHANNELS != 0
            || self.allowed_channels.count_ones() < 2
            || !(1..=MAX_LAG_SECS).contains(&self.max_delivery_lag_secs)
            || !(1..=MAX_LAG_SECS).contains(&self.max_ack_lag_secs)
            || !(1..=MAX_COOLDOWN_SECS).contains(&self.cooldown_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        live.validate(self.tenant_id)?;
        Self {
            tenant_id: self.tenant_id,
            allowed_channels: self.allowed_channels & live.allowed_channels,
            max_delivery_lag_secs: self.max_delivery_lag_secs.min(live.max_delivery_lag_secs),
            max_ack_lag_secs: self.max_ack_lag_secs.min(live.max_ack_lag_secs),
            cooldown_secs: self.cooldown_secs.max(live.cooldown_secs),
            alerts_required: self.alerts_required || live.alerts_required,
        }
        .validate(self.tenant_id)
    }
}

/// Never treat missing history as first use. Rotation cannot shorten the
/// cooldown committed for the most recent login.
#[derive(Clone, Copy)]
pub enum History {
    FirstUse,
    Previous {
        binding: Binding,
        used_at: i64,
        cooldown_secs: i64,
        rotated: bool,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum State {
    Eligible,
    Quarantined,
    Revoked,
    Disabled,
}

#[derive(Clone, Copy)]
pub struct Evidence {
    pub binding: Binding,
    pub state: State,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
}

/// Verified independent out-of-band destination. The verifier supplies a
/// stable fingerprint of the canonical destination, independent of owner
/// and channel labels. No contact text or transport addresses enter the guard.
#[derive(PartialEq, Eq)]
pub struct Sink {
    pub owner: ActorId,
    pub channel: Channel,
    pub pin: CtOutput<Sha256>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Login {
    pub id: i64,
    pub started_at: i64,
}

/// Authenticated affirmative receipt covering every field, including the
/// exact account generation, login, recipient, delivery and acknowledgment.
/// Queuing a message or an in-band response is never verification.
pub struct Acknowledgment {
    pub binding: Binding,
    pub login: Login,
    pub sink: Sink,
    pub verified_out_of_band: bool,
    pub delivered_at: i64,
    pub acknowledged_at: i64,
}

impl Acknowledgment {
    fn verified_for(&self, binding: Binding, login: Login, now: i64, max_lag: i64) -> bool {
        self.binding == binding
            && self.login == login
            && self.verified_out_of_band
            && self
                .delivered_at
                .checked_sub(login.started_at)
                .is_some_and(|lag| (0..=max_lag).contains(&lag))
            && (self.delivered_at..=now).contains(&self.acknowledged_at)
    }
}

#[derive(Clone, Copy)]
pub enum Usage<'a> {
    Idle,
    Active {
        login: Login,
        post_use_rotation: bool,
        acknowledgments: &'a [Acknowledgment],
    },
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub evidence: Evidence,
    pub policy: Policy,
    pub alerts_enabled: bool,
    pub usage: Usage<'a>,
}

#[derive(Clone, Copy)]
pub enum Action {
    AdmitLogin { login_id: i64 },
    DisableAlerts,
}

#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub action: Action,
}

#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub enum AuditDescriptor {
    LoginRotationRequired { cooldown_until: i64 },
    AlertsDisabled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Quarantined,
    InvalidPolicy,
    InvalidTime,
    InvalidAlert,
    AlertsRequired,
    Cooldown,
    RotationRequired,
}

struct Authority<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Authority<'_> {
    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        // The sealed session has its own generation, independent of the account.
        if !self.direct
            || self.domain != Some(tenant)
            || self.user.1 == Generation(0)
            || self.user != self.admin
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(&self, binding: Binding) -> Result<ActorId, Denial> {
        let tenant = binding.tenant_id;
        self.require_direct_user(tenant)?;
        // A union of roles cannot prove that the write itself is OU-unrestricted.
        if self.user.0 == binding.account_id
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self.classes.is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > roles::ALL_PERMISSIONS.len()
            || !self.permissions.contains(MANAGE)
            || self.permissions.contains("users.impersonate")
            // Role checks the parity-tested mirror of roles::PERM_CLASSES.
            || self.permissions.iter().any(|p| Role::new("security", &[p.as_str()]).is_err())
        {
            return Err(Denial::Forbidden);
        }
        Ok(self.user.0)
    }
}

fn cooldown_end(start: i64, seconds: i64) -> Result<i64, Denial> {
    start
        .checked_add(seconds)
        .filter(|&end| start >= 0 && end <= MAX_UNIX_SECONDS)
        .ok_or(Denial::InvalidTime)
}

fn validate_sinks(binding: Binding, policy: Policy, sinks: &[Sink]) -> Result<(), Denial> {
    if !(2..=MAX_SINKS).contains(&sinks.len()) {
        return Err(Denial::InvalidAlert);
    }
    let mut channels = 0u8;
    for (i, sink) in sinks.iter().enumerate() {
        if sink.owner == binding.account_id
            || sink.pin == CtOutput::new([0; 32].into())
            || policy.allowed_channels & sink.channel as u8 == 0
            || sinks
                .iter()
                .take(i)
                .any(|other| other.owner == sink.owner || other.pin == sink.pin)
        {
            return Err(Denial::InvalidAlert);
        }
        channels |= sink.channel as u8;
    }
    if channels.count_ones() < 2 {
        return Err(Denial::InvalidAlert);
    }
    Ok(())
}

/// One successful login consumes the entire binding. A single permanent bit
/// replaces an expiring replay cache and covers every login ID and operator.
pub struct Guard<'a> {
    binding: Binding,
    sinks: &'a [Sink],
    previous: Option<(i64, i64)>,
    held_floor: Policy,
    last_now: i64,
    terminal: Option<Denial>,
    rotation_required: bool,
}

impl<'a> Guard<'a> {
    pub fn new(
        binding: Binding,
        policy: Policy,
        sinks: &'a [Sink],
        history: History,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        let held_floor = policy.validate(binding.tenant_id)?;
        validate_sinks(binding, policy, sinks)?;
        let previous = match history {
            History::FirstUse => None,
            History::Previous {
                binding: prior,
                used_at,
                cooldown_secs,
                rotated,
            } => {
                if prior.tenant_id != binding.tenant_id
                    || prior.account_id != binding.account_id
                    || prior.generation == Generation(0)
                    || prior.generation > binding.generation
                {
                    return Err(Denial::Forbidden);
                }
                if prior.generation == binding.generation || !rotated {
                    return Err(Denial::RotationRequired);
                }
                if !(1..=MAX_COOLDOWN_SECS).contains(&cooldown_secs) {
                    return Err(Denial::InvalidPolicy);
                }
                cooldown_end(used_at, cooldown_secs.max(policy.cooldown_secs))?;
                Some((used_at, cooldown_secs))
            }
        };
        Ok(Self {
            binding,
            sinks,
            previous,
            held_floor,
            last_now: previous.map_or(0, |(at, _)| at),
            terminal: None,
            rotation_required: false,
        })
    }

    /// Clockless trusted evidence only. A clear observation cannot remove a
    /// fence. Quarantine is evaluated separately on each authorized request.
    pub fn observe(&mut self, evidence: Evidence) -> Result<(), Denial> {
        if evidence.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        for (present, reason) in [
            (evidence.legal_hold, Denial::LegalHold),
            (evidence.immutable, Denial::Immutable),
            (evidence.locked, Denial::Locked),
            (evidence.compromised, Denial::Compromised),
            (evidence.state == State::Revoked, Denial::Revoked),
            (evidence.state == State::Disabled, Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    pub fn apply(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        request: Request,
        now: i64,
    ) -> Result<AuditDescriptor, Denial> {
        self.attempt(live, request, now, |binding| {
            Authority {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                direct: !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none(),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                global: !admin.global_permissions().is_empty(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .authorize(binding)
        })
    }

    fn attempt(
        &mut self,
        live: Live<'_>,
        request: Request,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<ActorId, Denial>,
    ) -> Result<AuditDescriptor, Denial> {
        if request.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        self.observe(live.evidence)?;
        let operator = authorize(self.binding)?;
        let floor = self.held_floor.tighten(live.policy)?;
        let usable_channels = self.sinks.iter().fold(0u8, |mask, sink| {
            mask | (sink.channel as u8 & floor.allowed_channels)
        });
        if usable_channels.count_ones() < 2 {
            return Err(Denial::InvalidPolicy);
        }
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        let until = cooldown_end(now, floor.cooldown_secs)?;
        // Valid independent tightenings survive a denied login or disablement.
        self.held_floor = floor;
        self.last_now = now;
        if live.evidence.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        if !live.alerts_enabled {
            return Err(Denial::AlertsRequired);
        }
        if matches!(request.action, Action::DisableAlerts)
            && (floor.alerts_required || !matches!(live.usage, Usage::Idle))
        {
            return Err(Denial::AlertsRequired);
        }
        if self.rotation_required {
            return Err(Denial::RotationRequired);
        }
        let started_at = match live.usage {
            Usage::Idle => now,
            Usage::Active { login, .. } => login.started_at,
        };
        if !(0..=now).contains(&started_at) {
            return Err(Denial::InvalidTime);
        }
        if let Some((used_at, prior)) = self.previous {
            if started_at < cooldown_end(used_at, prior.max(floor.cooldown_secs))? {
                return Err(Denial::Cooldown);
            }
        }
        match (request.action, live.usage) {
            (Action::DisableAlerts, Usage::Idle) => {
                self.terminal = Some(Denial::Disabled);
                Ok(AuditDescriptor::AlertsDisabled)
            }
            (
                Action::AdmitLogin { login_id },
                Usage::Active {
                    login,
                    post_use_rotation,
                    acknowledgments,
                },
            ) => {
                if login_id <= 0 || login_id != login.id {
                    return Err(Denial::InvalidAlert);
                }
                if !post_use_rotation {
                    return Err(Denial::RotationRequired);
                }
                self.verify_acks(login, acknowledgments, operator, now)?;
                self.rotation_required = true;
                Ok(AuditDescriptor::LoginRotationRequired {
                    cooldown_until: until,
                })
            }
            _ => Err(Denial::Forbidden),
        }
    }

    fn verify_acks(
        &self,
        login: Login,
        acks: &[Acknowledgment],
        operator: ActorId,
        now: i64,
    ) -> Result<(), Denial> {
        let policy = self.held_floor;
        let age = now
            .checked_sub(login.started_at)
            .ok_or(Denial::InvalidTime)?;
        if !(2..=self.sinks.len()).contains(&acks.len()) || age > policy.max_ack_lag_secs {
            return Err(Denial::InvalidAlert);
        }
        let mut channels = 0u8;
        for (i, ack) in acks.iter().enumerate() {
            let sink = &ack.sink;
            if !ack.verified_for(self.binding, login, now, policy.max_delivery_lag_secs)
                || sink.owner == operator
                || sink.pin == CtOutput::new([0; 32].into())
                || policy.allowed_channels & sink.channel as u8 == 0
                || !self.sinks.contains(sink)
                || acks
                    .iter()
                    .take(i)
                    .any(|other| other.sink.owner == sink.owner)
            {
                return Err(Denial::InvalidAlert);
            }
            channels |= sink.channel as u8;
        }
        if channels.count_ones() < 2 {
            return Err(Denial::InvalidAlert);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use AuditDescriptor::*;
    use Channel::*;
    use Denial::*;

    const LOGIN: Login = Login {
        id: 41,
        started_at: 100,
    };
    const POLICY: Policy = Policy {
        tenant_id: 7,
        allowed_channels: ALL_CHANNELS,
        max_delivery_lag_secs: 10,
        max_ack_lag_secs: 20,
        cooldown_secs: 30,
        alerts_required: false,
    };
    const TIGHT: Policy = Policy {
        allowed_channels: Email as u8 | Pager as u8,
        max_delivery_lag_secs: 3,
        max_ack_lag_secs: 6,
        cooldown_secs: 60,
        alerts_required: true,
        ..POLICY
    };

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            account_id: actor(9),
            generation: Generation(3),
        }
    }

    fn foreign() -> [Binding; 4] {
        [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                account_id: actor(8),
                ..binding()
            },
            Binding {
                generation: Generation(4),
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
        ]
    }

    fn sink(owner: i64, channel: Channel, byte: u8) -> Sink {
        Sink {
            owner: actor(owner),
            channel,
            pin: CtOutput::new([byte; 32].into()),
        }
    }

    fn pins() -> [Sink; 4] {
        [
            sink(11, Email, 1),
            sink(12, Pager, 2),
            sink(13, Sms, 3),
            sink(14, Email, 4),
        ]
    }

    fn ack(sink: Sink) -> Acknowledgment {
        Acknowledgment {
            binding: binding(),
            login: LOGIN,
            sink,
            verified_out_of_band: true,
            delivered_at: 103,
            acknowledged_at: 106,
        }
    }

    fn acks() -> [Acknowledgment; 2] {
        [ack(sink(11, Email, 1)), ack(sink(12, Pager, 2))]
    }

    fn live(acknowledgments: &[Acknowledgment]) -> Live<'_> {
        Live {
            evidence: Evidence {
                binding: binding(),
                state: State::Eligible,
                legal_hold: false,
                immutable: false,
                locked: false,
                compromised: false,
            },
            policy: POLICY,
            alerts_enabled: true,
            usage: Usage::Active {
                login: LOGIN,
                post_use_rotation: true,
                acknowledgments,
            },
        }
    }

    fn admit() -> Request {
        Request {
            binding: binding(),
            action: Action::AdmitLogin { login_id: LOGIN.id },
        }
    }

    fn disable() -> Request {
        Request {
            binding: binding(),
            action: Action::DisableAlerts,
        }
    }

    fn guard(sinks: &[Sink]) -> Guard<'_> {
        Guard::new(binding(), POLICY, sinks, History::FirstUse).unwrap()
    }

    fn allow(_: Binding) -> Result<ActorId, Denial> {
        Ok(actor(10))
    }

    fn no_lookup(_: Binding) -> Result<ActorId, Denial> {
        panic!("unexpected authorization")
    }

    #[test]
    fn requires_one_direct_scoped_security_role_and_independent_session_generation() {
        let classes = BTreeSet::from(["security".to_owned()]);
        let permissions = BTreeSet::from([MANAGE.to_owned(), "users.read".to_owned()]);
        let user = (actor(10), Generation(27));
        let a = Authority {
            user,
            admin: user,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&classes),
            permissions: &permissions,
        };
        assert_eq!(a.authorize(binding()), Ok(user.0));
        let zero = (user.0, Generation(0));
        let target = (binding().account_id, user.1);
        for bad in [
            Authority { direct: false, ..a },
            Authority { domain: None, ..a },
            Authority {
                domain: Some(8),
                ..a
            },
            Authority {
                user: zero,
                admin: zero,
                ..a
            },
            Authority {
                user: target,
                admin: target,
                ..a
            },
            Authority {
                admin: (actor(11), user.1),
                ..a
            },
            Authority {
                admin: (user.0, binding().generation),
                ..a
            },
            Authority {
                admin_scope: None,
                ..a
            },
            Authority {
                admin_scope: Some(8),
                ..a
            },
            Authority { roles: 0, ..a },
            Authority { roles: 2, ..a },
            Authority { global: true, ..a },
            Authority {
                unconfined: false,
                ..a
            },
            Authority { classes: None, ..a },
        ] {
            assert_eq!(bad.authorize(binding()), Err(Forbidden));
        }
        for classes in [
            BTreeSet::new(),
            BTreeSet::from(["audit".into()]),
            BTreeSet::from(["security".into(), "audit".into()]),
        ] {
            assert_eq!(
                Authority {
                    classes: Some(&classes),
                    ..a
                }
                .authorize(binding()),
                Err(Forbidden)
            );
        }
        for key in [
            "users.impersonate",
            "audit.read",
            "users.create",
            "access.*",
            "security.write.extra",
            "access.policy_write ",
            "users.read\u{c}",
            "users.read\u{a0}",
            "users.read\u{115f}",
            "users.read\u{1160}",
            "users.read\u{3164}",
            "users.read\u{ffa0}",
            "users.read\u{fe0f}",
            "users.read\u{e0100}",
        ] {
            let mixed = BTreeSet::from([MANAGE.into(), key.into()]);
            assert_eq!(
                Authority {
                    permissions: &mixed,
                    ..a
                }
                .authorize(binding()),
                Err(Forbidden)
            );
        }
        let read = BTreeSet::from(["access.policy_read".into()]);
        assert_eq!(
            Authority {
                permissions: &read,
                ..a
            }
            .authorize(binding()),
            Err(Forbidden)
        );
    }

    #[test]
    fn both_bindings_precede_all_fences_and_clockless_upgrades_only_strengthen() {
        let pins = pins();
        let mut g = guard(&pins);
        let mut facts = live(&[]);
        facts.policy.max_ack_lag_secs = 0;
        let clear = facts.evidence;
        facts.evidence.state = State::Disabled;
        for binding in foreign() {
            assert_eq!(
                g.attempt(facts, Request { binding, ..admit() }, -1, no_lookup),
                Err(Forbidden)
            );
            assert_eq!(
                g.observe(Evidence {
                    binding,
                    ..facts.evidence
                }),
                Err(Forbidden)
            );
        }
        assert_eq!(g.observe(clear), Ok(()));
        assert_eq!(
            g.attempt(facts, admit(), i64::MAX, no_lookup),
            Err(Disabled)
        );
        let revoked = Evidence {
            state: State::Revoked,
            ..clear
        };
        for (evidence, denial) in [
            (revoked, Revoked),
            (
                Evidence {
                    compromised: true,
                    ..revoked
                },
                Compromised,
            ),
            (
                Evidence {
                    locked: true,
                    ..clear
                },
                Locked,
            ),
            (
                Evidence {
                    immutable: true,
                    ..clear
                },
                Immutable,
            ),
            (
                Evidence {
                    legal_hold: true,
                    ..clear
                },
                LegalHold,
            ),
        ] {
            assert_eq!(g.observe(evidence), Err(denial));
            assert_eq!(g.observe(clear), Err(denial));
            assert_eq!(g.attempt(facts, admit(), -1, no_lookup), Err(denial));
            for binding in foreign() {
                assert_eq!(
                    g.attempt(facts, Request { binding, ..admit() }, -1, no_lookup),
                    Err(Forbidden)
                );
                assert_eq!(g.observe(Evidence { binding, ..clear }), Err(Forbidden));
            }
        }
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_and_inventory() {
        let pins = pins();
        let mut g = guard(&pins);
        let deny = |_| Err(Forbidden);
        let mut facts = live(&[]);
        facts.evidence.state = State::Quarantined;
        for binding in foreign() {
            assert_eq!(
                g.attempt(facts, Request { binding, ..admit() }, 106, no_lookup),
                Err(Forbidden)
            );
        }
        assert_eq!(g.observe(facts.evidence), Ok(()));
        assert_eq!(g.attempt(facts, admit(), 106, deny), Err(Forbidden));
        assert_eq!(g.attempt(facts, admit(), 106, allow), Err(Quarantined));
        for policy in [
            TIGHT,
            Policy {
                cooldown_secs: 0,
                ..TIGHT
            },
        ] {
            for now in [-1, 200, i64::MAX] {
                assert_eq!(
                    g.attempt(
                        Live {
                            policy,
                            ..live(&[])
                        },
                        admit(),
                        now,
                        deny
                    ),
                    Err(Forbidden)
                );
            }
        }
        assert!(g.held_floor == POLICY);
        assert_eq!(g.last_now, 106);
        assert!(g.attempt(live(&acks()), admit(), 106, allow).is_ok());
    }

    #[test]
    fn malformed_or_disjoint_policy_and_bad_time_leave_all_state_untouched() {
        let pins = pins();
        let mut g = guard(&pins);
        assert_eq!(
            g.attempt(
                Live {
                    policy: TIGHT,
                    ..live(&[])
                },
                admit(),
                105,
                allow
            ),
            Err(InvalidAlert)
        );
        let disjoint = Policy {
            allowed_channels: Sms as u8 | Push as u8,
            cooldown_secs: 90,
            ..POLICY
        };
        assert!(disjoint.validate(7).is_ok());
        for policy in [
            disjoint,
            Policy {
                allowed_channels: Sms as u8 | Email as u8,
                ..POLICY
            },
            Policy {
                allowed_channels: 0,
                ..POLICY
            },
            Policy {
                allowed_channels: u8::MAX,
                ..POLICY
            },
            Policy {
                tenant_id: 8,
                ..POLICY
            },
            Policy {
                max_delivery_lag_secs: 0,
                ..POLICY
            },
            Policy {
                max_ack_lag_secs: i64::MAX,
                ..POLICY
            },
            Policy {
                cooldown_secs: MAX_COOLDOWN_SECS + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                g.attempt(
                    Live {
                        policy,
                        ..live(&acks())
                    },
                    admit(),
                    200,
                    allow
                ),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 104, MAX_UNIX_SECONDS, i64::MAX] {
            let policy = Policy {
                max_delivery_lag_secs: 1,
                ..POLICY
            };
            assert_eq!(
                g.attempt(
                    Live {
                        policy,
                        ..live(&acks())
                    },
                    admit(),
                    now,
                    allow
                ),
                Err(InvalidTime)
            );
        }
        assert_eq!(
            g.attempt(
                Live {
                    policy: Policy {
                        allowed_channels: Sms as u8 | Channel::Push as u8,
                        ..POLICY
                    },
                    ..live(&acks())
                },
                admit(),
                200,
                allow
            ),
            Err(InvalidPolicy)
        );
        assert!(g.held_floor == TIGHT);
        assert_eq!(g.last_now, 105);
        assert_eq!(
            g.attempt(live(&acks()), admit(), 106, allow),
            Ok(LoginRotationRequired {
                cooldown_until: 166
            })
        );
    }

    #[test]
    fn tighter_limits_survive_failed_admission_and_stale_policy() {
        let pins = pins();
        let mut g = guard(&pins);
        assert_eq!(
            g.attempt(
                Live {
                    policy: TIGHT,
                    ..live(&[])
                },
                admit(),
                100,
                allow
            ),
            Err(InvalidAlert)
        );
        let idle = Live {
            usage: Usage::Idle,
            ..live(&[])
        };
        assert_eq!(g.attempt(idle, disable(), 101, allow), Err(AlertsRequired));
        let mut delayed = acks();
        delayed[0].delivered_at = 104;
        assert_eq!(
            g.attempt(live(&delayed), admit(), 106, allow),
            Err(InvalidAlert)
        );
        let mut excluded = acks();
        excluded[1] = ack(sink(13, Sms, 3));
        assert_eq!(
            g.attempt(live(&excluded), admit(), 106, allow),
            Err(InvalidAlert)
        );
        assert_eq!(
            g.attempt(live(&acks()), admit(), 107, allow),
            Err(InvalidAlert)
        );
        assert!(g.held_floor == TIGHT);
    }

    #[test]
    fn installed_destinations_must_be_bounded_non_self_and_independent() {
        for b in [
            Binding {
                tenant_id: 0,
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
        ] {
            assert_eq!(
                Guard::new(b, POLICY, &pins(), History::FirstUse).err(),
                Some(Forbidden)
            );
        }
        for other in [
            sink(9, Pager, 2),
            sink(11, Pager, 2),
            sink(12, Email, 2),
            sink(12, Pager, 1),
            sink(12, Pager, 0),
            sink(12, Sms, 2),
        ] {
            let pair = [sink(11, Email, 1), other];
            assert_eq!(
                Guard::new(binding(), TIGHT, &pair, History::FirstUse).err(),
                Some(InvalidAlert)
            );
        }
        let many = std::array::from_fn::<_, { MAX_SINKS + 1 }, _>(|_| sink(11, Email, 1));
        for sinks in [&many[..0], &many[..1], &many[..]] {
            assert_eq!(
                Guard::new(binding(), POLICY, sinks, History::FirstUse).err(),
                Some(InvalidAlert)
            );
        }
    }

    #[test]
    fn acknowledgments_bind_both_destinations_to_this_exact_login() {
        let pins = pins();
        let mut g = guard(&pins);
        let second = || ack(sink(12, Pager, 2));
        let too_many = std::array::from_fn::<_, { MAX_SINKS + 1 }, _>(|_| second());
        for receipts in [&too_many[..0], &too_many[..1], &too_many[..]] {
            assert_eq!(
                g.attempt(live(receipts), admit(), 106, allow),
                Err(InvalidAlert)
            );
        }
        for bad in [
            ack(sink(11, Email, 1)),
            ack(sink(14, Email, 4)),
            ack(sink(12, Pager, 0)),
            ack(sink(12, Pager, 1)),
            ack(sink(12, Pager, 9)),
            ack(sink(12, Sms, 2)),
            ack(sink(15, Pager, 2)),
            Acknowledgment {
                binding: Binding {
                    generation: Generation(2),
                    ..binding()
                },
                ..second()
            },
            Acknowledgment {
                login: Login { id: 42, ..LOGIN },
                ..second()
            },
            Acknowledgment {
                login: Login {
                    started_at: 99,
                    ..LOGIN
                },
                ..second()
            },
            Acknowledgment {
                verified_out_of_band: false,
                ..second()
            },
            Acknowledgment {
                delivered_at: 99,
                ..second()
            },
            Acknowledgment {
                delivered_at: i64::MAX,
                ..second()
            },
            Acknowledgment {
                acknowledged_at: 102,
                ..second()
            },
            Acknowledgment {
                acknowledged_at: 107,
                ..second()
            },
        ] {
            let receipts = [ack(sink(11, Email, 1)), bad];
            assert_eq!(
                g.attempt(live(&receipts), admit(), 106, allow),
                Err(InvalidAlert)
            );
        }
        for login_id in [0, 42] {
            let req = Request {
                action: Action::AdmitLogin { login_id },
                ..admit()
            };
            assert_eq!(g.attempt(live(&acks()), req, 106, allow), Err(InvalidAlert));
        }
        assert_eq!(
            g.attempt(live(&acks()), admit(), 106, |_| Ok(actor(11))),
            Err(InvalidAlert)
        );
        assert!(g.attempt(live(&acks()), admit(), 106, allow).is_ok());
    }

    #[test]
    fn epoch_and_inclusive_deadlines_are_valid_but_waiting_cannot_refresh_a_login() {
        let pins = pins();
        let login = Login {
            started_at: 0,
            ..LOGIN
        };
        for (delivery, now, accepted) in [
            (0, 0, true),
            (10, 20, true),
            (11, 20, false),
            (10, 21, false),
            (i64::MIN, 20, false),
        ] {
            let receipts = acks().map(|receipt| Acknowledgment {
                login,
                delivered_at: delivery,
                acknowledged_at: now,
                ..receipt
            });
            let facts = Live {
                usage: Usage::Active {
                    login,
                    post_use_rotation: true,
                    acknowledgments: &receipts,
                },
                ..live(&[])
            };
            let result = guard(&pins).attempt(facts, admit(), now, allow);
            if accepted {
                assert!(result.is_ok());
            } else {
                assert_eq!(result, Err(InvalidAlert));
            }
        }
    }

    #[test]
    fn active_use_cannot_disable_alerts_and_idle_disablement_closes_the_generation() {
        let pins = pins();
        let mut g = guard(&pins);
        let receipts = acks();
        let active = live(&receipts);
        assert_eq!(
            g.attempt(active, disable(), 106, allow),
            Err(AlertsRequired)
        );
        assert_eq!(
            g.attempt(
                Live {
                    alerts_enabled: false,
                    ..active
                },
                admit(),
                106,
                allow
            ),
            Err(AlertsRequired)
        );
        let idle = Live {
            usage: Usage::Idle,
            ..active
        };
        assert_eq!(g.attempt(idle, admit(), 106, allow), Err(Forbidden));
        assert_eq!(g.attempt(idle, disable(), 106, allow), Ok(AlertsDisabled));
        assert_eq!(g.attempt(active, admit(), 106, no_lookup), Err(Disabled));
    }

    #[test]
    fn mandatory_rotation_consumes_only_this_binding_and_redacts_outcomes() {
        let pins = pins();
        let mut g = guard(&pins);
        let receipts = acks();
        let active = live(&receipts);
        let unsafe_use = Live {
            usage: Usage::Active {
                login: LOGIN,
                post_use_rotation: false,
                acknowledgments: &receipts,
            },
            ..active
        };
        assert_eq!(
            g.attempt(unsafe_use, admit(), 106, allow),
            Err(RotationRequired)
        );
        let result = g.attempt(active, admit(), 106, allow).unwrap();
        assert_eq!(
            format!("{result:?}"),
            "LoginRotationRequired { cooldown_until: 136 }"
        );
        assert_eq!(format!("{InvalidAlert:?}"), "InvalidAlert");
        assert_eq!(
            g.attempt(active, admit(), 106, allow),
            Err(RotationRequired)
        );
        assert_eq!(
            g.attempt(active, admit(), 136, |_| Ok(actor(15))),
            Err(RotationRequired)
        );
        assert_eq!(
            g.attempt(active, admit(), 136, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        let other = Binding {
            account_id: actor(8),
            ..binding()
        };
        let mut independent = Guard::new(other, POLICY, &pins, History::FirstUse).unwrap();
        let mut receipts = acks();
        for receipt in &mut receipts {
            receipt.binding = other;
        }
        let mut facts = live(&receipts);
        facts.evidence.binding = other;
        assert_eq!(
            independent.attempt(
                facts,
                Request {
                    binding: other,
                    ..admit()
                },
                106,
                allow
            ),
            Ok(result)
        );
    }

    #[test]
    fn cooldown_covers_login_start_across_rotation_and_never_shrinks() {
        let pins = pins();
        let prior = Binding {
            generation: Generation(2),
            ..binding()
        };
        let open = |binding_before, used_at, cooldown_secs, rotated| {
            Guard::new(
                binding(),
                POLICY,
                &pins,
                History::Previous {
                    binding: binding_before,
                    used_at,
                    cooldown_secs,
                    rotated,
                },
            )
        };
        for b in foreign() {
            assert_eq!(open(b, 40, 60, true).err(), Some(Forbidden));
        }
        assert_eq!(open(binding(), 40, 60, true).err(), Some(RotationRequired));
        assert_eq!(open(prior, 40, 60, false).err(), Some(RotationRequired));
        assert_eq!(open(prior, 40, 0, true).err(), Some(InvalidPolicy));
        assert_eq!(open(prior, i64::MAX, 60, true).err(), Some(InvalidTime));
        assert_eq!(open(prior, -1, 60, true).err(), Some(InvalidTime));
        let receipts = acks();
        let facts = live(&receipts);
        assert_eq!(
            open(prior, 41, 60, true)
                .unwrap()
                .attempt(facts, admit(), 106, allow),
            Err(Cooldown)
        );
        assert!(open(prior, 40, 60, true)
            .unwrap()
            .attempt(facts, admit(), 106, allow)
            .is_ok());
        let mut g = open(prior, 41, 30, true).unwrap();
        assert_eq!(
            g.attempt(
                Live {
                    policy: TIGHT,
                    ..facts
                },
                admit(),
                106,
                allow
            ),
            Err(Cooldown)
        );
        assert_eq!(g.attempt(facts, admit(), 106, allow), Err(Cooldown));
    }
}
