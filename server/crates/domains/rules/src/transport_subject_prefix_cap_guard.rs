//! Offline prepend of one `[tag]` to a decoded, unfolded Subject. Keep a guard
//! per trusted rule generation and serialize edits to a delivery across rules.
//! Count all leading bracketed tags, even those outside this rule's allowlist.
//! Sender-supplied text never proves prior execution. Stop on any denial.
//!
//! The caller owns durable fences, delivery identity and atomic publication.
//! Fold with [crate::subject_prefix_guard::fold_subject] before signing.
#![forbid(unsafe_code)]

use crate::authority::PIPELINE;
pub use crate::rule_action_throttle::{
    MAX_ACTIONS as MAX_PREFIXES, MAX_DELIVERIES_PER_HOUR as MAX_REPLAYS, WINDOW_SECONDS,
};
use crate::subject_prefix_guard as subject;
pub use crate::subject_prefix_guard::{MAX_SUBJECT_BYTES, MAX_TAG_BYTES};
pub use crate::transport_header_stamp_cap_guard::Binding;
use setjoin_authz::address::equal_fold;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, VecDeque};

pub const MAX_ALLOWED_TAGS: usize = crate::header_stamp_guard::MAX_ALLOWLIST_NAMES;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Limits {
    /// Includes any outer ASCII spaces in the request.
    pub max_tag_bytes: usize,
    /// Includes the proposed tag and any separator.
    pub max_subject_bytes: usize,
    pub max_prefixes: usize,
    pub allow_stacking: bool,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: Binding,
    pub limits: Limits,
    /// Exact, unpadded bracketed tags. A live selection may only shrink
    /// the initial set. An empty effective selection is invalid.
    pub allowed_tags: &'a [&'a str],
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
    pub policy: Option<Policy<'a>>,
    /// Stable server-issued key across actors, retries and changes of tag.
    pub delivery_digest: Option<[u8; 32]>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub tag: &'a str,
}

/// Only fixed reasons may appear in diagnostics.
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
    InvalidDigest,
    Replay,
    InvalidTag,
    NotAllowed,
    TagTooLong,
    InvalidSubject,
    SubjectTooLong,
    PrefixLimit,
    Duplicate,
    Capacity,
}

impl Limits {
    pub const MAX: Self = Self {
        max_tag_bytes: MAX_TAG_BYTES,
        max_subject_bytes: MAX_SUBJECT_BYTES,
        max_prefixes: MAX_PREFIXES,
        allow_stacking: true,
    };

    fn intersect(self, live: Self) -> Self {
        Self {
            max_tag_bytes: self.max_tag_bytes.min(live.max_tag_bytes),
            max_subject_bytes: self.max_subject_bytes.min(live.max_subject_bytes),
            max_prefixes: self.max_prefixes.min(live.max_prefixes),
            allow_stacking: self.allow_stacking && live.allow_stacking,
        }
    }

    fn fits(self, tag: &str) -> bool {
        tag.len() <= self.max_tag_bytes && tag.len() <= self.max_subject_bytes
    }
}

impl Policy<'_> {
    fn validate(self, ceiling: Limits) -> Result<(), Denial> {
        if self.limits.intersect(ceiling) != self.limits
            || self.limits.max_prefixes == 0
            || !(1..=MAX_ALLOWED_TAGS).contains(&self.allowed_tags.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        for (index, &tag) in self.allowed_tags.iter().enumerate() {
            if tag.len() > MAX_TAG_BYTES
                || !valid_tag(tag)
                || self
                    .allowed_tags
                    .iter()
                    .take(index)
                    .any(|&prior| prior == tag)
            {
                return Err(Denial::InvalidPolicy);
            }
        }
        if !self.allowed_tags.iter().any(|tag| self.limits.fits(tag)) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

struct Floor<'a> {
    limits: Limits,
    tags: Vec<&'a str>,
}

impl Floor<'_> {
    fn tighten(&mut self, live: Policy<'_>) -> Result<(), Denial> {
        let limits = self.limits.intersect(live.limits);
        let keep = |tag: &&str| limits.fits(tag) && live.allowed_tags.contains(tag);
        // A nonempty textual intersection can still have no usable tag.
        if !self.tags.iter().any(keep) {
            return Err(Denial::InvalidPolicy);
        }
        self.tags.retain(keep);
        self.limits = limits;
        Ok(())
    }
}

pub struct Guard<'a> {
    ceiling: Policy<'a>,
    held_floor: Floor<'a>,
    terminal: Option<Denial>,
    last_now: i64,
    // Fixed lifetime and monotone time keep expirations in insertion order.
    deliveries: VecDeque<(CtOutput<Sha256>, i64)>,
}

impl<'a> Guard<'a> {
    pub fn new(ceiling: Policy<'a>) -> Result<Self, Denial> {
        let binding = ceiling.binding;
        if binding.tenant_id <= 0 || binding.rule_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(Limits::MAX)?;
        let mut tags = Vec::new();
        tags.try_reserve_exact(ceiling.allowed_tags.len())
            .map_err(|_| Denial::Capacity)?;
        tags.extend_from_slice(ceiling.allowed_tags);
        Ok(Self {
            ceiling,
            held_floor: Floor {
                limits: ceiling.limits,
                tags,
            },
            terminal: None,
            last_now: 0,
            deliveries: VecDeque::new(),
        })
    }

    /// Feed matching terminal evidence even when the clock, policy or session
    /// is unavailable. A stronger reason supersedes a weaker one permanently.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.ceiling.binding {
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

    /// Use sealed principals from the same admission and UTC Unix seconds.
    /// A denial leaves the subject intact and consumes no replay slot.
    pub fn apply(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot<'_>,
        request: Request<'_>,
        subject: &mut String,
        now: i64,
    ) -> Result<(), Denial> {
        self.apply_with(live, request, subject, now, |tenant| {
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
        })
    }

    fn apply_with(
        &mut self,
        live: &Snapshot<'_>,
        request: Request<'_>,
        subject: &mut String,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.ceiling.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        authorize(self.ceiling.binding.tenant_id)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        let expiry = now
            .checked_add(WINDOW_SECONDS)
            .ok_or(Denial::InvalidClock)?;
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        if policy.binding != self.ceiling.binding {
            return Err(Denial::InvalidPolicy);
        }
        policy.validate(self.ceiling.limits)?;
        if policy.allowed_tags.len() > self.ceiling.allowed_tags.len()
            || policy
                .allowed_tags
                .iter()
                .any(|tag| !self.ceiling.allowed_tags.contains(tag))
        {
            return Err(Denial::InvalidPolicy);
        }

        // Commit only a usable intersection, even on a subsequently denied edit.
        self.held_floor.tighten(policy)?;
        self.last_now = now;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        while self.deliveries.front().is_some_and(|(_, end)| *end <= now) {
            self.deliveries.pop_front();
        }
        let key =
            CtOutput::<Sha256>::new(live.delivery_digest.ok_or(Denial::InvalidDigest)?.into());
        if key == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidDigest);
        }
        if self.deliveries.iter().any(|(prior, _)| prior == &key) {
            return Err(Denial::Replay);
        }
        if self.deliveries.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        self.deliveries
            .try_reserve(1)
            .map_err(|_| Denial::Capacity)?;
        request.edit(subject, &self.held_floor)?;
        self.deliveries.push_back((key, expiry));
        Ok(())
    }
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}'
            | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

fn valid_label(label: &str) -> bool {
    !label.trim_matches(' ').is_empty() && !label.contains(['[', ']'])
}

fn valid_tag(tag: &str) -> bool {
    !tag.chars().any(forbidden)
        && tag
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .is_some_and(valid_label)
}

// Authorization uses exact pins. For duplicate detection only, ignore case
// and extra spaces so that an already visible tag is never stacked twice.
fn same_label(left: &str, right: &str) -> bool {
    let mut words = right.split_ascii_whitespace();
    left.split_ascii_whitespace()
        .all(|word| words.next().is_some_and(|other| equal_fold(word, other)))
        && words.next().is_none()
}

fn check_stack(subject: &str, tag: &str, limits: Limits) -> Result<(), Denial> {
    let wanted = tag.trim_matches(['[', ']']);
    let mut rest = subject;
    let mut count = 1usize; // Include the requested tag.
    while let Some(after_open) = rest.trim_start_matches(' ').strip_prefix('[') {
        let (label, tail) = after_open.split_once(']').ok_or(Denial::InvalidSubject)?;
        if !valid_label(label) {
            return Err(Denial::InvalidSubject);
        }
        if same_label(label, wanted) {
            return Err(Denial::Duplicate);
        }
        count = count.checked_add(1).ok_or(Denial::PrefixLimit)?;
        if !limits.allow_stacking || count > limits.max_prefixes {
            return Err(Denial::PrefixLimit);
        }
        rest = tail;
    }
    Ok(())
}

impl Request<'_> {
    fn edit(self, value: &mut String, floor: &Floor<'_>) -> Result<(), Denial> {
        let limits = floor.limits;
        if self.tag.len() > limits.max_tag_bytes {
            return Err(Denial::TagTooLong);
        }
        if value.len() > limits.max_subject_bytes {
            return Err(Denial::SubjectTooLong);
        }
        let tag = self.tag.trim_matches(' ');
        if !valid_tag(tag) {
            return Err(Denial::InvalidTag);
        }
        if !floor.tags.contains(&tag) {
            return Err(Denial::NotAllowed);
        }
        if value.chars().any(forbidden) {
            return Err(Denial::InvalidSubject);
        }
        check_stack(value, tag, limits)?;

        // Preflight the shared codec's exact layout before its fallible reserve.
        let separator = !value.is_empty() && !value.starts_with(' ');
        value
            .len()
            .checked_add(tag.len())
            .and_then(|len| len.checked_add(usize::from(separator)))
            .filter(|&len| len <= limits.max_subject_bytes)
            .ok_or(Denial::SubjectTooLong)?;
        use subject::{Error, Outcome, Placement};
        match subject::apply(value, tag, Placement::Prepend) {
            Ok(Outcome::Inserted) => Ok(()),
            Ok(Outcome::AlreadyPresent) => Err(Denial::Duplicate),
            Err(Error::InvalidTag) => Err(Denial::InvalidTag),
            Err(Error::InvalidSubject) => Err(Denial::InvalidSubject),
            Err(Error::TagTooLong) => Err(Denial::TagTooLong),
            Err(Error::SubjectTooLong) => Err(Denial::SubjectTooLong),
            Err(Error::Allocation) => Err(Denial::Capacity),
        }
    }
}

// Exact system column of admin-identity's private PERM_CLASSES, including
// shared reads. A parity test checks this projection against the owner.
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
            || self.admin_scope != Some(tenant)
            || self.global_pipeline
            // An unrestricted second role cannot widen a scoped pipeline grant.
            || self.roles != 1
            || !self.unconfined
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

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const RULE: Binding = Binding {
        tenant_id: 7,
        rule_id: 3,
        generation: Generation(4),
    };
    const POLICY: Policy<'static> = Policy {
        binding: RULE,
        limits: Limits::MAX,
        allowed_tags: &["[A]", "[B]", "[Long]", "[多 字]"],
    };
    const LIVE: Snapshot<'static> = Snapshot {
        binding: RULE,
        legal_hold: false,
        immutable: false,
        locked: false,
        compromised: false,
        disabled: false,
        revoked: false,
        quarantined: false,
        policy: Some(POLICY),
        delivery_digest: Some([1; 32]),
    };
    const REQUEST: Request<'static> = Request {
        binding: RULE,
        tag: "[A]",
    };

    fn run(
        g: &mut Guard,
        live: Snapshot<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        g.apply_with(&live, request, &mut String::new(), now, |_| Ok(()))
    }

    #[test]
    fn binding_is_checked_before_observing_or_disclosing_a_fence() -> Result<(), Denial> {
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
                Guard::new(Policy { binding, ..POLICY }).err(),
                Some(InvalidBinding)
            );
        }
        let stopped = Snapshot {
            legal_hold: true,
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..RULE
            },
            Binding { rule_id: 9, ..RULE },
            Binding {
                generation: Generation(5),
                ..RULE
            },
        ] {
            let mut g = Guard::new(POLICY)?;
            let foreign = Request { binding, ..REQUEST };
            assert_eq!(run(&mut g, stopped, foreign, 0), Err(InvalidBinding));
            assert_eq!(
                g.observe(&Snapshot { binding, ..stopped }),
                Err(InvalidBinding)
            );
            let quarantine = Snapshot {
                quarantined: true,
                ..LIVE
            };
            assert_eq!(run(&mut g, quarantine, foreign, 0), Err(InvalidBinding));
            g.observe(&LIVE)?;
            assert_eq!(g.observe(&stopped), Err(LegalHold));
            assert_eq!(run(&mut g, LIVE, foreign, 0), Err(InvalidBinding));
            assert_eq!(
                run(&mut g, Snapshot { binding, ..LIVE }, REQUEST, 0),
                Err(InvalidBinding)
            );
        }
        Ok(())
    }

    #[test]
    fn terminal_evidence_precedes_authorization_and_only_strengthens() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let mut live = Snapshot {
            policy: None,
            revoked: true,
            ..LIVE
        };
        for reason in [Revoked, Disabled, Compromised, Locked, Immutable, LegalHold] {
            match reason {
                Disabled => live.disabled = true,
                Compromised => live.compromised = true,
                Locked => live.locked = true,
                Immutable => live.immutable = true,
                LegalHold => live.legal_hold = true,
                _ => {}
            }
            assert_eq!(
                g.apply_with(&live, REQUEST, &mut String::new(), -1, |_| Err(Forbidden)),
                Err(reason)
            );
            assert_eq!(g.observe(&LIVE), Err(reason));
            assert_eq!(Guard::new(POLICY)?.observe(&live), Err(reason));
        }
        Ok(())
    }

    #[test]
    fn authorization_precedes_quarantine_clock_policy_replay_and_content() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let quarantined = Snapshot {
            quarantined: true,
            ..LIVE
        };
        let mut value = "x".repeat(MAX_SUBJECT_BYTES + 1);
        for live in [
            quarantined,
            Snapshot {
                policy: None,
                ..LIVE
            },
            LIVE,
        ] {
            for now in [0, i64::MAX] {
                assert_eq!(
                    g.apply_with(&live, REQUEST, &mut value, now, |_| Err(Forbidden)),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(run(&mut g, quarantined, REQUEST, 0), Err(Quarantined));
        run(&mut g, LIVE, REQUEST, 0)?;
        assert_eq!(
            g.apply_with(&LIVE, REQUEST, &mut value, 1, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert!(value == "x".repeat(MAX_SUBJECT_BYTES + 1));
        Ok(())
    }

    #[test]
    fn only_a_single_direct_tenant_pipeline_role_with_exact_system_sod_passes() -> Result<(), Denial>
    {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .ok_or(Forbidden)?;
        let (table, _) = source.split_once("];").ok_or(Forbidden)?;
        let canonical: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"system\""))
            .filter_map(|(name, _)| name.split('"').nth(1))
            .collect();
        assert_eq!(canonical, SYSTEM_PERMISSIONS.iter().copied().collect());
        let set = |names: &[&str]| names.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
        let actor = ActorId::new(1).map_err(|_| Forbidden)?;
        let identity = (actor, Generation(9));
        let access = Access {
            user: identity,
            admin: identity,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global_pipeline: false,
            classes: Some(&set(&["system"])),
            permissions: &set(&PIPELINE),
        };
        access.require_direct_user(7)?;
        Access {
            permissions: &set(SYSTEM_PERMISSIONS),
            ..access
        }
        .require_direct_user(7)?;
        for invalid in [
            Access {
                direct: false,
                ..access
            },
            Access {
                user: (actor, Generation(0)),
                admin: (actor, Generation(0)),
                ..access
            },
            Access {
                admin: (actor, Generation(3)),
                ..access
            },
            Access {
                admin: (ActorId::new(2).map_err(|_| Forbidden)?, identity.1),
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
                admin_scope: None,
                ..access
            },
            Access {
                admin_scope: Some(8),
                ..access
            },
            Access {
                global_pipeline: true,
                ..access
            },
            Access { roles: 0, ..access },
            Access { roles: 2, ..access },
            Access {
                unconfined: false,
                ..access
            },
            Access {
                classes: None,
                ..access
            },
            Access {
                classes: Some(&set(&["security"])),
                ..access
            },
            Access {
                classes: Some(&set(&["system", "audit"])),
                ..access
            },
            Access {
                permissions: &set(&["users.read"]),
                ..access
            },
            Access {
                permissions: &set(&["mail.pipeline", "users.impersonate"]),
                ..access
            },
            Access {
                permissions: &set(&["mail.pipeline", "mail.security"]),
                ..access
            },
            Access {
                permissions: &set(&["mail.pipeline", "*"]),
                ..access
            },
        ] {
            assert_eq!(invalid.require_direct_user(7), Err(Forbidden));
        }
        Ok(())
    }

    fn with_policy(policy: Policy<'_>) -> Snapshot<'_> {
        Snapshot {
            policy: Some(policy),
            ..LIVE
        }
    }

    #[test]
    fn stale_refresh_cannot_restore_a_pin_or_relax_any_limit() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let limits = Limits {
            max_tag_bytes: 4,
            max_subject_bytes: 10,
            max_prefixes: 2,
            allow_stacking: true,
        };
        let tight = Policy {
            limits,
            allowed_tags: &["[A]"],
            ..POLICY
        };
        let other = Request {
            tag: "[B]",
            ..REQUEST
        };
        // Even a refused edit observes the restrictions.
        assert_eq!(run(&mut g, with_policy(tight), other, 1), Err(NotAllowed));
        assert_eq!(run(&mut g, LIVE, other, 1), Err(NotAllowed));
        assert_eq!(
            run(
                &mut g,
                LIVE,
                Request {
                    tag: " [A] ",
                    ..REQUEST
                },
                1
            ),
            Err(TagTooLong)
        );
        let mut value = "x".repeat(7);
        assert_eq!(
            g.apply_with(&LIVE, REQUEST, &mut value, 1, |_| Ok(())),
            Err(SubjectTooLong)
        );
        assert!(value == "xxxxxxx");
        let mut stacked = String::from("[X][Y]");
        assert_eq!(
            g.apply_with(&LIVE, REQUEST, &mut stacked, 1, |_| Ok(())),
            Err(PrefixLimit)
        );
        assert!(stacked == "[X][Y]");

        let no_stack = Policy {
            limits: Limits {
                allow_stacking: false,
                ..Limits::MAX
            },
            ..POLICY
        };
        let mut single = String::from("[B]");
        for live in [with_policy(no_stack), LIVE] {
            assert_eq!(
                g.apply_with(&live, REQUEST, &mut single, 2, |_| Ok(())),
                Err(PrefixLimit)
            );
        }
        assert!(
            g.held_floor.limits
                == Limits {
                    allow_stacking: false,
                    ..limits
                }
        );
        assert_eq!(run(&mut g, LIVE, other, 2), Err(NotAllowed));
        run(&mut g, LIVE, REQUEST, 2)
    }

    #[test]
    fn disjoint_intersection_cannot_wedge_floor_advance_time_or_evict_replays() -> Result<(), Denial>
    {
        let mut g = Guard::new(POLICY)?;
        let pinned = Policy {
            allowed_tags: &["[A]", "[Long]"],
            ..POLICY
        };
        run(&mut g, with_policy(pinned), REQUEST, 0)?;
        let smaller = Limits {
            max_tag_bytes: 3,
            max_subject_bytes: 3,
            max_prefixes: 1,
            allow_stacking: false,
        };
        for allowed_tags in [&["[B]"][..], &["[B]", "[Long]"]] {
            // The second intersection retains only a tag too long to use.
            let live = with_policy(Policy {
                allowed_tags,
                limits: smaller,
                ..POLICY
            });
            assert_eq!(
                run(&mut g, live, REQUEST, WINDOW_SECONDS),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(run(&mut g, LIVE, REQUEST, 1), Err(Replay));
        let other = Snapshot {
            delivery_digest: Some([2; 32]),
            ..LIVE
        };
        assert_eq!(
            run(
                &mut g,
                other,
                Request {
                    tag: "[B]",
                    ..REQUEST
                },
                1
            ),
            Err(NotAllowed)
        );
        let mut value = String::from("[X]");
        let long = Request {
            tag: "[Long]",
            ..REQUEST
        };
        g.apply_with(&other, long, &mut value, 1, |_| Ok(()))?;
        assert!(value == "[Long] [X]");
        Ok(())
    }

    #[test]
    fn invalid_clocks_and_policies_do_not_change_state() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        for limits in [
            Limits {
                max_tag_bytes: 0,
                ..Limits::MAX
            },
            Limits {
                max_tag_bytes: MAX_TAG_BYTES + 1,
                ..Limits::MAX
            },
            Limits {
                max_subject_bytes: 0,
                ..Limits::MAX
            },
            Limits {
                max_subject_bytes: MAX_SUBJECT_BYTES + 1,
                ..Limits::MAX
            },
            Limits {
                max_prefixes: 0,
                ..Limits::MAX
            },
            Limits {
                max_prefixes: MAX_PREFIXES + 1,
                ..Limits::MAX
            },
        ] {
            let policy = Policy { limits, ..POLICY };
            assert_eq!(Guard::new(policy).err(), Some(InvalidPolicy));
            assert_eq!(
                run(&mut g, with_policy(policy), REQUEST, 50),
                Err(InvalidPolicy)
            );
        }
        for allowed_tags in [
            &[][..],
            &["[A]", "[A]"],
            &["[]"],
            &["[   ]"],
            &["[A][B]"],
            &["[A] "],
            &["[A]", "[B\r\n]"],
            &["[A]"; MAX_ALLOWED_TAGS + 1],
        ] {
            let policy = Policy {
                allowed_tags,
                ..POLICY
            };
            assert_eq!(Guard::new(policy).err(), Some(InvalidPolicy));
        }
        let tight = Policy {
            allowed_tags: &["[B]"],
            ..POLICY
        };
        for policy in [
            None,
            Some(Policy {
                binding: Binding { rule_id: 9, ..RULE },
                ..tight
            }),
            Some(Policy {
                allowed_tags: &["[B]", "[Unknown]"],
                ..tight
            }),
        ] {
            assert_eq!(
                run(&mut g, Snapshot { policy, ..LIVE }, REQUEST, 50),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX, MAX_UNIX_SECONDS + 1] {
            assert_eq!(
                run(&mut g, with_policy(tight), REQUEST, now),
                Err(InvalidClock)
            );
        }
        run(&mut g, LIVE, REQUEST, 1)?;
        assert_eq!(run(&mut g, LIVE, REQUEST, 0), Err(InvalidClock));
        Ok(())
    }

    #[test]
    fn replay_is_per_delivery_and_expires_at_the_window_boundary() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        for delivery_digest in [None, Some([0; 32])] {
            assert_eq!(
                run(
                    &mut g,
                    Snapshot {
                        delivery_digest,
                        ..LIVE
                    },
                    REQUEST,
                    0
                ),
                Err(InvalidDigest)
            );
        }
        let other = Snapshot {
            delivery_digest: Some([2; 32]),
            ..LIVE
        };
        run(&mut g, LIVE, REQUEST, 0)?;
        run(&mut g, other, REQUEST, 1)?;
        let changed = Request {
            tag: "[B]",
            ..REQUEST
        };
        assert_eq!(run(&mut g, LIVE, changed, WINDOW_SECONDS - 1), Err(Replay));
        run(&mut g, LIVE, changed, WINDOW_SECONDS)?;
        assert_eq!(run(&mut g, other, REQUEST, WINDOW_SECONDS), Err(Replay));
        run(&mut g, other, REQUEST, WINDOW_SECONDS + 1)?;
        assert_eq!(g.deliveries.len(), 2);
        Ok(())
    }

    #[test]
    fn full_replay_cache_fails_closed_until_expiry() -> Result<(), Denial> {
        use sha2::Digest;
        let mut g = Guard::new(POLICY)?;
        for i in 0..MAX_REPLAYS {
            g.deliveries.push_back((
                CtOutput::new(Sha256::digest(i.to_be_bytes())),
                WINDOW_SECONDS,
            ));
        }
        let mut value = String::from("text");
        assert_eq!(
            g.apply_with(&LIVE, REQUEST, &mut value, 1, |_| Ok(())),
            Err(Capacity)
        );
        assert!(value == "text");
        run(&mut g, LIVE, REQUEST, WINDOW_SECONDS)?;
        assert_eq!(g.deliveries.len(), 1);
        Ok(())
    }

    #[test]
    fn counts_adjacent_and_unlisted_tags_and_deduplicates_the_whole_stack() -> Result<(), Denial> {
        let policy = Policy {
            limits: Limits {
                max_prefixes: 3,
                ..Limits::MAX
            },
            ..POLICY
        };
        for (original, expected) in [
            ("", "[A]"),
            ("  body", "[A]  body"),
            ("[X][Y]body", "[A] [X][Y]body"),
            ("[AA] body [A]", "[A] [AA] body [A]"),
        ] {
            let mut g = Guard::new(policy)?;
            let mut value = original.to_owned();
            let request = Request {
                tag: " [A] ",
                ..REQUEST
            };
            g.apply_with(&with_policy(policy), request, &mut value, 0, |_| Ok(()))?;
            assert!(value == expected);
        }
        let mut g = Guard::new(policy)?;
        for (original, tag, reason) in [
            ("[A]body", "[A]", Duplicate),
            (" [X]  [A] body", "[A]", Duplicate),
            ("[X][ a ]", "[A]", Duplicate),
            ("[X][多   字]", "[多 字]", Duplicate),
            (" [X]  [Y][Z] body", "[A]", PrefixLimit),
            ("[X][[A]]", "[A]", InvalidSubject),
            ("[X][", "[A]", InvalidSubject),
            ("body", "[a]", NotAllowed),
            ("body", "[A][B]", InvalidTag),
        ] {
            let mut value = original.to_owned();
            let request = Request { tag, ..REQUEST };
            assert_eq!(
                g.apply_with(&with_policy(policy), request, &mut value, 0, |_| Ok(())),
                Err(reason)
            );
            assert!(value == original);
        }
        assert!(g.deliveries.is_empty());
        Ok(())
    }

    #[test]
    fn utf8_bytes_include_padding_and_the_actual_separator() -> Result<(), Denial> {
        let tag = format!("[{}]", "é".repeat((MAX_TAG_BYTES - 2) / 2));
        let policy = Policy {
            allowed_tags: &[&tag],
            ..POLICY
        };
        let mut g = Guard::new(policy)?;
        let request = Request {
            tag: &tag,
            ..REQUEST
        };
        let padded = format!(" {tag}");
        let live = with_policy(policy);
        assert_eq!(
            run(
                &mut g,
                live,
                Request {
                    tag: &padded,
                    ..request
                },
                0
            ),
            Err(TagTooLong)
        );
        for size in [MAX_SUBJECT_BYTES - tag.len(), MAX_SUBJECT_BYTES + 1] {
            let mut value = "x".repeat(size);
            assert_eq!(
                g.apply_with(&live, request, &mut value, 0, |_| Ok(())),
                Err(SubjectTooLong)
            );
            assert!(value == "x".repeat(size));
        }
        for space in ["", " "] {
            let mut value = format!("{space}{}", "x".repeat(MAX_SUBJECT_BYTES - tag.len() - 1));
            Guard::new(policy)?.apply_with(&live, request, &mut value, 0, |_| Ok(()))?;
            assert_eq!(value.len(), MAX_SUBJECT_BYTES);
        }
        Ok(())
    }

    #[test]
    fn controls_and_invisibles_are_rejected_before_dedup_with_fixed_diagnostics(
    ) -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let forbidden = (0..=31)
            .chain(127..=159)
            .chain(0xfe00..=0xfe0f)
            .chain(0xe0100..=0xe01ef)
            .chain([
                0xa0, 0xad, 0x34f, 0x61c, 0x115f, 0x1160, 0x1680, 0x180e, 0x2007, 0x200b, 0x200d,
                0x200f, 0x2028, 0x2029, 0x202a, 0x202e, 0x202f, 0x205f, 0x2060, 0x2066, 0x2069,
                0x3000, 0x3164, 0xfeff, 0xffa0, 0xe0001,
            ]);
        for c in forbidden.filter_map(char::from_u32) {
            let tag = format!("[A{c}]");
            let invalid = Policy {
                allowed_tags: &[&tag],
                ..POLICY
            };
            assert_eq!(Guard::new(invalid).err(), Some(InvalidPolicy));
            let request = Request {
                tag: &tag,
                ..REQUEST
            };
            assert_eq!(run(&mut g, LIVE, request, 0), Err(InvalidTag));

            let original = format!("[A] private{c}text");
            let mut value = original.clone();
            let result = g.apply_with(&LIVE, REQUEST, &mut value, 0, |_| Ok(()));
            assert_eq!(result, Err(InvalidSubject));
            assert_eq!(format!("{result:?}"), "Err(InvalidSubject)");
            assert!(value == original);
        }
        assert!(g.deliveries.is_empty());
        Ok(())
    }
}
