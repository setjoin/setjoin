//! Offline subject tagging. Serialize attempts and observations through one
//! guard per trusted rule generation. Supply the decoded, unfolded subject
//! and server-issued delivery identity independently of message headers.
//! The caller owns durable fences, replay continuity, folding and signing.
//! An existing tag is never evidence that a rule already ran.
#![forbid(unsafe_code)]

use crate::authority::PIPELINE;
pub use crate::rule_action_throttle::{MAX_DELIVERIES_PER_HOUR as MAX_REPLAYS, WINDOW_SECONDS};
use crate::subject_prefix_guard as subject;
pub use crate::subject_prefix_guard::{Placement, MAX_SUBJECT_BYTES, MAX_TAG_BYTES};
pub use crate::transport_header_stamp_cap_guard::Binding;
use setjoin_authz::address::equal_fold;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, VecDeque};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy)]
pub struct Policy {
    pub binding: Binding,
    /// Inclusive UTF-8 bytes before trimming outer ASCII spaces.
    pub max_tag_bytes: usize,
    /// Includes the inserted separator and all original subject bytes.
    pub max_subject_bytes: usize,
    pub allow_prepend: bool,
    pub allow_append: bool,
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
    /// Stable across actors, retries and changes to tag or placement.
    pub delivery_digest: Option<[u8; 32]>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub tag: &'a str,
    pub placement: Placement,
}

/// Only fixed reasons may leave the guard as diagnostics.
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
    PlacementDenied,
    InvalidTag,
    InvalidSubject,
    TagTooLong,
    SubjectTooLong,
    Duplicate,
    Capacity,
}

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if self.binding != ceiling.binding
            || !(1..=ceiling.max_tag_bytes).contains(&self.max_tag_bytes)
            || !(1..=ceiling.max_subject_bytes).contains(&self.max_subject_bytes)
            || (self.allow_prepend && !ceiling.allow_prepend)
            || (self.allow_append && !ceiling.allow_append)
            || !(self.allow_prepend || self.allow_append)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        let next = Self {
            binding: self.binding,
            max_tag_bytes: self.max_tag_bytes.min(live.max_tag_bytes),
            max_subject_bytes: self.max_subject_bytes.min(live.max_subject_bytes),
            allow_prepend: self.allow_prepend && live.allow_prepend,
            allow_append: self.allow_append && live.allow_append,
        };
        if !next.allow_prepend && !next.allow_append {
            return Err(Denial::InvalidPolicy);
        }
        Ok(next)
    }
}

pub struct Guard {
    ceiling: Policy,
    held_floor: Policy,
    terminal: Option<Denial>,
    last_now: i64,
    // A fixed lifetime and monotone time keep expirations in insertion order.
    deliveries: VecDeque<(CtOutput<Sha256>, i64)>,
}

impl Guard {
    pub fn new(ceiling: Policy) -> Result<Self, Denial> {
        let binding = ceiling.binding;
        if binding.tenant_id <= 0 || binding.rule_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(Policy {
            binding,
            max_tag_bytes: MAX_TAG_BYTES,
            max_subject_bytes: MAX_SUBJECT_BYTES,
            allow_prepend: true,
            allow_append: true,
        })?;
        Ok(Self {
            ceiling,
            held_floor: ceiling,
            terminal: None,
            last_now: 0,
            deliveries: VecDeque::new(),
        })
    }

    /// Clockless. Matching terminal evidence can only strengthen the fence.
    /// Feed observations even when policy or authorization is unavailable.
    pub fn observe(&mut self, live: &Snapshot) -> Result<(), Denial> {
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

    /// Use fresh sealed principals from one admission and UTC Unix seconds.
    /// Every denial leaves the subject unchanged and consumes no replay slot.
    pub fn apply(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot,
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
        live: &Snapshot,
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
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        let expiry = now
            .checked_add(WINDOW_SECONDS)
            .ok_or(Denial::InvalidClock)?;
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.ceiling)?;
        let next = self.held_floor.intersect(policy)?;

        // A valid tightening survives a refused edit. An invalid observation
        // cannot advance time, discard replay evidence or disable both edges.
        self.held_floor = next;
        self.last_now = now;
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
        request.edit(subject, next)?;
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

// Match whole words at the requested edge, ignoring case and repeated spaces.
// Punctuation delimits a tag even when it touches the original subject.
fn present(subject: &str, tag: &str, placement: Placement) -> bool {
    let words = subject.split_ascii_whitespace();
    let parts = tag.split_ascii_whitespace();
    match placement {
        Placement::Prepend => matches_edge(words, parts, placement),
        Placement::Append => matches_edge(words.rev(), parts.rev(), placement),
    }
}

fn matches_edge<'a>(
    mut words: impl Iterator<Item = &'a str>,
    parts: impl Iterator<Item = &'a str>,
    placement: Placement,
) -> bool {
    let mut parts = parts.peekable();
    while let Some(part) = parts.next() {
        let Some(word) = words.next() else {
            return false;
        };
        if equal_fold(word, part) {
            continue;
        }
        if parts.peek().is_some() {
            return false;
        }
        // Simple case folding preserves scalar counts, but UTF-8 widths can
        // change. Find the boundary in the subject's own character indices.
        let n = part.chars().count();
        let edge = match placement {
            Placement::Prepend if !part.ends_with(char::is_alphanumeric) => word
                .char_indices()
                .nth(n)
                .and_then(|(end, _)| word.get(..end)),
            Placement::Append if !part.starts_with(char::is_alphanumeric) => word
                .char_indices()
                .rev()
                .nth(n)
                .and_then(|(start, c)| start.checked_add(c.len_utf8()))
                .and_then(|start| word.get(start..)),
            _ => None,
        };
        return edge.is_some_and(|s| equal_fold(s, part));
    }
    true
}

impl Request<'_> {
    fn edit(self, subject: &mut String, floor: Policy) -> Result<(), Denial> {
        let allowed = match self.placement {
            Placement::Prepend => floor.allow_prepend,
            Placement::Append => floor.allow_append,
        };
        if !allowed {
            return Err(Denial::PlacementDenied);
        }
        if self.tag.len() > floor.max_tag_bytes {
            return Err(Denial::TagTooLong);
        }
        if subject.len() > floor.max_subject_bytes {
            return Err(Denial::SubjectTooLong);
        }
        if self.tag.chars().any(forbidden) || self.tag.trim().is_empty() {
            return Err(Denial::InvalidTag);
        }
        if subject.chars().any(forbidden) {
            return Err(Denial::InvalidSubject);
        }
        if present(subject, self.tag.trim(), self.placement) {
            return Err(Denial::Duplicate);
        }

        // Stage the shared codec's exact separator and UTF-8 layout. Publish
        // only once the complete result fits the generation's tighter cap.
        let mut staged = String::new();
        staged
            .try_reserve(subject.len())
            .map_err(|_| Denial::Capacity)?;
        staged.push_str(subject);
        use subject::Error;
        match subject::apply(&mut staged, self.tag, self.placement) {
            Err(Error::InvalidTag) => return Err(Denial::InvalidTag),
            Err(Error::InvalidSubject) => return Err(Denial::InvalidSubject),
            Err(Error::TagTooLong) => return Err(Denial::TagTooLong),
            Err(Error::SubjectTooLong) => return Err(Denial::SubjectTooLong),
            Err(Error::Allocation) => return Err(Denial::Capacity),
            Ok(subject::Outcome::AlreadyPresent) => return Err(Denial::Duplicate),
            Ok(subject::Outcome::Inserted) => {}
        }
        if staged.len() > floor.max_subject_bytes {
            return Err(Denial::SubjectTooLong);
        }
        *subject = staged;
        Ok(())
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
    use Placement::{Append, Prepend};

    const RULE: Binding = Binding {
        tenant_id: 7,
        rule_id: 3,
        generation: Generation(4),
    };
    const POLICY: Policy = Policy {
        binding: RULE,
        max_tag_bytes: MAX_TAG_BYTES,
        max_subject_bytes: MAX_SUBJECT_BYTES,
        allow_prepend: true,
        allow_append: true,
    };
    const LIVE: Snapshot = Snapshot {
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
        placement: Prepend,
    };

    fn run(g: &mut Guard, live: Snapshot, request: Request<'_>, now: i64) -> Result<(), Denial> {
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
    fn grants_precede_transient_state_clock_policy_replay_and_content() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let quarantined = Snapshot {
            quarantined: true,
            ..LIVE
        };
        let mut original = "x".repeat(MAX_SUBJECT_BYTES + 1);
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
                    g.apply_with(&live, REQUEST, &mut original, now, |_| Err(Forbidden)),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(run(&mut g, quarantined, REQUEST, 1), Err(Quarantined));
        run(&mut g, LIVE, REQUEST, 0)?;
        assert_eq!(
            g.apply_with(&LIVE, REQUEST, &mut original, 1, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert!(original == "x".repeat(MAX_SUBJECT_BYTES + 1));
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

    #[test]
    fn disjoint_policy_cannot_wedge_floor_advance_time_or_evict_replays() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let prepend = Policy {
            allow_append: false,
            ..POLICY
        };
        let append = Policy {
            allow_prepend: false,
            max_tag_bytes: 1,
            max_subject_bytes: 1,
            ..POLICY
        };
        run(
            &mut g,
            Snapshot {
                policy: Some(prepend),
                ..LIVE
            },
            REQUEST,
            0,
        )?;
        assert_eq!(
            run(
                &mut g,
                Snapshot {
                    policy: Some(append),
                    ..LIVE
                },
                REQUEST,
                WINDOW_SECONDS
            ),
            Err(InvalidPolicy)
        );
        assert_eq!(run(&mut g, LIVE, REQUEST, 1), Err(Replay));
        let fresh = Snapshot {
            delivery_digest: Some([2; 32]),
            ..LIVE
        };
        assert_eq!(
            run(
                &mut g,
                fresh,
                Request {
                    placement: Append,
                    ..REQUEST
                },
                1
            ),
            Err(PlacementDenied)
        );
        run(&mut g, fresh, REQUEST, 1)
    }

    #[test]
    fn invalid_limits_foreign_policy_and_bad_clocks_do_not_change_state() -> Result<(), Denial> {
        for policy in [
            Policy {
                max_tag_bytes: 0,
                ..POLICY
            },
            Policy {
                max_tag_bytes: MAX_TAG_BYTES + 1,
                ..POLICY
            },
            Policy {
                max_subject_bytes: 0,
                ..POLICY
            },
            Policy {
                max_subject_bytes: MAX_SUBJECT_BYTES + 1,
                ..POLICY
            },
            Policy {
                allow_append: false,
                allow_prepend: false,
                ..POLICY
            },
        ] {
            assert_eq!(Guard::new(policy).err(), Some(InvalidPolicy));
        }
        let ceiling = Policy {
            max_tag_bytes: 4,
            max_subject_bytes: 8,
            allow_append: false,
            ..POLICY
        };
        let mut g = Guard::new(ceiling)?;
        let live = Snapshot {
            policy: Some(ceiling),
            ..LIVE
        };
        let tight = Policy {
            max_tag_bytes: 1,
            max_subject_bytes: 1,
            ..ceiling
        };
        for policy in [
            None,
            Some(Policy {
                binding: Binding { rule_id: 8, ..RULE },
                ..tight
            }),
            Some(Policy {
                max_tag_bytes: 5,
                ..tight
            }),
            Some(Policy {
                max_subject_bytes: 9,
                ..tight
            }),
            Some(Policy {
                allow_append: true,
                ..tight
            }),
            Some(Policy {
                max_tag_bytes: 0,
                ..tight
            }),
        ] {
            assert_eq!(
                run(&mut g, Snapshot { policy, ..live }, REQUEST, 99),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX, MAX_UNIX_SECONDS + 1] {
            assert_eq!(
                run(
                    &mut g,
                    Snapshot {
                        policy: Some(tight),
                        ..live
                    },
                    REQUEST,
                    now
                ),
                Err(InvalidClock)
            );
        }
        run(&mut g, live, REQUEST, 1)?;
        assert_eq!(run(&mut g, live, REQUEST, 0), Err(InvalidClock));
        Ok(())
    }

    #[test]
    fn valid_limits_persist_even_on_denial_and_wider_refresh() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let tight = Policy {
            max_tag_bytes: 2,
            max_subject_bytes: 4,
            ..POLICY
        };
        let live = Snapshot {
            policy: Some(tight),
            ..LIVE
        };
        assert_eq!(run(&mut g, live, REQUEST, 0), Err(TagTooLong));
        assert_eq!(run(&mut g, LIVE, REQUEST, 0), Err(TagTooLong));
        for placement in [Prepend, Append] {
            let mut value = "é".to_owned();
            let req = Request {
                tag: "é",
                placement,
                ..REQUEST
            };
            let mut different = "ø".to_owned();
            assert_eq!(
                g.apply_with(&LIVE, req, &mut different, 0, |_| Ok(())),
                Err(SubjectTooLong)
            );
            assert!(different == "ø");
            let padded = Request { tag: " x ", ..req };
            assert_eq!(
                g.apply_with(&LIVE, padded, &mut value, 0, |_| Ok(())),
                Err(TagTooLong)
            );
            assert!(value == "é");
        }
        run(
            &mut g,
            LIVE,
            Request {
                tag: "é",
                ..REQUEST
            },
            0,
        )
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
            placement: Append,
            tag: "changed",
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
    fn tagging_preserves_spaces_and_refuses_duplicate_edges() -> Result<(), Denial> {
        for (placement, original, expected) in [
            (Prepend, "", "[A]"),
            (Append, "", "[A]"),
            (Prepend, "  x", "[A]  x"),
            (Append, "x  ", "x  [A]"),
            (Prepend, "x [A]", "[A] x [A]"),
            (Append, "[A] x", "[A] x [A]"),
        ] {
            let req = Request {
                placement,
                tag: " [A] ",
                ..REQUEST
            };
            let mut value = original.to_owned();
            req.edit(&mut value, POLICY)?;
            assert!(value == expected);
            assert_eq!(req.edit(&mut value, POLICY), Err(Duplicate));
            assert!(value == expected);
        }
        for (placement, tag, original) in [
            (Prepend, "[A]", " [a]  text"),
            (Append, "[A]", "text   [a] "),
            (Prepend, "[A]", "[A]text"),
            (Append, "[A]", "text[A]"),
            (Prepend, "[A]", "[a]text"),
            (Append, "[A]", "text[a]"),
            (Prepend, "X É:", "x   é:text"),
            (Append, "[K]", "字[K]"),
            (Prepend, "[X É]", "[x   é] text"),
            (Append, "[X É]", "text [x   é]"),
        ] {
            let req = Request {
                placement,
                tag,
                ..REQUEST
            };
            let mut value = original.to_owned();
            assert_eq!(req.edit(&mut value, POLICY), Err(Duplicate));
            assert!(value == original);
        }
        let mut value = "EXTERNAL".to_owned();
        Request {
            tag: "EXT",
            ..REQUEST
        }
        .edit(&mut value, POLICY)?;
        assert!(value == "EXT EXTERNAL");
        Ok(())
    }

    #[test]
    fn control_and_invisible_text_is_rejected_before_trimming_or_dedup() {
        for placement in [Prepend, Append] {
            for tag in ["", "   ", "x\r\nBcc: hidden", "x\n ", "\t", "x\u{c}"] {
                let req = Request {
                    placement,
                    tag,
                    ..REQUEST
                };
                assert_eq!(req.edit(&mut String::new(), POLICY), Err(InvalidTag));
            }
            let forbidden = (0..=31)
                .chain(127..=159)
                .chain(0xfe00..=0xfe0f)
                .chain(0xe0100..=0xe01ef)
                .chain([
                    0xa0, 0xad, 0x34f, 0x61c, 0x115f, 0x1160, 0x1680, 0x180e, 0x2007, 0x200b,
                    0x200d, 0x200f, 0x2028, 0x2029, 0x202a, 0x202e, 0x202f, 0x205f, 0x2060, 0x2066,
                    0x2069, 0x3000, 0x3164, 0xfeff, 0xffa0, 0xe0001,
                ]);
            for c in forbidden.filter_map(char::from_u32) {
                let tag = format!("[A]{c}");
                let mut value = String::from("[A] private [A]");
                let req = Request {
                    placement,
                    tag: &tag,
                    ..REQUEST
                };
                let result = req.edit(&mut value, POLICY);
                assert_eq!(result, Err(InvalidTag));
                assert_eq!(format!("{result:?}"), "Err(InvalidTag)");
                assert!(value == "[A] private [A]");

                let original = format!("[A] private{c} [A]");
                let mut value = original.clone();
                let req = Request {
                    placement,
                    ..REQUEST
                };
                let result = req.edit(&mut value, POLICY);
                assert_eq!(result, Err(InvalidSubject));
                assert_eq!(format!("{result:?}"), "Err(InvalidSubject)");
                assert!(value == original);
            }
        }
    }

    #[test]
    fn utf8_bytes_include_raw_tag_padding_and_separator_without_truncation() -> Result<(), Denial> {
        let tag = "é".repeat(MAX_TAG_BYTES / 2);
        for placement in [Prepend, Append] {
            let req = Request {
                placement,
                tag: &tag,
                ..REQUEST
            };
            let mut value = "x".repeat(MAX_SUBJECT_BYTES - tag.len() - 1);
            req.edit(&mut value, POLICY)?;
            assert_eq!(value.len(), MAX_SUBJECT_BYTES);

            let padded = format!("{tag} ");
            let over = Request {
                tag: &padded,
                ..req
            };
            assert_eq!(over.edit(&mut String::new(), POLICY), Err(TagTooLong));
            for size in [MAX_SUBJECT_BYTES - tag.len(), MAX_SUBJECT_BYTES + 1] {
                let original = "x".repeat(size);
                let mut value = original.clone();
                assert_eq!(req.edit(&mut value, POLICY), Err(SubjectTooLong));
                assert!(value == original);
            }
        }
        Ok(())
    }
}
