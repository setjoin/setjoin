//! Offline size admission for one transport rule generation. Serialize attempts
//! and lifecycle observations across actors. The caller owns durable fences and
//! replay protection across restarts, and supplies complete server measurements
//! of one immutable delivery. Never use sender-declared sizes or delivery keys.
//!
//! Count each decoded MIME attachment once, including inline and repeated parts.
//! Archive expansion, executable screening and wire limits remain separate checks.
#![forbid(unsafe_code)]

pub use crate::attachment_ext_block_guard::{MAX_ATTACHMENTS as MAX_FILES, MAX_NAME_BYTES};
pub use crate::attachment_sandbox_gate::MAX_ATTACHMENT_BYTES as MAX_SINGLE_BYTES;
use crate::authority::PIPELINE;
pub use crate::rule_action_throttle::{MAX_DELIVERIES_PER_HOUR as MAX_REPLAYS, WINDOW_SECONDS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, VecDeque};

pub const MAX_TOTAL_BYTES: u64 = MAX_SINGLE_BYTES * MAX_FILES as u64;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub rule_id: i64,
    pub generation: Generation,
}

/// Inclusive decoded byte and count limits. A forbidden disposition rejects
/// the entire message, so disabling one can never exclude it from accounting.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub binding: Binding,
    pub max_single_bytes: u64,
    pub max_total_bytes: u64,
    pub max_files: usize,
    pub allow_attached: bool,
    pub allow_inline: bool,
}

impl Policy {
    pub const fn maximum(binding: Binding) -> Self {
        Self {
            binding,
            max_single_bytes: MAX_SINGLE_BYTES,
            max_total_bytes: MAX_TOTAL_BYTES,
            max_files: MAX_FILES,
            allow_attached: true,
            allow_inline: true,
        }
    }

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if self.binding != ceiling.binding
            || !(1..=ceiling.max_single_bytes).contains(&self.max_single_bytes)
            || !(1..=ceiling.max_total_bytes).contains(&self.max_total_bytes)
            || !(1..=ceiling.max_files).contains(&self.max_files)
            || (self.allow_attached && !ceiling.allow_attached)
            || (self.allow_inline && !ceiling.allow_inline)
            || (!self.allow_attached && !self.allow_inline)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        let next = Self {
            binding: self.binding,
            max_single_bytes: self.max_single_bytes.min(live.max_single_bytes),
            max_total_bytes: self.max_total_bytes.min(live.max_total_bytes),
            max_files: self.max_files.min(live.max_files),
            allow_attached: self.allow_attached && live.allow_attached,
            allow_inline: self.allow_inline && live.allow_inline,
        };
        if !next.allow_attached && !next.allow_inline {
            return Err(Denial::InvalidPolicy);
        }
        Ok(next)
    }
}

/// Report terminal evidence even if other evidence is unavailable.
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
    /// Server-issued delivery identity, stable across retries and actors.
    pub delivery_digest: Option<[u8; 32]>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub delivery_digest: [u8; 32],
    /// Independently verified count before filtering. None means incomplete.
    pub count: Option<usize>,
    pub files: &'a [Attachment<'a>],
}

#[derive(Clone, Copy)]
pub struct Attachment<'a> {
    pub filename: &'a str,
    pub size_bytes: u64,
    pub inline: bool,
}

/// The only diagnostic surface. No identifiers, filenames, sizes or keys.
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
    InvalidInventory,
    InvalidFilename,
    DispositionDenied,
    TooManyFiles,
    SingleSize,
    TotalSize,
    Replay,
    Capacity,
}

// System column of admin-identity's private PERM_CLASSES, checked in tests.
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
            // A second unrestricted role could mask an OU-only pipeline grant.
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

pub struct Guard {
    ceiling: Policy,
    held_floor: Policy,
    terminal: Option<Denial>,
    last_now: i64,
    deliveries: VecDeque<(CtOutput<Sha256>, i64)>,
}

impl Guard {
    pub fn new(ceiling: Policy) -> Result<Self, Denial> {
        let binding = ceiling.binding;
        if binding.tenant_id <= 0 || binding.rule_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(Policy::maximum(binding))?;
        Ok(Self {
            ceiling,
            held_floor: ceiling,
            terminal: None,
            last_now: 0,
            deliveries: VecDeque::new(),
        })
    }

    /// Clockless and independent of policy. Only stronger evidence may replace
    /// a latched stop. Quarantine is transient and private to authorized callers.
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

    /// Admit a delivery once per window. Supply Unix seconds and sealed
    /// principals from the same live session, independent of the rule revision.
    pub fn reserve(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.reserve_with(live, request, now, |tenant| authorize(user, admin, tenant))
    }

    fn reserve_with(
        &mut self,
        live: &Snapshot,
        request: Request<'_>,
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
        // Commit only a valid nonempty intersection, even on a denied delivery.
        self.held_floor = self.held_floor.intersect(policy)?;
        self.last_now = now;
        // Fixed window and nondecreasing time keep expiries in insertion order.
        while self.deliveries.front().is_some_and(|(_, end)| *end <= now) {
            self.deliveries.pop_front();
        }

        let key = CtOutput::<Sha256>::new(request.delivery_digest.into());
        let expected = live.delivery_digest.ok_or(Denial::InvalidDigest)?;
        if key == CtOutput::new([0; 32].into()) || key != CtOutput::new(expected.into()) {
            return Err(Denial::InvalidDigest);
        }
        request.validate(self.held_floor)?;
        if self.deliveries.iter().any(|(prior, _)| prior == &key) {
            return Err(Denial::Replay);
        }
        if self.deliveries.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        self.deliveries
            .try_reserve(1)
            .map_err(|_| Denial::Capacity)?;
        self.deliveries.push_back((key, expiry));
        Ok(())
    }
}

impl Request<'_> {
    fn validate(self, policy: Policy) -> Result<(), Denial> {
        if self.count != Some(self.files.len()) {
            return Err(Denial::InvalidInventory);
        }
        if self.files.len() > policy.max_files {
            return Err(Denial::TooManyFiles);
        }
        let mut total = 0_u64;
        for file in self.files {
            // A zero measurement cannot attest to a non-spoofed file, even
            // when the sender chose an innocuous extension.
            if file.size_bytes == 0 {
                return Err(Denial::InvalidInventory);
            }
            if file.size_bytes > policy.max_single_bytes {
                return Err(Denial::SingleSize);
            }
            total = total
                .checked_add(file.size_bytes)
                .ok_or(Denial::TotalSize)?;
            if total > policy.max_total_bytes {
                return Err(Denial::TotalSize);
            }
            if (file.inline && !policy.allow_inline) || (!file.inline && !policy.allow_attached) {
                return Err(Denial::DispositionDenied);
            }
            if !valid_basename(file.filename) {
                return Err(Denial::InvalidFilename);
            }
        }
        Ok(())
    }
}

fn valid_basename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_BYTES
        && name.trim() == name
        && !name.ends_with('.')
        && !name.chars().any(|c| {
            c.is_control()
                || (c != ' ' && c.is_whitespace())
                || matches!(c,
                    '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*'
                    | '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}'
                    | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{115f}'..='\u{1160}'
                    | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
                    | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                    | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
                    | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
                    | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
                )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const RULE: Binding = Binding {
        tenant_id: 7,
        rule_id: 31,
        generation: Generation(2),
    };
    const POLICY: Policy = Policy {
        max_single_bytes: 8,
        max_total_bytes: 12,
        max_files: 3,
        ..Policy::maximum(RULE)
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
    const FILE: Attachment<'static> = Attachment {
        filename: "a.txt",
        size_bytes: 4,
        inline: false,
    };
    const REQUEST: Request<'static> = Request {
        binding: RULE,
        delivery_digest: [1; 32],
        count: Some(1),
        files: &[FILE],
    };

    fn files<'a>(items: &'a [Attachment<'a>]) -> Request<'a> {
        Request {
            count: Some(items.len()),
            files: items,
            ..REQUEST
        }
    }

    fn reserve(
        g: &mut Guard,
        live: Snapshot,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        g.reserve_with(&live, request, now, |tenant| {
            assert_eq!(tenant, RULE.tenant_id);
            Ok(())
        })
    }

    #[test]
    fn foreign_bindings_cannot_observe_or_disclose_state() -> Result<(), Denial> {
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
            assert!(matches!(
                Guard::new(Policy::maximum(binding)),
                Err(InvalidBinding)
            ));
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
            Binding {
                rule_id: 32,
                ..RULE
            },
            Binding {
                generation: Generation(3),
                ..RULE
            },
        ] {
            let mut g = Guard::new(POLICY)?;
            let foreign = Request { binding, ..REQUEST };
            assert_eq!(reserve(&mut g, stopped, foreign, 0), Err(InvalidBinding));
            assert_eq!(
                g.observe(&Snapshot { binding, ..stopped }),
                Err(InvalidBinding)
            );
            assert_eq!(
                reserve(
                    &mut g,
                    Snapshot {
                        quarantined: true,
                        ..LIVE
                    },
                    foreign,
                    0
                ),
                Err(InvalidBinding)
            );
            g.observe(&LIVE)?;
            assert_eq!(g.observe(&stopped), Err(LegalHold));
            assert_eq!(reserve(&mut g, LIVE, foreign, 0), Err(InvalidBinding));
            assert_eq!(
                reserve(&mut g, Snapshot { binding, ..LIVE }, REQUEST, 0),
                Err(InvalidBinding)
            );
        }
        Ok(())
    }

    #[test]
    fn clockless_evidence_only_strengthens_even_without_authority_or_policy() -> Result<(), Denial>
    {
        let mut g = Guard::new(POLICY)?;
        let mut live = Snapshot {
            revoked: true,
            policy: None,
            ..LIVE
        };
        for reason in [Revoked, Disabled, Compromised, Locked, Immutable, LegalHold] {
            match reason {
                Disabled => live.disabled = true,
                Compromised => live.compromised = true,
                Locked => live.locked = true,
                Immutable => live.immutable = true,
                LegalHold => live.legal_hold = true,
                _ => (),
            }
            assert_eq!(
                g.reserve_with(&live, REQUEST, i64::MAX, |_| Err(Forbidden)),
                Err(reason)
            );
            assert_eq!(g.observe(&LIVE), Err(reason));
            assert_eq!(Guard::new(POLICY)?.observe(&live), Err(reason));
        }
        Ok(())
    }

    #[test]
    fn authorization_precedes_quarantine_clock_policy_inventory_and_replay() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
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
            for now in [-1, 0, i64::MAX] {
                let bad = Request {
                    count: None,
                    ..REQUEST
                };
                assert_eq!(
                    g.reserve_with(&live, bad, now, |_| Err(Forbidden)),
                    Err(Forbidden)
                );
            }
        }
        g.observe(&quarantine)?;
        assert_eq!(reserve(&mut g, quarantine, REQUEST, 1), Err(Quarantined));
        reserve(&mut g, LIVE, REQUEST, 0)?;
        assert_eq!(
            g.reserve_with(&LIVE, REQUEST, 0, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        Ok(())
    }

    #[test]
    fn all_three_limits_are_inclusive_and_each_occurrence_counts() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let sized = |size_bytes| Attachment { size_bytes, ..FILE };
        let inline = Attachment {
            inline: true,
            ..FILE
        };
        for (items, reason) in [
            (&[sized(9)][..], SingleSize),
            (&[sized(u64::MAX)][..], SingleSize),
            (&[sized(5), FILE, inline][..], TotalSize),
            (&[sized(1); 4][..], TooManyFiles),
        ] {
            assert_eq!(reserve(&mut g, LIVE, files(items), 0), Err(reason));
        }
        reserve(&mut g, LIVE, files(&[sized(8), inline]), 0)?;
        files(&[FILE; 3]).validate(POLICY)?;
        files(&[]).validate(POLICY)?;
        let maximum = Policy::maximum(RULE);
        files(&[sized(MAX_SINGLE_BYTES); MAX_FILES]).validate(maximum)?;
        assert_eq!(
            files(&[FILE; MAX_FILES + 1]).validate(maximum),
            Err(TooManyFiles)
        );
        // Exercise the overflow path independently of the hard ceilings.
        assert_eq!(
            files(&[sized(u64::MAX), FILE]).validate(Policy {
                max_single_bytes: u64::MAX,
                max_total_bytes: u64::MAX,
                ..POLICY
            }),
            Err(TotalSize)
        );
        Ok(())
    }

    #[test]
    fn missing_counts_and_zero_byte_spoofs_are_not_empty_messages() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        for count in [None, Some(0), Some(2), Some(usize::MAX)] {
            assert_eq!(
                reserve(&mut g, LIVE, Request { count, ..REQUEST }, 0),
                Err(InvalidInventory)
            );
        }
        for filename in ["report.EXE", "run.cmd.txt", "report.txt"] {
            let empty = Attachment {
                filename,
                size_bytes: 0,
                ..FILE
            };
            assert_eq!(
                reserve(&mut g, LIVE, files(&[empty]), 0),
                Err(InvalidInventory)
            );
        }
        reserve(&mut g, LIVE, files(&[]), 0)
    }

    #[test]
    fn filenames_are_bounded_and_never_returned() {
        let check = |filename: &str| {
            Request {
                files: &[Attachment { filename, ..FILE }],
                ..REQUEST
            }
            .validate(POLICY)
        };
        assert_eq!(check(&"a".repeat(MAX_NAME_BYTES)), Ok(()));
        for name in [
            "",
            "../x",
            "x\\y",
            "a:b",
            "a.",
            " a",
            &"a".repeat(MAX_NAME_BYTES + 1),
        ] {
            assert_eq!(check(name), Err(InvalidFilename));
        }
        for c in [
            '\u{c}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{202e}',
            '\u{3000}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let result = check(&format!("private{c}.txt"));
            assert_eq!(format!("{result:?}"), "Err(InvalidFilename)");
        }
    }

    #[test]
    fn stale_policy_cannot_relax_any_limit_even_after_a_denied_message() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let strict = Policy {
            max_single_bytes: 4,
            max_total_bytes: 6,
            max_files: 2,
            allow_inline: false,
            ..POLICY
        };
        let live = Snapshot {
            policy: Some(strict),
            ..LIVE
        };
        assert_eq!(
            reserve(&mut g, live, files(&[FILE; 3]), 1),
            Err(TooManyFiles)
        );
        let small = Attachment {
            size_bytes: 1,
            ..FILE
        };
        let large = Attachment {
            size_bytes: 5,
            ..FILE
        };
        let inline = Attachment {
            inline: true,
            ..FILE
        };
        for (items, reason) in [
            (&[small; 3][..], TooManyFiles),
            (&[large][..], SingleSize),
            (&[FILE; 2][..], TotalSize),
            (&[inline][..], DispositionDenied),
        ] {
            assert_eq!(reserve(&mut g, LIVE, files(items), 2), Err(reason));
            assert!(g.held_floor == strict);
        }
        reserve(&mut g, LIVE, files(&[small, FILE]), 2)
    }

    #[test]
    fn disjoint_live_policy_cannot_tighten_advance_time_or_evict_keys() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let inline_only = Policy {
            allow_attached: false,
            ..POLICY
        };
        let attached_only = Policy {
            allow_inline: false,
            max_files: 1,
            ..POLICY
        };
        Guard::new(attached_only)?;
        let inline = Attachment {
            inline: true,
            ..FILE
        };
        let items = [inline, inline];
        let request = files(&items);
        reserve(
            &mut g,
            Snapshot {
                policy: Some(inline_only),
                ..LIVE
            },
            request,
            0,
        )?;
        assert_eq!(
            reserve(
                &mut g,
                Snapshot {
                    policy: Some(attached_only),
                    ..LIVE
                },
                REQUEST,
                WINDOW_SECONDS
            ),
            Err(InvalidPolicy)
        );
        assert!(g.held_floor == inline_only);
        assert_eq!(g.last_now, 0);
        assert_eq!(reserve(&mut g, LIVE, request, 0), Err(Replay));
        assert_eq!(reserve(&mut g, LIVE, REQUEST, 0), Err(DispositionDenied));
        Ok(())
    }

    #[test]
    fn bad_time_or_policy_never_poisons_state() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        reserve(&mut g, LIVE, REQUEST, 1)?;
        let strict = Policy {
            max_files: 1,
            ..POLICY
        };
        for now in [-1, 0, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                reserve(
                    &mut g,
                    Snapshot {
                        policy: Some(strict),
                        ..LIVE
                    },
                    REQUEST,
                    now
                ),
                Err(InvalidClock)
            );
        }
        for policy in [
            None,
            Some(Policy {
                max_single_bytes: 0,
                ..strict
            }),
            Some(Policy {
                max_total_bytes: 0,
                ..strict
            }),
            Some(Policy {
                max_files: 0,
                ..strict
            }),
            Some(Policy {
                max_single_bytes: 9,
                ..strict
            }),
            Some(Policy {
                max_total_bytes: 13,
                ..strict
            }),
            Some(Policy {
                max_files: 4,
                ..strict
            }),
            Some(Policy {
                allow_attached: false,
                allow_inline: false,
                ..strict
            }),
            Some(Policy {
                binding: Binding {
                    rule_id: 32,
                    ..RULE
                },
                ..strict
            }),
        ] {
            assert_eq!(
                reserve(
                    &mut g,
                    Snapshot { policy, ..LIVE },
                    REQUEST,
                    MAX_UNIX_SECONDS
                ),
                Err(InvalidPolicy)
            );
        }
        assert!(g.held_floor == POLICY);
        assert_eq!(g.last_now, 1);
        assert_eq!(reserve(&mut g, LIVE, REQUEST, 1), Err(Replay));
        for invalid in [
            Policy {
                max_files: usize::MAX,
                ..POLICY
            },
            Policy {
                max_total_bytes: u64::MAX,
                ..POLICY
            },
            Policy {
                max_single_bytes: u64::MAX,
                ..POLICY
            },
        ] {
            assert!(matches!(Guard::new(invalid), Err(InvalidPolicy)));
        }
        Ok(())
    }

    #[test]
    fn replay_keys_require_matching_nonzero_evidence_and_expire_independently() -> Result<(), Denial>
    {
        let mut g = Guard::new(POLICY)?;
        for (delivery_digest, key) in [
            (None, [1; 32]),
            (Some([0; 32]), [0; 32]),
            (Some([2; 32]), [1; 32]),
        ] {
            let live = Snapshot {
                delivery_digest,
                ..LIVE
            };
            let request = Request {
                delivery_digest: key,
                ..REQUEST
            };
            assert_eq!(reserve(&mut g, live, request, 0), Err(InvalidDigest));
        }
        let other = Snapshot {
            delivery_digest: Some([2; 32]),
            ..LIVE
        };
        let request = Request {
            delivery_digest: [2; 32],
            ..REQUEST
        };
        reserve(&mut g, LIVE, REQUEST, 0)?;
        reserve(&mut g, other, request, 1)?;
        assert_eq!(
            reserve(&mut g, LIVE, REQUEST, WINDOW_SECONDS - 1),
            Err(Replay)
        );
        reserve(&mut g, LIVE, REQUEST, WINDOW_SECONDS)?;
        assert_eq!(reserve(&mut g, other, request, WINDOW_SECONDS), Err(Replay));
        reserve(&mut g, other, request, WINDOW_SECONDS + 1)?;
        assert_eq!(g.deliveries.len(), 2);
        Ok(())
    }

    #[test]
    fn full_cache_refuses_admission_until_expiry() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        for _ in 0..MAX_REPLAYS {
            g.deliveries
                .push_back((CtOutput::new([2; 32].into()), WINDOW_SECONDS));
        }
        assert_eq!(reserve(&mut g, LIVE, REQUEST, 0), Err(Capacity));
        assert_eq!(g.deliveries.len(), MAX_REPLAYS);
        reserve(&mut g, LIVE, REQUEST, WINDOW_SECONDS)?;
        assert_eq!(g.deliveries.len(), 1);
        Ok(())
    }

    #[test]
    fn exact_system_class_and_one_local_direct_role_are_required() -> Result<(), Denial> {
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

        let set = |values: &[&str]| {
            values
                .iter()
                .map(|s| s.to_string())
                .collect::<BTreeSet<_>>()
        };
        let actor = ActorId::new(1).map_err(|_| Forbidden)?;
        let session = (actor, Generation(9));
        let access = Access {
            user: session,
            admin: session,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global_pipeline: false,
            classes: Some(&set(&["system"])),
            permissions: &set(&PIPELINE),
        };
        let mut g = Guard::new(POLICY)?;
        g.reserve_with(&LIVE, REQUEST, 0, |tenant| {
            access.require_direct_user(tenant)
        })?;
        Access {
            permissions: &set(SYSTEM_PERMISSIONS),
            ..access
        }
        .require_direct_user(7)?;
        let zero = (actor, Generation(0));
        for invalid in [
            Access {
                user: zero,
                admin: zero,
                ..access
            },
            Access {
                admin: (actor, RULE.generation),
                ..access
            },
            Access {
                admin: (ActorId::new(2).map_err(|_| Forbidden)?, session.1),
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
                permissions: &set(&["mail.pipeline", "mail.pipeline.extra"]),
                ..access
            },
        ] {
            assert_eq!(invalid.require_direct_user(7), Err(Forbidden));
        }
        Ok(())
    }
}
