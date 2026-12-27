//! RFC 3501 BODY and BODY.PEEK preflight for one authenticated session.
//! Keep the guard across selections. Serialize observation, admission and
//! dispatch, rotating the generation on identity change or loss of state.
//! Supply the complete command and lengths from the same authorized snapshot.
//! Recheck authority before output or setting Seen. Map errors to a generic
//! refusal. This guard does no I/O and grants no mailbox capability.
#![forbid(unsafe_code)]

use crate::conn::MAX_LINE;
use crate::connection_budget::MAX_LITERAL_BYTES;
use crate::fetch_body_budget_guard as body;
pub use crate::imap_search_cost_budget_guard::Authority;
use crate::notify_event_guard::Folder;
use crate::shared_namespace::Permission;
use setjoin_authz::principals::{DelegatePermission, UserPrincipal};
use setjoin_authz::scope_token_binding_guard::{MAX_SCOPES, MAX_SCOPE_BYTES};
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

const MAX_HISTORY: usize = 1024;
pub const REPLAY_SECONDS: i64 = 60;
type Digest = CtOutput<Sha256>;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    /// Nonzero, server-issued connection identity.
    pub session_id: u64,
    pub generation: Generation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    AccessDenied,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Closed,
    Quarantined,
    InvalidPolicy,
    InvalidTime,
    InvalidDigest,
    Replay,
    Capacity,
    SectionDenied,
    Body(body::Error),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Numeric MIME components. HEADER.FIELDS does not add levels.
    pub max_depth: usize,
    /// Applies to both input items and items times matched messages.
    pub max_sections: usize,
    /// Requested octets before clipping to the end of a section.
    pub max_partial_bytes: u64,
    /// Entire framed response to one command, including repeated items.
    pub max_total_bytes: u64,
    pub allow_partial: bool,
    /// Nonempty mask of section kinds. PART means a numeric path without a suffix.
    pub allowed_sections: u8,
}

impl Policy {
    pub const WHOLE: u8 = 1;
    pub const PART: u8 = 2;
    pub const HEADER: u8 = 4;
    pub const TEXT: u8 = 8;
    pub const MIME: u8 = 16;
    pub const HEADER_FIELDS: u8 = 32;
    pub const HEADER_FIELDS_NOT: u8 = 64;
    pub const MAX: Self = Self {
        max_depth: body::MAX_MIME_DEPTH,
        max_sections: body::MAX_SECTIONS,
        max_partial_bytes: MAX_LITERAL_BYTES,
        max_total_bytes: body::MAX_WINDOW_BYTES,
        allow_partial: true,
        allowed_sections: Self::WHOLE
            | Self::PART
            | Self::HEADER
            | Self::TEXT
            | Self::MIME
            | Self::HEADER_FIELDS
            | Self::HEADER_FIELDS_NOT,
    };

    fn validate(self) -> Result<Self, Denial> {
        if !(1..=Self::MAX.max_depth).contains(&self.max_depth)
            || !(1..=Self::MAX.max_sections).contains(&self.max_sections)
            || !(1..=Self::MAX.max_partial_bytes).contains(&self.max_partial_bytes)
            || !(1..=Self::MAX.max_total_bytes).contains(&self.max_total_bytes)
            || self.allowed_sections == 0
            || self.allowed_sections & !Self::MAX.allowed_sections != 0
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Self {
            max_depth: self.max_depth.min(live.max_depth),
            max_sections: self.max_sections.min(live.max_sections),
            max_partial_bytes: self.max_partial_bytes.min(live.max_partial_bytes),
            max_total_bytes: self.max_total_bytes.min(live.max_total_bytes),
            allow_partial: self.allow_partial && live.allow_partial,
            allowed_sections: self.allowed_sections & live.allowed_sections,
        }
        .validate()
    }
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub closed: bool,
    pub quarantined: bool,
    pub eligible: bool,
    pub policy: Policy,
    /// Current selection, effective rights and mode. Absent on lifecycle-only events.
    pub access: Option<body::Snapshot<'a>>,
}

#[derive(Clone, Copy)]
pub struct Section<'a> {
    /// Complete, unmodified wire item, e.g. `BODY.PEEK[1.2.MIME]<0.64>`.
    pub item: &'a str,
    /// Full section lengths in matched message order, before clipping.
    pub lengths: &'a [u64],
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Digest of a server-issued command ID stable across retries, never a client tag.
    pub command_digest: [u8; 32],
    pub selected: Folder,
    pub matched_messages: usize,
    /// Include duplicates in wire order, even for an empty match set.
    pub sections: &'a [Section<'a>],
    /// Positive trusted bound for all other response bytes including completion.
    pub other_response_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Admission {
    pub response_bytes: u64,
    pub set_seen: bool,
}

fn require_direct_user(user: &UserPrincipal, binding: Binding) -> Result<(), Denial> {
    if user.domain_id() != Some(binding.tenant_id)
        || user.generation() == Generation(0)
        || user.generation() != binding.generation
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
    {
        return Err(Denial::AccessDenied);
    }
    Ok(())
}

fn authorize(auth: &Authority<'_>, binding: Binding, selected: Folder) -> Result<bool, Denial> {
    let Authority {
        user,
        mailbox,
        admin,
    } = auth;
    require_direct_user(user, binding)?;
    let can_mutate = mailbox.authority().can_mutate();
    if user.user().get() != selected.key.user_id
        || mailbox.actor() != user.user()
        || mailbox.mailbox().get() != selected.key.mailbox_id
        || mailbox.generation() != binding.generation
        || mailbox.impersonator().is_some()
        || mailbox.agent_grant_id().is_some()
        || !(can_mutate || mailbox.authority().has(DelegatePermission::Read))
    {
        return Err(Denial::AccessDenied);
    }
    if let Some(admin) = admin {
        if admin.actor() != user.user()
            || admin.generation() != user.generation()
            || !admin.sod_enforced()
            || !admin.is_unconfined()
        {
            return Err(Denial::AccessDenied);
        }
        check_role(
            binding.tenant_id,
            admin.enforced_domain_scope(),
            admin.role_group_ids().len(),
            admin.active_sod_classes(),
            admin.permissions(),
            |p| admin.global_any(&[p]) || admin.refused_for_scope(&[p]),
        )?;
    }
    Ok(can_mutate)
}

fn check_role(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    classes: &BTreeSet<String>,
    permissions: &BTreeSet<String>,
    forbidden: impl Fn(&str) -> bool,
) -> Result<(), Denial> {
    if admin_scope != Some(tenant)
        || roles != 1
        || classes.len() != 1
        || permissions.is_empty()
        || permissions.len() > MAX_SCOPES
        || permissions.iter().any(|p| {
            p.len() > MAX_SCOPE_BYTES
                || p == "users.impersonate"
                || forbidden(p)
                || !permission_classes(p).iter().any(|c| classes.contains(*c))
        })
    {
        return Err(Denial::AccessDenied);
    }
    Ok(())
}

// Both authorization catalogs are private. Test parity with PERM_CLASSES.
fn permission_classes(permission: &str) -> &'static [&'static str] {
    match permission {
        "users.read" | "exchange.assessment.read" => &["system", "security", "audit"],
        "compliance.read" => &["security", "audit"],
        "users.create"
        | "users.delete"
        | "domains.read"
        | "domains.write"
        | "queue.read"
        | "queue.write"
        | "backup.read"
        | "backup.write"
        | "system.config"
        | "system.upgrade"
        | "mail.pipeline"
        | "mail.offline_policy"
        | "reports.read"
        | "exchange.assessment.run"
        | "exchange.assessment.delete" => &["system"],
        "users.suspend"
        | "users.password_reset"
        | "roles.manage"
        | "security.write"
        | "mail.security"
        | "identity.write"
        | "mam.write"
        | "compliance.write"
        | "scope_sets.manage"
        | "approvals.view"
        | "approvals.manage"
        | "sharing.read"
        | "sharing.manage"
        | "access.policy_read"
        | "access.policy_write"
        | "exchange.assessment.decide"
        | "exchange.assessment.publish" => &["security"],
        "audit.read"
        | "audit.export"
        | "mam.read"
        | "exchange.assessment.attest"
        | "exchange.assessment.audit" => &["audit"],
        _ => &[],
    }
}

pub struct Guard {
    binding: Binding,
    user_id: i64,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    spent: Vec<(Digest, i64)>,
}

impl Guard {
    /// Pin the authenticated user across folder changes in this session.
    pub fn bind(user: &UserPrincipal, binding: Binding, policy: Policy) -> Result<Self, Denial> {
        require_direct_user(user, binding)?;
        Self::new(binding, user.user().get(), policy)
    }

    fn new(binding: Binding, user_id: i64, policy: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.session_id == 0
            || binding.generation == Generation(0)
            || user_id <= 0
        {
            return Err(Denial::AccessDenied);
        }
        Ok(Self {
            binding,
            user_id,
            terminal: None,
            held_floor: policy.validate()?,
            last_now: 0,
            spent: Vec::new(),
        })
    }

    /// Accept trusted session evidence even without a clock or usable policy.
    /// A later revocation supersedes closure. Quarantine is transient.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::AccessDenied);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.compromised, Denial::Compromised),
            (live.revoked, Denial::Revoked),
            (live.disabled, Denial::Disabled),
            (live.closed, Denial::Closed),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Use nondecreasing Unix seconds and a fresh sealed authority on every FETCH.
    pub fn admit(
        &mut self,
        auth: &Authority<'_>,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Admission, Denial> {
        self.check(live, request, now, || {
            authorize(auth, request.binding, request.selected)
        })
    }

    fn check(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce() -> Result<bool, Denial>,
    ) -> Result<Admission, Denial> {
        if request.binding != self.binding {
            return Err(Denial::AccessDenied);
        }
        self.observe(live)?;
        let can_mutate = authorize()?;
        let mut access = live.access.ok_or(Denial::AccessDenied)?;
        let folder = request.selected;
        if !live.eligible
            || folder != access.folder
            || folder.tenant_id != self.binding.tenant_id
            || folder.key.user_id != self.user_id
            || folder.key.mailbox_id <= 0
            || folder.key.tag_id <= 0
            || !access.rights.allows(Permission::Lookup)
            || !access.rights.allows(Permission::Read)
        {
            return Err(Denial::AccessDenied);
        }
        if !can_mutate {
            access.mode = body::Mode::ReadOnly;
        }
        if live.quarantined {
            return Err(Denial::Quarantined);
        }

        let floor = self.held_floor.intersect(live.policy)?;
        let expires = now.checked_add(REPLAY_SECONDS).ok_or(Denial::InvalidTime)?;
        if now < 0 || now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        // A valid tightening survives even an over-budget command. Invalid
        // evidence cannot expire another command or advance either watermark.
        self.held_floor = floor;
        self.last_now = now;
        self.spent.retain(|(_, end)| *end > now);
        let digest = Digest::new(request.command_digest.into());
        if digest == Digest::new([0; 32].into()) {
            return Err(Denial::InvalidDigest);
        }
        if self.spent.iter().any(|(key, _)| *key == digest) {
            return Err(Denial::Replay);
        }
        if self.spent.len() >= MAX_HISTORY {
            return Err(Denial::Capacity);
        }
        let admission = request.measure(access, floor, now)?;
        self.spent.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.spent.push((digest, expires));
        Ok(admission)
    }
}

impl Request<'_> {
    fn measure(
        self,
        access: body::Snapshot<'_>,
        policy: Policy,
        now: i64,
    ) -> Result<Admission, Denial> {
        let count = self.sections.len();
        if count == 0
            || count > policy.max_sections
            || count
                .checked_mul(self.matched_messages)
                .is_none_or(|n| n > policy.max_sections)
        {
            return Err(Denial::Body(body::Error::SectionLimit));
        }
        // Check every requested kind before consulting any message lengths.
        let mut remaining = MAX_LINE;
        for section in self.sections {
            remaining = remaining
                .checked_sub(section.item.len())
                .ok_or(Denial::Body(body::Error::SectionLimit))?;
            check_kind(section.item, policy)?;
        }
        let mut sections = Vec::new();
        sections.try_reserve(count).map_err(|_| Denial::Capacity)?;
        for section in self.sections {
            if section.lengths.len() != self.matched_messages
                || section.lengths.iter().any(|&n| n > MAX_LITERAL_BYTES)
            {
                return Err(Denial::Body(body::Error::InvalidSnapshot));
            }
            sections.push(body::Section {
                item: section.item,
                lengths: section.lengths,
            });
        }

        // A fresh budget measures this command alone. Reuse the strict MIME
        // grammar, checked u32 partial end, Seen checks and exact wire sizing.
        let mut budget = body::Guard::new(
            self.binding.tenant_id,
            self.selected.key.user_id,
            body::Policy {
                max_sections: policy.max_sections,
                max_mime_depth: policy.max_depth,
                max_partial_bytes: policy.max_partial_bytes,
                max_window_bytes: policy.max_total_bytes,
                window_seconds: 1,
            },
        )
        .map_err(Denial::Body)?;
        let measured = budget
            .admit(
                self.selected,
                access,
                body::Request {
                    sections: &sections,
                    matched_messages: self.matched_messages,
                    other_response_bytes: self.other_response_bytes,
                },
                now,
            )
            .map_err(Denial::Body)?;
        Ok(Admission {
            response_bytes: measured.response_bytes,
            set_seen: measured.set_seen,
        })
    }
}

// Classify only. The shared parser must still validate every component.
// RFC822 aliases are outside this guard. Ignore numeric components and the
// field list when matching a suffix, so quoted field names cannot select it.
fn check_kind(item: &str, policy: Policy) -> Result<(), Denial> {
    if !item.bytes().all(|b| b == b' ' || b.is_ascii_graphic()) {
        return Err(Denial::Body(body::Error::InvalidSection));
    }
    let (section, suffix) = item
        .split_once('[')
        .and_then(|(_, rest)| rest.split_once(']'))
        .ok_or(Denial::SectionDenied)?;
    if !suffix.is_empty() && !policy.allow_partial {
        return Err(Denial::SectionDenied);
    }
    let tail = section.trim_start_matches(|c: char| c.is_ascii_digit() || c == '.');
    let name = tail.split_once(' ').map_or(tail, |(name, _)| name);
    let kind = if section.is_empty() {
        Policy::WHOLE
    } else if tail.is_empty() {
        Policy::PART
    } else if name.eq_ignore_ascii_case("HEADER") {
        Policy::HEADER
    } else if name.eq_ignore_ascii_case("TEXT") {
        Policy::TEXT
    } else if name.eq_ignore_ascii_case("MIME") {
        Policy::MIME
    } else if name.eq_ignore_ascii_case("HEADER.FIELDS") {
        Policy::HEADER_FIELDS
    } else if name.eq_ignore_ascii_case("HEADER.FIELDS.NOT") {
        Policy::HEADER_FIELDS_NOT
    } else {
        return Err(Denial::SectionDenied);
    };
    if policy.allowed_sections & kind == 0 {
        return Err(Denial::SectionDenied);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl_rights_matrix::{evaluate, DelegateRole, EffectiveRights};
    use crate::idle_notify::FolderKey;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const BINDING: Binding = Binding {
        tenant_id: 1,
        session_id: 2,
        generation: Generation(3),
    };
    const FOLDER: Folder = Folder {
        tenant_id: 1,
        key: FolderKey {
            user_id: 4,
            mailbox_id: 5,
            tag_id: 6,
        },
    };
    const PEEK: Section<'_> = Section {
        item: "BODY.PEEK[]",
        lengths: &[8],
    };
    const REQUEST: Request<'_> = Request {
        binding: BINDING,
        command_digest: [1; 32],
        selected: FOLDER,
        matched_messages: 1,
        sections: &[PEEK],
        other_response_bytes: 40,
    };

    fn guard() -> Guard {
        Guard::new(BINDING, FOLDER.key.user_id, Policy::MAX).unwrap()
    }

    fn live(rights: &EffectiveRights) -> Live<'_> {
        Live {
            binding: BINDING,
            legal_hold: false,
            immutable: false,
            locked: false,
            compromised: false,
            revoked: false,
            disabled: false,
            closed: false,
            quarantined: false,
            eligible: true,
            policy: Policy::MAX,
            access: Some(body::Snapshot {
                folder: FOLDER,
                rights,
                mode: body::Mode::ReadWrite,
            }),
        }
    }

    fn run(
        g: &mut Guard,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Admission, Denial> {
        g.check(live, request, now, || Ok(true))
    }

    fn item(text: &str, policy: Policy) -> Result<Admission, Denial> {
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        run(
            &mut guard(),
            Live {
                policy,
                ..live(&rights)
            },
            Request {
                sections: &[Section { item: text, ..PEEK }],
                ..REQUEST
            },
            0,
        )
    }

    #[test]
    fn foreign_bindings_cannot_install_or_discover_latches() {
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let active = live(&rights);
        let event = Live {
            revoked: true,
            ..active
        };
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                session_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                Guard::new(binding, 4, Policy::MAX),
                Err(Denial::AccessDenied)
            ));
        }
        for binding in [
            Binding {
                tenant_id: 9,
                ..BINDING
            },
            Binding {
                session_id: 9,
                ..BINDING
            },
            Binding {
                generation: Generation(9),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let request = Request { binding, ..REQUEST };
            let foreign = Live { binding, ..event };
            for latched in [false, true] {
                assert_eq!(g.observe(foreign), Err(Denial::AccessDenied));
                assert_eq!(run(&mut g, event, request, 0), Err(Denial::AccessDenied));
                assert_eq!(run(&mut g, foreign, REQUEST, 0), Err(Denial::AccessDenied));
                assert_eq!(g.terminal.is_some(), latched);
                assert_eq!(g.observe(event), Err(Denial::Revoked));
            }
        }
    }

    #[test]
    fn clockless_evidence_escalates_even_without_authority() {
        let rights = EffectiveRights::default();
        let active = live(&rights);
        let mut event = Live {
            closed: true,
            access: None,
            ..active
        };
        event.policy.max_depth = 0;
        let mut g = guard();
        assert_eq!(
            g.check(event, REQUEST, -1, || unreachable!()),
            Err(Denial::Closed)
        );
        event.revoked = true;
        assert_eq!(g.observe(event), Err(Denial::Revoked));
        assert_eq!(g.observe(active), Err(Denial::Revoked));
        event.disabled = true;
        assert_eq!(g.observe(event), Err(Denial::Revoked));
        event.compromised = true;
        assert_eq!(g.observe(event), Err(Denial::Compromised));
        event.locked = true;
        assert_eq!(g.observe(event), Err(Denial::Locked));
        event.immutable = true;
        assert_eq!(g.observe(event), Err(Denial::Immutable));
        event.legal_hold = true;
        assert_eq!(g.observe(event), Err(Denial::LegalHold));
        assert_eq!(g.observe(active), Err(Denial::LegalHold));
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn authorization_precedes_quarantine_and_all_measurements() {
        let owner = evaluate(DelegateRole::Owner.grant(), "");
        let active = live(&owner);
        let mut g = guard();
        for quarantined in [false, true] {
            let mut bad = Live {
                quarantined,
                ..active
            };
            bad.policy.max_sections = 0;
            let malformed = Request {
                matched_messages: usize::MAX,
                ..REQUEST
            };
            assert_eq!(
                g.check(bad, malformed, i64::MAX, || Err(Denial::AccessDenied)),
                Err(Denial::AccessDenied)
            );
            if quarantined {
                assert_eq!(run(&mut g, bad, malformed, -1), Err(Denial::Quarantined));
            }
        }
        for negative in ["-r", "-l"] {
            let restricted = evaluate(DelegateRole::Owner.grant(), negative);
            assert_eq!(
                run(&mut g, live(&restricted), REQUEST, -1),
                Err(Denial::AccessDenied)
            );
        }
        let mut foreign = REQUEST;
        foreign.selected.key.mailbox_id = 7;
        assert_eq!(run(&mut g, active, foreign, -1), Err(Denial::AccessDenied));
        let write = Request {
            sections: &[
                PEEK,
                Section {
                    item: "BODY[1]",
                    ..PEEK
                },
            ],
            ..REQUEST
        };
        assert_eq!(
            g.check(active, write, 0, || Ok(false)),
            Err(Denial::Body(body::Error::SeenDenied))
        );
        let reader = evaluate(DelegateRole::Reviewer.grant(), "");
        assert_eq!(
            run(&mut g, live(&reader), write, 0),
            Err(Denial::Body(body::Error::SeenDenied))
        );
        assert!(run(&mut g, active, write, 0).unwrap().set_seen);
    }

    #[test]
    fn stale_looser_policy_cannot_restore_any_cap_after_a_denial() {
        let owner = evaluate(DelegateRole::Owner.grant(), "");
        let active = live(&owner);
        let tight = Policy {
            max_depth: 1,
            max_sections: 1,
            max_partial_bytes: 2,
            max_total_bytes: 59,
            allow_partial: false,
            allowed_sections: Policy::WHOLE | Policy::PART,
        };
        let mut g = guard();
        let over = Err(Denial::Body(body::Error::WindowLimit));
        assert_eq!(
            run(
                &mut g,
                Live {
                    policy: Policy {
                        allow_partial: true,
                        ..tight
                    },
                    ..active
                },
                REQUEST,
                1
            ),
            over
        );
        assert_eq!(run(&mut g, active, REQUEST, 2), over);
        let small = Request {
            other_response_bytes: 1,
            ..REQUEST
        };
        let partial = Request {
            sections: &[Section {
                item: "BODY[]<0.3>",
                ..PEEK
            }],
            ..small
        };
        assert_eq!(
            run(&mut g, active, partial, 2),
            Err(Denial::Body(body::Error::PartialLimit))
        );
        assert_eq!(
            run(
                &mut g,
                Live {
                    policy: tight,
                    ..active
                },
                partial,
                2
            ),
            Err(Denial::SectionDenied)
        );
        for (text, denial) in [
            ("BODY[1.2]", Denial::Body(body::Error::DepthLimit)),
            ("BODY[]<0.3>", Denial::SectionDenied),
            ("BODY[]<0.2>", Denial::SectionDenied),
            ("BODY[TEXT]", Denial::SectionDenied),
        ] {
            let request = Request {
                sections: &[Section { item: text, ..PEEK }],
                ..small
            };
            assert_eq!(run(&mut g, active, request, 2), Err(denial));
        }
        assert_eq!(
            run(
                &mut g,
                active,
                Request {
                    sections: &[PEEK; 2],
                    ..small
                },
                2
            ),
            Err(Denial::Body(body::Error::SectionLimit))
        );
        assert!(run(&mut g, active, small, 2).is_ok());
        assert_eq!(g.held_floor, tight);
    }

    #[test]
    fn disjoint_and_invalid_evidence_cannot_mutate_time_policy_or_replay() {
        let owner = evaluate(DelegateRole::Owner.grant(), "");
        let active = live(&owner);
        let mut g = guard();
        let held = Policy {
            allowed_sections: Policy::WHOLE,
            ..Policy::MAX
        };
        assert!(run(
            &mut g,
            Live {
                policy: held,
                ..active
            },
            REQUEST,
            5
        )
        .is_ok());
        let later = 5 + REPLAY_SECONDS;
        let tighter = Policy {
            max_depth: 1,
            ..Policy::MAX
        };
        let disjoint = Policy {
            allowed_sections: Policy::TEXT,
            ..tighter
        };
        assert!(disjoint.validate().is_ok());
        for (policy, now, error) in [
            (disjoint, later, Denial::InvalidPolicy),
            (
                Policy {
                    allowed_sections: 0,
                    ..tighter
                },
                later,
                Denial::InvalidPolicy,
            ),
            (
                Policy {
                    allowed_sections: 255,
                    ..tighter
                },
                later,
                Denial::InvalidPolicy,
            ),
            (
                Policy {
                    max_depth: 0,
                    ..tighter
                },
                later,
                Denial::InvalidPolicy,
            ),
            (
                Policy {
                    max_sections: usize::MAX,
                    ..tighter
                },
                later,
                Denial::InvalidPolicy,
            ),
            (
                Policy {
                    max_partial_bytes: 0,
                    ..tighter
                },
                later,
                Denial::InvalidPolicy,
            ),
            (
                Policy {
                    max_total_bytes: u64::MAX,
                    ..tighter
                },
                later,
                Denial::InvalidPolicy,
            ),
            (tighter, -1, Denial::InvalidTime),
            (tighter, 4, Denial::InvalidTime),
            (tighter, i64::MAX, Denial::InvalidTime),
        ] {
            assert_eq!(
                run(&mut g, Live { policy, ..active }, REQUEST, now),
                Err(error)
            );
            assert_eq!((g.held_floor, g.last_now, g.spent.len()), (held, 5, 1));
            assert_eq!(run(&mut g, active, REQUEST, 5), Err(Denial::Replay));
        }
    }

    #[test]
    fn replay_is_per_command_bounded_and_reclaimed_at_expiry() {
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let active = live(&rights);
        let mut g = guard();
        let request = |n: u64| Request {
            command_digest: n.to_le_bytes().repeat(4).try_into().unwrap(),
            ..REQUEST
        };
        assert_eq!(
            run(&mut g, active, request(0), 0),
            Err(Denial::InvalidDigest)
        );
        for n in 1..=MAX_HISTORY {
            assert!(run(&mut g, active, request(n as u64), 0).is_ok());
        }
        assert_eq!(run(&mut g, active, request(1), 1), Err(Denial::Replay));
        assert_eq!(run(&mut g, active, REQUEST, 1), Err(Denial::Capacity));
        assert!(run(&mut guard(), active, request(1), 1).is_ok());
        assert!(run(&mut g, active, request(1), REPLAY_SECONDS).is_ok());
        assert_eq!(g.spent.len(), 1);
    }

    #[test]
    fn exact_framed_cap_includes_repeats_and_empty_partial_literals() {
        let rights = evaluate(DelegateRole::Reviewer.grant(), "");
        let section = Section {
            item: "body.peek[1.2.MIME]<6.4>",
            lengths: &[8, 5],
        };
        let request = Request {
            sections: &[section; 2],
            matched_messages: 2,
            ..REQUEST
        };
        let reply = "BODY[1.2.MIME]<6> {2}\r\nabBODY[1.2.MIME]<6> {0}\r\n";
        let response_bytes = 40 + 2 * reply.len() as u64;
        let mut active = live(&rights);
        active.policy = Policy {
            max_depth: 2,
            max_sections: 4,
            max_partial_bytes: 4,
            max_total_bytes: response_bytes,
            ..Policy::MAX
        };
        assert_eq!(
            run(&mut guard(), active, request, 0),
            Ok(Admission {
                response_bytes,
                set_seen: false
            })
        );
        active.policy.max_total_bytes -= 1;
        assert_eq!(
            run(&mut guard(), active, request, 0),
            Err(Denial::Body(body::Error::WindowLimit))
        );
        active.policy.max_sections = 3;
        for matched_messages in [2, usize::MAX] {
            assert_eq!(
                run(
                    &mut guard(),
                    active,
                    Request {
                        matched_messages,
                        ..request
                    },
                    0
                ),
                Err(Denial::Body(body::Error::SectionLimit))
            );
        }
    }

    #[test]
    fn inventory_and_arithmetic_fail_closed() {
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let active = live(&rights);
        for lengths in [&[][..], &[1, 2], &[MAX_LITERAL_BYTES + 1]] {
            let request = Request {
                sections: &[Section { lengths, ..PEEK }],
                ..REQUEST
            };
            assert_eq!(
                run(&mut guard(), active, request, 0),
                Err(Denial::Body(body::Error::InvalidSnapshot))
            );
        }
        assert_eq!(
            run(
                &mut guard(),
                active,
                Request {
                    other_response_bytes: u64::MAX,
                    ..REQUEST
                },
                0
            ),
            Err(Denial::Body(body::Error::Overflow))
        );
        assert_eq!(
            run(
                &mut guard(),
                active,
                Request {
                    sections: &[],
                    ..REQUEST
                },
                0
            ),
            Err(Denial::Body(body::Error::SectionLimit))
        );
        let no_matches = Request {
            matched_messages: 0,
            sections: &[Section {
                item: "BODY[]",
                lengths: &[],
            }],
            ..REQUEST
        };
        assert_eq!(
            run(&mut guard(), active, no_matches, 0),
            Ok(Admission {
                response_bytes: 40,
                set_seen: false
            })
        );
        assert_eq!(
            item(&"X".repeat(MAX_LINE + 1), Policy::MAX),
            Err(Denial::Body(body::Error::SectionLimit))
        );
    }

    #[test]
    fn partial_width_and_end_checked_before_eof() {
        let p = Policy {
            max_partial_bytes: 4,
            ..Policy::MAX
        };
        for (text, reason) in [
            ("BODY[]<9.5>", body::Error::PartialLimit),
            ("BODY[]<4294967295.1>", body::Error::Overflow),
            ("BODY[]<0.0>", body::Error::InvalidPartial),
            ("BODY[]<0.01>", body::Error::InvalidPartial),
            ("BODY[]<-1.2>", body::Error::InvalidPartial),
            ("BODY[]<0.2.1>", body::Error::InvalidPartial),
            ("BODY[]<0.1> ", body::Error::InvalidPartial),
            ("BODY[]<4294967296.1>", body::Error::InvalidPartial),
            ("BODY[1..2]", body::Error::InvalidSection),
            ("BODY[1.0]", body::Error::InvalidSection),
            ("BODY[MIME]", body::Error::InvalidSection),
        ] {
            assert_eq!(item(text, p), Err(Denial::Body(reason)));
        }
        assert!(item("BODY.PEEK[1.2.TEXT]<4294967291.4>", p).is_ok());
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x3501_0000_0000_0099),
            ..ProptestConfig::default()
        })]

        #[test]
        fn partial_fanout_matches_rendered_wire_lengths(
            lengths in proptest::collection::vec(0u64..=2048, 1..=12),
            origin in 0u64..=2048,
            octets in 1u64..=1024,
        ) {
            let rights = evaluate(DelegateRole::Reviewer.grant(), "");
            let mut active = live(&rights);
            let raw = format!("BODY.PEEK[1.TEXT]<{origin}.{octets}>");
            let request = Request {
                sections: &[Section { item: &raw, lengths: &lengths }],
                matched_messages: lengths.len(),
                ..REQUEST
            };
            let mut total = request.other_response_bytes;
            for length in lengths.iter().copied() {
                let bytes = length.saturating_sub(origin).min(octets);
                total += format!("BODY[1.TEXT]<{origin}> {{{bytes}}}\r\n").len() as u64 + bytes;
            }
            active.policy.max_total_bytes = total;
            prop_assert_eq!(run(&mut guard(), active, request, 0),
                Ok(Admission { response_bytes: total, set_seen: false }));
            active.policy.max_total_bytes = total - 1;
            prop_assert_eq!(run(&mut guard(), active, request, 0),
                Err(Denial::Body(body::Error::WindowLimit)));
        }
    }

    #[test]
    fn section_masks_are_exact_for_nested_and_peek_forms() {
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let mut active = live(&rights);
        active.policy.allowed_sections = Policy::WHOLE;
        let forbidden = Request {
            sections: &[
                Section {
                    lengths: &[],
                    ..PEEK
                },
                Section {
                    item: "BODY[TEXT]",
                    ..PEEK
                },
            ],
            ..REQUEST
        };
        assert_eq!(
            run(&mut guard(), active, forbidden, 0),
            Err(Denial::SectionDenied)
        );
        for (text, kind) in [
            ("BODY[]", Policy::WHOLE),
            ("body.peek[1.2]", Policy::PART),
            ("BODY[1.HEADER]", Policy::HEADER),
            ("BODY.PEEK[1.TEXT]", Policy::TEXT),
            ("BODY[1.2.MIME]", Policy::MIME),
            ("BODY[HEADER.FIELDS (From To)]", Policy::HEADER_FIELDS),
            (
                "body.peek[1.header.fields.not (\"TEXT\")]",
                Policy::HEADER_FIELDS_NOT,
            ),
        ] {
            assert!(item(
                text,
                Policy {
                    allowed_sections: kind,
                    ..Policy::MAX
                }
            )
            .is_ok());
            assert_eq!(
                item(
                    text,
                    Policy {
                        allowed_sections: Policy::MAX.allowed_sections & !kind,
                        ..Policy::MAX
                    }
                ),
                Err(Denial::SectionDenied)
            );
        }
        assert_eq!(item("RFC822", Policy::MAX), Err(Denial::SectionDenied));
    }

    #[test]
    fn controls_and_invisibles_never_survive_in_fields_or_diagnostics() {
        for c in ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}').chain([
            '\u{a0}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ]) {
            let raw = format!("BODY.PEEK[HEADER.FIELDS (X-Private{c}Field)]");
            let error = item(&raw, Policy::MAX).unwrap_err();
            assert_eq!(format!("{error:?}"), "Body(InvalidSection)");
        }
    }

    #[test]
    fn admin_cannot_splice_roles_scopes_or_classes() {
        let security = BTreeSet::from(["security".to_owned()]);
        let perms = BTreeSet::from(["users.read".to_owned(), "mail.security".to_owned()]);
        let denied = Err(Denial::AccessDenied);
        assert_eq!(
            check_role(1, Some(1), 1, &security, &perms, |_| false),
            Ok(())
        );
        for (scope, roles) in [(None, 1), (Some(2), 1), (Some(1), 0), (Some(1), 2)] {
            assert_eq!(
                check_role(1, scope, roles, &security, &perms, |_| false),
                denied
            );
        }
        assert_eq!(
            check_role(1, Some(1), 1, &security, &perms, |_| true),
            denied
        );
        for p in [
            "users.impersonate",
            "domains.write",
            "users.read.extra",
            "Users.read",
        ] {
            let mut bad = perms.clone();
            bad.insert(p.to_owned());
            assert_eq!(
                check_role(1, Some(1), 1, &security, &bad, |_| false),
                denied
            );
        }
    }

    #[test]
    fn classes_match_the_canonical_permission_table() {
        let source = include_str!("../../../domains/admin-identity/src/roles.rs");
        let (_, source) = source.split_once("const PERM_CLASSES:").unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let mut checked = 0;
        for line in table.lines().filter(|l| l.trim_start().starts_with("(\"")) {
            let (key, classes) = line.split_once(", &[").unwrap();
            let key = key.split('"').nth(1).unwrap();
            let classes: Vec<_> = classes.split('"').skip(1).step_by(2).collect();
            assert_eq!(permission_classes(key), classes);
            checked += 1;
        }
        assert_eq!(checked, 40);
    }
}
