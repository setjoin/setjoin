//! RFC 5256 preflight for one authenticated session generation, including UID
//! forms. Serialize admission and lifecycle events. Use the same committed
//! selection for SEARCH, the resolved graph and the final projection. Discard
//! results if authority or the selection changes. Check the flat projection
//! after subject merging and before emitting THREAD output.
//!
//! Supply typed sort keys and complete, unpruned container indexes as in
//! [Command]. Neither subjects nor Message-IDs cross this boundary. Framing,
//! header decoding and SEARCH expression limits belong to their own guards.
#![forbid(unsafe_code)]

pub use crate::imap_search_cost_budget_guard::Authority;
use crate::notify_event_guard::Folder;
use crate::shared_namespace::Permission;
use crate::sort_thread::ThreadNode;
use crate::sort_thread_depth_cap as cap;
pub use crate::sort_thread_depth_cap::{Command, Snapshot};
use setjoin_authz::scope_token_binding_guard::{MAX_SCOPES, MAX_SCOPE_BYTES};
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

const MAX_HISTORY: usize = 1024;
pub const REPLAY_SECONDS: i64 = 60;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub session_id: u64,
    pub generation: Generation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Includes the full mailbox scan, even for empty SEARCH results.
    pub max_messages: usize,
    pub max_sort_keys: usize,
    /// Levels including the root, before pruning and after subject merging.
    pub max_depth: usize,
    pub max_references_per_message: usize,
    /// Outgoing links per container. Repeated inferences count separately.
    pub max_fan_out: usize,
    pub max_scratch_bytes: usize,
    pub allowed_algorithms: u8,
    pub allowed_charsets: u8,
    pub allow_sort: bool,
}

impl Policy {
    pub const REFERENCES: u8 = 1;
    pub const ORDERED_SUBJECT: u8 = 2;
    pub const UTF8: u8 = 1;
    pub const US_ASCII: u8 = 2;
    pub const MAX: Self = Self {
        max_messages: cap::MAX_MESSAGES,
        max_sort_keys: cap::MAX_SORT_KEYS,
        max_depth: cap::MAX_THREAD_DEPTH,
        max_references_per_message: cap::MAX_THREAD_DEPTH,
        max_fan_out: cap::MAX_THREAD_NODES,
        max_scratch_bytes: cap::MAX_SCRATCH_BYTES,
        allowed_algorithms: Self::REFERENCES | Self::ORDERED_SUBJECT,
        allowed_charsets: Self::UTF8 | Self::US_ASCII,
        allow_sort: true,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_messages).contains(&self.max_messages)
            || !(1..=ceiling.max_sort_keys).contains(&self.max_sort_keys)
            || !(1..=ceiling.max_depth).contains(&self.max_depth)
            || !(1..=ceiling.max_references_per_message).contains(&self.max_references_per_message)
            || !(1..=ceiling.max_fan_out).contains(&self.max_fan_out)
            || !(1..=ceiling.max_scratch_bytes).contains(&self.max_scratch_bytes)
            || self.allowed_algorithms == 0
            || self.allowed_algorithms & !ceiling.allowed_algorithms != 0
            || self.allowed_charsets == 0
            || self.allowed_charsets & !ceiling.allowed_charsets != 0
            || (self.allow_sort && !ceiling.allow_sort)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        let next = Self {
            max_messages: self.max_messages.min(live.max_messages),
            max_sort_keys: self.max_sort_keys.min(live.max_sort_keys),
            max_depth: self.max_depth.min(live.max_depth),
            max_references_per_message: self
                .max_references_per_message
                .min(live.max_references_per_message),
            max_fan_out: self.max_fan_out.min(live.max_fan_out),
            max_scratch_bytes: self.max_scratch_bytes.min(live.max_scratch_bytes),
            allowed_algorithms: self.allowed_algorithms & live.allowed_algorithms,
            allowed_charsets: self.allowed_charsets & live.allowed_charsets,
            allow_sort: self.allow_sort && live.allow_sort,
        };
        next.validate(self)?;
        Ok(next)
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub revoked: bool,
    pub closed: bool,
    pub eligible: bool,
    pub quarantined: bool,
    pub policy: Policy,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Unique server-issued command ID digest, stable across retries.
    /// Never derive it from a client tag or search terms.
    pub command_digest: [u8; 32],
    pub charset: &'a str,
    /// Absent for SORT. For THREAD, match the atom against the supplied graph.
    pub thread_algorithm: Option<&'a str>,
    pub command: Command<'a>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Terminal {
    Closed,
    Revoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    AccessDenied,
    Terminal(Terminal),
    Quarantined,
    InvalidPolicy,
    InvalidTime,
    InvalidDigest,
    Replay,
    Capacity,
    Algorithm,
    Charset,
    FanOut,
    Preflight(cap::Error),
}

impl From<cap::Error> for Denial {
    fn from(error: cap::Error) -> Self {
        Self::Preflight(error)
    }
}

struct Entry {
    digest: CtOutput<Sha256>,
    expires: i64,
}

pub struct Guard {
    binding: Binding,
    user_id: i64,
    ceiling: Policy,
    held_floor: Policy,
    terminal: Option<Terminal>,
    last_now: i64,
    history: Vec<Entry>,
}

fn require_direct_user(auth: &Authority<'_>, binding: Binding) -> Result<(), Denial> {
    let Authority { user, mailbox, .. } = auth;
    if binding.tenant_id <= 0
        || binding.session_id == 0
        || binding.generation == Generation(0)
        || user.domain_id() != Some(binding.tenant_id)
        || user.generation() != binding.generation
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
        || mailbox.actor() != user.user()
        || mailbox.generation() != binding.generation
        || mailbox.impersonator().is_some()
        || mailbox.agent_grant_id().is_some()
        || !mailbox.authority().can_read()
    {
        return Err(Denial::AccessDenied);
    }
    Ok(())
}

fn authorize(auth: &Authority<'_>, binding: Binding) -> Result<(), Denial> {
    require_direct_user(auth, binding)?;
    let Some(admin) = auth.admin else {
        return Ok(());
    };
    if admin.actor() != auth.user.user()
        || admin.generation() != auth.user.generation()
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
    )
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

// The canonical PERM_CLASSES table is private. Keep the parity test below.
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

impl Guard {
    /// Bind once at sign-in. Keep this guard across folder changes.
    pub fn bind(auth: &Authority<'_>, binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        authorize(auth, binding)?;
        Self::bind_verified(binding, auth.user.user().get(), ceiling)
    }

    fn bind_verified(binding: Binding, user_id: i64, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.session_id == 0
            || binding.generation == Generation(0)
            || user_id <= 0
        {
            return Err(Denial::AccessDenied);
        }
        ceiling.validate(Policy::MAX)?;
        Ok(Self {
            binding,
            user_id,
            ceiling,
            held_floor: ceiling,
            terminal: None,
            last_now: 0,
            history: Vec::new(),
        })
    }

    /// Accept matching lifecycle evidence even without a usable principal or clock.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::AccessDenied);
        }
        let reason = if live.revoked {
            Some(Terminal::Revoked)
        } else {
            live.closed.then_some(Terminal::Closed)
        };
        self.terminal = self.terminal.max(reason);
        self.terminal
            .map_or(Ok(()), |reason| Err(Denial::Terminal(reason)))
    }

    /// Supply the authenticated selection independently of the work snapshot.
    /// Use monotonic seconds for admission and fresh principals for each command.
    pub fn admit(
        &mut self,
        auth: &Authority<'_>,
        live: Live,
        selected: Folder,
        data: &Snapshot<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Admission, Denial> {
        self.check(live, selected, data, request, now, || {
            authorize(auth, request.binding)?;
            if auth.user.user().get() != selected.key.user_id
                || auth.mailbox.mailbox().get() != selected.key.mailbox_id
            {
                return Err(Denial::AccessDenied);
            }
            Ok(())
        })
    }

    fn check(
        &mut self,
        live: Live,
        selected: Folder,
        data: &Snapshot<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<Admission, Denial> {
        if request.binding != self.binding {
            return Err(Denial::AccessDenied);
        }
        self.observe(live)?;
        authorize()?;
        if !live.eligible
            || selected.tenant_id != self.binding.tenant_id
            || selected.key.user_id != self.user_id
            || selected.key.mailbox_id <= 0
            || selected.key.tag_id <= 0
            || data.folder != selected
            || !data.rights.allows(Permission::Lookup)
            || !data.rights.allows(Permission::Read)
        {
            return Err(Denial::AccessDenied);
        }

        live.policy.validate(self.ceiling)?;
        let floor = self.held_floor.intersect(live.policy)?;
        if now < 0 || now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        let expires = now.checked_add(REPLAY_SECONDS).ok_or(Denial::InvalidTime)?;

        // Valid restrictions survive refusals, including quarantine and replay.
        self.held_floor = floor;
        self.last_now = now;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        let digest = CtOutput::<Sha256>::new(request.command_digest.into());
        if digest == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidDigest);
        }
        self.history.retain(|entry| entry.expires > now);
        if self.history.iter().any(|entry| entry.digest == digest) {
            return Err(Denial::Replay);
        }
        if self.history.len() >= MAX_HISTORY {
            return Err(Denial::Capacity);
        }
        let admission = request.preflight(data, floor)?;
        self.history.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.history.push(Entry { digest, expires });
        Ok(admission)
    }
}

impl Request<'_> {
    fn preflight(self, data: &Snapshot<'_>, policy: Policy) -> Result<Admission, Denial> {
        // Exact ASCII atom comparisons also reject controls, whitespace, bidi
        // marks and invisible Unicode suffixes. Never trim or case-fold Unicode.
        let charset = if self.charset.eq_ignore_ascii_case("UTF-8") {
            Policy::UTF8
        } else if self.charset.eq_ignore_ascii_case("US-ASCII") {
            Policy::US_ASCII
        } else {
            return Err(Denial::Charset);
        };
        if policy.allowed_charsets & charset == 0 {
            return Err(Denial::Charset);
        }

        let projection_depth = match (self.command, self.thread_algorithm) {
            (Command::Sort(_), None) if policy.allow_sort => 0,
            (Command::References { .. }, Some(name))
                if policy.allowed_algorithms & Policy::REFERENCES != 0
                    && name.eq_ignore_ascii_case("REFERENCES") =>
            {
                policy.max_depth
            }
            (Command::OrderedSubject(_), Some(name))
                if policy.allowed_algorithms & Policy::ORDERED_SUBJECT != 0
                    && name.eq_ignore_ascii_case("ORDEREDSUBJECT") =>
            {
                policy.max_depth.min(cap::MAX_ORDERED_SUBJECT_DEPTH)
            }
            _ => return Err(Denial::Algorithm),
        };

        if let Command::References { chains, .. } = self.command {
            if chains.len() > policy.max_messages {
                return Err(cap::Error::MessageLimit.into());
            }
            if chains
                .iter()
                .any(|chain| chain.len() > policy.max_references_per_message)
            {
                return Err(cap::Error::ReferenceLimit.into());
            }
        }
        let limits = cap::Policy {
            max_messages: policy.max_messages,
            max_sort_keys: policy.max_sort_keys,
            max_depth: policy.max_depth,
            max_scratch_bytes: policy.max_scratch_bytes,
        };
        // The shared iterative walk checks every edge, including competing
        // parents and placeholders. Reuse its bounds after it drops its graph.
        let result = data.admit(data.folder, limits, self.command)?;
        match self.command {
            Command::Sort(_) => {}
            Command::References {
                chains,
                placeholders,
            } => {
                let count = chains
                    .len()
                    .checked_add(placeholders)
                    .ok_or(cap::Error::Overflow)?;
                check_fan_out(count, chains.iter().copied().flatten(), policy.max_fan_out)?;
            }
            Command::OrderedSubject(parents) => {
                check_fan_out(parents.len(), parents.iter().flatten(), policy.max_fan_out)?;
            }
        }
        Ok(Admission {
            depth: result.depth,
            matched: data.matched_messages,
            projection_depth,
            max_fan_out: policy.max_fan_out,
            allow_group_root: matches!(self.command, Command::References { .. }),
        })
    }
}

// One counter per validated node fits in the traversal stack already charged
// by the graph checker. Every occurrence as an ancestor creates one edge.
fn check_fan_out<'a>(
    count: usize,
    parents: impl Iterator<Item = &'a usize>,
    limit: usize,
) -> Result<(), Denial> {
    let mut children = Vec::new();
    children
        .try_reserve_exact(count)
        .map_err(|_| Denial::Capacity)?;
    children.resize(count, 0usize);
    for &parent in parents {
        increment(
            children
                .get_mut(parent)
                .ok_or(cap::Error::InvalidSnapshot)?,
            limit,
        )?;
    }
    Ok(())
}

fn increment(children: &mut usize, limit: usize) -> Result<(), Denial> {
    *children = children
        .checked_add(1)
        .filter(|&n| n <= limit)
        .ok_or(Denial::FanOut)?;
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Admission {
    /// Unpruned levels, zero for SORT or an empty forest.
    pub depth: usize,
    matched: usize,
    projection_depth: usize,
    max_fan_out: usize,
    allow_group_root: bool,
}

impl Admission {
    /// Check the shape of the complete preorder forest, including synthetic
    /// grouping roots. This conveys no authority to read or emit messages.
    pub fn check_projection(&self, nodes: &[ThreadNode]) -> Result<(), Denial> {
        if self.projection_depth == 0 || nodes.len() > cap::MAX_THREAD_NODES {
            return Err(cap::Error::InvalidSnapshot.into());
        }
        let mut children = [0usize; cap::MAX_THREAD_DEPTH];
        let mut next_level = 0;
        let mut matched = 0usize;
        // An anonymous REFERENCES root must group at least two direct
        // children. Empty and singleton containers should have been pruned.
        let mut group_incomplete = false;
        for node in nodes {
            if node.depth >= self.projection_depth {
                return Err(cap::Error::DepthLimit.into());
            }
            if node.depth > next_level || (node.depth == 0 && group_incomplete) {
                return Err(cap::Error::InvalidSnapshot.into());
            }
            if let Some(parent) = node.depth.checked_sub(1) {
                let count = children
                    .get_mut(parent)
                    .ok_or(cap::Error::InvalidSnapshot)?;
                increment(count, self.max_fan_out)?;
                if parent == 0 && *count >= 2 {
                    group_incomplete = false;
                }
            }
            *children
                .get_mut(node.depth)
                .ok_or(cap::Error::InvalidSnapshot)? = 0;
            next_level = node.depth.checked_add(1).ok_or(cap::Error::Overflow)?;
            match node.uid {
                Some(0) => return Err(cap::Error::InvalidSnapshot.into()),
                Some(_) => matched = matched.checked_add(1).ok_or(cap::Error::Overflow)?,
                None if self.allow_group_root && node.depth == 0 => group_incomplete = true,
                None => return Err(cap::Error::InvalidSnapshot.into()),
            }
        }
        if matched != self.matched || group_incomplete {
            return Err(cap::Error::InvalidSnapshot.into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl_rights_matrix::{evaluate, DelegateRole, EffectiveRights};
    use crate::idle_notify::FolderKey;
    use crate::shared_namespace::Grant;
    use crate::sort_thread::{SortCriterion, SortKey};

    const BINDING: Binding = Binding {
        tenant_id: 1,
        session_id: 2,
        generation: Generation(3),
    };
    const FOLDER: Folder = Folder {
        tenant_id: BINDING.tenant_id,
        key: FolderKey {
            user_id: 4,
            mailbox_id: 5,
            tag_id: 6,
        },
    };
    const LIVE: Live = Live {
        binding: BINDING,
        revoked: false,
        closed: false,
        eligible: true,
        quarantined: false,
        policy: Policy::MAX,
    };
    const KEY: SortCriterion = SortCriterion {
        key: SortKey::Date,
        reverse: true,
    };
    const SORT: Request<'static> = Request {
        binding: BINDING,
        command_digest: [1; 32],
        charset: "uTf-8",
        thread_algorithm: None,
        command: Command::Sort(&[KEY]),
    };
    const TIGHT: Policy = Policy {
        max_messages: 3,
        max_sort_keys: 1,
        max_depth: 2,
        max_references_per_message: 1,
        max_fan_out: 1,
        max_scratch_bytes: 4096,
        allowed_algorithms: Policy::REFERENCES,
        allowed_charsets: Policy::UTF8,
        allow_sort: false,
    };

    fn guard() -> Guard {
        Guard::bind_verified(BINDING, FOLDER.key.user_id, Policy::MAX).unwrap()
    }

    fn references<'a>(chains: &'a [&'a [usize]], placeholders: usize) -> Request<'a> {
        Request {
            thread_algorithm: Some("References"),
            command: Command::References {
                chains,
                placeholders,
            },
            ..SORT
        }
    }

    fn snapshot(rights: &EffectiveRights, count: usize) -> Snapshot<'_> {
        Snapshot {
            folder: FOLDER,
            rights,
            mailbox_messages: count,
            matched_messages: count,
            extra_scratch_bytes: 0,
        }
    }

    fn run(
        g: &mut Guard,
        live: Live,
        req: Request<'_>,
        count: usize,
        now: i64,
    ) -> Result<Admission, Denial> {
        let rights = evaluate(DelegateRole::Reviewer.grant(), "");
        g.check(live, FOLDER, &snapshot(&rights, count), req, now, || Ok(()))
    }

    #[test]
    fn binding_precedes_observation_and_only_matching_events_escalate() {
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
                Guard::bind_verified(binding, 4, Policy::MAX),
                Err(Denial::AccessDenied)
            ));
        }
        let mut g = guard();
        let revoked = Live {
            revoked: true,
            closed: true,
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 7,
                ..BINDING
            },
            Binding {
                session_id: 8,
                ..BINDING
            },
            Binding {
                generation: Generation(9),
                ..BINDING
            },
        ] {
            assert_eq!(
                g.observe(Live { binding, ..revoked }),
                Err(Denial::AccessDenied)
            );
            assert_eq!(
                run(&mut g, revoked, Request { binding, ..SORT }, 0, 0),
                Err(Denial::AccessDenied)
            );
        }
        assert_eq!(g.observe(LIVE), Ok(()));
        assert_eq!(
            g.observe(Live {
                closed: true,
                ..LIVE
            }),
            Err(Denial::Terminal(Terminal::Closed))
        );
        let rights = EffectiveRights::default();
        let terminal = Err(Denial::Terminal(Terminal::Revoked));
        assert_eq!(
            g.check(
                revoked,
                FOLDER,
                &snapshot(&rights, usize::MAX),
                SORT,
                -1,
                || unreachable!()
            ),
            terminal
        );
        assert_eq!(run(&mut g, LIVE, SORT, 0, 0), terminal);
        let binding = Binding {
            session_id: 7,
            ..BINDING
        };
        assert_eq!(
            run(&mut g, LIVE, Request { binding, ..SORT }, 0, 0),
            Err(Denial::AccessDenied)
        );
        assert_eq!(
            g.observe(Live { binding, ..LIVE }),
            Err(Denial::AccessDenied)
        );
    }

    #[test]
    fn authorization_precedes_quarantine_policy_time_and_inventory() {
        let mut g = guard();
        let rights = evaluate(DelegateRole::Reviewer.grant(), "");
        let data = snapshot(&rights, usize::MAX);
        let live = Live {
            quarantined: true,
            policy: TIGHT,
            ..LIVE
        };
        for policy in [
            TIGHT,
            Policy {
                max_messages: 0,
                ..TIGHT
            },
        ] {
            assert_eq!(
                g.check(Live { policy, ..live }, FOLDER, &data, SORT, -1, || Err(
                    Denial::AccessDenied
                )),
                Err(Denial::AccessDenied)
            );
        }
        let no_lookup = evaluate(Grant::Active(&[Permission::Read]), "");
        assert_eq!(
            g.check(live, FOLDER, &snapshot(&no_lookup, 0), SORT, 5, || Ok(())),
            Err(Denial::AccessDenied)
        );
        assert_eq!(
            g.check(
                live,
                Folder {
                    tenant_id: 8,
                    ..FOLDER
                },
                &data,
                SORT,
                5,
                || Ok(())
            ),
            Err(Denial::AccessDenied)
        );
        assert_eq!(g.held_floor, Policy::MAX);
        assert_eq!(g.last_now, 0);
        assert_eq!(
            run(&mut g, live, SORT, usize::MAX, 5),
            Err(Denial::Quarantined)
        );
        assert_eq!(g.held_floor, TIGHT);
    }

    #[test]
    fn tighter_policy_survives_failure_and_stale_looser_evidence() {
        let mut g = guard();
        assert_eq!(
            run(
                &mut g,
                Live {
                    policy: TIGHT,
                    ..LIVE
                },
                SORT,
                1,
                0
            ),
            Err(Denial::Algorithm)
        );
        assert_eq!(run(&mut g, LIVE, SORT, 1, 1), Err(Denial::Algorithm));
        let req = references(&[&[], &[0]], 0);
        assert_eq!(
            run(
                &mut g,
                LIVE,
                Request {
                    charset: "US-ASCII",
                    ..req
                },
                2,
                1
            ),
            Err(Denial::Charset)
        );
        let ordered = Request {
            thread_algorithm: Some("ORDEREDSUBJECT"),
            command: Command::OrderedSubject(&[]),
            ..SORT
        };
        assert_eq!(run(&mut g, LIVE, ordered, 0, 1), Err(Denial::Algorithm));
        assert_eq!(run(&mut g, LIVE, req, 2, 1).unwrap().depth, 2);
        assert_eq!(g.held_floor, TIGHT);
    }

    #[test]
    fn disjoint_masks_bad_policy_and_clock_leave_all_state_untouched() {
        let mut g = guard();
        let req = references(&[&[]], 0);
        run(
            &mut g,
            Live {
                policy: TIGHT,
                ..LIVE
            },
            req,
            1,
            2,
        )
        .unwrap();
        let tighter = Policy {
            max_messages: 1,
            ..TIGHT
        };
        for policy in [
            Policy {
                allowed_algorithms: Policy::ORDERED_SUBJECT,
                ..tighter
            },
            Policy {
                allowed_charsets: Policy::US_ASCII,
                ..tighter
            },
            Policy {
                allowed_algorithms: 4,
                ..tighter
            },
            Policy {
                max_depth: 0,
                ..tighter
            },
            Policy {
                max_fan_out: usize::MAX,
                ..tighter
            },
        ] {
            assert_eq!(
                run(&mut g, Live { policy, ..LIVE }, req, 1, 100),
                Err(Denial::InvalidPolicy)
            );
        }
        for now in [-1, 1, i64::MAX] {
            assert_eq!(
                run(
                    &mut g,
                    Live {
                        policy: tighter,
                        ..LIVE
                    },
                    req,
                    1,
                    now
                ),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(g.held_floor, TIGHT);
        assert_eq!(g.last_now, 2);
        assert_eq!(run(&mut g, LIVE, req, 1, 2), Err(Denial::Replay));
    }

    #[test]
    fn replay_is_per_command_and_expiry_is_exclusive() {
        let mut g = guard();
        let other = Request {
            command_digest: [2; 32],
            ..SORT
        };
        assert_eq!(
            run(
                &mut g,
                LIVE,
                Request {
                    command_digest: [0; 32],
                    ..SORT
                },
                0,
                0
            ),
            Err(Denial::InvalidDigest)
        );
        run(&mut g, LIVE, SORT, 0, 0).unwrap();
        run(&mut g, LIVE, other, 0, 1).unwrap();
        assert_eq!(run(&mut g, LIVE, SORT, 0, 1), Err(Denial::Replay));
        run(&mut g, LIVE, SORT, 0, REPLAY_SECONDS).unwrap();
        assert_eq!(
            run(&mut g, LIVE, other, 0, REPLAY_SECONDS),
            Err(Denial::Replay)
        );
        assert_eq!(g.history.len(), 2);
    }

    #[test]
    fn only_exact_supported_atoms_match_the_graph() {
        let req = references(&[], 0);
        let ordered = Request {
            thread_algorithm: Some("orderedsubject"),
            charset: "us-ascii",
            command: Command::OrderedSubject(&[None, Some(0)]),
            ..SORT
        };
        assert_eq!(run(&mut guard(), LIVE, ordered, 2, 0).unwrap().depth, 2);
        for thread_algorithm in [
            None,
            Some("ORDEREDSUBJECT"),
            Some("REFERENCES "),
            Some("X-THREAD"),
        ] {
            assert_eq!(
                run(
                    &mut guard(),
                    LIVE,
                    Request {
                        thread_algorithm,
                        ..req
                    },
                    0,
                    0
                ),
                Err(Denial::Algorithm)
            );
        }
        for ch in [
            '\0',
            '\t',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let atom = format!("REFERENCES{ch}");
            let charset = format!("UTF-8{ch}");
            assert_eq!(
                run(
                    &mut guard(),
                    LIVE,
                    Request {
                        thread_algorithm: Some(&atom),
                        ..req
                    },
                    0,
                    0
                ),
                Err(Denial::Algorithm)
            );
            assert_eq!(
                run(
                    &mut guard(),
                    LIVE,
                    Request {
                        charset: &charset,
                        ..SORT
                    },
                    0,
                    0
                ),
                Err(Denial::Charset)
            );
        }
        let denial = run(
            &mut guard(),
            LIVE,
            Request {
                charset: "private-text",
                ..SORT
            },
            0,
            0,
        )
        .unwrap_err();
        assert_eq!(format!("{denial:?}"), "Charset");
    }

    #[test]
    fn keys_scan_and_scratch_are_bounded_even_without_hits() {
        let mut g = guard();
        let live = Live {
            policy: Policy {
                allow_sort: true,
                ..TIGHT
            },
            ..LIVE
        };
        let rights = evaluate(DelegateRole::Reviewer.grant(), "");
        let mut data = snapshot(&rights, 0);
        data.mailbox_messages = 4;
        assert_eq!(
            g.check(live, FOLDER, &data, SORT, 0, || Ok(())),
            Err(cap::Error::MessageLimit.into())
        );
        let repeated = Request {
            command: Command::Sort(&[KEY, KEY]),
            ..SORT
        };
        assert_eq!(
            run(&mut g, LIVE, repeated, 0, 0),
            Err(cap::Error::KeyLimit.into())
        );
        data.mailbox_messages = 3;
        data.extra_scratch_bytes = TIGHT.max_scratch_bytes;
        assert_eq!(
            g.check(LIVE, FOLDER, &data, SORT, 0, || Ok(())),
            Err(cap::Error::ScratchLimit.into())
        );
        assert_eq!(run(&mut g, LIVE, SORT, 3, 0).unwrap().depth, 0);
    }

    #[test]
    fn rejects_self_indirect_and_missing_container_cycles_and_bad_indexes() {
        for (request, count) in [
            (references(&[&[0]], 0), 1),
            (references(&[&[1], &[2], &[0]], 0), 3),
            (references(&[&[2, 3], &[3, 2]], 2), 2),
        ] {
            assert_eq!(
                run(&mut guard(), LIVE, request, count, 0),
                Err(cap::Error::Cycle.into())
            );
        }
        assert_eq!(
            run(&mut guard(), LIVE, references(&[&[1]], 0), 1, 0),
            Err(cap::Error::InvalidSnapshot.into())
        );
        assert_eq!(
            run(&mut guard(), LIVE, references(&[&[]], usize::MAX), 1, 0),
            Err(cap::Error::Overflow.into())
        );
    }

    #[test]
    fn chain_length_depth_and_fan_out_are_independent() {
        let live = Live {
            policy: TIGHT,
            ..LIVE
        };
        for (req, denial) in [
            (
                references(&[&[], &[0], &[1]], 0),
                cap::Error::DepthLimit.into(),
            ),
            (references(&[&[], &[0], &[0]], 0), Denial::FanOut),
            (
                references(&[&[], &[], &[0, 1]], 0),
                cap::Error::ReferenceLimit.into(),
            ),
        ] {
            assert_eq!(run(&mut guard(), live, req, 3, 0), Err(denial));
        }
        let ordered = Request {
            command: Command::OrderedSubject(&[None, Some(0), Some(0)]),
            thread_algorithm: Some("ORDEREDSUBJECT"),
            ..SORT
        };
        let live = Live {
            policy: Policy {
                max_fan_out: 1,
                ..Policy::MAX
            },
            ..LIVE
        };
        assert_eq!(run(&mut guard(), live, ordered, 3, 0), Err(Denial::FanOut));
    }

    #[test]
    fn anonymous_group_needs_two_direct_children() {
        let req = references(&[&[], &[]], 0);
        let admission = run(&mut guard(), LIVE, req, 2, 0).unwrap();
        let group = ThreadNode {
            uid: None,
            depth: 0,
        };
        let first = ThreadNode {
            uid: Some(1),
            depth: 1,
        };
        let second = ThreadNode {
            uid: Some(2),
            depth: 1,
        };
        admission.check_projection(&[group, first, second]).unwrap();
        for depth in [0, 2] {
            let nodes = [group, first, ThreadNode { depth, ..second }];
            assert_eq!(
                admission.check_projection(&nodes),
                Err(cap::Error::InvalidSnapshot.into())
            );
        }
    }

    #[test]
    fn subject_merge_cannot_bypass_depth_or_fan_out() {
        let req = references(&[&[], &[], &[]], 0);
        let admission = run(
            &mut guard(),
            Live {
                policy: TIGHT,
                ..LIVE
            },
            req,
            3,
            0,
        )
        .unwrap();
        let node = |uid, depth| ThreadNode {
            uid: Some(uid),
            depth,
        };
        admission
            .check_projection(&[node(1, 0), node(2, 1), node(3, 0)])
            .unwrap();
        assert_eq!(
            admission.check_projection(&[node(1, 0), node(2, 1), node(3, 2)]),
            Err(cap::Error::DepthLimit.into())
        );
        assert_eq!(
            admission.check_projection(&[node(1, 0), node(2, 1), node(3, 1)]),
            Err(Denial::FanOut)
        );
        assert_eq!(
            admission.check_projection(&[node(1, 1)]),
            Err(cap::Error::InvalidSnapshot.into())
        );
    }

    #[test]
    fn role_cannot_splice_domains_classes_or_global_permissions() {
        let classes = BTreeSet::from(["security".to_owned()]);
        let check = |scope, roles, permission: &str, forbidden| {
            check_role(
                1,
                scope,
                roles,
                &classes,
                &BTreeSet::from([permission.to_owned()]),
                |_| forbidden,
            )
        };
        assert_eq!(check(Some(1), 1, "users.read", false), Ok(()));
        for result in [
            check(None, 1, "users.read", false),
            check(Some(2), 1, "users.read", false),
            check(Some(1), 2, "users.read", false),
            check(Some(1), 1, "users.read", true),
            check(Some(1), 1, "users.impersonate", false),
            check(Some(1), 1, "users.create", false),
            check(Some(1), 1, "users.read.more", false),
        ] {
            assert_eq!(result, Err(Denial::AccessDenied));
        }
    }

    #[test]
    fn permission_classes_match_the_canonical_table() {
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
