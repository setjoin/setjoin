//! Admit one complete SHA-256 Drive push to the isolated pre-receive runner.
//! Supply the live grant, policy, exact ref rules and staged graph from one
//! repository snapshot. Bound the upload while reading it and verify the pack
//! independently. Recheck the grant, lock, protections and tips at publication.
//! This preflight neither runs a hook nor replaces signature and review checks.
#![forbid(unsafe_code)]

use crate::git_hook_payload_guard::{
    build_hook_event, HookError, HookEvent, HookPhase, HookScope, MAX_REF_UPDATES,
};
use crate::git_lfs_lock_table::Access;
use crate::git_pack_delta_guard::RepoScope;
use crate::git_pack_index::{parse_pack_header, PackError, MAX_OBJECTS};
use crate::git_packfile_cap::{PackUsage, MAX_PACK_BYTES};
use crate::git_reflog_audit::{Protection, RefPolicy};
use crate::git_smart_http::{Push, RefUpdate};
use crate::git_version_graph::{Oid, VersionGraph};
use setjoin_contracts::{authority::ResourceScope, ids::Digest};
use std::collections::HashSet;
use std::time::{Duration, Instant};

pub const MAX_HOOK_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy)]
pub struct ReceiveHookPolicy {
    pub scope: RepoScope,
    /// A repository write freeze applies even to administrators.
    pub locked: bool,
    pub max_ref_updates: usize,
    pub max_pack_bytes: usize,
    pub max_objects: u32,
    pub timeout: Duration,
}

pub struct ReceiveHookGuard<'a> {
    pub current: HookScope,
    pub access: Access,
    /// Live push ACL for this principal, independent of general Drive access.
    pub can_push: bool,
    pub policy: ReceiveHookPolicy,
    /// One trusted rule per update, in wire order. Never default to unprotected.
    pub refs: &'a [RefPolicy<'a>],
    pub graph: &'a VersionGraph,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardError {
    Denied,
    PolicyLocked,
    InvalidPolicy,
    QuotaExceeded,
    InvalidClock,
    Timeout,
    InvalidPack,
    Hook(HookError),
    StaleTip,
    UnknownCommit,
    ProtectedRef,
    AllocationFailed,
}

/// The runner must enforce this absolute deadline, kill a timed-out hook
/// and reject late results. Never restart the timeout after admission.
pub struct AdmittedHook {
    pub event: HookEvent,
    pub deadline: HookDeadline,
}

#[derive(Clone, Copy)]
pub struct HookDeadline {
    started: Instant,
    expires: Instant,
}

impl HookDeadline {
    pub fn expires_at(self) -> Instant {
        self.expires
    }

    /// Check before launching and again before accepting the hook result.
    pub fn remaining(self) -> Result<Duration, GuardError> {
        self.remaining_at(Instant::now())
    }

    fn remaining_at(self, now: Instant) -> Result<Duration, GuardError> {
        if now < self.started {
            return Err(GuardError::InvalidClock);
        }
        self.expires
            .checked_duration_since(now)
            .filter(|left| !left.is_zero())
            .ok_or(GuardError::Timeout)
    }
}

impl ReceiveHookPolicy {
    fn deadline(self, started: Instant) -> Result<HookDeadline, GuardError> {
        if self.locked {
            return Err(GuardError::PolicyLocked);
        }
        if !(1..=MAX_REF_UPDATES).contains(&self.max_ref_updates)
            || !(1..=MAX_PACK_BYTES).contains(&self.max_pack_bytes)
            || !(1..=MAX_OBJECTS).contains(&self.max_objects)
            || self.timeout.is_zero()
            || self.timeout > MAX_HOOK_TIMEOUT
        {
            return Err(GuardError::InvalidPolicy);
        }
        let expires = started
            .checked_add(self.timeout)
            .ok_or(GuardError::InvalidClock)?;
        Ok(HookDeadline { started, expires })
    }

    fn check_pack(self, pack: &[u8], usage: PackUsage) -> Result<(), GuardError> {
        let limit = usize::try_from(self.max_objects).map_err(|_| GuardError::InvalidPolicy)?;
        if pack.len() > self.max_pack_bytes || usage.objects > limit {
            return Err(GuardError::QuotaExceeded);
        }
        if pack.is_empty() {
            return if usage == PackUsage::default() {
                Ok(())
            } else {
                Err(GuardError::InvalidPack)
            };
        }
        let header = parse_pack_header(pack).map_err(|error| match error {
            PackError::ObjectLimit => GuardError::QuotaExceeded,
            _ => GuardError::InvalidPack,
        })?;
        if header.object_count > self.max_objects {
            return Err(GuardError::QuotaExceeded);
        }
        // A v2 header and SHA-256 trailer enclose at least one type/size
        // byte per object. Full record and checksum checks belong to the verifier.
        let records = pack
            .len()
            .checked_sub(12 + 32)
            .ok_or(GuardError::InvalidPack)?;
        if usize::try_from(header.object_count).ok() != Some(usage.objects)
            || records < usage.objects
            || (usage.objects == 0 && records != 0)
        {
            return Err(GuardError::InvalidPack);
        }
        Ok(())
    }
}

impl ReceiveHookGuard<'_> {
    /// Use the authenticated request, the verifier's usage for this exact
    /// pack (default for no pack), and the server's monotonic start time.
    pub fn admit(
        &self,
        request: HookScope,
        push: &Push<'_>,
        usage: PackUsage,
        started: Instant,
    ) -> Result<AdmittedHook, GuardError> {
        let repo = self.policy.scope;
        if request != self.current
            || repo.tenant_id <= 0
            || request.tenant_id != repo.tenant_id
            || request.authority.scope != ResourceScope::Drive(repo.space_id)
            || request.authority.generation.0 == 0
            || !matches!(self.access, Access::Writer | Access::Admin)
            || !self.can_push
        {
            return Err(GuardError::Denied);
        }
        let deadline = self.policy.deadline(started)?;
        deadline.remaining()?;
        if push.updates.len() > self.policy.max_ref_updates {
            return Err(GuardError::QuotaExceeded);
        }
        self.policy.check_pack(push.pack, usage)?;
        if self.refs.len() != push.updates.len() {
            return Err(GuardError::InvalidPolicy);
        }
        // Validate the entire bounded batch, including Git path syntax,
        // canonical IDs, duplicate refs and stdin size, before graph lookups.
        let event = build_hook_event(
            request,
            self.current,
            self.access,
            HookPhase::PreReceive,
            &push.updates,
        )
        .map_err(GuardError::Hook)?;
        for (update, rule) in push.updates.iter().zip(self.refs) {
            if update.name.chars().any(invisible) {
                return Err(GuardError::Hook(HookError::InvalidRef));
            }
            if update.name != rule.name {
                return Err(GuardError::InvalidPolicy);
            }
        }
        for (update, rule) in push.updates.iter().zip(self.refs) {
            deadline.remaining()?;
            self.check_ref(update, rule.protection, deadline)?;
        }
        deadline.remaining()?;
        Ok(AdmittedHook { event, deadline })
    }

    fn check_ref(
        &self,
        update: &RefUpdate<'_>,
        protection: Protection,
        deadline: HookDeadline,
    ) -> Result<(), GuardError> {
        let parse = |s: &str| {
            Digest::from_hex(s)
                .map(|id| Oid(id.0))
                .map_err(|_| GuardError::Hook(HookError::InvalidOid))
        };
        let old = update.old.map(parse).transpose()?;
        let new = update.new.map(parse).transpose()?;
        let protected = match protection {
            Protection::ProtectedBranch => true,
            Protection::UnprotectedBranch => false,
            Protection::SignedTag { current, verified } => {
                if !update.name.starts_with("refs/tags/") {
                    return Err(GuardError::InvalidPolicy);
                }
                if current.is_some() || old.is_some() || new.is_none() || new != verified {
                    return Err(GuardError::ProtectedRef);
                }
                return Ok(());
            }
        };
        let branch = update
            .name
            .strip_prefix("refs/heads/")
            .ok_or(GuardError::InvalidPolicy)?;
        if self.graph.branch(branch) != old {
            return Err(GuardError::StaleTip);
        }
        let Some(tip) = new else {
            return if protected {
                Err(GuardError::ProtectedRef)
            } else {
                Ok(())
            };
        };
        if let Some(base) = old.filter(|_| protected) {
            return self.require_fast_forward(base, tip, deadline);
        }
        self.graph
            .commit(tip)
            .map_err(|_| GuardError::UnknownCommit)?;
        Ok(())
    }

    // Mark on discovery so even a merge queues each ancestor at most once.
    fn require_fast_forward(
        &self,
        base: Oid,
        tip: Oid,
        deadline: HookDeadline,
    ) -> Result<(), GuardError> {
        let mut seen = HashSet::new();
        let mut pending = Vec::new();
        let mut next = Some(tip);
        while let Some(oid) = next {
            deadline.remaining()?;
            let commit = self
                .graph
                .commit(oid)
                .map_err(|_| GuardError::UnknownCommit)?;
            seen.try_reserve(commit.parents.len())
                .map_err(|_| GuardError::AllocationFailed)?;
            pending
                .try_reserve(commit.parents.len())
                .map_err(|_| GuardError::AllocationFailed)?;
            for &parent in &commit.parents {
                if parent == base {
                    return Ok(());
                }
                if seen.insert(parent) {
                    pending.push(parent);
                }
            }
            next = pending.pop();
        }
        Err(GuardError::ProtectedRef)
    }
}

// Supplement the shared hook validator's control, whitespace and bidi checks.
fn invisible(c: char) -> bool {
    matches!(c, '\u{00ad}' | '\u{034f}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
        | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_version_graph::Commit;
    use setjoin_contracts::{
        authority::AuthorityKey,
        ids::{ActorId, Generation, SpaceId},
    };
    use sha2::{Digest as _, Sha256};
    use GuardError::*;

    const MAIN: RefPolicy<'static> = RefPolicy {
        name: "refs/heads/main",
        protection: Protection::ProtectedBranch,
        compliance_pinned: false,
    };
    const TOPIC: RefPolicy<'static> = RefPolicy {
        name: "refs/heads/topic",
        protection: Protection::UnprotectedBranch,
        compliance_pinned: false,
    };
    const ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn guard<'a>(graph: &'a VersionGraph, refs: &'a [RefPolicy<'a>]) -> ReceiveHookGuard<'a> {
        let space_id = SpaceId::new(7).unwrap();
        ReceiveHookGuard {
            current: HookScope {
                tenant_id: 1,
                authority: AuthorityKey {
                    actor: ActorId::new(2).unwrap(),
                    scope: ResourceScope::Drive(space_id),
                    generation: Generation(3),
                },
            },
            access: Access::Writer,
            can_push: true,
            policy: ReceiveHookPolicy {
                scope: RepoScope {
                    tenant_id: 1,
                    space_id,
                },
                locked: false,
                max_ref_updates: MAX_REF_UPDATES,
                max_pack_bytes: MAX_PACK_BYTES,
                max_objects: MAX_OBJECTS,
                timeout: MAX_HOOK_TIMEOUT,
            },
            graph,
            refs,
        }
    }

    fn commit(graph: &mut VersionGraph, parents: &[Oid], message: &str) -> Oid {
        graph
            .insert(Commit {
                tree: Oid([1; 32]),
                parents: parents.to_vec(),
                name: "Drive".into(),
                email: "drive@example.invalid".into(),
                timestamp: 1,
                message: message.into(),
            })
            .unwrap()
    }

    fn create<'a>(name: &'a str, id: &'a str) -> RefUpdate<'a> {
        RefUpdate {
            name,
            old: None,
            new: Some(id),
        }
    }

    fn check(g: &ReceiveHookGuard<'_>, updates: Vec<RefUpdate<'_>>) -> Result<(), GuardError> {
        g.admit(
            g.current,
            &Push { updates, pack: &[] },
            PackUsage::default(),
            Instant::now(),
        )
        .map(|_| ())
    }

    #[test]
    fn scope_and_push_acl_hide_lock_policy_and_input_diagnostics() {
        let graph = VersionGraph::default();
        let mut g = guard(&graph, &[]);
        g.policy.locked = true;
        g.policy.max_objects = 0;
        let push = Push {
            updates: vec![],
            pack: b"bad",
        };
        let result = |g: &ReceiveHookGuard<'_>, request| {
            g.admit(request, &push, PackUsage::default(), Instant::now())
                .err()
        };
        let request = g.current;
        let mut stale = request;
        stale.authority.generation = Generation(4);
        assert_eq!(result(&g, stale), Some(Denied));
        let mut other = request;
        other.authority.actor = ActorId::new(9).unwrap();
        assert_eq!(result(&g, other), Some(Denied));
        g.access = Access::Revoked;
        assert_eq!(result(&g, request), Some(Denied));
        g.access = Access::Admin;
        g.can_push = false;
        assert_eq!(result(&g, request), Some(Denied));
        g.can_push = true;
        assert_eq!(result(&g, request), Some(PolicyLocked));
        g.current.tenant_id = 2;
        assert_eq!(result(&g, g.current), Some(Denied));
        g.current.tenant_id = 0;
        g.policy.scope.tenant_id = 0;
        assert_eq!(result(&g, g.current), Some(Denied));
        g.policy.scope.tenant_id = 1;
        g.current = request;
        g.current.authority.scope = ResourceScope::Drive(SpaceId::new(8).unwrap());
        assert_eq!(result(&g, g.current), Some(Denied));
        g.current.authority.scope = ResourceScope::User(request.authority.actor);
        assert_eq!(result(&g, g.current), Some(Denied));
        g.current = request;
        g.current.authority.generation = Generation(0);
        assert_eq!(result(&g, g.current), Some(Denied));
    }

    #[test]
    fn invalid_ceilings_are_not_exhausted_quotas() {
        let graph = VersionGraph::default();
        let mut g = guard(&graph, &[]);
        let p = g.policy;
        for invalid in [
            ReceiveHookPolicy {
                max_ref_updates: 0,
                ..p
            },
            ReceiveHookPolicy {
                max_ref_updates: MAX_REF_UPDATES + 1,
                ..p
            },
            ReceiveHookPolicy {
                max_pack_bytes: 0,
                ..p
            },
            ReceiveHookPolicy {
                max_pack_bytes: usize::MAX,
                ..p
            },
            ReceiveHookPolicy {
                max_objects: 0,
                ..p
            },
            ReceiveHookPolicy {
                max_objects: u32::MAX,
                ..p
            },
            ReceiveHookPolicy {
                timeout: Duration::ZERO,
                ..p
            },
            ReceiveHookPolicy {
                timeout: Duration::MAX,
                ..p
            },
        ] {
            g.policy = invalid;
            assert_eq!(check(&g, vec![]), Err(InvalidPolicy));
        }
    }

    #[test]
    fn deadline_covers_admission_and_runner_without_reset_or_clock_rollback() {
        let graph = VersionGraph::default();
        let g = guard(&graph, &[]);
        let start = Instant::now();
        let deadline = g.policy.deadline(start).unwrap();
        let end = deadline.expires_at();
        assert_eq!(deadline.remaining_at(start), Ok(MAX_HOOK_TIMEOUT));
        assert_eq!(
            deadline.remaining_at(end - Duration::from_nanos(1)),
            Ok(Duration::from_nanos(1))
        );
        assert_eq!(deadline.remaining_at(end), Err(Timeout));
        assert_eq!(
            deadline.remaining_at(start - Duration::from_nanos(1)),
            Err(InvalidClock)
        );
        let admit = |at| {
            g.admit(
                g.current,
                &Push {
                    updates: vec![],
                    pack: b"bad",
                },
                PackUsage::default(),
                at,
            )
            .err()
        };
        assert_eq!(admit(start - MAX_HOOK_TIMEOUT), Some(Timeout));
        assert_eq!(admit(end), Some(InvalidClock));
    }

    #[test]
    fn exact_batch_bytes_and_objects_pass_but_each_overage_fails() {
        let mut graph = VersionGraph::default();
        let id = commit(&mut graph, &[], "base").to_string();
        let mut g = guard(&graph, &[MAIN, TOPIC]);
        // PACK v2 with one zlib-compressed one-byte blob and SHA-256 trailer.
        let mut pack = b"PACK\0\0\0\x02\0\0\0\x01\x31\x78\x9c\x4b\x04\0\0\x62\0\x62".to_vec();
        pack.extend(Sha256::digest(&pack));
        let push = Push {
            updates: vec![create(MAIN.name, &id), create(TOPIC.name, &id)],
            pack: &pack,
        };
        g.policy.max_ref_updates = 2;
        g.policy.max_pack_bytes = pack.len();
        g.policy.max_objects = 1;
        let started = Instant::now();
        let admit = |g: &ReceiveHookGuard<'_>, objects| {
            g.admit(
                g.current,
                &push,
                PackUsage {
                    objects,
                    ..PackUsage::default()
                },
                started,
            )
        };
        let admitted = admit(&g, 1).unwrap();
        assert_eq!(admitted.event.audit().phase, HookPhase::PreReceive);
        assert_eq!(admitted.event.audit().update_count, 2);
        assert_eq!(admitted.deadline.expires_at(), started + g.policy.timeout);
        assert_eq!(admit(&g, 0).err(), Some(InvalidPack));
        assert_eq!(admit(&g, 2).err(), Some(QuotaExceeded));
        assert_eq!(admit(&g, usize::MAX).err(), Some(QuotaExceeded));
        g.policy.max_ref_updates = 1;
        assert_eq!(admit(&g, 1).err(), Some(QuotaExceeded));
        g.policy.max_ref_updates = 2;
        g.policy.max_pack_bytes -= 1;
        assert_eq!(admit(&g, 1).err(), Some(QuotaExceeded));
        let empty = PackUsage::default();
        for count in [2, u32::MAX] {
            let mut header = b"PACK\0\0\0\x02".to_vec();
            header.extend(count.to_be_bytes());
            assert_eq!(g.policy.check_pack(&header, empty), Err(QuotaExceeded));
        }
        assert_eq!(g.policy.check_pack(b"PACK", empty), Err(InvalidPack));
        assert_eq!(
            g.policy.check_pack(
                &[],
                PackUsage {
                    objects: 1,
                    ..empty
                }
            ),
            Err(InvalidPack)
        );
    }

    #[test]
    fn protected_tip_must_survive_even_as_a_merge_parent_and_admin_cannot_bypass() {
        let mut graph = VersionGraph::default();
        let root = commit(&mut graph, &[], "root");
        let base = commit(&mut graph, &[root], "base");
        let side = commit(&mut graph, &[root], "side");
        let child = commit(&mut graph, &[base], "child");
        let merge = commit(&mut graph, &[side, child], "merge");
        graph.update_branch("main", None, base).unwrap();
        let mut g = guard(&graph, &[TOPIC, MAIN]);
        g.access = Access::Admin;
        let old = base.to_string();
        let other = side.to_string();
        let batch = |g: &ReceiveHookGuard<'_>, from: Option<&str>, to: Option<&str>| {
            check(
                g,
                vec![
                    create(TOPIC.name, &other),
                    RefUpdate {
                        name: MAIN.name,
                        old: from,
                        new: to,
                    },
                ],
            )
        };
        assert_eq!(batch(&g, Some(&old), Some(&merge.to_string())), Ok(()));
        assert_eq!(batch(&g, Some(&old), Some(&other)), Err(ProtectedRef));
        assert_eq!(batch(&g, Some(&old), None), Err(ProtectedRef));
        assert_eq!(batch(&g, None, Some(&other)), Err(StaleTip));
        assert_eq!(batch(&g, Some(&old), Some(ID)), Err(UnknownCommit));
        g.refs = &[
            TOPIC,
            RefPolicy {
                protection: Protection::UnprotectedBranch,
                ..MAIN
            },
        ];
        assert_eq!(batch(&g, Some(&old), Some(&other)), Ok(()));
        assert_eq!(graph.branch("main"), Some(base));
    }

    #[test]
    fn rejects_ambiguous_batches_and_unsafe_names_without_echoing_input() {
        let graph = VersionGraph::default();
        assert_eq!(
            check(&guard(&graph, &[]), vec![]),
            Err(Hook(HookError::EmptyPush))
        );
        assert_eq!(
            check(&guard(&graph, &[]), vec![create(MAIN.name, ID)]),
            Err(InvalidPolicy)
        );
        assert_eq!(
            check(&guard(&graph, &[TOPIC]), vec![create(MAIN.name, ID)]),
            Err(InvalidPolicy)
        );
        assert_eq!(
            check(
                &guard(&graph, &[MAIN, MAIN]),
                vec![create(MAIN.name, ID), create(MAIN.name, ID)]
            ),
            Err(Hook(HookError::DuplicateRef))
        );
        for bad in [
            "..",
            "../x",
            ".git",
            "a//b",
            "x.lock",
            "a\\b",
            "x\0",
            "a\t",
            "a\r",
            "a\n",
            "a\u{061c}",
            "a\u{202e}",
            "a\u{2067}",
            "a\u{200b}",
            "a\u{feff}",
            "a\u{00ad}",
            "a\u{034f}",
            "a\u{180e}",
            "a\u{2028}",
            "a\u{2029}",
            "a\u{e0061}",
        ] {
            let name = format!("refs/heads/private/{bad}");
            let rules = [RefPolicy {
                name: &name,
                ..MAIN
            }];
            let err = check(&guard(&graph, &rules), vec![create(&name, ID)]).unwrap_err();
            assert_eq!(err, Hook(HookError::InvalidRef));
            assert_eq!(format!("{err:?}"), "Hook(InvalidRef)");
        }
    }

    #[test]
    fn signed_tag_requires_exact_verified_creation() {
        let graph = VersionGraph::default();
        let name = "refs/tags/release";
        let rules = [RefPolicy {
            name,
            protection: Protection::SignedTag {
                current: None,
                verified: Some(Oid([0xaa; 32])),
            },
            ..MAIN
        }];
        let g = guard(&graph, &rules);
        assert_eq!(check(&g, vec![create(name, ID)]), Ok(()));
        assert_eq!(
            check(&g, vec![create(name, &"b".repeat(64))]),
            Err(ProtectedRef)
        );
        assert_eq!(
            check(
                &g,
                vec![RefUpdate {
                    name,
                    old: Some(ID),
                    new: None
                }]
            ),
            Err(ProtectedRef)
        );
    }
}
