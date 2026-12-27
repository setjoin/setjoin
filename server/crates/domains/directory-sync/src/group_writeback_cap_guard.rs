//! Preflight a complete connector writeback in one batch under its lease.
//! Resolve group metadata, current memberships and user IDs independently
//! of the request. The writer must recheck reach and apply the same snapshot
//! atomically. Never split a batch into pages to pass the limits.
//!
//! Keep one guard per binding. Persist terminal observations even on denial
//! and replay them before use after restart. Resuming requires a new generation.
//! No group or member data is retained or returned.
#![forbid(unsafe_code)]

pub use crate::ad_uac_sync_guard::GroupKind;
use crate::scim_group_member_cap_guard::{MAX_GROUP_MEMBERS, MAX_TENANT_MEMBERSHIPS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashSet};

pub const MAX_GROUPS: usize = 1_000;
pub const MAX_DELTA: usize = MAX_GROUP_MEMBERS;
pub const MAX_DN_BYTES: usize = 2_048;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub connector_id: i64,
    pub actor_id: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Paused,
    Revoked,
}

/// Inclusive limits. Delta counts additions plus removals across the batch.
/// Either deletion limit may be zero to prohibit removals. The percentage
/// uses each group's original membership, so other groups cannot dilute it.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_delta: usize,
    pub max_delete_count: usize,
    pub max_delete_pct: u8,
}

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_delta).contains(&self.max_delta)
            || self.max_delete_count > ceiling.max_delete_count
            || self.max_delete_pct > ceiling.max_delete_pct
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Fresh evidence from the connector owner, never from the proposed batch.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy,
}

/// Only resolved direct users. Names and DN spellings cannot establish identity.
#[derive(Clone, Copy)]
pub struct Member {
    pub tenant_id: i64,
    pub user_id: ActorId,
}

/// The SID, DN and kind must describe the same live group. Include indirect
/// privileges and custom admin grants in the classification. Use Unknown on
/// incomplete evidence. Each group may appear only once.
#[derive(Clone, Copy)]
pub struct Replacement<'a> {
    pub binding: Binding,
    pub group_sid: &'a str,
    pub group_dn: &'a str,
    pub kind: GroupKind,
    pub current: &'a [Member],
    pub desired: &'a [Member],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Paused,
    Revoked,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    ProtectedGroup,
    InvalidSid,
    InvalidDn,
    DuplicateGroup,
    DuplicateMember,
    LimitExceeded,
    AllocationFailed,
    DeltaExceeded,
    MassDeletion,
}

// Project only the evidence needed from the two sealed principals.
struct Writer<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    enforced_classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Writer<'_> {
    fn require_direct_user(
        &self,
        binding: Binding,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        // The identity.write row of admin-identity's private PERM_CLASSES.
        // The sealed SoD check also rejects all unclassifiable grants.
        let [permission] = crate::IDENTITY_WRITE;
        let expected = "security";
        if self.user != (binding.actor_id, binding.generation)
            || self.admin != self.user
            || self.user.1 == Generation(0)
            || self.domain != Some(tenant)
            || self.guest
            || self.impersonated
            || self.agent
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self.enforced_classes.is_none()
            || self
                .enforced_classes
                .is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || !self.permissions.contains(permission)
            || self.permissions.contains("users.impersonate")
        {
            return Err(Denial::Forbidden);
        }
        // An unrestricted read on another role cannot lift an OU-only write.
        if (self.roles > 1 || self.admin_scope.is_none()) && !global_any(&crate::IDENTITY_WRITE) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct GroupWritebackCapGuard {
    binding: Binding,
    ceiling: Policy,
    terminal: Option<Denial>,
    last_now: i64,
}

impl GroupWritebackCapGuard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.connector_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(Policy {
            max_delta: MAX_DELTA,
            max_delete_count: MAX_DELTA,
            max_delete_pct: 100,
        })?;
        Ok(Self {
            binding,
            ceiling,
            terminal: None,
            last_now: 0,
        })
    }

    /// Record the first matching terminal state without a clock, principal,
    /// policy decision or allocation. Foreign evidence cannot probe the latch.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match state {
            State::Active => return Ok(()),
            State::Revoked => Denial::Revoked,
            State::Paused => Denial::Paused,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Use fresh sealed principals for the same direct session. Time is Unix
    /// seconds. Only a successful preflight advances the clock.
    pub fn check_batch(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        batch: &[Replacement<'_>],
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, batch, now, || {
            Writer {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                guest: user.is_guest(),
                impersonated: user.impersonator().is_some(),
                agent: user.agent_grant_id().is_some(),
                admin_scope: admin.enforced_domain_scope(),
                unconfined: admin.is_unconfined(),
                roles: admin.role_group_ids().len(),
                enforced_classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(live.binding, |keys| admin.global_any(keys))
        })
    }

    fn check(
        &mut self,
        live: Live,
        batch: &[Replacement<'_>],
        now: i64,
        authorize: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.observe(live.binding, live.state)?;
        if !(self.last_now..=253_402_300_799).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        authorize()?;
        live.policy.validate(self.ceiling)?;
        check_batch(live.binding, batch, live.policy)?;
        self.last_now = now;
        Ok(())
    }
}

// Only canonical AD domain SIDs with an allocatable RID can pass. This
// excludes all BUILTIN aliases and the full reserved range, including
// Domain Admins, Schema Admins, Enterprise Admins and the key admin groups.
fn check_sid(sid: &str) -> Result<(), Denial> {
    if sid.len() > 64 {
        return Err(Denial::InvalidSid);
    }
    if sid.starts_with("S-1-5-32-") {
        return Err(Denial::ProtectedGroup);
    }
    let mut parts = sid
        .strip_prefix("S-1-5-21-")
        .ok_or(Denial::InvalidSid)?
        .split('-');
    let mut number = || {
        let part = parts.next().ok_or(Denial::InvalidSid)?;
        if part.starts_with('0') || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Denial::InvalidSid);
        }
        part.parse::<u32>().map_err(|_| Denial::InvalidSid)
    };
    for _ in 0..3 {
        number()?;
    }
    let rid = number()?;
    if parts.next().is_some() || rid > 0x7fff_ffff {
        return Err(Denial::InvalidSid);
    }
    if rid < 1_000 {
        return Err(Denial::ProtectedGroup);
    }
    Ok(())
}

fn invisible(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ')
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
            | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}' | '\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

// Restrict targets to simple AD group DNs. Escapes and hex-encoded values
// could hide forbidden scalars from a check of the literal string.
fn valid_dn(dn: &str) -> bool {
    if dn.len() > MAX_DN_BYTES || dn.chars().any(invisible) {
        return false;
    }
    let mut domain = false;
    for (index, rdn) in dn.split(',').enumerate() {
        let Some((key, value)) = rdn.split_once('=') else {
            return false;
        };
        if value.is_empty()
            || value.trim() != value
            || value.starts_with('#')
            || value.contains(['\\', '"', '+', ';', '<', '>', '='])
        {
            return false;
        }
        if index > 0 && key.eq_ignore_ascii_case("DC") {
            domain = true;
        } else if domain
            || !(key.eq_ignore_ascii_case("CN") || (index > 0 && key.eq_ignore_ascii_case("OU")))
        {
            return false;
        }
    }
    domain
}

fn check_batch(binding: Binding, batch: &[Replacement<'_>], policy: Policy) -> Result<(), Denial> {
    if batch.is_empty() || batch.len() > MAX_GROUPS {
        return Err(Denial::LimitExceeded);
    }
    // Bound both snapshots and validate all scopes before indexing any ID.
    let mut before = MAX_TENANT_MEMBERSHIPS;
    let mut after = MAX_TENANT_MEMBERSHIPS;
    for group in batch {
        if group.binding != binding {
            return Err(Denial::InvalidBinding);
        }
        for (members, remaining) in [(group.current, &mut before), (group.desired, &mut after)] {
            if members.len() > MAX_GROUP_MEMBERS {
                return Err(Denial::LimitExceeded);
            }
            *remaining = remaining
                .checked_sub(members.len())
                .ok_or(Denial::LimitExceeded)?;
            if members.iter().any(|m| m.tenant_id != binding.tenant_id) {
                return Err(Denial::InvalidBinding);
            }
        }
    }

    let mut groups = HashSet::new();
    groups
        .try_reserve(batch.len())
        .map_err(|_| Denial::AllocationFailed)?;
    let mut delta_left = policy.max_delta;
    let mut deletions_left = policy.max_delete_count;
    for group in batch {
        if group.kind != GroupKind::Ordinary {
            return Err(Denial::ProtectedGroup);
        }
        check_sid(group.group_sid)?;
        if !valid_dn(group.group_dn) {
            return Err(Denial::InvalidDn);
        }
        if !groups.insert(group.group_sid) {
            return Err(Denial::DuplicateGroup);
        }
        let current = member_ids(group.current)?;
        let desired = member_ids(group.desired)?;
        let removed = current.difference(&desired).count();
        let added = desired.difference(&current).count();
        delta_left = delta_left
            .checked_sub(removed)
            .and_then(|n| n.checked_sub(added))
            .ok_or(Denial::DeltaExceeded)?;
        deletions_left = deletions_left
            .checked_sub(removed)
            .ok_or(Denial::MassDeletion)?;
        let scaled = removed.checked_mul(100).ok_or(Denial::LimitExceeded)?;
        let allowed = current
            .len()
            .checked_mul(usize::from(policy.max_delete_pct))
            .ok_or(Denial::LimitExceeded)?;
        if scaled > allowed {
            return Err(Denial::MassDeletion);
        }
    }
    Ok(())
}

fn member_ids(members: &[Member]) -> Result<HashSet<ActorId>, Denial> {
    let mut ids = HashSet::new();
    ids.try_reserve(members.len())
        .map_err(|_| Denial::AllocationFailed)?;
    for member in members {
        if !ids.insert(member.user_id) {
            return Err(Denial::DuplicateMember);
        }
    }
    Ok(ids)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const POLICY: Policy = Policy {
        max_delta: 4,
        max_delete_count: 2,
        max_delete_pct: 50,
    };

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            connector_id: 8,
            actor_id: actor(9),
            generation: Generation(10),
        }
    }

    fn live() -> Live {
        Live {
            binding: binding(),
            state: State::Active,
            policy: POLICY,
        }
    }

    fn guard() -> GroupWritebackCapGuard {
        GroupWritebackCapGuard::new(binding(), POLICY).unwrap()
    }

    fn member(id: i64) -> Member {
        Member {
            tenant_id: binding().tenant_id,
            user_id: actor(id),
        }
    }

    fn group<'a>(current: &'a [Member], desired: &'a [Member]) -> Replacement<'a> {
        Replacement {
            binding: binding(),
            group_sid: "S-1-5-21-1-2-3-1000",
            group_dn: "CN=Project Team,OU=Groups,DC=example,DC=test",
            kind: GroupKind::Ordinary,
            current,
            desired,
        }
    }

    fn invalid_policy() -> Policy {
        Policy {
            max_delta: 0,
            ..POLICY
        }
    }

    #[test]
    fn terminal_evidence_precedes_every_fallible_check_and_survives_retries() {
        for (state, reason) in [(State::Revoked, Revoked), (State::Paused, Paused)] {
            let mut guard = guard();
            let bad = Live {
                state,
                policy: invalid_policy(),
                ..live()
            };
            assert_eq!(guard.check(bad, &[], -1, || Err(Forbidden)), Err(reason));
            assert_eq!(guard.observe(binding(), State::Active), Err(reason));
            assert_eq!(
                guard.check(live(), &[], i64::MAX, || Err(Forbidden)),
                Err(reason)
            );
            assert_eq!(
                guard.check(live(), &[group(&[], &[])], 1, || Ok(())),
                Err(reason)
            );
            assert_eq!(guard.last_now, 0);
        }
    }

    #[test]
    fn foreign_observations_neither_set_nor_read_terminal_state() {
        let base = binding();
        for bad in [
            Binding {
                tenant_id: 6,
                ..base
            },
            Binding {
                connector_id: 6,
                ..base
            },
            Binding {
                actor_id: actor(6),
                ..base
            },
            Binding {
                generation: Generation(6),
                ..base
            },
            Binding {
                generation: Generation(0),
                ..base
            },
        ] {
            let mut guard = guard();
            assert_eq!(guard.observe(bad, State::Revoked), Err(InvalidBinding));
            assert_eq!(guard.observe(base, State::Active), Ok(()));
            assert_eq!(guard.observe(base, State::Paused), Err(Paused));
            assert_eq!(guard.observe(bad, State::Active), Err(InvalidBinding));
            assert_eq!(guard.observe(base, State::Active), Err(Paused));
        }
        for bad in [
            Binding {
                tenant_id: 0,
                ..base
            },
            Binding {
                connector_id: -1,
                ..base
            },
            Binding {
                generation: Generation(0),
                ..base
            },
        ] {
            assert!(matches!(
                GroupWritebackCapGuard::new(bad, POLICY),
                Err(InvalidBinding)
            ));
        }
    }

    #[test]
    fn no_clamping_or_clock_poisoning() {
        let mut guard = guard();
        let batch = [group(&[], &[])];
        for policy in [
            invalid_policy(),
            Policy {
                max_delta: usize::MAX,
                ..POLICY
            },
            Policy {
                max_delete_count: MAX_DELTA + 1,
                ..POLICY
            },
            Policy {
                max_delete_pct: 101,
                ..POLICY
            },
        ] {
            assert!(matches!(
                GroupWritebackCapGuard::new(binding(), policy),
                Err(InvalidPolicy)
            ));
        }
        assert_eq!(guard.check(live(), &batch, 0, || Ok(())), Ok(()));
        for policy in [
            invalid_policy(),
            Policy {
                max_delta: 5,
                ..POLICY
            },
            Policy {
                max_delete_count: 3,
                ..POLICY
            },
            Policy {
                max_delete_pct: 51,
                ..POLICY
            },
        ] {
            let bad = Live { policy, ..live() };
            assert_eq!(guard.check(bad, &batch, 900, || Ok(())), Err(InvalidPolicy));
            assert_eq!(guard.last_now, 0);
        }
        assert_eq!(
            guard.check(live(), &batch, 9, || Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(guard.check(live(), &batch, 2, || Ok(())), Ok(()));
        for now in [-1, 1, i64::MAX] {
            assert_eq!(
                guard.check(live(), &batch, now, || Err(Forbidden)),
                Err(InvalidClock)
            );
            assert_eq!(guard.last_now, 2);
        }
        assert_eq!(guard.check(live(), &batch, 2, || Ok(())), Ok(()));
    }

    fn writer<'a>(classes: &'a BTreeSet<String>, permissions: &'a BTreeSet<String>) -> Writer<'a> {
        let session = (binding().actor_id, binding().generation);
        Writer {
            user: session,
            admin: session,
            domain: Some(7),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(7),
            unconfined: true,
            roles: 1,
            enforced_classes: Some(classes),
            permissions,
        }
    }

    #[test]
    fn only_direct_same_tenant_bound_sessions_can_write() {
        let classes = BTreeSet::from(["security".into()]);
        let permissions = BTreeSet::from(["identity.write".into()]);
        let base = || writer(&classes, &permissions);
        assert_eq!(base().require_direct_user(binding(), |_| false), Ok(()));
        let other = (actor(11), binding().generation);
        let stale = (binding().actor_id, Generation(1));
        for bad in [
            Writer {
                guest: true,
                ..base()
            },
            Writer {
                impersonated: true,
                ..base()
            },
            Writer {
                agent: true,
                ..base()
            },
            Writer {
                domain: None,
                ..base()
            },
            Writer {
                domain: Some(3),
                ..base()
            },
            Writer {
                admin_scope: Some(3),
                ..base()
            },
            Writer { roles: 0, ..base() },
            Writer {
                unconfined: false,
                ..base()
            },
            Writer {
                admin: other,
                ..base()
            },
            Writer {
                user: other,
                admin: other,
                ..base()
            },
            Writer {
                admin: stale,
                ..base()
            },
            Writer {
                user: stale,
                admin: stale,
                ..base()
            },
            Writer {
                enforced_classes: None,
                ..base()
            },
        ] {
            assert_eq!(bad.require_direct_user(binding(), |_| true), Err(Forbidden));
        }
        for mixed in [
            Writer { roles: 2, ..base() },
            Writer {
                admin_scope: None,
                ..base()
            },
        ] {
            assert_eq!(
                mixed.require_direct_user(binding(), |_| false),
                Err(Forbidden)
            );
            assert_eq!(
                mixed.require_direct_user(binding(), |keys| keys == ["identity.write"]),
                Ok(())
            );
        }
    }

    #[test]
    fn exact_security_class_and_permission_required() {
        let write = BTreeSet::from(["identity.write".into()]);
        for classes in [
            BTreeSet::new(),
            BTreeSet::from(["security.extra".into()]),
            BTreeSet::from(["system".into()]),
            BTreeSet::from(["security".into(), "audit".into()]),
        ] {
            assert_eq!(
                writer(&classes, &write).require_direct_user(binding(), |_| true),
                Err(Forbidden)
            );
        }
        let classes = BTreeSet::from(["security".into()]);
        for permissions in [
            BTreeSet::new(),
            BTreeSet::from(["identity.write.any".into()]),
            BTreeSet::from(["identity".into()]),
            BTreeSet::from(["users.impersonate".into()]),
            BTreeSet::from(["identity.write".into(), "users.impersonate".into()]),
        ] {
            assert_eq!(
                writer(&classes, &permissions).require_direct_user(binding(), |_| true),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn block_reserved_sids_and_privileged_groups_even_for_removals() {
        let current = [member(1), member(2)];
        let desired = [member(1)];
        let ordinary = group(&current, &desired);
        for kind in [
            GroupKind::Privileged,
            GroupKind::AdminRole,
            GroupKind::Unknown,
        ] {
            let target = Replacement { kind, ..ordinary };
            assert_eq!(
                check_batch(binding(), &[target], POLICY),
                Err(ProtectedGroup)
            );
        }
        for sid in [
            "S-1-5-32-544",
            "S-1-5-32-551",
            "S-1-5-32-1001",
            "S-1-5-21-1-2-3-512",
            "S-1-5-21-1-2-3-518",
            "S-1-5-21-1-2-3-519",
            "S-1-5-21-1-2-3-526",
            "S-1-5-21-1-2-3-527",
            "S-1-5-21-1-2-3-999",
        ] {
            let target = Replacement {
                group_sid: sid,
                ..ordinary
            };
            assert_eq!(
                check_batch(binding(), &[target], POLICY),
                Err(ProtectedGroup)
            );
        }
        for sid in [
            "",
            "S-1-5-18",
            "s-1-5-21-1-2-3-1000",
            "S-1-5-21-1-2-3-0512",
            "S-1-5-21-1-2-3-512-1000",
            "S-1-5-21-1-2-3-+1000",
            "S-1-5-21-1-2-3-1000\u{fe00}",
            "S-1-5-21-1-2-3-2147483648",
            "S-1-5-21-1-2-4294967296-1000",
            "S-1-5-21-1-2-3-1000\n",
        ] {
            assert_eq!(check_sid(sid), Err(InvalidSid));
        }
    }

    #[test]
    fn dn_validation_rejects_hidden_or_encoded_characters_without_echo() {
        assert!(valid_dn("cn=研究 Team,ou=Groups,dc=example,dc=test"));
        for c in [
            '\0',
            '\t',
            '\n',
            '\u{c}',
            '\r',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{180e}',
            '\u{200b}',
            '\u{200d}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let dn = format!("CN=private{c}group,DC=test");
            let target = Replacement {
                group_dn: &dn,
                ..group(&[], &[])
            };
            let result = check_batch(binding(), &[target], POLICY);
            assert_eq!(result, Err(InvalidDn));
            assert_eq!(format!("{result:?}"), "Err(InvalidDn)");
        }
        for dn in [
            "",
            " ",
            "CN=,DC=test",
            "CN=x",
            "CN=x,DC=test,",
            r"CN=x\0Cy,DC=test",
            "CN=#0C,DC=test",
            "CN=x ,DC=test",
            "OU=x,DC=test",
        ] {
            assert!(!valid_dn(dn));
        }
        assert!(!valid_dn(&format!(
            "CN={},DC=test",
            "x".repeat(MAX_DN_BYTES)
        )));
    }

    #[test]
    fn count_symmetric_difference_and_all_groups_without_netting() {
        let old = [member(1), member(2)];
        let new = [member(2), member(3)];
        let first = group(&old, &new);
        let second = Replacement {
            group_sid: "S-1-5-21-1-2-3-1001",
            group_dn: "CN=Other,DC=test",
            ..first
        };
        let batch = [first, second];
        assert_eq!(check_batch(binding(), &batch, POLICY), Ok(()));
        let cap = Policy {
            max_delta: 3,
            ..POLICY
        };
        assert_eq!(check_batch(binding(), &batch, cap), Err(DeltaExceeded));
        let cap = Policy {
            max_delete_count: 1,
            ..POLICY
        };
        assert_eq!(check_batch(binding(), &batch, cap), Err(MassDeletion));
        let cap = Policy {
            max_delta: 1,
            ..POLICY
        };
        assert_eq!(check_batch(binding(), &[first], cap), Err(DeltaExceeded));
        let reordered = [member(2), member(1)];
        assert_eq!(
            check_batch(binding(), &[group(&old, &reordered)], cap),
            Ok(())
        );
        assert_eq!(check_batch(binding(), &[group(&[], &new)], POLICY), Ok(()));
    }

    #[test]
    fn deletion_fraction_uses_original_members_and_exact_integer_boundary() {
        let old = [member(1), member(2), member(3)];
        let new = [member(2), member(3), member(4), member(5)];
        let batch = [group(&old, &new)];
        let cap = |max_delete_pct| Policy {
            max_delete_pct,
            ..POLICY
        };
        assert_eq!(check_batch(binding(), &batch, cap(33)), Err(MassDeletion));
        assert_eq!(check_batch(binding(), &batch, cap(34)), Ok(()));
        assert_eq!(check_batch(binding(), &batch, cap(0)), Err(MassDeletion));
        let two = [member(1), member(2)];
        assert_eq!(
            check_batch(binding(), &[group(&two, &[])], POLICY),
            Err(MassDeletion)
        );
        assert_eq!(
            check_batch(binding(), &[group(&two, &[])], cap(100)),
            Ok(())
        );
    }

    #[test]
    fn fail_closed_on_duplicates_foreign_rows_and_oversize_snapshots() {
        let base = group(&[], &[]);
        let check = |batch: &[Replacement<'_>]| check_batch(binding(), batch, POLICY);
        assert_eq!(check(&[base, base]), Err(DuplicateGroup));
        let foreign = Binding {
            connector_id: 1,
            ..binding()
        };
        assert_eq!(
            check(&[Replacement {
                binding: foreign,
                ..base
            }]),
            Err(InvalidBinding)
        );
        let duplicates = [member(1), member(1)];
        let other = [Member {
            tenant_id: 3,
            ..member(1)
        }];
        let large = vec![member(1); MAX_GROUP_MEMBERS + 1];
        for (members, error) in [
            (duplicates.as_slice(), DuplicateMember),
            (other.as_slice(), InvalidBinding),
            (large.as_slice(), LimitExceeded),
        ] {
            assert_eq!(check(&[group(members, &[])]), Err(error));
            assert_eq!(check(&[group(&[], members)]), Err(error));
        }
        assert_eq!(check(&[]), Err(LimitExceeded));
        assert_eq!(check(&vec![base; MAX_GROUPS + 1]), Err(LimitExceeded));
        let full = vec![member(1); MAX_GROUP_MEMBERS];
        let count = MAX_TENANT_MEMBERSHIPS / MAX_GROUP_MEMBERS + 1;
        assert_eq!(check(&vec![group(&[], &full); count]), Err(LimitExceeded));
    }
}
