//! Build stdin for one Drive SHA-256 receive hook. Supply the entire proposed
//! push before the write and only committed updates after it. The caller owns
//! ref policy, live authorization at the write and isolated hook execution.
//! Repository configuration, secrets, environment and pack data are excluded
//! by construction. Pass stdin as data and log only the audit projection.
#![forbid(unsafe_code)]

use crate::git_lfs_lock_table::Access;
use crate::git_smart_http::{validate_ref_name, RefUpdate};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    ids::{Digest as ObjectDigest, Generation},
};
use sha2::{Digest, Sha256};
use std::fmt;

pub const MAX_REF_UPDATES: usize = 256;
pub const MAX_PAYLOAD_BYTES: usize = 64 * 1024;
const ZERO_OID: &str = "0000000000000000000000000000000000000000000000000000000000000000";
// Two fixed-width object IDs, two spaces and the terminating LF.
const LINE_OVERHEAD: usize = 2 * ZERO_OID.len() + 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookPhase {
    PreReceive,
    PostReceive,
}

/// The Drive space in the authority key identifies the repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HookScope {
    pub tenant_id: i64,
    pub authority: AuthorityKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookError {
    Denied,
    EmptyPush,
    TooManyUpdates,
    PayloadTooLarge,
    InvalidRef,
    DuplicateRef,
    InvalidOid,
    InvalidTransition,
    AllocationFailed,
}

/// Fixed-size evidence. Even valid ref names can carry arbitrary private text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HookAudit {
    pub scope: HookScope,
    pub phase: HookPhase,
    pub update_count: usize,
    pub payload_bytes: usize,
    pub payload_digest: [u8; 32],
}

pub struct HookEvent {
    stdin: String,
    audit: HookAudit,
}

impl HookEvent {
    pub fn stdin(&self) -> &[u8] {
        self.stdin.as_bytes()
    }

    pub fn audit(&self) -> HookAudit {
        self.audit
    }
}

impl fmt::Debug for HookEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.audit.fmt(f)
    }
}

/// Bind the authenticated push to an independently resolved current grant.
/// Both phases reject the entire batch on any error. Never split a push to
/// satisfy the limits. A post-receive failure cannot undo a committed write.
pub fn build_hook_event(
    request: HookScope,
    current: HookScope,
    access: Access,
    phase: HookPhase,
    updates: &[RefUpdate<'_>],
) -> Result<HookEvent, HookError> {
    if request != current
        || current.tenant_id <= 0
        || current.authority.generation == Generation(0)
        || !matches!(current.authority.scope, ResourceScope::Drive(_))
        || !matches!(access, Access::Writer | Access::Admin)
    {
        return Err(HookError::Denied);
    }
    let payload_bytes = validate_updates(updates)?;
    let mut stdin = String::new();
    stdin
        .try_reserve_exact(payload_bytes)
        .map_err(|_| HookError::AllocationFailed)?;
    for update in updates {
        stdin.push_str(update.old.unwrap_or(ZERO_OID));
        stdin.push(' ');
        stdin.push_str(update.new.unwrap_or(ZERO_OID));
        stdin.push(' ');
        stdin.push_str(update.name);
        stdin.push('\n');
    }
    let audit = HookAudit {
        scope: current,
        phase,
        update_count: updates.len(),
        payload_bytes,
        payload_digest: Sha256::digest(stdin.as_bytes()).into(),
    };
    Ok(HookEvent { stdin, audit })
}

fn validate_updates(updates: &[RefUpdate<'_>]) -> Result<usize, HookError> {
    if updates.is_empty() {
        return Err(HookError::EmptyPush);
    }
    if updates.len() > MAX_REF_UPDATES {
        return Err(HookError::TooManyUpdates);
    }
    let mut names = Vec::new();
    names
        .try_reserve_exact(updates.len())
        .map_err(|_| HookError::AllocationFailed)?;
    let mut bytes = 0usize;
    for update in updates {
        bytes = bytes
            .checked_add(LINE_OVERHEAD)
            .and_then(|n| n.checked_add(update.name.len()))
            .filter(|&n| n <= MAX_PAYLOAD_BYTES)
            .ok_or(HookError::PayloadTooLarge)?;
        check_ref(update.name)?;
        names.push(update.name);

        // parse_push represents a missing endpoint as None. A supplied ID
        // must be a canonical, nonzero SHA-256 ID even for manual callers.
        for text in [update.old, update.new].into_iter().flatten() {
            let id = ObjectDigest::from_hex(text).map_err(|_| HookError::InvalidOid)?;
            if id.0 == [0; 32] {
                return Err(HookError::InvalidOid);
            }
        }
        if update.old == update.new {
            return Err(HookError::InvalidTransition);
        }
    }
    names.sort_unstable();
    names.dedup();
    if names.len() != updates.len() {
        return Err(HookError::DuplicateRef);
    }
    Ok(bytes)
}

fn check_ref(name: &str) -> Result<(), HookError> {
    // The shared validator bounds the name and rejects Git syntax errors
    // and C0/C1 controls. Also exclude Unicode whitespace and bidi controls.
    validate_ref_name(name).map_err(|_| HookError::InvalidRef)?;
    let short = name
        .strip_prefix("refs/heads/")
        .or_else(|| name.strip_prefix("refs/tags/"))
        .ok_or(HookError::InvalidRef)?;
    if matches!(short, "HEAD" | "@")
        || short.starts_with("refs/")
        || short.chars().any(|c| {
            c.is_whitespace()
                || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}'
                    | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
    {
        return Err(HookError::InvalidRef);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_smart_http::{encode_pkt_line, parse_push, ObjectFormat, PktLine};
    use setjoin_contracts::ids::{ActorId, SpaceId};
    use HookPhase::{PostReceive, PreReceive};

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn scope() -> HookScope {
        HookScope {
            tenant_id: 7,
            authority: AuthorityKey {
                actor: ActorId::new(11).unwrap(),
                scope: ResourceScope::Drive(SpaceId::new(5).unwrap()),
                generation: Generation(3),
            },
        }
    }

    fn create(name: &str) -> RefUpdate<'_> {
        RefUpdate {
            old: None,
            new: Some(A),
            name,
        }
    }

    fn build(updates: &[RefUpdate<'_>]) -> Result<HookEvent, HookError> {
        build_hook_event(scope(), scope(), Access::Writer, PreReceive, updates)
    }

    #[test]
    fn both_phases_emit_only_ordered_git_lines_and_safe_evidence() {
        let zero = "0".repeat(64);
        let create = format!("{zero} {A} refs/tags/v1");
        let change = format!("{A} {B} refs/heads/private-canary");
        let delete = format!("{B} {zero} refs/heads/old");
        let mut wire = Vec::new();
        for line in [
            format!("{create}\0object-format=sha256"),
            change.clone(),
            delete.clone(),
        ] {
            encode_pkt_line(&mut wire, PktLine::Data(line.as_bytes())).unwrap();
        }
        wire.extend_from_slice(b"0000PACKrepo-secret-canary\0GIT_PUSH_OPTION_0=env-canary");
        let push = parse_push(&wire, ObjectFormat::Sha256).unwrap();
        let expected = format!("{create}\n{change}\n{delete}\n");
        for phase in [PreReceive, PostReceive] {
            let event =
                build_hook_event(scope(), scope(), Access::Admin, phase, &push.updates).unwrap();
            assert_eq!(event.stdin(), expected.as_bytes());
            assert_eq!(
                event.audit(),
                HookAudit {
                    scope: scope(),
                    phase,
                    update_count: 3,
                    payload_bytes: expected.len(),
                    payload_digest: Sha256::digest(expected.as_bytes()).into(),
                }
            );
            let debug = format!("{event:?}");
            assert_eq!(debug, format!("{:?}", event.audit()));
            for private in [A, B, "private-canary", "repo-secret-canary", "env-canary"] {
                assert!(!debug.contains(private));
            }
        }
    }

    #[test]
    fn scope_and_access_are_checked_before_the_payload() {
        let mut wrong_repo = scope();
        wrong_repo.authority.scope = ResourceScope::Drive(SpaceId::new(6).unwrap());
        let mut wrong_actor = scope();
        wrong_actor.authority.actor = ActorId::new(12).unwrap();
        let mut stale = scope();
        stale.authority.generation = Generation(2);
        let mut user = scope();
        user.authority.scope = ResourceScope::User(user.authority.actor);
        let mut unversioned = scope();
        unversioned.authority.generation = Generation(0);
        let tenant = |tenant_id| HookScope {
            tenant_id,
            ..scope()
        };
        for (request, current, access) in [
            (tenant(8), scope(), Access::Admin),
            (wrong_repo, scope(), Access::Writer),
            (wrong_actor, scope(), Access::Writer),
            (stale, scope(), Access::Writer),
            (user, user, Access::Writer),
            (unversioned, unversioned, Access::Admin),
            (tenant(0), tenant(0), Access::Writer),
            (tenant(-1), tenant(-1), Access::Writer),
            (scope(), scope(), Access::Revoked),
        ] {
            for phase in [PreReceive, PostReceive] {
                let result = build_hook_event(request, current, access, phase, &[]);
                assert_eq!(result.unwrap_err(), HookError::Denied);
            }
        }
    }

    #[test]
    fn rejects_invalid_endpoints_and_no_ops_even_after_a_valid_update() {
        let check = |old, new| {
            let update = RefUpdate {
                old,
                new,
                name: "refs/heads/topic",
            };
            build(&[create("refs/heads/main"), update]).unwrap_err()
        };
        assert_eq!(check(None, None), HookError::InvalidTransition);
        assert_eq!(check(Some(A), Some(A)), HookError::InvalidTransition);
        for bad in [
            ZERO_OID,
            "",
            &"a".repeat(40),
            &"b".repeat(65),
            &"A".repeat(64),
            &"g".repeat(64),
            &format!("+{}", "a".repeat(63)),
        ] {
            assert_eq!(check(Some(bad), Some(B)), HookError::InvalidOid);
            assert_eq!(check(Some(A), Some(bad)), HookError::InvalidOid);
            assert_eq!(check(None, Some(bad)), HookError::InvalidOid);
        }
    }

    #[test]
    fn rejects_aliases_controls_and_bidi_without_rewriting_valid_unicode() {
        for name in [
            "main",
            "refs/remotes/main",
            "refs/heads/",
            "refs/heads/HEAD",
            "refs/tags/@",
            "refs/tags/refs/heads/x",
            "refs/heads/a..b",
            "refs/heads/x.lock",
            "refs/tags/a//b",
        ] {
            assert_eq!(build(&[create(name)]).unwrap_err(), HookError::InvalidRef);
        }
        for c in [
            '\0', '\t', '\n', '\r', '\u{1b}', '\u{7f}', '\u{85}', '\u{061c}', '\u{200e}',
            '\u{200f}', '\u{2028}', '\u{2029}', '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}',
            '\u{202e}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
        ] {
            let name = format!("refs/tags/a{c}b");
            assert_eq!(build(&[create(&name)]).unwrap_err(), HookError::InvalidRef);
        }
        let name = "refs/heads/開発";
        assert!(build(&[create(name)])
            .unwrap()
            .stdin()
            .ends_with("開発\n".as_bytes()));
    }

    #[test]
    fn counts_all_updates_and_rejects_duplicates() {
        assert_eq!(build(&[]).unwrap_err(), HookError::EmptyPush);
        let names: Vec<_> = (0..=MAX_REF_UPDATES)
            .map(|i| format!("refs/heads/{i}"))
            .collect();
        let mut updates: Vec<_> = names.iter().map(|name| create(name)).collect();
        assert_eq!(build(&updates).unwrap_err(), HookError::TooManyUpdates);
        updates.pop();
        assert_eq!(
            build(&updates).unwrap().audit().update_count,
            MAX_REF_UPDATES
        );
        updates.pop();
        updates.push(create("refs/heads/0"));
        assert_eq!(build(&updates).unwrap_err(), HookError::DuplicateRef);
    }

    #[test]
    fn byte_limit_includes_zero_padding_spaces_utf8_and_final_lf() {
        let mut names: Vec<_> = (0..16)
            .map(|i| {
                let prefix = format!("refs/heads/{i}/é");
                let pad = "x".repeat(4096 - 131 - prefix.len());
                format!("{prefix}{pad}")
            })
            .collect();
        let batch = |names: &[String]| {
            let updates: Vec<_> = names.iter().map(|name| create(name)).collect();
            build(&updates)
        };
        assert_eq!(batch(&names).unwrap().stdin().len(), MAX_PAYLOAD_BYTES);
        names.last_mut().unwrap().push('x');
        assert_eq!(batch(&names).unwrap_err(), HookError::PayloadTooLarge);
    }
}
