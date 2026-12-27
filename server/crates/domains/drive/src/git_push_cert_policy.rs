//! In-memory admission for Git v0.1 signed pushes to SHA-256 Drive repositories.
//! Share one policy across all outstanding challenges. Invalidate challenges
//! when its state is lost. Multiple receivers need a shared atomic nonce store.
//! Recheck authorization and tips at the authoritative, atomic ref write.
#![forbid(unsafe_code)]

use crate::git_reflog_audit::{AuditError, RefPolicy, ReflogAudit};
use crate::git_repo_engine::Fence;
use crate::git_smart_http::{validate_ref_name, RefUpdate};
use crate::git_version_graph::VersionGraph;
use setjoin_contracts::ids::ActorId;
use sha2::{Digest, Sha256};
use std::collections::{HashSet, VecDeque};

pub const MAX_COMMANDS: usize = 64;
pub const MAX_PAYLOAD_BYTES: usize = 128 * 1024;
pub const MAX_SIGNATURE_BYTES: usize = 16 * 1024;
pub const MAX_NONCES: usize = 4096;
pub const LIFETIME_SECS: u64 = 300;
pub const CLOCK_SKEW_SECS: u64 = 30;

const ZERO_OID: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Split the detached signature without changing any signed bytes, including
/// the LF after the final command. Bound both fields while reading the request.
pub struct PushCertificate<'a> {
    pub payload: &'a [u8],
    pub signature: &'a [u8],
}

/// Trusted server observations for one authenticated receive-pack request.
/// Bind the fresh, unpredictable challenge to this actor and repository at
/// issuance. Never take the expected nonce or issuance time from the client.
pub struct PushContext<'a> {
    pub actor: ActorId,
    /// Exact Git signing identity before the timestamp and zone.
    pub pusher: &'a str,
    /// Exact pushee URL for this Drive repository.
    pub repository: &'a str,
    /// 16 to 128 ASCII letters, digits, hyphens, underscores or dots.
    pub nonce: &'a str,
    pub issued_at_secs: u64,
    pub now_secs: u64,
    pub fence: Fence,
    pub graph: &'a VersionGraph,
    /// One current write grant per command, in receive-pack order.
    pub policies: &'a [RefPolicy<'a>],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertError {
    LimitExceeded,
    Malformed,
    InvalidSignature,
    PusherMismatch,
    RepositoryMismatch,
    InvalidNonce,
    InvalidTime,
    Replay,
    CommandMismatch,
    DuplicateRef,
    Ref(AuditError),
}

/// Retain only nonce digests and the server time of consumption.
#[derive(Default)]
pub struct PushCertPolicy {
    spent: VecDeque<(u64, [u8; 32])>,
    last_now: u64,
}

impl PushCertPolicy {
    /// The host must verify the detached signature over the exact payload and
    /// return the actor owning the currently trusted key, or None on any error.
    /// A matching signed request spends its challenge even if a ref is denied.
    /// Audit entries describe individual attempts. Only Ok admits the whole
    /// batch, and this method never changes the graph.
    pub fn verify(
        &mut self,
        cert: PushCertificate<'_>,
        updates: &[RefUpdate<'_>],
        context: &PushContext<'_>,
        audit: &mut ReflogAudit,
        verify_signature: impl FnOnce(&[u8], &[u8]) -> Option<ActorId>,
    ) -> Result<(), CertError> {
        if cert.payload.len() > MAX_PAYLOAD_BYTES
            || cert.signature.len() > MAX_SIGNATURE_BYTES
            || updates.len() > MAX_COMMANDS
            || context.policies.len() > MAX_COMMANDS
        {
            return Err(CertError::LimitExceeded);
        }
        if updates.is_empty() || updates.len() != context.policies.len() {
            return Err(CertError::CommandMismatch);
        }
        if cert.signature.is_empty() || cert.payload.is_empty() {
            return Err(CertError::Malformed);
        }
        let signer =
            verify_signature(cert.payload, cert.signature).ok_or(CertError::InvalidSignature)?;
        if signer != context.actor {
            return Err(CertError::PusherMismatch);
        }
        let payload = std::str::from_utf8(cert.payload).map_err(|_| CertError::Malformed)?;
        check_payload(payload, updates, context)?;
        self.consume(context.nonce, context.now_secs)?;
        for (update, policy) in updates.iter().zip(context.policies) {
            audit
                .evaluate(
                    context.fence,
                    context.graph,
                    update,
                    policy,
                    context.now_secs,
                )
                .map_err(CertError::Ref)?;
        }
        Ok(())
    }

    fn consume(&mut self, nonce: &str, now: u64) -> Result<(), CertError> {
        if now < self.last_now {
            return Err(CertError::InvalidTime);
        }
        self.last_now = now;
        // Even a signature dated at the upper skew limit must have expired
        // before its slot can be reused. Never evict live entries under load.
        while let Some(&(at, _)) = self.spent.front() {
            if now.checked_sub(at).ok_or(CertError::InvalidTime)? < LIFETIME_SECS + CLOCK_SKEW_SECS
            {
                break;
            }
            self.spent.pop_front();
        }
        let digest: [u8; 32] = Sha256::digest(nonce.as_bytes()).into();
        if self.spent.iter().any(|(_, used)| *used == digest) {
            return Err(CertError::Replay);
        }
        if self.spent.len() >= MAX_NONCES {
            return Err(CertError::LimitExceeded);
        }
        self.spent
            .try_reserve(1)
            .map_err(|_| CertError::LimitExceeded)?;
        self.spent.push_back((now, digest));
        Ok(())
    }
}

fn check_payload(
    payload: &str,
    updates: &[RefUpdate<'_>],
    context: &PushContext<'_>,
) -> Result<(), CertError> {
    // Strict header order. Unsupported extensions (including push options)
    // cannot introduce unsigned or unaccounted-for effects.
    if !payload.ends_with('\n') || payload.contains(['\r', '\0']) {
        return Err(CertError::Malformed);
    }
    let mut lines = payload.split_terminator('\n');
    if lines.next() != Some("certificate version 0.1") {
        return Err(CertError::Malformed);
    }
    let pusher = lines
        .next()
        .and_then(|s| s.strip_prefix("pusher "))
        .ok_or(CertError::Malformed)?;
    let (identity_time, zone) = pusher.rsplit_once(' ').ok_or(CertError::Malformed)?;
    let (identity, timestamp) = identity_time.rsplit_once(' ').ok_or(CertError::Malformed)?;
    if identity.is_empty()
        || identity.len() > 512
        || identity.trim() != identity
        || identity.chars().any(char::is_control)
        || identity != context.pusher
    {
        return Err(CertError::PusherMismatch);
    }
    check_time(timestamp, zone, context)?;
    let repo = lines
        .next()
        .and_then(|s| s.strip_prefix("pushee "))
        .ok_or(CertError::Malformed)?;
    if repo.is_empty()
        || repo.len() > 4096
        || repo.chars().any(|c| c.is_control() || c.is_whitespace())
        || repo != context.repository
    {
        return Err(CertError::RepositoryMismatch);
    }
    let nonce = lines
        .next()
        .and_then(|s| s.strip_prefix("nonce "))
        .ok_or(CertError::InvalidNonce)?;
    if !(16..=128).contains(&nonce.len())
        || !nonce
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        || nonce != context.nonce
    {
        return Err(CertError::InvalidNonce);
    }
    if lines.next() != Some("") {
        return Err(CertError::Malformed);
    }

    let mut seen = HashSet::new();
    seen.try_reserve(updates.len())
        .map_err(|_| CertError::LimitExceeded)?;
    for (update, policy) in updates.iter().zip(context.policies) {
        let line = lines.next().ok_or(CertError::CommandMismatch)?;
        let (old, rest) = line.split_once(' ').ok_or(CertError::Malformed)?;
        let (new, name) = rest.split_once(' ').ok_or(CertError::Malformed)?;
        // ReflogAudit validates canonical SHA-256 IDs, namespace, live tip,
        // protection and ancestry. Only None represents a missing object.
        if old != update.old.unwrap_or(ZERO_OID)
            || new != update.new.unwrap_or(ZERO_OID)
            || name != update.name
            || name != policy.name
        {
            return Err(CertError::CommandMismatch);
        }
        validate_ref_name(name).map_err(|_| CertError::Malformed)?;
        if !seen.insert(name) {
            return Err(CertError::DuplicateRef);
        }
    }
    if lines.next().is_some() {
        return Err(CertError::CommandMismatch);
    }
    Ok(())
}

fn check_time(timestamp: &str, zone: &str, context: &PushContext<'_>) -> Result<(), CertError> {
    let [b'+' | b'-', h1, h2, m1, m2] = zone.as_bytes() else {
        return Err(CertError::InvalidTime);
    };
    if ![h1, h2, m1, m2].into_iter().all(u8::is_ascii_digit)
        || (*h1, *h2) > (b'2', b'3')
        || *m1 > b'5'
        || timestamp.starts_with('0')
        || !timestamp.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(CertError::InvalidTime);
    }
    let signed = timestamp
        .parse::<u64>()
        .map_err(|_| CertError::InvalidTime)?;
    let now = context.now_secs;
    let issued = context.issued_at_secs;
    if issued == 0
        || now.checked_sub(issued).ok_or(CertError::InvalidTime)? >= LIFETIME_SECS
        || (signed < issued && issued.abs_diff(signed) > CLOCK_SKEW_SECS)
        || (signed > now && signed.abs_diff(now) > CLOCK_SKEW_SECS)
        || (signed <= now && now.abs_diff(signed) >= LIFETIME_SECS)
    {
        return Err(CertError::InvalidTime);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_reflog_audit::{Change, Protection};
    use crate::git_version_graph::{Commit, FileTree, Oid};
    use crate::sync_conflict_policy::Access;

    const FENCE: Fence = Fence {
        device_id: 3,
        device_epoch: 4,
        grant_epoch: 5,
    };
    const MAIN: &str = "refs/heads/main";
    const NONCE: &str = "1000-abcdef0123456789";
    const HEADER: &str = "certificate version 0.1\npusher Alice <a@example.invalid> 1000 +0000\npushee https://git.example.invalid/team/repo\nnonce 1000-abcdef0123456789\n\n";

    fn audit() -> ReflogAudit {
        let mut log = ReflogAudit::new(MAX_COMMANDS, Access::Active(5)).unwrap();
        log.observe_device(3, Access::Active(4)).unwrap();
        log
    }

    fn commit(graph: &mut VersionGraph, parents: &[Oid], message: &str) -> Oid {
        graph
            .insert(Commit {
                tree: FileTree::default().oid(),
                parents: parents.to_vec(),
                name: "Alice".into(),
                email: "a@example.invalid".into(),
                timestamp: 1,
                message: message.into(),
            })
            .unwrap()
    }

    fn protected(name: &str) -> RefPolicy<'_> {
        RefPolicy {
            name,
            protection: Protection::ProtectedBranch,
            compliance_pinned: false,
        }
    }

    fn context<'a>(graph: &'a VersionGraph, policies: &'a [RefPolicy<'a>]) -> PushContext<'a> {
        PushContext {
            actor: ActorId::new(1).unwrap(),
            pusher: "Alice <a@example.invalid>",
            repository: "https://git.example.invalid/team/repo",
            nonce: NONCE,
            issued_at_secs: 1000,
            now_secs: 1001,
            fence: FENCE,
            graph,
            policies,
        }
    }

    fn certificate(payload: &str) -> PushCertificate<'_> {
        PushCertificate {
            payload: payload.as_bytes(),
            signature: b"detached",
        }
    }

    fn verify(
        policy: &mut PushCertPolicy,
        payload: &str,
        updates: &[RefUpdate<'_>],
        ctx: &PushContext<'_>,
        log: &mut ReflogAudit,
    ) -> Result<(), CertError> {
        policy.verify(
            certificate(payload),
            updates,
            ctx,
            log,
            |bytes, signature| {
                assert_eq!(bytes, payload.as_bytes());
                assert_eq!(signature, b"detached");
                Some(ctx.actor)
            },
        )
    }

    #[test]
    fn only_a_trusted_signer_for_the_bound_actor_can_spend_a_nonce() {
        let mut graph = VersionGraph::default();
        let id = commit(&mut graph, &[], "root").to_string();
        let policies = [protected(MAIN)];
        let ctx = context(&graph, &policies);
        let updates = [RefUpdate {
            name: MAIN,
            old: None,
            new: Some(&id),
        }];
        let payload = format!("{HEADER}{ZERO_OID} {id} {MAIN}\n");
        let mut policy = PushCertPolicy::default();
        let mut log = audit();
        for (signer, error) in [
            (None, CertError::InvalidSignature),
            (Some(ActorId::new(2).unwrap()), CertError::PusherMismatch),
        ] {
            let cert = certificate(&payload);
            assert_eq!(
                policy.verify(cert, &updates, &ctx, &mut log, |_, _| signer),
                Err(error)
            );
        }
        for (changed, error) in [
            (payload.replace("Alice", "alice"), CertError::PusherMismatch),
            (payload.replace("1000 +", "1032 +"), CertError::InvalidTime),
            (payload.replace("1000 +", "700 +"), CertError::InvalidTime),
            (
                payload.replace("/repo", "/repo.git"),
                CertError::RepositoryMismatch,
            ),
            (
                payload.replace(NONCE, "1000-abcdef0123456780"),
                CertError::InvalidNonce,
            ),
            (
                payload.replace("nonce ", "nonce a\nnonce "),
                CertError::InvalidNonce,
            ),
            (payload.replace("0.1\n", "0.2\n"), CertError::Malformed),
            (
                payload.replace("\n\n", "\npush-option x\n\n"),
                CertError::Malformed,
            ),
            (payload.replace('\n', "\r\n"), CertError::Malformed),
            (payload.trim_end().into(), CertError::Malformed),
        ] {
            assert_eq!(
                verify(&mut policy, &changed, &updates, &ctx, &mut log),
                Err(error)
            );
        }
        assert_eq!(log.entries(FENCE).unwrap().count(), 0);
        assert_eq!(
            verify(&mut policy, &payload, &updates, &ctx, &mut log),
            Ok(())
        );
        for replay in [payload.clone(), payload.replace("1000 +", "1001 +")] {
            assert_eq!(
                verify(&mut policy, &replay, &updates, &ctx, &mut log),
                Err(CertError::Replay)
            );
        }
        assert_eq!(log.entries(FENCE).unwrap().count(), 1);
    }

    #[test]
    fn signed_commands_match_all_updates_and_grants_in_order() {
        let mut graph = VersionGraph::default();
        let base = commit(&mut graph, &[], "base");
        let next = commit(&mut graph, &[base], "next");
        graph.update_branch("main", None, base).unwrap();
        let [old, new] = [base, next].map(|oid| oid.to_string());
        let other = "refs/heads/topic";
        let updates = [
            RefUpdate {
                name: MAIN,
                old: Some(&old),
                new: Some(&new),
            },
            RefUpdate {
                name: other,
                old: None,
                new: Some(&new),
            },
        ];
        let policies = [protected(MAIN), protected(other)];
        let ctx = context(&graph, &policies);
        let first = format!("{old} {new} {MAIN}\n");
        let second = format!("{ZERO_OID} {new} {other}\n");
        let payload = format!("{HEADER}{first}{second}");
        let mut policy = PushCertPolicy::default();
        let mut log = audit();
        for changed in [
            payload.replace(&old, ZERO_OID),
            payload.replace(&new, &old),
            payload.replace(other, "refs/heads/Topic"),
            format!("{HEADER}{first}"),
            format!("{HEADER}{second}{first}"),
            format!("{payload}{second}"),
        ] {
            assert_eq!(
                verify(&mut policy, &changed, &updates, &ctx, &mut log),
                Err(CertError::CommandMismatch)
            );
        }
        for grants in [
            [protected(MAIN)].as_slice(),
            &[protected(MAIN), protected("refs/heads/top")],
        ] {
            let wrong = context(&graph, grants);
            assert_eq!(
                verify(&mut policy, &payload, &updates, &wrong, &mut log),
                Err(CertError::CommandMismatch)
            );
        }
        let duplicates = [
            RefUpdate {
                name: MAIN,
                old: Some(&old),
                new: Some(&new),
            },
            RefUpdate {
                name: MAIN,
                old: None,
                new: Some(&new),
            },
        ];
        let grants = [protected(MAIN), protected(MAIN)];
        assert_eq!(
            verify(
                &mut policy,
                &payload.replace(other, MAIN),
                &duplicates,
                &context(&graph, &grants),
                &mut log
            ),
            Err(CertError::DuplicateRef)
        );
        assert_eq!(log.entries(FENCE).unwrap().count(), 0);
        assert_eq!(
            verify(&mut policy, &payload, &updates, &ctx, &mut log),
            Ok(())
        );
        assert!(log
            .entries(FENCE)
            .unwrap()
            .map(|entry| entry.decision)
            .eq([Ok(Change::FastForward), Ok(Change::CreateBranch)]));
        assert_eq!(graph.branch("main"), Some(base));
        assert_eq!(graph.branch("topic"), None);
    }

    #[test]
    fn protected_rewind_denies_the_whole_batch_after_a_valid_create() {
        let mut graph = VersionGraph::default();
        let base = commit(&mut graph, &[], "base");
        let tip = commit(&mut graph, &[base], "tip");
        graph.update_branch("main", None, tip).unwrap();
        let [a, b] = [base, tip].map(|id| id.to_string());
        let topic = "refs/heads/topic";
        let grants = [protected(topic), protected(MAIN)];
        let ctx = context(&graph, &grants);
        let updates = [
            RefUpdate {
                name: topic,
                old: None,
                new: Some(&b),
            },
            RefUpdate {
                name: MAIN,
                old: Some(&b),
                new: Some(&a),
            },
        ];
        let payload = format!("{HEADER}{ZERO_OID} {b} {topic}\n{b} {a} {MAIN}\n");
        let mut log = audit();
        let mut policy = PushCertPolicy::default();
        assert_eq!(
            verify(&mut policy, &payload, &updates, &ctx, &mut log),
            Err(CertError::Ref(AuditError::NonFastForward))
        );
        assert!(log
            .entries(FENCE)
            .unwrap()
            .map(|entry| entry.decision)
            .eq([Ok(Change::CreateBranch), Err(AuditError::NonFastForward)]));
        assert_eq!(graph.branch("topic"), None);
        assert_eq!(graph.branch("main"), Some(tip));
    }

    #[test]
    fn signed_rewinds_deletes_stale_tips_and_revoked_devices_fail_closed() {
        let mut graph = VersionGraph::default();
        let base = commit(&mut graph, &[], "base");
        let tip = commit(&mut graph, &[base], "tip");
        graph.update_branch("main", None, tip).unwrap();
        let [a, b] = [base, tip].map(|id| id.to_string());
        let policies = [protected(MAIN)];
        let ctx = context(&graph, &policies);
        let mut log = audit();
        for (old, new, denied) in [
            (b.as_str(), Some(a.as_str()), AuditError::NonFastForward),
            (&b, None, AuditError::ProtectedDeletion),
            (&a, Some(&b), AuditError::StaleTip),
            (&b, Some(ZERO_OID), AuditError::InvalidOid),
            (&b, Some(&b), AuditError::NoChange),
        ] {
            let updates = [RefUpdate {
                name: MAIN,
                old: Some(old),
                new,
            }];
            let payload = format!("{HEADER}{old} {} {MAIN}\n", new.unwrap_or(ZERO_OID));
            let mut policy = PushCertPolicy::default();
            assert_eq!(
                verify(&mut policy, &payload, &updates, &ctx, &mut log),
                Err(CertError::Ref(denied))
            );
            assert_eq!(
                verify(&mut policy, &payload, &updates, &ctx, &mut log),
                Err(CertError::Replay)
            );
        }
        let policies = [RefPolicy {
            protection: Protection::UnprotectedBranch,
            ..protected(MAIN)
        }];
        let ctx = context(&graph, &policies);
        let updates = [RefUpdate {
            name: MAIN,
            old: Some(&b),
            new: Some(&a),
        }];
        let payload = format!("{HEADER}{b} {a} {MAIN}\n");
        assert_eq!(
            verify(
                &mut PushCertPolicy::default(),
                &payload,
                &updates,
                &ctx,
                &mut log
            ),
            Ok(())
        );
        log.observe_device(3, Access::Revoked(4)).unwrap();
        assert_eq!(
            verify(
                &mut PushCertPolicy::default(),
                &payload,
                &updates,
                &ctx,
                &mut log
            ),
            Err(CertError::Ref(AuditError::Revoked))
        );
    }

    #[test]
    fn bounds_server_challenge_and_signed_time_independently() {
        let graph = VersionGraph::default();
        let mut ctx = context(&graph, &[]);
        for (issued, now, signed, valid) in [
            (1000, 1000, 970, true),
            (1000, 1000, 969, false),
            (1000, 1001, 1031, true),
            (1000, 1001, 1032, false),
            (1000, 1299, 1000, true),
            (1000, 1299, 999, false),
            (1000, 1300, 1300, false),
            (1000, 999, 999, false),
            (0, 1, 1, false),
            (1, 1, u64::MAX, false),
            (u64::MAX, u64::MAX, u64::MAX, true),
            (1, u64::MAX, 1, false),
        ] {
            ctx.issued_at_secs = issued;
            ctx.now_secs = now;
            let result = check_time(&signed.to_string(), "-0530", &ctx);
            assert_eq!(result.is_ok(), valid, "{issued} {now} {signed}");
        }
        ctx.issued_at_secs = 1000;
        ctx.now_secs = 1001;
        for (time, zone) in [
            ("+1000", "+0000"),
            ("01000", "+0000"),
            ("18446744073709551616", "+0000"),
            ("1000", "0000"),
            ("1000", "+2400"),
            ("1000", "-1260"),
            ("1000", "+0x00"),
        ] {
            assert_eq!(check_time(time, zone, &ctx), Err(CertError::InvalidTime));
        }
    }

    #[test]
    fn capacity_never_displaces_a_live_nonce_or_allows_clock_rollback() {
        let mut policy = PushCertPolicy::default();
        for n in 0..MAX_NONCES {
            policy.consume(&format!("{n:016}"), 1000).unwrap();
        }
        assert_eq!(policy.consume(NONCE, 1329), Err(CertError::LimitExceeded));
        assert_eq!(
            policy.consume("0000000000000000", 1329),
            Err(CertError::Replay)
        );
        assert_eq!(policy.consume(NONCE, 1330), Ok(()));
        assert_eq!(policy.spent.len(), 1);
        assert_eq!(
            policy.consume("0000000000000000", 1000),
            Err(CertError::InvalidTime)
        );
    }

    #[test]
    fn command_and_byte_limits_apply_before_signature_work() {
        let mut graph = VersionGraph::default();
        let id = commit(&mut graph, &[], "base").to_string();
        let names: Vec<_> = (0..=MAX_COMMANDS)
            .map(|i| format!("refs/heads/topic-{i}"))
            .collect();
        let mut updates: Vec<_> = names
            .iter()
            .map(|name| RefUpdate {
                name,
                old: None,
                new: Some(&id),
            })
            .collect();
        let mut grants: Vec<_> = names.iter().map(|name| protected(name)).collect();
        let mut policy = PushCertPolicy::default();
        let mut log = audit();
        let mut reject = |cert, updates: &[RefUpdate<'_>], policies: &[RefPolicy<'_>], error| {
            assert_eq!(
                policy.verify(
                    cert,
                    updates,
                    &context(&graph, policies),
                    &mut log,
                    |_, _| unreachable!()
                ),
                Err(error)
            );
        };
        let large = vec![0; MAX_PAYLOAD_BYTES + 1];
        reject(certificate(HEADER), &[], &[], CertError::CommandMismatch);
        reject(
            certificate(HEADER),
            &updates,
            &grants,
            CertError::LimitExceeded,
        );
        grants.pop();
        updates.pop();
        reject(
            PushCertificate {
                payload: &large,
                ..certificate(HEADER)
            },
            &updates,
            &grants,
            CertError::LimitExceeded,
        );
        reject(
            PushCertificate {
                signature: &large,
                ..certificate(HEADER)
            },
            &updates,
            &grants,
            CertError::LimitExceeded,
        );
        let mut payload = HEADER.to_owned();
        for update in &updates {
            payload.push_str(&format!("{ZERO_OID} {id} {}\n", update.name));
        }
        assert_eq!(
            verify(
                &mut policy,
                &payload,
                &updates,
                &context(&graph, &grants),
                &mut log
            ),
            Ok(())
        );
        assert_eq!(log.entries(FENCE).unwrap().count(), MAX_COMMANDS);
    }
}
