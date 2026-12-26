//! Validate a complete v2 upload-pack fetch for a SHA-256 Drive repository.
//! The host binds the verified request to a live, consistent repository snapshot.
//! Recheck access before serving a pack. Negotiation grants no storage access.
#![forbid(unsafe_code)]

use crate::git_repo_engine::{Fence, GitRepoEngine};
use crate::git_smart_http::{decode_pkt_line, validate_ref_name, PktLine, MAX_ARGUMENTS};
use crate::git_version_graph::{Oid, MAX_COMMITS, MAX_DEPTH};
use setjoin_contracts::authority::{AuthorityKey, ResourceScope};
use setjoin_contracts::ids::Digest;
use std::collections::{BTreeMap, BTreeSet};

/// Apply this limit while reading the HTTP body as well as here.
pub const MAX_FETCH_BYTES: usize = 64 * 1024;
pub const MAX_PAYLOAD_BYTES: usize = 128;
pub const MAX_WANTS: usize = 128;
pub const MAX_HAVES: usize = 512;
pub const MAX_SHALLOWS: usize = 128;
pub const MAX_DEEPEN: usize = MAX_DEPTH;
// Charge every parent link, including merges into already visited history.
const MAX_PARENT_LINKS: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchError {
    InvalidRequest,
    LimitExceeded,
    /// Includes unknown, hidden, staged and otherwise inaccessible objects.
    Denied,
}

/// The Drive space in the authority key identifies the repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FetchScope {
    pub tenant_id: i64,
    pub authority: AuthorityKey,
    pub fence: Fence,
}

/// Server-side observations for this actor only. Never derive these from POST data.
pub struct FetchSnapshot<'a> {
    pub current: FetchScope,
    pub can_read: bool,
    pub repo: &'a GitRepoEngine,
    /// Fully qualified, ACL-filtered heads and their advertised tips.
    pub advertised_heads: &'a BTreeMap<String, Oid>,
    /// Explicit object denials override even ancestry through a visible ref.
    pub hidden_commits: &'a BTreeSet<Oid>,
    /// True only if the host advertised the v2 fetch feature `shallow`.
    pub shallow_advertised: bool,
}

/// Only wants are pack roots. Haves and shallow boundaries cannot add roots.
/// Pack construction must honor the requested depth and independently authorize
/// all emitted objects, including any tags and delta bases.
#[derive(Debug, PartialEq, Eq, Default)]
pub struct FetchPlan {
    pub wants: Vec<Oid>,
    pub haves: Vec<Oid>,
    pub shallow: Vec<Oid>,
    /// Absolute depth from the wanted tips. Relative deepening is unsupported.
    pub deepen: Option<usize>,
    pub thin_pack: bool,
    pub no_progress: bool,
    pub include_tag: bool,
    pub ofs_delta: bool,
    pub done: bool,
}

/// Require exact tenant, actor, Drive space, generation and device/grant fences.
/// Only a currently advertised tip is a valid want. A have or shallow boundary
/// may also name a commit reachable from the advertised tips.
pub fn validate_fetch(
    request: FetchScope,
    snapshot: &FetchSnapshot<'_>,
    body: &[u8],
) -> Result<FetchPlan, FetchError> {
    if !snapshot.can_read
        || request.tenant_id <= 0
        || !matches!(request.authority.scope, ResourceScope::Drive(_))
        || request != snapshot.current
        || snapshot.advertised_heads.is_empty()
    {
        return Err(FetchError::Denied);
    }
    if body.len() > MAX_FETCH_BYTES
        || snapshot.advertised_heads.len() > MAX_ARGUMENTS
        || snapshot.hidden_commits.len() > MAX_COMMITS
    {
        return Err(FetchError::LimitExceeded);
    }
    let mut tips = BTreeSet::new();
    for (name, &tip) in snapshot.advertised_heads {
        validate_ref_name(name).map_err(|_| FetchError::Denied)?;
        let branch = name.strip_prefix("refs/heads/").ok_or(FetchError::Denied)?;
        // head checks the engine's live grant and device observations too.
        if snapshot.repo.head(request.fence, branch) != Ok(Some(tip)) {
            return Err(FetchError::Denied);
        }
        tips.insert(tip);
    }

    let plan = parse_fetch(body, snapshot.shallow_advertised)?;
    if plan.wants.iter().any(|oid| !tips.contains(oid)) {
        return Err(FetchError::Denied);
    }
    let claims = || plan.haves.iter().chain(&plan.shallow);
    if !snapshot.hidden_commits.is_empty() || claims().any(|id| !tips.contains(id)) {
        let reachable = visible_history(snapshot, tips)?;
        if claims().any(|id| !reachable.contains(id)) {
            return Err(FetchError::Denied);
        }
    }
    Ok(plan)
}

// Never probe the object store with a client-supplied OID. Walk the server's
// roots once, independent of client depth and shallow claims. Each of the
// engine's at most MAX_COMMITS commits enters the work list at most once.
fn visible_history(
    snapshot: &FetchSnapshot<'_>,
    mut reachable: BTreeSet<Oid>,
) -> Result<BTreeSet<Oid>, FetchError> {
    let mut pending: Vec<_> = reachable.iter().copied().collect();
    let mut links = MAX_PARENT_LINKS;
    while let Some(id) = pending.pop() {
        if snapshot.hidden_commits.contains(&id) {
            // The advertised history itself would disclose a denied commit.
            return Err(FetchError::Denied);
        }
        let commit = snapshot
            .repo
            .commit(snapshot.current.fence, id)
            .map_err(|_| FetchError::Denied)?;
        links = links
            .checked_sub(commit.parents.len())
            .ok_or(FetchError::LimitExceeded)?;
        for &parent in &commit.parents {
            if reachable.insert(parent) {
                pending.push(parent);
            }
        }
    }
    Ok(reachable)
}

fn packet<'a>(input: &mut &'a [u8]) -> Result<PktLine<'a>, FetchError> {
    let line = decode_pkt_line(input).map_err(|_| FetchError::InvalidRequest)?;
    if matches!(line, PktLine::Data(data) if data.len() > MAX_PAYLOAD_BYTES) {
        return Err(FetchError::LimitExceeded);
    }
    Ok(line)
}

fn text(data: &[u8]) -> Result<&str, FetchError> {
    let line = std::str::from_utf8(data).map_err(|_| FetchError::InvalidRequest)?;
    Ok(line.strip_suffix('\n').unwrap_or(line))
}

fn parse_fetch(mut input: &[u8], shallow_advertised: bool) -> Result<FetchPlan, FetchError> {
    for expected in ["command=fetch", "object-format=sha256"] {
        let PktLine::Data(data) = packet(&mut input)? else {
            return Err(FetchError::InvalidRequest);
        };
        if text(data)? != expected {
            return Err(FetchError::InvalidRequest);
        }
    }
    if packet(&mut input)? != PktLine::Delim {
        return Err(FetchError::InvalidRequest);
    }

    let mut plan = FetchPlan::default();
    let mut remaining = MAX_ARGUMENTS;
    loop {
        let data = match packet(&mut input)? {
            PktLine::Flush if input.is_empty() && !plan.wants.is_empty() => break,
            PktLine::Data(data) if !plan.done => data,
            _ => return Err(FetchError::InvalidRequest),
        };
        remaining = remaining.checked_sub(1).ok_or(FetchError::LimitExceeded)?;
        match text(data)? {
            "done" => plan.done = true,
            "thin-pack" => plan.thin_pack = true,
            "no-progress" => plan.no_progress = true,
            "include-tag" => plan.include_tag = true,
            "ofs-delta" => plan.ofs_delta = true,
            line => {
                let (verb, value) = line.split_once(' ').ok_or(FetchError::InvalidRequest)?;
                match verb {
                    "want" => push_oid(&mut plan.wants, value, MAX_WANTS)?,
                    "have" => push_oid(&mut plan.haves, value, MAX_HAVES)?,
                    "shallow" if shallow_advertised => {
                        push_oid(&mut plan.shallow, value, MAX_SHALLOWS)?
                    }
                    "deepen" if shallow_advertised && plan.deepen.is_none() => {
                        plan.deepen = Some(parse_depth(value)?);
                    }
                    _ => return Err(FetchError::InvalidRequest),
                }
            }
        }
    }
    // All packets have been charged. Keep the first occurrence per claim type.
    for ids in [&mut plan.wants, &mut plan.haves, &mut plan.shallow] {
        let mut seen = BTreeSet::new();
        ids.retain(|&oid| seen.insert(oid));
    }
    Ok(plan)
}

fn parse_depth(value: &str) -> Result<usize, FetchError> {
    if value.is_empty() || value.starts_with('0') || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(FetchError::InvalidRequest);
    }
    let depth = value
        .parse::<usize>()
        .map_err(|_| FetchError::LimitExceeded)?;
    if depth > MAX_DEEPEN {
        return Err(FetchError::LimitExceeded);
    }
    Ok(depth)
}

fn push_oid(ids: &mut Vec<Oid>, value: &str, limit: usize) -> Result<(), FetchError> {
    // Charge repeated claims before any deduplication.
    if ids.len() >= limit {
        return Err(FetchError::LimitExceeded);
    }
    let Digest(bytes) = Digest::from_hex(value).map_err(|_| FetchError::InvalidRequest)?;
    if bytes == [0; 32] {
        return Err(FetchError::InvalidRequest);
    }
    ids.push(Oid(bytes));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_smart_http::encode_pkt_line;
    use crate::git_version_graph::{Commit, FileTree, MAX_PARENTS};
    use crate::sync_conflict_policy::Access;
    use setjoin_contracts::ids::{ActorId, Generation, SpaceId};

    const FENCE: Fence = Fence {
        device_id: 3,
        device_epoch: 2,
        grant_epoch: 7,
    };
    const HEADER: &[u8] = b"0012command=fetch\n0019object-format=sha256\n0001";

    fn scope() -> FetchScope {
        FetchScope {
            tenant_id: 9,
            authority: AuthorityKey {
                actor: ActorId::new(12).unwrap(),
                scope: ResourceScope::Drive(SpaceId::new(10).unwrap()),
                generation: Generation(4),
            },
            fence: FENCE,
        }
    }

    fn packet_data(out: &mut Vec<u8>, line: &str) {
        encode_pkt_line(out, PktLine::Data(line.as_bytes())).unwrap();
    }

    fn body(args: &[&str]) -> Vec<u8> {
        let mut out = HEADER.to_vec();
        for arg in args {
            packet_data(&mut out, arg);
        }
        out.extend_from_slice(b"0000");
        out
    }

    fn stage(repo: &mut GitRepoEngine, parents: &[Oid], message: &str) -> Oid {
        let commit = Commit {
            tree: FileTree::default().oid(),
            parents: parents.to_vec(),
            name: "Drive".into(),
            email: "drive@example.invalid".into(),
            timestamp: 0,
            message: message.into(),
        };
        repo.stage_commit(FENCE, commit, &[]).unwrap()
    }

    fn publish(repo: &mut GitRepoEngine, branch: &str, tip: Oid) {
        let mut push = Vec::new();
        let line = format!(
            "{} {tip} refs/heads/{branch}\0object-format=sha256\n",
            Oid([0; 32])
        );
        packet_data(&mut push, &line);
        push.extend_from_slice(b"0000");
        repo.receive_pack(FENCE, &push, &[], &BTreeMap::new())
            .unwrap();
    }

    struct Fixture {
        repo: GitRepoEngine,
        heads: BTreeMap<String, Oid>,
        hidden: BTreeSet<Oid>,
        root: Oid,
        tip: Oid,
    }

    impl Fixture {
        fn new() -> Self {
            let mut repo = GitRepoEngine::new(Access::Active(FENCE.grant_epoch));
            repo.observe_device(FENCE.device_id, Access::Active(FENCE.device_epoch))
                .unwrap();
            let root = stage(&mut repo, &[], "root");
            let tip = stage(&mut repo, &[root], "main");
            publish(&mut repo, "main", tip);
            Self {
                repo,
                heads: BTreeMap::from([("refs/heads/main".into(), tip)]),
                hidden: BTreeSet::new(),
                root,
                tip,
            }
        }

        fn snapshot(&self) -> FetchSnapshot<'_> {
            FetchSnapshot {
                current: scope(),
                can_read: true,
                repo: &self.repo,
                advertised_heads: &self.heads,
                hidden_commits: &self.hidden,
                shallow_advertised: true,
            }
        }

        fn fetch(&self, args: &[&str]) -> Result<FetchPlan, FetchError> {
            validate_fetch(scope(), &self.snapshot(), &body(args))
        }
    }

    #[test]
    fn accepts_advertised_merge_and_reachable_claims_across_both_parents() {
        let mut f = Fixture::new();
        let second = stage(&mut f.repo, &[f.root], "second");
        let merge = stage(&mut f.repo, &[f.tip, second], "merge");
        publish(&mut f.repo, "merged", merge);
        f.heads.insert("refs/heads/merged".into(), merge);
        let result = f.fetch(&[
            "thin-pack",
            "no-progress",
            "ofs-delta",
            "include-tag",
            &format!("shallow {}\n", f.root),
            "deepen 2",
            &format!("want {merge}\n"),
            &format!("have {second}"),
            &format!("have {}", f.tip),
            "done\n",
        ]);
        assert_eq!(
            result,
            Ok(FetchPlan {
                wants: vec![merge],
                haves: vec![second, f.tip],
                shallow: vec![f.root],
                deepen: Some(2),
                thin_pack: true,
                no_progress: true,
                include_tag: true,
                ofs_delta: true,
                done: true,
            })
        );
        let round = f
            .fetch(&[&format!("want {merge}"), &format!("have {}", f.root)])
            .unwrap();
        assert!(!round.done);
        assert_eq!(round.deepen, None);
    }

    #[test]
    fn denies_unadvertised_wants_and_never_distinguishes_private_objects() {
        let mut f = Fixture::new();
        let private = stage(&mut f.repo, &[f.root], "private");
        publish(&mut f.repo, "private", private);
        let staged = stage(&mut f.repo, &[f.tip], "staged");
        let want = format!("want {}", f.tip);
        assert_eq!(
            f.fetch(&[&format!("want {}", f.root)]),
            Err(FetchError::Denied)
        );
        for oid in [private, staged, FileTree::default().oid(), Oid([99; 32])] {
            for verb in ["want", "have", "shallow"] {
                assert_eq!(
                    f.fetch(&[&want, &format!("{verb} {oid}")]),
                    Err(FetchError::Denied)
                );
            }
        }
        f.hidden.insert(f.root);
        assert_eq!(
            f.fetch(&[&want, "deepen 1", &format!("shallow {}", f.tip)]),
            Err(FetchError::Denied)
        );
        f.hidden.clear();
        f.hidden.insert(f.tip);
        assert_eq!(f.fetch(&[&want]), Err(FetchError::Denied));
    }

    #[test]
    fn requires_live_scope_and_engine_observations() {
        let mut f = Fixture::new();
        let body = body(&[&format!("want {}", f.tip)]);
        let mut snapshot = f.snapshot();
        let mut request = scope();
        request.tenant_id += 1;
        assert_eq!(
            validate_fetch(request, &snapshot, &body),
            Err(FetchError::Denied)
        );
        request.tenant_id = 0;
        snapshot.current = request;
        assert_eq!(
            validate_fetch(request, &snapshot, &body),
            Err(FetchError::Denied)
        );
        let key = scope().authority;
        for authority in [
            AuthorityKey {
                actor: ActorId::new(13).unwrap(),
                ..key
            },
            AuthorityKey {
                scope: ResourceScope::Drive(SpaceId::new(11).unwrap()),
                ..key
            },
            AuthorityKey {
                generation: Generation(3),
                ..key
            },
        ] {
            snapshot.current = FetchScope {
                authority,
                ..scope()
            };
            assert_eq!(
                validate_fetch(scope(), &snapshot, &body),
                Err(FetchError::Denied)
            );
        }
        snapshot.current.authority.scope = ResourceScope::User(key.actor);
        assert_eq!(
            validate_fetch(snapshot.current, &snapshot, &body),
            Err(FetchError::Denied)
        );
        snapshot.current = scope();
        snapshot.can_read = false;
        assert_eq!(
            validate_fetch(scope(), &snapshot, b""),
            Err(FetchError::Denied)
        );
        f.repo
            .observe_device(FENCE.device_id, Access::Revoked(3))
            .unwrap();
        assert_eq!(
            validate_fetch(scope(), &f.snapshot(), &body),
            Err(FetchError::Denied)
        );
        let mut f = Fixture::new();
        f.repo.observe_grant(Access::Active(8)).unwrap();
        assert_eq!(
            validate_fetch(scope(), &f.snapshot(), &body),
            Err(FetchError::Denied)
        );
    }

    #[test]
    fn stale_or_unpublished_advertisement_is_not_a_root() {
        let mut f = Fixture::new();
        let want = format!("want {}", f.root);
        for name in [
            "refs/heads/main",
            "refs/heads/missing",
            "refs/tags/main",
            "refs/heads/../main",
        ] {
            f.heads = BTreeMap::from([(name.into(), f.root)]);
            assert_eq!(f.fetch(&[&want]), Err(FetchError::Denied));
        }
        f.heads.clear();
        assert_eq!(f.fetch(&[&want]), Err(FetchError::Denied));
    }

    #[test]
    fn repeated_claims_keep_first_seen_order_per_kind() {
        let first = Oid([2; 32]);
        let second = Oid([1; 32]);
        let mut request = HEADER.to_vec();
        for verb in ["want", "have", "shallow"] {
            for id in [first, second, first] {
                packet_data(&mut request, &format!("{verb} {id}"));
            }
        }
        request.extend_from_slice(b"0000");
        let plan = parse_fetch(&request, true).unwrap();
        assert_eq!(plan.wants, [first, second]);
        assert_eq!(plan.haves, [first, second]);
        assert_eq!(plan.shallow, [first, second]);
    }

    #[test]
    fn budgets_charge_repeated_packets_including_flags() {
        let f = Fixture::new();
        let want = format!("want {}", f.tip);
        for (verb, limit) in [
            ("want", MAX_WANTS),
            ("have", MAX_HAVES),
            ("shallow", MAX_SHALLOWS),
        ] {
            let line = format!("{verb} {}", f.tip);
            let mut args = vec![line.as_str(); limit];
            if verb != "want" {
                args.insert(0, &want);
            }
            assert!(f.fetch(&args).is_ok());
            args.push(&line);
            assert_eq!(f.fetch(&args), Err(FetchError::LimitExceeded));
        }
        let mut args = vec![want.as_str()];
        args.resize(MAX_ARGUMENTS, "thin-pack");
        assert!(f.fetch(&args).is_ok());
        args.push("thin-pack");
        assert_eq!(f.fetch(&args), Err(FetchError::LimitExceeded));
    }

    #[test]
    fn parent_link_budget_charges_merges_into_shared_history() {
        let mut f = Fixture::new();
        let mut parents = vec![f.root];
        for i in 1..MAX_PARENTS {
            parents.push(stage(&mut f.repo, &[], &format!("base {i}")));
        }
        for _ in 0..MAX_PARENT_LINKS / MAX_PARENTS {
            parents[0] = stage(&mut f.repo, &parents, "merge");
        }
        let tip = parents[0];
        publish(&mut f.repo, "at-limit", tip);
        f.heads = BTreeMap::from([("refs/heads/at-limit".into(), tip)]);
        let have = format!("have {}", f.root);
        assert!(f.fetch(&[&format!("want {tip}"), &have]).is_ok());

        let extra = stage(&mut f.repo, &[tip], "one more");
        publish(&mut f.repo, "over-limit", extra);
        f.heads = BTreeMap::from([("refs/heads/over-limit".into(), extra)]);
        assert_eq!(
            f.fetch(&[&format!("want {extra}"), &have]),
            Err(FetchError::LimitExceeded)
        );
    }

    #[test]
    fn shallow_requires_advertisement_and_one_bounded_positive_depth() {
        let f = Fixture::new();
        let want = format!("want {}", f.tip);
        let mut snapshot = f.snapshot();
        snapshot.shallow_advertised = false;
        for line in ["deepen 1", &format!("shallow {}", f.root)] {
            assert_eq!(
                validate_fetch(scope(), &snapshot, &body(&[&want, line])),
                Err(FetchError::InvalidRequest)
            );
        }
        assert_eq!(
            f.fetch(&[&want, &format!("deepen {MAX_DEEPEN}")])
                .unwrap()
                .deepen,
            Some(MAX_DEEPEN)
        );
        for depth in [format!("{}", MAX_DEEPEN + 1), "9".repeat(80)] {
            assert_eq!(
                f.fetch(&[&want, &format!("deepen {depth}")]),
                Err(FetchError::LimitExceeded)
            );
        }
        for arg in [
            "deepen 0",
            "deepen -1",
            "deepen +1",
            "deepen 01",
            "deepen  1",
            "deepen 1 ",
            "deepen-relative",
            "deepen-since 5",
            "deepen-not main",
        ] {
            assert_eq!(f.fetch(&[&want, arg]), Err(FetchError::InvalidRequest));
        }
        assert_eq!(
            f.fetch(&[&want, "deepen 1", "deepen 1"]),
            Err(FetchError::InvalidRequest)
        );
    }

    #[test]
    fn rejects_ambiguous_oids_and_arguments() {
        let f = Fixture::new();
        let want = format!("want {}", f.tip);
        for id in [
            "0".repeat(64),
            "a".repeat(40),
            "A".repeat(64),
            "g".repeat(64),
            format!("{}\0", f.tip),
            format!("{}\r\n", f.tip),
            format!("{}\n\n", f.tip),
        ] {
            for verb in ["want", "have", "shallow"] {
                assert_eq!(
                    f.fetch(&[&want, &format!("{verb} {id}")]),
                    Err(FetchError::InvalidRequest)
                );
            }
        }
        for args in [
            vec![],
            vec!["done"],
            vec![&want, "done", "done"],
            vec![&want, "done", "thin-pack"],
            vec![&want, "want-ref refs/heads/main"],
            vec![&want, "filter blob:none"],
        ] {
            assert_eq!(f.fetch(&args), Err(FetchError::InvalidRequest));
        }
    }

    #[test]
    fn exact_framing_and_byte_budgets() {
        let f = Fixture::new();
        let want = format!("want {}", f.tip);
        let valid = body(&[&want]);
        let check = |input: &[u8]| validate_fetch(scope(), &f.snapshot(), input);
        assert!(check(&valid).is_ok());
        for end in 0..valid.len() {
            assert_eq!(check(&valid[..end]), Err(FetchError::InvalidRequest));
        }
        for suffix in [b"0000".as_slice(), b"0002", b"x"] {
            assert_eq!(
                check(&[valid.as_slice(), suffix].concat()),
                Err(FetchError::InvalidRequest)
            );
        }
        for invalid in [
            b"0001".as_slice(),
            b"0002",
            b"0003",
            b"0004",
            b"fff1",
            b"+005a",
            b"0005\xff",
        ] {
            assert_eq!(
                check(&[HEADER, invalid, b"0000"].concat()),
                Err(FetchError::InvalidRequest)
            );
        }
        for header in [
            b"0012command=fetch\n0001".as_slice(),
            b"0012command=fetch\n0017object-format=sha1\n0001",
            b"0014command=ls-refs\n0019object-format=sha256\n0001",
        ] {
            assert_eq!(
                check(&[header, &valid[HEADER.len()..]].concat()),
                Err(FetchError::InvalidRequest)
            );
        }
        assert_eq!(
            f.fetch(&[&want, &"x".repeat(MAX_PAYLOAD_BYTES + 1)]),
            Err(FetchError::LimitExceeded)
        );
        assert_eq!(
            check(&vec![0; MAX_FETCH_BYTES + 1]),
            Err(FetchError::LimitExceeded)
        );
    }
}
