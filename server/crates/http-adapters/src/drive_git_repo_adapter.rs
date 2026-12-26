//! Unmounted Git repository spaces. The host binds one request-scoped repository
//! and verified actor. Only the host can authorize transfers or commit updates.
//! Upload-pack speaks v2. Receive-pack uses the separate command-list protocol.
//! GET /git/<repository>/gc/refs exports a snapshot plan, never a deletion grant.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use bytes::Bytes;
use hyper::body::Body;
use hyper::header::{
    HeaderValue, ALLOW, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE, WWW_AUTHENTICATE,
};
use hyper::{Method, Request, Response, StatusCode};
use serde::Serialize;
use setjoin_contracts::authority::{AuthorityKey, ResourceScope};
use setjoin_drive::{
    git_blob_gc_plan as gc, git_merge_trees as merge, git_pack_index as pack,
    git_smart_http::{self as wire, ObjectFormat, PktLine},
    git_version_graph::{Oid, VersionGraph},
    lfs_pointer as lfs,
};
use setjoin_http_wire::input::read_body;

use crate::drive_git_handler::{
    DriveGitHandler, GitRef, RepositoryAccess, LFS_MEDIA_TYPE, MAX_BODY_BYTES,
};

pub const MAX_OBJECTS: usize = 4096;
const MAX_LINKS: usize = 65_536;
const UPLOAD: &str = "application/x-git-upload-pack-request";
const RECEIVE: &str = "application/x-git-receive-pack-request";
const INVALID: StatusCode = StatusCode::BAD_REQUEST;
const LIMIT: StatusCode = StatusCode::PAYLOAD_TOO_LARGE;
const FAILED: StatusCode = StatusCode::INTERNAL_SERVER_ERROR;
type Reply = Response<Vec<u8>>;

#[derive(Default)]
pub struct DriveGitRepoAdapter {
    pub enabled: bool,
    pub authenticated: Option<AuthorityKey>,
}

pub struct Grant {
    pub access: RepositoryAccess,
    pub can_export_gc: bool,
}

pub struct IndexedPack<'a> {
    pub bytes: &'a [u8],
    pub index: &'a [u8],
}

pub struct GcSnapshot<'a> {
    pub objects: &'a BTreeMap<pack::ObjectId, gc::GitObject>,
    pub blobs: &'a BTreeMap<gc::BlobDigest, gc::StoredBlob>,
    /// All other roots, including hidden refs, tags and pending uploads.
    /// The adapter always adds the repository's advertised heads.
    pub roots: &'a gc::GcRoots,
    pub now_secs: u64,
    pub grace_window_secs: u64,
}

pub struct MergeSnapshot<'a> {
    pub graph: &'a VersionGraph,
    /// Resolved snapshots keyed by Git tree ID.
    pub trees: &'a BTreeMap<Oid, Vec<merge::TreeEntry>>,
}

/// All data must belong to the same exact mount and consistent snapshot.
/// Bound generated packs, indexes and batch replies to MAX_BODY_BYTES at source.
/// Only return public errors. Unsupported operations fail closed.
pub trait Repository {
    /// Raw, case-sensitive mount, for example "/git/team/App.git".
    fn mount(&self) -> &str;
    fn format(&self) -> ObjectFormat;
    /// Re-read the live read grant each time. Revocation or lookup failure
    /// returns None, even if the authority generation has not changed.
    fn live_grant(&self) -> Option<Grant>;
    /// Fully qualified branch names.
    fn heads(&self) -> &BTreeMap<String, pack::ObjectId>;

    /// Supply only authorized, reachable objects for these advertised wants.
    fn fetch(&self, _args: &wire::Fetch<'_>) -> Option<IndexedPack<'_>> {
        None
    }

    /// Build the index from the incoming pack under bounded decompression.
    /// Git does not transmit an index. Staging must have no visible effects.
    fn index_pack(&self, _bytes: &[u8]) -> Option<Vec<u8>> {
        None
    }

    /// Recheck the grant, generation, all expected old tips, resolved object
    /// IDs, connectivity and branch policy in the owning write transaction.
    /// Envelope verification alone does not authenticate compressed content.
    /// Return Ok only after the whole push commits.
    fn commit_push(
        &self,
        _key: AuthorityKey,
        _push: &wire::Push<'_>,
        _verified: &BTreeMap<pack::ObjectId, pack::VerifiedObject>,
    ) -> Result<(), StatusCode> {
        Err(StatusCode::SERVICE_UNAVAILABLE)
    }

    /// Authorize each object independently before issuing any action.
    fn lfs_batch(&self, _key: AuthorityKey, _batch: &lfs::BatchRequest) -> Option<Vec<u8>> {
        None
    }

    fn gc_snapshot(&self) -> Option<GcSnapshot<'_>> {
        None
    }

    fn merge_snapshot(&self) -> Option<MergeSnapshot<'_>> {
        None
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Endpoint {
    Info,
    Upload,
    Receive,
    Lfs,
    Gc,
}

fn valid_mount(mount: &str) -> bool {
    mount.len() <= 1024
        && mount.strip_prefix("/git/").is_some_and(|name| {
            name.split('/').all(|part| {
                !matches!(part, "" | "." | "..")
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b))
            })
        })
}

fn endpoint(path: &str, mount: &str) -> Option<Endpoint> {
    if !valid_mount(mount) {
        return None;
    }
    match path.strip_prefix(mount)? {
        "/info/refs" => Some(Endpoint::Info),
        "/git-upload-pack" => Some(Endpoint::Upload),
        "/git-receive-pack" => Some(Endpoint::Receive),
        "/info/lfs/objects/batch" => Some(Endpoint::Lfs),
        // As in the protocol router, the longer suffix always wins.
        "/objects/batch" if !mount.ends_with("/info/lfs") => Some(Endpoint::Lfs),
        "/gc/refs" => Some(Endpoint::Gc),
        _ => None,
    }
}

fn media_matches<B>(request: &Request<B>, expected: &str) -> bool {
    let mut values = request.headers().get_all(CONTENT_TYPE).iter();
    let Some(value) = values.next().and_then(|v| v.to_str().ok()) else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    match value.split_once(';') {
        None => value.trim().eq_ignore_ascii_case(expected),
        Some((media, param)) => {
            expected == LFS_MEDIA_TYPE
                && media.trim().eq_ignore_ascii_case(expected)
                && (param.trim().eq_ignore_ascii_case("charset=utf-8")
                    || param.trim().eq_ignore_ascii_case("charset=\"utf-8\""))
        }
    }
}

fn response(media: &'static str, bytes: Vec<u8>) -> Reply {
    let mut reply = Response::new(bytes);
    reply
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    reply
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(media));
    reply
}

fn refusal(status: StatusCode, allow: &'static str) -> Reply {
    let mut reply = response("text/plain", Vec::new());
    *reply.status_mut() = if status.is_client_error() || status.is_server_error() {
        status
    } else {
        FAILED
    };
    match status {
        StatusCode::UNAUTHORIZED => {
            reply
                .headers_mut()
                .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        StatusCode::METHOD_NOT_ALLOWED => {
            reply
                .headers_mut()
                .insert(ALLOW, HeaderValue::from_static(allow));
        }
        _ => {}
    }
    reply
}

#[derive(Clone, Copy)]
enum Permission {
    Read,
    Write,
    Export,
}

impl DriveGitRepoAdapter {
    fn check(
        &self,
        repo: &impl Repository,
        permission: Permission,
    ) -> Result<RepositoryAccess, StatusCode> {
        let key = self.authenticated.ok_or(StatusCode::UNAUTHORIZED)?;
        let grant = repo.live_grant().ok_or(StatusCode::FORBIDDEN)?;
        if !matches!(key.scope, ResourceScope::Drive(_))
            || key.check_current(grant.access.current).is_err()
            || matches!(permission, Permission::Write) && !grant.access.can_write
            || matches!(permission, Permission::Export) && !grant.can_export_gc
        {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok(grant.access)
    }

    /// Match and admit before polling any body. Recheck after the read and
    /// at publication so an intervening revocation withholds the response.
    pub async fn handle(
        &self,
        mut request: Request<impl Body<Data = Bytes> + Unpin>,
        repo: &impl Repository,
    ) -> Reply {
        if !self.enabled {
            return refusal(StatusCode::NOT_FOUND, "GET");
        }
        if self.authenticated.is_none() {
            return refusal(StatusCode::UNAUTHORIZED, "GET");
        }
        let Some(route) = endpoint(request.uri().path(), repo.mount()) else {
            return refusal(StatusCode::NOT_FOUND, "GET");
        };
        let discovery_push =
            route == Endpoint::Info && request.uri().query() == Some("service=git-receive-pack");
        let mut permission = match route {
            Endpoint::Gc => Permission::Export,
            Endpoint::Receive => Permission::Write,
            _ if discovery_push => Permission::Write,
            _ => Permission::Read,
        };
        let get = matches!(route, Endpoint::Info | Endpoint::Gc);
        let (method, allow) = if get {
            (Method::GET, "GET")
        } else {
            (Method::POST, "POST")
        };
        let result = async {
            let grant = self.check(repo, permission)?;
            if request.method() != method {
                return Err(StatusCode::METHOD_NOT_ALLOWED);
            }
            if route != Endpoint::Info && request.uri().query().is_some() {
                return Err(INVALID);
            }
            if request.headers().contains_key(CONTENT_ENCODING) {
                return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
            }
            if get && !request.body().is_end_stream() {
                return Err(INVALID);
            }
            if matches!(route, Endpoint::Info | Endpoint::Upload) && !discovery_push {
                let mut versions = request.headers().get_all("git-protocol").iter();
                if versions.next().is_some_and(|v| v != "version=2") || versions.next().is_some() {
                    return Err(INVALID);
                }
            }
            let media = match route {
                Endpoint::Info => return discovery(&request.map(|_| b"".as_slice()), repo, grant),
                Endpoint::Gc => return export_gc(repo),
                Endpoint::Upload => UPLOAD,
                Endpoint::Receive => RECEIVE,
                Endpoint::Lfs => LFS_MEDIA_TYPE,
            };
            if !media_matches(&request, media) {
                return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
            }
            let bytes = read_body(&mut request, MAX_BODY_BYTES)
                .await
                .map_err(|code| if code == 413 { LIMIT } else { INVALID })?;
            self.check(repo, permission)?;
            match route {
                Endpoint::Upload => upload(repo, &bytes),
                Endpoint::Receive => self.receive(repo, &bytes),
                Endpoint::Lfs => {
                    let batch = lfs::validate_batch_request(&bytes).map_err(|err| match err {
                        lfs::LfsError::LimitExceeded => LIMIT,
                        _ => INVALID,
                    })?;
                    if batch.operation() == lfs::Operation::Upload {
                        permission = Permission::Write;
                    }
                    let key = self.check(repo, permission)?.current;
                    let data = repo
                        .lfs_batch(key, &batch)
                        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
                    lfs::validate_batch_response(&data, &batch).map_err(|_| FAILED)?;
                    Ok(response(LFS_MEDIA_TYPE, data))
                }
                _ => Err(INVALID),
            }
        }
        .await;
        result
            .and_then(|reply| {
                self.check(repo, permission)?;
                Ok(reply)
            })
            .unwrap_or_else(|status| refusal(status, allow))
    }

    fn receive(&self, repo: &impl Repository, bytes: &[u8]) -> Result<Reply, StatusCode> {
        let push = wire::parse_push(bytes, repo.format()).map_err(wire_error)?;
        let heads = checked_heads(repo)?;
        let mut proposed: BTreeSet<_> = heads.keys().copied().collect();
        for update in &push.updates {
            if !valid_head(update.name) {
                return Err(INVALID);
            }
            let current = heads.get(update.name).map(String::as_str);
            if current != update.old {
                return Err(StatusCode::CONFLICT);
            }
            if update.new.is_some() {
                proposed.insert(update.name);
            } else {
                proposed.remove(update.name);
            }
        }
        check_namespace(&proposed)?;
        let verified = if push.pack.is_empty() {
            BTreeMap::new()
        } else {
            check_count(push.pack)?;
            let index = repo
                .index_pack(push.pack)
                .ok_or(StatusCode::UNPROCESSABLE_ENTITY)?;
            verify(
                IndexedPack {
                    bytes: push.pack,
                    index: &index,
                },
                repo.format(),
            )?
        };
        let mut tips = commit_ids(&verified);
        tips.extend(heads.into_values());
        if push
            .updates
            .iter()
            .any(|u| u.new.is_some_and(|oid| !tips.contains(oid)))
        {
            return Err(StatusCode::UNPROCESSABLE_ENTITY);
        }
        let key = self.check(repo, Permission::Write)?.current;
        repo.commit_push(key, &push, &verified)?;
        // parse_push accepts no report-status capability.
        Ok(response(
            "application/x-git-receive-pack-result",
            Vec::new(),
        ))
    }

    /// Preview a merge of two advertised SHA-256 heads. Never move refs or
    /// silently choose one of multiple best common ancestors.
    pub fn plan_merge(
        &self,
        repo: &impl Repository,
        mount: &str,
        ours: &str,
        theirs: &str,
    ) -> Result<merge::MergePlan, StatusCode> {
        if !self.enabled {
            return Err(StatusCode::NOT_FOUND);
        }
        if self.authenticated.is_none() {
            return Err(StatusCode::UNAUTHORIZED);
        }
        if !valid_mount(mount) || mount != repo.mount() {
            return Err(StatusCode::NOT_FOUND);
        }
        self.check(repo, Permission::Write)?;
        if wire::validate_ref_name(ours).is_err() || wire::validate_ref_name(theirs).is_err() {
            return Err(INVALID);
        }
        checked_heads(repo)?;
        let snapshot = repo
            .merge_snapshot()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let tip = |name: &str| match repo.heads().get(name) {
            Some(pack::ObjectId::Sha256(oid)) => Ok(*oid),
            _ => Err(StatusCode::UNPROCESSABLE_ENTITY),
        };
        let (ours, theirs) = (tip(ours)?, tip(theirs)?);
        let bases = snapshot
            .graph
            .merge_bases(ours, theirs)
            .map_err(|_| FAILED)?;
        let [base] = bases.as_slice() else {
            return Err(StatusCode::CONFLICT);
        };
        let tree = |oid| {
            let id = snapshot.graph.commit(oid).map_err(|_| FAILED)?.tree;
            let entries = snapshot.trees.get(&id).ok_or(FAILED)?;
            if entries.len() > MAX_OBJECTS {
                return Err(LIMIT);
            }
            Ok(entries.as_slice())
        };
        let plan =
            merge::merge_trees(tree(*base)?, tree(ours)?, tree(theirs)?).map_err(|_| FAILED)?;
        self.check(repo, Permission::Write)?;
        Ok(plan)
    }
}

fn hex_id(id: &pack::ObjectId) -> String {
    match id {
        pack::ObjectId::Sha256(oid) => oid.to_string(),
        pack::ObjectId::Sha1(bytes) => {
            use std::fmt::Write;
            let mut out = String::with_capacity(40);
            for byte in bytes {
                let _ = write!(&mut out, "{byte:02x}");
            }
            out
        }
    }
}

fn commit_ids(objects: &BTreeMap<pack::ObjectId, pack::VerifiedObject>) -> BTreeSet<String> {
    objects
        .iter()
        .filter(|(_, obj)| obj.kind() == pack::ObjectKind::Commit)
        .map(|(id, _)| hex_id(id))
        .collect()
}

// Keep every accepted push discoverable by the sibling receive-pack handler.
fn valid_head(name: &str) -> bool {
    name.starts_with("refs/heads/")
        && wire::validate_ref_name(name).is_ok()
        && !name.contains("./")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
}

fn check_namespace(names: &BTreeSet<&str>) -> Result<(), StatusCode> {
    if names.len() > wire::MAX_ARGUMENTS {
        return Err(LIMIT);
    }
    // Leave room for service headers, capability and flush packets. Each
    // record has at most 64 OID bytes, a header, one space and one LF.
    let mut remaining = MAX_BODY_BYTES - 128;
    for &name in names {
        remaining = remaining
            .checked_sub(name.len())
            .and_then(|n| n.checked_sub(70))
            .ok_or(LIMIT)?;
        let prefix = format!("{name}/");
        if names
            .range(prefix.as_str()..)
            .next()
            .is_some_and(|candidate| candidate.starts_with(&prefix))
        {
            return Err(StatusCode::CONFLICT);
        }
    }
    Ok(())
}

fn checked_heads(repo: &impl Repository) -> Result<BTreeMap<&str, String>, StatusCode> {
    let heads = repo.heads();
    if heads.len() > wire::MAX_ARGUMENTS {
        return Err(LIMIT);
    }
    let mut result = BTreeMap::new();
    for (name, id) in heads {
        let oid = hex_id(id);
        if !valid_head(name)
            || oid.bytes().all(|b| b == b'0')
            || !matches!(
                (repo.format(), id),
                (ObjectFormat::Sha1, pack::ObjectId::Sha1(_))
                    | (ObjectFormat::Sha256, pack::ObjectId::Sha256(_))
            )
        {
            return Err(FAILED);
        }
        result.insert(name.as_str(), oid);
    }
    check_namespace(&result.keys().copied().collect())?;
    Ok(result)
}

fn discovery(
    request: &Request<&[u8]>,
    repo: &impl Repository,
    grant: RepositoryAccess,
) -> Result<Reply, StatusCode> {
    match request.uri().query() {
        Some("service=git-upload-pack") => {
            let bytes = wire::encode_advertisement(repo.format()).map_err(|_| FAILED)?;
            Ok(response(
                "application/x-git-upload-pack-advertisement",
                bytes,
            ))
        }
        Some("service=git-receive-pack") => {
            let heads = checked_heads(repo)?;
            let refs: Vec<_> = heads
                .iter()
                .map(|(&name, oid)| GitRef { name, oid })
                .collect();
            let handler = DriveGitHandler {
                enabled: true,
                authenticated: Some(grant.current),
            };
            let mut reply = handler.info_refs(request, grant, &refs);
            // An empty repository still has to negotiate its object format.
            if heads.is_empty() && reply.status().is_success() {
                let (width, algo) = match repo.format() {
                    ObjectFormat::Sha1 => (40, "sha1"),
                    ObjectFormat::Sha256 => (64, "sha256"),
                };
                let line = format!(
                    "{} capabilities^{{}}\0object-format={algo}\n",
                    "0".repeat(width)
                );
                let body = reply.body_mut();
                body.truncate(body.len().checked_sub(4).ok_or(FAILED)?);
                packet(body, PktLine::Data(line.as_bytes()))?;
                packet(body, PktLine::Flush)?;
            }
            Ok(reply)
        }
        _ => Err(INVALID),
    }
}

fn wire_error(err: wire::WireError) -> StatusCode {
    match err {
        wire::WireError::TooManyArguments => LIMIT,
        _ => INVALID,
    }
}

fn packet(out: &mut Vec<u8>, line: PktLine<'_>) -> Result<(), StatusCode> {
    wire::encode_pkt_line(out, line).map_err(|_| FAILED)?;
    if out.len() > MAX_BODY_BYTES {
        return Err(LIMIT);
    }
    Ok(())
}

fn check_count(bytes: &[u8]) -> Result<(), StatusCode> {
    if bytes.len() > MAX_BODY_BYTES {
        return Err(LIMIT);
    }
    let header = pack::parse_pack_header(bytes).map_err(|err| match err {
        pack::PackError::ObjectLimit => LIMIT,
        _ => INVALID,
    })?;
    if usize::try_from(header.object_count).map_err(|_| LIMIT)? > MAX_OBJECTS {
        return Err(LIMIT);
    }
    Ok(())
}

fn verify(
    input: IndexedPack<'_>,
    format: ObjectFormat,
) -> Result<BTreeMap<pack::ObjectId, pack::VerifiedObject>, StatusCode> {
    check_count(input.bytes)?;
    if input.index.len() > MAX_BODY_BYTES {
        return Err(LIMIT);
    }
    let index = pack::parse_index_header(input.index).map_err(|_| INVALID)?;
    if usize::try_from(index.object_count).map_err(|_| LIMIT)? > MAX_OBJECTS {
        return Err(LIMIT);
    }
    let format = match format {
        ObjectFormat::Sha1 => pack::ObjectFormat::Sha1,
        ObjectFormat::Sha256 => pack::ObjectFormat::Sha256,
    };
    pack::verify_pack_index(input.bytes, input.index, format).map_err(|_| INVALID)
}

fn upload(repo: &impl Repository, bytes: &[u8]) -> Result<Reply, StatusCode> {
    let command = wire::parse_request(bytes, repo.format()).map_err(wire_error)?;
    let heads = checked_heads(repo)?;
    let mut out = Vec::new();
    match command {
        wire::Command::LsRefs(args) => {
            for (name, oid) in heads {
                if args.prefixes.is_empty() || args.prefixes.iter().any(|p| name.starts_with(p)) {
                    packet(
                        &mut out,
                        PktLine::Data(format!("{oid} {name}\n").as_bytes()),
                    )?;
                }
            }
        }
        wire::Command::Fetch(args) => {
            let tips: BTreeSet<_> = heads.values().map(String::as_str).collect();
            if args.wants.iter().any(|oid| !tips.contains(oid)) {
                return Err(StatusCode::FORBIDDEN);
            }
            if !args.done && !args.haves.is_empty() {
                packet(&mut out, PktLine::Data(b"acknowledgments\n"))?;
                packet(&mut out, PktLine::Data(b"NAK\n"))?;
            } else {
                let input = repo.fetch(&args).ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
                let data = input.bytes;
                let objects = verify(input, repo.format()).map_err(|_| FAILED)?;
                let commits = commit_ids(&objects);
                if args.wants.iter().any(|&id| !commits.contains(id)) {
                    return Err(FAILED);
                }
                packet(&mut out, PktLine::Data(b"packfile\n"))?;
                // Channel one carries pack bytes. Reserve one byte for the
                // sideband marker in addition to the four-byte packet length.
                let mut band = Vec::with_capacity(wire::MAX_PKT_BYTES);
                for chunk in data.chunks(wire::MAX_PKT_BYTES - 5) {
                    band.clear();
                    band.push(1);
                    band.extend_from_slice(chunk);
                    packet(&mut out, PktLine::Data(&band))?;
                }
            }
        }
    }
    packet(&mut out, PktLine::Flush)?;
    Ok(response("application/x-git-upload-pack-result", out))
}

fn export_gc(repo: &impl Repository) -> Result<Reply, StatusCode> {
    checked_heads(repo)?;
    let snapshot = repo.gc_snapshot().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let extra = snapshot.roots;
    let mut remaining = MAX_LINKS;
    for count in [
        snapshot.objects.len(),
        snapshot.blobs.len(),
        extra.refs.len(),
        extra.branches.len(),
        extra.tags.len(),
        extra.in_flight_uploads.len(),
    ] {
        if count > MAX_OBJECTS {
            return Err(LIMIT);
        }
        remaining = remaining.checked_sub(count).ok_or(LIMIT)?;
    }
    for object in snapshot.objects.values() {
        let links = match &object.links {
            gc::GitLinks::Tree(entries) => entries.len(),
            gc::GitLinks::Commit { parents, .. } => parents.len().checked_add(1).ok_or(LIMIT)?,
            _ => 1,
        };
        remaining = remaining.checked_sub(links).ok_or(LIMIT)?;
    }
    if extra
        .in_flight_uploads
        .iter()
        .any(|id| !snapshot.blobs.contains_key(id))
    {
        return Err(FAILED);
    }
    let roots = gc::GcRoots {
        refs: extra.refs.clone(),
        branches: extra
            .branches
            .iter()
            .chain(repo.heads().values())
            .copied()
            .collect(),
        tags: extra.tags.clone(),
        in_flight_uploads: extra.in_flight_uploads.clone(),
    };
    let plan = gc::plan_gc(
        snapshot.objects,
        snapshot.blobs,
        &roots,
        snapshot.now_secs,
        snapshot.grace_window_secs,
    )
    .map_err(|_| FAILED)?;
    // Each stored digest contributes at most one 64-character hex string.
    // Keep held digests private and preserve the full u128 estimate as text.
    #[derive(Serialize)]
    struct Export {
        marked: Vec<String>,
        sweep_candidates: Vec<String>,
        reclaimed_bytes: String,
    }
    let hex = |digest| Oid(digest).to_string();
    let bytes = serde_json::to_vec(&Export {
        marked: plan.marked.into_iter().map(hex).collect(),
        sweep_candidates: plan.sweep_candidates.into_iter().map(hex).collect(),
        reclaimed_bytes: plan.reclaimed_bytes.to_string(),
    })
    .map_err(|_| FAILED)?;
    if bytes.len() > MAX_BODY_BYTES {
        return Err(LIMIT);
    }
    Ok(response("application/json", bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::{BodyExt, Full};
    use serde_json::{json, Value};
    use setjoin_contracts::ids::{ActorId, Generation, SpaceId};
    use setjoin_drive::git_version_graph::{Commit, FileTree};
    use sha2::{Digest, Sha256};
    use std::cell::Cell;
    use std::io::Write;

    const MOUNT: &str = "/git/team/App.git";
    const MAIN: &str = "refs/heads/main";
    const REFS: &str = "/info/refs?service=git-upload-pack";
    const PUSH_REFS: &str = "/info/refs?service=git-receive-pack";
    const BATCH: &str = "/info/lfs/objects/batch";
    const LS: &[u8] = b"0014command=ls-refs\n0019object-format=sha256\n0000";

    fn key() -> AuthorityKey {
        AuthorityKey {
            actor: ActorId::new(1).unwrap(),
            scope: ResourceScope::Drive(SpaceId::new(2).unwrap()),
            generation: Generation(3),
        }
    }

    fn adapter() -> DriveGitRepoAdapter {
        DriveGitRepoAdapter {
            enabled: true,
            authenticated: Some(key()),
        }
    }

    #[derive(Default)]
    struct Repo {
        write: bool,
        export: bool,
        revoked: Cell<bool>,
        revoke_on_stage: bool,
        reads: Cell<usize>,
        commits: Cell<usize>,
        heads: BTreeMap<String, pack::ObjectId>,
        bytes: Vec<u8>,
        index: Vec<u8>,
        batch: Vec<u8>,
        objects: BTreeMap<pack::ObjectId, gc::GitObject>,
        blobs: BTreeMap<gc::BlobDigest, gc::StoredBlob>,
        roots: gc::GcRoots,
        graph: VersionGraph,
        trees: BTreeMap<Oid, Vec<merge::TreeEntry>>,
    }

    impl Repository for Repo {
        fn mount(&self) -> &str {
            MOUNT
        }
        fn format(&self) -> ObjectFormat {
            ObjectFormat::Sha256
        }
        fn live_grant(&self) -> Option<Grant> {
            self.reads.set(self.reads.get() + 1);
            (!self.revoked.get()).then_some(Grant {
                access: RepositoryAccess {
                    current: key(),
                    can_write: self.write,
                },
                can_export_gc: self.export,
            })
        }
        fn heads(&self) -> &BTreeMap<String, pack::ObjectId> {
            &self.heads
        }
        fn fetch(&self, _: &wire::Fetch<'_>) -> Option<IndexedPack<'_>> {
            Some(IndexedPack {
                bytes: &self.bytes,
                index: &self.index,
            })
        }
        fn index_pack(&self, bytes: &[u8]) -> Option<Vec<u8>> {
            if self.revoke_on_stage {
                self.revoked.set(true);
            }
            (bytes == self.bytes).then(|| self.index.clone())
        }
        fn commit_push(
            &self,
            current: AuthorityKey,
            push: &wire::Push<'_>,
            verified: &BTreeMap<pack::ObjectId, pack::VerifiedObject>,
        ) -> Result<(), StatusCode> {
            assert_eq!(current, key());
            assert!(!self.revoked.get());
            assert_eq!(push.updates.len(), 1);
            assert_eq!(verified.len(), 1);
            self.commits.set(self.commits.get() + 1);
            Ok(())
        }
        fn lfs_batch(&self, current: AuthorityKey, batch: &lfs::BatchRequest) -> Option<Vec<u8>> {
            assert_eq!(current, key());
            assert_eq!(batch.objects().len(), 1);
            if self.revoke_on_stage {
                self.revoked.set(true);
            }
            Some(self.batch.clone())
        }
        fn gc_snapshot(&self) -> Option<GcSnapshot<'_>> {
            Some(GcSnapshot {
                objects: &self.objects,
                blobs: &self.blobs,
                roots: &self.roots,
                now_secs: 100,
                grace_window_secs: 10,
            })
        }
        fn merge_snapshot(&self) -> Option<MergeSnapshot<'_>> {
            Some(MergeSnapshot {
                graph: &self.graph,
                trees: &self.trees,
            })
        }
    }

    fn get(path: &str) -> Request<Full<Bytes>> {
        Request::get(format!("{MOUNT}{path}"))
            .body(Full::default())
            .unwrap()
    }
    fn post(path: &str, media: &str, data: &[u8]) -> Request<Full<Bytes>> {
        Request::post(format!("{MOUNT}{path}"))
            .header(CONTENT_TYPE, media)
            .body(Full::new(Bytes::copy_from_slice(data)))
            .unwrap()
    }
    fn check(reply: &Reply, expected: u16) {
        assert_eq!(reply.status(), expected);
        assert_eq!(reply.headers()[CACHE_CONTROL], "no-store");
        if expected != 200 {
            assert!(reply.body().is_empty());
        }
    }

    #[tokio::test]
    async fn unauthenticated_handle_hides_mount_mismatch() {
        let repo = Repo::default();
        let mut handler = adapter();
        handler.authenticated = None;
        let request = Request::get(format!("/git/team/Other.git{REFS}"))
            .body(Full::default())
            .unwrap();
        let reply = handler.handle(request, &repo).await;
        check(&reply, 401);
        assert_eq!(reply.headers()[WWW_AUTHENTICATE], "Bearer");
        assert_eq!(repo.reads.get(), 0);
    }

    #[test]
    fn unauthenticated_plan_merge_hides_mount_mismatch() {
        let repo = Repo::default();
        let mut handler = adapter();
        handler.authenticated = None;
        for mount in [MOUNT, "/git/team/Other.git"] {
            assert_eq!(
                handler.plan_merge(&repo, mount, MAIN, "refs/heads/side"),
                Err(StatusCode::UNAUTHORIZED)
            );
        }
        assert_eq!(repo.reads.get(), 0);
    }

    #[tokio::test]
    async fn disabled_or_different_repository_never_reads_grants() {
        let repo = Repo::default();
        for path in [
            REFS,
            PUSH_REFS,
            "/git-upload-pack",
            "/git-receive-pack",
            BATCH,
            "/gc/refs",
        ] {
            check(
                &DriveGitRepoAdapter::default()
                    .handle(get(path), &repo)
                    .await,
                404,
            );
        }
        for mount in [
            "/git/team/app.git",
            "/git/team/App.gitx",
            "/git/team//App.git",
            "/git/team/../App.git",
            "/git/team%2FApp.git",
            "/git/team/App.git/",
        ] {
            let request = Request::get(format!("{mount}{REFS}"))
                .body(Full::default())
                .unwrap();
            check(&adapter().handle(request, &repo).await, 404);
        }
        assert!(endpoint(
            "/git/team/App.git/info/lfs/objects/batch",
            "/git/team/App.git/info/lfs"
        )
        .is_none());
        assert!(endpoint("/git/team/../App.git/gc/refs", "/git/team/../App.git").is_none());
        assert!(endpoint("/git/team%2FApp.git/gc/refs", "/git/team%2FApp.git").is_none());
        assert_eq!(repo.reads.get(), 0);
    }

    #[tokio::test]
    async fn admission_precedes_polling_and_revocation_during_read_fences_data() {
        let repo = Repo::default();
        let request = || {
            post("/git-upload-pack", UPLOAD, LS).map(|body| {
                body.map_frame(|frame| {
                    repo.revoked.set(true);
                    frame
                })
            })
        };
        check(
            &DriveGitRepoAdapter::default()
                .handle(request(), &repo)
                .await,
            404,
        );
        assert!(!repo.revoked.get());
        check(&adapter().handle(request(), &repo).await, 403);
        assert!(repo.revoked.get());
    }

    #[tokio::test]
    async fn live_drive_identity_and_independent_permissions_are_required() {
        let repo = Repo::default();
        let mut handler = adapter();
        handler.authenticated = None;
        let reply = handler.handle(get(REFS), &repo).await;
        check(&reply, 401);
        assert_eq!(reply.headers()[WWW_AUTHENTICATE], "Bearer");
        for wrong in [
            AuthorityKey {
                generation: Generation(4),
                ..key()
            },
            AuthorityKey {
                actor: ActorId::new(2).unwrap(),
                ..key()
            },
            AuthorityKey {
                scope: ResourceScope::Drive(SpaceId::new(3).unwrap()),
                ..key()
            },
            AuthorityKey {
                scope: ResourceScope::User(key().actor),
                ..key()
            },
        ] {
            handler.authenticated = Some(wrong);
            check(&handler.handle(get(REFS), &repo).await, 403);
        }
        check(&adapter().handle(get(PUSH_REFS), &repo).await, 403);
        check(
            &adapter()
                .handle(post("/git-receive-pack", RECEIVE, b""), &repo)
                .await,
            403,
        );
        check(&adapter().handle(get("/gc/refs"), &repo).await, 403);
        repo.revoked.set(true);
        check(&adapter().handle(get(REFS), &repo).await, 403);
    }

    #[tokio::test]
    async fn method_media_body_and_framing_are_strict() {
        let repo = Repo::default();
        let send = |request| async { adapter().handle(request, &repo).await };
        let wrong = send(get("/git-upload-pack")).await;
        check(&wrong, 405);
        assert_eq!(wrong.headers()[ALLOW], "POST");
        check(
            &send(get("/info/refs?service=git-upload-pack&x")).await,
            400,
        );
        let mut dup = post("/git-upload-pack", UPLOAD, LS);
        dup.headers_mut()
            .append(CONTENT_TYPE, HeaderValue::from_static(UPLOAD));
        check(&send(dup).await, 415);
        let mut versions = get(REFS);
        versions
            .headers_mut()
            .append("git-protocol", HeaderValue::from_static("version=2"));
        versions
            .headers_mut()
            .append("git-protocol", HeaderValue::from_static("version=1"));
        check(&send(versions).await, 400);
        check(&send(post(BATCH, "application/json", b"{}")).await, 415);
        check(&send(post("/git-upload-pack", UPLOAD, b"0005")).await, 400);
        check(
            &send(post(
                "/git-upload-pack",
                UPLOAD,
                &vec![0; MAX_BODY_BYTES + 1],
            ))
            .await,
            413,
        );
    }

    #[tokio::test]
    async fn proposed_ref_must_remain_discoverable_and_not_shadow_a_branch() {
        let mut repo = Repo {
            write: true,
            ..Repo::default()
        };
        let oid = Oid([1; 32]);
        repo.heads.insert(MAIN.into(), pack::ObjectId::Sha256(oid));
        for (name, status) in [
            ("refs/heads/main/sub", 409),
            ("refs/heads/bad./sub", 400),
            ("refs/tags/tag", 400),
        ] {
            let mut body = Vec::new();
            let line = format!("{} {oid} {name}\0object-format=sha256\n", "0".repeat(64));
            wire::encode_pkt_line(&mut body, PktLine::Data(line.as_bytes())).unwrap();
            body.extend(b"0000");
            check(
                &adapter()
                    .handle(post("/git-receive-pack", RECEIVE, &body), &repo)
                    .await,
                status,
            );
        }
        assert_eq!(repo.commits.get(), 0);
    }

    // One SHA-256 commit and a v2 index with its CRC, offset and both trailers.
    fn fixture(repo: &mut Repo) -> Oid {
        let tree = FileTree::default().oid();
        let text = format!("tree {tree}\nauthor A <a@example.org> 1 +0000\ncommitter A <a@example.org> 1 +0000\n\ninit\n");
        let oid = Oid(Sha256::digest(format!("commit {}\0{text}", text.len())).into());
        let mut compressor =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        compressor.write_all(text.as_bytes()).unwrap();
        let n = u8::try_from(text.len()).unwrap();
        let mut record = vec![0x90 | (n & 15), n >> 4];
        record.extend(compressor.finish().unwrap());
        let mut crc = flate2::Crc::new();
        crc.update(&record);
        let mut pack = b"PACK\0\0\0\x02\0\0\0\x01".to_vec();
        pack.extend(record);
        let mut index = b"\xfftOc\0\0\0\x02".to_vec();
        for bucket in 0..=255 {
            index.extend(u32::from(bucket >= oid.0[0]).to_be_bytes());
        }
        index.extend(oid.0);
        index.extend(crc.sum().to_be_bytes());
        index.extend(12u32.to_be_bytes());
        index.extend(Sha256::digest(&pack));
        index.extend(Sha256::digest(&index));
        pack.extend(Sha256::digest(&pack));
        repo.bytes = pack;
        repo.index = index;
        oid
    }

    #[tokio::test]
    async fn discovery_ls_refs_and_fetch_only_expose_checked_tips() {
        let mut repo = Repo {
            write: true,
            ..Repo::default()
        };
        let tip = fixture(&mut repo);
        let reply = adapter().handle(get(REFS), &repo).await;
        check(&reply, 200);
        assert_eq!(
            reply.body(),
            b"000eversion 2\n000cls-refs\n000afetch\n0019object-format=sha256\n0000"
        );
        let empty = adapter().handle(get(PUSH_REFS), &repo).await;
        assert!(empty
            .body()
            .ends_with(b" capabilities^{}\0object-format=sha256\n0000"));
        repo.heads.insert(MAIN.into(), pack::ObjectId::Sha256(tip));
        let reply = adapter().handle(get(PUSH_REFS), &repo).await;
        assert!(reply
            .body()
            .ends_with(format!("{tip} {MAIN}\0object-format=sha256\n0000").as_bytes()));
        let ls = adapter()
            .handle(post("/git-upload-pack", UPLOAD, LS), &repo)
            .await;
        check(&ls, 200);
        assert_eq!(
            ls.headers()[CONTENT_TYPE],
            "application/x-git-upload-pack-result"
        );
        assert_eq!(ls.body(), format!("0055{tip} {MAIN}\n0000").as_bytes());
        let fetch = |id| {
            post(
                "/git-upload-pack",
                UPLOAD,
                format!(
            "0012command=fetch\n0019object-format=sha256\n0001004awant {id}\n0009done\n0000")
                .as_bytes(),
            )
        };
        check(&adapter().handle(fetch(Oid([0x77; 32])), &repo).await, 403);
        let reply = adapter().handle(fetch(tip), &repo).await;
        check(&reply, 200);
        let mut data = reply.body().as_slice();
        assert_eq!(
            wire::decode_pkt_line(&mut data),
            Ok(PktLine::Data(b"packfile\n"))
        );
        assert_eq!(
            wire::decode_pkt_line(&mut data),
            Ok(PktLine::Data(&[&[1], repo.bytes.as_slice()].concat()))
        );
        assert_eq!(data, b"0000");
        repo.index.pop();
        check(&adapter().handle(fetch(tip), &repo).await, 500);
    }

    #[tokio::test]
    async fn push_requires_matching_tip_valid_pack_and_live_commit_fence() {
        let mut repo = Repo {
            write: true,
            ..Repo::default()
        };
        let tip = fixture(&mut repo);
        let mut body = Vec::new();
        let line = format!("{} {tip} {MAIN}\0object-format=sha256\n", "0".repeat(64));
        wire::encode_pkt_line(&mut body, PktLine::Data(line.as_bytes())).unwrap();
        body.extend(b"0000");
        let push = |bytes: &[u8]| post("/git-receive-pack", RECEIVE, bytes);
        check(&adapter().handle(push(&body), &repo).await, 422);
        let mut huge = body.clone();
        huge.extend(b"PACK\0\0\0\x02\0\0\x10\x01");
        check(&adapter().handle(push(&huge), &repo).await, 413);
        body.extend(&repo.bytes);
        repo.heads.insert(MAIN.into(), pack::ObjectId::Sha256(tip));
        check(&adapter().handle(push(&body), &repo).await, 409);
        repo.heads.clear();
        repo.index[0] ^= 1;
        check(&adapter().handle(push(&body), &repo).await, 400);
        repo.index[0] ^= 1;
        repo.revoke_on_stage = true;
        check(&adapter().handle(push(&body), &repo).await, 403);
        assert_eq!(repo.commits.get(), 0);
        repo.revoke_on_stage = false;
        repo.revoked.set(false);
        let reply = adapter().handle(push(&body), &repo).await;
        check(&reply, 200);
        assert_eq!(
            reply.headers()[CONTENT_TYPE],
            "application/x-git-receive-pack-result"
        );
        assert_eq!(repo.commits.get(), 1);
    }

    #[tokio::test]
    async fn batch_limits_matching_actions_and_revocation_before_publication() {
        let object = json!({"oid":"a".repeat(64), "size":9});
        let request = |operation, objects: Vec<Value>| {
            post(
                BATCH,
                LFS_MEDIA_TYPE,
                json!({"operation":operation,"objects":objects})
                    .to_string()
                    .as_bytes(),
            )
        };
        let mut repo = Repo::default();
        check(
            &adapter()
                .handle(request("upload", vec![object.clone()]), &repo)
                .await,
            403,
        );
        check(
            &adapter()
                .handle(
                    request("download", vec![object.clone(); lfs::MAX_BATCH_OBJECTS + 1]),
                    &repo,
                )
                .await,
            413,
        );
        let mut action = object.clone();
        action["actions"] = json!({"download":{"href":"https://example.org/objects/item"}});
        repo.batch = json!({"objects":[action]}).to_string().into_bytes();
        let download = || request("download", vec![object.clone()]);
        let reply = adapter().handle(download(), &repo).await;
        check(&reply, 200);
        assert_eq!(reply.body(), &repo.batch);
        repo.revoke_on_stage = true;
        check(&adapter().handle(download(), &repo).await, 403);
        repo.revoked.set(false);
        repo.revoke_on_stage = false;
        action["size"] = json!(8);
        repo.batch = json!({"objects":[action]}).to_string().into_bytes();
        check(&adapter().handle(download(), &repo).await, 500);
        repo.write = true;
        repo.batch = json!({"objects":[object]}).to_string().into_bytes();
        check(
            &adapter()
                .handle(request("upload", vec![object]), &repo)
                .await,
            200,
        );
    }

    #[tokio::test]
    async fn gc_includes_advertised_roots_lfs_and_in_flight_but_never_releases_holds() {
        let mut repo = Repo {
            export: true,
            ..Repo::default()
        };
        let id = |n| pack::ObjectId::Sha256(Oid([n; 32]));
        repo.heads.insert(MAIN.into(), id(1));
        for (n, links) in [
            (
                1,
                gc::GitLinks::Commit {
                    tree: id(2),
                    parents: vec![],
                },
            ),
            (2, gc::GitLinks::Tree(vec![id(3)])),
            (3, gc::GitLinks::Blob { lfs: Some([4; 32]) }),
        ] {
            repo.objects.insert(
                id(n),
                gc::GitObject {
                    digest: [n; 32],
                    links,
                },
            );
        }
        for n in 1..=7 {
            repo.blobs.insert(
                [n; 32],
                gc::StoredBlob {
                    size_bytes: 8,
                    created_at_secs: 0,
                    legal_hold: n == 6,
                },
            );
        }
        repo.roots.in_flight_uploads.insert([5; 32]);
        let reply = adapter().handle(get("/gc/refs"), &repo).await;
        check(&reply, 200);
        let expected: Vec<_> = (1..=5).map(|n| Oid([n; 32]).to_string()).collect();
        assert_eq!(
            serde_json::from_slice::<Value>(reply.body()).unwrap(),
            json!({"marked":expected, "sweep_candidates":["07".repeat(32)], "reclaimed_bytes":"8"})
        );
        repo.blobs.remove(&[4; 32]);
        check(&adapter().handle(get("/gc/refs"), &repo).await, 500);
        repo.roots.refs.resize(MAX_OBJECTS + 1, id(1));
        check(&adapter().handle(get("/gc/refs"), &repo).await, 413);
    }

    #[test]
    fn merge_uses_the_common_ancestor_and_preserves_conflicts() {
        let mut repo = Repo {
            write: true,
            ..Repo::default()
        };
        let mut insert = |n, parents| {
            let oid = Oid([n; 32]);
            let tree = FileTree::from_files([("file", oid)]).unwrap().oid();
            repo.trees.insert(
                tree,
                vec![merge::TreeEntry {
                    path: "file".into(),
                    mode: merge::EntryMode::Blob,
                    oid,
                }],
            );
            repo.graph
                .insert(Commit {
                    tree,
                    parents,
                    name: "A".into(),
                    email: "a@example.org".into(),
                    timestamp: 1,
                    message: "update".into(),
                })
                .unwrap()
        };
        let base = insert(1, vec![]);
        let ours = insert(2, vec![base]);
        let theirs = insert(3, vec![base]);
        let side = "refs/heads/side";
        repo.heads.insert(MAIN.into(), pack::ObjectId::Sha256(ours));
        repo.heads
            .insert(side.into(), pack::ObjectId::Sha256(theirs));
        let plan = adapter().plan_merge(&repo, MOUNT, MAIN, side).unwrap();
        assert!(plan.merged.is_empty());
        assert_eq!(plan.conflicts[0].kind, merge::ConflictKind::BothModified);
        repo.revoked.set(true);
        assert_eq!(
            adapter().plan_merge(&repo, MOUNT, MAIN, side),
            Err(StatusCode::FORBIDDEN)
        );
    }
}
