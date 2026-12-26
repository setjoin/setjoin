//! In-memory SHA-256 Git repository for one trusted Drive space grant.
//! The caller binds the actor and device, supplies live access observations,
//! and authorizes any storage I/O separately. No content bytes are retained.
//! Staging immutable objects and publishing a branch are separate operations.
//! Recheck access and the expected tip at the authoritative write boundary.
#![forbid(unsafe_code)]

use crate::git_merge_trees::{
    merge_trees, ConflictKind, EntryMode, MergeError, MergePlan, TreeEntry,
};
use crate::git_pack_index::{self as pack, ObjectId, ObjectKind, PackError};
use crate::git_smart_http::{self as wire, WireError};
use crate::git_version_graph::{
    blob_oid, Commit, FileTree, GraphError, Oid, VersionGraph, MAX_PATH_BYTES, MAX_TREE_NODES,
};
use crate::lfs_pointer::{parse_pointer, LfsError, LfsPointer, MAX_OBJECT_BYTES};
use crate::sync_conflict_policy::{
    Access, ConflictError, Resolution, SyncConflict, SyncConflictPolicy,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepoError {
    Graph(GraphError),
    Lfs(LfsError),
    Pack(PackError),
    Wire(WireError),
    Merge(MergeError),
    Access(ConflictError),
    RevokedWipe,
    MissingContent,
    ContentMismatch,
    UnknownObject(Oid),
    UnsupportedUpdate,
    NonFastForward,
    NoCommonBase,
    MultipleBases,
    NotConflicted,
}

/// Epochs captured with the operation. Only observations advance the fence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fence {
    pub device_id: i64,
    pub device_epoch: u64,
    pub grant_epoch: u64,
}

/// A decoded regular file. For LFS, Git stores the exact pointer text and
/// Drive also needs the independently resolved target for verification.
#[derive(Debug, Clone, Copy)]
pub struct RepoFile<'a> {
    pub path: &'a str,
    pub git_bytes: &'a [u8],
    pub lfs_content: Option<&'a [u8]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobMapping {
    /// Bare SHA-256 and length of the Git blob body, without its Git header.
    pub git_body: LfsPointer,
    pub lfs_target: Option<LfsPointer>,
}

impl BlobMapping {
    pub fn content(&self) -> &LfsPointer {
        self.lfs_target.as_ref().unwrap_or(&self.git_body)
    }

    fn verify(file: &RepoFile<'_>) -> Result<Self, RepoError> {
        let size = u64::try_from(file.git_bytes.len())
            .map_err(|_| RepoError::Lfs(LfsError::LimitExceeded))?;
        if size > MAX_OBJECT_BYTES {
            return Err(RepoError::Lfs(LfsError::LimitExceeded));
        }
        // A malformed pointer must never silently become an ordinary file.
        let lfs_target = if file.lfs_content.is_some()
            || file
                .git_bytes
                .starts_with(b"version https://git-lfs.github.com/spec/")
        {
            let pointer = parse_pointer(file.git_bytes).map_err(RepoError::Lfs)?;
            if pointer.size > MAX_OBJECT_BYTES {
                return Err(RepoError::Lfs(LfsError::LimitExceeded));
            }
            let content = file.lfs_content.ok_or(RepoError::MissingContent)?;
            if !pointer.matches_content(content) {
                return Err(RepoError::ContentMismatch);
            }
            Some(pointer)
        } else {
            None
        };
        let digest = Sha256::digest(file.git_bytes);
        let git_body = LfsPointer::new(&format!("{digest:x}"), size).map_err(RepoError::Lfs)?;
        Ok(Self {
            git_body,
            lfs_target,
        })
    }
}

pub struct GitRepoEngine {
    graph: VersionGraph,
    trees: BTreeMap<Oid, Vec<TreeEntry>>,
    subtrees: HashSet<Oid>,
    blobs: BTreeMap<Oid, BlobMapping>,
    policy: SyncConflictPolicy,
    // Project only accepted observations for operations without a SyncConflict.
    // The policy owns the high-water marks even for delayed revocations.
    grant: Access,
    devices: BTreeMap<i64, Access>,
}

impl GitRepoEngine {
    pub fn new(grant: Access) -> Self {
        Self {
            graph: VersionGraph::default(),
            trees: BTreeMap::new(),
            subtrees: HashSet::new(),
            blobs: BTreeMap::new(),
            policy: SyncConflictPolicy::new(grant),
            grant,
            devices: BTreeMap::new(),
        }
    }

    pub fn observe_grant(&mut self, grant: Access) -> Result<(), RepoError> {
        self.policy
            .observe_grant(grant)
            .map_err(RepoError::Access)?;
        self.grant = grant;
        Ok(())
    }

    pub fn observe_device(&mut self, id: i64, access: Access) -> Result<(), RepoError> {
        self.policy
            .observe_device(id, access)
            .map_err(RepoError::Access)?;
        self.devices.insert(id, access);
        Ok(())
    }

    fn check(&self, fence: Fence) -> Result<(), RepoError> {
        let Access::Active(grant) = self.grant else {
            return Err(RepoError::RevokedWipe);
        };
        if fence.device_id <= 0 {
            return Err(RepoError::Access(ConflictError::InvalidId));
        }
        let Access::Active(device) = self
            .devices
            .get(&fence.device_id)
            .ok_or(RepoError::Access(ConflictError::UnknownDevice))?
        else {
            return Err(RepoError::RevokedWipe);
        };
        if fence.grant_epoch != grant || fence.device_epoch != *device {
            return Err(RepoError::Access(ConflictError::EpochMismatch));
        }
        Ok(())
    }

    /// Import a decoded commit and its complete, expanded regular-file tree.
    /// Validate every link before making any new objects visible.
    pub fn stage_commit(
        &mut self,
        fence: Fence,
        commit: Commit,
        files: &[RepoFile<'_>],
    ) -> Result<Oid, RepoError> {
        self.check(fence)?;
        if files.len() > MAX_TREE_NODES {
            return Err(RepoError::Graph(GraphError::NodeLimit));
        }
        let mut blobs = BTreeMap::new();
        let mut entries = Vec::new();
        for file in files {
            if file.path.len() > MAX_PATH_BYTES || file.path.chars().any(char::is_control) {
                return Err(RepoError::Graph(GraphError::InvalidPath));
            }
            let mapping = BlobMapping::verify(file)?;
            let oid = blob_oid(file.git_bytes);
            blobs.insert(oid, mapping);
            entries.push(TreeEntry {
                path: file.path.to_owned(),
                mode: EntryMode::Blob,
                oid,
            });
        }
        entries.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        let tree = FileTree::from_files(entries.iter().map(|e| (&e.path, e.oid)))
            .map_err(RepoError::Graph)?
            .oid();
        if commit.tree != tree {
            return Err(RepoError::Graph(GraphError::OidMismatch(commit.tree)));
        }
        let directories = subtree_ids(&entries)?;
        let id = self.graph.insert(commit).map_err(RepoError::Graph)?;
        self.trees.entry(tree).or_insert(entries);
        self.subtrees.extend(directories);
        self.blobs.extend(blobs);
        Ok(id)
    }

    pub fn head(&self, fence: Fence, branch: &str) -> Result<Option<Oid>, RepoError> {
        self.check(fence)?;
        Ok(self.graph.branch(branch))
    }

    pub fn commit(&self, fence: Fence, id: Oid) -> Result<&Commit, RepoError> {
        self.check(fence)?;
        self.graph.commit(id).map_err(RepoError::Graph)
    }

    pub fn tree(&self, fence: Fence, commit: Oid) -> Result<&[TreeEntry], RepoError> {
        let id = self.commit(fence, commit)?.tree;
        self.trees
            .get(&id)
            .map(Vec::as_slice)
            .ok_or(RepoError::UnknownObject(id))
    }

    pub fn file(
        &self,
        fence: Fence,
        commit: Oid,
        path: &str,
    ) -> Result<Option<&BlobMapping>, RepoError> {
        let entries = self.tree(fence, commit)?;
        let Some(entry) = entries
            .binary_search_by(|e| e.path.as_str().cmp(path))
            .ok()
            .and_then(|i| entries.get(i))
        else {
            return Ok(None);
        };
        self.blobs
            .get(&entry.oid)
            .map(Some)
            .ok_or(RepoError::UnknownObject(entry.oid))
    }

    /// Publish one staged tip via a SHA-256 receive-pack command. Only branch
    /// creation and fast-forwards are supported. For a nonempty pack supply
    /// its v2 index and the decoded Git bodies of its blobs (including pointer
    /// text). Pack verification does not inflate streams. Commit and tree
    /// IDs must already have been computed locally by stage_commit.
    pub fn receive_pack(
        &mut self,
        fence: Fence,
        body: &[u8],
        index: &[u8],
        resolved: &BTreeMap<Oid, &[u8]>,
    ) -> Result<Oid, RepoError> {
        self.check(fence)?;
        let push = wire::parse_push(body, wire::ObjectFormat::Sha256).map_err(RepoError::Wire)?;
        let [update] = push.updates.as_slice() else {
            return Err(RepoError::UnsupportedUpdate);
        };
        let branch = update
            .name
            .strip_prefix("refs/heads/")
            .ok_or(RepoError::UnsupportedUpdate)?;
        let old = update.old.map(parse_oid).transpose()?;
        let new = parse_oid(update.new.ok_or(RepoError::UnsupportedUpdate)?)?;
        let actual = self.graph.branch(branch);
        if actual != old {
            return Err(RepoError::Graph(GraphError::RefMismatch { actual }));
        }
        if let Some(parent) = old {
            if self.graph.lca(parent, new).map_err(RepoError::Graph)? != Some(parent) {
                return Err(RepoError::NonFastForward);
            }
        }
        if !push.pack.is_empty() || !index.is_empty() || !resolved.is_empty() {
            self.verify_pack(push.pack, index, resolved)?;
        }
        self.graph
            .update_branch(branch, old, new)
            .map_err(RepoError::Graph)?;
        Ok(new)
    }

    fn verify_pack(
        &self,
        bytes: &[u8],
        index: &[u8],
        resolved: &BTreeMap<Oid, &[u8]>,
    ) -> Result<(), RepoError> {
        let objects = pack::verify_pack_index(bytes, index, pack::ObjectFormat::Sha256)
            .map_err(RepoError::Pack)?;
        let mut remaining = resolved.len();
        for (id, object) in objects {
            let ObjectId::Sha256(oid) = id else {
                return Err(RepoError::Pack(PackError::InvalidObject));
            };
            match object.kind() {
                ObjectKind::Commit => {
                    self.graph.commit(oid).map_err(RepoError::Graph)?;
                }
                ObjectKind::Tree
                    if self.trees.contains_key(&oid) || self.subtrees.contains(&oid) => {}
                ObjectKind::Blob => {
                    let bytes = resolved.get(&oid).ok_or(RepoError::MissingContent)?;
                    let descriptor = object.blob_descriptor(bytes).map_err(RepoError::Pack)?;
                    let mapping = self.blobs.get(&oid).ok_or(RepoError::UnknownObject(oid))?;
                    if descriptor != mapping.git_body {
                        return Err(RepoError::ContentMismatch);
                    }
                    remaining = remaining.checked_sub(1).ok_or(RepoError::ContentMismatch)?;
                }
                _ => return Err(RepoError::UnknownObject(oid)),
            }
        }
        if remaining != 0 {
            return Err(RepoError::ContentMismatch);
        }
        Ok(())
    }

    /// Reject ambiguous ancestry rather than choosing a criss-cross base.
    pub fn plan_merge(&self, fence: Fence, ours: Oid, theirs: Oid) -> Result<MergePlan, RepoError> {
        self.merge_with_base(fence, ours, theirs)
            .map(|(_, plan)| plan)
    }

    fn merge_with_base(
        &self,
        fence: Fence,
        ours: Oid,
        theirs: Oid,
    ) -> Result<(Oid, MergePlan), RepoError> {
        self.check(fence)?;
        let bases = self
            .graph
            .merge_bases(ours, theirs)
            .map_err(RepoError::Graph)?;
        let base = match bases.as_slice() {
            [] => return Err(RepoError::NoCommonBase),
            [base] => *base,
            _ => return Err(RepoError::MultipleBases),
        };
        let plan = merge_trees(
            self.tree(fence, base)?,
            self.tree(fence, ours)?,
            self.tree(fence, theirs)?,
        )
        .map_err(RepoError::Merge)?;
        Ok((base, plan))
    }

    /// The caller binds Drive version IDs and checkout state to this edit.
    /// Use the full relative Git path as filename. Only divergent regular
    /// content edits can use the mirror's three-way content strategy.
    pub fn classify_conflict(
        &self,
        ours: Oid,
        theirs: Oid,
        edit: &SyncConflict<'_>,
    ) -> Result<Resolution, RepoError> {
        let decision = self.policy.resolve(edit).map_err(RepoError::Access)?;
        if matches!(
            decision,
            Resolution::RevokedWipe | Resolution::LockHeldDefer { .. }
        ) {
            return Ok(decision);
        }
        let fence = Fence {
            device_id: edit.device_id,
            device_epoch: edit.device_epoch,
            grant_epoch: edit.grant_epoch,
        };
        let (base, plan) = self.merge_with_base(fence, ours, theirs)?;
        let conflict = plan
            .conflicts
            .iter()
            .find(|c| c.path == edit.filename)
            .ok_or(RepoError::NotConflicted)?;
        if matches!(decision, Resolution::ThreeWayMerge { .. }) {
            let mut mergeable = conflict.kind == ConflictKind::BothModified;
            for tip in [base, ours, theirs] {
                mergeable &= self
                    .file(fence, tip, edit.filename)?
                    .is_some_and(|b| b.lfs_target.is_none());
            }
            if !mergeable {
                return self
                    .policy
                    .resolve(&SyncConflict {
                        mergeable: false,
                        ..*edit
                    })
                    .map_err(RepoError::Access);
            }
        }
        Ok(decision)
    }
}

// FileTree has validated the paths, depth and node count. Sorted full paths
// put each directory's children in Git order (including the virtual '/').
// Close each directory once, passing only its tree entry up to its parent.
fn subtree_ids<'a>(
    entries: impl IntoIterator<Item = &'a TreeEntry>,
) -> Result<Vec<Oid>, RepoError> {
    fn append(body: &mut Vec<u8>, mode: &[u8], name: &str, oid: Oid) {
        body.extend_from_slice(mode);
        body.extend_from_slice(name.as_bytes());
        body.push(0);
        body.extend_from_slice(&oid.0);
    }

    let mut open: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut ids = Vec::new();
    let mut close_to = |open: &mut Vec<(&str, Vec<u8>)>, depth| {
        while open.len() > depth {
            let (name, body) = open
                .pop()
                .ok_or(RepoError::Graph(GraphError::InvalidPath))?;
            let mut hash = Sha256::new();
            hash.update(format!("tree {}\0", body.len()));
            hash.update(body);
            let oid = Oid(hash.finalize().into());
            ids.push(oid);
            if let Some((_, parent)) = open.last_mut() {
                append(parent, b"40000 ", name, oid);
            }
        }
        Ok::<(), RepoError>(())
    };
    for entry in entries {
        let mut parts = entry.path.split('/');
        let file = parts
            .next_back()
            .ok_or(RepoError::Graph(GraphError::InvalidPath))?;
        let shared = open
            .iter()
            .zip(parts.clone())
            .take_while(|((name, _), part)| name == part)
            .count();
        close_to(&mut open, shared)?;
        open.extend(parts.skip(shared).map(|name| (name, Vec::new())));
        if let Some((_, body)) = open.last_mut() {
            append(body, b"100644 ", file, entry.oid);
        }
    }
    close_to(&mut open, 0)?;
    Ok(ids)
}

fn parse_oid(text: &str) -> Result<Oid, RepoError> {
    let invalid = RepoError::Wire(WireError::InvalidOid);
    let hex: &[u8; 64] = text.as_bytes().try_into().map_err(|_| invalid)?;
    let mut bytes = [0; 32];
    for (byte, pair) in bytes.iter_mut().zip(hex.as_chunks::<2>().0) {
        let digits = std::str::from_utf8(pair).map_err(|_| invalid)?;
        *byte = u8::from_str_radix(digits, 16).map_err(|_| invalid)?;
    }
    Ok(Oid(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Access::{Active, Revoked};

    const FENCE: Fence = Fence {
        device_id: 3,
        device_epoch: 8,
        grant_epoch: 5,
    };
    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn repo() -> GitRepoEngine {
        let mut repo = GitRepoEngine::new(Active(FENCE.grant_epoch));
        repo.observe_device(FENCE.device_id, Active(FENCE.device_epoch))
            .unwrap();
        repo
    }

    fn plain<'a>(path: &'a str, git_bytes: &'a [u8]) -> RepoFile<'a> {
        RepoFile {
            path,
            git_bytes,
            lfs_content: None,
        }
    }

    fn commit(parents: &[Oid], files: &[RepoFile<'_>]) -> Commit {
        Commit {
            tree: FileTree::from_files(files.iter().map(|f| (f.path, blob_oid(f.git_bytes))))
                .unwrap()
                .oid(),
            parents: parents.to_vec(),
            name: "Drive".into(),
            email: "drive@example.invalid".into(),
            timestamp: 0,
            message: "initial\n".into(),
        }
    }

    fn stage(repo: &mut GitRepoEngine, parents: &[Oid], files: &[RepoFile<'_>]) -> Oid {
        repo.stage_commit(FENCE, commit(parents, files), files)
            .unwrap()
    }

    fn push(old: Option<Oid>, new: Oid) -> Vec<u8> {
        let old = old.unwrap_or(Oid([0; 32]));
        let line = format!("{old} {new} refs/heads/main\0object-format=sha256\n");
        let mut body = Vec::new();
        wire::encode_pkt_line(&mut body, wire::PktLine::Data(line.as_bytes())).unwrap();
        wire::encode_pkt_line(&mut body, wire::PktLine::Flush).unwrap();
        body
    }

    #[test]
    fn subtree_ids_close_nested_siblings_in_git_order_and_reuse_identical_trees() {
        let mut repo = repo();
        let files = [
            plain("z/d/a", b"a"),
            plain("top/d0", b"after"),
            plain("top/d/a", b"a"),
            plain("top/d.txt", b"before"),
            plain("top/e/b", b"b"),
            plain("x", b"root"),
        ];
        let root = stage(&mut repo, &[], &files);
        let top = commit(
            &[],
            &[
                plain("d.txt", b"before"),
                plain("d/a", b"a"),
                plain("d0", b"after"),
                plain("e/b", b"b"),
            ],
        );
        let d = commit(&[], &[plain("a", b"a")]).tree;
        let e = commit(&[], &[plain("b", b"b")]).tree;
        let z = commit(&[], &[plain("d/a", b"a")]).tree;
        // A single forward traversal emits one ID per directory, children
        // before parents. Only the repository index deduplicates equal IDs.
        let entries = repo.tree(FENCE, root).unwrap();
        assert_eq!(subtree_ids(entries.iter()).unwrap(), [d, e, top.tree, d, z]);
        assert_eq!(repo.subtrees, HashSet::from([d, e, top.tree, z]));
    }

    #[test]
    fn git_history_maps_nested_regular_files_and_exact_pointer_bytes() {
        let mut repo = repo();
        let root = stage(
            &mut repo,
            &[],
            &[
                plain("docs/note", b"hello\n"),
                plain("docs.txt", b"hello\n"),
            ],
        );
        // Independent Git SHA-256 vector from the graph fixtures.
        assert_eq!(
            root.to_string(),
            "f284e3af1ccaa9b1613cf329923f727556ef9c670d265e14712eb1398e364601"
        );
        let pointer =
            format!("version https://git-lfs.github.com/spec/v1\noid sha256:{ABC}\nsize 3");
        let lfs = RepoFile {
            lfs_content: Some(b"abc"),
            ..plain("docs/data", pointer.as_bytes())
        };
        let tip = stage(&mut repo, &[root], &[lfs, plain("docs/note", b"abc")]);
        let file = repo.file(FENCE, tip, "docs/data").unwrap().unwrap();
        assert_eq!(file.content().s3_key(), ABC);
        assert!(file.git_body.matches_content(pointer.as_bytes()));
        assert_eq!(
            repo.tree(FENCE, tip).unwrap().first().unwrap().oid,
            blob_oid(pointer.as_bytes())
        );
        let plain = repo.file(FENCE, tip, "docs/note").unwrap().unwrap();
        assert_eq!(plain.git_body, *file.content());
        assert!(plain.lfs_target.is_none());
        assert_eq!(repo.file(FENCE, root, "docs/data"), Ok(None));
        assert!(repo
            .file(FENCE, root, "docs/note")
            .unwrap()
            .unwrap()
            .content()
            .matches_content(b"hello\n"));
    }

    #[test]
    fn invalid_staging_never_publishes_partial_mappings() {
        let mut repo = repo();
        let pointer = LfsPointer::new(ABC, 3).unwrap().to_string();
        let mut file = plain("data", pointer.as_bytes());
        let input = commit(&[], &[file]);
        let id = input.oid().unwrap();
        assert_eq!(
            repo.stage_commit(FENCE, input.clone(), &[file]),
            Err(RepoError::MissingContent)
        );
        file.lfs_content = Some(b"abd");
        assert_eq!(
            repo.stage_commit(FENCE, input.clone(), &[file]),
            Err(RepoError::ContentMismatch)
        );
        file.git_bytes = b"version https://git-lfs.github.com/spec/v1\n";
        file.lfs_content = None;
        assert_eq!(
            repo.stage_commit(FENCE, input.clone(), &[file]),
            Err(RepoError::Lfs(LfsError::InvalidPointer))
        );
        let raw = plain("data", b"abc");
        assert_eq!(
            repo.stage_commit(FENCE, input.clone(), &[raw]),
            Err(RepoError::Graph(GraphError::OidMismatch(input.tree)))
        );
        assert_eq!(
            repo.stage_commit(FENCE, input, &[raw, raw]),
            Err(RepoError::Graph(GraphError::DuplicatePath))
        );
        assert_eq!(
            repo.commit(FENCE, id),
            Err(RepoError::Graph(GraphError::MissingCommit(id)))
        );
        assert!(repo.blobs.is_empty() && repo.trees.is_empty());
    }

    // Independent SHA-256 and zlib fixture for the initial commit with d/a = abc.
    // Each row holds an object ID, record CRC32 and packed record in Git order.
    fn nested_pack() -> (Vec<u8>, Vec<u8>) {
        let records = [
            ("c1cf6e465077930e88dc5136641d402f72a229ddd996f627d60e9639eaba35a6",
             0xfd99282a_u32, "33789c4b4c4a0600024d0127"),
            ("84e51c32fa84ed168584ceb0f68d09d1592182932d26ce7e142a89f1fd7d260c",
             0x0668a119, "a902789c33343030333151486438783ecf2da07c325fc79d40b3145907fda2459a776f4efba67e8d6f9ae5ab5da6cb00345c1110"),
            ("57285dd40b6c9f35741277ec7803666276dcf66198fadab0600c2d3674013bfd",
             0xb3422258, "a802789c333130303050486168792a63f4abe5ad586bcbb90ddf7a392f462a364dd6553b5727a2d5f9f16fad1a0f0049301127"),
            ("702c5e21d7dfb7d6c1f668a58aef98012560cdbfc0a9e90bc7ac84d5683b2e9b",
             0xe3f56519, concat!(
                 "9c0a789c8dca3b0ac3300c00d0dda7f05e288aed480e94d0a117512c990af229c60d3d7ee90d",
                 "3abde5f5a6ea470a791449b060996a1c290d81480b6588881808a554c461ca95851740801224",
                 "222518e252c5f1bb3f8fe61fcd4ef537f971d70f6faf55afb69fbc9acc1efc0500c09563dbac",
                 "77fdf73bdbad1bafee0b443f34f4")),
        ];
        let mut bytes = b"PACK\0\0\0\x02\0\0\0\x04".to_vec();
        let mut entries = BTreeMap::new();
        for (id, crc, record) in records {
            let offset = u32::try_from(bytes.len()).unwrap();
            entries.insert(parse_oid(id).unwrap(), (crc, offset));
            for pair in record.as_bytes().as_chunks::<2>().0 {
                bytes.push(u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap());
            }
        }
        let mut index = b"\xfftOc\0\0\0\x02".to_vec();
        for bucket in 0..=u8::MAX {
            let count = entries
                .keys()
                .filter(|Oid([first, ..])| *first <= bucket)
                .count();
            index.extend(u32::try_from(count).unwrap().to_be_bytes());
        }
        for id in entries.keys() {
            index.extend(id.0);
        }
        for (crc, _) in entries.values() {
            index.extend(crc.to_be_bytes());
        }
        for (_, offset) in entries.values() {
            index.extend(offset.to_be_bytes());
        }
        index.extend(Sha256::digest(&bytes));
        index.extend(Sha256::digest(&index));
        bytes.extend(Sha256::digest(&bytes));
        (bytes, index)
    }

    #[test]
    fn receive_pack_checks_index_resolved_bytes_and_expected_tip_before_publication() {
        let mut repo = repo();
        let root = stage(&mut repo, &[], &[plain("d/a", b"abc")]);
        let (pack, mut index) = nested_pack();
        let mut body = push(None, root);
        body.extend(pack);
        let mut resolved = BTreeMap::from([(blob_oid(b"abc"), b"abd".as_slice())]);
        assert_eq!(
            repo.receive_pack(FENCE, &body, &index, &resolved),
            Err(RepoError::Pack(PackError::ContentMismatch))
        );
        resolved.insert(blob_oid(b"abc"), b"abc");
        *index.last_mut().unwrap() ^= 1;
        assert_eq!(
            repo.receive_pack(FENCE, &body, &index, &resolved),
            Err(RepoError::Pack(PackError::ChecksumMismatch))
        );
        assert_eq!(repo.head(FENCE, "main"), Ok(None));
        *index.last_mut().unwrap() ^= 1;
        assert_eq!(repo.receive_pack(FENCE, &body, &index, &resolved), Ok(root));
        let tip = stage(&mut repo, &[root], &[plain("d/a", b"changed")]);
        let empty = BTreeMap::new();
        assert_eq!(
            repo.receive_pack(FENCE, &push(None, tip), &[], &empty),
            Err(RepoError::Graph(GraphError::RefMismatch {
                actual: Some(root)
            }))
        );
        assert_eq!(
            repo.receive_pack(FENCE, &push(Some(root), tip), &[], &empty),
            Ok(tip)
        );
        assert_eq!(
            repo.receive_pack(FENCE, &push(Some(tip), root), &[], &empty),
            Err(RepoError::NonFastForward)
        );
        assert_eq!(repo.head(FENCE, "main"), Ok(Some(tip)));
    }

    #[test]
    fn receive_pack_rejects_partial_updates_and_missing_objects() {
        let mut repo = repo();
        let root = stage(&mut repo, &[], &[]);
        let empty = BTreeMap::new();
        let mut body = push(None, root);
        let mut second = Vec::new();
        let update = format!("{} {root} refs/heads/other", Oid([0; 32]));
        wire::encode_pkt_line(&mut second, wire::PktLine::Data(update.as_bytes())).unwrap();
        let flush = body.len().checked_sub(4).unwrap();
        body.splice(flush..flush, second);
        assert_eq!(
            repo.receive_pack(FENCE, &body, &[], &empty),
            Err(RepoError::UnsupportedUpdate)
        );
        let unknown = Oid([1; 32]);
        assert_eq!(
            repo.receive_pack(FENCE, &push(None, unknown), &[], &empty),
            Err(RepoError::Graph(GraphError::MissingCommit(unknown)))
        );
        assert_eq!(
            repo.receive_pack(FENCE, b"0000", &[], &empty),
            Err(RepoError::Wire(WireError::InvalidRequest))
        );
        assert_eq!(repo.head(FENCE, "main"), Ok(None));
        assert_eq!(repo.head(FENCE, "other"), Ok(None));
    }

    #[test]
    fn independent_edits_merge_but_unrelated_and_criss_cross_histories_require_a_base() {
        let mut repo = repo();
        let root = stage(&mut repo, &[], &[]);
        let a = plain("a", b"left");
        let b = plain("b", b"right");
        let left = stage(&mut repo, &[root], &[a]);
        let right = stage(&mut repo, &[root], &[b]);
        let plan = repo.plan_merge(FENCE, left, right).unwrap();
        assert!(plan.is_clean());
        let first = stage(&mut repo, &[left, right], &[a, b]);
        assert_eq!(plan.merged, repo.tree(FENCE, first).unwrap());
        let second = stage(&mut repo, &[right, left], &[a, b]);
        assert_eq!(
            repo.plan_merge(FENCE, first, second),
            Err(RepoError::MultipleBases)
        );
        let independent = stage(&mut repo, &[], &[a]);
        assert_eq!(
            repo.plan_merge(FENCE, left, independent),
            Err(RepoError::NoCommonBase)
        );
    }

    fn edit() -> SyncConflict<'static> {
        SyncConflict {
            device_id: FENCE.device_id,
            device_epoch: FENCE.device_epoch,
            grant_epoch: FENCE.grant_epoch,
            file_id: 12,
            local_change_id: 8,
            remote_version_id: 22,
            base_version_id: Some(20),
            mergeable: true,
            filename: "d/note.txt",
            actor_id: 1,
            hard_lock_holder_id: None,
        }
    }

    #[test]
    fn merge_and_mirror_policy_use_the_same_path_and_base() {
        let mut repo = repo();
        let mut edit = edit();
        let path = edit.filename;
        let root = stage(&mut repo, &[], &[plain(path, b"base")]);
        let ours = stage(&mut repo, &[root], &[plain(path, b"left")]);
        let theirs = stage(
            &mut repo,
            &[root],
            &[plain(path, b"right"), plain("extra", b"new")],
        );
        let plan = repo.plan_merge(FENCE, ours, theirs).unwrap();
        assert_eq!(
            plan.conflicts.first().unwrap().kind,
            ConflictKind::BothModified
        );
        assert_eq!(plan.merged.first().unwrap().path, "extra");
        assert_eq!(
            repo.classify_conflict(ours, theirs, &edit),
            Ok(Resolution::ThreeWayMerge {
                base_version_id: 20,
                local_change_id: 8,
                remote_version_id: 22
            })
        );
        let deleted = stage(&mut repo, &[root], &[]);
        assert!(
            matches!(repo.classify_conflict(ours, deleted, &edit), Ok(Resolution::RenameConflictCopy { filename }) if filename == "note (Conflict copy 12-3-8-8-22).txt")
        );
        let pointer = LfsPointer::new(ABC, 3).unwrap().to_string();
        let lfs = stage(
            &mut repo,
            &[root],
            &[RepoFile {
                lfs_content: Some(b"abc"),
                ..plain(path, pointer.as_bytes())
            }],
        );
        assert!(matches!(
            repo.classify_conflict(ours, lfs, &edit),
            Ok(Resolution::RenameConflictCopy { .. })
        ));
        assert_eq!(
            repo.classify_conflict(root, theirs, &edit),
            Err(RepoError::NotConflicted)
        );
        edit.hard_lock_holder_id = Some(7);
        assert_eq!(
            repo.classify_conflict(ours, theirs, &edit),
            Ok(Resolution::LockHeldDefer { holder_id: 7 })
        );
    }

    #[test]
    fn delayed_revocations_fence_reads_writes_and_even_malformed_retries() {
        let mut repo = repo();
        let root = stage(&mut repo, &[], &[plain("a", b"abc")]);
        let body = push(None, root);
        let other = Fence {
            device_id: 4,
            ..FENCE
        };
        assert_eq!(
            repo.tree(other, root),
            Err(RepoError::Access(ConflictError::UnknownDevice))
        );
        repo.observe_device(other.device_id, Active(other.device_epoch))
            .unwrap();
        repo.observe_device(FENCE.device_id, Revoked(2)).unwrap();
        assert_eq!(
            repo.receive_pack(FENCE, &body, &[], &BTreeMap::new()),
            Err(RepoError::RevokedWipe)
        );
        assert_eq!(repo.file(FENCE, root, "a"), Err(RepoError::RevokedWipe));
        assert_eq!(repo.head(other, "main"), Ok(None));
        assert_eq!(
            repo.observe_device(FENCE.device_id, Active(8)),
            Err(RepoError::Access(ConflictError::StaleEpoch))
        );
        repo.observe_device(FENCE.device_id, Active(9)).unwrap();
        assert_eq!(
            repo.tree(FENCE, root),
            Err(RepoError::Access(ConflictError::EpochMismatch))
        );
        repo.observe_grant(Revoked(5)).unwrap();
        assert_eq!(
            repo.stage_commit(other, commit(&[], &[]), &[]),
            Err(RepoError::RevokedWipe)
        );
        assert_eq!(
            repo.receive_pack(other, b"bad", &[], &BTreeMap::new()),
            Err(RepoError::RevokedWipe)
        );
        assert_eq!(
            repo.plan_merge(other, root, root),
            Err(RepoError::RevokedWipe)
        );
        let invalid = SyncConflict {
            file_id: 0,
            hard_lock_holder_id: Some(7),
            ..edit()
        };
        assert_eq!(
            repo.classify_conflict(root, root, &invalid),
            Ok(Resolution::RevokedWipe)
        );
        repo.observe_grant(Active(6)).unwrap();
        assert_eq!(
            repo.head(other, "main"),
            Err(RepoError::Access(ConflictError::EpochMismatch))
        );
        let renewed = Fence {
            grant_epoch: 6,
            ..other
        };
        assert_eq!(
            repo.receive_pack(renewed, &body, &[], &BTreeMap::new()),
            Ok(root)
        );
    }
}
