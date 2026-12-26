//! F09 Drive metadata model. The host supplies authenticated identities, grants
//! and fresh filesystem observations. No I/O, content storage or remote deletes.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SyncError {
    #[error("invalid identity or noncanonical server origin")]
    InvalidIdentity,
    #[error("unsafe or ambiguous path")]
    InvalidPath,
    #[error("root already registered")]
    DuplicateRoot,
    #[error("unknown sync root")]
    UnknownRoot,
    #[error("directory overlaps a current or reserved sync root")]
    Overlap,
    #[error("another sync provider or root owns this directory")]
    ForeignMarker,
    #[error("cannot verify directory ownership and confinement")]
    Unverified,
    #[error("resolve local conflicts before switching folders")]
    Conflict,
    #[error("preview the known folder first or undo the active takeover")]
    TakeoverRequired,
    #[error("folder or transfer changed since review")]
    Stale,
    #[error("shortcut belongs to another server or account")]
    WrongAccount,
    #[error("shortcut ID already in use")]
    DuplicateShortcut,
    #[error("unknown shortcut")]
    UnknownShortcut,
    #[error("space access revoked")]
    Revoked,
    #[error("sync root is read-only")]
    ReadOnly,
    #[error("invalid acknowledged byte count")]
    InvalidProgress,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.trim() == id && !id.chars().any(char::is_control)
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SpaceKey {
    server_origin: String,
    account_id: String,
    space_id: String,
}

impl SpaceKey {
    /// The host authenticates the HTTP(S) origin before admission. Fold case
    /// and default ports so spelling differences cannot bypass revocation.
    pub fn new(origin: &str, account_id: &str, space_id: &str) -> Result<Self, SyncError> {
        let origin = origin.to_ascii_lowercase();
        let (scheme, authority) = origin.split_once("://").ok_or(SyncError::InvalidIdentity)?;
        let default_port = match scheme {
            "https" => 443,
            "http" => 80,
            _ => return Err(SyncError::InvalidIdentity),
        };
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port))
                if !authority.ends_with(']') && port.bytes().all(|c| c.is_ascii_digit()) =>
            {
                (
                    host,
                    port.parse::<u16>()
                        .map_err(|_| SyncError::InvalidIdentity)?,
                )
            }
            _ => (authority, default_port),
        };
        let host = if let Some(ip) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let ip = ip
                .parse::<std::net::Ipv6Addr>()
                .map_err(|_| SyncError::InvalidIdentity)?;
            format!("[{ip}]")
        } else {
            // Reject shorthand, octal and hex IPv4 aliases. The host must
            // supply the same canonical address used for network requests.
            let last = host.rsplit('.').next().unwrap_or_default();
            let numeric = last.bytes().all(|c| c.is_ascii_digit())
                || last
                    .strip_prefix("0x")
                    .is_some_and(|hex| hex.bytes().all(|c| c.is_ascii_hexdigit()));
            if (numeric && host.parse::<std::net::Ipv4Addr>().is_err())
                || host.len() > 253
                || !host.split('.').all(|label| {
                    (1..=63).contains(&label.len())
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                })
            {
                return Err(SyncError::InvalidIdentity);
            }
            host.to_owned()
        };
        if port == 0 || !valid_id(account_id) || !valid_id(space_id) {
            return Err(SyncError::InvalidIdentity);
        }
        let server_origin = if port == default_port {
            format!("{scheme}://{host}")
        } else {
            format!("{scheme}://{host}:{port}")
        };
        Ok(Self {
            server_origin,
            account_id: account_id.into(),
            space_id: space_id.into(),
        })
    }

    pub fn parts(&self) -> (&str, &str, &str) {
        (&self.server_origin, &self.account_id, &self.space_id)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RootKey {
    pub space: SpaceKey,
    pub root_id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    ReadOnly,
    ReadWrite,
}

/// IDs are opaque. Neither display name is used to form a path or route work.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub space: SpaceKey,
    pub object_id: String,
    pub display_name: String,
    pub access: Access,
}

/// Fresh observation of the entire destination, including its ancestors.
/// Clear and KnownFolder require verified confinement, no foreign markers,
/// and no unresolved file conflicts. Links or uncertain aliases fail closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderState<'a> {
    Clear,
    Managed(&'a RootKey),
    KnownFolder,
    ForeignMarker,
    Unverified,
    Conflict,
}

#[derive(Clone, Copy, Debug)]
pub struct Location<'a> {
    /// Host-resolved absolute path with forward slashes, including on Windows.
    pub path: &'a str,
    pub state: FolderState<'a>,
}

fn validate_relative(path: &str) -> Result<(), SyncError> {
    for part in path.split('/') {
        let device = part
            .split('.')
            .next()
            .unwrap_or_default()
            .trim_end()
            .to_ascii_uppercase();
        if part.is_empty()
            || part.trim() != part
            || part.ends_with('.')
            || part.contains(['\\', ':', '*', '?', '"', '<', '>', '|'])
            || part.chars().any(char::is_control)
            || matches!(
                device.as_str(),
                "CON" | "AUX" | "PRN" | "NUL" | "CONIN$" | "CONOUT$"
            )
            || device
                .strip_prefix("COM")
                .or_else(|| device.strip_prefix("LPT"))
                .is_some_and(|n| {
                    matches!(n, "¹" | "²" | "³")
                        || (n.len() == 1 && n.bytes().all(|c| c.is_ascii_digit()))
                })
        {
            return Err(SyncError::InvalidPath);
        }
    }
    Ok(())
}

fn validate_root(path: &str) -> Result<(), SyncError> {
    let relative = match path.as_bytes() {
        [b'/', ..] => &path[1..],
        [drive, b':', b'/', ..] if drive.is_ascii_alphabetic() => &path[3..],
        _ => return Err(SyncError::InvalidPath),
    };
    validate_relative(relative)
}

fn within(path: &str, parent: &str) -> bool {
    path == parent
        || path
            .strip_prefix(parent)
            .is_some_and(|tail| tail.starts_with('/'))
}

#[derive(Debug)]
pub struct TakeoverPreview {
    from: String,
    to: String,
    generation: Arc<()>,
}

impl TakeoverPreview {
    pub fn paths(&self) -> (&str, &str) {
        (&self.from, &self.to)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Content {
    pub sha256: [u8; 32],
    pub size: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Checkpoint {
    content: Content,
    confirmed: u64,
}

#[derive(Debug)]
pub enum UploadPlan {
    Excluded,
    Current,
    Transfer(Upload),
}

/// Bound to one root configuration and the checkpoint observed at planning.
#[derive(Debug)]
pub struct Upload {
    generation: Arc<()>,
    path: String,
    content: Content,
    previous: Option<Arc<Checkpoint>>,
}

impl Upload {
    pub fn offset(&self) -> u64 {
        self.previous
            .as_deref()
            .filter(|p| p.content == self.content)
            .map_or(0, |p| p.confirmed)
    }
}

pub struct Root {
    pub path: String,
    pub subtree: Target,
    previous_path: Option<String>,
    generation: Arc<()>,
    excluded: BTreeSet<String>,
    shortcuts: BTreeMap<String, Target>,
    checkpoints: BTreeMap<String, Arc<Checkpoint>>,
}

impl Root {
    /// The host must inspect this exact path again before undoing a takeover.
    pub fn return_path(&self) -> Option<&str> {
        self.previous_path.as_deref()
    }

    fn switch_to(&mut self, path: &str) {
        self.path = path.to_owned();
        self.generation = Arc::new(());
    }

    pub fn is_excluded(&self, relative: &str) -> Result<bool, SyncError> {
        validate_relative(relative)?;
        let path = relative.to_lowercase();
        Ok(self.excluded.iter().any(|dir| within(&path, dir)))
    }
}

/// One registry per host so roots cannot overlap even across accounts.
/// A revoked space stays fenced, including later registrations. Its paths
/// remain reserved because ordinary plaintext copies may still exist there.
#[derive(Default)]
pub struct MultiSpace {
    roots: BTreeMap<RootKey, Root>,
    revoked: BTreeSet<SpaceKey>,
}

impl MultiSpace {
    pub fn revoke(&mut self, space: &SpaceKey) {
        self.revoked.insert(space.clone());
    }

    fn check_space(&self, space: &SpaceKey) -> Result<(), SyncError> {
        if self.revoked.contains(space) {
            return Err(SyncError::Revoked);
        }
        Ok(())
    }

    pub fn root(&self, key: &RootKey) -> Result<&Root, SyncError> {
        self.check_space(&key.space)?;
        self.roots.get(key).ok_or(SyncError::UnknownRoot)
    }

    fn root_mut(&mut self, key: &RootKey) -> Result<&mut Root, SyncError> {
        self.check_space(&key.space)?;
        self.roots.get_mut(key).ok_or(SyncError::UnknownRoot)
    }

    fn check_location(
        &self,
        key: &RootKey,
        location: Location<'_>,
        takeover: bool,
    ) -> Result<(), SyncError> {
        validate_root(location.path)?;
        match location.state {
            FolderState::ForeignMarker => return Err(SyncError::ForeignMarker),
            FolderState::Managed(owner) if owner != key => return Err(SyncError::ForeignMarker),
            FolderState::Unverified => return Err(SyncError::Unverified),
            FolderState::Conflict => return Err(SyncError::Conflict),
            FolderState::KnownFolder if !takeover => return Err(SyncError::TakeoverRequired),
            FolderState::Clear | FolderState::Managed(_) if takeover => {
                return Err(SyncError::Stale)
            }
            FolderState::Clear | FolderState::Managed(_) | FolderState::KnownFolder => {}
        }

        let path = location.path.to_lowercase();
        for (owner, root) in &self.roots {
            // Only undo can return to this root's exact reserved location.
            let previous = root
                .previous_path
                .iter()
                .filter(|p| owner != key || p.as_str() != location.path);
            for reserved in std::iter::once(&root.path).chain(previous) {
                let other = reserved.to_lowercase();
                if within(&path, &other) || within(&other, &path) {
                    return Err(SyncError::Overlap);
                }
            }
        }
        Ok(())
    }

    pub fn register(
        &mut self,
        key: RootKey,
        subtree: Target,
        location: Location<'_>,
    ) -> Result<(), SyncError> {
        self.check_space(&key.space)?;
        if !valid_id(&key.root_id) || !valid_id(&subtree.object_id) || subtree.space != key.space {
            return Err(SyncError::InvalidIdentity);
        }
        if self.roots.contains_key(&key) {
            return Err(SyncError::DuplicateRoot);
        }
        self.check_location(&key, location, false)?;
        self.roots.insert(
            key,
            Root {
                path: location.path.to_owned(),
                subtree,
                previous_path: None,
                generation: Arc::new(()),
                excluded: BTreeSet::new(),
                shortcuts: BTreeMap::new(),
                checkpoints: BTreeMap::new(),
            },
        );
        Ok(())
    }

    pub fn relocate(&mut self, key: &RootKey, location: Location<'_>) -> Result<(), SyncError> {
        if self.root(key)?.previous_path.is_some() {
            return Err(SyncError::TakeoverRequired);
        }
        self.check_location(key, location, false)?;
        self.root_mut(key)?.switch_to(location.path);
        Ok(())
    }

    pub fn preview_takeover(
        &self,
        key: &RootKey,
        location: Location<'_>,
    ) -> Result<TakeoverPreview, SyncError> {
        let root = self.root(key)?;
        if root.previous_path.is_some() {
            return Err(SyncError::TakeoverRequired);
        }
        self.check_location(key, location, true)?;
        Ok(TakeoverPreview {
            from: root.path.clone(),
            to: location.path.to_owned(),
            generation: Arc::clone(&root.generation),
        })
    }

    pub fn confirm_takeover(
        &mut self,
        key: &RootKey,
        preview: TakeoverPreview,
        live: Location<'_>,
    ) -> Result<(), SyncError> {
        let root = self.root(key)?;
        if !Arc::ptr_eq(&root.generation, &preview.generation) || preview.to != live.path {
            return Err(SyncError::Stale);
        }
        self.check_location(key, live, true)?;
        let root = self.root_mut(key)?;
        root.previous_path = Some(preview.from);
        root.switch_to(live.path);
        Ok(())
    }

    pub fn undo_takeover(&mut self, key: &RootKey, live: Location<'_>) -> Result<(), SyncError> {
        if self.root(key)?.return_path() != Some(live.path) {
            return Err(SyncError::Stale);
        }
        self.check_location(key, live, false)?;
        let root = self.root_mut(key)?;
        root.previous_path = None;
        root.switch_to(live.path);
        Ok(())
    }

    /// Exclusion changes local selection only. Keep remote identity and
    /// progress for a later re-selection, and fence outstanding callbacks.
    pub fn set_excluded(
        &mut self,
        key: &RootKey,
        relative: &str,
        excluded: bool,
    ) -> Result<(), SyncError> {
        let root = self.root_mut(key)?;
        validate_relative(relative)?;
        let path = relative.to_lowercase();
        let changed = if excluded {
            root.excluded.insert(path)
        } else {
            root.excluded.remove(&path)
        };
        if changed {
            root.generation = Arc::new(());
        }
        Ok(())
    }

    pub fn add_shortcut(
        &mut self,
        key: &RootKey,
        shortcut_id: &str,
        mut target: Target,
    ) -> Result<(), SyncError> {
        if target.space.server_origin != key.space.server_origin
            || target.space.account_id != key.space.account_id
        {
            return Err(SyncError::WrongAccount);
        }
        if !valid_id(shortcut_id) || !valid_id(&target.object_id) {
            return Err(SyncError::InvalidIdentity);
        }
        self.check_space(&target.space)?;
        let root = self.root_mut(key)?;
        if root.subtree.access == Access::ReadOnly {
            target.access = Access::ReadOnly;
        }
        let std::collections::btree_map::Entry::Vacant(slot) =
            root.shortcuts.entry(shortcut_id.to_owned())
        else {
            return Err(SyncError::DuplicateShortcut);
        };
        slot.insert(target);
        Ok(())
    }

    /// Recheck both ends on every use. Unlinking never mutates the target.
    pub fn shortcut(&self, key: &RootKey, shortcut_id: &str) -> Result<&Target, SyncError> {
        let target = self
            .root(key)?
            .shortcuts
            .get(shortcut_id)
            .ok_or(SyncError::UnknownShortcut)?;
        self.check_space(&target.space)?;
        Ok(target)
    }

    pub fn unlink(&mut self, key: &RootKey, shortcut_id: &str) -> Result<(), SyncError> {
        self.root_mut(key)?
            .shortcuts
            .remove(shortcut_id)
            .ok_or(SyncError::UnknownShortcut)?;
        Ok(())
    }

    /// For files under the selected subtree only. Shortcuts are references,
    /// never filesystem paths to follow implicitly during a walk.
    pub fn plan_upload(
        &self,
        key: &RootKey,
        relative: &str,
        content: Content,
    ) -> Result<UploadPlan, SyncError> {
        let root = self.root(key)?;
        if root.is_excluded(relative)? {
            return Ok(UploadPlan::Excluded);
        }
        if root.subtree.access == Access::ReadOnly {
            return Err(SyncError::ReadOnly);
        }
        let previous = root.checkpoints.get(relative);
        if previous.is_some_and(|p| p.content == content && p.confirmed == content.size) {
            return Ok(UploadPlan::Current);
        }
        Ok(UploadPlan::Transfer(Upload {
            generation: Arc::clone(&root.generation),
            path: relative.to_owned(),
            content,
            previous: previous.cloned(),
        }))
    }

    /// Record a server-confirmed offset. A successful acknowledgement of an
    /// empty file is distinct from the absence of a checkpoint.
    pub fn acknowledge(
        &mut self,
        key: &RootKey,
        upload: Upload,
        confirmed: u64,
    ) -> Result<(), SyncError> {
        let root = self.root_mut(key)?;
        // Compare receipt identities even if edits returned to the same digest and offset.
        let current = match (root.checkpoints.get(&upload.path), &upload.previous) {
            (None, None) => true,
            (Some(now), Some(then)) => Arc::ptr_eq(now, then),
            _ => false,
        };
        if !Arc::ptr_eq(&root.generation, &upload.generation) || !current {
            return Err(SyncError::Stale);
        }
        if confirmed < upload.offset() || confirmed > upload.content.size {
            return Err(SyncError::InvalidProgress);
        }
        root.checkpoints.insert(
            upload.path,
            Arc::new(Checkpoint {
                content: upload.content,
                confirmed,
            }),
        );
        Ok(())
    }
}
