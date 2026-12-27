//! I07 Stage A. Inspect an already decoded Office.js original against one
//! trusted build profile. No manifest loading, plugin execution or data access.
#![forbid(unsafe_code)]

use setjoin_authz::ssrf;
use setjoin_contracts::ids::{ActorId, Digest, Generation};
use std::collections::BTreeSet;
use std::sync::{Arc, Weak};

/// Per category, on both declarations and host evidence.
pub const MAX_IDS: usize = 64;
pub const MAX_ID_BYTES: usize = 128;
pub const MAX_SOURCE_BYTES: usize = 2048;
pub const MAX_PENDING: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Host {
    Word,
    Excel,
    PowerPoint,
    Outlook,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target<'a> {
    pub host: Host,
    pub build: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Original<'a> {
    pub id: &'a str,
    pub source: &'a str,
    pub version: &'a str,
    pub sha256: Digest,
}

/// Trusted inspection context. Advance generation on replacement, profile
/// changes, revocation or reinstall, even when the original bytes are identical.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope<'a> {
    pub tenant_id: i64,
    pub account: ActorId,
    pub generation: Generation,
    pub original: Original<'a>,
    pub target: Target<'a>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Requirement<'a> {
    pub name: &'a str,
    pub version: &'a str,
}

/// Versions are minima on the manifest and verified maxima on the host.
#[derive(Clone, Copy, Default)]
pub struct Capabilities<'a> {
    pub requirements: &'a [Requirement<'a>],
    pub commands: &'a [&'a str],
    pub task_panes: &'a [&'a str],
    pub permissions: &'a [&'a str],
    pub lifecycle_hooks: &'a [&'a str],
}

/// The decoder must reject fallback fields and supply the digest of the
/// original bytes independently of any manifest-declared values.
#[derive(Clone, Copy)]
pub struct Manifest<'a> {
    pub kind: &'a str,
    pub original: Original<'a>,
    pub host: Host,
    pub min_host_version: &'a str,
    pub required: Capabilities<'a>,
}

#[derive(Clone, Copy)]
pub struct Profile<'a> {
    pub target: Target<'a>,
    pub verified: Capabilities<'a>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry<'a> {
    Command(&'a str),
    TaskPane(&'a str),
    LifecycleHook(&'a str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gap<'a> {
    Host {
        required: Host,
        actual: Host,
    },
    HostVersion {
        minimum: &'a str,
        actual: &'a str,
    },
    UnverifiedBuild(Target<'a>),
    Requirement {
        required: Requirement<'a>,
        available: Option<&'a str>,
    },
    Entry(Entry<'a>),
    Permission(&'a str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Supported,
    Partial,
    Unsupported,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    NotOriginal,
    InvalidSource,
    InvalidVersion,
    InvalidIdentifier,
    Duplicate,
    Limit,
    WrongScope,
    Unsupported,
    Permissions,
    Disabled,
    Revoked,
    Uninstalled,
    Closed,
    Undeclared,
}

fn identifier(id: &str) -> Result<(), Error> {
    if id.len() > MAX_ID_BYTES {
        return Err(Error::Limit);
    }
    let mut bytes = id.bytes();
    if !bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
        || !bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
    {
        return Err(Error::InvalidIdentifier);
    }
    Ok(())
}

fn identifiers<'a>(ids: &[&'a str]) -> Result<BTreeSet<&'a str>, Error> {
    if ids.len() > MAX_IDS {
        return Err(Error::Limit);
    }
    let mut seen = BTreeSet::new();
    for id in ids {
        identifier(id)?;
        if !seen.insert(*id) {
            return Err(Error::Duplicate);
        }
    }
    Ok(seen)
}

fn source(url: &str) -> Result<(), Error> {
    if url.len() > MAX_SOURCE_BYTES {
        return Err(Error::Limit);
    }
    let (scheme, rest) = url
        .split_at_checked("https://".len())
        .ok_or(Error::InvalidSource)?;
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .ok_or(Error::InvalidSource)?;
    if !scheme.eq_ignore_ascii_case("https://")
        || authority.is_empty()
        || authority.contains('@')
        || url.contains('\\')
        || url.chars().any(char::is_whitespace)
        || !ssrf::valid_url(url)
    {
        return Err(Error::InvalidSource);
    }
    Ok(())
}

// One to four decimal components of at most nine digits each. Keep the
// original spelling for build identity, padding only for minimum comparisons.
fn version(raw: &str) -> Result<[u32; 4], Error> {
    if raw.len() > 39 {
        return Err(Error::InvalidVersion);
    }
    let mut parts = raw.split('.');
    let mut result = [0; 4];
    for slot in &mut result {
        let Some(part) = parts.next() else { break };
        if !(1..=9).contains(&part.len()) || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::InvalidVersion);
        }
        *slot = part.parse().map_err(|_| Error::InvalidVersion)?;
    }
    if parts.next().is_some() {
        return Err(Error::InvalidVersion);
    }
    Ok(result)
}

impl<'a> Capabilities<'a> {
    fn validate(self) -> Result<(), Error> {
        if self.requirements.len() > MAX_IDS {
            return Err(Error::Limit);
        }
        let mut seen = BTreeSet::new();
        for set in self.requirements {
            identifier(set.name)?;
            version(set.version)?;
            if !seen.insert(set.name) {
                return Err(Error::Duplicate);
            }
        }
        for ids in [
            self.commands,
            self.task_panes,
            self.permissions,
            self.lifecycle_hooks,
        ] {
            identifiers(ids)?;
        }
        Ok(())
    }

    fn entries(self) -> impl Iterator<Item = Entry<'a>> {
        self.commands
            .iter()
            .copied()
            .map(Entry::Command)
            .chain(self.task_panes.iter().copied().map(Entry::TaskPane))
            .chain(
                self.lifecycle_hooks
                    .iter()
                    .copied()
                    .map(Entry::LifecycleHook),
            )
    }

    fn supports(self, entry: Entry<'_>) -> bool {
        match entry {
            Entry::Command(id) => self.commands.contains(&id),
            Entry::TaskPane(id) => self.task_panes.contains(&id),
            Entry::LifecycleHook(id) => self.lifecycle_hooks.contains(&id),
        }
    }
}

/// Immutable and single-use. Matched entries are diagnostic until approval.
pub struct Review<'a> {
    scope: Scope<'a>,
    manifest: Manifest<'a>,
    status: Status,
    matched: Vec<Entry<'a>>,
    gaps: Vec<Gap<'a>>,
}

/// Supply only the profile selected by the trusted shell. Never infer support
/// from the manifest itself, a different app or a nearby build.
pub fn inspect<'a>(
    scope: Scope<'a>,
    manifest: Manifest<'a>,
    profile: Option<Profile<'a>>,
) -> Result<Review<'a>, Error> {
    if manifest.kind != "office-js" || manifest.original.sha256 == Digest([0; 32]) {
        return Err(Error::NotOriginal);
    }
    identifier(manifest.original.id)?;
    source(manifest.original.source)?;
    version(manifest.original.version)?;
    if scope.tenant_id <= 0 || scope.generation.0 == 0 || scope.original != manifest.original {
        return Err(Error::WrongScope);
    }
    let actual = scope.target;
    let build = version(actual.build)?;
    let minimum = version(manifest.min_host_version)?;
    let required = manifest.required;
    required.validate()?;
    let mut review = Review {
        scope,
        manifest,
        status: Status::Unsupported,
        matched: Vec::new(),
        gaps: Vec::new(),
    };
    if manifest.host != actual.host {
        review.gaps.push(Gap::Host {
            required: manifest.host,
            actual: actual.host,
        });
    } else if build < minimum {
        review.gaps.push(Gap::HostVersion {
            minimum: manifest.min_host_version,
            actual: actual.build,
        });
    } else if let Some(profile) = profile.filter(|p| p.target == actual) {
        let verified = profile.verified;
        verified.validate()?;
        let mut matched = false;
        for &set in required.requirements {
            let available = verified
                .requirements
                .iter()
                .find(|s| s.name == set.name)
                .map(|s| s.version);
            let minimum = version(set.version)?;
            if available
                .map(version)
                .transpose()?
                .is_some_and(|v| v >= minimum)
            {
                matched = true;
            } else {
                review.gaps.push(Gap::Requirement {
                    required: set,
                    available,
                });
            }
        }
        for entry in required.entries() {
            if verified.supports(entry) {
                review.matched.push(entry);
                matched = true;
            } else {
                review.gaps.push(Gap::Entry(entry));
            }
        }
        for &permission in required.permissions {
            if verified.permissions.contains(&permission) {
                matched = true;
            } else {
                review.gaps.push(Gap::Permission(permission));
            }
        }
        if review.gaps.is_empty() {
            review.status = Status::Supported;
        } else if matched {
            review.status = Status::Partial;
        }
    } else {
        review.gaps.push(Gap::UnverifiedBuild(actual));
    }
    Ok(review)
}

/// Fresh host facts for each operation. Missing or indeterminate authority
/// must be supplied as Revoked, including sign-out.
#[derive(Clone, Copy)]
pub enum Access<'a> {
    Granted {
        scope: Scope<'a>,
        permissions: &'a [&'a str],
    },
    Disabled,
    Revoked,
    Uninstalled,
}

impl<'a> Review<'a> {
    pub fn manifest(&self) -> Manifest<'a> {
        self.manifest
    }

    pub fn status(&self) -> Status {
        self.status
    }

    pub fn matched(&self) -> &[Entry<'a>] {
        &self.matched
    }

    pub fn gaps(&self) -> &[Gap<'a>] {
        &self.gaps
    }

    fn authorize(&self, access: Access<'_>) -> Result<(), Error> {
        let (scope, permissions) = match access {
            Access::Granted { scope, permissions } => (scope, permissions),
            Access::Disabled => return Err(Error::Disabled),
            Access::Revoked => return Err(Error::Revoked),
            Access::Uninstalled => return Err(Error::Uninstalled),
        };
        if scope != self.scope {
            return Err(Error::WrongScope);
        }
        let granted = identifiers(permissions)?;
        let expected = self.manifest.required.permissions;
        if expected.len() != granted.len() || !expected.iter().all(|p| granted.contains(p)) {
            return Err(Error::Permissions);
        }
        Ok(())
    }

    pub fn approve(self, access: Access<'_>) -> Result<Session<'a>, Error> {
        if self.status != Status::Supported {
            return Err(Error::Unsupported);
        }
        self.authorize(access)?;
        Ok(Session {
            review: self,
            active: Some(Arc::new(())),
        })
    }
}

/// The session is the sole strong owner. Dropping it or losing access closes
/// all entries and queued events together. Drop a handle to close just that entry.
pub struct Session<'a> {
    review: Review<'a>,
    active: Option<Arc<()>>,
}

pub struct Handle<'a> {
    entry: Entry<'a>,
    session: Weak<()>,
}

impl<'a> Handle<'a> {
    pub fn entry(&self) -> Entry<'a> {
        self.entry
    }

    pub fn is_closed(&self) -> bool {
        self.session.strong_count() == 0
    }
}

impl<'a> Session<'a> {
    /// Apply changes immediately, including while idle. Any failure is terminal.
    pub fn refresh(&mut self, access: Access<'_>) -> Result<(), Error> {
        if self.active.is_none() {
            return Err(Error::Closed);
        }
        if let Err(error) = self.review.authorize(access) {
            self.active = None;
            return Err(error);
        }
        Ok(())
    }

    pub fn begin(&mut self, access: Access<'_>, entry: Entry<'_>) -> Result<Handle<'a>, Error> {
        self.refresh(access)?;
        let (Entry::Command(id) | Entry::TaskPane(id) | Entry::LifecycleHook(id)) = entry;
        identifier(id)?;
        let active = self.active.as_ref().ok_or(Error::Closed)?;
        let declared = self
            .review
            .matched
            .iter()
            .copied()
            .find(|e| *e == entry)
            .ok_or(Error::Undeclared)?;
        if Arc::weak_count(active) >= MAX_PENDING {
            return Err(Error::Limit);
        }
        Ok(Handle {
            entry: declared,
            session: Arc::downgrade(active),
        })
    }

    /// Repeat before every read and before delivering a pending event.
    /// This check never replaces the data owner's authorization.
    pub fn recheck(&mut self, access: Access<'_>, handle: &Handle<'_>) -> Result<(), Error> {
        self.refresh(access)?;
        let active = self.active.as_ref().ok_or(Error::Closed)?;
        if !handle.session.ptr_eq(&Arc::downgrade(active)) {
            return Err(Error::Closed);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
