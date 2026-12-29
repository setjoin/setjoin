//! F17 Stage A (#1042). One serialized API per authenticated credential and
//! space. The host supplies live authority and complete scoped reads, and
//! serializes disclosure or commit with revocation. No storage or transport.
#![forbid(unsafe_code)]

use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Digest, Generation, NodeId, SpaceId, VersionId};
use sha2::{Digest as _, Sha256};

pub const MAX_PAGE_SIZE: usize = 64;
pub const MAX_FILES: usize = 4096;
/// This in-memory endpoint accepts one Drive chunk, including an empty file.
pub const MAX_UPLOAD_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Denied,
    Revoked,
    Expired,
    Throttled,
    InvalidCursor,
    InvalidSnapshot,
    InvalidSize,
    DigestMismatch,
    InvalidDelta,
    RescanRequired,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Space {
    pub tenant_id: i64,
    pub space_id: SpaceId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileVersion {
    pub space: Space,
    pub node: NodeId,
    pub version: VersionId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    pub space: Space,
    pub actor: ActorId,
    pub generation: Generation,
    /// Stable server-side record ID, never a bearer secret.
    pub credential_id: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    /// Exact revision of the actor's visible projection.
    List {
        revision: u64,
    },
    /// Read the current journal under the same independent List scope.
    Changes,
    Download(FileVersion),
    /// Append a version against this exact base.
    Write(FileVersion),
}

#[derive(Clone, Copy, Default)]
pub struct Scopes {
    pub list: bool,
    pub download: bool,
    pub write: bool,
}

pub enum Rate {
    Charged,
    Throttled { retry_at_secs: u64 },
}

/// Single-use result of a live check. Times are server Unix seconds.
pub struct Grant {
    pub binding: Binding,
    pub operation: Operation,
    pub scopes: Scopes,
    pub now_secs: u64,
    pub expires_at_secs: u64,
    pub revoked: bool,
    pub rate: Rate,
}

pub trait Authority {
    /// Resolve the credential, canonical target, current listing revision,
    /// effective ACL and policy independently of request fields. Return the
    /// resolved operation in the grant. Charge a shared rate slot per call.
    /// Return None on any missing evidence, including a failed rate check.
    fn check_and_charge(&mut self, binding: Binding, operation: Operation) -> Option<Grant>;
}

pub struct FileApi<A> {
    binding: Binding,
    authority: A,
    last_check_secs: u64,
    retry_at_secs: u64,
    retired: Option<Error>,
}

impl<A: Authority> FileApi<A> {
    /// The verified domain and the space owner's tenant must agree.
    pub fn new(
        user: &UserPrincipal,
        space: Space,
        credential_id: u64,
        authority: A,
    ) -> Result<Self, Error> {
        let binding = Binding {
            space,
            actor: user.user(),
            generation: user.generation(),
            credential_id,
        };
        Self::bind(binding, user.domain_id(), authority)
    }

    fn bind(binding: Binding, domain: Option<i64>, authority: A) -> Result<Self, Error> {
        if binding.space.tenant_id <= 0
            || domain != Some(binding.space.tenant_id)
            || binding.credential_id == 0
            || binding.generation.0 == 0
        {
            return Err(Error::Denied);
        }
        Ok(Self {
            binding,
            authority,
            last_check_secs: 0,
            retry_at_secs: 0,
            retired: None,
        })
    }

    fn authorize(&mut self, operation: Operation) -> Result<(), Error> {
        if let Some(reason) = self.retired {
            return Err(reason);
        }
        if let Operation::Download(file) | Operation::Write(file) = operation {
            if file.space != self.binding.space {
                return Err(Error::Denied);
            }
        }
        let grant = self
            .authority
            .check_and_charge(self.binding, operation)
            .ok_or(Error::Denied)?;
        if grant.binding != self.binding || grant.operation != operation {
            return Err(Error::Denied);
        }
        if grant.revoked {
            self.retired = Some(Error::Revoked);
            return Err(Error::Revoked);
        }
        if grant.now_secs >= grant.expires_at_secs {
            self.retired = Some(Error::Expired);
            return Err(Error::Expired);
        }
        if grant.now_secs < self.last_check_secs {
            return Err(Error::Denied);
        }
        self.last_check_secs = grant.now_secs;
        if let Rate::Throttled { retry_at_secs } = grant.rate {
            self.retry_at_secs = self.retry_at_secs.max(retry_at_secs);
            return Err(Error::Throttled);
        }
        if grant.now_secs < self.retry_at_secs {
            return Err(Error::Throttled);
        }
        let allowed = match operation {
            Operation::List { .. } | Operation::Changes => grant.scopes.list,
            Operation::Download(_) => grant.scopes.download,
            Operation::Write(_) => grant.scopes.write,
        };
        if !allowed {
            return Err(Error::Denied);
        }
        Ok(())
    }

    /// Supply the independently resolved immutable original. Once delivered,
    /// plaintext is beyond remote recall, including after credential revocation.
    pub fn download<'a>(
        &mut self,
        requested: FileVersion,
        original: FileVersion,
        bytes: &'a [u8],
    ) -> Result<&'a [u8], Error> {
        self.authorize(Operation::Download(requested))?;
        if original != requested {
            return Err(Error::Denied);
        }
        Ok(bytes)
    }

    /// The reducer still rechecks the actor, grant, base, checkout and quota
    /// at commit. A plan is neither a receipt nor reusable write authority.
    pub fn upload_version<'a>(
        &mut self,
        base: FileVersion,
        size: u64,
        sha256: Digest,
        bytes: &'a [u8],
    ) -> Result<NewVersion<'a>, Error> {
        self.authorize(Operation::Write(base))?;
        if bytes.len() > MAX_UPLOAD_BYTES || size != bytes.len() as u64 {
            return Err(Error::InvalidSize);
        }
        if Digest(Sha256::digest(bytes).into()) != sha256 {
            return Err(Error::DigestMismatch);
        }
        Ok(NewVersion {
            actor: self.binding.actor,
            base,
            sha256,
            bytes,
        })
    }
}

#[must_use]
pub struct NewVersion<'a> {
    pub actor: ActorId,
    pub base: FileVersion,
    pub sha256: Digest,
    pub bytes: &'a [u8],
}

/// A complete, metadata-readable projection in ascending node order. Advance
/// revision on any membership, visibility or content change. Read the journal
/// head in the same snapshot, even when there are no visible files.
pub struct Listing<'a> {
    pub binding: Binding,
    pub revision: u64,
    pub head: i64,
    pub files: &'a [FileVersion],
}

/// Opaque server-side handles. Neither token nor cursor conveys authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChangeToken {
    binding: Binding,
    revision: u64,
    head: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Cursor {
    snapshot: ChangeToken,
    total: usize,
    limit: usize,
    offset: usize,
}

pub struct Page<'a> {
    pub files: &'a [FileVersion],
    pub continuation: Continuation,
}

pub enum Continuation {
    Next(Cursor),
    Complete(Subscription),
}

impl<A: Authority> FileApi<A> {
    pub fn list<'a>(
        &mut self,
        listing: Listing<'a>,
        cursor: Option<Cursor>,
        limit: usize,
    ) -> Result<Page<'a>, Error> {
        self.authorize(Operation::List {
            revision: listing.revision,
        })?;
        if listing.binding != self.binding {
            return Err(Error::Denied);
        }
        if !(1..=MAX_PAGE_SIZE).contains(&limit) {
            return Err(Error::InvalidCursor);
        }
        let files = listing.files;
        if listing.revision == 0 || listing.head < 0 || files.len() > MAX_FILES {
            return Err(Error::InvalidSnapshot);
        }
        if files.iter().any(|f| f.space != self.binding.space) {
            return Err(Error::Denied);
        }
        if files.windows(2).any(|pair| pair[0].node >= pair[1].node) {
            return Err(Error::InvalidSnapshot);
        }
        let snapshot = ChangeToken {
            binding: self.binding,
            revision: listing.revision,
            head: listing.head,
        };
        let offset = if let Some(c) = cursor {
            if c.snapshot != snapshot
                || c.total != files.len()
                || c.limit != limit
                || c.offset == 0
                || c.offset >= files.len()
                || !c.offset.is_multiple_of(limit)
            {
                return Err(Error::InvalidCursor);
            }
            c.offset
        } else {
            0
        };
        let end = (offset + limit).min(files.len());
        let continuation = if end < files.len() {
            Continuation::Next(Cursor {
                snapshot,
                total: files.len(),
                limit,
                offset: end,
            })
        } else {
            Continuation::Complete(Subscription {
                token: snapshot,
                watermark: listing.head,
                needs_rescan: false,
            })
        };
        Ok(Page {
            files: &files[offset..end],
            continuation,
        })
    }
}

/// A wakeup contains no file data. Its sequence is never a checkpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Notification {
    pub token: ChangeToken,
    pub sequence: i64,
}

/// Keep one serialized checkpoint per completed listing and consumer.
pub struct Subscription {
    token: ChangeToken,
    watermark: i64,
    needs_rescan: bool,
}

impl Subscription {
    pub fn token(&self) -> ChangeToken {
        self.token
    }

    pub fn watermark(&self) -> i64 {
        self.watermark
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeltaQuery {
    pub binding: Binding,
    pub after: i64,
    pub limit: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChangeKind {
    Upsert(NodeId),
    Removed(NodeId),
    SpaceChanged,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Change {
    pub space: Space,
    pub sequence: i64,
    pub kind: ChangeKind,
}

/// A complete drive_changes_since result bound at acquisition. The reducer
/// limits the scan before ACL filtering, so even an empty visible page may
/// advance newState (scanned_through). Never infer it from the last row.
#[derive(Debug, Eq, PartialEq)]
pub struct DeltaPage {
    pub query: DeltaQuery,
    pub scanned_through: i64,
    pub has_more: bool,
    pub changes: Vec<Change>,
}

impl DeltaPage {
    fn validate(&self, query: DeltaQuery) -> Result<(), Error> {
        if self.query != query {
            return Err(Error::InvalidDelta);
        }
        let scanned = self
            .scanned_through
            .checked_sub(query.after)
            .and_then(|count| usize::try_from(count).ok())
            .ok_or(Error::InvalidDelta)?;
        if scanned > query.limit
            || (self.has_more && scanned != query.limit)
            || self.changes.len() > scanned
        {
            return Err(Error::InvalidDelta);
        }
        let mut previous = query.after;
        for change in &self.changes {
            if change.space != query.binding.space {
                return Err(Error::Denied);
            }
            if change.sequence <= previous || change.sequence > self.scanned_through {
                return Err(Error::InvalidDelta);
            }
            previous = change.sequence;
        }
        Ok(())
    }
}

impl<A: Authority> FileApi<A> {
    /// Re-query on every wakeup, periodic poll and reconnect. Pass None for
    /// polls and follow-up pages. Return true while another page is due.
    /// Map a pruned journal to RescanRequired and restart with a full list.
    /// The host must atomically apply the page and persist its watermark,
    /// keyed by binding and sequence. Never acknowledge a partial read.
    pub fn reconcile(
        &mut self,
        subscription: &mut Subscription,
        event: Option<Notification>,
        read: impl FnOnce(DeltaQuery) -> Result<DeltaPage, Error>,
        apply: impl FnOnce(&DeltaPage) -> Result<(), Error>,
    ) -> Result<bool, Error> {
        self.authorize(Operation::Changes)?;
        if subscription.token.binding != self.binding
            || event.is_some_and(|e| e.token != subscription.token || e.sequence <= 0)
        {
            return Err(Error::Denied);
        }
        if subscription.needs_rescan {
            return Err(Error::RescanRequired);
        }
        let query = DeltaQuery {
            binding: self.binding,
            after: subscription.watermark,
            limit: MAX_PAGE_SIZE,
        };
        let mut require_rescan = |error: &Error| {
            if *error == Error::RescanRequired {
                subscription.needs_rescan = true;
            }
        };
        let page = read(query).inspect_err(&mut require_rescan)?;
        page.validate(query)?;
        if page.scanned_through != query.after {
            apply(&page).inspect_err(require_rescan)?;
            subscription.watermark = page.scanned_through;
        }
        Ok(page.has_more)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Error::*;

    const ALL: Scopes = Scopes {
        list: true,
        download: true,
        write: true,
    };

    fn binding() -> Binding {
        Binding {
            space: Space {
                tenant_id: 11,
                space_id: SpaceId::new(22).unwrap(),
            },
            actor: ActorId::new(33).unwrap(),
            generation: Generation(4),
            credential_id: 55,
        }
    }

    fn file(id: i64) -> FileVersion {
        FileVersion {
            space: binding().space,
            node: NodeId::new(id).unwrap(),
            version: VersionId::new(id + 100).unwrap(),
        }
    }

    fn listing(files: &[FileVersion]) -> Listing<'_> {
        Listing {
            binding: binding(),
            revision: 1,
            head: 10,
            files,
        }
    }

    fn digest(bytes: &[u8]) -> Digest {
        Digest(Sha256::digest(bytes).into())
    }

    struct Live {
        binding: Binding,
        operation: Option<Operation>,
        scopes: Scopes,
        now: u64,
        revoked: bool,
        retry_at: Option<u64>,
        unavailable: bool,
        calls: usize,
    }

    impl Authority for Live {
        fn check_and_charge(&mut self, _: Binding, operation: Operation) -> Option<Grant> {
            self.calls += 1;
            if self.unavailable {
                return None;
            }
            Some(Grant {
                binding: self.binding,
                operation: self.operation.unwrap_or(operation),
                scopes: self.scopes,
                now_secs: self.now,
                expires_at_secs: 100,
                revoked: self.revoked,
                rate: match self.retry_at {
                    Some(retry_at_secs) => Rate::Throttled { retry_at_secs },
                    None => Rate::Charged,
                },
            })
        }
    }

    fn api() -> FileApi<Live> {
        let live = Live {
            binding: binding(),
            operation: None,
            scopes: ALL,
            now: 50,
            revoked: false,
            retry_at: None,
            unavailable: false,
            calls: 0,
        };
        FileApi::bind(binding(), Some(11), live).unwrap()
    }

    fn subscribe(api: &mut FileApi<Live>) -> Subscription {
        let page = api.list(listing(&[]), None, 1).unwrap();
        assert!(page.files.is_empty());
        let Continuation::Complete(feed) = page.continuation else {
            panic!("empty snapshot must be terminal");
        };
        feed
    }

    fn write(api: &mut FileApi<Live>, base: FileVersion) -> Result<(), Error> {
        api.upload_version(base, 3, digest(b"abc"), b"abc")
            .map(|_| ())
    }

    #[test]
    fn every_scope_combination_is_independent_and_rechecked() {
        let mut api = api();
        for mask in 0..8 {
            let scopes = Scopes {
                list: mask & 1 != 0,
                download: mask & 2 != 0,
                write: mask & 4 != 0,
            };
            api.authority.scopes = scopes;
            let expected = |allowed: bool| if allowed { None } else { Some(Denied) };
            assert_eq!(
                api.list(listing(&[file(1)]), None, 1).err(),
                expected(scopes.list)
            );
            assert_eq!(
                api.download(file(1), file(1), b"abc").err(),
                expected(scopes.download)
            );
            assert_eq!(write(&mut api, file(1)).err(), expected(scopes.write));
        }
        assert_eq!(api.authority.calls, 24);
    }

    #[test]
    fn identity_and_live_grant_must_match_the_entire_binding() {
        let original = binding();
        for domain in [None, Some(0), Some(12)] {
            assert!(matches!(
                FileApi::bind(original, domain, api().authority),
                Err(Denied)
            ));
        }
        for invalid in [
            Binding {
                generation: Generation(0),
                ..original
            },
            Binding {
                credential_id: 0,
                ..original
            },
        ] {
            assert!(matches!(
                FileApi::bind(invalid, Some(11), api().authority),
                Err(Denied)
            ));
        }
        let mut api = api();
        for other in [
            Binding {
                actor: ActorId::new(34).unwrap(),
                ..original
            },
            Binding {
                generation: Generation(5),
                ..original
            },
            Binding {
                credential_id: 56,
                ..original
            },
        ] {
            api.authority.binding = other;
            assert_eq!(api.list(listing(&[]), None, 1).err(), Some(Denied));
            assert_eq!(api.download(file(1), file(1), b"x"), Err(Denied));
            assert_eq!(write(&mut api, file(1)), Err(Denied));
        }
        api.authority.binding = original;
        api.authority.operation = Some(Operation::Download(file(2)));
        assert_eq!(api.download(file(1), file(1), b"x"), Err(Denied));
        assert_eq!(write(&mut api, file(2)), Err(Denied));
        api.authority.operation = Some(Operation::Write(file(1)));
        let newer = FileVersion {
            version: file(2).version,
            ..file(1)
        };
        assert_eq!(write(&mut api, newer), Err(Denied));
        api.authority.operation = None;
        assert_eq!(api.download(file(1), newer, b"x"), Err(Denied));
    }

    fn foreign_spaces() -> [Space; 2] {
        [
            Space {
                tenant_id: 12,
                ..binding().space
            },
            Space {
                space_id: SpaceId::new(23).unwrap(),
                ..binding().space
            },
        ]
    }

    #[test]
    fn same_node_and_version_in_other_tenant_or_space_are_never_accepted() {
        for space in foreign_spaces() {
            let mut api = api();
            let other = FileVersion { space, ..file(2) };
            let rows = [file(1), other];
            assert_eq!(api.list(listing(&rows), None, 1).err(), Some(Denied));
            assert_eq!(api.download(other, other, b"x"), Err(Denied));
            assert_eq!(api.download(file(2), other, b"x"), Err(Denied));
            assert_eq!(write(&mut api, other), Err(Denied));
            api.authority.binding.space = space;
            assert_eq!(write(&mut api, file(2)), Err(Denied));
        }
    }

    #[test]
    fn upload_checks_actual_size_declared_size_and_digest_including_empty_files() {
        let mut api = api();
        let mut bytes = vec![7; MAX_UPLOAD_BYTES];
        for body in [&[][..], bytes.as_slice()] {
            let hash = digest(body);
            let plan = api
                .upload_version(file(1), body.len() as u64, hash, body)
                .unwrap();
            assert_eq!(plan.actor, binding().actor);
            assert_eq!(plan.base, file(1));
            assert_eq!(plan.sha256, hash);
            assert_eq!(plan.bytes, body);
        }
        bytes.push(8);
        assert_eq!(
            api.upload_version(file(1), bytes.len() as u64, Digest([0; 32]), &bytes)
                .err(),
            Some(InvalidSize)
        );
        for size in [0, 2, 4, u64::MAX] {
            assert_eq!(
                api.upload_version(file(1), size, digest(b"abc"), b"abc")
                    .err(),
                Some(InvalidSize)
            );
        }
        assert_eq!(
            api.upload_version(file(1), 3, digest(b"abc"), b"abd").err(),
            Some(DigestMismatch)
        );
    }

    fn next(page: Page<'_>) -> Cursor {
        let Continuation::Next(cursor) = page.continuation else {
            panic!("expected another page");
        };
        cursor
    }

    #[test]
    fn list_has_stable_bounded_pages_and_only_a_terminal_checkpoint() {
        let mut api = api();
        let rows = [file(1), file(2), file(3)];
        let first = api.list(listing(&rows), None, 2).unwrap();
        assert_eq!(first.files, &rows[..2]);
        let cursor = next(first);
        for _ in 0..2 {
            let last = api.list(listing(&rows), Some(cursor), 2).unwrap();
            assert_eq!(last.files, &rows[2..]);
            let Continuation::Complete(feed) = last.continuation else {
                panic!("last page must be terminal");
            };
            assert_eq!(feed.watermark(), 10);
        }
        for limit in [0, MAX_PAGE_SIZE + 1, usize::MAX] {
            assert_eq!(
                api.list(listing(&rows), None, limit).err(),
                Some(InvalidCursor)
            );
        }
        for offset in [0, 1, rows.len(), usize::MAX] {
            let bad = Cursor { offset, ..cursor };
            assert_eq!(
                api.list(listing(&rows), Some(bad), 2).err(),
                Some(InvalidCursor)
            );
        }
        let mut changed = listing(&rows);
        changed.revision += 1;
        assert_eq!(
            api.list(changed, Some(cursor), 2).err(),
            Some(InvalidCursor)
        );
        let mut changed = listing(&rows);
        changed.head += 1;
        assert_eq!(
            api.list(changed, Some(cursor), 2).err(),
            Some(InvalidCursor)
        );
        assert_eq!(
            api.list(listing(&rows), Some(cursor), 1).err(),
            Some(InvalidCursor)
        );
        let mut foreign = cursor;
        foreign.snapshot.binding.credential_id += 1;
        assert_eq!(
            api.list(listing(&rows), Some(foreign), 2).err(),
            Some(InvalidCursor)
        );
    }

    #[test]
    fn a_live_list_scope_cannot_reopen_a_stale_acl_projection() {
        let mut api = api();
        let rows = [file(1), file(2)];
        let cursor = next(api.list(listing(&rows), None, 1).unwrap());
        api.authority.operation = Some(Operation::List { revision: 2 });
        for old in [None, Some(cursor)] {
            assert_eq!(api.list(listing(&rows), old, 1).err(), Some(Denied));
        }
        let mut fresh = listing(&rows[..1]);
        fresh.revision = 2;
        assert_eq!(api.list(fresh, None, 1).unwrap().files, &rows[..1]);
    }

    #[test]
    fn reject_invalid_or_incomplete_snapshots_before_disclosing_any_row() {
        let mut api = api();
        let mut rows: Vec<_> = (1..=MAX_FILES as i64).map(file).collect();
        let page = api.list(listing(&rows), None, MAX_PAGE_SIZE).unwrap();
        assert_eq!(page.files.len(), MAX_PAGE_SIZE);
        rows.push(file(MAX_FILES as i64 + 1));
        assert_eq!(
            api.list(listing(&rows), None, 1).err(),
            Some(InvalidSnapshot)
        );
        for files in [[file(1), file(1)], [file(2), file(1)]] {
            assert_eq!(
                api.list(listing(&files), None, 1).err(),
                Some(InvalidSnapshot)
            );
        }
        let mut invalid = listing(&[]);
        invalid.head = -1;
        assert_eq!(api.list(invalid, None, 1).err(), Some(InvalidSnapshot));
        let mut foreign = listing(&[]);
        foreign.binding.actor = ActorId::new(99).unwrap();
        assert_eq!(api.list(foreign, None, 1).err(), Some(Denied));
    }

    fn refused(api: &mut FileApi<Live>, feed: &mut Subscription, cursor: Cursor, reason: Error) {
        let rows = [file(1), file(2)];
        assert_eq!(
            api.list(listing(&rows), Some(cursor), 1).err(),
            Some(reason)
        );
        assert_eq!(api.download(file(1), file(1), b"abc"), Err(reason));
        assert_eq!(write(api, file(1)), Err(reason));
        let event = Notification {
            token: feed.token(),
            sequence: 11,
        };
        for hint in [None, Some(event)] {
            let result = api.reconcile(
                feed,
                hint,
                |_| panic!("no read on denial"),
                |_| panic!("no apply on denial"),
            );
            assert_eq!(result, Err(reason));
        }
        assert_eq!(feed.watermark(), 10);
    }

    #[test]
    fn revoked_or_expired_credentials_cannot_resume_with_old_authority() {
        for reason in [Revoked, Expired] {
            let mut api = api();
            let rows = [file(1), file(2)];
            let mut feed = subscribe(&mut api);
            let cursor = next(api.list(listing(&rows), None, 1).unwrap());
            api.authority.now = 99;
            let plaintext = api.download(file(1), file(1), b"abc").unwrap().to_vec();
            write(&mut api, file(1)).unwrap();
            if reason == Revoked {
                api.authority.revoked = true;
            } else {
                api.authority.now = 100;
            }
            refused(&mut api, &mut feed, cursor, reason);
            api.authority.revoked = false;
            api.authority.now = 99;
            refused(&mut api, &mut feed, cursor, reason);
            assert_eq!(plaintext.as_slice(), b"abc");
        }
    }

    #[test]
    fn charge_every_retry_and_fail_closed_on_throttle_clock_rollback_or_lookup_failure() {
        let mut api = api();
        let rows = [file(1), file(2)];
        let cursor = next(api.list(listing(&rows), None, 1).unwrap());
        let mut feed = subscribe(&mut api);
        api.authority.retry_at = Some(60);
        refused(&mut api, &mut feed, cursor, Throttled);
        api.authority.retry_at = None;
        api.authority.now = 59;
        refused(&mut api, &mut feed, cursor, Throttled);
        api.authority.now = 60;
        api.authority.unavailable = true;
        refused(&mut api, &mut feed, cursor, Denied);
        api.authority.unavailable = false;
        write(&mut api, file(1)).unwrap();
        api.authority.now = 59;
        refused(&mut api, &mut feed, cursor, Denied);
        api.authority.now = 61;
        api.authority.scopes = Scopes::default();
        refused(&mut api, &mut feed, cursor, Denied);
        assert_eq!(api.authority.calls, 2 + 5 * 5 + 1);
    }

    fn change(sequence: i64) -> Change {
        Change {
            space: binding().space,
            sequence,
            kind: ChangeKind::Upsert(file(1).node),
        }
    }

    fn delta(query: DeltaQuery, through: i64, changes: Vec<Change>) -> DeltaPage {
        DeltaPage {
            query,
            scanned_through: through,
            has_more: false,
            changes,
        }
    }

    #[test]
    fn lost_duplicate_late_and_future_wakeups_always_read_from_the_committed_watermark() {
        let mut api = api();
        api.authority.scopes = Scopes {
            list: true,
            ..Scopes::default()
        };
        let mut feed = subscribe(&mut api);
        let journal = [
            change(11),
            change(12),
            Change {
                kind: ChangeKind::Removed(file(1).node),
                ..change(13)
            },
            Change {
                kind: ChangeKind::SpaceChanged,
                ..change(14)
            },
            change(15),
        ];
        let mut reads = Vec::new();
        let mut delivered = Vec::new();
        let mut commits = Vec::new();
        for (hint, head) in [
            (Some(12), 12),
            (Some(12), 12),
            (Some(11), 13),
            (Some(i64::MAX), 13),
            (None, 15),
            (Some(14), 15),
        ] {
            let event = hint.map(|sequence| Notification {
                token: feed.token(),
                sequence,
            });
            let more = api
                .reconcile(
                    &mut feed,
                    event,
                    |query| {
                        assert_eq!(query.binding, binding());
                        reads.push(query.after);
                        let rows = journal
                            .iter()
                            .copied()
                            .filter(|c| c.sequence > query.after && c.sequence <= head)
                            .collect();
                        Ok(delta(query, head, rows))
                    },
                    |page| {
                        delivered.extend_from_slice(&page.changes);
                        commits.push(page.scanned_through);
                        Ok(())
                    },
                )
                .unwrap();
            assert!(!more);
            assert_eq!(feed.watermark(), head);
        }
        assert_eq!(reads, [10, 12, 12, 13, 13, 15]);
        assert_eq!(commits, [12, 13, 15]);
        assert_eq!(delivered, journal);
        assert_eq!(api.authority.calls, 7);
    }

    #[test]
    fn a_filtered_page_advances_the_scan_and_the_next_page_rechecks_list_scope() {
        let mut api = api();
        let mut feed = subscribe(&mut api);
        let end = 10 + MAX_PAGE_SIZE as i64;
        let more = api.reconcile(
            &mut feed,
            None,
            |query| {
                assert_eq!(query.limit, MAX_PAGE_SIZE);
                let mut page = delta(query, end, vec![]);
                page.has_more = true;
                Ok(page)
            },
            |page| {
                assert!(page.changes.is_empty());
                Ok(())
            },
        );
        assert_eq!(more, Ok(true));
        assert_eq!(feed.watermark(), end);
        api.authority.scopes.list = false;
        let denied = api.reconcile(&mut feed, None, |_| panic!("denied"), |_| panic!("denied"));
        assert_eq!(denied, Err(Denied));
        api.authority.scopes.list = true;
        let done = api.reconcile(
            &mut feed,
            None,
            |query| {
                assert_eq!(query.after, end);
                Ok(delta(query, end + 3, vec![change(end + 2)]))
            },
            |page| {
                assert_eq!(page.changes, [change(end + 2)]);
                Ok(())
            },
        );
        assert_eq!(done, Ok(false));
        assert_eq!(feed.watermark(), end + 3);
    }

    #[test]
    fn invalid_notification_or_foreign_subscription_cannot_trigger_a_read() {
        let mut api = api();
        let mut feed = subscribe(&mut api);
        let mut other = feed.token();
        other.binding.credential_id += 1;
        let mut stale = feed.token();
        stale.revision += 1;
        let token = feed.token();
        for (token, sequence) in [(other, 11), (stale, 11), (token, 0), (token, -1)] {
            let event = Notification { token, sequence };
            let result = api.reconcile(
                &mut feed,
                Some(event),
                |_| panic!("read"),
                |_| panic!("apply"),
            );
            assert_eq!(result, Err(Denied));
        }
        feed.token = other;
        assert_eq!(
            api.reconcile(&mut feed, None, |_| panic!("read"), |_| panic!("apply")),
            Err(Denied)
        );
        assert_eq!(feed.watermark(), 10);
    }

    #[test]
    fn rejected_pages_cannot_publish_a_prefix_or_move_the_checkpoint() {
        let mut api = api();
        let mut feed = subscribe(&mut api);
        let q = DeltaQuery {
            binding: binding(),
            after: 10,
            limit: MAX_PAGE_SIZE,
        };
        let mut wrong_actor = q;
        wrong_actor.binding.actor = ActorId::new(34).unwrap();
        for bad in [
            delta(wrong_actor, 11, vec![change(11)]),
            delta(DeltaQuery { after: 9, ..q }, 11, vec![change(11)]),
            delta(q, i64::MIN, vec![]),
            delta(q, 9, vec![]),
            delta(q, 11 + MAX_PAGE_SIZE as i64, vec![]),
            DeltaPage {
                has_more: true,
                ..delta(q, 10, vec![])
            },
            delta(q, 11, vec![change(10)]),
            delta(q, 12, vec![change(11), change(13)]),
            delta(q, 12, vec![change(11), change(11)]),
            delta(q, 12, vec![change(12), change(11)]),
            delta(q, 11, vec![change(11), change(12)]),
        ] {
            assert_eq!(
                api.reconcile(&mut feed, None, |_| Ok(bad), |_| panic!("apply")),
                Err(InvalidDelta)
            );
            assert_eq!(feed.watermark(), 10);
        }
        for space in foreign_spaces() {
            let foreign = Change {
                space,
                ..change(12)
            };
            let bad = delta(q, 12, vec![change(11), foreign]);
            assert_eq!(
                api.reconcile(&mut feed, None, |_| Ok(bad), |_| panic!("apply")),
                Err(Denied)
            );
            assert_eq!(feed.watermark(), 10);
        }
    }

    #[test]
    fn a_pruned_journal_requires_a_fresh_listing_before_reconciliation() {
        let mut api = api();
        let mut feed = subscribe(&mut api);
        let result = api.reconcile(
            &mut feed,
            None,
            |_| Err(RescanRequired),
            |_| panic!("apply"),
        );
        assert_eq!(result, Err(RescanRequired));
        assert_eq!(
            api.reconcile(&mut feed, None, |_| panic!("read"), |_| panic!("apply")),
            Err(RescanRequired)
        );
        assert_eq!(feed.watermark(), 10);
        let mut snapshot = listing(&[]);
        snapshot.head = 100;
        snapshot.revision += 1;
        let page = api.list(snapshot, None, 1).unwrap();
        let Continuation::Complete(mut fresh) = page.continuation else {
            panic!("expected a new baseline");
        };
        let result = api.reconcile(
            &mut fresh,
            None,
            |query| {
                assert_eq!(query.after, 100);
                Ok(delta(query, 101, vec![change(101)]))
            },
            |_| Ok(()),
        );
        assert_eq!(result, Ok(false));
        assert_eq!(fresh.watermark(), 101);
    }

    #[test]
    fn rescan_required_during_apply_blocks_the_old_subscription() {
        let mut api = api();
        let mut feed = subscribe(&mut api);
        let read = |query| Ok(delta(query, 11, vec![change(11)]));
        assert_eq!(
            api.reconcile(&mut feed, None, read, |_| Err(RescanRequired)),
            Err(RescanRequired)
        );
        let mut queried = false;
        assert_eq!(
            api.reconcile(
                &mut feed,
                None,
                |query| {
                    queried = true;
                    read(query)
                },
                |_| Ok(()),
            ),
            Err(RescanRequired)
        );
        assert!(!queried);
        assert_eq!(feed.watermark(), 10);
    }

    #[test]
    fn read_and_apply_failures_leave_the_same_page_due() {
        let mut api = api();
        let mut feed = subscribe(&mut api);
        assert_eq!(
            api.reconcile(&mut feed, None, |_| Err(Unavailable), |_| panic!("apply")),
            Err(Unavailable)
        );
        assert_eq!(feed.watermark(), 10);
        let read = |query: DeltaQuery| {
            assert_eq!(query.after, 10);
            Ok(delta(query, 11, vec![change(11)]))
        };
        assert_eq!(
            api.reconcile(&mut feed, None, read, |_| Err(Unavailable)),
            Err(Unavailable)
        );
        assert_eq!(feed.watermark(), 10);
        assert_eq!(api.reconcile(&mut feed, None, read, |_| Ok(())), Ok(false));
        assert_eq!(feed.watermark(), 11);
    }

    // #966 F06 (#1117). The host supplies the journal and a fallible local mirror.
    #[test]
    fn f06_restores_one_removed_head_after_a_failed_local_write() {
        use crate::sync_restore_history::{
            plan_restore, FileHead, FileScope, FileState, Origin, Protection, RestoreAction,
            RestoreRequest, RestoreSource,
        };

        let mut journal = api();
        let mut downloads = api();
        let original = FileVersion {
            version: VersionId::new(5).unwrap(),
            ..file(1)
        };
        let bytes: &[u8] = b"memo";
        let rows = [original];
        let page = journal.list(listing(&rows), None, 1).unwrap();
        let Continuation::Complete(mut feed) = page.continuation else {
            panic!("one file must complete the listing");
        };
        assert_eq!(page.files, rows);
        let mut mirror = vec![(page.files[0], "memo.txt", bytes)];
        assert_eq!(feed.watermark(), 10);
        journal.authority.operation = Some(Operation::Changes);
        downloads.authority.operation = Some(Operation::Download(original));

        // Undeletion advances the journal while retaining the content version.
        let deleted = FileHead {
            file: FileScope {
                tenant_id: original.space.tenant_id,
                space_id: original.space.space_id.get(),
                file_id: original.node.get(),
            },
            version_id: original.version.get(),
            generation: 2,
            state: FileState::Deleted,
        };
        let request = RestoreRequest {
            file: deleted.file,
            source_version_id: deleted.version_id,
            expected_generation: deleted.generation,
        };
        let source = RestoreSource {
            file: deleted.file,
            version_id: deleted.version_id,
            generation: deleted.generation,
            origin: Origin::RecycleBin {
                deleted_at_secs: 40,
                purge_at_secs: 60,
            },
            sha256: digest(bytes).0,
            protection: Protection {
                delete_protected: false,
                legal_hold: false,
                worm_until_secs: None,
                strong_reference: None,
            },
        };
        let plan = plan_restore(request, source, deleted, bytes, 50).unwrap();
        assert_eq!(plan.action, RestoreAction::Undelete);
        assert_eq!(plan.expected_head, deleted);
        assert_eq!(plan.source, source);
        let restored = FileVersion {
            space: original.space,
            node: NodeId::new(plan.source.file.file_id).unwrap(),
            version: VersionId::new(plan.source.version_id).unwrap(),
        };

        let changes = [
            Change {
                kind: ChangeKind::Removed(original.node),
                ..change(11)
            },
            change(12),
        ];
        let mut reads = Vec::new();
        let mut fail_write = true;
        for (through, expected, watermark, attempts) in [
            (11, Ok(false), 11, 0),
            (12, Err(Unavailable), 11, 1),
            (12, Ok(false), 12, 2),
            (12, Ok(false), 12, 2),
        ] {
            let result = journal.reconcile(
                &mut feed,
                None,
                |query| {
                    reads.push(query.after);
                    let rows = changes
                        .iter()
                        .copied()
                        .filter(|c| c.sequence > query.after && c.sequence <= through)
                        .collect();
                    Ok(delta(query, through, rows))
                },
                |page| {
                    assert_eq!(page.changes.len(), 1);
                    if page.changes[0] == changes[0] {
                        assert_eq!(mirror.pop(), Some((original, "memo.txt", bytes)));
                        return Ok(());
                    }
                    assert_eq!(page.changes, [changes[1]]);
                    assert_eq!(page.changes[0].kind, ChangeKind::Upsert(restored.node));
                    let body = downloads.download(restored, original, bytes)?;
                    assert_eq!(body.len(), 4);
                    assert_eq!(digest(body).0, plan.source.sha256);
                    if std::mem::take(&mut fail_write) {
                        return Err(Unavailable);
                    }
                    mirror.push((restored, "memo.txt", body));
                    Ok(())
                },
            );
            assert_eq!(result, expected);
            assert_eq!(feed.watermark(), watermark);
            assert_eq!(downloads.authority.calls, attempts);
            if watermark == 11 {
                assert!(mirror.is_empty());
            } else {
                assert_eq!(mirror, [(original, "memo.txt", bytes)]);
            }
        }
        assert_eq!(reads, [10, 11, 11, 12]);
        assert_eq!(journal.authority.calls, 5); // Initial listing and four polls.
    }
}
