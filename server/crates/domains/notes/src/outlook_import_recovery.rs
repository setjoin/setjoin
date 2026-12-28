//! In-memory recovery for one staged Outlook package. Keep the owner ledger
//! across batches. A cursor selects work and never confers authority.
#![forbid(unsafe_code)]

use crate::canonical::NotesError;
use crate::hierarchy_cycle_guard::Id;
use crate::outlook_import::plan::{self, Access, Batch, Decision, Error, Ledger, Origin, Target};
use crate::recovery::{PageId, Role};
use crate::shared_notebook_guard::{Attachment, LivePage, Request};
use serde_json::Value;
use setjoin_contracts::json::parse_json;
use sha2::{Digest, Sha256};

/// Definite aborts only. A timeout with an unknown commit outcome stays
/// awaiting confirmation until the caller resolves the original operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WriteFailure {
    Unavailable,
    SerializationFailure,
    Rejected(NotesError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    Record(plan::Failure),
    Conflict,
    LedgerFull,
    Write(WriteFailure),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorClass {
    Retryable,
    Permanent,
}

impl Failure {
    /// Only a confirmed, transient failure can retry unchanged input.
    pub fn class(self) -> ErrorClass {
        match self {
            Self::Write(
                WriteFailure::Unavailable
                | WriteFailure::SerializationFailure
                | WriteFailure::Rejected(NotesError::BlobUnavailable),
            ) => ErrorClass::Retryable,
            _ => ErrorClass::Permanent,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Pending,
    WaitingFor(usize),
    /// Reconcile the existing attempt before deciding whether to retry.
    AwaitingConfirmation,
    Imported(Id),
    Failed(Failure),
    Duplicate,
}

impl Status {
    fn runnable(self) -> bool {
        match self {
            Self::Pending => true,
            Self::Failed(reason) => reason.class() == ErrorClass::Retryable,
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Cursor {
    batch_id: Id,
    attempt: u64,
    /// One-based package position, including invalid records.
    pub ordinal: usize,
    /// SHA-256 of this source record as compact JSON with sorted object keys.
    pub source_digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Item {
    pub cursor: Cursor,
    pub status: Status,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Plan {
    pub items: Vec<Item>,
}

impl Plan {
    /// The earliest unresolved row, even if later attempts already committed.
    /// None means no automatic work remains. Permanent errors stay visible.
    pub fn resume_cursor(&self) -> Option<Cursor> {
        self.items
            .iter()
            .find(|item| item.status.runnable() || item.status == Status::AwaitingConfirmation)
            .map(|item| item.cursor)
    }
}

pub struct Recovery<'a> {
    batch: Batch<'a>,
    rows: Vec<Item>,
}

fn index(ordinal: usize) -> Result<usize, Error> {
    ordinal.checked_sub(1).ok_or(Error::InvalidOrdinal)
}

impl<'a> Recovery<'a> {
    /// Use a unique, trusted batch ID. Keep this state until all uncertain
    /// writes have been reconciled with the authoritative receipts.
    pub fn stage(
        ledger: &'a mut Ledger,
        access: &Access<'_>,
        batch_id: Id,
        origin: Origin,
        raw: &[u8],
    ) -> Result<Self, Error> {
        if batch_id == [0; 16] {
            return Err(Error::InvalidPackage);
        }
        let batch = ledger.stage(access, origin, raw)?;
        // Batch validates the limits first. Its normalized rows omit the raw
        // fields needed to fingerprint rejected and timestamp-only records.
        let mut package: Value = parse_json(raw).map_err(|_| Error::InvalidPackage)?;
        package.sort_all_objects();
        let items = package
            .get("items")
            .and_then(Value::as_array)
            .ok_or(Error::InvalidPackage)?;
        let rows = (1..)
            .zip(items)
            .map(|(ordinal, item)| Item {
                cursor: Cursor {
                    batch_id,
                    attempt: 1,
                    ordinal,
                    source_digest: Sha256::digest(item.to_string().as_bytes()).into(),
                },
                status: Status::Pending,
            })
            .collect();
        Ok(Self { batch, rows })
    }

    /// Recompute duplicate and conflict decisions from confirmed receipts.
    /// The source digest identifies input, while E02 owns source identity.
    pub fn plan(&self, access: &Access<'_>) -> Result<Plan, Error> {
        let decisions = self.batch.plan(access)?;
        if decisions.len() != self.rows.len() {
            return Err(Error::InvalidPackage);
        }
        let mut items = self.rows.clone();
        for (item, decision) in items.iter_mut().zip(decisions) {
            item.status = match decision {
                Decision::Pending(_) | Decision::Imported => item.status,
                Decision::Duplicate => Status::Duplicate,
                Decision::Conflict(_) => Status::Failed(Failure::Conflict),
                Decision::Correct(reason) => Status::Failed(Failure::Record(reason)),
                Decision::LedgerFull => Status::Failed(Failure::LedgerFull),
                Decision::Denied => return Err(Error::Denied),
                Decision::WaitingFor(first) => {
                    // A rejected first create cannot establish a duplicate.
                    // Keep its siblings blocked until a new, corrected batch.
                    let prior = self.rows.get(index(first)?).ok_or(Error::InvalidOrdinal)?;
                    match prior.status {
                        Status::Failed(reason) if reason.class() == ErrorClass::Permanent => {
                            Status::Failed(reason)
                        }
                        _ => Status::WaitingFor(first),
                    }
                }
            };
        }
        Ok(Plan { items })
    }

    fn current(&self, access: &Access<'_>, cursor: Cursor) -> Result<Item, Error> {
        let plan = self.plan(access)?;
        let item = plan
            .items
            .get(index(cursor.ordinal)?)
            .ok_or(Error::InvalidOrdinal)?;
        if item.cursor != cursor {
            return Err(Error::NotPending);
        }
        Ok(*item)
    }

    /// Reserve once before submission. A lost response leaves this attempt
    /// awaiting confirmation, so resuming cannot submit a second create.
    pub fn begin(&mut self, access: &Access<'_>, cursor: Cursor) -> Result<(), Error> {
        if !self.current(access, cursor)?.status.runnable() {
            return Err(Error::NotPending);
        }
        let row = self
            .rows
            .get_mut(index(cursor.ordinal)?)
            .ok_or(Error::InvalidOrdinal)?;
        row.status = Status::AwaitingConfirmation;
        Ok(())
    }

    /// Supply only a confirmed page ID or a definite failure with no write.
    pub fn finish(
        &mut self,
        access: &Access<'_>,
        cursor: Cursor,
        outcome: Result<Id, WriteFailure>,
    ) -> Result<(), Error> {
        let mut item = self.current(access, cursor)?;
        if item.status != Status::AwaitingConfirmation {
            return Err(Error::NotPending);
        }
        let idx = index(cursor.ordinal)?;
        match outcome {
            Ok(page) => {
                let already_used = self.rows.iter().any(|r| r.status == Status::Imported(page));
                if page == [0; 16] || already_used {
                    return Err(Error::InvalidPackage);
                }
                self.batch.record_committed(access, cursor.ordinal)?;
                item.status = Status::Imported(page);
            }
            Err(error) => {
                item.cursor.attempt = cursor.attempt.checked_add(1).ok_or(Error::NotPending)?;
                item.status = Status::Failed(Failure::Write(error));
            }
        }
        *self.rows.get_mut(idx).ok_or(Error::InvalidOrdinal)? = item;
        Ok(())
    }

    /// Check a post-import operation against both the verified importing
    /// owner and the current member acting on the exact committed shared page.
    /// This cannot create membership or promote a reader to editor.
    pub fn authorize_shared(
        &self,
        access: &Access<'_>,
        cursor: Cursor,
        request: Request,
        live: &LivePage<'_>,
        expected_member_version: i64,
        action: SharedAction,
    ) -> Result<(), Error> {
        let item = self.current(access, cursor).map_err(|_| Error::Denied)?;
        let Status::Imported(page) = item.status else {
            return Err(Error::Denied);
        };
        let Some(Target::Section { notebook, section }) = access.owned_target else {
            return Err(Error::Denied);
        };
        if request.scope.owner.tenant != access.scope.tenant_id
            || request.scope.owner.owner != access.scope.owner_id
            || request.scope.notebook_id != notebook
            || request.page.section != section
            || request.page.page != PageId::SharedCopy(page)
            || live
                .member
                .is_none_or(|m| m.version != expected_member_version)
        {
            return Err(Error::Denied);
        }
        match action {
            SharedAction::Grant(Role::Reader) => live.read(request, |_, _| None).map(|_| ()),
            SharedAction::Grant(Role::Editor) => live.edit(request).map(|_| ()),
            SharedAction::Attach {
                file,
                source_digest,
            } => {
                if source_digest != cursor.source_digest
                    || file.scope != request.scope
                    || file.page != request.page
                    || file.id == [0; 16]
                {
                    return Err(Error::Denied);
                }
                live.add_attachment(request)
            }
        }
        .map_err(|_| Error::Denied)
    }
}

/// Resolve the file and its source association independently of the request.
pub enum SharedAction {
    Grant(Role),
    Attach {
        file: Attachment,
        source_digest: [u8; 32],
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical::empty_document;
    use crate::hierarchy_cycle_guard::OwnerScope;
    use crate::notebook_share_cap::Scope;
    use crate::recovery::{Grants, LiveAccess, PageKey, Policy, Protection};
    use crate::shared_copy_acl_guard::{Role as Ceiling, SharedCopy};
    use crate::shared_notebook_guard::{Member, Notebook, Rights, User};
    use crate::uuid_text;
    use serde_json::json;
    use Status::*;

    const SCOPE: Scope = Scope {
        owner: OwnerScope {
            tenant: 7,
            owner: 11,
        },
        notebook_id: [1; 16],
    };
    const SECTION: Id = [2; 16];
    const PAGE: Id = [3; 16];
    const BATCH: Id = [4; 16];
    const MEMBER: User = User { tenant: 7, id: 12 };
    const REQUEST: Request = Request {
        actor: MEMBER,
        scope: SCOPE,
        page: PageKey {
            owner: 11,
            section: SECTION,
            page: PageId::SharedCopy(PAGE),
        },
    };
    const FILE: Attachment = Attachment {
        scope: SCOPE,
        page: REQUEST.page,
        id: [5; 16],
    };

    fn access() -> Access<'static> {
        Access {
            scope: plan::Scope {
                tenant_id: 7,
                owner_id: 11,
            },
            actor_id: 11,
            owned_target: Some(Target::Section {
                notebook: SCOPE.notebook_id,
                section: SECTION,
            }),
            private_originals: &[("account", "a"), ("account", "b")],
            shared_copies: &[],
        }
    }

    fn record(id: &str) -> Value {
        json!({
            "sourceAccountKey": "account", "sourceItemId": id,
            "content": empty_document(), "title": "Note"
        })
    }

    fn stage<'a>(ledger: &'a mut Ledger, items: &[Value]) -> Result<Recovery<'a>, Error> {
        stage_batch(ledger, BATCH, items)
    }

    fn stage_batch<'a>(
        ledger: &'a mut Ledger,
        batch_id: Id,
        items: &[Value],
    ) -> Result<Recovery<'a>, Error> {
        let package = json!({
            "targetMode": "section", "targetNotebookId": uuid_text(SCOPE.notebook_id),
            "targetSectionId": uuid_text(SECTION), "items": items
        });
        Recovery::stage(
            ledger,
            &access(),
            batch_id,
            Origin::PrivateOriginal,
            package.to_string().as_bytes(),
        )
    }

    fn statuses(plan: &Plan) -> Vec<Status> {
        plan.items.iter().map(|item| item.status).collect()
    }

    #[test]
    fn stage_preserves_package_limits_and_one_based_positions() -> Result<(), Error> {
        let owner = access();
        let mut ledger = Ledger::new(owner.scope)?;
        assert!(matches!(
            stage_batch(&mut ledger, [0; 16], &[record("a")]),
            Err(Error::InvalidPackage)
        ));
        assert!(matches!(
            stage(&mut ledger, &[]),
            Err(Error::InvalidPackage)
        ));
        let mut rows = vec![Value::Null; 499];
        rows.push(record("a"));
        let plan = stage(&mut ledger, &rows)?.plan(&owner)?;
        assert_eq!(plan.items.len(), 500);
        assert_eq!(plan.resume_cursor().map(|c| c.ordinal), Some(500));
        rows.push(record("b"));
        assert!(matches!(
            stage(&mut ledger, &rows),
            Err(Error::InvalidPackage)
        ));
        Ok(())
    }

    #[test]
    fn only_confirmation_establishes_duplicates_and_replays() -> Result<(), Error> {
        let owner = access();
        let mut ledger = Ledger::new(owner.scope)?;
        let mut drift = record("a");
        drift["sourceModifiedAt"] = json!("2025-01-01T00:00:00Z");
        let mut changed = record("a");
        changed["title"] = json!("Changed");
        let records = [record("a"), record("a"), drift, changed];
        let mut run = stage(&mut ledger, &records)?;
        let plan = run.plan(&owner)?;
        assert_eq!(plan, run.plan(&owner)?);
        assert_eq!(
            statuses(&plan),
            [Pending, WaitingFor(1), WaitingFor(1), WaitingFor(1)]
        );
        let first = plan.items[0].cursor;
        let second = plan.items[1].cursor;
        assert_eq!(first.source_digest, second.source_digest);
        assert_ne!(first.source_digest, plan.items[2].cursor.source_digest);
        assert_eq!(run.begin(&owner, second), Err(Error::NotPending));
        run.begin(&owner, first)?;
        run.finish(&owner, first, Ok(PAGE))?;
        assert_eq!(run.finish(&owner, first, Ok(PAGE)), Err(Error::NotPending));
        let done = run.plan(&owner)?;
        assert_eq!(
            statuses(&done),
            [
                Imported(PAGE),
                Duplicate,
                Duplicate,
                Failed(Failure::Conflict)
            ]
        );
        assert_eq!(done.resume_cursor(), None);
        assert_eq!(run.begin(&owner, first), Err(Error::NotPending));
        assert_eq!(run.begin(&owner, second), Err(Error::NotPending));

        let replay = stage_batch(&mut ledger, [6; 16], &records)?.plan(&owner)?;
        assert_eq!(
            statuses(&replay),
            [Duplicate, Duplicate, Duplicate, Failed(Failure::Conflict)]
        );
        assert_eq!(replay.resume_cursor(), None);
        Ok(())
    }

    #[test]
    fn resume_reconciles_gaps_and_retries_only_confirmed_failures() -> Result<(), Error> {
        let owner = access();
        let mut ledger = Ledger::new(owner.scope)?;
        let mut run = stage(&mut ledger, &[record("a"), record("b"), record("a")])?;
        let initial = run.plan(&owner)?;
        let first = initial.items[0].cursor;
        let later = initial.items[1].cursor;
        assert_eq!(initial.resume_cursor(), Some(first));
        assert_eq!(run.finish(&owner, first, Ok(PAGE)), Err(Error::NotPending));
        run.begin(&owner, first)?;
        run.begin(&owner, later)?;
        run.finish(&owner, later, Ok([8; 16]))?;
        let interrupted = run.plan(&owner)?;
        assert_eq!(interrupted.resume_cursor(), Some(first));
        assert_eq!(interrupted.items[0].status, AwaitingConfirmation);
        assert_eq!(run.begin(&owner, first), Err(Error::NotPending));
        for invalid in [[0; 16], [8; 16]] {
            assert_eq!(
                run.finish(&owner, first, Ok(invalid)),
                Err(Error::InvalidPackage)
            );
        }
        assert_eq!(run.plan(&owner)?, interrupted);

        let error = WriteFailure::Unavailable;
        run.finish(&owner, first, Err(error))?;
        let failed = run.plan(&owner)?;
        for transient in [
            error,
            WriteFailure::SerializationFailure,
            WriteFailure::Rejected(NotesError::BlobUnavailable),
        ] {
            assert_eq!(Failure::Write(transient).class(), ErrorClass::Retryable);
        }
        assert_eq!(
            statuses(&failed),
            [
                Failed(Failure::Write(error)),
                Imported([8; 16]),
                WaitingFor(1)
            ]
        );
        let retry = failed.resume_cursor().ok_or(Error::NotPending)?;
        assert_eq!(retry.ordinal, 1);
        assert_eq!(retry.source_digest, first.source_digest);
        assert_ne!(retry, first);
        assert_eq!(run.begin(&owner, first), Err(Error::NotPending));
        run.begin(&owner, retry)?;
        assert_eq!(run.finish(&owner, first, Ok(PAGE)), Err(Error::NotPending));
        run.finish(&owner, retry, Ok(PAGE))?;
        let done = run.plan(&owner)?;
        assert_eq!(
            statuses(&done),
            [Imported(PAGE), Imported([8; 16]), Duplicate]
        );
        assert_eq!(done.resume_cursor(), None);
        Ok(())
    }

    #[test]
    fn permanent_errors_remain_visible_without_skipping_the_next_source() -> Result<(), Error> {
        let owner = access();
        let mut ledger = Ledger::new(owner.scope)?;
        let records = [json!({}), record("a"), record("a"), record("b")];
        let mut run = stage(&mut ledger, &records)?;
        let initial = run.plan(&owner)?;
        let bad = initial.items[0].cursor;
        assert_eq!(bad.source_digest, <[u8; 32]>::from(Sha256::digest(b"{}")));
        assert_eq!(run.begin(&owner, bad), Err(Error::NotPending));
        let first = initial.resume_cursor().ok_or(Error::NotPending)?;
        assert_eq!(first.ordinal, 2);
        run.begin(&owner, first)?;
        let error = WriteFailure::Rejected(NotesError::InvalidDocument);
        run.finish(&owner, first, Err(error))?;
        let plan = run.plan(&owner)?;
        let invalid = Failure::Record(plan::Failure::MissingIdentity);
        let rejected = Failure::Write(error);
        assert_eq!(invalid.class(), ErrorClass::Permanent);
        assert_eq!(rejected.class(), ErrorClass::Permanent);
        assert_eq!(
            statuses(&plan),
            [Failed(invalid), Failed(rejected), Failed(rejected), Pending]
        );
        assert_eq!(plan.resume_cursor(), Some(plan.items[3].cursor));
        for item in &plan.items[..3] {
            assert_eq!(run.begin(&owner, item.cursor), Err(Error::NotPending));
        }
        Ok(())
    }

    #[test]
    fn invalid_cursors_and_lost_owner_or_source_grants_cannot_advance() -> Result<(), Error> {
        let owner = access();
        let mut ledger = Ledger::new(owner.scope)?;
        let mut run = stage(&mut ledger, &[record("a")])?;
        let initial = run.plan(&owner)?;
        let cursor = initial.items[0].cursor;
        for ordinal in [0, 2, usize::MAX] {
            let wrong = Cursor { ordinal, ..cursor };
            assert_eq!(run.begin(&owner, wrong), Err(Error::InvalidOrdinal));
        }
        for wrong in [
            Cursor {
                source_digest: [0; 32],
                ..cursor
            },
            Cursor {
                batch_id: [9; 16],
                ..cursor
            },
        ] {
            assert_eq!(run.begin(&owner, wrong), Err(Error::NotPending));
        }
        assert_eq!(run.plan(&owner)?, initial);
        run.begin(&owner, cursor)?;
        let mut foreign = access();
        foreign.scope.tenant_id += 1;
        for denied in [
            foreign,
            Access {
                actor_id: 12,
                ..access()
            },
            Access {
                owned_target: None,
                ..access()
            },
            Access {
                private_originals: &[],
                ..access()
            },
        ] {
            assert_eq!(run.plan(&denied), Err(Error::Denied));
            assert_eq!(run.finish(&denied, cursor, Ok(PAGE)), Err(Error::Denied));
        }
        assert_eq!(run.plan(&owner)?.items[0].status, AwaitingConfirmation);
        run.finish(&owner, cursor, Ok(PAGE))?;
        Ok(())
    }

    fn page_access(role: Role) -> LiveAccess {
        LiveAccess {
            key: REQUEST.page,
            actor: MEMBER.id,
            protection: Protection::Open,
            grants: Grants::from([(MEMBER.id, role)]),
            policy: Policy::Clear,
            readable_mail: Default::default(),
        }
    }

    fn live_page(access: &LiveAccess) -> LivePage<'_> {
        LivePage {
            notebook: Notebook {
                scope: SCOPE,
                shared: true,
                acl_version: 3,
            },
            member: Some(Member {
                scope: SCOPE,
                user: MEMBER,
                rights: Rights {
                    role: access.grants[&MEMBER.id],
                    download: true,
                },
                version: 2,
            }),
            copy: SharedCopy {
                notebook: SCOPE.notebook_id,
                key: REQUEST.page,
                acl_version: 3,
                max_role: Ceiling::Write,
            },
            access,
            author: None,
        }
    }

    fn attach(cursor: Cursor) -> SharedAction {
        SharedAction::Attach {
            file: FILE,
            source_digest: cursor.source_digest,
        }
    }

    #[test]
    fn grants_and_assets_require_a_committed_page_and_current_rights() -> Result<(), Error> {
        let mut ledger = Ledger::new(access().scope)?;
        let mut run = stage(&mut ledger, &[record("a"), record("a")])?;
        let cursor = run.plan(&access())?.items[0].cursor;
        let editor = page_access(Role::Editor);
        let mut live = live_page(&editor);
        let denied = Err(Error::Denied);
        run.begin(&access(), cursor)?;
        assert_eq!(
            run.authorize_shared(&access(), cursor, REQUEST, &live, 2, attach(cursor)),
            denied
        );
        run.finish(&access(), cursor, Ok(PAGE))?;
        let duplicate = run.plan(&access())?.items[1].cursor;
        assert_eq!(
            run.authorize_shared(&access(), duplicate, REQUEST, &live, 2, attach(duplicate)),
            denied
        );
        let check = |view: &LivePage<'_>, action| {
            run.authorize_shared(&access(), cursor, REQUEST, view, 2, action)
        };
        check(&live, SharedAction::Grant(Role::Editor))?;
        check(&live, attach(cursor))?;
        for (file, source_digest) in [
            (FILE, [0; 32]),
            (
                Attachment {
                    id: [0; 16],
                    ..FILE
                },
                cursor.source_digest,
            ),
            (
                Attachment {
                    page: PageKey {
                        page: PageId::SharedCopy([9; 16]),
                        ..FILE.page
                    },
                    ..FILE
                },
                cursor.source_digest,
            ),
        ] {
            let action = SharedAction::Attach {
                file,
                source_digest,
            };
            assert_eq!(check(&live, action), denied);
        }
        live.member.as_mut().ok_or(Error::Denied)?.rights.download = false;
        check(&live, SharedAction::Grant(Role::Editor))?;
        assert_eq!(check(&live, attach(cursor)), denied);

        let reader = page_access(Role::Reader);
        let view = live_page(&reader);
        check(&view, SharedAction::Grant(Role::Reader))?;
        assert_eq!(check(&view, SharedAction::Grant(Role::Editor)), denied);
        assert_eq!(check(&view, attach(cursor)), denied);
        Ok(())
    }

    #[test]
    fn missing_revoked_regranted_or_foreign_members_fail_closed() -> Result<(), Error> {
        let mut ledger = Ledger::new(access().scope)?;
        let mut run = stage(&mut ledger, &[record("a")])?;
        let cursor = run.plan(&access())?.items[0].cursor;
        run.begin(&access(), cursor)?;
        run.finish(&access(), cursor, Ok(PAGE))?;
        let editor = page_access(Role::Editor);
        let mut live = live_page(&editor);
        let denied = |request, view: &LivePage<'_>| {
            for action in [SharedAction::Grant(Role::Reader), attach(cursor)] {
                assert_eq!(
                    run.authorize_shared(&access(), cursor, request, view, 2, action),
                    Err(Error::Denied)
                );
            }
        };
        let member = live.member.take().ok_or(Error::Denied)?;
        denied(REQUEST, &live);
        let foreign = User {
            tenant: 8,
            ..MEMBER
        };
        let other = Scope {
            notebook_id: [9; 16],
            ..SCOPE
        };
        for wrong in [
            Member {
                version: 3,
                ..member
            },
            Member {
                user: foreign,
                ..member
            },
            Member {
                scope: other,
                ..member
            },
        ] {
            live.member = Some(wrong);
            denied(REQUEST, &live);
        }
        live.member = Some(member);
        for (scope, actor) in [(other, MEMBER), (SCOPE, foreign)] {
            let request = Request {
                scope,
                actor,
                ..REQUEST
            };
            denied(request, &live);
        }
        let mut revoked = page_access(Role::Editor);
        revoked.grants.clear();
        live.access = &revoked;
        denied(REQUEST, &live);

        // Even a consistent live page with identical numeric IDs and UUIDs
        // in a second tenant cannot use the importing owner's receipt.
        let mut request = REQUEST;
        request.scope.owner.tenant = foreign.tenant;
        request.actor = foreign;
        let mut foreign_page = live_page(&editor);
        foreign_page.notebook.scope = request.scope;
        foreign_page.member = Some(Member {
            scope: request.scope,
            user: foreign,
            ..member
        });
        let file = Attachment {
            scope: request.scope,
            ..FILE
        };
        let attach = SharedAction::Attach {
            file,
            source_digest: cursor.source_digest,
        };
        for action in [SharedAction::Grant(Role::Editor), attach] {
            assert_eq!(
                run.authorize_shared(&access(), cursor, request, &foreign_page, 2, action),
                Err(Error::Denied)
            );
        }
        Ok(())
    }
}
