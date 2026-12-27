//! F17 Stage A (#1042). One in-memory guard per approved app grant.
//! The host supplies independent live authority, resolved targets and complete
//! Drive readbacks. Decisions are single-use checks, never storage credentials.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{ActorId, NodeId, SpaceId, VersionId};
use std::num::NonZeroU64;

/// Use the bounded Drive changes endpoint with this maximum scan size.
pub const PAGE_LIMIT: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Space {
    pub tenant: NonZeroU64,
    pub id: SpaceId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding {
    pub space: Space,
    pub actor: ActorId,
    pub app: NonZeroU64,
    /// Rotate on credential replacement or reauthorization.
    pub epoch: NonZeroU64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Scopes {
    pub list: bool,
    pub download: bool,
    pub write: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grant {
    pub binding: Binding,
    pub scopes: Scopes,
    pub expires_at_secs: u64,
}

/// Only the host can attest to app approval, credential validity and live
/// permissions. Missing evidence must be supplied as a denial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Approved(Grant),
    Denied,
    InvalidCredential,
    Revoked,
    RateLimited,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Live {
    pub now_secs: u64,
    pub access: Access,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    List { folder: Option<NodeId> },
    Download { file: NodeId, version: VersionId },
    UploadVersion { file: NodeId, base: VersionId },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub binding: Binding,
    pub operation: Operation,
}

/// Independent Drive lookup under the live actor, including the containing
/// space, resolved node/version and effective ACL on that object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TargetGrant {
    pub resolved: Request,
    pub capabilities: Scopes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub binding: Binding,
    pub since: i64,
}

/// Discard notification payloads, including sequence numbers, at ingress.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trigger {
    Hint(Binding),
    Poll,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Change {
    pub space: Space,
    pub seq: i64,
    /// None represents a space-wide invalidation.
    pub node: Option<NodeId>,
}

pub enum Readback<'a> {
    HistoryLost,
    Page {
        /// Server newState after scanning, including ACL-hidden rows.
        through: i64,
        has_more: bool,
        visible: &'a [Change],
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    More,
    CaughtUp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    AccessDenied,
    RateLimited,
    Expired,
    Closed,
    ScopeMismatch,
    InvalidPage,
    StaleRead,
    ResyncRequired,
}

#[derive(PartialEq, Eq)]
enum ReadState {
    Idle,
    Reading,
    ResyncRequired,
}

pub struct FileApi {
    grant: Grant,
    last_check_secs: u64,
    closed: bool,
    checkpoint: Checkpoint,
    read: ReadState,
}

impl Live {
    fn approved(self) -> Result<Grant, Error> {
        match self.access {
            Access::Approved(grant) if self.now_secs < grant.expires_at_secs => Ok(grant),
            Access::Approved(_) => Err(Error::Expired),
            Access::RateLimited => Err(Error::RateLimited),
            Access::Denied | Access::InvalidCredential | Access::Revoked => {
                Err(Error::AccessDenied)
            }
        }
    }
}

impl FileApi {
    /// Start from a trusted checkpoint or a verified snapshot head for this
    /// binding. A new grant must independently establish its starting point.
    pub fn open(live: Live, checkpoint: Checkpoint) -> Result<Self, Error> {
        let grant = live.approved()?;
        if checkpoint.binding != grant.binding {
            return Err(Error::ScopeMismatch);
        }
        if checkpoint.since < 0 {
            return Err(Error::InvalidPage);
        }
        Ok(Self {
            grant,
            last_check_secs: live.now_secs,
            closed: false,
            checkpoint,
            read: ReadState::Idle,
        })
    }

    fn recheck(&mut self, live: Live) -> Result<Scopes, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        // Latch any loss of authority, even if the next call replays the
        // original observation or the rate limit subsequently clears.
        self.closed = true;
        let current = live.approved()?;
        if current != self.grant || live.now_secs < self.last_check_secs {
            return Err(Error::AccessDenied);
        }
        self.closed = false;
        self.last_check_secs = live.now_secs;
        Ok(current.scopes)
    }

    /// Resolve the exact target and capability under the verified actor.
    /// Supply None on lookup or ACL failure. For uploads resolve the current
    /// head as the base and compare it again atomically at version save.
    pub fn authorize(
        &mut self,
        live: Live,
        request: Request,
        target: Option<TargetGrant>,
    ) -> Result<(), Error> {
        let scopes = self.recheck(live)?;
        let target = target.ok_or(Error::AccessDenied)?;
        if request.binding != self.grant.binding || target.resolved != request {
            return Err(Error::ScopeMismatch);
        }
        let acl = target.capabilities;
        let allowed = match request.operation {
            Operation::List { .. } => scopes.list && acl.list,
            Operation::Download { .. } => scopes.download && acl.download,
            Operation::UploadVersion { .. } => scopes.write && acl.write,
        };
        allowed.then_some(()).ok_or(Error::AccessDenied)
    }

    /// A duplicate hint returns None. Independent polls can always retry
    /// a lost read at the last accepted checkpoint.
    pub fn plan_read(&mut self, live: Live, trigger: Trigger) -> Result<Option<Checkpoint>, Error> {
        self.require_list(live)?;
        if let Trigger::Hint(binding) = trigger {
            if binding != self.grant.binding {
                return Err(Error::ScopeMismatch);
            }
            if self.read == ReadState::Reading {
                return Ok(None);
            }
        }
        self.read = ReadState::Reading;
        Ok(Some(self.checkpoint))
    }

    fn require_list(&mut self, live: Live) -> Result<(), Error> {
        if !self.recheck(live)?.list {
            return Err(Error::AccessDenied);
        }
        if self.read == ReadState::ResyncRequired {
            return Err(Error::ResyncRequired);
        }
        Ok(())
    }

    /// Bind the complete reply to its actual request, including empty pages.
    /// A failed read or malformed final row cannot consume any of the page.
    pub fn accept(
        &mut self,
        live: Live,
        from: Checkpoint,
        reply: Readback<'_>,
    ) -> Result<Progress, Error> {
        self.require_list(live)?;
        if self.read != ReadState::Reading || from != self.checkpoint {
            return Err(Error::StaleRead);
        }
        let Readback::Page {
            through,
            has_more,
            visible,
        } = reply
        else {
            self.read = ReadState::ResyncRequired;
            return Err(Error::ResyncRequired);
        };
        // Drive advances once per journal row and prunes only prefixes.
        let scanned = through
            .checked_sub(from.since)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or(Error::InvalidPage)?;
        if scanned > PAGE_LIMIT
            || visible.len() > scanned
            || (has_more && (scanned == 0 || through == i64::MAX))
        {
            return Err(Error::InvalidPage);
        }
        let mut previous = from.since;
        for change in visible {
            if change.space != from.binding.space {
                return Err(Error::ScopeMismatch);
            }
            if change.seq <= previous || change.seq > through {
                return Err(Error::InvalidPage);
            }
            previous = change.seq;
        }
        self.checkpoint.since = through;
        self.read = ReadState::Idle;
        Ok(if has_more {
            Progress::More
        } else {
            Progress::CaughtUp
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: Scopes = Scopes {
        list: true,
        download: true,
        write: true,
    };

    fn binding() -> Binding {
        Binding {
            space: Space {
                tenant: NonZeroU64::MIN,
                id: SpaceId::new(2).unwrap(),
            },
            actor: ActorId::new(3).unwrap(),
            app: NonZeroU64::new(4).unwrap(),
            epoch: NonZeroU64::new(5).unwrap(),
        }
    }

    fn live(scopes: Scopes) -> Live {
        Live {
            now_secs: 10,
            access: Access::Approved(Grant {
                binding: binding(),
                scopes,
                expires_at_secs: 20,
            }),
        }
    }

    fn at(since: i64) -> Checkpoint {
        Checkpoint {
            binding: binding(),
            since,
        }
    }

    fn request(operation: Operation) -> Request {
        Request {
            binding: binding(),
            operation,
        }
    }

    fn target(resolved: Request, capabilities: Scopes) -> Option<TargetGrant> {
        Some(TargetGrant {
            resolved,
            capabilities,
        })
    }

    fn change(seq: i64) -> Change {
        Change {
            space: binding().space,
            seq,
            node: Some(NodeId::new(7).unwrap()),
        }
    }

    fn page(through: i64, has_more: bool, visible: &[Change]) -> Readback<'_> {
        Readback::Page {
            through,
            has_more,
            visible,
        }
    }

    #[test]
    fn each_operation_needs_its_own_app_scope_and_object_capability() {
        let file = NodeId::new(7).unwrap();
        let version = VersionId::new(8).unwrap();
        let cases = [
            (
                Operation::List { folder: None },
                Scopes {
                    list: true,
                    ..Scopes::default()
                },
            ),
            (
                Operation::Download { file, version },
                Scopes {
                    download: true,
                    ..Scopes::default()
                },
            ),
            (
                Operation::UploadVersion {
                    file,
                    base: version,
                },
                Scopes {
                    write: true,
                    ..Scopes::default()
                },
            ),
        ];
        for (op, only) in cases {
            let live = live(only);
            let mut api = FileApi::open(live, at(0)).unwrap();
            for (candidate, _) in cases {
                let req = request(candidate);
                let expected = if op == candidate {
                    Ok(())
                } else {
                    Err(Error::AccessDenied)
                };
                assert_eq!(api.authorize(live, req, target(req, ALL)), expected);
            }
            let req = request(op);
            assert_eq!(api.authorize(live, req, None), Err(Error::AccessDenied));
            assert_eq!(
                api.authorize(live, req, target(req, Scopes::default())),
                Err(Error::AccessDenied)
            );
            for trigger in [Trigger::Poll, Trigger::Hint(binding())] {
                assert_eq!(api.plan_read(live, trigger).is_ok(), only.list);
            }
        }
    }

    #[test]
    fn request_lookup_hint_and_checkpoint_must_share_the_entire_binding() {
        let live = live(ALL);
        let mut api = FileApi::open(live, at(0)).unwrap();
        let req = request(Operation::List {
            folder: Some(NodeId::new(7).unwrap()),
        });
        let b = binding();
        let other = NonZeroU64::new(99).unwrap();
        for foreign in [
            Binding {
                space: Space {
                    tenant: other,
                    ..b.space
                },
                ..b
            },
            Binding {
                space: Space {
                    id: SpaceId::new(99).unwrap(),
                    ..b.space
                },
                ..b
            },
            Binding {
                actor: ActorId::new(99).unwrap(),
                ..b
            },
            Binding { app: other, ..b },
            Binding { epoch: other, ..b },
        ] {
            let wrong = Request {
                binding: foreign,
                ..req
            };
            assert_eq!(
                api.authorize(live, req, target(wrong, ALL)),
                Err(Error::ScopeMismatch)
            );
            assert_eq!(
                api.authorize(live, wrong, target(wrong, ALL)),
                Err(Error::ScopeMismatch)
            );
            assert_eq!(
                api.plan_read(live, Trigger::Hint(foreign)),
                Err(Error::ScopeMismatch)
            );
            let checkpoint = Checkpoint {
                binding: foreign,
                since: 0,
            };
            assert_eq!(
                FileApi::open(live, checkpoint).err(),
                Some(Error::ScopeMismatch)
            );
        }
        assert_eq!(api.plan_read(live, Trigger::Hint(b)), Ok(Some(at(0))));
    }

    #[test]
    fn version_checks_reject_substituted_files_and_stale_upload_bases() {
        let live = live(ALL);
        let mut api = FileApi::open(live, at(0)).unwrap();
        let file = NodeId::new(7).unwrap();
        let version = VersionId::new(8).unwrap();
        let download = request(Operation::Download { file, version });
        let wrong = request(Operation::Download {
            file: NodeId::new(9).unwrap(),
            version,
        });
        assert_eq!(
            api.authorize(live, download, target(wrong, ALL)),
            Err(Error::ScopeMismatch)
        );
        let upload = request(Operation::UploadVersion {
            file,
            base: version,
        });
        let newer = request(Operation::UploadVersion {
            file,
            base: VersionId::new(9).unwrap(),
        });
        assert_eq!(
            api.authorize(live, upload, target(newer, ALL)),
            Err(Error::ScopeMismatch)
        );
    }

    #[test]
    fn duplicate_hints_lost_reads_and_missed_hints_converge_by_polling() {
        let live = live(ALL);
        let mut api = FileApi::open(live, at(10)).unwrap();
        let hint = Trigger::Hint(binding());
        assert_eq!(api.plan_read(live, hint), Ok(Some(at(10))));
        assert_eq!(api.plan_read(live, hint), Ok(None));
        assert_eq!(api.plan_read(live, Trigger::Poll), Ok(Some(at(10))));
        // All scanned rows were ACL-hidden. Continue without another hint.
        assert_eq!(
            api.accept(live, at(10), page(13, true, &[])),
            Ok(Progress::More)
        );
        assert_eq!(api.plan_read(live, Trigger::Poll), Ok(Some(at(13))));
        assert_eq!(
            api.accept(live, at(10), page(13, true, &[])),
            Err(Error::StaleRead)
        );
        assert_eq!(
            api.accept(live, at(13), page(17, false, &[change(14), change(16)])),
            Ok(Progress::CaughtUp)
        );
        assert_eq!(api.plan_read(live, hint), Ok(Some(at(17))));
        assert_eq!(
            api.accept(live, at(17), page(17, false, &[])),
            Ok(Progress::CaughtUp)
        );
        assert_eq!(api.plan_read(live, Trigger::Poll), Ok(Some(at(17))));
        assert_eq!(
            api.accept(live, at(17), page(18, false, &[change(18)])),
            Ok(Progress::CaughtUp)
        );
    }

    #[test]
    fn malformed_or_foreign_pages_never_advance_even_after_valid_rows() {
        let live = live(ALL);
        assert_eq!(FileApi::open(live, at(-1)).err(), Some(Error::InvalidPage));
        let mut api = FileApi::open(live, at(5)).unwrap();
        assert_eq!(
            api.accept(live, at(5), page(6, false, &[])),
            Err(Error::StaleRead)
        );
        assert_eq!(api.plan_read(live, Trigger::Poll), Ok(Some(at(5))));
        let too_many = [change(6); 65];
        for invalid in [
            page(i64::MIN, false, &[]),
            page(4, false, &[]),
            page(5, true, &[]),
            page(70, false, &[]),
            page(69, false, &too_many),
            page(8, true, &[change(5)]),
            page(8, false, &[change(6), change(6)]),
            page(8, false, &[change(8), change(7)]),
            page(8, false, &[change(9)]),
        ] {
            assert_eq!(api.accept(live, at(5), invalid), Err(Error::InvalidPage));
        }
        let mut foreign = change(7);
        foreign.space.id = SpaceId::new(99).unwrap();
        let rows = [change(6), foreign];
        assert_eq!(
            api.accept(live, at(5), page(7, false, &rows)),
            Err(Error::ScopeMismatch)
        );
        let mut wrong = at(5);
        wrong.binding.space = foreign.space;
        assert_eq!(
            api.accept(live, wrong, page(7, false, &[])),
            Err(Error::StaleRead)
        );
        assert_eq!(api.plan_read(live, Trigger::Poll), Ok(Some(at(5))));
        assert_eq!(
            api.accept(live, at(5), page(69, false, &[])),
            Ok(Progress::CaughtUp)
        );
    }

    #[test]
    fn missing_history_requires_a_new_snapshot_even_if_a_late_page_arrives() {
        let live = live(ALL);
        let mut api = FileApi::open(live, at(5)).unwrap();
        assert_eq!(api.plan_read(live, Trigger::Poll), Ok(Some(at(5))));
        assert_eq!(
            api.accept(live, at(5), Readback::HistoryLost),
            Err(Error::ResyncRequired)
        );
        assert_eq!(
            api.accept(live, at(5), page(6, false, &[])),
            Err(Error::ResyncRequired)
        );
        assert_eq!(
            api.plan_read(live, Trigger::Poll),
            Err(Error::ResyncRequired)
        );
    }

    #[test]
    fn losing_authority_in_flight_permanently_closes_the_old_guard() {
        let good = live(ALL);
        let mut rotated = binding();
        rotated.epoch = NonZeroU64::new(6).unwrap();
        let replacement = Access::Approved(Grant {
            binding: rotated,
            scopes: ALL,
            expires_at_secs: 20,
        });
        let observed = |access| Live { access, ..good };
        for (observation, error) in [
            (observed(Access::Denied), Error::AccessDenied),
            (observed(Access::Revoked), Error::AccessDenied),
            (observed(Access::InvalidCredential), Error::AccessDenied),
            (observed(Access::RateLimited), Error::RateLimited),
            (observed(replacement), Error::AccessDenied),
            (
                Live {
                    now_secs: 20,
                    ..good
                },
                Error::Expired,
            ),
            (
                Live {
                    now_secs: 9,
                    ..good
                },
                Error::AccessDenied,
            ),
            (
                live(Scopes {
                    write: false,
                    ..ALL
                }),
                Error::AccessDenied,
            ),
        ] {
            let mut api = FileApi::open(good, at(0)).unwrap();
            assert_eq!(api.plan_read(good, Trigger::Poll), Ok(Some(at(0))));
            assert_eq!(
                api.accept(observation, at(0), page(1, false, &[change(1)])),
                Err(error)
            );
            let req = request(Operation::List { folder: None });
            assert_eq!(
                api.authorize(good, req, target(req, ALL)),
                Err(Error::Closed)
            );
            assert_eq!(api.plan_read(good, Trigger::Poll), Err(Error::Closed));
            assert_eq!(
                api.accept(good, at(0), page(1, false, &[])),
                Err(Error::Closed)
            );
        }

        let fresh = observed(replacement);
        let start = Checkpoint {
            binding: rotated,
            since: 0,
        };
        let mut reopened = FileApi::open(fresh, start).unwrap();
        assert_eq!(reopened.plan_read(fresh, Trigger::Poll), Ok(Some(start)));
        assert_eq!(
            reopened.accept(fresh, at(0), page(1, false, &[])),
            Err(Error::StaleRead)
        );
        assert_eq!(
            reopened.accept(fresh, start, page(1, false, &[])),
            Ok(Progress::CaughtUp)
        );
    }
}
