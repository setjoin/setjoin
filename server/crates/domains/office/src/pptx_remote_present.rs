//! D18 in-process broadcast policy. The trusted host supplies authenticated
//! principals and a pinned deck with its complete review threads. Check each
//! delivery through [Broadcast::view], including queued frames and retries.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use setjoin_contracts::ids::{ActorId, MailboxId, NodeId, SpaceId, VersionId};
use setjoin_presentation_format::{
    courseware::MAX_TEXT_BYTES,
    presenter_notes_isolator::{project_audience, ProjectionError, ProjectionRole},
    review::CommentThread,
    AudienceSlide, SlideshowDeck,
};

pub const MAX_VIEWERS: usize = 1_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope {
    pub tenant_id: MailboxId,
    pub space_id: SpaceId,
    pub deck_id: NodeId,
    pub version_id: VersionId,
    pub session_id: [u8; 16],
}

/// The tenant and actor come from authentication, never request fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Principal {
    pub scope: Scope,
    pub actor: ActorId,
}

/// One process-local capability per admission. Clones share the same lifetime
/// of access. The host keeps a copy for targeted kicks.
#[derive(Clone)]
pub struct ViewerToken(Arc<Principal>);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ViewerMode {
    #[default]
    FollowPresenter,
    /// Zero-based index in the visible audience projection.
    BrowseLocal(usize),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ViewerRequest {
    pub mode: ViewerMode,
    pub include_speaker_notes: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidSession,
    InvalidViewerLimit,
    Projection(ProjectionError),
    Denied,
    AlreadyAdmitted,
    Full,
    SlideOutOfRange,
    Ended,
}

pub struct Broadcast {
    presenter: Principal,
    slides: Vec<AudienceSlide>,
    current: usize,
    viewer_limit: usize,
    viewers: BTreeMap<ActorId, ViewerToken>,
    allow_browse: bool,
    ended: bool,
}

impl Broadcast {
    /// The host verifies presentation rights and assigns a fresh session ID.
    /// Keep only public, visible slides. Projection rejects empty, all-hidden
    /// and oversized decks as well as public text containing private lines.
    pub fn start(
        presenter: Principal,
        deck: &SlideshowDeck,
        threads: &BTreeMap<u32, CommentThread>,
        viewer_limit: usize,
    ) -> Result<Self, Error> {
        if presenter.scope.session_id == [0; 16] {
            return Err(Error::InvalidSession);
        }
        if !(1..=MAX_VIEWERS).contains(&viewer_limit) {
            return Err(Error::InvalidViewerLimit);
        }
        let slides = project_audience(ProjectionRole::Audience, deck, threads, MAX_TEXT_BYTES)
            .map_err(Error::Projection)?;
        Ok(Self {
            presenter,
            slides,
            current: 0,
            viewer_limit,
            viewers: BTreeMap::new(),
            allow_browse: false,
            ended: false,
        })
    }

    fn check_presenter(&self, caller: Principal) -> Result<(), Error> {
        if caller != self.presenter {
            return Err(Error::Denied);
        }
        if self.ended {
            return Err(Error::Ended);
        }
        Ok(())
    }

    pub fn admit(&mut self, caller: Principal, viewer: Principal) -> Result<ViewerToken, Error> {
        self.check_presenter(caller)?;
        if viewer.scope != self.presenter.scope || viewer.actor == self.presenter.actor {
            return Err(Error::Denied);
        }
        if self.viewers.contains_key(&viewer.actor) {
            return Err(Error::AlreadyAdmitted);
        }
        if self.viewers.len() >= self.viewer_limit {
            return Err(Error::Full);
        }
        let token = ViewerToken(Arc::new(viewer));
        self.viewers.insert(viewer.actor, token.clone());
        Ok(token)
    }

    /// Set the absolute broadcast position. Repeated commands are idempotent.
    pub fn advance(&mut self, caller: Principal, index: usize) -> Result<(), Error> {
        self.check_presenter(caller)?;
        if index >= self.slides.len() {
            return Err(Error::SlideOutOfRange);
        }
        self.current = index;
        Ok(())
    }

    pub fn set_browsing(&mut self, caller: Principal, allowed: bool) -> Result<(), Error> {
        self.check_presenter(caller)?;
        self.allow_browse = allowed;
        Ok(())
    }

    fn check_token(&self, token: &ViewerToken) -> Result<(), Error> {
        // Allocation identity distinguishes re-admissions and even separate
        // broadcast instances created with identical scope and actor IDs.
        match self.viewers.get(&token.0.actor) {
            Some(live) if Arc::ptr_eq(&live.0, &token.0) => Ok(()),
            _ => Err(Error::Denied),
        }
    }

    /// Local browsing is selected per read and never moves the shared cursor.
    /// On denial withhold the frame. FollowPresenter always resolves afresh.
    pub fn view(
        &self,
        viewer: Principal,
        token: &ViewerToken,
        request: ViewerRequest,
    ) -> Result<&AudienceSlide, Error> {
        if viewer != *token.0 || request.include_speaker_notes {
            return Err(Error::Denied);
        }
        self.check_token(token)?;
        let index = match request.mode {
            ViewerMode::FollowPresenter => self.current,
            ViewerMode::BrowseLocal(index) if self.allow_browse => index,
            ViewerMode::BrowseLocal(_) => return Err(Error::Denied),
        };
        self.slides.get(index).ok_or(Error::SlideOutOfRange)
    }

    /// A delayed kick for an old admission cannot evict a replacement.
    pub fn kick(&mut self, caller: Principal, token: &ViewerToken) -> Result<(), Error> {
        self.check_presenter(caller)?;
        self.check_token(token)?;
        self.viewers.remove(&token.0.actor);
        Ok(())
    }

    pub fn end(&mut self, caller: Principal) -> Result<(), Error> {
        self.check_presenter(caller)?;
        self.ended = true;
        self.viewers.clear();
        self.slides.clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_presentation_format::{slide_diff::MAX_SLIDES, SlideId, SlideshowSlide};

    fn principal(id: i64) -> Principal {
        Principal {
            scope: Scope {
                tenant_id: MailboxId::new(1).unwrap(),
                space_id: SpaceId::new(2).unwrap(),
                deck_id: NodeId::new(3).unwrap(),
                version_id: VersionId::new(4).unwrap(),
                session_id: [5; 16],
            },
            actor: ActorId::new(id).unwrap(),
        }
    }

    fn deck() -> SlideshowDeck {
        SlideshowDeck::new(vec![
            SlideshowSlide::new(SlideId(256), false, vec!["Intro".into()], "private script"),
            SlideshowSlide::new(SlideId(257), true, vec!["draft".into()], "hidden notes"),
            SlideshowSlide::new(SlideId(258), false, vec!["End".into()], "private cue"),
        ])
    }

    fn start() -> Broadcast {
        Broadcast::start(principal(1), &deck(), &BTreeMap::new(), 2).unwrap()
    }

    const FOLLOW: ViewerRequest = ViewerRequest {
        mode: ViewerMode::FollowPresenter,
        include_speaker_notes: false,
    };

    fn browse(index: usize) -> ViewerRequest {
        ViewerRequest {
            mode: ViewerMode::BrowseLocal(index),
            ..FOLLOW
        }
    }

    #[test]
    fn local_navigation_never_moves_the_broadcast_and_requires_live_permission() {
        let (host, a, b) = (principal(1), principal(2), principal(3));
        let mut show = start();
        let first = show.admit(host, a).unwrap();
        let second = show.admit(host, b).unwrap();
        assert_eq!(ViewerRequest::default(), FOLLOW);
        assert_eq!(show.view(a, &first, browse(1)), Err(Error::Denied));
        show.set_browsing(host, true).unwrap();
        assert_eq!(show.view(a, &first, browse(1)).unwrap().index, 1);
        assert_eq!(show.view(b, &second, FOLLOW).unwrap().index, 0);
        show.advance(host, 1).unwrap();
        show.advance(host, 1).unwrap();
        assert_eq!(show.view(a, &first, browse(0)).unwrap().index, 0);
        assert_eq!(show.view(b, &second, FOLLOW).unwrap().index, 1);
        show.set_browsing(host, false).unwrap();
        assert_eq!(show.view(a, &first, browse(0)), Err(Error::Denied));
        assert_eq!(show.view(a, &first, FOLLOW).unwrap().index, 1);
    }

    #[test]
    fn private_content_and_hidden_positions_are_never_delivered() {
        let (host, viewer) = (principal(1), principal(2));
        let mut show = start();
        let token = show.admit(host, viewer).unwrap();
        show.set_browsing(host, true).unwrap();
        for (index, id, text) in [(0, 256, "Intro"), (1, 258, "End")] {
            show.advance(host, index).unwrap();
            for request in [FOLLOW, browse(index)] {
                assert_eq!(
                    show.view(viewer, &token, request),
                    Ok(&AudienceSlide {
                        index,
                        slide_id: SlideId(id),
                        lines: vec![text.into()],
                    })
                );
                let private = ViewerRequest {
                    include_speaker_notes: true,
                    ..request
                };
                assert_eq!(show.view(viewer, &token, private), Err(Error::Denied));
            }
        }
        for index in [2, usize::MAX] {
            assert_eq!(show.advance(host, index), Err(Error::SlideOutOfRange));
            assert_eq!(
                show.view(viewer, &token, browse(index)),
                Err(Error::SlideOutOfRange)
            );
        }
        assert_eq!(show.view(viewer, &token, FOLLOW).unwrap().index, 1);

        let leak = SlideshowDeck::new(vec![SlideshowSlide::new(
            SlideId(256),
            false,
            vec!["public private script".into()],
            "private script",
        )]);
        assert_eq!(
            Broadcast::start(host, &leak, &BTreeMap::new(), 1).err(),
            Some(Error::Projection(ProjectionError::PrivateTextCollision))
        );
    }

    #[test]
    fn every_scope_component_and_authenticated_actor_must_match() {
        let (host, viewer, other) = (principal(1), principal(2), principal(3));
        let mut show = start();
        let token = show.admit(host, viewer).unwrap();
        assert_eq!(show.admit(host, host).err(), Some(Error::Denied));
        assert_eq!(show.view(other, &token, FOLLOW), Err(Error::Denied));
        let base = host.scope;
        let mut callers = vec![viewer];
        for scope in [
            Scope {
                tenant_id: MailboxId::new(9).unwrap(),
                ..base
            },
            Scope {
                space_id: SpaceId::new(9).unwrap(),
                ..base
            },
            Scope {
                deck_id: NodeId::new(9).unwrap(),
                ..base
            },
            Scope {
                version_id: VersionId::new(9).unwrap(),
                ..base
            },
            Scope {
                session_id: [9; 16],
                ..base
            },
        ] {
            callers.push(Principal { scope, ..host });
            let foreign = Principal { scope, ..viewer };
            assert_eq!(show.admit(host, foreign).err(), Some(Error::Denied));
            assert_eq!(show.view(foreign, &token, FOLLOW), Err(Error::Denied));
        }
        for caller in callers {
            assert_eq!(show.admit(caller, other).err(), Some(Error::Denied));
            assert_eq!(show.advance(caller, 1), Err(Error::Denied));
            assert_eq!(show.set_browsing(caller, true), Err(Error::Denied));
            assert_eq!(show.kick(caller, &token), Err(Error::Denied));
            assert_eq!(show.end(caller), Err(Error::Denied));
        }
        assert_eq!(show.view(viewer, &token, FOLLOW).unwrap().index, 0);
        assert_eq!(show.view(viewer, &token, browse(1)), Err(Error::Denied));
        show.admit(host, other).unwrap();
        assert_eq!(show.view(other, &token, FOLLOW), Err(Error::Denied));
    }

    #[test]
    fn kick_revokes_all_copies_and_frees_only_one_slot() {
        let (host, a, b) = (principal(1), principal(2), principal(3));
        let mut show = start();
        let first = show.admit(host, a).unwrap();
        let old = first.clone();
        assert_eq!(show.admit(host, a).err(), Some(Error::AlreadyAdmitted));
        let second = show.admit(host, b).unwrap();
        assert_eq!(show.admit(host, principal(4)).err(), Some(Error::Full));
        show.set_browsing(host, true).unwrap();
        assert_eq!(show.view(a, &old, FOLLOW).unwrap().index, 0);
        show.kick(host, &first).unwrap();
        assert_eq!(show.view(a, &old, FOLLOW), Err(Error::Denied));
        assert_eq!(show.view(a, &first, browse(1)), Err(Error::Denied));
        assert_eq!(show.view(b, &second, browse(1)).unwrap().index, 1);
        let fresh = show.admit(host, a).unwrap();
        assert_eq!(show.kick(host, &old), Err(Error::Denied));
        assert_eq!(show.view(a, &old, FOLLOW), Err(Error::Denied));
        assert_eq!(show.view(a, &fresh, FOLLOW).unwrap().index, 0);
    }

    #[test]
    fn end_is_terminal_and_identical_ids_cannot_revive_tokens() {
        let (host, a, b) = (principal(1), principal(2), principal(3));
        let mut show = start();
        let first = show.admit(host, a).unwrap();
        let second = show.admit(host, b).unwrap();
        show.set_browsing(host, true).unwrap();
        let mut parallel = start();
        let live = parallel.admit(host, a).unwrap();
        assert_eq!(parallel.view(a, &first, FOLLOW), Err(Error::Denied));
        assert_eq!(parallel.kick(host, &first), Err(Error::Denied));
        show.end(host).unwrap();
        assert_eq!(show.view(a, &first, FOLLOW), Err(Error::Denied));
        assert_eq!(show.view(b, &second, browse(1)), Err(Error::Denied));
        assert_eq!(show.admit(host, a).err(), Some(Error::Ended));
        assert_eq!(show.advance(host, 0), Err(Error::Ended));
        assert_eq!(show.set_browsing(host, true), Err(Error::Ended));
        assert_eq!(show.kick(host, &first), Err(Error::Ended));
        assert_eq!(show.end(host), Err(Error::Ended));
        assert_eq!(parallel.view(a, &live, FOLLOW).unwrap().index, 0);
        drop(show);
        let mut restarted = start();
        restarted.admit(host, a).unwrap();
        assert_eq!(restarted.view(a, &first, FOLLOW), Err(Error::Denied));
    }

    #[test]
    fn start_enforces_session_capacity_and_projection_limits() {
        let host = principal(1);
        let mut invalid = host;
        invalid.scope.session_id = [0; 16];
        let threads = BTreeMap::new();
        assert_eq!(
            Broadcast::start(invalid, &deck(), &threads, 1).err(),
            Some(Error::InvalidSession)
        );
        for limit in [0, MAX_VIEWERS + 1, usize::MAX] {
            assert_eq!(
                Broadcast::start(host, &deck(), &threads, limit).err(),
                Some(Error::InvalidViewerLimit)
            );
        }
        let hidden = SlideshowSlide::new(SlideId(256), true, vec![], "");
        for empty in [SlideshowDeck::default(), SlideshowDeck::new(vec![hidden])] {
            assert_eq!(
                Broadcast::start(host, &empty, &threads, 1).err(),
                Some(Error::Projection(ProjectionError::InvalidDeck))
            );
        }
        let slides = |count| {
            SlideshowDeck::new(
                (0..count)
                    .map(|i| SlideshowSlide::new(SlideId(256 + i as u32), false, vec![], ""))
                    .collect(),
            )
        };
        let mut show = Broadcast::start(host, &slides(MAX_SLIDES), &threads, MAX_VIEWERS).unwrap();
        show.advance(host, MAX_SLIDES - 1).unwrap();
        assert_eq!(
            Broadcast::start(host, &slides(MAX_SLIDES + 1), &threads, 1).err(),
            Some(Error::Projection(ProjectionError::InputLimit))
        );
    }
}
