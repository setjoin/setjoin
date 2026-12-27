//! SAML 2.0 Single Logout after pinned signature verification. Serialize all
//! IdPs for a tenant through one guard. Never rotate it to reclaim capacity.
//! The host must durably consume IDs and revoke sessions atomically, and
//! recover those facts across workers/restarts before admitting any traffic.
#![forbid(unsafe_code)]

use super::saml_assertion_window_guard::{SamlProvider, MAX_IDS_PER_TENANT, MAX_SKEW_SECONDS};
use setjoin_contracts::ids::{ActorId, Generation};

const MAX_URL_BYTES: usize = 2048;
pub const MAX_LIFETIME_SECONDS: i64 = 300;
const DAY_SECONDS: i64 = 86_400;

pub type Hash = [u8; 32];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

/// Trusted host adapter. Use `saml_slo_logout_provider!(SloChecks)` in the
/// host with setjoin-authz and the sibling provider's RustCrypto/URL deps.
pub trait SloProvider: SamlProvider {
    type User;

    fn require_direct_user(&self, user: &Self::User, session: &LiveSession) -> bool;
}

/// Reuse the assertion adapter's CtOutput comparisons and canonical
/// url::Host::parse checks. Federation has no direct authz dependency.
#[macro_export]
macro_rules! saml_slo_logout_provider {
    ($name:ident) => {
        $crate::saml_assertion_window_provider!($name);

        impl $crate::saml_slo_logout_guard::SloProvider for $name {
            type User = ::setjoin_authz::principals::UserPrincipal;

            fn require_direct_user(
                &self,
                user: &Self::User,
                session: &$crate::saml_slo_logout_guard::LiveSession,
            ) -> bool {
                user.domain_id() == Some(session.key.tenant_id)
                    && user.user() == session.owner
                    && user.generation() == session.generation
                    && !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none()
            }
        }
    };
}

/// Digests of the exact issuer, qualified NameID and single SessionIndex.
/// Include all NameID qualifiers in an unambiguous encoding before hashing.
#[derive(Clone, Copy)]
pub struct SessionKey {
    pub tenant_id: i64,
    pub idp_hash: Hash,
    pub name_id_hash: Hash,
    pub session_index_hash: Hash,
}

/// Authoritative server lookup. Never project these facts from XML.
#[derive(Clone, Copy)]
pub struct LiveSession {
    pub key: SessionKey,
    pub owner: ActorId,
    pub generation: Generation,
    pub terminated: bool,
}

/// Resolve consumption for this exact issuer and message ID. A pending
/// request belongs to this exact session and permits only a LogoutResponse.
#[derive(Clone, Copy)]
pub struct Expected<'a> {
    pub session: LiveSession,
    pub message_id_hash: Hash,
    pub consumed: bool,
    pub pending_request_hash: Option<Hash>,
    pub audience: &'a str,
    pub destination: &'a str,
}

#[derive(Clone, Copy)]
pub enum Kind {
    LogoutRequest,
    LogoutResponse {
        in_response_to_hash: Hash,
        success: bool,
    },
}

/// Strong signature over the exact SLO message, including its ID, destination,
/// status and correlation fields where present. Require SHA-256 reference
/// digests. Map unsigned, ambiguous or unsupported evidence to None.
#[derive(Clone, Copy)]
pub enum VerifiedSignature {
    RsaSha256,
    EcdsaSha256,
}

/// Project only the signed element. For a response recover the session from
/// the outstanding request, never from unsigned RelayState. Use Unix seconds
/// for IssueInstant and the earliest exclusive deadline (including local TTL).
/// Reject ambiguous or missing bindings before projection.
#[derive(Clone, Copy)]
pub struct Message<'a> {
    pub session: SessionKey,
    pub message_id_hash: Hash,
    pub kind: Kind,
    pub signature: Option<VerifiedSignature>,
    pub audience: &'a str,
    pub destination: &'a str,
    pub issued_at: i64,
    pub not_on_or_after: i64,
}

impl Message<'_> {
    fn fresh(&self, now: i64, skew: i64) -> bool {
        self.issued_at >= 0
            && self
                .not_on_or_after
                .checked_sub(self.issued_at)
                .is_some_and(|ttl| (1..=MAX_LIFETIME_SECONDS).contains(&ttl))
            && now
                .checked_add(skew)
                .is_some_and(|latest| self.issued_at <= latest)
            && self
                .not_on_or_after
                .checked_add(skew)
                .is_some_and(|expiry| now < expiry)
    }
}

struct Consumed {
    idp: Hash,
    message: Hash,
    request: Option<Hash>,
}

/// Non-evicting, tenant-local tombstones. Neither clock changes nor a new
/// principal generation can make the same SAML session reusable.
pub struct SamlSloLogoutGuard<P> {
    tenant_id: i64,
    skew: i64,
    capacity: usize,
    provider: P,
    last_now: i64,
    consumed: Vec<Consumed>,
    terminated: Vec<SessionKey>,
    closed: bool,
}

impl<P: SloProvider> SamlSloLogoutGuard<P> {
    pub fn new(
        tenant_id: i64,
        skew_seconds: i64,
        capacity: usize,
        provider: P,
    ) -> Result<Self, Denied> {
        if tenant_id <= 0
            || !(0..=MAX_SKEW_SECONDS).contains(&skew_seconds)
            || !(1..=MAX_IDS_PER_TENANT).contains(&capacity)
        {
            return Err(Denied);
        }
        let mut consumed = Vec::new();
        let mut terminated = Vec::new();
        consumed.try_reserve_exact(capacity).map_err(|_| Denied)?;
        terminated.try_reserve_exact(capacity).map_err(|_| Denied)?;
        Ok(Self {
            tenant_id,
            skew: skew_seconds,
            capacity,
            provider,
            last_now: 0,
            consumed,
            terminated,
            closed: false,
        })
    }

    fn matches_session(&self, a: SessionKey, b: SessionKey) -> bool {
        a.tenant_id == b.tenant_id
            && self.provider.ct_eq(a.idp_hash, b.idp_hash)
                & self.provider.ct_eq(a.name_id_hash, b.name_id_hash)
                & self
                    .provider
                    .ct_eq(a.session_index_hash, b.session_index_hash)
    }

    fn require_scope(&self, user: &P::User, live: &LiveSession) -> Result<(), Denied> {
        let key = live.key;
        if self.closed
            || key.tenant_id != self.tenant_id
            || live.generation == Generation(0)
            || !self.provider.require_direct_user(user, live)
            || [key.idp_hash, key.name_id_hash, key.session_index_hash]
                .into_iter()
                .any(|hash| self.provider.ct_eq(hash, [0; 32]))
        {
            return Err(Denied);
        }
        Ok(())
    }

    fn used(&self, idp: Hash, id: Hash) -> bool {
        self.consumed.iter().any(|entry| {
            self.provider.ct_eq(entry.idp, idp)
                & (self.provider.ct_eq(entry.message, id)
                    | entry
                        .request
                        .is_some_and(|request| self.provider.ct_eq(request, id)))
        })
    }

    fn observe_termination(&mut self, live: &LiveSession) -> bool {
        if self
            .terminated
            .iter()
            .any(|key| self.matches_session(*key, live.key))
        {
            return true;
        }
        if live.terminated {
            // Losing a confirmed revocation would admit a stale live snapshot.
            if self.terminated.len() >= self.capacity {
                self.closed = true;
            } else {
                self.terminated.push(live.key);
            }
        }
        live.terminated
    }

    /// Additional fence on session reuse, never a substitute for authorization.
    pub fn check_session(&mut self, user: &P::User, live: &LiveSession) -> Result<(), Denied> {
        self.require_scope(user, live)?;
        if self.observe_termination(live) {
            return Err(Denied);
        }
        Ok(())
    }

    fn exact_https(&self, expected: &str, actual: &str) -> bool {
        (1..=MAX_URL_BYTES).contains(&expected.len())
            && expected == actual
            && expected.bytes().all(|b| b.is_ascii_graphic())
            && self.provider.valid_acs(expected)
    }

    /// Check and consume under one lock, with trusted Unix seconds. A fresh
    /// message creates both tombstones only after all checks succeed.
    pub fn consume(
        &mut self,
        user: &P::User,
        expected: &Expected<'_>,
        message: &Message<'_>,
        now: i64,
    ) -> Result<(), Denied> {
        let live = &expected.session;
        self.require_scope(user, live)?;
        if !self.matches_session(live.key, message.session)
            || self.provider.ct_eq(expected.message_id_hash, [0; 32])
            || !self
                .provider
                .ct_eq(expected.message_id_hash, message.message_id_hash)
        {
            return Err(Denied);
        }

        // Observe both independent committed facts even if one is already
        // latched. Neither depends on the incoming signature, clock or policy.
        let revoked = self.observe_termination(live);
        let idp = live.key.idp_hash;
        let id = expected.message_id_hash;
        let replay = self.used(idp, id);
        if expected.consumed && !replay && self.consumed.len() < self.capacity {
            self.consumed.push(Consumed {
                idp,
                message: id,
                request: None,
            });
        }
        // A full nonce bucket permanently rejects all further messages.
        if revoked
            || replay
            || expected.consumed
            || self.consumed.len() >= self.capacity
            || self.terminated.len() >= self.capacity
        {
            return Err(Denied);
        }

        let request = expected.pending_request_hash;
        if request.is_some_and(|hash| self.provider.ct_eq(hash, [0; 32]) || self.used(idp, hash)) {
            return Err(Denied);
        }
        if !(self.last_now..=i64::MAX - DAY_SECONDS).contains(&now)
            || message.signature.is_none()
            || !message.fresh(now, self.skew)
            || !self.exact_https(expected.audience, message.audience)
            || !self.exact_https(expected.destination, message.destination)
        {
            return Err(Denied);
        }
        match (request, message.kind) {
            (None, Kind::LogoutRequest) => {}
            (
                Some(hash),
                Kind::LogoutResponse {
                    in_response_to_hash,
                    success: true,
                },
            ) if !self.provider.ct_eq(hash, id)
                && self.provider.ct_eq(hash, in_response_to_hash) => {}
            _ => return Err(Denied),
        }

        // Both buckets were reserved at construction. No fallible work remains.
        self.consumed.push(Consumed {
            idp,
            message: id,
            request,
        });
        self.terminated.push(live.key);
        self.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[derive(Default)]
    struct Checks {
        urls: Cell<usize>,
    }

    impl SamlProvider for Checks {
        fn sha256(&self, value: &str) -> Hash {
            let hex = setjoin_contracts::command::request_digest_v1(value);
            setjoin_contracts::ids::Digest::from_hex(&hex).unwrap().0
        }

        fn ct_eq(&self, left: Hash, right: Hash) -> bool {
            left == right
        }

        fn valid_acs(&self, url: &str) -> bool {
            self.urls.set(self.urls.get() + 1);
            crate::saml_assertion_window_provider!(@acs url)
        }
    }

    impl SloProvider for Checks {
        type User = (Option<i64>, i64, Generation);

        fn require_direct_user(&self, user: &Self::User, session: &LiveSession) -> bool {
            *user
                == (
                    Some(session.key.tenant_id),
                    session.owner.get(),
                    session.generation,
                )
        }
    }

    const USER: (Option<i64>, i64, Generation) = (Some(1), 7, Generation(1));
    type Guard = SamlSloLogoutGuard<Checks>;

    fn guard(capacity: usize) -> Guard {
        Guard::new(1, 10, capacity, Checks::default()).unwrap()
    }

    fn request(index: u8, id: u8) -> (Expected<'static>, Message<'static>) {
        let key = SessionKey {
            tenant_id: 1,
            idp_hash: [1; 32],
            name_id_hash: [2; 32],
            session_index_hash: [index; 32],
        };
        let expected = Expected {
            session: LiveSession {
                key,
                owner: ActorId::new(7).unwrap(),
                generation: Generation(1),
                terminated: false,
            },
            message_id_hash: [id; 32],
            consumed: false,
            pending_request_hash: None,
            audience: "https://sp.example/entity",
            destination: "https://sp.example/logout",
        };
        let message = Message {
            session: key,
            message_id_hash: expected.message_id_hash,
            kind: Kind::LogoutRequest,
            signature: Some(VerifiedSignature::RsaSha256),
            audience: expected.audience,
            destination: expected.destination,
            issued_at: 100,
            not_on_or_after: 200,
        };
        (expected, message)
    }

    #[test]
    fn rejects_invalid_policy_actor_and_scope_before_recording_anything() {
        for (tenant, skew, cap) in [
            (0, 0, 1),
            (-1, 0, 1),
            (1, -1, 1),
            (1, MAX_SKEW_SECONDS + 1, 1),
            (1, 0, 0),
            (1, 0, MAX_IDS_PER_TENANT + 1),
        ] {
            assert!(Guard::new(tenant, skew, cap, Checks::default()).is_err());
        }
        let mut g = guard(1);
        let (mut e, m) = request(3, 4);
        e.consumed = true;
        e.session.terminated = true;
        for actor in [
            (None, 7, Generation(1)),
            (Some(2), 7, Generation(1)),
            (Some(1), 8, Generation(1)),
            (Some(1), 7, Generation(2)),
        ] {
            assert_eq!(g.consume(&actor, &e, &m, 100), Err(Denied));
        }
        e.session.generation = Generation(0);
        assert_eq!(
            g.consume(&(Some(1), 7, Generation(0)), &e, &m, 100),
            Err(Denied)
        );
        e.session.generation = Generation(1);
        let key = m.session;
        for other in [
            SessionKey {
                tenant_id: 2,
                ..key
            },
            SessionKey {
                idp_hash: [5; 32],
                ..key
            },
            SessionKey {
                name_id_hash: [5; 32],
                ..key
            },
            SessionKey {
                session_index_hash: [5; 32],
                ..key
            },
        ] {
            assert_eq!(
                g.consume(
                    &USER,
                    &e,
                    &Message {
                        session: other,
                        ..m
                    },
                    100
                ),
                Err(Denied)
            );
        }
        assert_eq!(
            g.consume(
                &USER,
                &e,
                &Message {
                    message_id_hash: [5; 32],
                    ..m
                },
                100
            ),
            Err(Denied)
        );
        assert!(g.terminated.is_empty() && g.consumed.is_empty());
        assert_eq!(g.provider.urls.get(), 0);
        assert_eq!(format!("{Denied:?}"), "Denied");
    }

    #[test]
    fn even_matching_zero_digests_are_invalid() {
        let mut g = guard(1);
        let (mut e, mut m) = request(3, 4);
        let key = m.session;
        for zero in [
            SessionKey {
                idp_hash: [0; 32],
                ..key
            },
            SessionKey {
                name_id_hash: [0; 32],
                ..key
            },
            SessionKey {
                session_index_hash: [0; 32],
                ..key
            },
        ] {
            e.session.key = zero;
            m.session = zero;
            assert_eq!(g.consume(&USER, &e, &m, 100), Err(Denied));
        }
        let (e, m) = request(3, 0);
        assert_eq!(g.consume(&USER, &e, &m, 100), Err(Denied));
        assert!(g.terminated.is_empty() && g.consumed.is_empty());
    }

    #[test]
    fn request_terminates_only_the_bound_session_and_burns_id_across_sessions() {
        let mut g = guard(4);
        let (e, m) = request(3, 4);
        assert_eq!(g.check_session(&USER, &e.session), Ok(()));
        assert_eq!(g.consume(&USER, &e, &m, 100), Ok(()));
        assert_eq!(g.check_session(&USER, &e.session), Err(Denied));
        let refreshed = LiveSession {
            generation: Generation(2),
            ..e.session
        };
        let actor = (Some(1), 7, Generation(2));
        assert_eq!(g.check_session(&actor, &refreshed), Err(Denied));
        let checked = g.provider.urls.get();
        for (index, id) in [(3, 4), (3, 5), (6, 4)] {
            let (next, mut msg) = request(index, id);
            msg.issued_at = 900;
            msg.not_on_or_after = 1000;
            for now in [-1, 900, i64::MAX] {
                assert_eq!(g.consume(&USER, &next, &msg, now), Err(Denied));
            }
        }
        assert_eq!(g.provider.urls.get(), checked);
        let (other, msg) = request(6, 5);
        assert_eq!(g.check_session(&USER, &other.session), Ok(()));
        assert_eq!(g.consume(&USER, &other, &msg, 99), Err(Denied));
        assert_eq!(g.consume(&USER, &other, &msg, 100), Ok(()));
    }

    #[test]
    fn committed_evidence_latches_independently_even_on_bad_clock_or_existing_fence() {
        let mut g = guard(5);
        let (mut e, mut m) = request(3, 4);
        e.consumed = true;
        m.signature = None;
        assert_eq!(g.consume(&USER, &e, &m, -1), Err(Denied));
        assert_eq!(g.check_session(&USER, &e.session), Ok(()));
        e.consumed = false;
        e.session.terminated = true;
        assert_eq!(g.consume(&USER, &e, &m, i64::MAX), Err(Denied));
        e.session.terminated = false;
        assert_eq!(g.check_session(&USER, &e.session), Err(Denied));

        let (mut e, m) = request(3, 5);
        e.consumed = true;
        assert_eq!(g.consume(&USER, &e, &m, -1), Err(Denied));
        for id in [4, 5] {
            let (e, m) = request(6, id);
            assert_eq!(g.consume(&USER, &e, &m, 100), Err(Denied));
        }
        assert_eq!(g.last_now, 0);
        assert_eq!(g.provider.urls.get(), 0);
        let (e, m) = request(6, 7);
        assert_eq!(g.consume(&USER, &e, &m, 100), Ok(()));
    }

    #[test]
    fn only_success_bound_to_the_outstanding_request_can_complete_a_response() {
        let mut g = guard(4);
        let (mut e, mut m) = request(3, 4);
        let response = |id, success| Kind::LogoutResponse {
            in_response_to_hash: [id; 32],
            success,
        };
        for (pending, kind) in [
            (None, response(5, true)),
            (Some(5), Kind::LogoutRequest),
            (Some(5), response(6, true)),
            (Some(5), response(5, false)),
            (Some(0), response(0, true)),
            (Some(4), response(4, true)),
        ] {
            e.pending_request_hash = pending.map(|id| [id; 32]);
            m.kind = kind;
            assert_eq!(g.consume(&USER, &e, &m, 100), Err(Denied));
        }
        e.pending_request_hash = Some([5; 32]);
        m.kind = response(5, true);
        m.signature = None;
        assert_eq!(g.consume(&USER, &e, &m, 100), Err(Denied));
        m.signature = Some(VerifiedSignature::EcdsaSha256);
        assert_eq!(g.consume(&USER, &e, &m, 100), Ok(()));
        for id in [4, 5] {
            let (mut next, mut msg) = request(6, 7);
            next.pending_request_hash = Some([id; 32]);
            msg.kind = response(id, true);
            assert_eq!(g.consume(&USER, &next, &msg, 100), Err(Denied));
            let (next, msg) = request(6, id);
            assert_eq!(g.consume(&USER, &next, &msg, 100), Err(Denied));
        }
    }

    #[test]
    fn unsigned_or_invalid_times_never_consume_or_poison_clock() {
        let (e, m) = request(3, 4);
        let mut g = guard(1);
        assert_eq!(
            g.consume(
                &USER,
                &e,
                &Message {
                    signature: None,
                    ..m
                },
                100
            ),
            Err(Denied)
        );
        for (issued_at, not_on_or_after, now) in [
            (0, 1, -1),
            (-1, 100, 0),
            (100, 100, 100),
            (101, 100, 100),
            (0, MAX_LIFETIME_SECONDS + 1, 100),
            (i64::MIN, i64::MAX, 1),
            (100, 200, 89),
            (100, 200, 210),
            (i64::MAX - 100, i64::MAX - 50, i64::MAX - 100),
            (i64::MAX - 10, i64::MAX, i64::MAX),
        ] {
            let bad = Message {
                issued_at,
                not_on_or_after,
                ..m
            };
            assert_eq!(g.consume(&USER, &e, &bad, now), Err(Denied));
        }
        assert_eq!(g.last_now, 0);
        assert_eq!(g.consume(&USER, &e, &m, 90), Ok(()));
        assert_eq!(guard(1).consume(&USER, &e, &m, 209), Ok(()));
        let epoch = Message { issued_at: 0, ..m };
        assert_eq!(guard(1).consume(&USER, &e, &epoch, 0), Ok(()));
    }

    #[test]
    fn audience_and_destination_are_exact_canonical_https_urls() {
        let (e, m) = request(3, 4);
        let mut g = guard(1);
        for bad in [
            Message {
                audience: "https://sp.example/Entity",
                ..m
            },
            Message {
                destination: "https://sp.example/logout/",
                ..m
            },
        ] {
            assert_eq!(g.consume(&USER, &e, &bad, 100), Err(Denied));
        }
        for url in [
            "",
            "http://sp.example/slo",
            "https://sp.example:0/slo",
            "https://user@sp.example/slo",
            "https://sp.example/slo#path",
            "https://sp.example/../slo",
            "https://xn--.example/slo",
            "https://sp.example/\tslo",
            "https://sp.example/\u{202e}",
            "https://sp.example/\u{115f}",
            "https://sp.example/\u{1160}",
            "https://sp.example/\u{3164}",
            "https://sp.example/\u{ffa0}",
            "https://sp.example/\u{fe0f}",
            "https://sp.example/\u{e0fff}",
            &format!("https://sp.example/{}", "a".repeat(MAX_URL_BYTES)),
        ] {
            let bad = Expected { audience: url, ..e };
            assert_eq!(
                g.consume(&USER, &bad, &Message { audience: url, ..m }, 100),
                Err(Denied)
            );
            let bad = Expected {
                destination: url,
                ..e
            };
            assert_eq!(
                g.consume(
                    &USER,
                    &bad,
                    &Message {
                        destination: url,
                        ..m
                    },
                    100
                ),
                Err(Denied)
            );
        }
        assert_eq!(g.consume(&USER, &e, &m, 100), Ok(()));
    }

    #[test]
    fn tenant_capacity_is_shared_between_issuers_without_evicting_fences() {
        let mut g = guard(2);
        let (mut e, mut m) = request(3, 4);
        assert_eq!(g.consume(&USER, &e, &m, 100), Ok(()));
        e.session.key.idp_hash = [9; 32];
        m.session = e.session.key;
        assert_eq!(g.consume(&USER, &e, &m, 100), Ok(()));
        let (mut other, mut msg) = request(5, 6);
        assert_eq!(g.consume(&USER, &other, &msg, 100), Err(Denied));
        assert_eq!(g.consumed.len(), 2);
        assert_eq!(g.terminated.len(), 2);
        assert_eq!(g.check_session(&USER, &e.session), Err(Denied));
        other.session.terminated = true;
        assert_eq!(g.check_session(&USER, &other.session), Err(Denied));
        other.session.terminated = false;
        assert_eq!(g.check_session(&USER, &other.session), Err(Denied));

        let mut second = Guard::new(2, 0, 1, Checks::default()).unwrap();
        other.session.key.tenant_id = 2;
        msg.session = other.session.key;
        let user = (Some(2), 7, Generation(1));
        assert_eq!(guard(1).consume(&user, &other, &msg, 100), Err(Denied));
        assert_eq!(second.consume(&user, &other, &msg, 100), Ok(()));
    }
}
