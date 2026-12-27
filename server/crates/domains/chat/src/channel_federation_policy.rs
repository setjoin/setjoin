//! In-memory federation gate for one local tenant across its channels.
//! Supply authenticated peer domains and current room grants from the server.
//! Serialize dispatch with revocation. Derive resource scopes from trusted
//! sharing records, never from the requesting peer or the requested channel.
//! An external guest is a remote participant, never a local guest account.
//! This gate cannot override Chat entitlement, membership, history floors or
//! reducer restrictions such as the current text-only federated room rule.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::sync::{mpsc, Arc, Weak};

/// Exact allows bound the number of external organizations across all rooms.
/// Count input entries before normalization so duplicates consume budget too.
pub const MAX_DOMAINS_PER_LIST: usize = 256;
pub const MAX_DOMAIN_BYTES: usize = 253;
pub const MAX_REMOTE_SESSIONS: usize = 4096;
pub const MAX_ATTACHMENTS: usize = 8;
/// Upper bound for the combined size of all attachments on one message.
pub const MAX_ATTACHMENT_BYTES: u64 = 16 * 1024 * 1024;
pub const ALLOWED_MIME_TYPES: [&str; 4] =
    ["image/png", "image/jpeg", "application/pdf", "text/plain"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Disabled,
    InvalidPolicy,
    InvalidDomain,
    LocalDomain,
    Blocked,
    NotAllowed,
    InvalidSession,
    DuplicateSession,
    SessionLimit,
    WrongChannel,
    Forbidden,
    AttachmentLimit,
    MimeDenied,
    DlpDenied,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GuestAccess {
    ReadOnly,
    ReadAndPost,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DlpVerdict {
    Clean { sha256: [u8; 32] },
    Blocked,
    Pending,
    Unavailable,
}

/// The local tenant, authorized external organization and room for one resource.
#[derive(Clone, Copy, Debug)]
pub struct ShareScope<'a> {
    pub local_domain: &'a str,
    pub peer_domain: &'a str,
    pub channel_id: i64,
}

impl ShareScope<'_> {
    fn check(self, expected: ShareScope<'_>) -> Result<(), Denial> {
        // Exact comparison against validated DNS names also rejects malformed scopes.
        if !self
            .local_domain
            .eq_ignore_ascii_case(expected.local_domain)
            || !self.peer_domain.eq_ignore_ascii_case(expected.peer_domain)
            || self.channel_id != expected.channel_id
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Use detected MIME, measured length and the current trusted scanner result
/// for the immutable blob. Never take the verdict from a message payload.
#[derive(Clone, Copy, Debug)]
pub struct Attachment<'a> {
    pub scope: ShareScope<'a>,
    pub mime: &'a str,
    pub bytes: u64,
    pub sha256: [u8; 32],
    pub dlp: DlpVerdict,
}

pub enum Action<'a> {
    /// Live channel access only. Check each replayed row with ReadHistory.
    ReadMessages,
    /// Supply the original message sequence and the current grant's exclusive
    /// floor after applying membership and join-time visibility checks.
    ReadHistory {
        scope: ShareScope<'a>,
        message_seq: i64,
        history_floor_seq: i64,
    },
    PostMessage {
        attachments: &'a [Attachment<'a>],
    },
    UploadToDrive,
    ManageMembers,
    Compliance,
    Retention,
    Admin,
}

/// A server-issued connection ID. The ID alone never authorizes a request.
pub type SessionId = [u8; 16];

pub struct RemoteSession {
    id: SessionId,
    channel_id: i64,
    // A fresh allocation per admission, even for another session of the same peer.
    domain: Arc<str>,
    access: GuestAccess,
}

impl RemoteSession {
    pub fn domain(&self) -> &str {
        &self.domain
    }

    pub fn badge(&self) -> &'static str {
        "External"
    }
}

/// The transport must close when this receiver disconnects. No polling of
/// feature flags or further message traffic is needed to wake a waiter.
pub type Eviction = mpsc::Receiver<Infallible>;

struct Registration {
    session: Weak<str>,
    // Sole sender. Removing this registration disconnects the receiver.
    _liveness: mpsc::SyncSender<Infallible>,
}

pub struct FederationPolicy {
    enabled: bool,
    local: String,
    allowed: BTreeSet<String>,
    blocked: BTreeSet<String>,
    attachment_budget: u64,
    sessions: BTreeMap<SessionId, Registration>,
}

impl FederationPolicy {
    /// Starts disabled. Allow entries are exact. A block also covers children
    /// and always wins. A zero per-message byte budget disables attachments.
    /// Kill the old policy before loading replacement rules, even on failure.
    pub fn new(
        local_domain: &str,
        allowed: &[&str],
        blocked: &[&str],
        attachment_budget: u64,
    ) -> Result<Self, Denial> {
        if allowed.len() > MAX_DOMAINS_PER_LIST
            || blocked.len() > MAX_DOMAINS_PER_LIST
            || attachment_budget > MAX_ATTACHMENT_BYTES
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            enabled: false,
            local: domain(local_domain)?,
            allowed: allowed
                .iter()
                .map(|s| domain(s))
                .collect::<Result<_, _>>()?,
            blocked: blocked
                .iter()
                .map(|s| domain(s))
                .collect::<Result<_, _>>()?,
            attachment_budget,
            sessions: BTreeMap::new(),
        })
    }

    pub fn enable(&mut self) {
        self.enabled = true;
    }

    /// Disable admission and return the number of disconnected registrations
    /// across all channels. Local sessions never enter this registry.
    /// Re-enabling requires fresh joins.
    pub fn kill_switch(&mut self) -> usize {
        self.enabled = false;
        let count = self.sessions.len();
        self.sessions.clear();
        count
    }

    /// Admit only after verifying the peer and its grant for this channel.
    /// Keep the session private to that connection and watch its eviction.
    pub fn admit(
        &mut self,
        id: SessionId,
        channel_id: i64,
        peer_domain: &str,
        access: GuestAccess,
    ) -> Result<(RemoteSession, Eviction), Denial> {
        if !self.enabled {
            return Err(Denial::Disabled);
        }
        if id == [0; 16] || channel_id <= 0 {
            return Err(Denial::InvalidSession);
        }
        let peer = domain(peer_domain)?;
        if peer == self.local {
            return Err(Denial::LocalDomain);
        }
        let mut suffix = peer.as_str();
        loop {
            if self.blocked.contains(suffix) {
                return Err(Denial::Blocked);
            }
            let Some((_, parent)) = suffix.split_once('.') else {
                break;
            };
            suffix = parent;
        }
        if !self.allowed.contains(&peer) {
            return Err(Denial::NotAllowed);
        }
        if self.sessions.len() >= MAX_REMOTE_SESSIONS {
            self.sessions.retain(|_, r| r.session.strong_count() != 0);
        }
        if self
            .sessions
            .get(&id)
            .is_some_and(|r| r.session.strong_count() != 0)
        {
            return Err(Denial::DuplicateSession);
        }
        if self.sessions.len() >= MAX_REMOTE_SESSIONS {
            return Err(Denial::SessionLimit);
        }
        let domain: Arc<str> = Arc::from(peer);
        let (sender, eviction) = mpsc::sync_channel(0);
        self.sessions.insert(
            id,
            Registration {
                session: Arc::downgrade(&domain),
                _liveness: sender,
            },
        );
        Ok((
            RemoteSession {
                id,
                channel_id,
                domain,
                access,
            },
            eviction,
        ))
    }

    // Check allocation identity so stale handles cannot act on a reused ID,
    // including across distinct tenant registries.
    fn registered(&self, session: &RemoteSession) -> bool {
        self.sessions
            .get(&session.id)
            .is_some_and(|entry| entry.session.ptr_eq(&Arc::downgrade(&session.domain)))
    }

    /// Revoke on disconnect or a change to the underlying room grant.
    pub fn revoke(&mut self, session: &RemoteSession) {
        if self.registered(session) {
            self.sessions.remove(&session.id);
        }
    }

    /// Withdraw an exact organization grant across all rooms. Only a replacement
    /// policy can admit this peer again, even after a disable/enable cycle.
    pub fn revoke_peer(&mut self, peer_domain: &str) -> Result<(), Denial> {
        let peer = domain(peer_domain)?;
        self.allowed.remove(&peer);
        self.sessions.retain(|_, entry| {
            entry
                .session
                .upgrade()
                .is_some_and(|live| live.as_ref() != peer.as_str())
        });
        Ok(())
    }

    /// Check at dispatch for each operation. Pass the complete attachment
    /// list so a failed check rejects the entire message.
    pub fn authorize(
        &self,
        session: &RemoteSession,
        channel_id: i64,
        action: Action<'_>,
    ) -> Result<(), Denial> {
        if !self.enabled {
            return Err(Denial::Disabled);
        }
        if !self.registered(session) {
            return Err(Denial::InvalidSession);
        }
        if channel_id != session.channel_id {
            return Err(Denial::WrongChannel);
        }
        let expected = ShareScope {
            local_domain: &self.local,
            peer_domain: session.domain(),
            channel_id,
        };
        match action {
            Action::ReadMessages => Ok(()),
            Action::ReadHistory {
                scope,
                message_seq,
                history_floor_seq,
            } if history_floor_seq >= 0 && message_seq > history_floor_seq => scope.check(expected),
            Action::PostMessage { attachments } if session.access == GuestAccess::ReadAndPost => {
                check_attachments(attachments, self.attachment_budget, expected)
            }
            _ => Err(Denial::Forbidden),
        }
    }
}

// Require DNS host names in ASCII wire form. Reject ambiguous spellings,
// literals, wildcards, ports, empty labels and surrounding whitespace.
fn domain(name: &str) -> Result<String, Denial> {
    if name.len() > MAX_DOMAIN_BYTES
        || !name
            .rsplit_once('.')
            .is_some_and(|(_, tld)| tld.starts_with(|c: char| c.is_ascii_alphabetic()))
        || !name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(Denial::InvalidDomain);
    }
    Ok(name.to_ascii_lowercase())
}

fn check_attachments(
    files: &[Attachment<'_>],
    mut remaining: u64,
    expected: ShareScope<'_>,
) -> Result<(), Denial> {
    if files.len() > MAX_ATTACHMENTS {
        return Err(Denial::AttachmentLimit);
    }
    for file in files {
        file.scope.check(expected)?;
        if file.bytes == 0 {
            return Err(Denial::AttachmentLimit);
        }
        remaining = remaining
            .checked_sub(file.bytes)
            .ok_or(Denial::AttachmentLimit)?;
        if !ALLOWED_MIME_TYPES
            .iter()
            .any(|mime| file.mime.eq_ignore_ascii_case(mime))
        {
            return Err(Denial::MimeDenied);
        }
        // A missing digest represented by zeroes must never match a placeholder scan.
        if file.sha256 == [0; 32]
            || !matches!(file.dlp, DlpVerdict::Clean { sha256 } if sha256 == file.sha256)
        {
            return Err(Denial::DlpDenied);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        check_attachments, Action, Attachment, Denial, DlpVerdict, FederationPolicy,
        GuestAccess::{ReadAndPost, ReadOnly},
        SessionId, ShareScope, MAX_ATTACHMENTS, MAX_DOMAINS_PER_LIST, MAX_DOMAIN_BYTES,
        MAX_REMOTE_SESSIONS,
    };
    use std::sync::mpsc;

    const ID: SessionId = [1; 16];
    const PEER: &str = "peer.test";
    const SCOPE: ShareScope<'static> = ShareScope {
        local_domain: "local.test",
        peer_domain: PEER,
        channel_id: 7,
    };
    const CLEAN: Attachment<'static> = Attachment {
        scope: SCOPE,
        mime: "Image/PNG",
        bytes: 5,
        sha256: [3; 32],
        dlp: DlpVerdict::Clean { sha256: [3; 32] },
    };

    fn enabled() -> FederationPolicy {
        let mut policy =
            FederationPolicy::new("local.test", &[PEER, "other.test"], &[], 10).unwrap();
        policy.enable();
        policy
    }

    #[test]
    fn explicit_allow_only_with_block_precedence() {
        let mut policy = FederationPolicy::new(
            "LOCAL.test",
            &[
                "local.test",
                "PEER.test",
                "bad.test",
                "sub.bad.test",
                "team.sub.bad.test",
                "notbad.test",
            ],
            &["Bad.Test"],
            0,
        )
        .unwrap();
        assert!(matches!(
            policy.admit(ID, 1, PEER, ReadOnly),
            Err(Denial::Disabled)
        ));
        policy.enable();
        for (peer, reason) in [
            ("Local.Test", Denial::LocalDomain),
            ("bad.TEST", Denial::Blocked),
            ("sub.bad.test", Denial::Blocked),
            ("TEAM.sub.BAD.test", Denial::Blocked),
            ("sub.peer.test", Denial::NotAllowed),
            ("peer.test.example", Denial::NotAllowed),
        ] {
            for access in [ReadOnly, ReadAndPost] {
                assert_eq!(policy.admit(ID, 1, peer, access).err(), Some(reason));
            }
        }
        assert!(policy.admit(ID, 1, "notbad.test", ReadOnly).is_ok());
        let mut empty = FederationPolicy::new("local.test", &[], &[], 0).unwrap();
        empty.enable();
        assert!(matches!(
            empty.admit(ID, 1, PEER, ReadOnly),
            Err(Denial::NotAllowed)
        ));
    }

    #[test]
    fn malformed_tenant_domains_fail_closed_at_every_entry_point() {
        let mut policy = enabled();
        for peer in [
            "",
            "test",
            ".test",
            "peer..test",
            "peer.test.",
            "peer.test ",
            "peer.\0test",
            "peer.test\n",
            "peer.1test",
            "a@peer.test",
            "peer.test:443",
            "*.test",
            "-peer.test",
            "peer-.test",
            "pe_er.test",
            "péér.test",
            "192.0.2.1",
            &"a".repeat(254),
            &format!("{}.test", "a".repeat(64)),
        ] {
            assert!(matches!(
                policy.admit(ID, 1, peer, ReadOnly),
                Err(Denial::InvalidDomain)
            ));
            assert_eq!(policy.revoke_peer(peer), Err(Denial::InvalidDomain));
            for result in [
                FederationPolicy::new(peer, &[PEER], &[], 0),
                FederationPolicy::new("local.test", &[peer], &[], 0),
                FederationPolicy::new("local.test", &[PEER], &[peer], 0),
            ] {
                assert_eq!(result.err(), Some(Denial::InvalidDomain), "{peer:?}");
            }
        }
    }

    #[test]
    fn domain_limits_apply_before_deduplication_and_across_valid_labels() -> Result<(), Denial> {
        let label = "a".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert_eq!(longest.len(), MAX_DOMAIN_BYTES);
        let mut policy = FederationPolicy::new(
            "local.test",
            &[longest.as_str(); MAX_DOMAINS_PER_LIST],
            &[],
            0,
        )?;
        policy.enable();
        let (_guest, _watch) = policy.admit(ID, 1, &longest, ReadOnly)?;
        let too_long = format!("{longest}b");
        assert_eq!(
            policy.admit([2; 16], 1, &too_long, ReadOnly).err(),
            Some(Denial::InvalidDomain)
        );
        let excessive = [PEER; MAX_DOMAINS_PER_LIST + 1];
        assert!(FederationPolicy::new("local.test", &excessive, &[], 0).is_err());
        assert!(FederationPolicy::new("local.test", &[], &excessive, 0).is_err());
        Ok(())
    }

    #[test]
    fn invalid_budget_and_session_ids_are_rejected() {
        let mut policy = enabled();
        assert!(FederationPolicy::new("local.test", &[PEER], &[], u64::MAX).is_err());
        assert!(policy.admit([0; 16], 1, PEER, ReadOnly).is_err());
        assert!(policy.admit(ID, 0, PEER, ReadOnly).is_err());
    }

    #[test]
    fn history_and_each_attachment_must_belong_to_the_same_share() -> Result<(), Denial> {
        let mut policy = enabled();
        let (guest, _watch) = policy.admit(ID, 7, PEER, ReadAndPost)?;
        let history = |scope, message_seq, history_floor_seq| {
            policy.authorize(
                &guest,
                7,
                Action::ReadHistory {
                    scope,
                    message_seq,
                    history_floor_seq,
                },
            )
        };
        history(SCOPE, 11, 10)?;
        for (seq, floor) in [(9, 10), (10, 10), (0, 0), (11, -1)] {
            assert_eq!(history(SCOPE, seq, floor), Err(Denial::Forbidden));
        }
        for scope in [
            ShareScope {
                local_domain: "foreign.test",
                ..SCOPE
            },
            ShareScope {
                peer_domain: "other.test",
                ..SCOPE
            },
            ShareScope {
                peer_domain: "peer.test.",
                ..SCOPE
            },
            ShareScope {
                channel_id: 8,
                ..SCOPE
            },
        ] {
            assert_eq!(history(scope, 11, 10), Err(Denial::Forbidden));
            let files = [CLEAN, Attachment { scope, ..CLEAN }];
            let post = Action::PostMessage {
                attachments: &files,
            };
            assert_eq!(policy.authorize(&guest, 7, post), Err(Denial::Forbidden));
        }
        Ok(())
    }

    #[test]
    fn peer_revocation_stops_reads_posts_and_rejoins_across_rooms() -> Result<(), Denial> {
        let mut policy = enabled();
        let (first, watch) = policy.admit(ID, 7, PEER, ReadAndPost)?;
        let (second, second_watch) = policy.admit([2; 16], 8, PEER, ReadAndPost)?;
        let (other, other_watch) = policy.admit([3; 16], 7, "other.test", ReadOnly)?;
        policy.revoke_peer("PEER.Test")?;
        for (guest, signal) in [(first, watch), (second, second_watch)] {
            assert_eq!(signal.try_recv(), Err(mpsc::TryRecvError::Disconnected));
            let channel_id = guest.channel_id;
            for action in [
                Action::ReadMessages,
                Action::ReadHistory {
                    scope: ShareScope {
                        channel_id,
                        ..SCOPE
                    },
                    message_seq: 1,
                    history_floor_seq: 0,
                },
                Action::PostMessage { attachments: &[] },
            ] {
                assert_eq!(
                    policy.authorize(&guest, channel_id, action),
                    Err(Denial::InvalidSession)
                );
            }
        }
        assert_eq!(other_watch.try_recv(), Err(mpsc::TryRecvError::Empty));
        policy.authorize(&other, 7, Action::ReadMessages)?;
        policy.kill_switch();
        policy.enable();
        assert_eq!(
            policy.admit(ID, 7, PEER, ReadOnly).err(),
            Some(Denial::NotAllowed)
        );
        Ok(())
    }

    #[test]
    fn external_badge_and_privileges_are_server_derived() {
        let mut policy = enabled();
        for access in [ReadOnly, ReadAndPost] {
            let (guest, eviction) = policy.admit(ID, 7, "Peer.TEST", access).unwrap();
            assert_eq!(guest.badge(), "External");
            assert_eq!(guest.domain(), PEER);
            assert_eq!(policy.authorize(&guest, 7, Action::ReadMessages), Ok(()));
            assert_eq!(
                policy.authorize(&guest, 8, Action::ReadMessages),
                Err(Denial::WrongChannel)
            );
            for action in [
                Action::Compliance,
                Action::Retention,
                Action::Admin,
                Action::ManageMembers,
                Action::UploadToDrive,
            ] {
                assert_eq!(policy.authorize(&guest, 7, action), Err(Denial::Forbidden));
            }
            for attachments in [&[][..], &[CLEAN][..]] {
                let result = policy.authorize(&guest, 7, Action::PostMessage { attachments });
                assert_eq!(result.is_ok(), access == ReadAndPost);
            }
            policy.revoke(&guest);
            assert_eq!(eviction.try_recv(), Err(mpsc::TryRecvError::Disconnected));
            for action in [
                Action::ReadMessages,
                Action::PostMessage { attachments: &[] },
            ] {
                assert_eq!(
                    policy.authorize(&guest, 7, action),
                    Err(Denial::InvalidSession)
                );
            }
        }
    }

    #[test]
    fn attachment_budget_applies_to_whole_post_and_each_file_must_pass() {
        let mut policy = enabled();
        let (guest, _) = policy.admit(ID, 7, PEER, ReadAndPost).unwrap();
        let post = |attachments: &[Attachment<'_>]| {
            policy.authorize(&guest, 7, Action::PostMessage { attachments })
        };
        assert_eq!(post(&[CLEAN, CLEAN]), Ok(()));
        assert_eq!(post(&[CLEAN, CLEAN, CLEAN]), Err(Denial::AttachmentLimit));
        for bytes in [0, 11, u64::MAX] {
            assert_eq!(
                post(&[Attachment { bytes, ..CLEAN }]),
                Err(Denial::AttachmentLimit)
            );
        }
        let small = Attachment { bytes: 1, ..CLEAN };
        assert_eq!(post(&[small; MAX_ATTACHMENTS]), Ok(()));
        assert_eq!(
            post(&[small; MAX_ATTACHMENTS + 1]),
            Err(Denial::AttachmentLimit)
        );
        assert_eq!(
            check_attachments(&[small], 0, SCOPE),
            Err(Denial::AttachmentLimit)
        );
        assert_eq!(check_attachments(&[], 0, SCOPE), Ok(()));
        for mime in ["image/png", "image/jpeg", "application/pdf", "text/plain"] {
            assert_eq!(post(&[Attachment { mime, ..CLEAN }]), Ok(()));
        }
        for mime in [
            "",
            "image/*",
            "image/svg+xml",
            "text/html",
            "image/png;foo=bar",
            "image/png\n",
        ] {
            assert_eq!(
                post(&[CLEAN, Attachment { mime, ..CLEAN }]),
                Err(Denial::MimeDenied)
            );
        }
        let missing = Attachment {
            sha256: [0; 32],
            dlp: DlpVerdict::Clean { sha256: [0; 32] },
            ..CLEAN
        };
        assert_eq!(post(&[missing]), Err(Denial::DlpDenied));
        for dlp in [
            DlpVerdict::Pending,
            DlpVerdict::Unavailable,
            DlpVerdict::Blocked,
            DlpVerdict::Clean { sha256: [4; 32] },
        ] {
            assert_eq!(
                post(&[CLEAN, Attachment { dlp, ..CLEAN }]),
                Err(Denial::DlpDenied)
            );
        }
    }

    #[test]
    fn kill_disconnects_every_channel_and_old_handles_never_revive() {
        let mut policy = enabled();
        let (old, first) = policy.admit(ID, 1, PEER, ReadAndPost).unwrap();
        let (other, second) = policy.admit([2; 16], 2, "other.test", ReadOnly).unwrap();
        assert!(matches!(
            policy.admit(ID, 2, "other.test", ReadOnly),
            Err(Denial::DuplicateSession)
        ));
        assert_eq!(first.try_recv(), Err(mpsc::TryRecvError::Empty));
        assert_eq!(policy.kill_switch(), 2);
        assert_eq!(policy.kill_switch(), 0);
        for signal in [first, second] {
            assert_eq!(signal.try_recv(), Err(mpsc::TryRecvError::Disconnected));
        }
        assert_eq!(
            policy.authorize(&other, 2, Action::ReadMessages),
            Err(Denial::Disabled)
        );
        assert!(matches!(
            policy.admit(ID, 1, PEER, ReadOnly),
            Err(Denial::Disabled)
        ));
        policy.enable();
        let (new, signal) = policy.admit(ID, 1, PEER, ReadOnly).unwrap();
        policy.revoke(&old);
        assert_eq!(
            policy.authorize(&old, 1, Action::ReadMessages),
            Err(Denial::InvalidSession)
        );
        assert_eq!(policy.authorize(&new, 1, Action::ReadMessages), Ok(()));
        let mut independent = enabled();
        let (foreign, _) = independent.admit(ID, 1, PEER, ReadAndPost).unwrap();
        assert_eq!(
            policy.authorize(&foreign, 1, Action::ReadMessages),
            Err(Denial::InvalidSession)
        );
        drop(policy);
        assert_eq!(signal.try_recv(), Err(mpsc::TryRecvError::Disconnected));
    }

    #[test]
    fn full_registry_refuses_admission_and_reclaims_dropped_handles() {
        let mut policy = enabled();
        let mut sessions = Vec::new();
        for n in 1..=MAX_REMOTE_SESSIONS {
            let id = (n as u128).to_be_bytes();
            sessions.push(policy.admit(id, 1, PEER, ReadOnly).unwrap());
        }
        assert!(matches!(
            policy.admit(ID, 1, PEER, ReadOnly),
            Err(Denial::SessionLimit)
        ));
        sessions.pop();
        assert!(policy.admit(ID, 1, PEER, ReadOnly).is_ok());
    }
}
