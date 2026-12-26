//! In-memory federation gate for one local tenant across its channels.
//! Supply authenticated peer domains and current room grants from the server.
//! An external guest is a remote participant, never a local guest account.
//! This gate cannot override Chat entitlement, membership, history floors or
//! reducer restrictions such as the current text-only federated room rule.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::sync::{mpsc, Arc, Weak};

pub const MAX_DOMAINS_PER_LIST: usize = 256;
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

/// Use detected MIME, measured length and the current trusted scanner result
/// for the immutable blob. Never take the verdict from a message payload.
#[derive(Clone, Copy, Debug)]
pub struct Attachment<'a> {
    pub mime: &'a str,
    pub bytes: u64,
    pub sha256: [u8; 32],
    pub dlp: DlpVerdict,
}

pub enum Action<'a> {
    ReadMessages,
    PostMessage { attachments: &'a [Attachment<'a>] },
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
    domain: String,
    access: GuestAccess,
    registration: Arc<()>,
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
    session: Weak<()>,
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
        let registration = Arc::new(());
        let (sender, eviction) = mpsc::sync_channel(0);
        self.sessions.insert(
            id,
            Registration {
                session: Arc::downgrade(&registration),
                _liveness: sender,
            },
        );
        Ok((
            RemoteSession {
                id,
                channel_id,
                domain: peer,
                access,
                registration,
            },
            eviction,
        ))
    }

    // Check allocation identity so stale handles cannot act on a reused ID,
    // including across distinct tenant registries.
    fn registered(&self, session: &RemoteSession) -> bool {
        self.sessions
            .get(&session.id)
            .is_some_and(|entry| entry.session.ptr_eq(&Arc::downgrade(&session.registration)))
    }

    /// Revoke on disconnect or a change to the underlying room grant.
    pub fn revoke(&mut self, session: &RemoteSession) {
        if self.registered(session) {
            self.sessions.remove(&session.id);
        }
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
        match action {
            Action::ReadMessages => Ok(()),
            Action::PostMessage { attachments } if session.access == GuestAccess::ReadAndPost => {
                check_attachments(attachments, self.attachment_budget)
            }
            _ => Err(Denial::Forbidden),
        }
    }
}

// Require DNS host names in ASCII wire form. Reject ambiguous spellings,
// literals, wildcards, ports, empty labels and surrounding whitespace.
fn domain(name: &str) -> Result<String, Denial> {
    if name.len() > 253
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

fn check_attachments(files: &[Attachment<'_>], mut remaining: u64) -> Result<(), Denial> {
    if files.len() > MAX_ATTACHMENTS {
        return Err(Denial::AttachmentLimit);
    }
    for file in files {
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
    use super::*;
    use GuestAccess::{ReadAndPost, ReadOnly};

    const ID: SessionId = [1; 16];
    const PEER: &str = "peer.test";
    const CLEAN: Attachment<'static> = Attachment {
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
            ("sub.peer.test", Denial::NotAllowed),
            ("peer.test.example", Denial::NotAllowed),
        ] {
            assert_eq!(policy.admit(ID, 1, peer, ReadOnly).err(), Some(reason));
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
    fn invalid_inputs_cannot_silently_weaken_rules() {
        let mut policy = enabled();
        for peer in [
            "",
            "test",
            ".test",
            "peer..test",
            "peer.test.",
            "peer.test ",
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
            assert!(FederationPolicy::new("local.test", &[PEER], &[peer], 0).is_err());
        }
        let excessive = [PEER; MAX_DOMAINS_PER_LIST + 1];
        assert!(FederationPolicy::new("local.test", &excessive, &[], 0).is_err());
        assert!(FederationPolicy::new("local.test", &[], &excessive, 0).is_err());
        assert!(FederationPolicy::new("local.test", &[PEER], &[], u64::MAX).is_err());
        assert!(policy.admit([0; 16], 1, PEER, ReadOnly).is_err());
        assert!(policy.admit(ID, 0, PEER, ReadOnly).is_err());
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
            assert_eq!(
                policy.authorize(&guest, 7, Action::ReadMessages),
                Err(Denial::InvalidSession)
            );
        }
    }

    #[test]
    fn attachment_budget_applies_to_whole_post_and_each_file_must_pass() {
        let mut policy = enabled();
        let (guest, _) = policy.admit(ID, 1, PEER, ReadAndPost).unwrap();
        let post = |attachments: &[Attachment<'_>]| {
            policy.authorize(&guest, 1, Action::PostMessage { attachments })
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
        assert_eq!(check_attachments(&[small], 0), Err(Denial::AttachmentLimit));
        assert_eq!(check_attachments(&[], 0), Ok(()));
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
