//! Chat attachment downloads (G13 Stage A). Resolve the message-to-version
//! link and live authority independently of the URL on every request, including
//! cache hits. Serialize the check and release of bytes with revocation.
//! Signing and signature verification belong to the adapter.
#![forbid(unsafe_code)]

use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Digest, Generation, MessageId, VersionId};

pub const MAX_URL_TTL_SECS: i64 = 300;

/// Chat assigns a channel ID to both channels and direct conversations.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Channel {
    pub tenant_id: i64,
    pub channel_id: i64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AttachmentKey {
    pub channel: Channel,
    pub message_id: MessageId,
    pub version_id: VersionId,
    pub sha256: Digest,
}

/// Current server projection. Advance the durable epoch on every revocation
/// and never reuse it, even after a member rejoins.
pub struct Attachment {
    pub key: AttachmentKey,
    pub message_seq: i64,
    pub created_at_secs: i64,
    pub deleted: bool,
    pub acl_epoch: u64,
}

#[derive(Clone, Copy)]
pub struct Membership {
    pub channel: Channel,
    pub user_id: ActorId,
    pub active: bool,
    /// Effective Chat and Drive download permission for this attachment.
    pub can_download: bool,
    /// Highest ACL epoch observed for this scope, including revocation notices.
    /// Keep this floor across rejoin and independently of cached attachments.
    pub min_acl_epoch: u64,
    pub joined_at_secs: i64,
    /// Last sequence excluded by the current admission.
    pub history_floor_seq: i64,
    /// Inclusive high-water mark of the authorized channel snapshot.
    pub through_seq: i64,
}

pub enum Session {
    Active(Digest),
    Revoked,
    Unavailable,
}

/// All fields must be covered by the download URL signature.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DownloadClaims {
    pub key: AttachmentKey,
    pub user_id: ActorId,
    pub generation: Generation,
    pub session_digest: Digest,
    pub acl_epoch: u64,
    pub issued_at_secs: i64,
    pub expires_at_secs: i64,
}

/// Uniform failure keeps attachment and membership existence private.
#[derive(Debug, PartialEq, Eq)]
pub struct Denied;

pub struct Access {
    tenant_id: Option<i64>,
    user_id: ActorId,
    generation: Generation,
    session: Session,
    membership: Option<Membership>,
}

impl Access {
    /// Supply the live status of this authenticated session and the current
    /// membership. A failed membership lookup must yield None.
    pub fn for_user(
        user: &UserPrincipal,
        session: Session,
        membership: Option<Membership>,
    ) -> Self {
        Self {
            tenant_id: user.domain_id(),
            user_id: user.user(),
            generation: user.generation(),
            session,
            membership,
        }
    }

    /// Prepare a short-lived URL using server Unix seconds.
    pub fn claims_for_signing(
        self,
        attachment: &Attachment,
        now_secs: i64,
        ttl_secs: i64,
    ) -> Result<DownloadClaims, Denied> {
        let Session::Active(session_digest) = self.session else {
            return Err(Denied);
        };
        let member = self.membership.ok_or(Denied)?;
        let channel = attachment.key.channel;
        if channel.tenant_id <= 0
            || channel.channel_id <= 0
            || self.tenant_id != Some(channel.tenant_id)
            || self.generation == Generation(0)
            || member.channel != channel
            || member.user_id != self.user_id
            || !member.active
            || !member.can_download
            || attachment.acl_epoch < member.min_acl_epoch
            || attachment.deleted
        {
            return Err(Denied);
        }
        if member.history_floor_seq < 0
            || attachment.message_seq <= member.history_floor_seq
            || attachment.message_seq > member.through_seq
            || member.joined_at_secs < 0
            || attachment.created_at_secs < member.joined_at_secs
            || attachment.created_at_secs > now_secs
            || !(1..=MAX_URL_TTL_SECS).contains(&ttl_secs)
        {
            return Err(Denied);
        }
        Ok(DownloadClaims {
            key: attachment.key,
            user_id: self.user_id,
            generation: self.generation,
            session_digest,
            acl_epoch: attachment.acl_epoch,
            issued_at_secs: now_secs,
            expires_at_secs: now_secs.checked_add(ttl_secs).ok_or(Denied)?,
        })
    }

    /// Pass None for a bare hash or missing/invalid signature. Only read the
    /// returned digest. A cached URL must still match the exact live epoch.
    pub fn authorize(
        self,
        attachment: &Attachment,
        verified: Option<&DownloadClaims>,
        now_secs: i64,
    ) -> Result<Digest, Denied> {
        let claims = verified.ok_or(Denied)?;
        if !(claims.issued_at_secs..claims.expires_at_secs).contains(&now_secs) {
            return Err(Denied);
        }
        let ttl = claims
            .expires_at_secs
            .checked_sub(claims.issued_at_secs)
            .ok_or(Denied)?;
        // Reconstruct the entire signed binding from fresh authority. This also
        // rejects URLs issued before the current join or for a future epoch.
        let expected = self.claims_for_signing(attachment, claims.issued_at_secs, ttl)?;
        if *claims != expected {
            return Err(Denied);
        }
        Ok(attachment.key.sha256)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::InvalidId;

    const CHANNEL: Channel = Channel {
        tenant_id: 1,
        channel_id: 2,
    };
    const SESSION: Digest = Digest([7; 32]);
    const BLOB: Digest = Digest([8; 32]);

    struct Fixture {
        user_id: ActorId,
        member: Membership,
        attachment: Attachment,
        url: DownloadClaims,
    }

    impl Fixture {
        fn new() -> Result<Self, InvalidId> {
            let user_id = ActorId::new(3)?;
            let key = AttachmentKey {
                channel: CHANNEL,
                message_id: MessageId::new(4)?,
                version_id: VersionId::new(5)?,
                sha256: BLOB,
            };
            Ok(Self {
                user_id,
                member: Membership {
                    channel: CHANNEL,
                    user_id,
                    active: true,
                    can_download: true,
                    min_acl_epoch: 6,
                    joined_at_secs: 80,
                    history_floor_seq: 20,
                    through_seq: 25,
                },
                attachment: Attachment {
                    key,
                    message_seq: 21,
                    created_at_secs: 90,
                    deleted: false,
                    acl_epoch: 6,
                },
                url: DownloadClaims {
                    key,
                    user_id,
                    generation: Generation(1),
                    session_digest: SESSION,
                    acl_epoch: 6,
                    issued_at_secs: 100,
                    expires_at_secs: 160,
                },
            })
        }

        fn access(&self) -> Access {
            Access {
                tenant_id: Some(1),
                user_id: self.user_id,
                generation: Generation(1),
                session: Session::Active(SESSION),
                membership: Some(self.member),
            }
        }

        fn download(&self, now: i64) -> Result<Digest, Denied> {
            self.access()
                .authorize(&self.attachment, Some(&self.url), now)
        }
    }

    #[test]
    fn active_member_can_download_until_exclusive_expiry() -> Result<(), InvalidId> {
        let f = Fixture::new()?;
        let issued = f.access().claims_for_signing(&f.attachment, 100, 60);
        assert!(issued == Ok(f.url));
        assert_eq!(f.download(99), Err(Denied));
        assert_eq!(f.download(100), Ok(BLOB));
        assert_eq!(f.download(159), Ok(BLOB));
        assert_eq!(f.download(160), Err(Denied));
        assert_eq!(f.download(161), Err(Denied));
        Ok(())
    }

    #[test]
    fn hash_alone_and_url_without_membership_both_fail() -> Result<(), InvalidId> {
        let f = Fixture::new()?;
        assert_eq!(f.access().authorize(&f.attachment, None, 110), Err(Denied));
        let outsider = Access {
            membership: None,
            ..f.access()
        };
        assert_eq!(
            outsider.authorize(&f.attachment, Some(&f.url), 110),
            Err(Denied)
        );
        Ok(())
    }

    #[test]
    fn removed_member_loses_unexpired_url_immediately() -> Result<(), InvalidId> {
        let mut f = Fixture::new()?;
        assert_eq!(f.download(110), Ok(BLOB));
        f.member.active = false;
        assert_eq!(f.download(110), Err(Denied));
        assert!(f
            .access()
            .claims_for_signing(&f.attachment, 110, 60)
            .is_err());
        f.member.active = true;
        f.member.can_download = false;
        assert_eq!(f.download(110), Err(Denied));
        Ok(())
    }

    #[test]
    fn stale_and_future_acl_epochs_fail_even_with_live_membership() -> Result<(), InvalidId> {
        let mut f = Fixture::new()?;
        f.attachment.acl_epoch += 1;
        assert_eq!(f.download(110), Err(Denied));
        f.url.acl_epoch = 8;
        assert_eq!(f.download(110), Err(Denied));
        f.url.acl_epoch = 7;
        assert_eq!(f.download(110), Ok(BLOB));
        Ok(())
    }

    #[test]
    fn matching_cached_url_and_attachment_cannot_roll_back_revocation() -> Result<(), InvalidId> {
        let mut f = Fixture::new()?;
        f.member.min_acl_epoch = 7;
        assert_eq!(f.download(110), Err(Denied));
        assert!(f
            .access()
            .claims_for_signing(&f.attachment, 110, 60)
            .is_err());
        f.attachment.acl_epoch = 7;
        assert_eq!(f.download(110), Err(Denied));
        f.url.acl_epoch = 7;
        assert_eq!(f.download(110), Ok(BLOB));
        Ok(())
    }

    #[test]
    fn revoked_unknown_and_other_sessions_cannot_reuse_url() -> Result<(), InvalidId> {
        let f = Fixture::new()?;
        for session in [
            Session::Revoked,
            Session::Unavailable,
            Session::Active(Digest([9; 32])),
        ] {
            let access = Access {
                session,
                ..f.access()
            };
            assert_eq!(
                access.authorize(&f.attachment, Some(&f.url), 110),
                Err(Denied)
            );
        }
        Ok(())
    }

    #[test]
    fn cross_tenant_and_unrelated_memberships_fail() -> Result<(), InvalidId> {
        let mut f = Fixture::new()?;
        for tenant_id in [None, Some(9)] {
            let access = Access {
                tenant_id,
                ..f.access()
            };
            assert_eq!(
                access.authorize(&f.attachment, Some(&f.url), 110),
                Err(Denied)
            );
        }
        f.member.channel.tenant_id = 9;
        assert_eq!(f.download(110), Err(Denied));
        f.member.channel = Channel {
            channel_id: 9,
            ..CHANNEL
        };
        assert_eq!(f.download(110), Err(Denied));
        f.member.channel = CHANNEL;
        f.member.user_id = ActorId::new(9)?;
        assert_eq!(f.download(110), Err(Denied));
        Ok(())
    }

    #[test]
    fn rejoin_excludes_old_messages_by_sequence_and_time() -> Result<(), InvalidId> {
        let mut f = Fixture::new()?;
        f.member.history_floor_seq = 21;
        assert_eq!(f.download(110), Err(Denied));
        f.member.history_floor_seq = 20;
        f.member.joined_at_secs = 91;
        assert_eq!(f.download(110), Err(Denied));
        f.member.joined_at_secs = 90;
        f.member.through_seq = 21;
        assert_eq!(f.download(110), Ok(BLOB));
        f.member.through_seq = 20;
        assert_eq!(f.download(110), Err(Denied));
        Ok(())
    }

    #[test]
    fn url_is_bound_to_actor_generation_message_version_and_blob() -> Result<(), InvalidId> {
        let mut f = Fixture::new()?;
        let original = f.url;
        let key = original.key;
        for other in [
            AttachmentKey {
                message_id: MessageId::new(9)?,
                ..key
            },
            AttachmentKey {
                version_id: VersionId::new(9)?,
                ..key
            },
            AttachmentKey {
                sha256: Digest([9; 32]),
                ..key
            },
        ] {
            f.url.key = other;
            assert_eq!(f.download(110), Err(Denied));
        }
        f.url = DownloadClaims {
            user_id: ActorId::new(9)?,
            ..original
        };
        assert_eq!(f.download(110), Err(Denied));
        f.url = DownloadClaims {
            generation: Generation(2),
            ..original
        };
        assert_eq!(f.download(110), Err(Denied));
        f.url = original;
        f.attachment.deleted = true;
        assert_eq!(f.download(110), Err(Denied));
        Ok(())
    }

    #[test]
    fn both_issuance_and_download_bound_the_original_ttl() -> Result<(), InvalidId> {
        let mut f = Fixture::new()?;
        for ttl in [1, MAX_URL_TTL_SECS] {
            f.url.expires_at_secs = 100 + ttl;
            assert!(f.access().claims_for_signing(&f.attachment, 100, ttl) == Ok(f.url));
            assert_eq!(f.download(100), Ok(BLOB));
        }
        for ttl in [-1, 0, MAX_URL_TTL_SECS + 1] {
            f.url.expires_at_secs = 100 + ttl;
            assert!(f
                .access()
                .claims_for_signing(&f.attachment, 100, ttl)
                .is_err());
            assert_eq!(f.download(100), Err(Denied));
        }
        assert!(f
            .access()
            .claims_for_signing(&f.attachment, i64::MAX, 1)
            .is_err());
        f.url.issued_at_secs = i64::MIN;
        f.url.expires_at_secs = i64::MAX;
        assert_eq!(f.download(110), Err(Denied));
        Ok(())
    }
}
