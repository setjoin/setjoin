//! Process-local invite links. Share one guard per tenant and serialize calls
//! with channel and ACL changes. Sample server time under the same lock.
//! Restart invalidates all links. A distributed writer must enforce these
//! checks and consume the use atomically with membership admission.
#![forbid(unsafe_code)]

pub use crate::guest_invite_fence::{MAX_INVITES, MAX_TTL_SECS, MAX_USES};
pub use crate::reaction_pin_policy::{Actor, Channel, Membership, Role};
pub use crate::thread_lock_acl_guard::Origin;
use sha2::{digest::CtOutput, Digest, Sha256};

/// Current server projection. Only supply enabled, entitled principals.
/// Omit revoked memberships. Remote participants and local guests are
/// separate identity classes and neither may use channel invite links.
#[derive(Clone, Copy)]
pub struct Access {
    pub channel: Channel,
    pub actor: Actor,
    pub origin: Origin,
    pub external_guest: bool,
    pub membership: Option<Membership>,
    pub restricted: bool,
    pub private_compliance: bool,
    pub archived: bool,
}

#[derive(Clone, Copy)]
pub struct Issue {
    pub channel: Channel,
    pub ttl_secs: i64,
    pub max_uses: usize,
}

/// Public locator within this guard's lifetime. Possession grants no access.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Link {
    pub channel: Channel,
    pub id: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    ChannelBlocked,
    InvalidTime,
    InvalidTtl,
    InvalidUseLimit,
    InvalidToken,
    AtCapacity,
}

impl Access {
    fn require_direct_user(&self, tenant_id: i64, target: Channel) -> Result<(), Denial> {
        if target.tenant_id != tenant_id
            || target.channel_id <= 0
            || self.channel != target
            || self.actor.tenant_id != tenant_id
            || self.actor.user_id <= 0
            || self.actor.guest
            || self.external_guest
            || self.origin != Origin::DirectUser
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn require_moderator(&self, tenant_id: i64, target: Channel) -> Result<(), Denial> {
        self.require_direct_user(tenant_id, target)?;
        let member = self.membership.ok_or(Denial::Forbidden)?;
        if member.channel != target
            || member.user_id != self.actor.user_id
            || member.role != Role::Moderator
            || !member.can_post
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn blocked(&self) -> bool {
        self.restricted || self.private_compliance || self.archived
    }
}

struct Invite {
    link: Link,
    digest: CtOutput<Sha256>,
    expires_at_secs: i64,
    max_uses: usize,
    uses: usize,
    revoked: bool,
}

pub struct ChannelInviteLinkGuard {
    tenant_id: i64,
    last_secs: i64,
    last_id: u64,
    invites: Vec<Invite>,
}

impl ChannelInviteLinkGuard {
    pub fn new(tenant_id: i64) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            tenant_id,
            last_secs: 0,
            last_id: 0,
            invites: Vec::new(),
        })
    }

    /// Supply a fresh, never reused, server-generated random 256-bit secret.
    /// Deliver it once over a protected channel. Never log the token or URL.
    pub fn issue(
        &mut self,
        access: Access,
        request: Issue,
        token: &[u8; 32],
        now_secs: i64,
    ) -> Result<Link, Denial> {
        access.require_moderator(self.tenant_id, request.channel)?;
        if access.blocked() {
            return Err(Denial::ChannelBlocked);
        }
        if !(1..=MAX_TTL_SECS).contains(&request.ttl_secs) {
            return Err(Denial::InvalidTtl);
        }
        if !(1..=MAX_USES).contains(&request.max_uses) {
            return Err(Denial::InvalidUseLimit);
        }
        if now_secs < 0 || now_secs < self.last_secs {
            return Err(Denial::InvalidTime);
        }
        let expires_at_secs = now_secs
            .checked_add(request.ttl_secs)
            .ok_or(Denial::InvalidTime)?;
        let id = self.last_id.checked_add(1).ok_or(Denial::AtCapacity)?;
        if CtOutput::<Sha256>::new((*token).into()) == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidToken);
        }

        // Keep revoked and spent digests until expiry to prevent a reset.
        // Observe time even on a full table so rollback cannot revive a link.
        self.last_secs = now_secs;
        self.invites
            .retain(|invite| now_secs < invite.expires_at_secs);
        let digest = CtOutput::<Sha256>::new(Sha256::digest(token));
        let mut duplicate = false;
        for invite in &self.invites {
            duplicate |= invite.digest == digest;
        }
        if duplicate {
            return Err(Denial::InvalidToken);
        }
        if self.invites.len() >= MAX_INVITES {
            return Err(Denial::AtCapacity);
        }
        self.invites
            .try_reserve(1)
            .map_err(|_| Denial::AtCapacity)?;
        let link = Link {
            channel: request.channel,
            id,
        };
        self.invites.push(Invite {
            link,
            digest,
            expires_at_secs,
            max_uses: request.max_uses,
            uses: 0,
            revoked: false,
        });
        self.last_id = id;
        Ok(link)
    }

    /// A prospective member needs no existing membership. All refusals are
    /// opaque. Only a successful redemption consumes one use.
    pub fn redeem(
        &mut self,
        access: Access,
        link: Link,
        token: &[u8],
        now_secs: i64,
    ) -> Result<(), Denial> {
        access.require_direct_user(self.tenant_id, link.channel)?;
        if access.blocked() || link.id == 0 || now_secs < 0 || now_secs < self.last_secs {
            return Err(Denial::Forbidden);
        }
        let token: &[u8; 32] = token.try_into().map_err(|_| Denial::Forbidden)?;
        let digest = CtOutput::<Sha256>::new(Sha256::digest(token));
        let invite = self.find(link)?;
        if invite.digest != digest {
            return Err(Denial::Forbidden);
        }
        if invite.revoked || now_secs >= invite.expires_at_secs || invite.uses >= invite.max_uses {
            // A verified retry must not let rollback revive another expired link.
            self.last_secs = now_secs;
            return Err(Denial::Forbidden);
        }
        invite.uses = invite.uses.checked_add(1).ok_or(Denial::Forbidden)?;
        self.last_secs = now_secs;
        Ok(())
    }

    /// Recheck authority on every retry. Closing a channel to invites never
    /// prevents a moderator from revoking an outstanding link.
    pub fn revoke(&mut self, access: Access, link: Link) -> Result<(), Denial> {
        access.require_moderator(self.tenant_id, link.channel)?;
        self.find(link)?.revoked = true;
        Ok(())
    }

    fn find(&mut self, link: Link) -> Result<&mut Invite, Denial> {
        self.invites
            .iter_mut()
            .find(|invite| invite.link == link)
            .ok_or(Denial::Forbidden)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::Forbidden;

    const ROOM: Channel = Channel {
        tenant_id: 1,
        channel_id: 2,
    };
    const OTHER: Channel = Channel {
        channel_id: 3,
        ..ROOM
    };
    const FOREIGN: Channel = Channel {
        tenant_id: 2,
        ..ROOM
    };
    const MODERATOR: Membership = Membership {
        channel: ROOM,
        user_id: 4,
        role: Role::Moderator,
        can_post: true,
    };
    const ADMIN: Access = Access {
        channel: ROOM,
        actor: Actor {
            tenant_id: 1,
            user_id: 4,
            guest: false,
        },
        origin: Origin::DirectUser,
        external_guest: false,
        membership: Some(MODERATOR),
        restricted: false,
        private_compliance: false,
        archived: false,
    };
    const JOINER: Access = Access {
        actor: Actor {
            user_id: 5,
            ..ADMIN.actor
        },
        membership: None,
        ..ADMIN
    };
    const REQUEST: Issue = Issue {
        channel: ROOM,
        ttl_secs: 10,
        max_uses: 2,
    };
    const TOKEN: [u8; 32] = [7; 32];

    fn issued() -> (ChannelInviteLinkGuard, Link) {
        let mut guard = ChannelInviteLinkGuard::new(ROOM.tenant_id).unwrap();
        let link = guard.issue(ADMIN, REQUEST, &TOKEN, 10).unwrap();
        (guard, link)
    }

    #[test]
    fn scope_and_moderator_acl_precede_diagnostics_and_revoke() {
        assert!(ChannelInviteLinkGuard::new(0).is_err());
        let (mut guard, link) = issued();
        let malformed = Issue {
            ttl_secs: 0,
            ..REQUEST
        };
        for member in [
            None,
            Some(Membership {
                role: Role::Member,
                ..MODERATOR
            }),
            Some(Membership {
                can_post: false,
                ..MODERATOR
            }),
            Some(Membership {
                user_id: 5,
                ..MODERATOR
            }),
            Some(Membership {
                channel: OTHER,
                ..MODERATOR
            }),
            Some(Membership {
                channel: FOREIGN,
                ..MODERATOR
            }),
        ] {
            let access = Access {
                membership: member,
                archived: true,
                ..ADMIN
            };
            assert_eq!(guard.issue(access, malformed, &[0; 32], -1), Err(Forbidden));
            assert_eq!(guard.revoke(access, link), Err(Forbidden));
        }
        for channel in [
            OTHER,
            FOREIGN,
            Channel {
                channel_id: 0,
                ..ROOM
            },
        ] {
            let request = Issue {
                channel,
                ..malformed
            };
            assert_eq!(guard.issue(ADMIN, request, &TOKEN, -1), Err(Forbidden));
            let wrong = Link { channel, ..link };
            let access = Access {
                channel,
                membership: Some(Membership {
                    channel,
                    ..MODERATOR
                }),
                ..ADMIN
            };
            assert_eq!(guard.revoke(access, wrong), Err(Forbidden));
            assert_eq!(guard.redeem(access, wrong, &TOKEN, 10), Err(Forbidden));
        }
        assert_eq!(guard.redeem(JOINER, link, &TOKEN, 10), Ok(()));
    }

    #[test]
    fn ineligible_principals_cannot_probe_or_advance_time() {
        let (mut guard, link) = issued();
        for access in [
            Access {
                external_guest: true,
                ..ADMIN
            },
            Access {
                actor: Actor {
                    guest: true,
                    ..ADMIN.actor
                },
                ..ADMIN
            },
            Access {
                actor: Actor {
                    tenant_id: 2,
                    ..ADMIN.actor
                },
                ..ADMIN
            },
            Access {
                actor: Actor {
                    user_id: 0,
                    ..ADMIN.actor
                },
                ..ADMIN
            },
            Access {
                origin: Origin::Agent,
                ..ADMIN
            },
            Access {
                origin: Origin::Impersonation,
                ..ADMIN
            },
            Access {
                channel: OTHER,
                ..ADMIN
            },
        ] {
            assert_eq!(guard.issue(access, REQUEST, &TOKEN, -1), Err(Forbidden));
            assert_eq!(guard.revoke(access, link), Err(Forbidden));
            assert_eq!(guard.redeem(access, link, &TOKEN, 20), Err(Forbidden));
        }
        assert_eq!(guard.redeem(JOINER, link, &TOKEN, 10), Ok(()));
    }

    #[test]
    fn channel_closure_blocks_issue_and_redemption_but_allows_revoke() {
        for access in [
            Access {
                restricted: true,
                ..ADMIN
            },
            Access {
                private_compliance: true,
                ..ADMIN
            },
            Access {
                archived: true,
                ..ADMIN
            },
        ] {
            let (mut guard, link) = issued();
            assert_eq!(
                guard.issue(access, REQUEST, &[9; 32], 10),
                Err(Denial::ChannelBlocked)
            );
            assert_eq!(guard.redeem(access, link, &TOKEN, 10), Err(Forbidden));
            assert_eq!(guard.revoke(access, link), Ok(()));
            assert_eq!(guard.revoke(access, link), Ok(()));
            assert_eq!(guard.revoke(JOINER, link), Err(Forbidden));
            assert_eq!(guard.redeem(JOINER, link, &TOKEN, 10), Err(Forbidden));
            assert_eq!(guard.find(link).unwrap().uses, 0);
            assert_eq!(
                guard.issue(ADMIN, REQUEST, &TOKEN, 10),
                Err(Denial::InvalidToken)
            );
        }
    }

    #[test]
    fn invalid_limits_time_and_entropy_never_allocate_an_id() {
        let mut guard = ChannelInviteLinkGuard::new(1).unwrap();
        for ttl_secs in [-1, 0, MAX_TTL_SECS + 1] {
            let request = Issue {
                ttl_secs,
                ..REQUEST
            };
            assert_eq!(
                guard.issue(ADMIN, request, &TOKEN, 0),
                Err(Denial::InvalidTtl)
            );
        }
        for max_uses in [0, MAX_USES + 1, usize::MAX] {
            let request = Issue {
                max_uses,
                ..REQUEST
            };
            assert_eq!(
                guard.issue(ADMIN, request, &TOKEN, 0),
                Err(Denial::InvalidUseLimit)
            );
        }
        for now in [-1, i64::MAX] {
            assert_eq!(
                guard.issue(ADMIN, REQUEST, &TOKEN, now),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(
            guard.issue(ADMIN, REQUEST, &[0; 32], 0),
            Err(Denial::InvalidToken)
        );
        let request = Issue {
            ttl_secs: MAX_TTL_SECS,
            max_uses: MAX_USES,
            ..REQUEST
        };
        let link = guard.issue(ADMIN, request, &TOKEN, 0).unwrap();
        assert_eq!(link.id, 1);
        for _ in 0..MAX_USES {
            assert_eq!(guard.redeem(JOINER, link, &TOKEN, 0), Ok(()));
        }
        assert_eq!(guard.redeem(JOINER, link, &TOKEN, 0), Err(Forbidden));
        assert_eq!(guard.find(link).unwrap().uses, MAX_USES);
        assert_eq!(
            guard.issue(ADMIN, REQUEST, &TOKEN, 0),
            Err(Denial::InvalidToken)
        );
    }

    #[test]
    fn only_exact_secrets_spend_uses_and_expiry_is_exclusive() {
        let (mut guard, link) = issued();
        let hash = Sha256::digest(TOKEN);
        let mut wrong = TOKEN;
        wrong[31] ^= 1;
        for token in [&[7; 31][..], &[7; 33], &wrong, &hash] {
            assert_eq!(guard.redeem(JOINER, link, token, 20), Err(Forbidden));
        }
        for now in [-1, 9] {
            assert_eq!(guard.redeem(JOINER, link, &TOKEN, now), Err(Forbidden));
        }
        assert_eq!(guard.redeem(JOINER, link, &TOKEN, 18), Ok(()));
        assert_eq!(guard.redeem(JOINER, link, &TOKEN, 17), Err(Forbidden));
        assert_eq!(
            guard.issue(ADMIN, REQUEST, &[8; 32], 17),
            Err(Denial::InvalidTime)
        );
        assert_eq!(guard.redeem(JOINER, link, &TOKEN, 20), Err(Forbidden));
        assert_eq!(guard.redeem(JOINER, link, &TOKEN, 19), Err(Forbidden));
        assert_eq!(guard.find(link).unwrap().uses, 1);
    }

    #[test]
    fn spent_link_retry_fences_rollback_for_other_links() -> Result<(), Denial> {
        let (mut guard, short) = issued();
        let request = Issue {
            ttl_secs: 20,
            max_uses: 1,
            ..REQUEST
        };
        let long = guard.issue(ADMIN, request, &[8; 32], 10)?;
        guard.redeem(JOINER, long, &[8; 32], 11)?;
        assert_eq!(guard.redeem(JOINER, long, &[8; 32], 20), Err(Forbidden));
        assert_eq!(guard.redeem(JOINER, short, &TOKEN, 19), Err(Forbidden));
        assert_eq!(guard.find(short)?.uses, 0);
        assert_eq!(guard.find(long)?.uses, 1);
        Ok(())
    }

    #[test]
    fn revoked_link_retry_fences_rollback_for_other_links() -> Result<(), Denial> {
        let (mut guard, short) = issued();
        let request = Issue {
            ttl_secs: 20,
            ..REQUEST
        };
        let revoked = guard.issue(ADMIN, request, &[8; 32], 10)?;
        guard.revoke(ADMIN, revoked)?;
        assert_eq!(guard.redeem(JOINER, revoked, &TOKEN, 20), Err(Forbidden));
        guard.redeem(JOINER, short, &TOKEN, 19)?;
        assert_eq!(guard.redeem(JOINER, revoked, &[8; 32], 20), Err(Forbidden));
        assert_eq!(guard.redeem(JOINER, short, &TOKEN, 19), Err(Forbidden));
        assert_eq!(guard.find(short)?.uses, 1);
        assert_eq!(guard.find(revoked)?.uses, 0);
        Ok(())
    }

    #[test]
    fn links_in_one_channel_have_independent_secrets_budgets_and_revocation() {
        let (mut guard, first) = issued();
        let second = guard.issue(ADMIN, REQUEST, &[8; 32], 10).unwrap();
        assert_eq!(guard.redeem(JOINER, first, &[8; 32], 10), Err(Forbidden));
        assert_eq!(guard.redeem(JOINER, second, &TOKEN, 10), Err(Forbidden));
        assert_eq!(guard.redeem(JOINER, first, &TOKEN, 10), Ok(()));
        assert_eq!(guard.revoke(ADMIN, first), Ok(()));
        assert_eq!(guard.redeem(JOINER, first, &TOKEN, 10), Err(Forbidden));
        assert_eq!(guard.redeem(JOINER, second, &[8; 32], 19), Ok(()));
        assert_eq!(guard.redeem(JOINER, second, &[8; 32], 19), Ok(()));
        assert_eq!(guard.redeem(JOINER, second, &[8; 32], 19), Err(Forbidden));
    }

    #[test]
    fn capacity_is_per_tenant_and_expiry_reclaims_slots() {
        let (mut guard, first) = issued();
        // Seed the remaining slots directly to avoid a quadratic test setup.
        for _ in 1..MAX_INVITES {
            guard.last_id += 1;
            let id = guard.last_id;
            guard.invites.push(Invite {
                link: Link { id, channel: ROOM },
                digest: CtOutput::new(Sha256::digest(id.to_be_bytes())),
                expires_at_secs: 20,
                max_uses: 1,
                uses: 0,
                revoked: false,
            });
        }
        assert_eq!(guard.revoke(ADMIN, first), Ok(()));
        assert_eq!(
            guard.issue(ADMIN, REQUEST, &[8; 32], 19),
            Err(Denial::AtCapacity)
        );
        let mut other = ChannelInviteLinkGuard::new(FOREIGN.tenant_id).unwrap();
        let access = Access {
            channel: FOREIGN,
            actor: Actor {
                tenant_id: FOREIGN.tenant_id,
                ..ADMIN.actor
            },
            membership: Some(Membership {
                channel: FOREIGN,
                ..MODERATOR
            }),
            ..ADMIN
        };
        let request = Issue {
            channel: FOREIGN,
            max_uses: 1,
            ..REQUEST
        };
        let link = other.issue(access, request, &[8; 32], 0).unwrap();
        assert_eq!(other.redeem(access, link, &[8; 32], 0), Ok(()));
        assert_eq!(other.redeem(access, link, &[8; 32], 0), Err(Forbidden));
        let next = guard.issue(ADMIN, REQUEST, &[9; 32], 20).unwrap();
        assert_eq!(guard.invites.len(), 1);
        assert_eq!(next.id, u64::try_from(MAX_INVITES).unwrap() + 1);
        assert_eq!(guard.redeem(JOINER, first, &TOKEN, 20), Err(Forbidden));
    }

    #[test]
    fn overflow_cannot_wrap_a_counter_or_replace_a_link() {
        let (mut guard, link) = issued();
        guard.last_id = u64::MAX;
        assert_eq!(
            guard.issue(ADMIN, REQUEST, &[8; 32], 20),
            Err(Denial::AtCapacity)
        );
        guard.find(link).unwrap().uses = usize::MAX;
        assert_eq!(guard.redeem(JOINER, link, &TOKEN, 10), Err(Forbidden));
        assert_eq!(guard.find(link).unwrap().uses, usize::MAX);
    }
}
