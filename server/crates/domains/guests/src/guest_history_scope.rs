//! G17 history preflight for an already authorized resource. Resolve the
//! invitation, membership and target from live server records on every read,
//! including attachment downloads. Never cache success or take policy, identity,
//! timestamps or parent links from a guest. Ordinary resource and download
//! permissions still apply.
#![forbid(unsafe_code)]

const SECONDS_PER_DAY: i64 = 86_400;

/// All refusals have the same public representation as an inaccessible item.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub enum GuestHistoryScope {
    /// Only items created from the current resource join onward.
    #[default]
    NoPriorHistory,
    /// Include history back to redemption of this specific invitation.
    SinceInviteRedemption,
    /// Rolling, fixed 24-hour days, never reaching before redemption.
    BoundedDays { days: u32 },
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub sponsor_id: i64,
    pub guest_id: i64,
    pub invite_id: i64,
    pub resource_id: i64,
}

/// Verified guest and current sponsored membership. The guest has no input
/// for selecting a history mode or moving the invitation's lower bound.
pub struct GuestAccess {
    pub binding: Binding,
    pub joined_at_unix: i64,
}

/// Committed invitation with sponsor-approved policy. Times are Unix seconds.
pub struct Invitation {
    pub binding: Binding,
    pub scope: GuestHistoryScope,
    pub redeemed_at_unix: Option<i64>,
    /// Inclusive hard floor, including any stricter re-entry restriction.
    pub effective_from_unix: i64,
    /// Exclusive deadline.
    pub expires_at_unix: i64,
    /// Any recorded revocation is terminal, even under clock skew.
    pub revoked_at_unix: Option<i64>,
}

pub struct Item {
    pub tenant_id: i64,
    pub resource_id: i64,
    pub item_id: i64,
    pub created_at_unix: i64,
}

/// Canonical parent link of the exact attachment being released.
pub struct Attachment {
    pub tenant_id: i64,
    pub resource_id: i64,
    pub parent_item_id: i64,
}

impl Invitation {
    fn history_start(&self, access: &GuestAccess, now_unix: i64) -> Result<i64, Denied> {
        let binding = self.binding;
        let redeemed = self.redeemed_at_unix.ok_or(Denied)?;
        if binding != access.binding
            || binding.tenant_id <= 0
            || binding.sponsor_id <= 0
            || binding.guest_id <= 0
            || binding.sponsor_id == binding.guest_id
            || binding.invite_id <= 0
            || binding.resource_id <= 0
            || self.revoked_at_unix.is_some()
            || now_unix >= self.expires_at_unix
            || !(0..=now_unix).contains(&redeemed)
            || !(0..=now_unix).contains(&access.joined_at_unix)
            || !(0..=now_unix).contains(&self.effective_from_unix)
        {
            return Err(Denied);
        }

        let floor = redeemed.max(self.effective_from_unix);
        match self.scope {
            GuestHistoryScope::NoPriorHistory => Ok(floor.max(access.joined_at_unix)),
            GuestHistoryScope::SinceInviteRedemption => Ok(floor),
            GuestHistoryScope::BoundedDays { days: 0 } => Err(Denied),
            GuestHistoryScope::BoundedDays { days } => {
                let start = now_unix
                    .checked_sub(i64::from(days) * SECONDS_PER_DAY)
                    .ok_or(Denied)?;
                Ok(floor.max(start))
            }
        }
    }

    pub fn authorize_item(
        &self,
        access: &GuestAccess,
        item: &Item,
        now_unix: i64,
    ) -> Result<(), Denied> {
        let start = self.history_start(access, now_unix)?;
        if item.tenant_id != self.binding.tenant_id
            || item.resource_id != self.binding.resource_id
            || item.item_id <= 0
            || !(start..=now_unix).contains(&item.created_at_unix)
        {
            return Err(Denied);
        }
        Ok(())
    }

    /// A newer upload or a previously successful read cannot bypass the
    /// original item's current visibility.
    pub fn authorize_attachment(
        &self,
        access: &GuestAccess,
        attachment: &Attachment,
        parent: &Item,
        now_unix: i64,
    ) -> Result<(), Denied> {
        if attachment.tenant_id != parent.tenant_id
            || attachment.resource_id != parent.resource_id
            || attachment.parent_item_id != parent.item_id
        {
            return Err(Denied);
        }
        self.authorize_item(access, parent, now_unix)
    }
}

#[cfg(test)]
mod tests {
    use super::GuestHistoryScope::*;
    use super::*;

    const REDEEMED: i64 = 1_700_000_000;
    const JOINED: i64 = REDEEMED + 86_400;
    const NOW: i64 = REDEEMED + 4 * 86_400;
    const BINDING: Binding = Binding {
        tenant_id: 1,
        sponsor_id: 2,
        guest_id: 3,
        invite_id: 4,
        resource_id: 5,
    };
    const ACCESS: GuestAccess = GuestAccess {
        binding: BINDING,
        joined_at_unix: JOINED,
    };
    const ATTACHMENT: Attachment = Attachment {
        tenant_id: BINDING.tenant_id,
        resource_id: BINDING.resource_id,
        parent_item_id: 6,
    };

    fn invitation(scope: GuestHistoryScope) -> Invitation {
        Invitation {
            binding: BINDING,
            scope,
            redeemed_at_unix: Some(REDEEMED),
            effective_from_unix: REDEEMED - 1,
            expires_at_unix: NOW + 10,
            revoked_at_unix: None,
        }
    }

    fn item(created_at_unix: i64) -> Item {
        Item {
            tenant_id: BINDING.tenant_id,
            resource_id: BINDING.resource_id,
            item_id: ATTACHMENT.parent_item_id,
            created_at_unix,
        }
    }

    fn check_both(invite: &Invitation, created: i64, now: i64, expected: Result<(), Denied>) {
        let parent = item(created);
        assert_eq!(invite.authorize_item(&ACCESS, &parent, now), expected);
        assert_eq!(
            invite.authorize_attachment(&ACCESS, &ATTACHMENT, &parent, now),
            expected
        );
    }

    #[test]
    fn default_excludes_history_before_current_join() {
        let invite = invitation(GuestHistoryScope::default());
        check_both(&invite, JOINED - 1, NOW, Err(Denied));
        check_both(&invite, JOINED, NOW, Ok(()));
        check_both(&invite, NOW, NOW, Ok(()));
        check_both(&invite, NOW + 1, NOW, Err(Denied));
    }

    #[test]
    fn preprovisioned_membership_cannot_expose_pre_redemption_history() {
        let invite = Invitation {
            redeemed_at_unix: Some(NOW),
            ..invitation(NoPriorHistory)
        };
        check_both(&invite, NOW - 1, NOW, Err(Denied));
        check_both(&invite, NOW, NOW, Ok(()));
    }

    #[test]
    fn redemption_is_inclusive_and_even_a_long_window_cannot_precede_it() {
        for scope in [SinceInviteRedemption, BoundedDays { days: u32::MAX }] {
            let invite = invitation(scope);
            check_both(&invite, REDEEMED - 1, NOW, Err(Denied));
            check_both(&invite, REDEEMED, NOW, Ok(()));
        }
    }

    #[test]
    fn bounded_history_and_attachments_age_out_together() {
        let invite = invitation(BoundedDays { days: 2 });
        let start = NOW - 172_800;
        check_both(&invite, start - 1, NOW, Err(Denied));
        check_both(&invite, start, NOW, Ok(()));
        check_both(&invite, start, NOW + 1, Err(Denied));
        check_both(&invitation(BoundedDays { days: 0 }), NOW, NOW, Err(Denied));
    }

    #[test]
    fn no_mode_widens_a_stricter_effective_floor() {
        for scope in [
            NoPriorHistory,
            SinceInviteRedemption,
            BoundedDays { days: 2 },
        ] {
            let invite = Invitation {
                effective_from_unix: NOW - 1,
                ..invitation(scope)
            };
            check_both(&invite, NOW - 2, NOW, Err(Denied));
            check_both(&invite, NOW - 1, NOW, Ok(()));
        }
    }

    #[test]
    fn missing_or_invalid_redemption_never_grants_access() {
        for redeemed_at_unix in [None, Some(-1), Some(NOW + 1)] {
            let invite = Invitation {
                redeemed_at_unix,
                ..invitation(SinceInviteRedemption)
            };
            check_both(&invite, NOW, NOW, Err(Denied));
        }
    }

    #[test]
    fn expiration_cuts_off_older_items_at_the_deadline() {
        let invite = invitation(NoPriorHistory);
        let expiry = invite.expires_at_unix;
        check_both(&invite, JOINED, expiry - 1, Ok(()));
        check_both(&invite, JOINED, expiry, Err(Denied));
        check_both(&invite, JOINED, expiry + 1, Err(Denied));
    }

    #[test]
    fn revocation_immediately_removes_old_and_new_items_and_attachments() {
        let mut invite = invitation(SinceInviteRedemption);
        check_both(&invite, JOINED, NOW - 1, Ok(()));
        invite.revoked_at_unix = Some(NOW);
        check_both(&invite, JOINED, NOW, Err(Denied));
        check_both(&invite, NOW, NOW, Err(Denied));
        check_both(&invite, NOW + 1, NOW + 1, Err(Denied));
        check_both(&invite, JOINED, NOW - 1, Err(Denied));
    }

    #[test]
    fn a_different_binding_cannot_reuse_the_invitation() {
        let invite = invitation(SinceInviteRedemption);
        for binding in [
            Binding {
                tenant_id: 9,
                ..BINDING
            },
            Binding {
                sponsor_id: 9,
                ..BINDING
            },
            Binding {
                guest_id: 9,
                ..BINDING
            },
            Binding {
                invite_id: 9,
                ..BINDING
            },
            Binding {
                resource_id: 9,
                ..BINDING
            },
        ] {
            let access = GuestAccess { binding, ..ACCESS };
            assert_eq!(invite.authorize_item(&access, &item(NOW), NOW), Err(Denied));
        }
    }

    #[test]
    fn guest_cannot_sponsor_their_own_history() {
        let binding = Binding {
            sponsor_id: BINDING.guest_id,
            ..BINDING
        };
        let invite = Invitation {
            binding,
            ..invitation(SinceInviteRedemption)
        };
        let access = GuestAccess { binding, ..ACCESS };
        assert_eq!(invite.authorize_item(&access, &item(NOW), NOW), Err(Denied));
    }

    #[test]
    fn foreign_items_and_substituted_attachment_parents_are_hidden() {
        let invite = invitation(NoPriorHistory);
        for foreign in [
            Item {
                tenant_id: 9,
                ..item(NOW)
            },
            Item {
                resource_id: 9,
                ..item(NOW)
            },
        ] {
            assert_eq!(invite.authorize_item(&ACCESS, &foreign, NOW), Err(Denied));
        }
        let visible = item(NOW);
        for attachment in [
            Attachment {
                tenant_id: 9,
                ..ATTACHMENT
            },
            Attachment {
                resource_id: 9,
                ..ATTACHMENT
            },
            Attachment {
                parent_item_id: 9,
                ..ATTACHMENT
            },
        ] {
            assert_eq!(
                invite.authorize_attachment(&ACCESS, &attachment, &visible, NOW),
                Err(Denied)
            );
        }
    }
}
