//! G17 (#1182) from decoded invitation metadata to item and attachment reads.

use serde_json::json;
use setjoin_guests::guest_history_scope::{
    Attachment, Binding, Denied, GuestAccess, GuestHistoryScope, Invitation, Item,
};
use setjoin_guests::Prepared;

const DAY: i64 = 86_400;
const ISSUED: i64 = 1_767_268_800; // 2026-01-01 12:00 UTC
const REDEEMED: i64 = ISSUED + 60;
const JOINED: i64 = REDEEMED + 3 * DAY;
const NOW: i64 = REDEEMED + 4 * DAY + 37;
const ACCESS: GuestAccess = GuestAccess {
    binding: Binding {
        tenant_id: 11,
        sponsor_id: 22,
        guest_id: 33,
        invite_id: 44,
        resource_id: 55,
    },
    joined_at_unix: JOINED,
};

fn invitation(scope: GuestHistoryScope) -> Invitation {
    // The reducer returns the IDs. Membership and redemption are separate live records.
    let prepared = Prepared::decode(
        json!({
            "guest": 33,
            "invite": 44,
            "expires": "2026-01-08T12:00:00Z",
            "from": "noreply@host.example",
            "org": "host.example",
            "base": "https://host.example",
            "ttl": 7,
            "email": "guest@partner.example"
        })
        .to_string(),
    )
    .expect("valid guest invitation response");
    Invitation {
        binding: Binding {
            guest_id: prepared.guest,
            invite_id: prepared.invite,
            ..ACCESS.binding
        },
        scope,
        redeemed_at_unix: Some(REDEEMED),
        effective_from_unix: ISSUED,
        expires_at_unix: ISSUED + 7 * DAY,
        revoked_at_unix: None,
    }
}

fn item(created_at_unix: i64) -> Item {
    Item {
        tenant_id: ACCESS.binding.tenant_id,
        resource_id: ACCESS.binding.resource_id,
        item_id: 66,
        created_at_unix,
    }
}

const FILE: Attachment = Attachment {
    tenant_id: ACCESS.binding.tenant_id,
    resource_id: ACCESS.binding.resource_id,
    parent_item_id: 66,
};

#[track_caller]
fn check_reads(invite: &Invitation, created: i64, now: i64, expected: Result<(), Denied>) {
    let parent = item(created);
    assert_eq!(invite.authorize_item(&ACCESS, &parent, now), expected);
    assert_eq!(
        invite.authorize_attachment(&ACCESS, &FILE, &parent, now),
        expected
    );
}

#[test]
fn redemption_is_required_and_default_history_starts_at_join() {
    let mut invite = invitation(GuestHistoryScope::default());
    invite.redeemed_at_unix = None;
    check_reads(&invite, JOINED, NOW, Err(Denied));
    invite.redeemed_at_unix = Some(REDEEMED);
    check_reads(&invite, JOINED - 1, NOW, Err(Denied));
    check_reads(&invite, JOINED, NOW, Ok(()));

    invite.scope = GuestHistoryScope::SinceInviteRedemption;
    check_reads(&invite, REDEEMED - 1, NOW, Err(Denied));
    check_reads(&invite, REDEEMED, NOW, Ok(()));
}

#[test]
fn two_day_window_includes_pre_join_history_and_rolls_forward_by_the_second() {
    let invite = invitation(GuestHistoryScope::BoundedDays { days: 2 });
    let oldest = NOW - 2 * DAY;
    check_reads(&invite, oldest - 1, NOW, Err(Denied));
    check_reads(&invite, oldest, NOW, Ok(()));
    check_reads(&invite, oldest, NOW + 1, Err(Denied));
    check_reads(&invite, oldest + 1, NOW + 1, Ok(()));
    check_reads(&invite, NOW, NOW, Ok(()));
    check_reads(&invite, NOW + 1, NOW, Err(Denied));
}

#[test]
fn widening_the_window_cannot_override_redemption_or_a_later_reentry_floor() {
    let mut invite = invitation(GuestHistoryScope::BoundedDays { days: 0 });
    check_reads(&invite, NOW, NOW, Err(Denied));
    invite.scope = GuestHistoryScope::BoundedDays { days: u32::MAX };
    check_reads(&invite, REDEEMED - 1, NOW, Err(Denied));
    check_reads(&invite, REDEEMED, NOW, Ok(()));

    invite.effective_from_unix = NOW - 60;
    check_reads(&invite, NOW - 61, NOW, Err(Denied));
    check_reads(&invite, NOW - 60, NOW, Ok(()));
}

#[test]
fn a_visible_item_cannot_stand_in_for_an_older_attachment_parent() {
    let invite = invitation(GuestHistoryScope::BoundedDays { days: 1 });
    check_reads(&invite, NOW - DAY - 1, NOW, Err(Denied));
    let other = Item {
        item_id: FILE.parent_item_id + 1,
        ..item(NOW)
    };
    assert_eq!(invite.authorize_item(&ACCESS, &other, NOW), Ok(()));
    assert_eq!(
        invite.authorize_attachment(&ACCESS, &FILE, &other, NOW),
        Err(Denied)
    );
}

#[test]
fn previous_reads_do_not_survive_expiry_or_revocation() {
    let mut invite = invitation(GuestHistoryScope::SinceInviteRedemption);
    let expiry = invite.expires_at_unix;
    check_reads(&invite, JOINED, expiry - 1, Ok(()));
    check_reads(&invite, JOINED, expiry, Err(Denied));

    check_reads(&invite, JOINED, NOW, Ok(()));
    invite.revoked_at_unix = Some(NOW);
    check_reads(&invite, JOINED, NOW, Err(Denied));
}

#[test]
fn only_the_current_sponsored_membership_can_read_in_window_history() {
    let invite = invitation(GuestHistoryScope::BoundedDays { days: 2 });
    let parent = item(NOW - 2 * DAY);
    check_reads(&invite, parent.created_at_unix, NOW, Ok(()));

    let current = ACCESS.binding;
    for binding in [
        Binding {
            invite_id: current.invite_id - 1,
            ..current
        },
        Binding {
            sponsor_id: current.sponsor_id + 1,
            ..current
        },
        Binding {
            guest_id: current.guest_id + 1,
            ..current
        },
        Binding {
            tenant_id: current.tenant_id + 1,
            ..current
        },
        Binding {
            resource_id: current.resource_id + 1,
            ..current
        },
    ] {
        let access = GuestAccess { binding, ..ACCESS };
        assert_eq!(invite.authorize_item(&access, &parent, NOW), Err(Denied));
        assert_eq!(
            invite.authorize_attachment(&access, &FILE, &parent, NOW),
            Err(Denied)
        );
    }
}
