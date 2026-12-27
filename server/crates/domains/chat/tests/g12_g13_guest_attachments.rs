#![forbid(unsafe_code)]

use setjoin_chat::{
    file_preview_mime_guard as preview, guest_expiry_sweep as expiry, guest_invite_fence as invite,
    message_edit_ledger as edit,
    offline_sync::{Content, OfflineSync},
    pin_limit_guard as pin,
    retention_purge_plan::Holds,
    thread_summary::Parent,
    thread_unread_cursor as history, upload_scan_gate as scan,
};
use sha2::{Digest, Sha256};
use std::sync::mpsc::TryRecvError;

const CHANNEL: pin::Channel = pin::Channel {
    tenant_id: 1,
    channel_id: 2,
};
const ACTOR: pin::Actor = pin::Actor {
    tenant_id: 1,
    user_id: 3,
    guest: false,
};
const MEMBER: pin::Membership = pin::Membership {
    channel: CHANNEL,
    user_id: ACTOR.user_id,
    role: pin::Role::Moderator,
    can_post: true,
};

#[test]
fn invite_and_membership_evict_at_the_same_exclusive_deadline() {
    let sponsor = invite::Sponsor {
        tenant_id: 1,
        channel_id: 2,
        user_id: 3,
    };
    let guest = invite::Guest {
        tenant_id: 1,
        channel_id: 2,
        user_id: 4,
        domain: "example.org",
    };
    let token = invite::TokenDigest([7; 32]);
    let mut fence =
        invite::GuestInviteFence::new(1, "example.com", &[guest.domain], &[], 60).unwrap();
    fence.grant_sponsorship(sponsor).unwrap();
    let deadline = fence
        .issue(sponsor, token, guest.domain, 1, 60, 100)
        .unwrap();
    assert_eq!(deadline, 160);
    let (grant, invite_rx) = fence.redeem(token, guest, 110).unwrap();
    for other in [
        invite::Guest {
            tenant_id: 9,
            ..guest
        },
        invite::Guest {
            channel_id: 9,
            ..guest
        },
        invite::Guest {
            user_id: 9,
            ..guest
        },
    ] {
        assert_eq!(
            fence.authorize(&grant, other, 110),
            Err(invite::Denial::WrongGuest)
        );
    }

    let key = expiry::MembershipKey {
        tenant_id: 1,
        membership_id: 8,
    };
    let row = expiry::GuestMembership {
        key,
        joined_at_secs: 110,
        expires_at_secs: deadline,
    };
    let status = Some(expiry::GuestStatus {
        key,
        suspended: false,
        domain_blocked: false,
    });
    let mut sweep = expiry::GuestExpirySweep::new(1, 110, &[row]).unwrap();
    let member_rx = sweep.watch(key, 110, status).unwrap();
    fence.authorize(&grant, guest, 159).unwrap();
    assert_eq!(
        sweep.sweep(159, |_| status).unwrap().next_expiry_secs,
        Some(160)
    );
    assert_eq!(invite_rx.try_recv(), Err(TryRecvError::Empty));
    assert_eq!(member_rx.try_recv(), Err(TryRecvError::Empty));

    // Dispatch must fail even before the timer processes the deadline.
    assert_eq!(
        fence.authorize(&grant, guest, 160),
        Err(invite::Denial::Expired)
    );
    assert_eq!(
        sweep.check(key, 160, status),
        Err(expiry::SweepError::Revoked(
            expiry::RevocationReason::Expired
        ))
    );
    assert_eq!(invite_rx.try_recv(), Err(TryRecvError::Disconnected));
    assert_eq!(member_rx.try_recv(), Err(TryRecvError::Disconnected));
    let plan = sweep.sweep(161, |_| status).unwrap();
    assert_eq!(plan.audit.expired, 1);
    assert_eq!(plan.next_expiry_secs, None);
    assert!(plan.batches().flatten().eq([&expiry::Revocation {
        key,
        reason: expiry::RevocationReason::Expired
    }]));
}

#[test]
fn guest_history_floor_and_membership_generation_fence_unread_mentions(
) -> Result<(), history::CursorError> {
    let scope = history::Scope {
        tenant_id: 1,
        channel_id: 2,
        user_id: 4,
        thread_root: None,
        generation: 1,
    };
    let access = history::Access {
        scope,
        membership: history::Membership::Active,
        chat_entitled: true,
        history_floor_seq: 20,
        change_seq: 25,
    };
    let mut cursor = history::UnreadCursor::new(scope, access, 0)?;
    let row = |seq| history::Message {
        scope,
        message_id: 100 + seq,
        parent: Parent::Root,
        seq,
        deleted: false,
        mentions_me: true,
    };
    assert!(!cursor.reconcile(access, row(19))?);
    assert!(!cursor.reconcile(access, row(20))?);
    assert!(cursor.reconcile(access, row(21))?);
    assert_eq!(
        cursor.receipt(access)?,
        history::Receipt {
            scope,
            read_through: 20,
            unread_count: 1,
            mention_count: 1
        }
    );
    let narrowed = history::Access {
        history_floor_seq: 21,
        ..access
    };
    assert_eq!(cursor.acknowledge(narrowed, 0)?, 21);
    assert!(!cursor.reconcile(access, row(21))?);
    assert_eq!(cursor.receipt(access)?.mention_count, 0);
    let renewed = history::Scope {
        generation: 2,
        ..scope
    };
    let fresh = history::Access {
        scope: renewed,
        ..narrowed
    };
    assert_eq!(cursor.receipt(fresh), Err(history::CursorError::Denied));
    assert_eq!(cursor.receipt(access), Err(history::CursorError::Denied));
    let mut next = history::UnreadCursor::new(renewed, fresh, 0)?;
    assert_eq!(
        next.reconcile(fresh, row(22)),
        Err(history::CursorError::Denied)
    );
    Ok(())
}

const JPEG: &[u8] = b"\xff\xd8\xff\xe0\x00\x02\xff\xda\xff\xd9";

#[test]
fn preview_requires_matching_scope_extension_declaration_and_framing() -> Result<(), preview::Denial>
{
    let file = preview::PreviewFile {
        channel: CHANNEL,
        size_bytes: JPEG.len() as u64,
        filename: "photo.JPG",
        mime_type: "image/jpeg",
        body: JPEG,
    };
    let guard = preview::FilePreviewMimeGuard {
        channel: CHANNEL,
        max_bytes: file.size_bytes,
    };
    assert_eq!(
        guard.plan_preview(file)?,
        scan::DownloadPlan {
            content_type: "image/jpeg",
            content_disposition: "inline",
            x_content_type_options: "nosniff",
        }
    );
    let truncated = &JPEG[..JPEG.len() - 1];
    for ambiguous in [
        preview::PreviewFile {
            filename: "photo.html.jpg",
            ..file
        },
        preview::PreviewFile {
            mime_type: "image/png",
            ..file
        },
        preview::PreviewFile {
            body: truncated,
            size_bytes: truncated.len() as u64,
            ..file
        },
    ] {
        assert_eq!(
            guard.plan_preview(ambiguous)?,
            scan::DownloadPlan {
                content_type: "application/octet-stream",
                content_disposition: "attachment",
                x_content_type_options: "nosniff",
            }
        );
    }
    let foreign = pin::Channel {
        channel_id: 9,
        ..CHANNEL
    };
    assert_eq!(
        guard.plan_preview(preview::PreviewFile {
            channel: foreign,
            ..file
        }),
        Err(preview::Denial::AccessDenied)
    );
    Ok(())
}

#[test]
fn prior_clean_upload_cannot_bypass_download_rechecks() -> Result<(), scan::Denial> {
    let digest = Sha256::digest(JPEG);
    let hex = format!("{digest:x}");
    let clean = scan::ScanVerdict::Clean {
        channel: CHANNEL,
        sha256: digest.into(),
    };
    let file = scan::Attachment {
        channel: CHANNEL,
        sha256: &hex,
        size_bytes: JPEG.len() as u64,
        mime_type: "image/jpeg",
        body: JPEG,
    };
    let mut gate = scan::UploadScanGate {
        channel: CHANNEL,
        actor: ACTOR,
        membership: Some(MEMBER),
        max_bytes: file.size_bytes,
    };
    gate.admit_upload(file, clean)?;
    assert_eq!(
        gate.admit_download(file, clean, true)?.content_disposition,
        "inline"
    );
    assert_eq!(
        gate.admit_download(file, scan::ScanVerdict::Quarantined, true),
        Err(scan::Denial::ScanRequired)
    );
    assert_eq!(
        gate.admit_download(
            scan::Attachment {
                mime_type: "image/png",
                ..file
            },
            clean,
            true
        ),
        Err(scan::Denial::UnsafeType)
    );
    let mut changed = JPEG.to_vec();
    changed[3] = 0xe1;
    assert_eq!(
        gate.admit_download(
            scan::Attachment {
                body: &changed,
                ..file
            },
            clean,
            true
        ),
        Err(scan::Denial::InvalidDigest)
    );
    gate.actor.guest = true;
    assert_eq!(
        gate.admit_download(file, clean, true),
        Err(scan::Denial::AccessDenied)
    );
    gate.actor = ACTOR;
    gate.membership = None;
    for inline in [false, true] {
        assert_eq!(
            gate.admit_download(file, clean, inline),
            Err(scan::Denial::AccessDenied)
        );
    }
    Ok(())
}

#[test]
fn pin_replay_rechecks_authority_and_cannot_extend_the_deadline() -> Result<(), pin::PinError> {
    let guard = pin::PinLimitGuard {
        channel: CHANNEL,
        limit: 1,
        restricted: true,
    };
    let timed = pin::Pin {
        message: pin::PinMessage {
            channel: CHANNEL,
            message_id: 7,
            state: pin::MessageState::Live,
        },
        expires_at_secs: Some(50),
    };
    let rows = [timed];
    let plan = |member, now, target| {
        guard.plan(
            ACTOR,
            member,
            pin::PinList {
                channel: CHANNEL,
                pins: &rows,
            },
            now,
            pin::Change::Pin(target),
        )
    };
    let retry = pin::Pin {
        expires_at_secs: None,
        ..timed
    };
    assert_eq!(plan(None, 49, retry), Err(pin::PinError::Denied));
    let replay = plan(Some(MEMBER), 49, retry)?;
    assert_eq!(replay.decision, pin::Decision::Unchanged);
    assert_eq!(replay.active, rows);
    let mut next = retry;
    next.message.message_id = 8;
    assert_eq!(plan(Some(MEMBER), 49, next), Err(pin::PinError::PinLimit));
    let replacement = plan(Some(MEMBER), 50, next)?;
    assert_eq!(replacement.pruned_ids, [7]);
    assert_eq!(replacement.active, [next]);
    next.message.state = pin::MessageState::Tombstoned;
    assert_eq!(
        plan(Some(MEMBER), 50, next),
        Err(pin::PinError::UnavailableMessage)
    );
    Ok(())
}

#[test]
fn ledger_bounds_utf8_bytes_and_rejects_overflowing_edit_deadlines() {
    let target = edit::MessageKey {
        channel_id: CHANNEL.channel_id,
        message_id: 7,
    };
    let clear = Holds {
        legal: false,
        litigation: false,
    };
    let holds = edit::HoldSnapshot {
        conversation: clear,
        message: clear,
    };
    let create = |body: &str, time| {
        edit::MessageEditLedger::new(target, ACTOR.user_id, time, body, 60, holds)
    };
    let mut body = "é".repeat(edit::MAX_BODY_BYTES / 2);
    assert!(create(&body, i64::MAX - 60).is_ok());
    body.push('x');
    assert_eq!(
        create(&body, 10).err(),
        Some(edit::LedgerError::InvalidBody)
    );
    assert_eq!(
        create("draft", i64::MAX - 59).err(),
        Some(edit::LedgerError::InvalidTime)
    );
}

#[test]
fn delayed_edits_cannot_overwrite_newer_text_or_revive_a_tombstone() {
    let mut cache = OfflineSync::new(1);
    assert!(cache.reconcile(7, 10, Content::Root("original".into())));
    assert!(cache.reconcile(7, 12, Content::Root("latest".into())));
    assert!(!cache.reconcile(7, 11, Content::Root("late".into())));
    assert_eq!(
        cache.message(7).unwrap().content,
        Content::Root("latest".into())
    );
    assert_eq!(cache.unread_count(), 1);
    assert!(cache.reconcile(7, 12, Content::Tombstone));
    assert!(!cache.reconcile(7, 12, Content::Root("latest".into())));
    assert_eq!(cache.message(7).unwrap().content, Content::Tombstone);
    assert_eq!(cache.unread_count(), 0);
}
