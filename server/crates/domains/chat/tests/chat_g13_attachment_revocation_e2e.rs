//! G13 (#1181) in-memory checks for attachment sources and delivery admission.

use setjoin_chat::{
    channel_history_guard::{filter_history, HistoryRow, JoinWindow},
    collaboration_guard::{
        Access, Audience, Binding, Channel, CollaborationGuard, Denied, Membership, Principal,
        Session, Sharing,
    },
    reaction_pin_policy::Role,
    upload_scan_gate::{
        self as scan, Attachment, Denial, DownloadPlan, ScanVerdict, UploadScanGate,
    },
};
use sha2::{Digest, Sha256};
use std::sync::mpsc::TryRecvError;

const ROOM: Channel = Channel {
    owner: Principal {
        tenant_id: 1,
        org_id: 2,
        user_id: 3,
    },
    channel_id: 4,
    generation: 1,
};
const READER: Binding = Binding {
    channel: ROOM,
    actor: Principal {
        user_id: 5,
        ..ROOM.owner
    },
    membership_generation: 1,
};
const SCOPE: scan::Channel = scan::Channel {
    tenant_id: ROOM.owner.tenant_id,
    channel_id: ROOM.channel_id,
};
const MEMBER: scan::Membership = scan::Membership {
    channel: SCOPE,
    user_id: READER.actor.user_id,
    role: Role::Member,
    can_post: true,
};
const JPEG: &[u8] = b"\xff\xd8\xff\xe0\x00\x02\xff\xda\xff\xd9";
const GATE: UploadScanGate = UploadScanGate {
    channel: SCOPE,
    actor: scan::Actor {
        tenant_id: READER.actor.tenant_id,
        user_id: READER.actor.user_id,
        guest: false,
    },
    membership: Some(MEMBER),
    max_bytes: JPEG.len() as u64,
};

fn photo(sha256: &str) -> Attachment<'_> {
    Attachment {
        channel: SCOPE,
        sha256,
        size_bytes: JPEG.len() as u64,
        mime_type: "image/jpeg",
        body: JPEG,
    }
}

fn clean(channel: scan::Channel) -> ScanVerdict {
    ScanVerdict::Clean {
        channel,
        sha256: Sha256::digest(JPEG).into(),
    }
}

fn roster(window: JoinWindow) -> Result<CollaborationGuard, Denied> {
    let owner = Membership {
        binding: Binding {
            actor: ROOM.owner,
            ..READER
        },
        access: Access::Post,
        history_floor: 0,
    };
    let reader = Membership {
        binding: window.binding,
        access: Access::Post,
        history_floor: window.join_floor_seq,
    };
    CollaborationGuard::new(ROOM, Sharing::Internal, &[owner, reader])
}

fn source(message_id: i64, created_seq: i64) -> HistoryRow {
    HistoryRow {
        channel: ROOM,
        message_id,
        created_seq,
        audience: Audience::Internal,
        member_visible: true,
    }
}

#[test]
fn rejoining_does_not_restore_old_sources_of_the_same_file() -> Result<(), Denied> {
    let hex = format!("{:x}", Sha256::digest(JPEG));
    let file = photo(&hex);
    let verdict = clean(SCOPE);
    assert_eq!(GATE.admit_upload(file, verdict), Ok(()));

    // Every source references the same clean file. Resolve the live message
    // before planning delivery, even when the digest is already known.
    let downloads =
        |guard: &CollaborationGuard, session: &Session, window: JoinWindow, rows: &[HistoryRow]| {
            filter_history(guard, session, window.binding, Some(window), rows)
                .map(|row| {
                    assert_eq!(
                        GATE.admit_download(file, verdict, false),
                        Ok(DownloadPlan {
                            content_type: "image/jpeg",
                            content_disposition: "attachment",
                            x_content_type_options: "nosniff",
                        })
                    );
                    row.message_id
                })
                .collect::<Vec<_>>()
        };
    let first = JoinWindow {
        binding: READER,
        join_floor_seq: 7,
        change_seq: 8,
        pre_join_from_seq: None,
    };
    let original = source(101, 8);
    let mut guard = roster(first)?;
    let session = guard.admit(READER)?;
    assert_eq!(downloads(&guard, &session, first, &[original]), [101]);
    assert_eq!(session.eviction.try_recv(), Err(TryRecvError::Empty));

    guard.revoke(READER);
    assert_eq!(session.eviction.try_recv(), Err(TryRecvError::Disconnected));
    assert!(matches!(guard.admit(READER), Err(Denied)));
    assert!(downloads(&guard, &session, first, &[original]).is_empty());
    drop(guard);

    let rejoined = JoinWindow {
        binding: Binding {
            membership_generation: 2,
            ..READER
        },
        join_floor_seq: 9,
        change_seq: 11,
        pre_join_from_seq: None,
    };
    let mut guard = roster(rejoined)?;
    assert!(matches!(guard.admit(READER), Err(Denied)));
    let current = guard.admit(rejoined.binding)?;
    let rows = [
        original,
        source(102, 9),
        source(103, 10),
        source(104, 11),
        source(105, 12),
    ];
    assert!(downloads(&guard, &session, rejoined, &rows).is_empty());
    let replayed_grant = JoinWindow {
        pre_join_from_seq: Some(original.created_seq),
        ..rejoined
    };
    assert!(downloads(&guard, &current, replayed_grant, &rows).is_empty());
    assert_eq!(downloads(&guard, &current, rejoined, &rows), [103, 104]);

    // A deleted source loses access while a sibling reference remains live.
    let mut after_delete = rows;
    after_delete[2].member_visible = false;
    assert_eq!(downloads(&guard, &current, rejoined, &after_delete), [104]);
    Ok(())
}

fn denied(gate: &UploadScanGate, file: Attachment<'_>, verdict: ScanVerdict, reason: Denial) {
    assert_eq!(gate.admit_upload(file, verdict), Err(reason));
    for inline in [false, true] {
        assert_eq!(gate.admit_download(file, verdict, inline), Err(reason));
    }
}

#[test]
fn losing_post_rights_preserves_reads_until_membership_is_revoked() -> Result<(), Denial> {
    let hex = format!("{:x}", Sha256::digest(JPEG));
    let file = photo(&hex);
    let verdict = clean(SCOPE);
    let mut gate = GATE;
    gate.admit_upload(file, verdict)?;
    gate.membership = Some(scan::Membership {
        can_post: false,
        ..MEMBER
    });
    assert_eq!(gate.admit_upload(file, verdict), Err(Denial::AccessDenied));
    for (inline, disposition) in [(false, "attachment"), (true, "inline")] {
        assert_eq!(
            gate.admit_download(file, verdict, inline)?,
            DownloadPlan {
                content_type: "image/jpeg",
                content_disposition: disposition,
                x_content_type_options: "nosniff",
            }
        );
    }

    gate.membership = None;
    denied(&gate, file, verdict, Denial::AccessDenied);
    denied(&gate, file, ScanVerdict::Quarantined, Denial::AccessDenied);
    gate.membership = Some(MEMBER);
    denied(&gate, file, ScanVerdict::Quarantined, Denial::ScanRequired);
    gate.actor.guest = true;
    denied(&gate, file, verdict, Denial::AccessDenied);
    Ok(())
}

#[test]
fn a_clean_digest_cannot_transfer_access_across_scopes() -> Result<(), Denial> {
    let hex = format!("{:x}", Sha256::digest(JPEG));
    let file = photo(&hex);
    let verdict = clean(SCOPE);
    GATE.admit_upload(file, verdict)?;
    GATE.admit_download(file, verdict, true)?;
    for channel in [
        scan::Channel {
            tenant_id: 6,
            ..SCOPE
        },
        scan::Channel {
            channel_id: 7,
            ..SCOPE
        },
    ] {
        let foreign = UploadScanGate {
            membership: Some(scan::Membership { channel, ..MEMBER }),
            ..GATE
        };
        denied(&foreign, file, verdict, Denial::AccessDenied);
        denied(
            &GATE,
            Attachment { channel, ..file },
            verdict,
            Denial::AccessDenied,
        );
        denied(&GATE, file, clean(channel), Denial::AccessDenied);
    }
    let mut other = GATE;
    other.actor.user_id = ROOM.owner.user_id;
    denied(&other, file, verdict, Denial::AccessDenied);
    Ok(())
}

#[test]
fn a_prior_upload_does_not_freeze_the_byte_budget_or_scan() -> Result<(), Denial> {
    let hex = format!("{:x}", Sha256::digest(JPEG));
    let file = photo(&hex);
    let verdict = clean(SCOPE);
    let mut gate = GATE;
    gate.admit_upload(file, verdict)?;
    gate.admit_download(file, verdict, false)?;
    gate.max_bytes -= 1;
    denied(&gate, file, verdict, Denial::InvalidSize);
    for max_bytes in [0, scan::MAX_ATTACHMENT_BYTES + 1, u64::MAX] {
        gate.max_bytes = max_bytes;
        denied(&gate, file, verdict, Denial::InvalidPolicy);
    }
    gate.max_bytes = scan::MAX_ATTACHMENT_BYTES;
    gate.admit_download(file, verdict, true)?;
    let partial = Attachment {
        body: &JPEG[..JPEG.len() - 1],
        ..file
    };
    denied(&gate, partial, verdict, Denial::InvalidSize);
    let mut changed = JPEG.to_vec();
    changed[3] = 0xe1;
    let replacement = Attachment {
        body: &changed,
        ..file
    };
    denied(&gate, replacement, verdict, Denial::InvalidDigest);

    // Updating the stored digest still requires a scan of the replacement.
    let digest = Sha256::digest(&changed);
    let hex = format!("{digest:x}");
    let replacement = Attachment {
        sha256: &hex,
        ..replacement
    };
    denied(&gate, replacement, verdict, Denial::InvalidDigest);
    let rescanned = ScanVerdict::Clean {
        channel: SCOPE,
        sha256: digest.into(),
    };
    gate.admit_download(replacement, rescanned, true)?;
    for verdict in [
        ScanVerdict::Pending,
        ScanVerdict::Unknown,
        ScanVerdict::Infected,
    ] {
        denied(&gate, file, verdict, Denial::ScanRequired);
    }
    Ok(())
}
