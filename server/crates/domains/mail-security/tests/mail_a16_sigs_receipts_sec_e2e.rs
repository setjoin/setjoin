//! A16 (#982) offline preview decisions. The caller supplies the outer signature,
//! live scan results and authenticated reports. Eligibility never sends a receipt.

use setjoin_mail_security::attachment_receipt_guard::{
    plan, Clearance, Consent, Delivery, Denial, Disposition, ForwardSource, Kind, Mdn, Message,
    Part, Read, ReadRequest, ReadStatus, ReceiptPlan, ReceiptPolicy, Receipts, Review, Scope,
    Signature, SignaturePolicy, Viewer,
};
use sha2::{Digest, Sha256};

const TARGET: Scope = Scope {
    tenant_id: 11,
    actor_id: 22,
    mailbox_id: 33,
    message_id: 44,
    generation: 5,
    recipient_id: 66,
};

fn message<'a>(parts: &'a [Part<'a>]) -> Message<'a> {
    Message {
        scope: TARGET,
        signature: Signature::Valid,
        receipts: Receipts::Recipient(ReadRequest::Displayed(Consent::Undecided)),
        parts,
        references: &[],
    }
}

fn review<'a>(reads: &'a [Read<'a>]) -> Review<'a> {
    Review {
        scope: TARGET,
        viewer: Viewer::Recipient(ReceiptPolicy::Ask),
        clearance: Clearance::Clean,
        signature_policy: SignaturePolicy::RequireValid,
        reads,
    }
}

fn attachment<'a>(id: u32, kind: Kind<'a>, decoded: &'a [u8]) -> (Part<'a>, Read<'a>) {
    let part = Part {
        id,
        kind,
        size: decoded.len(),
        sha256: Sha256::digest(decoded).into(),
        forwarded_from: None,
    };
    let read = Read {
        scope: TARGET,
        part_id: id,
        clearance: Clearance::Clean,
        decoded,
    };
    (part, read)
}

fn forwarded() -> (Part<'static>, Read<'static>) {
    let (mut file, read) = attachment(
        17,
        Kind::File {
            filename: "notes.txt",
        },
        b"draft A",
    );
    file.forwarded_from = Some(ForwardSource {
        tenant_id: TARGET.tenant_id,
        message_id: 43,
        sha256: file.sha256,
    });
    (file, read)
}

const LOGO: Kind<'static> = Kind::InlineImage {
    content_id: b"<logo@example.test>",
    content_type: b"image/gif",
};
const PIXEL: &[u8] =
    b"GIF89a\x01\0\x01\0\x80\0\0\0\0\0\xff\xff\xff,\0\0\0\0\x01\0\x01\0\0\x02\x02D\x01\0;";

#[test]
fn mixed_preview_requires_every_read_again_before_receipt_eligibility() -> Result<(), Denial> {
    let (image, first) = attachment(81, LOGO, PIXEL);
    let (file, last) = forwarded();
    let parts = [image, file];
    let mut msg = message(&parts);
    msg.references = &["cid:LOGO@example.test", "cid:logo@example.test"];
    msg.receipts = Receipts::Recipient(ReadRequest::Displayed(Consent::Granted));

    let preview = plan(&msg, &review(&[first, last]))?;
    assert_eq!(preview.receipts, ReceiptPlan::Eligible);
    assert_eq!(preview.parts.len(), 2);
    let inline = &preview.parts[0];
    assert_eq!(inline.id, 81);
    assert!(!inline.forwarded);
    assert!(matches!(inline.kind, Kind::InlineImage { .. }));
    let copy = &preview.parts[1];
    assert_eq!(copy.id, 17);
    assert_eq!(copy.size, b"draft A".len());
    assert_eq!(copy.sha256, file.sha256);
    assert!(copy.forwarded && !copy.is_large());
    assert!(matches!(
        copy.kind,
        Kind::File {
            filename: "notes.txt"
        }
    ));

    for (clearance, denial) in [
        (Clearance::Blocked, Denial::Blocked),
        (Clearance::Unknown, Denial::Unverified),
        (Clearance::Revoked, Denial::Forbidden),
    ] {
        let reads = [first, Read { clearance, ..last }];
        assert_eq!(plan(&msg, &review(&reads)).err(), Some(denial));
        let clean = [first, last];
        let current = Review {
            clearance,
            ..review(&clean)
        };
        assert_eq!(plan(&msg, &current).err(), Some(denial));
    }
    assert_eq!(
        plan(&msg, &review(&[first])).err(),
        Some(Denial::InvalidManifest)
    );
    assert_eq!(
        plan(&msg, &review(&[last, first])).err(),
        Some(Denial::Forbidden)
    );
    for decoded in [b"draft".as_slice(), b"draft B"] {
        let reads = [first, Read { decoded, ..last }];
        assert_eq!(plan(&msg, &review(&reads)).err(), Some(Denial::Damaged));
    }
    Ok(())
}

fn repeated<'a>(file: Part<'a>, read: Read<'a>, count: u32) -> (Vec<Part<'a>>, Vec<Read<'a>>) {
    (1..=count)
        .map(|id| {
            (
                Part { id, ..file },
                Read {
                    part_id: id,
                    ..read
                },
            )
        })
        .unzip()
}

#[test]
fn repeated_blobs_still_count_as_distinct_manifest_entries() -> Result<(), Denial> {
    let (file, read) = forwarded();
    let (parts, reads) = repeated(file, read, 101);
    let at_cap = message(&parts[..100]);
    let current = review(&reads[..100]);
    assert_eq!(plan(&at_cap, &current)?.parts.len(), 100);
    assert_eq!(plan(&at_cap, &review(&reads)).err(), Some(Denial::Limit));
    assert_eq!(plan(&message(&parts), &current).err(), Some(Denial::Limit));

    // A matching read for each duplicate ID cannot make the manifest unique.
    let duplicate = [file, file];
    assert_eq!(
        plan(&message(&duplicate), &review(&[read, read])).err(),
        Some(Denial::InvalidManifest)
    );
    let oversized = Part {
        size: (100 << 20) + 1,
        ..file
    };
    assert_eq!(
        plan(&message(&[oversized]), &review(&[read])).err(),
        Some(Denial::Limit)
    );
    Ok(())
}

#[test]
fn inline_bytes_share_the_aggregate_budget_before_signature_review() {
    // Share one allocation across 75 parts. A missing signature stops the
    // at-limit case after manifest checks, before hashing 150 MiB of payload.
    let bytes = vec![0; 2 << 20];
    let (file, read) = attachment(
        1,
        Kind::File {
            filename: "data.bin",
        },
        &bytes,
    );
    let (mut parts, mut reads) = repeated(file, read, 75);
    let mut msg = message(&parts);
    msg.signature = Signature::Unsigned;
    assert_eq!(
        plan(&msg, &review(&reads)).err(),
        Some(Denial::SignatureRequired(Signature::Unsigned))
    );
    let (image, inline) = attachment(76, LOGO, PIXEL);
    parts.push(image);
    reads.push(inline);
    let mut over = message(&parts);
    over.signature = Signature::Unsigned;
    over.references = &["cid:logo@example.test"];
    assert_eq!(plan(&over, &review(&reads)).err(), Some(Denial::Limit));
}

#[test]
fn rehashing_a_replacement_cannot_change_the_forward_source() -> Result<(), Denial> {
    let (file, read) = forwarded();
    let reads = [read];
    let current = review(&reads);
    assert_eq!(
        plan(&message(&[file]), &current)?.receipts,
        ReceiptPlan::Ask
    );

    let (mut replacement, fresh) = attachment(file.id, file.kind, b"draft B");
    replacement.forwarded_from = file.forwarded_from;
    assert_eq!(
        plan(&message(&[replacement]), &review(&[fresh])).err(),
        Some(Denial::Damaged)
    );
    for (tenant_id, message_id) in [(12, 43), (11, TARGET.message_id), (11, 0)] {
        let mut copy = file;
        copy.forwarded_from = Some(ForwardSource {
            tenant_id,
            message_id,
            sha256: file.sha256,
        });
        assert_eq!(
            plan(&message(&[copy]), &current).err(),
            Some(Denial::Forbidden)
        );
    }
    for filename in ["notes.txt.exe", "notes%2ftxt", "notes\u{202e}txt"] {
        let renamed = Part {
            kind: Kind::File { filename },
            ..file
        };
        assert_eq!(
            plan(&message(&[renamed]), &current).err(),
            Some(Denial::InvalidManifest)
        );
    }
    Ok(())
}

#[test]
fn prompt_requires_a_unique_local_cid_and_a_matching_image() -> Result<(), Denial> {
    let (image, read) = attachment(1, LOGO, PIXEL);
    let parts = [image];
    let reads = [read];
    let current = review(&reads);
    let mut msg = message(&parts);
    msg.references = &["cid:logo@example.test"];
    assert_eq!(plan(&msg, &current)?.receipts, ReceiptPlan::Ask);

    for reference in ["cid:logo%40example.test", "cid:other@example.test"] {
        let references = [reference];
        let invalid = Message {
            references: &references,
            ..msg
        };
        assert_eq!(plan(&invalid, &current).err(), Some(Denial::InvalidInline));
    }
    let alias = Kind::InlineImage {
        content_id: b"<LOGO@example.test>",
        content_type: b"image/gif",
    };
    let (duplicate, other) = attachment(2, alias, PIXEL);
    let ambiguous = [image, duplicate];
    let duplicate_msg = Message {
        parts: &ambiguous,
        ..msg
    };
    assert_eq!(
        plan(&duplicate_msg, &review(&[read, other])).err(),
        Some(Denial::InvalidInline)
    );

    // Digest, size and CID all match. The decoded data still has to be a GIF.
    let (fake, observed) = attachment(1, LOGO, b"plain text");
    let forged = [fake];
    let wrong_type = Message {
        parts: &forged,
        ..msg
    };
    assert_eq!(
        plan(&wrong_type, &review(&[observed])).err(),
        Some(Denial::InvalidInline)
    );
    Ok(())
}

#[test]
fn a_verified_forwarded_copy_never_upgrades_the_outer_signature() -> Result<(), Denial> {
    let (file, read) = forwarded();
    let parts = [file];
    let reads = [read];
    let mut msg = message(&parts);
    let strict = review(&reads);
    let display = Review {
        signature_policy: SignaturePolicy::ShowStatus,
        ..review(&reads)
    };
    assert_eq!(plan(&msg, &strict)?.signature, Signature::Valid);
    for signature in [
        Signature::Unsigned,
        Signature::Unverified,
        Signature::Untrusted,
        Signature::Invalid,
    ] {
        msg.signature = signature;
        let shown = plan(&msg, &display)?;
        assert_eq!(shown.signature, signature);
        assert_eq!(shown.receipts, ReceiptPlan::Ask);
        assert_eq!(
            plan(&msg, &strict).err(),
            Some(Denial::SignatureRequired(signature))
        );
    }
    Ok(())
}

#[test]
fn display_and_consent_control_the_recipient_prompt() -> Result<(), Denial> {
    use Consent::{Granted, Refused, Undecided};
    use ReadRequest::{Absent, AwaitingDisplay, Displayed};
    use ReceiptPlan::{Ask, AwaitDisplay, Declined, Eligible, NoRequest, Suppressed};

    let (file, read) = forwarded();
    let parts = [file];
    let reads = [read];
    let mut msg = message(&parts);
    let mut current = review(&reads);
    for (policy, before, undecided, granted) in [
        (ReceiptPolicy::Ask, AwaitDisplay, Ask, Eligible),
        (ReceiptPolicy::Always, AwaitDisplay, Eligible, Eligible),
        (ReceiptPolicy::Never, Suppressed, Suppressed, Suppressed),
    ] {
        current.viewer = Viewer::Recipient(policy);
        for (request, expected) in [
            (Absent, NoRequest),
            (AwaitingDisplay, before),
            (Displayed(Undecided), undecided),
            (Displayed(Granted), granted),
            (Displayed(Refused), Declined),
        ] {
            msg.receipts = Receipts::Recipient(request);
            assert_eq!(plan(&msg, &current)?.receipts, expected);
        }
    }
    Ok(())
}

fn sender_status(
    delivery: Delivery,
    requested: bool,
    mdn: Option<Mdn>,
) -> Result<ReceiptPlan, Denial> {
    let mut msg = message(&[]);
    msg.receipts = Receipts::Sender {
        delivery,
        requested,
        mdn,
    };
    let current = Review {
        viewer: Viewer::Sender,
        ..review(&[])
    };
    plan(&msg, &current).map(|preview| preview.receipts)
}

#[test]
fn delivery_never_implies_display_and_reports_cannot_contradict_the_request() {
    use Delivery::{Delayed, Delivered, Failed, Unknown};
    use ReadStatus::{NotRequested, Reported, Requested};

    for delivery in [Unknown, Delayed, Delivered, Failed] {
        for (requested, read) in [(false, NotRequested), (true, Requested)] {
            assert_eq!(
                sender_status(delivery, requested, None),
                Ok(ReceiptPlan::Sender { delivery, read })
            );
        }
    }
    for disposition in [Disposition::Displayed, Disposition::Declined] {
        let report = Some(Mdn {
            scope: TARGET,
            disposition,
        });
        for delivery in [Unknown, Delayed, Delivered] {
            assert_eq!(
                sender_status(delivery, true, report),
                Ok(ReceiptPlan::Sender {
                    delivery,
                    read: Reported(disposition)
                })
            );
        }
        assert_eq!(
            sender_status(Delivered, false, report),
            Err(Denial::ConflictingReceipt)
        );
        assert_eq!(
            sender_status(Failed, true, report),
            Err(Denial::ConflictingReceipt)
        );
    }
}

#[test]
fn sender_reports_require_the_right_viewer_and_intact_attachments() -> Result<(), Denial> {
    let (file, read) = forwarded();
    let parts = [file];
    let reads = [read];
    let mut msg = message(&parts);
    let mut sender = review(&reads);
    sender.viewer = Viewer::Sender;
    msg.receipts = Receipts::Recipient(ReadRequest::Displayed(Consent::Refused));
    assert_eq!(plan(&msg, &sender).err(), Some(Denial::Forbidden));

    msg.receipts = Receipts::Sender {
        delivery: Delivery::Delivered,
        requested: true,
        mdn: Some(Mdn {
            scope: TARGET,
            disposition: Disposition::Declined,
        }),
    };
    assert_eq!(plan(&msg, &review(&reads)).err(), Some(Denial::Forbidden));
    assert_eq!(
        plan(&msg, &sender)?.receipts,
        ReceiptPlan::Sender {
            delivery: Delivery::Delivered,
            read: ReadStatus::Reported(Disposition::Declined),
        }
    );
    let damaged = [Read {
        decoded: b"draft B",
        ..read
    }];
    sender.reads = &damaged;
    assert_eq!(plan(&msg, &sender).err(), Some(Denial::Damaged));
    Ok(())
}

#[test]
fn reads_and_reports_cannot_cross_any_snapshot_boundary() -> Result<(), Denial> {
    let (file, read) = forwarded();
    let parts = [file];
    let msg = message(&parts);
    assert_eq!(plan(&msg, &review(&[read]))?.receipts, ReceiptPlan::Ask);
    for scope in [
        Scope {
            tenant_id: 12,
            ..TARGET
        },
        Scope {
            actor_id: 23,
            ..TARGET
        },
        Scope {
            mailbox_id: 34,
            ..TARGET
        },
        Scope {
            message_id: 45,
            ..TARGET
        },
        Scope {
            generation: 4,
            ..TARGET
        },
        Scope {
            recipient_id: 67,
            ..TARGET
        },
    ] {
        let stale = [Read { scope, ..read }];
        assert_eq!(plan(&msg, &review(&stale)).err(), Some(Denial::Forbidden));
        let other = Review {
            scope,
            ..review(&stale)
        };
        assert_eq!(plan(&msg, &other).err(), Some(Denial::Forbidden));
        let report = Mdn {
            scope,
            disposition: Disposition::Displayed,
        };
        assert_eq!(
            sender_status(Delivery::Delivered, true, Some(report)),
            Err(Denial::Forbidden)
        );
    }
    Ok(())
}
