use super::*;

const SCOPE: Scope = Scope {
    tenant_id: 1,
    actor_id: 2,
    mailbox_id: 3,
    message_id: 4,
    generation: 5,
    recipient_id: 6,
};

fn message<'a>(parts: &'a [Part<'a>]) -> Message<'a> {
    Message {
        scope: SCOPE,
        signature: Signature::Valid,
        receipts: Receipts::Recipient(ReadRequest::AwaitingDisplay),
        parts,
        references: &[],
    }
}

fn review<'a>(reads: &'a [Read<'a>]) -> Review<'a> {
    Review {
        scope: SCOPE,
        viewer: Viewer::Recipient(ReceiptPolicy::Ask),
        clearance: Clearance::Clean,
        signature_policy: SignaturePolicy::RequireValid,
        reads,
    }
}

fn file(id: u32, decoded: &[u8]) -> (Part<'static>, Read<'_>) {
    let part = Part {
        id,
        kind: Kind::File {
            filename: "项目计划.pdf",
        },
        size: decoded.len(),
        sha256: Sha256::digest(decoded).into(),
        forwarded_from: None,
    };
    let read = Read {
        scope: SCOPE,
        part_id: id,
        clearance: Clearance::Clean,
        decoded,
    };
    (part, read)
}

#[test]
fn forwarded_large_file_preserves_basename_and_original_digest() -> Result<(), Denial> {
    let bytes = vec![42; LARGE_BYTES];
    let (mut part, read) = file(1, &bytes);
    let source = ForwardSource {
        tenant_id: 1,
        message_id: 7,
        sha256: part.sha256,
    };
    part.forwarded_from = Some(source);
    let parts = [part];
    let result = plan(&message(&parts), &review(&[read]))?;
    let [verified] = result.parts.as_slice() else {
        return Err(Denial::InvalidManifest);
    };
    assert!(verified.forwarded && verified.is_large());
    assert_eq!(verified.sha256, source.sha256);
    assert!(matches!(
        verified.kind,
        Kind::File {
            filename: "项目计划.pdf"
        }
    ));

    for (origin, denial) in [
        (
            ForwardSource {
                sha256: [0; 32],
                ..source
            },
            Denial::Damaged,
        ),
        (
            ForwardSource {
                tenant_id: 8,
                ..source
            },
            Denial::Forbidden,
        ),
        (
            ForwardSource {
                message_id: 4,
                ..source
            },
            Denial::Forbidden,
        ),
    ] {
        part.forwarded_from = Some(origin);
        assert_eq!(
            plan(&message(&[part]), &review(&[read])).err(),
            Some(denial)
        );
    }
    Ok(())
}

#[test]
fn inline_image_needs_unique_binding_and_valid_bytes() -> Result<(), Denial> {
    let gif =
        b"GIF89a\x01\0\x01\0\x80\0\0\0\0\0\xff\xff\xff,\0\0\0\0\x01\0\x01\0\0\x02\x02D\x01\0;";
    let (mut image, read) = file(1, gif);
    image.kind = Kind::InlineImage {
        content_id: b"<logo@example.test>",
        content_type: b"image/gif",
    };
    let parts = [image];
    let mut msg = message(&parts);
    msg.references = &["cid:LOGO@example.test"];
    let result = plan(&msg, &review(&[read]))?;
    assert!(matches!(
        result.parts.first().map(|p| p.kind),
        Some(Kind::InlineImage { .. })
    ));
    msg.references = &["cid:missing@example.test"];
    assert_eq!(
        plan(&msg, &review(&[read])).err(),
        Some(Denial::InvalidInline)
    );

    let duplicate = [image, Part { id: 2, ..image }];
    let reads = [read, Read { part_id: 2, ..read }];
    assert_eq!(
        plan(&message(&duplicate), &review(&reads)).err(),
        Some(Denial::InvalidInline)
    );
    let (mut fake, forged) = file(1, b"not an image");
    fake.kind = image.kind;
    assert_eq!(
        plan(&message(&[fake]), &review(&[forged])).err(),
        Some(Denial::InvalidInline)
    );
    Ok(())
}

#[test]
fn rejects_truncation_substitution_and_unsafe_names() {
    let (part, mut read) = file(1, b"abc");
    for bytes in [b"ab".as_slice(), b"abd"] {
        read.decoded = bytes;
        assert_eq!(
            plan(&message(&[part]), &review(&[read])).err(),
            Some(Denial::Damaged)
        );
    }
    read.decoded = b"abc";
    let long = "中".repeat(86);
    for filename in ["../a", "报告\u{202e}fdp.exe", "a\r\nb", &long] {
        let part = Part {
            kind: Kind::File { filename },
            ..part
        };
        assert_eq!(
            plan(&message(&[part]), &review(&[read])).err(),
            Some(Denial::InvalidManifest)
        );
    }
}

#[test]
fn missing_duplicate_and_over_budget_parts_fail_before_hashing() {
    let bytes = vec![0; LARGE_BYTES];
    let (part, read) = file(1, &bytes);
    assert_eq!(
        plan(&message(&[part]), &review(&[])).err(),
        Some(Denial::InvalidManifest)
    );
    assert_eq!(
        plan(&message(&[part; 2]), &review(&[read; 2])).err(),
        Some(Denial::InvalidManifest)
    );
    assert_eq!(
        plan(&message(&[part; MAX_PARTS + 1]), &review(&[])).err(),
        Some(Denial::Limit)
    );
    let oversized = Part {
        size: usize::MAX,
        ..part
    };
    assert_eq!(
        plan(&message(&[oversized]), &review(&[read])).err(),
        Some(Denial::Limit)
    );
    let mut parts = Vec::new();
    let mut reads = Vec::new();
    for id in 1..=16 {
        parts.push(Part { id, ..part });
        reads.push(Read {
            part_id: id,
            ..read
        });
    }
    assert_eq!(
        plan(&message(&parts), &review(&reads)).err(),
        Some(Denial::Limit)
    );
}

#[test]
fn late_revocation_or_block_withholds_entire_plan_even_after_success() {
    let (first, a) = file(1, b"first");
    let (last, b) = file(2, b"last");
    let parts = [first, last];
    let mut msg = message(&parts);
    msg.receipts = Receipts::Recipient(ReadRequest::Displayed(Consent::Granted));
    assert!(plan(&msg, &review(&[a, b])).is_ok());
    for (clearance, denial) in [
        (Clearance::Revoked, Denial::Forbidden),
        (Clearance::Blocked, Denial::Blocked),
        (Clearance::Unknown, Denial::Unverified),
    ] {
        let reads = [a, Read { clearance, ..b }];
        assert_eq!(plan(&msg, &review(&reads)).err(), Some(denial));
        let reads = [a, b];
        let mut current = review(&reads);
        current.clearance = clearance;
        assert_eq!(plan(&msg, &current).err(), Some(denial));
    }
}

#[test]
fn every_observation_must_match_the_authenticated_target() {
    let (part, read) = file(1, b"same blob");
    let parts = [part];
    let msg = message(&parts);
    for scope in [
        Scope {
            tenant_id: 9,
            ..SCOPE
        },
        Scope {
            actor_id: 9,
            ..SCOPE
        },
        Scope {
            mailbox_id: 9,
            ..SCOPE
        },
        Scope {
            message_id: 9,
            ..SCOPE
        },
        Scope {
            generation: 9,
            ..SCOPE
        },
        Scope {
            recipient_id: 9,
            ..SCOPE
        },
    ] {
        let reads = [Read { scope, ..read }];
        assert_eq!(plan(&msg, &review(&reads)).err(), Some(Denial::Forbidden));
        let mut other = review(&reads);
        other.scope = scope;
        assert_eq!(plan(&msg, &other).err(), Some(Denial::Forbidden));
    }
    let wrong = Read { part_id: 2, ..read };
    assert_eq!(plan(&msg, &review(&[wrong])).err(), Some(Denial::Forbidden));
    let mut invalid = message(&[]);
    invalid.scope.generation = 0;
    let mut current = review(&[]);
    current.scope = invalid.scope;
    assert_eq!(plan(&invalid, &current).err(), Some(Denial::Forbidden));
}

#[test]
fn signature_policy_never_upgrades_weak_evidence() -> Result<(), Denial> {
    for signature in [
        Signature::Unsigned,
        Signature::Invalid,
        Signature::Untrusted,
        Signature::Unverified,
    ] {
        let mut msg = message(&[]);
        msg.signature = signature;
        let mut current = review(&[]);
        assert_eq!(
            plan(&msg, &current).err(),
            Some(Denial::SignatureRequired(signature))
        );
        current.signature_policy = SignaturePolicy::ShowStatus;
        let result = plan(&msg, &current)?;
        assert_eq!(result.signature, signature);
        assert_eq!(result.receipts, ReceiptPlan::AwaitDisplay);
    }
    Ok(())
}

fn sender() -> Review<'static> {
    Review {
        viewer: Viewer::Sender,
        ..review(&[])
    }
}

#[test]
fn recipient_consent_cannot_override_never_or_explicit_refusal() {
    use Consent::{Granted, Refused, Undecided};
    use ReadRequest::{Absent, AwaitingDisplay, Displayed};
    use ReceiptPolicy::{Always, Ask, Never};

    for (policy, request, expected) in [
        (Always, Absent, ReceiptPlan::NoRequest),
        (Always, AwaitingDisplay, ReceiptPlan::AwaitDisplay),
        (Ask, Displayed(Undecided), ReceiptPlan::Ask),
        (Ask, Displayed(Granted), ReceiptPlan::Eligible),
        (Ask, Displayed(Refused), ReceiptPlan::Declined),
        (Always, Displayed(Undecided), ReceiptPlan::Eligible),
        (Always, Displayed(Refused), ReceiptPlan::Declined),
        (Never, Displayed(Granted), ReceiptPlan::Suppressed),
    ] {
        let receipts = Receipts::Recipient(request);
        let mut current = review(&[]);
        current.viewer = Viewer::Recipient(policy);
        assert_eq!(receipts.plan(&current), Ok(expected));
        assert_eq!(receipts.plan(&sender()), Err(Denial::Forbidden));
    }
}

#[test]
fn only_scoped_mdn_evidence_reports_display_or_decline() {
    let no_request = Receipts::Sender {
        delivery: Delivery::Delivered,
        requested: false,
        mdn: None,
    };
    assert_eq!(
        no_request.plan(&sender()),
        Ok(ReceiptPlan::Sender {
            delivery: Delivery::Delivered,
            read: ReadStatus::NotRequested,
        })
    );
    for delivery in [
        Delivery::Unknown,
        Delivery::Delayed,
        Delivery::Delivered,
        Delivery::Failed,
    ] {
        let receipts = Receipts::Sender {
            delivery,
            requested: true,
            mdn: None,
        };
        assert_eq!(
            receipts.plan(&sender()),
            Ok(ReceiptPlan::Sender {
                delivery,
                read: ReadStatus::Requested
            })
        );
        assert_eq!(receipts.plan(&review(&[])), Err(Denial::Forbidden));
    }
    for disposition in [Disposition::Displayed, Disposition::Declined] {
        let mdn = Some(Mdn {
            scope: SCOPE,
            disposition,
        });
        let delivery = Delivery::Delivered;
        let receipts = Receipts::Sender {
            delivery,
            requested: true,
            mdn,
        };
        assert_eq!(
            receipts.plan(&sender()),
            Ok(ReceiptPlan::Sender {
                delivery,
                read: ReadStatus::Reported(disposition)
            })
        );
        let mut other = sender();
        other.scope.recipient_id = 10;
        assert_eq!(receipts.plan(&other), Err(Denial::Forbidden));
        for (delivery, requested) in [(delivery, false), (Delivery::Failed, true)] {
            let conflict = Receipts::Sender {
                delivery,
                requested,
                mdn,
            };
            assert_eq!(conflict.plan(&sender()), Err(Denial::ConflictingReceipt));
        }
    }
}
