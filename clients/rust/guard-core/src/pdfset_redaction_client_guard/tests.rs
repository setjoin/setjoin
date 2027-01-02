use super::*;
use Pdf::{Blocked, SafeEditable, VerifiedSigned};

const SIGNED: &[u8] =
    b"%PDF-2.0\r\n/Type/Sig /Contents <FF01>\r\n%%EOF\r\n/Prev 17 /Type/Sig\n%%EOF\n\0";
const SOURCE: &[u8] = b"%PDF-1.7\n2 0 obj (orchid) endobj\n8 0 obj (iris) endobj\n%%EOF\n";
const COPY: &[u8] = b"%PDF-1.7\n4 0 obj (public) endobj\n%%EOF\n";
const TARGETS: &[Target<'static>] = &[
    Target {
        object: 2,
        probe: b"orchid",
    },
    Target {
        object: 8,
        probe: b"iris",
    },
];

fn clean_audit() -> RedactionAudit<'static> {
    RedactionAudit {
        source_sha256: sha256(SOURCE),
        copy_sha256: sha256(COPY),
        passed: true,
        true_burn: true,
        revision_count: 1,
        faux_redaction_count: 0,
        recoverable_text_count: 0,
        burned: TARGETS,
        extracted_text: "public",
        decoded_objects: b"(public)",
    }
}

fn release(audit: &RedactionAudit<'_>) -> Result<&'static [u8], Denial> {
    verify_redacted_copy(
        SafeEditable(SOURCE),
        SafeEditable(COPY),
        TARGETS,
        Some(audit),
    )
}

#[test]
fn outer_envelope_returns_the_exact_authenticated_buffer() {
    let opened = SIGNED.to_vec();
    let result = verify_outer_envelope(VerifiedSigned(SIGNED), Some(&opened));
    assert!(result.is_ok_and(|bytes| std::ptr::eq(bytes, opened.as_slice())));
    assert_eq!(
        verify_outer_envelope(VerifiedSigned(SIGNED), None),
        Err(Denial::UnverifiedEnvelope)
    );
    for denied in [Blocked, SafeEditable(SOURCE)] {
        assert_eq!(
            verify_outer_envelope(denied, Some(SOURCE)),
            Err(Denial::InvalidPdf)
        );
    }
}

#[test]
fn any_changed_byte_truncation_or_append_breaks_the_envelope() {
    let check = |bytes: &[u8]| {
        assert_eq!(
            verify_outer_envelope(VerifiedSigned(SIGNED), Some(bytes)),
            Err(Denial::SignedBytesChanged)
        );
    };
    for i in 0..SIGNED.len() {
        let mut changed = SIGNED.to_vec();
        changed[i] ^= 1;
        check(&changed);
        check(&SIGNED[..i]);
    }
    check(&[SIGNED, b"\n"].concat());
}

#[test]
fn malformed_pdf_framing_blocks_even_matching_evidence() {
    let bad: &[&[u8]] = &[
        b"",
        b"%%EOF",
        b"%PDF-",
        b"%PDF-1.7",
        b"%PDF-1.8\n%%EOF",
        b"%PDF-2.00\n%%EOF",
        b"%%EOF\n%PDF-1.7\n",
        b"%PDF-1.7\n(%%EOF) Tj\n",
        b"%PDF-1.7\nprefix%%EOF\n",
        b"%PDF-1.7\n%%EOFX\n",
        b"%PDF-1.7\n%%EOF\n2 0 obj\n",
    ];
    for &bytes in bad {
        assert_eq!(
            verify_outer_envelope(VerifiedSigned(bytes), Some(bytes)),
            Err(Denial::InvalidPdf)
        );
        let audit = RedactionAudit {
            copy_sha256: sha256(bytes),
            ..clean_audit()
        };
        assert_eq!(
            verify_redacted_copy(
                SafeEditable(SOURCE),
                SafeEditable(bytes),
                TARGETS,
                Some(&audit)
            ),
            Err(Denial::InvalidPdf)
        );
    }
}

#[test]
fn final_marker_may_start_exactly_at_the_trailer_window_edge() {
    let mut bytes = b"%PDF-1.7\rstartxref\r42\r%%EOF".to_vec();
    bytes.resize(bytes.len() + FRAME_WINDOW - 5, 0);
    assert_eq!(
        check_pdf(&bytes),
        Ok(&b"%PDF-1.7\rstartxref\r42\r%%EOF"[..])
    );
    bytes.push(b'\n');
    assert_eq!(check_pdf(&bytes), Err(Denial::InvalidPdf));
}

#[test]
fn only_an_unsigned_copy_can_pass_the_redaction_gate() {
    let audit = clean_audit();
    assert_eq!(
        hex::encode(audit.copy_sha256),
        "2a41f03f7a51d04060f764dda0a3be0a0c9558e897d4af60c4f3e592e836e479"
    );
    assert_eq!(release(&audit), Ok(COPY));
    for denied in [Blocked, VerifiedSigned(SIGNED)] {
        assert_eq!(
            verify_redacted_copy(denied, SafeEditable(COPY), TARGETS, Some(&audit)),
            Err(Denial::InvalidPdf)
        );
        assert_eq!(
            verify_redacted_copy(SafeEditable(SOURCE), denied, TARGETS, Some(&audit)),
            Err(Denial::InvalidPdf)
        );
    }
}

#[test]
fn audit_must_pass_and_match_both_complete_files() {
    let audit = clean_audit();
    let source = SafeEditable(SOURCE);
    let copy = SafeEditable(COPY);
    assert_eq!(
        verify_redacted_copy(source, copy, TARGETS, None),
        Err(Denial::MissingAudit)
    );
    assert_eq!(
        release(&RedactionAudit {
            passed: false,
            ..clean_audit()
        }),
        Err(Denial::AuditMismatch)
    );
    let changed_source = [SOURCE, b" "].concat();
    let changed_copy = [COPY, b" "].concat();
    for (input, output) in [
        (SafeEditable(&changed_source), copy),
        (source, SafeEditable(&changed_copy)),
    ] {
        assert_eq!(
            verify_redacted_copy(input, output, TARGETS, Some(&audit)),
            Err(Denial::AuditMismatch)
        );
    }
}

#[test]
fn passed_verdict_never_overrides_overlay_or_nonzero_counts() {
    assert_eq!(
        release(&RedactionAudit {
            true_burn: false,
            ..clean_audit()
        }),
        Err(Denial::FauxRedaction)
    );
    for count in [1, u64::MAX] {
        let mut audit = clean_audit();
        audit.faux_redaction_count = count;
        assert_eq!(release(&audit), Err(Denial::FauxRedaction));
        audit.faux_redaction_count = 0;
        audit.recoverable_text_count = count;
        assert_eq!(release(&audit), Err(Denial::RecoverableText));
    }
}

#[test]
fn unchanged_or_incremental_output_is_never_a_burn() {
    for revision_count in [0, 2, u32::MAX] {
        assert_eq!(
            release(&RedactionAudit {
                revision_count,
                ..clean_audit()
            }),
            Err(Denial::IncompleteBurn)
        );
    }
    let appended = [SOURCE, b"/Prev 7\n%%EOF"].concat();
    for bytes in [SOURCE, appended.as_slice()] {
        let audit = RedactionAudit {
            copy_sha256: sha256(bytes),
            ..clean_audit()
        };
        assert_eq!(
            verify_redacted_copy(
                SafeEditable(SOURCE),
                SafeEditable(bytes),
                TARGETS,
                Some(&audit)
            ),
            Err(Denial::IncompleteBurn)
        );
    }
}

#[test]
fn changing_trailing_whitespace_cannot_hide_a_retained_revision() {
    let revision = b"%PDF-1.7\n2 0 obj <6F7263686964> endobj\n%%EOF".as_slice();
    let source = [revision, b"\r\n\0"].concat();
    let targets = &TARGETS[..1];
    for suffix in [b"".as_slice(), b"\n", b"\n/Prev 7\n%%EOF\n"] {
        let copy = [revision, suffix].concat();
        let audit = RedactionAudit {
            source_sha256: sha256(&source),
            copy_sha256: sha256(&copy),
            burned: targets,
            ..clean_audit()
        };
        assert_eq!(
            verify_redacted_copy(
                SafeEditable(&source),
                SafeEditable(&copy),
                targets,
                Some(&audit)
            ),
            Err(Denial::IncompleteBurn)
        );
    }
}

#[test]
fn changing_the_preamble_cannot_hide_a_retained_revision() {
    let revision = b"%PDF-1.7\n2 0 obj <6F7263686964> endobj\n%%EOF".as_slice();
    let prefixed = [b" \n".as_slice(), revision].concat();
    let appended = [b"\t\n".as_slice(), revision, b"\n/Prev 7\n%%EOF\n"].concat();
    let targets = &TARGETS[..1];
    for (source, copy) in [
        (revision, prefixed.as_slice()),
        (prefixed.as_slice(), revision),
        (prefixed.as_slice(), appended.as_slice()),
    ] {
        let audit = RedactionAudit {
            source_sha256: sha256(source),
            copy_sha256: sha256(copy),
            burned: targets,
            ..clean_audit()
        };
        assert_eq!(
            verify_redacted_copy(
                SafeEditable(source),
                SafeEditable(copy),
                targets,
                Some(&audit)
            ),
            Err(Denial::IncompleteBurn)
        );
    }
}

#[test]
fn version_only_rewrite_cannot_hide_a_retained_revision() {
    let body = b"\n2 0 obj <6F7263686964> endobj\n%%EOF\n".as_slice();
    let source = [b"%PDF-1.6".as_slice(), body].concat();
    let copy = [b"%PDF-1.7".as_slice(), body].concat();
    let targets = &TARGETS[..1];
    let audit = RedactionAudit {
        source_sha256: sha256(&source),
        copy_sha256: sha256(&copy),
        burned: targets,
        ..clean_audit()
    };
    assert_eq!(
        verify_redacted_copy(
            SafeEditable(&source),
            SafeEditable(&copy),
            targets,
            Some(&audit)
        ),
        Err(Denial::IncompleteBurn)
    );
}

#[test]
fn framing_line_endings_cannot_hide_unchanged_objects() {
    let source = b"%PDF-1.7\r\n2 0 obj <6F7263686964> endobj\n%%EOF";
    let shorter = b"%PDF-1.7\n2 0 obj <6F7263686964> endobj\n%%EOF".as_slice();
    let longer = b"%PDF-1.7\r\n2 0 obj <6F7263686964> endobj\r\n%%EOF".as_slice();
    let targets = &TARGETS[..1];
    let empty: &[u8] = &[];
    for (copy, decoded_objects) in [(shorter, empty), (longer, empty), (COPY, shorter)] {
        let audit = RedactionAudit {
            source_sha256: sha256(source),
            copy_sha256: sha256(copy),
            burned: targets,
            decoded_objects,
            ..clean_audit()
        };
        assert_eq!(
            verify_redacted_copy(
                SafeEditable(source),
                SafeEditable(copy),
                targets,
                Some(&audit)
            ),
            Err(Denial::IncompleteBurn)
        );
    }
}

#[test]
fn embedded_source_revision_contradicts_a_clean_burn() {
    let source = b"%PDF-1.7\n2 0 obj <6F7263686964> endobj\n%%EOF\n".as_slice();
    let embedded = [
        b"%PDF-1.7\n5 0 obj\nstream\n".as_slice(),
        source,
        b"endstream\nendobj\n%%EOF\n",
    ]
    .concat();
    let targets = &TARGETS[..1];
    for (copy, decoded_objects) in [(embedded.as_slice(), b"".as_slice()), (COPY, source)] {
        let audit = RedactionAudit {
            source_sha256: sha256(source),
            copy_sha256: sha256(copy),
            burned: targets,
            decoded_objects,
            ..clean_audit()
        };
        assert_eq!(
            verify_redacted_copy(
                SafeEditable(source),
                SafeEditable(copy),
                targets,
                Some(&audit)
            ),
            Err(Denial::IncompleteBurn)
        );
    }
}

#[test]
fn every_channel_can_contradict_zero_recoverable_text() {
    let mut audit = clean_audit();
    audit.extracted_text = "public iris";
    assert_eq!(release(&audit), Err(Denial::RecoverableText));
    audit.extracted_text = "";
    audit.decoded_objects = b"\0orchid\xff";
    assert_eq!(release(&audit), Err(Denial::RecoverableText));
    audit.decoded_objects = b"";
    assert_eq!(release(&audit), Ok(COPY));
    let overlay = b"%PDF-1.7\n(iris) Tj 0 0 10 10 re f\n%%EOF";
    audit.copy_sha256 = sha256(overlay);
    assert_eq!(
        verify_redacted_copy(
            SafeEditable(SOURCE),
            SafeEditable(overlay),
            TARGETS,
            Some(&audit)
        ),
        Err(Denial::RecoverableText)
    );
}

#[test]
fn missing_or_substituted_burns_block_release() {
    let mut audit = clean_audit();
    audit.burned = &TARGETS[..1];
    assert_eq!(release(&audit), Err(Denial::IncompleteBurn));
    let substituted = [
        TARGETS[0],
        Target {
            object: 8,
            probe: b"other",
        },
    ];
    assert_eq!(
        release(&RedactionAudit {
            burned: &substituted,
            ..clean_audit()
        }),
        Err(Denial::IncompleteBurn)
    );
}

#[test]
fn ambiguous_or_oversized_plans_fail_even_when_the_audit_agrees() {
    let oversized = vec![TARGETS[0]; MAX_TARGETS + 1];
    let invalid: &[&[Target<'_>]] = &[
        &[],
        &[Target {
            object: 0,
            probe: b"iris",
        }],
        &[Target {
            object: 8,
            probe: b"",
        }],
        &[Target {
            object: 8,
            probe: &[1; MAX_PROBE_BYTES + 1],
        }],
        &[TARGETS[0], TARGETS[0]],
        &[TARGETS[1], TARGETS[0]],
        &oversized,
    ];
    for &targets in invalid {
        let audit = RedactionAudit {
            burned: targets,
            ..clean_audit()
        };
        assert_eq!(
            verify_redacted_copy(
                SafeEditable(SOURCE),
                SafeEditable(COPY),
                targets,
                Some(&audit)
            ),
            Err(Denial::IncompleteBurn)
        );
    }
}

#[test]
fn scan_budget_is_shared_and_never_wraps() {
    let mut budget = 8;
    assert_eq!(skip_whitespace(b"\r\nx", &mut budget), Ok(b"x".as_slice()));
    assert_eq!(budget, 6);
    assert_eq!(
        check_probe(b"aaaa", b"ab", &mut budget),
        Err(Denial::ScanLimit)
    );
    assert_eq!(budget, 0);
    assert_eq!(skip_whitespace(b" ", &mut budget), Err(Denial::ScanLimit));
    assert_eq!(check_probe(b"x", b"x", &mut budget), Err(Denial::ScanLimit));
    assert_eq!(
        check_probe(b"x", b"", &mut budget),
        Err(Denial::IncompleteBurn)
    );
}
