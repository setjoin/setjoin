//! P09-W01 and V013 wire shapes from sql/tests/office_version_handoff.pg.
use super::*;
use sha2::{Digest, Sha256};

#[path = "../../tests/support/mod.rs"]
mod support;
use support::{package, package_xml, BODY, WML};

fn launch(bytes: &[u8], actor: i64) -> Launch {
    Launch(json!({
        "actorUserId": actor, "spaceId": 17, "fileNodeId": 34, "versionId": 65,
        "launchId": "c5ad031d-ee76-47f7-b2cd-2499f6309bc5", "aclMode": "legacy",
        "aclEpoch": 0, "name": "Proposal.DOCX", "contentType": support::MIME,
        "contentSha256": format!("{:x}", Sha256::digest(bytes)), "size": bytes.len(),
        "canWrite": true
    }))
}

#[test]
fn oversized_wml_prefix_is_rejected_before_any_edit_or_render() {
    // B01 uses the root prefix or a named alias on a default-namespace root.
    // Keep the reproducer small and never attempt the amplified render.
    let long = "p".repeat(4096);
    let multibyte = format!("{}ab", "字".repeat(21));
    assert_eq!(multibyte.len(), 65);
    let encoded = WML.replace('/', "&#47;");
    for xml in [
        format!(
            r#"<{long}:document xmlns:{long}="{WML}"><{long}:body><{long}:p/></{long}:body></{long}:document>"#
        ),
        format!(r#"<document xmlns="{WML}" xmlns:{long} = '{WML}'><body><p/></body></document>"#),
        format!(
            r#"<?xml version="1.0"?><!-- <fake/> --><?test >?><w:document xmlns:w="{WML}" title=">" xmlns:{long}='{encoded}'><w:body><w:p/></w:body></w:document>"#
        ),
        format!(
            r#"<w:document xmlns:w="{WML}"><w:body><{multibyte}:p xmlns:{multibyte}="{WML}"/></w:body></w:document>"#
        ),
    ] {
        let bytes = package_xml(&xml, None);
        assert!(Document::open(&bytes).unwrap().is_editable());
        assert!(matches!(
            DocxHandoff::open(&launch(&bytes, 1), &bytes),
            Err(DocxError::EditLimit)
        ));
    }
}

#[test]
fn markup_in_cdata_and_comments_is_not_a_namespace_binding() {
    let fake = format!(r#"<fake xmlns:{}="{WML}"/>"#, "z".repeat(65));
    let body = format!(r#"<!-- {fake} --><w:p><w:r><w:t><![CDATA[{fake}]]></w:t></w:r></w:p>"#);
    let bytes = package(&body, None);
    let p = launch(&bytes, 1);
    let doc = DocxHandoff::open(&p, &bytes).unwrap();
    assert_eq!(doc.document().paragraphs().unwrap()[0].text(), fake);
}

#[test]
fn normal_and_boundary_prefixes_round_trip_text_breaks_and_tabs() {
    for prefix in ["w", "wml", "ns0", &"a".repeat(64)] {
        let xml = format!(
            r#"<{prefix}:document xmlns:{prefix}="{WML}"><{prefix}:body><{prefix}:p/></{prefix}:body></{prefix}:document>"#
        );
        let bytes = package_xml(&xml, None);
        let p = launch(&bytes, 1);
        let mut session = DocxHandoff::open(&p, &bytes).unwrap();
        session.set_text(0, None, "one\r\ntwo\t<&>").unwrap();
        let saved = session.prepare("roundtrip").unwrap();
        let mut archive = zip::ZipArchive::new(Cursor::new(saved.bytes())).unwrap();
        let rendered = archive.by_name("word/document.xml").unwrap().size();
        assert!(rendered <= (LIMITS.max_document_xml_bytes - session.remaining) as u64);
        let reopened = Document::open(saved.bytes()).unwrap();
        assert_eq!(reopened.paragraphs().unwrap()[0].text(), "one\ntwo\t<&>");
    }
}

#[test]
fn prepare_rejects_output_that_would_fail_reopen_preflight() {
    let bytes = package(BODY, None);
    let p = launch(&bytes, 1);
    let mut session = DocxHandoff::open(&p, &bytes).unwrap();
    let base = session.expected_base_version_id();
    assert_eq!(base.get(), 65);
    let source_sha = format!("{:x}", Sha256::digest(&bytes));
    session.set_text(1, None, "retained").unwrap();
    let baseline = session.prepare("baseline").unwrap();
    let baseline_bytes = baseline.bytes().to_vec();

    session.set_text(0, None, &"a".repeat(128 * 1024)).unwrap();
    let candidate = session.document().save().unwrap();
    assert!(editable(&candidate).is_ok());
    let reason = AdmissionReason::ZipCompressionRatioExceeded;
    for result in [
        DocxHandoff::open(&launch(&candidate, 1), &candidate).map(|_| ()),
        session.prepare("compressed").map(|_| ()),
    ] {
        assert_eq!(result, Err(DocxError::Preflight(vec![reason])));
    }
    assert_eq!(session.expected_base_version_id(), base);
    assert_eq!(session.source_content_sha256(), source_sha);
    assert_eq!(baseline.base, base);
    assert_eq!(baseline.bytes(), baseline_bytes.as_slice());
    assert_eq!(
        baseline.content_sha256(),
        format!("{:x}", Sha256::digest(&baseline_bytes))
    );

    session.set_text(0, None, "revised").unwrap();
    let saved = session.prepare("compressed").unwrap();
    assert_eq!(saved.base, base);
    assert_ne!(saved.content_sha256(), baseline.content_sha256());
    let next = launch(saved.bytes(), 1);
    let reopened = DocxHandoff::open(&next, saved.bytes()).unwrap();
    let paragraphs = reopened.document().paragraphs().unwrap();
    assert_eq!(paragraphs[0].text(), "revised");
    assert_eq!(paragraphs[1].text(), "retained");
}

#[test]
fn prefix_cost_and_original_xml_share_one_atomic_budget() {
    let prefix = "x".repeat(64);
    let xml =
        format!(r#"<document xmlns="{WML}" xmlns:{prefix}="{WML}"><body><p/></body></document>"#);
    let bytes = package_xml(&xml, None);
    let p = launch(&bytes, 1);
    let mut session = DocxHandoff::open(&p, &bytes).unwrap();
    assert_eq!(session.remaining, LIMITS.max_document_xml_bytes - xml.len());
    let before = session.remaining;
    // The old fixed charge admitted this edit even though the XML would exceed 8 MiB.
    assert_eq!(
        session.set_text(0, None, &"x\n".repeat(40_000)),
        Err(DocxError::EditLimit)
    );
    assert_eq!(session.remaining, before);
    assert!(!session.document().is_modified());
    session.set_text(0, None, "x\ty").unwrap();
    let first_charge = before - session.remaining;
    session.set_text(0, Some(0), "x\ny").unwrap();
    assert_eq!(before - session.remaining, 2 * first_charge);
    assert!(first_charge >= 3 * prefix.len() + 40);
    session.prepare("small").unwrap();
}

#[test]
fn marked_final_original_never_enters_the_edit_session() {
    let properties = r#"<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties" xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"><property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="2" name="_MarkAsFinal"><vt:bool>true</vt:bool></property></Properties>"#;
    let bytes = package(BODY, Some(("docProps/custom.xml", properties)));
    let p = launch(&bytes, 1);
    assert!(matches!(
        DocxHandoff::open(&p, &bytes),
        Err(DocxError::Preflight(reasons)) if reasons.contains(&AdmissionReason::ProtectionPresent)
    ));
}

#[test]
fn save_freezes_the_original_version_author_and_independent_editable_copy() {
    let source = package(BODY, None);
    let p = launch(&source, 19);
    let mut session = DocxHandoff::open(&p, &source).unwrap();
    assert_eq!(session.actor_user_id().get(), 19);
    assert_eq!(session.expected_base_version_id().get(), 65);
    assert!(matches!(session.prepare("key"), Err(DocxError::Unmodified)));
    session.set_text(0, None, " 中文 <&> \tend\n").unwrap();
    let first = session.prepare("key").unwrap();
    session.set_text(0, Some(0), "later edit").unwrap();
    let later = session.prepare("key").unwrap();
    assert_eq!(first.key, later.key);
    assert_ne!(first.content_sha256(), later.content_sha256());
    assert_eq!(
        first.content_sha256(),
        format!("{:x}", Sha256::digest(first.bytes()))
    );
    assert_eq!(
        session.source_content_sha256(),
        format!("{:x}", Sha256::digest(&source))
    );
    assert_eq!(
        session.document().paragraphs().unwrap()[0].text(),
        "later edit"
    );
    let mut reopened = Document::open(first.bytes()).unwrap();
    let paragraphs = reopened.paragraphs().unwrap();
    assert_eq!(paragraphs[0].text(), " 中文 <&> \tend\n");
    assert_eq!(paragraphs[1].text(), "untouched");
    assert!(paragraphs[0].runs()[0].style().bold);
    reopened.set_paragraph_text(0, "continued").unwrap();
    assert_eq!(
        Document::open(&source).unwrap().paragraphs().unwrap()[0].text(),
        "original"
    );
}

#[test]
fn reject_invalid_projection_and_substitution_even_with_matching_size() {
    let bytes = package(BODY, None);
    for (field, bad) in [
        ("actorUserId", json!(0)),
        ("versionId", json!(-1)),
        ("spaceId", json!(0)),
        ("launchId", json!("invalid")),
        ("fileNodeId", Value::Null),
        ("aclMode", json!("other")),
        ("aclEpoch", json!(-1)),
        ("canWrite", json!(false)),
        ("contentType", json!("application/zip")),
        ("name", json!("macros.docm")),
        ("contentSha256", json!("0".repeat(64))),
        ("size", json!(bytes.len() + 1)),
    ] {
        let mut p = launch(&bytes, 7);
        p.0[field] = bad;
        assert!(DocxHandoff::open(&p, &bytes).is_err(), "{field}");
    }
    let p = launch(&bytes, 7);
    let mut corrupted = bytes;
    corrupted[0] ^= 1;
    assert!(matches!(
        DocxHandoff::open(&p, &corrupted),
        Err(DocxError::SourceMismatch)
    ));
}

#[test]
fn b01_never_flattens_review_markup_anchors_or_unknown_parts() {
    let revision = r#"<w:p><w:ins w:id="1" w:author="A" w:date="2024-06-15T12:00:00Z"><w:r><w:t>draft</w:t></w:r></w:ins></w:p>"#;
    let anchors = r#"<w:p><w:commentRangeStart w:id="2"/><w:r><w:t>draft</w:t></w:r><w:commentRangeEnd w:id="2"/><w:r><w:commentReference w:id="2"/></w:r></w:p>"#;
    for source in [
        package(revision, None),
        package(anchors, None),
        package(
            &format!("{revision}{anchors}"),
            Some((
                "word/comments.xml",
                r#"<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:comment w:id="2" w:author="B"><w:p><w:r><w:t>review</w:t></w:r></w:p></w:comment></w:comments>"#,
            )),
        ),
        package(BODY, Some(("customXml/item1.xml", "<unknown/>"))),
    ] {
        let original = source.clone();
        let p = launch(&source, 9);
        assert!(
            matches!(DocxHandoff::open(&p, &source), Err(DocxError::ReadOnly(reasons)) if !reasons.is_empty())
        );
        assert_eq!(source, original);
    }
}

#[test]
fn corrupt_truncated_and_oversized_packages_are_never_editable() {
    let large_xml = package(&" ".repeat(LIMITS.max_document_xml_bytes), None);
    // B01 has its own XML limit, but P01 must report the compression limit first.
    assert!(matches!(editable(&large_xml), Err(DocxError::Open(_))));
    for (bytes, reason) in [
        (vec![1, 2, 3], AdmissionReason::FormatMismatch),
        (package("<w:p>", None), AdmissionReason::InvalidXml),
        (large_xml, AdmissionReason::ZipCompressionRatioExceeded),
    ] {
        assert!(matches!(
            DocxHandoff::open(&launch(&bytes, 1), &bytes),
            Err(DocxError::Preflight(reasons)) if reasons.contains(&reason)
        ));
    }
    let bytes = vec![0; LIMITS.max_package_bytes + 1];
    assert!(matches!(
        DocxHandoff::open(&launch(&bytes, 1), &bytes),
        Err(DocxError::Preflight(reasons)) if reasons.contains(&AdmissionReason::InputTooLarge)
    ));
    assert!(matches!(
        DocxHandoff::open(&launch(&[], 1), &bytes),
        Err(DocxError::SourceMismatch)
    ));
}

#[test]
fn mixed_run_rejection_is_atomic_and_an_explicit_run_edit_preserves_both_styles() {
    let bytes = package(
        "<w:p><w:r><w:t>a</w:t></w:r><w:r><w:rPr><w:b/></w:rPr><w:t>b</w:t></w:r></w:p>",
        None,
    );
    let p = launch(&bytes, 1);
    let mut session = DocxHandoff::open(&p, &bytes).unwrap();
    assert!(matches!(
        session.set_text(0, None, "lose formatting"),
        Err(DocxError::Edit(EditError::MixedRunStyles { .. }))
    ));
    assert!(session.set_text(0, Some(1), "\0").is_err());
    assert!(session.set_text(0, Some(2), "invalid").is_err());
    assert_eq!(
        session.set_text(0, Some(0), &"a".repeat(2 * 1024 * 1024)),
        Err(DocxError::EditLimit)
    );
    assert!(!session.document().is_modified());
    session.set_text(0, Some(1), "B").unwrap();
    let save = session.prepare("mixed").unwrap();
    let doc = Document::open(save.bytes()).unwrap();
    let p = &doc.paragraphs().unwrap()[0];
    assert_eq!(p.text(), "aB");
    assert!(!p.runs()[0].style().bold);
    assert!(p.runs()[1].style().bold);
}

#[test]
fn shared_cohort_keys_are_isolated_from_peers_and_wopi_headers() {
    let bytes = package(BODY, None);
    let mut keys = Vec::new();
    for actor in [1, 2] {
        let p = launch(&bytes, actor);
        let mut session = DocxHandoff::open(&p, &bytes).unwrap();
        session.set_text(0, None, "same content").unwrap();
        for key in ["", "nul\0", &"a".repeat(201)] {
            assert!(matches!(session.prepare(key), Err(DocxError::InvalidKey)));
        }
        let save = session.prepare(&"a".repeat(200)).unwrap();
        assert!(save.key.contains('\u{1f}'));
        assert!(save.key.len() <= 200);
        keys.push(save.key);
    }
    assert_ne!(keys[0], keys[1]);
}

#[test]
fn chunk_order_and_multiplicity_survive_sorted_registration() {
    let bytes = [vec![1; CHUNK], vec![2; CHUNK], vec![1; CHUNK], vec![3; 7]].concat();
    let (json, unique) = manifest(&bytes);
    let parts: Vec<Value> = serde_json::from_str(&json).unwrap();
    assert_eq!(unique.len(), 3);
    assert_eq!(parts.len(), 4);
    for (part, raw) in parts.iter().zip(bytes.chunks(4194304)) {
        let digest = format!("{:x}", Sha256::digest(raw));
        assert_eq!(*part, json!({"size":raw.len(),"sha256":digest}));
        assert_eq!(unique[&digest], raw);
    }
}

#[test]
fn lost_rollback_acknowledgement_cannot_turn_into_a_success() {
    use setjoin_contracts::ids::OperationId;
    let replay = DocxReceipt::decode(
        &json!({"versionId":12,"branchId":41,"replayed":true,"conflict":true}),
        ActorId::new(17).unwrap(),
        VersionId::new(10).unwrap(),
    )
    .unwrap();
    let operation = OperationId([9; 16]);
    assert!(matches!(
        finish_save(CommandOutcome::Unknown { operation }, Some(replay.clone())),
        CommandOutcome::Unknown { operation: id } if id == operation
    ));
    assert!(matches!(
        finish_save(
            CommandOutcome::RolledBack(Rejection::Statement(invalid())),
            Some(replay.clone())
        ),
        CommandOutcome::RolledBack(Rejection::Statement(_))
    ));
    let abort = || CommandOutcome::RolledBack(Rejection::Body(invalid()));
    assert!(matches!(
        finish_save(abort(), None::<DocxReceipt>),
        CommandOutcome::RolledBack(_)
    ));
    assert!(matches!(
        finish_save(abort(), Some(replay.clone())),
        CommandOutcome::Committed(receipt) if receipt == replay
    ));
}

#[test]
fn actual_v013_receipt_shapes_and_malformed_results() {
    let actor = ActorId::new(17).unwrap();
    let base = VersionId::new(10).unwrap();
    for (class, conflict, branch) in [("accepted", false, None), ("branched", true, Some(41))] {
        let mut result = json!({"versionId":12,"branchId":branch,"replayed":false,"conflict":conflict,"responseClass":class});
        let receipt = DocxReceipt::decode(&result, actor, base).unwrap();
        for id in [9, 10] {
            let mut stale = result.clone();
            stale["versionId"] = json!(id);
            assert!(DocxReceipt::decode(&stale, actor, base).is_err());
            stale["replayed"] = json!(true);
            assert!(DocxReceipt::decode(&stale, actor, base).is_err());
        }
        assert_eq!(receipt.author_user_id, actor);
        assert_eq!(receipt.version_id.get(), 12);
        assert_eq!(receipt.response_class, class);
        assert_eq!(receipt.branch_id, branch);
        assert!(!receipt.replayed);
        let mut inconsistent = result.clone();
        inconsistent["branchId"] = if conflict { Value::Null } else { json!(41) };
        assert!(DocxReceipt::decode(&inconsistent, actor, base).is_err());
        inconsistent["replayed"] = json!(true);
        inconsistent
            .as_object_mut()
            .unwrap()
            .remove("responseClass");
        assert!(DocxReceipt::decode(&inconsistent, actor, base).is_err());
        result.as_object_mut().unwrap().remove("responseClass");
        assert!(DocxReceipt::decode(&result, actor, base).is_err());
        result["replayed"] = json!(true);
        assert_eq!(
            DocxReceipt::decode(&result, actor, base).unwrap(),
            DocxReceipt {
                replayed: true,
                ..receipt
            }
        );
        for (field, value) in [
            ("versionId", json!(0)),
            ("branchId", json!(-9)),
            ("replayed", Value::Null),
            ("conflict", json!("true")),
            ("responseClass", json!("rejected")),
        ] {
            let mut bad = result.clone();
            bad[field] = value;
            assert!(DocxReceipt::decode(&bad, actor, base).is_err());
        }
    }
    assert!(DocxReceipt::decode(
        &json!({"versionId":12,"branchId":null,"replayed":true,"conflict":true}),
        actor,
        base
    )
    .is_err());
    assert!(DocxReceipt::decode(
        &json!({"versionId":12,"replayed":true,"conflict":false}),
        actor,
        base
    )
    .is_err());
}
