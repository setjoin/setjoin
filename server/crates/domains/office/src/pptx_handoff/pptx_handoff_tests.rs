use super::*;
use pptx::{ObjectId, ReadOnlyCode, SlideId};

#[path = "../../tests/support/deck.rs"]
mod fixture;
use fixture::deck;

fn launch(bytes: &[u8]) -> Launch {
    Launch(json!({
        "actorUserId": 19, "fileNodeId": 41, "spaceId": 42, "versionId": 7,
        "launchId": "8c964f02-0a04-42d6-9319-dd55eb053409",
        "sessionId":"512eb40a-e445-4816-a879-fc1aadbc251a",
        "fenceGeneration": 1, "canWrite": true, "contentType": CONTENT_TYPE,
        "aclMode": "legacy", "aclEpoch": 0,
        "contentSha256":token_hash_bytes(bytes), "size": bytes.len()
    }))
}

fn editor<'a>(p: &'a Launch, bytes: &[u8]) -> Box<Editor<'a>> {
    match open(p, 7, bytes).unwrap() {
        Opened::Editable(e) => e,
        Opened::ReadOnly(r) => panic!("{:?}", r.reasons()),
    }
}

#[test]
fn pinned_edit_reopens_with_order_text_sections_and_preserved_parts() {
    let bytes = deck(None);
    let p = launch(&bytes);
    let mut e = editor(&p, &bytes);
    assert_eq!(e.expected_base_version_id(), 7);
    assert_eq!(e.actor_user_id().get(), 19);
    assert_eq!(e.source_content_sha256(), token_hash_bytes(&bytes));
    let original = e.source_manifest().clone();
    assert_eq!(original["packageSha256"], token_hash_bytes(&bytes));
    assert_eq!(
        original["slides"],
        json!([{"id":256,"hidden":false},{"id":257,"hidden":true}])
    );
    let doc = e.document();
    let copy = doc.duplicate_slide(SlideId(256)).unwrap();
    doc.move_slide(2, 0).unwrap();
    doc.set_slide_hidden(SlideId(257), false).unwrap();
    doc.set_slide_hidden(copy, true).unwrap();
    doc.set_paragraph_text(copy, ObjectId(2), 0, "Review & sign")
        .unwrap();
    let save = e.prepare().unwrap();
    assert_eq!(e.prepare().unwrap().bytes(), save.bytes());
    assert_eq!(e.document().original_bytes(), bytes);
    let manifest = save.presentation();
    assert_eq!(manifest["slideCount"], 3);
    assert_eq!(
        manifest["slides"],
        json!([{"id":257,"hidden":false},{"id":256,"hidden":false},{"id":copy.get(),"hidden":true}])
    );
    assert_eq!(
        manifest["sections"][0]["slideIds"],
        json!([257, 256, copy.get()])
    );
    assert_eq!(manifest["sections"][1]["slideIds"], json!([]));
    assert_eq!(manifest["themeSha256"], original["themeSha256"]);
    assert_eq!(manifest["preservedParts"], original["preservedParts"]);
    let again = editor(&launch(save.bytes()), save.bytes())
        .source_manifest()
        .clone();
    assert_eq!(again, *manifest);
    let snapshot = pptx::open(save.bytes().to_vec())
        .into_editable()
        .unwrap()
        .snapshot();
    assert_eq!(
        snapshot.slides[2].shapes[0].paragraphs[0].text,
        "Review & sign"
    );
    for name in [
        "ppt/theme/theme1.xml",
        "ppt/slideMasters/slideMaster1.xml",
        "ppt/slideLayouts/slideLayout1.xml",
    ] {
        let extract = |data: &[u8]| {
            let mut archive = zip::ZipArchive::new(Cursor::new(data)).unwrap();
            let mut part = Vec::new();
            archive
                .by_name(name)
                .unwrap()
                .read_to_end(&mut part)
                .unwrap();
            part
        };
        assert_eq!(extract(&bytes), extract(save.bytes()));
        assert_eq!(
            manifest["preservedParts"][name],
            token_hash_bytes(&extract(&bytes))
        );
    }
}

#[test]
fn unsupported_and_corrupt_packages_keep_d01_reasons_and_exact_original() {
    for bytes in [
        deck(Some("ppt/media/movie.mp4")),
        deck(Some("ppt/media/image1.png")),
        deck(Some("ppt/embeddings/oleObject1.bin")),
        deck(Some("ppt/charts/chart1.xml")),
        deck(Some("ppt/vbaProject.bin")),
        deck(Some("ppt/unknown.xml")),
        b"truncated".to_vec(),
    ] {
        let p = launch(&bytes);
        let Opened::ReadOnly(r) = open(&p, 7, &bytes).unwrap() else {
            panic!("writable")
        };
        let d01 = pptx::open(bytes.clone()).into_read_only().unwrap();
        assert_eq!(r.reasons(), d01.reasons());
        assert!(!r.reasons().is_empty());
        if bytes == b"truncated" {
            assert!(r.has_code(ReadOnlyCode::Archive));
        }
        assert_eq!(r.original_sha256(), token_hash_bytes(&bytes));
        assert_eq!(r.original_bytes(), bytes);
    }
}

#[test]
fn wrong_pin_or_substituted_document_cannot_save() {
    let bytes = deck(None);
    let p = launch(&bytes);
    assert!(matches!(open(&p, 8, &bytes), Err(Error::InvalidPin)));
    for field in [
        "actorUserId",
        "spaceId",
        "fileNodeId",
        "fenceGeneration",
        "aclMode",
        "aclEpoch",
        "launchId",
        "sessionId",
        "contentType",
        "canWrite",
        "size",
        "contentSha256",
    ] {
        let mut bad = launch(&bytes);
        bad.0[field] = Value::Null;
        assert!(
            matches!(open(&bad, 7, &bytes), Err(Error::InvalidPin)),
            "{field}"
        );
    }
    let mut bad = launch(&bytes);
    bad.0["aclMode"] = json!("unknown");
    assert!(matches!(open(&bad, 7, &bytes), Err(Error::InvalidPin)));
    bad.0["aclMode"] = json!("acl");
    bad.0["aclEpoch"] = json!(-1);
    assert!(matches!(open(&bad, 7, &bytes), Err(Error::InvalidPin)));
    bad.0["aclEpoch"] = json!(0);
    assert!(matches!(open(&bad, 7, &bytes), Ok(Opened::Editable(_))));
    let mut e = editor(&p, &bytes);
    let other = e.document().to_bytes().unwrap();
    *e.document() = pptx::open(other).into_editable().unwrap();
    assert!(matches!(e.prepare(), Err(Error::InvalidPin)));
    let mut e = editor(&p, &bytes);
    e.original_manifest["preservedParts"]["ppt/theme/theme1.xml"] = json!("changed");
    assert!(matches!(e.prepare(), Err(Error::Integrity)));
}

#[test]
fn bounded_input_topology_and_chunk_json() {
    let bytes = vec![0; MAX_BYTES + 1];
    assert!(matches!(
        open(&launch(&bytes), 7, &bytes),
        Err(Error::Limit)
    ));
    assert!(matches!(
        Chunks::new(&bytes, &Value::Null),
        Err(Error::Limit)
    ));
    let bytes = &bytes[..2 * CHUNK + 7];
    let chunks = Chunks::new(bytes, &json!({"slideCount":1})).unwrap();
    let json: Value = serde_json::from_str(&chunks.json).unwrap();
    assert_eq!(json[0]["presentation"]["slideCount"], 1);
    assert_eq!(json[0]["size"], CHUNK);
    assert_eq!(json[0]["sha256"], json[1]["sha256"]);
    assert_eq!(json[2]["size"], 7);
    assert_eq!(chunks.offsets.len(), 2);
    assert!(matches!(
        Chunks::new(bytes, &json!("x".repeat(MAX_MANIFEST + 1024))),
        Err(Error::Limit)
    ));
    let doc = pptx::open(deck(None)).into_editable().unwrap();
    let mut s = doc.snapshot();
    let mut large = s.sections[0].clone();
    large.slide_ids.clear();
    large.name = "x".repeat(1024);
    s.sections.resize(300, large);
    assert_eq!(manifest(&doc, &s), Err(Error::Limit));
    s.sections.truncate(2);
    s.sections[0].name = "x".repeat(1025);
    assert_eq!(topology(&s), Err(Error::Limit));
    s.sections.resize(MAX_SECTIONS + 1, s.sections[1].clone());
    assert_eq!(topology(&s), Err(Error::Limit));
    s.sections.clear();
    s.slides.resize(MAX_SLIDES + 1, s.slides[0].clone());
    assert_eq!(topology(&s), Err(Error::Limit));
}

#[test]
fn actor_scoped_retry_and_receipt_validation() {
    let bytes = deck(None);
    let p = launch(&bytes);
    let save = editor(&p, &bytes).prepare().unwrap();
    let actor = save.actor;
    let peer = ActorId::new(20).unwrap();
    assert!(save.operation_key(peer, "operation").is_err());
    for bad in ["", "\0", &"a".repeat(201)] {
        assert!(save.operation_key(actor, bad).is_err());
    }
    let mut other = launch(&bytes);
    other.0["actorUserId"] = json!(20);
    let peer_save = editor(&other, &bytes).prepare().unwrap();
    assert_ne!(
        save.operation_key(actor, "x"),
        peer_save.operation_key(peer, "x")
    );
    let mut result = json!({"versionId":8,"conflict":false,"branchId":null,"replayed":false,"responseClass":"accepted"});
    let first = save.receipt(result.clone()).unwrap();
    for id in [6, 7] {
        let mut stale = result.clone();
        stale["versionId"] = json!(id);
        assert!(save.receipt(stale.clone()).is_err());
        stale["replayed"] = json!(true);
        assert!(save.receipt(stale).is_err());
    }
    assert_eq!(first.author_user_id, actor);
    assert_eq!(first.content_sha256, token_hash_bytes(save.bytes()));
    let mut inconsistent = result.clone();
    inconsistent["branchId"] = json!(10);
    assert!(save.receipt(inconsistent.clone()).is_err());
    inconsistent["replayed"] = json!(true);
    inconsistent
        .as_object_mut()
        .unwrap()
        .remove("responseClass");
    assert!(save.receipt(inconsistent).is_err());
    result["conflict"] = json!(true);
    assert!(save.receipt(result.clone()).is_err());
    result["branchId"] = json!(10);
    assert!(save.receipt(result.clone()).is_err());
    result["responseClass"] = json!("branched");
    assert_eq!(save.receipt(result.clone()).unwrap().branch_id, Some(10));
    result["replayed"] = json!(true);
    assert!(save.receipt(result.clone()).unwrap().replayed);
    result["responseClass"] = json!("accepted");
    assert!(save.receipt(result.clone()).is_err());
    result["responseClass"] = Value::Null;
    assert!(save.receipt(result.clone()).is_err());
    result.as_object_mut().unwrap().remove("responseClass");
    assert!(save.receipt(result.clone()).unwrap().replayed);
    result.as_object_mut().unwrap().remove("branchId");
    assert!(save.receipt(result).is_err());
}

#[test]
fn save_stores_repetitive_text_and_rejects_over_ratio_input() {
    let bytes = deck(None);
    let p = launch(&bytes);
    let mut e = editor(&p, &bytes);
    let text = "x".repeat(128 * 1024);
    e.document()
        .set_paragraph_text(SlideId(256), ObjectId(2), 0, &text)
        .unwrap();
    let save = e.prepare().unwrap();
    let snapshot = editor(&launch(save.bytes()), save.bytes())
        .document()
        .snapshot();
    assert_eq!(snapshot.slides[0].shapes[0].paragraphs[0].text, text);
    assert_eq!(e.document().original_bytes(), bytes);
    assert!(e.document().undo());
    assert!(e.prepare().is_ok());

    // D01 stores the edited slide because deflating it would exceed 100:1.
    let mut archive = zip::ZipArchive::new(Cursor::new(save.bytes())).unwrap();
    let method = archive
        .by_name("ppt/slides/slide1.xml")
        .unwrap()
        .compression();
    assert_eq!(method, zip::CompressionMethod::Stored);

    // Force Deflate on the same package to exercise the reader's ratio limit.
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for i in 0..archive.len() {
        let mut part = archive.by_index(i).unwrap();
        zip.start_file(part.name().unwrap().into_owned(), options)
            .unwrap();
        std::io::copy(&mut part, &mut zip).unwrap();
    }
    let deflated = zip.finish().unwrap().into_inner();
    let pin = launch(&deflated);
    let Opened::ReadOnly(r) = open(&pin, 7, &deflated).unwrap() else {
        panic!("over-ratio slide reopened editable")
    };
    assert!(r.has_code(ReadOnlyCode::LimitExceeded));
}

#[test]
fn hashing_limits_bound_entry_count_and_name_length() {
    use std::io::Write;
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for i in 0..1025 {
        zip.start_file(format!("{i}.xml"), zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(b"<a/>").unwrap();
    }
    assert_eq!(
        preserved_parts(&zip.finish().unwrap().into_inner()),
        Err(Error::Limit)
    );
    assert_eq!(
        preserved_parts(&deck(Some(&"x".repeat(257)))),
        Err(Error::Limit)
    );
    assert_eq!(preserved_parts(b"corrupt"), Err(Error::Integrity));
}
