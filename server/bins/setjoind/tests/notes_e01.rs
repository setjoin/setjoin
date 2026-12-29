//! E01 (#998) and E05 (#1109) DB-backed HTTP tests for Quick Notes,
//! zero-copy mail refs and confirmed sharing through `NotesRoute`.
//!
//! Uses safe historical timestamp `"2024-06-15T09:00:00Z"` and unwind-safe
//! cleanup restoring the original `feature.notes` setting.
include!("notes_http.inc.rs");

const FIRST_MAIL: i64 = 998501;
const SECOND_MAIL: i64 = 998502;
const QUARANTINE: i64 = 998951;

async fn with_mail_fixture(
    case: &str,
    check: impl AsyncFnOnce(
        &tokio_postgres::Client,
        NotesRoute<TestKeys>,
        &fixture::Account,
        &fixture::Account,
    ),
) {
    // Db serializes processes. These cases also share a toggle and mail IDs within libtest.
    static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _guard = SERIAL.lock().await;
    let Some(db) = Db::for_case(case) else {
        return;
    };
    let owner = db.connect().await.expect("owner connect");
    let app_dsn = db.app_dsn();
    let worker_dsn = db.worker.as_deref().expect("DB_WORKER_DSN");

    let app_pool = patient_app(app_dsn, 4);
    let worker_pool = AdminWorkerPool::from_dsn(worker_dsn, 2).expect("worker pool");
    let tx_factory = TxFactory::without_listener(app_pool.clone(), Some(worker_pool));
    let route = NotesRoute {
        transfers: None,
        exec: app_pool,
        keys: Arc::new(TestKeys::new()),
        issuer: TEST_ISSUER.to_owned(),
        tx_factory,
    };

    let original_toggle: bool = owner
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key = 'feature.notes'",
            &[],
        )
        .await
        .expect("read toggle")
        .map(|row| row.get(0))
        .unwrap_or(false);

    let alice = fixture::account(&owner, "ne01a")
        .await
        .expect("alice account");
    let bob = fixture::account(&owner, "ne01b")
        .await
        .expect("bob account");

    let result = AssertUnwindSafe(async {
        assert_ne!(alice.user, alice.mailbox);
        assert_ne!(bob.user, bob.mailbox);
        set_entitlement(&owner, alice.user, "notes", true).await;
        set_entitlement(&owner, alice.user, "mail", true).await;
        set_entitlement(&owner, bob.user, "notes", true).await;
        set_entitlement(&owner, bob.user, "mail", true).await;

        owner
            .execute(
                "INSERT INTO mailbox_lifecycle (mailbox_id, binding_state, bound_user_id, access_state) \
                 VALUES ($1, 'bound', $2, 'active'), ($3, 'bound', $4, 'active') \
                 ON CONFLICT (mailbox_id) DO UPDATE SET binding_state='bound', bound_user_id=EXCLUDED.bound_user_id, access_state='active'",
                &[&alice.mailbox, &alice.user, &bob.mailbox, &bob.user],
            )
            .await
            .expect("lifecycle");

        owner
            .execute(
                "INSERT INTO messages (id, mailbox_id, folder_id, message_id, subject, from_addr, from_name, body_text, thread_id, raw_ref, received_at) \
                 VALUES ($1, $2, get_tag_id('Inbox', $2), '<ne01-1@test>', 'Board memo', 'ceo@test.example', 'CEO', 'Prepare slides by Friday.', 'th-ne01-1', 'raw-ne01-1', $3::text::timestamptz), \
                        ($4, $2, get_tag_id('Inbox', $2), '<ne01-2@test>', 'Budget sheet', 'cfo@test.example', 'CFO', 'Review headcount lines.', 'th-ne01-2', 'raw-ne01-2', $3::text::timestamptz)",
                &[&FIRST_MAIL, &alice.mailbox, &MAIL_TS, &SECOND_MAIL],
            )
            .await
            .expect("seed messages");
        check(&owner, route, &alice, &bob).await;
    })
    .catch_unwind()
    .await;

    // Mail cleanup also matches the fresh mailbox, even if setup or a check failed.
    let mut errors = cleanup_notes(
        &owner,
        &alice,
        &bob,
        &[(FIRST_MAIL, alice.mailbox), (SECOND_MAIL, alice.mailbox)],
        &[(QUARANTINE, FIRST_MAIL, alice.mailbox)],
        original_toggle,
    )
    .await;
    match owner
        .query_one(
            "SELECT EXISTS (
                SELECT 1 FROM users WHERE id IN ($1, $2)
                UNION ALL SELECT 1 FROM messages WHERE mailbox_id IN ($3, $4)
                UNION ALL SELECT 1 FROM notes_notebooks WHERE owner_user_id IN ($1, $2)
                UNION ALL SELECT 1 FROM notes_notebook_members WHERE member_user_id IN ($1, $2)
                UNION ALL SELECT 1 FROM notes_pages WHERE owner_user_id IN ($1, $2)
                UNION ALL SELECT 1 FROM notes_page_email_refs WHERE owner_user_id IN ($1, $2)
                UNION ALL SELECT 1 FROM notes_operation_receipts WHERE owner_user_id IN ($1, $2)
             ) OR (SELECT enabled FROM feature_toggles WHERE key = 'feature.notes')
                  IS DISTINCT FROM $5",
            &[
                &alice.user,
                &bob.user,
                &alice.mailbox,
                &bob.mailbox,
                &original_toggle,
            ],
        )
        .await
    {
        Ok(row) if row.get::<_, bool>(0) => errors.push("fixture or toggle left behind".into()),
        Err(err) => errors.push(format!("verify cleanup: {err}")),
        Ok(_) => {}
    }
    if let Err(panic) = result {
        if !errors.is_empty() {
            eprintln!("{case} cleanup errors during unwind: {errors:?}");
        }
        std::panic::resume_unwind(panic);
    }
    assert!(errors.is_empty(), "{case} cleanup errors: {errors:?}");
}

#[tokio::test]
async fn notes_e01_quick_notes_and_zero_copy_mail_refs_end_to_end() {
    with_mail_fixture("notes-e01", async |owner, route, alice, bob| {
        let alice_tok = sign_jwt(alice.user);
        let bob_tok = sign_jwt(bob.user);
        let (msg1_id, msg2_id, quar_id) = (FIRST_MAIL, SECOND_MAIL, QUARANTINE);

        // Default-OFF: all 6 E01 routes return 404.
        set_toggle(owner, false).await;
        for (method, uri, body) in [
            (Method::GET, "/api/notes/quick".to_owned(), None),
            (Method::POST, "/api/notes/quick".to_owned(), Some(json!({"title":"Off"}))),
            (
                Method::POST,
                "/api/notes/quick/from-mail".to_owned(),
                Some(json!({"mailboxId": alice.mailbox, "messageId": msg1_id, "receivedAt": MAIL_TS})),
            ),
            (
                Method::GET,
                format!("/api/notes/by-mail?mailboxId={}&messageId={msg1_id}&receivedAt={MAIL_TS}", alice.mailbox),
                None,
            ),
            (
                Method::POST,
                "/api/notes/00000000-0000-4000-8000-000000000001/mail-refs".to_owned(),
                Some(json!({"mailboxId": alice.mailbox, "messageId": msg1_id, "receivedAt": MAIL_TS})),
            ),
            (
                Method::DELETE,
                "/api/notes/00000000-0000-4000-8000-000000000001/mail-refs/00000000-0000-4000-8000-000000000002".to_owned(),
                None,
            ),
        ] {
            let (st, _) = call_json(&route, method, &uri, Some(&alice_tok), Some(&op_key(1)), body.as_ref()).await;
            assert_eq!(st, 404, "default-OFF must 404 on {uri}");
        }

        // Enable feature.notes for live tests (restored in cleanup_notes).
        set_toggle(owner, true).await;

        // Whitespace-only category rejected on search.
        let (st, body) = call_json(&route, Method::GET, "/api/notes/search?category=%20%09%20", Some(&alice_tok), None, None).await;
        assert_eq!(st, 400);
        assert_eq!(body["code"], "notes_invalid_query");
        let (st, body) = call_json(&route, Method::GET, "/api/notes/search?q=%20&category=%20", Some(&alice_tok), None, None).await;
        assert_eq!(st, 400);
        assert_eq!(body["code"], "notes_invalid_query");

        // E01-01: POST /api/notes/quick/from-mail creates quick note, second returns existing.
        let (st, created) = call_json(
            &route,
            Method::POST,
            "/api/notes/quick/from-mail",
            Some(&alice_tok),
            Some(&op_key(10)),
            Some(&json!({
                "mailboxId": alice.mailbox,
                "messageId": msg1_id,
                "receivedAt": MAIL_TS,
                "title": "Board follow-up",
                "content": doc("Draft outline"),
                "categories": ["Board", " Q3 "],
                "color": "green"
            })),
        )
        .await;
        assert_eq!(st, 201, "from-mail create: {created}");
        assert_eq!(created["outcome"], "created");
        let page1 = created["pageId"].as_str().expect("pageId").to_owned();
        let ref1 = created["refId"].as_str().expect("refId").to_owned();

        let (st, existing) = call_json(
            &route,
            Method::POST,
            "/api/notes/quick/from-mail",
            Some(&alice_tok),
            Some(&op_key(11)),
            Some(&json!({
                "mailboxId": alice.mailbox,
                "messageId": msg1_id,
                "receivedAt": MAIL_TS
            })),
        )
        .await;
        assert_eq!(st, 200, "from-mail existing: {existing}");
        assert_eq!(existing["outcome"], "existing");
        assert_eq!(existing["pageId"], page1);
        assert_eq!(existing["refId"], ref1);

        // E01-02: GET /api/notes/by-mail resolves live mail metadata.
        let (st, by_mail) = call_json(
            &route,
            Method::GET,
            &format!("/api/notes/by-mail?mailboxId={}&messageId={msg1_id}&receivedAt={MAIL_TS}", alice.mailbox),
            Some(&alice_tok),
            None,
            None,
        )
        .await;
        assert_eq!(st, 200, "by-mail: {by_mail}");
        assert_eq!(by_mail["id"], page1);
        assert_eq!(by_mail["mailRefs"][0]["id"], ref1);
        assert_eq!(by_mail["mailRefs"][0]["state"], "available");
        assert_eq!(by_mail["mailRefs"][0]["subject"], "Board memo");
        assert_eq!(by_mail["mailRefs"][0]["fromAddr"], "ceo@test.example");
        assert_eq!(by_mail["mailRefs"][0]["snippet"], "Prepare slides by Friday.");

        // Bob cannot see Alice's page via by-mail or quick list.
        let (st, _) = call_json(
            &route,
            Method::GET,
            &format!("/api/notes/by-mail?mailboxId={}&messageId={msg1_id}&receivedAt={MAIL_TS}", alice.mailbox),
            Some(&bob_tok),
            None,
            None,
        )
        .await;
        assert_eq!(st, 404);
        let (st, bob_quick) = call_json(&route, Method::GET, "/api/notes/quick", Some(&bob_tok), None, None).await;
        assert_eq!(st, 200);
        assert_eq!(bob_quick["items"], json!([]));

        // Category-only search projects categories/color/createdAt with zero mail metadata.
        let (st, search) = call_json(&route, Method::GET, "/api/notes/search?category=board", Some(&alice_tok), None, None).await;
        assert_eq!(st, 200, "search: {search}");
        assert_eq!(search["items"][0]["pageId"], page1);
        assert_eq!(search["items"][0]["color"], "green");
        assert_eq!(search["items"][0]["categories"], json!(["Board", "Q3"]));
        assert!(search["items"][0]["createdAt"].is_string());
        assert!(search["items"][0].get("mailRefs").is_none());

        // E01-03: Create second quick note, attach msg2 (201), repeat (200 unchanged), conflict on page1 (409 notes_mail_ref_conflict).
        let (st, p2) = call_json(
            &route,
            Method::POST,
            "/api/notes/quick",
            Some(&alice_tok),
            Some(&op_key(12)),
            Some(&json!({"title": "Second quick", "content": doc("Notes"), "categories": ["Finance"], "color": "blue"})),
        )
        .await;
        assert_eq!(st, 201, "quick create: {p2}");
        let page2 = p2["pageId"].as_str().expect("pageId").to_owned();

        let (st, att) = call_json(
            &route,
            Method::POST,
            &format!("/api/notes/{page2}/mail-refs"),
            Some(&alice_tok),
            Some(&op_key(13)),
            Some(&json!({"mailboxId": alice.mailbox, "messageId": msg2_id, "receivedAt": MAIL_TS})),
        )
        .await;
        assert_eq!(st, 201, "attach: {att}");
        assert_eq!(att["outcome"], "attached");

        let (st, unch) = call_json(
            &route,
            Method::POST,
            &format!("/api/notes/{page2}/mail-refs"),
            Some(&alice_tok),
            Some(&op_key(14)),
            Some(&json!({"mailboxId": alice.mailbox, "messageId": msg2_id, "receivedAt": MAIL_TS})),
        )
        .await;
        assert_eq!(st, 200, "unchanged attach: {unch}");
        assert_eq!(unch["outcome"], "unchanged");

        let (st, conflict) = call_json(
            &route,
            Method::POST,
            &format!("/api/notes/{page1}/mail-refs"),
            Some(&alice_tok),
            Some(&op_key(15)),
            Some(&json!({"mailboxId": alice.mailbox, "messageId": msg2_id, "receivedAt": MAIL_TS})),
        )
        .await;
        assert_eq!(st, 409, "cross-page attach conflict: {conflict}");
        assert_eq!(conflict["code"], "notes_mail_ref_conflict");

        // E01-04: Quarantine msg1 -> tombstone preserves note-side id & omits all mail metadata -> detach works.
        owner
            .execute(
                "INSERT INTO quarantined_messages (id, message_id, mailbox_id, original_tag, reason, reason_type) \
                 VALUES ($1, $2, $3, 'Inbox', 'e01 test', 'dlp')",
                &[&quar_id, &msg1_id, &alice.mailbox],
            )
            .await
            .expect("quarantine");

        let (st, qlist) = call_json(&route, Method::GET, "/api/notes/quick?category=board", Some(&alice_tok), None, None).await;
        assert_eq!(st, 200, "quick list tombstone: {qlist}");
        assert_eq!(
            qlist["items"][0]["mailRefs"][0],
            json!({"id": ref1, "state": "inaccessible"})
        );

        let (st, revoked_page) = call_json(
            &route,
            Method::GET,
            &format!("/api/notes/{page1}"),
            Some(&alice_tok),
            None,
            None,
        )
        .await;
        assert_eq!(st, 200, "note readable after source revocation: {revoked_page}");
        assert_eq!(revoked_page["title"], "Board follow-up");
        assert_eq!(revoked_page["content"], doc("Draft outline"));
        assert_eq!(
            revoked_page["mailRefs"][0],
            json!({"id": ref1, "state": "inaccessible"})
        );

        let (st, _) = call_json(
            &route,
            Method::GET,
            &format!("/api/notes/by-mail?mailboxId={}&messageId={msg1_id}&receivedAt={MAIL_TS}", alice.mailbox),
            Some(&alice_tok),
            None,
            None,
        )
        .await;
        assert_eq!(st, 404);

        let (st, detached) = call_json(
            &route,
            Method::DELETE,
            &format!("/api/notes/{page1}/mail-refs/{ref1}"),
            Some(&alice_tok),
            Some(&op_key(16)),
            None,
        )
        .await;
        assert_eq!(st, 200, "detach tombstone: {detached}");
        assert_eq!(detached["outcome"], "detached");

        let (st, after) = call_json(&route, Method::GET, &format!("/api/notes/{page1}"), Some(&alice_tok), None, None).await;
        assert_eq!(st, 200);
        assert_eq!(after["mailRefs"], json!([]));

        // Negative-path validation coverage across all 6 E01 routes and search.
        let long_cat = "c".repeat(65);
        for uri in [
            format!("/api/notes/search?category={long_cat}"),
            "/api/notes/quick?bad=%ZZ".to_owned(),
            "/api/notes/quick?unknown=1".to_owned(),
            "/api/notes/quick?limit=1&limit=2".to_owned(),
            "/api/notes/quick?limit=0".to_owned(),
            "/api/notes/quick?limit=101".to_owned(),
            "/api/notes/quick?limit=nope".to_owned(),
            "/api/notes/quick?cursor=bad".to_owned(),
            "/api/notes/by-mail?bad=%ZZ".to_owned(),
            "/api/notes/by-mail?unknown=1".to_owned(),
            "/api/notes/by-mail?mailboxId=1".to_owned(),
            format!("/api/notes/by-mail?mailboxId=abc&messageId=1&receivedAt={MAIL_TS}"),
            format!("/api/notes/by-mail?mailboxId=1&messageId=xyz&receivedAt={MAIL_TS}"),
            format!("/api/notes/by-mail?mailboxId=0&messageId=1&receivedAt={MAIL_TS}"),
        ] {
            let (st, _) = call_json(&route, Method::GET, &uri, Some(&alice_tok), None, None).await;
            assert_eq!(st, 400, "expected 400 on GET {uri}");
        }
        let (st, valid_q) = call_json(
            &route,
            Method::GET,
            "/api/notes/quick?limit=1",
            Some(&alice_tok),
            None,
            None,
        )
        .await;
        assert_eq!(st, 200, "quick limit=1: {valid_q}");

        for (method, uri, idem, body) in [
            (
                Method::POST,
                "/api/notes/quick".to_owned(),
                None,
                Some(json!({"title":"No key"})),
            ),
            (
                Method::POST,
                "/api/notes/quick".to_owned(),
                Some(op_key(90)),
                Some(json!({"bogus": true})),
            ),
            (
                Method::POST,
                "/api/notes/quick/from-mail".to_owned(),
                None,
                Some(json!({"mailboxId": alice.mailbox, "messageId": msg1_id, "receivedAt": MAIL_TS})),
            ),
            (
                Method::POST,
                "/api/notes/quick/from-mail".to_owned(),
                Some(op_key(91)),
                Some(json!({"bogus": true})),
            ),
            (
                Method::POST,
                "/api/notes/quick/from-mail".to_owned(),
                Some(op_key(92)),
                Some(json!({"mailboxId": 0, "messageId": msg1_id, "receivedAt": MAIL_TS})),
            ),
            (
                Method::POST,
                "/api/notes/quick/from-mail".to_owned(),
                Some(op_key(93)),
                Some(json!({"mailboxId": alice.mailbox, "messageId": msg1_id, "receivedAt": "bad-ts"})),
            ),
            (
                Method::POST,
                format!("/api/notes/{page1}/mail-refs"),
                None,
                Some(json!({"mailboxId": alice.mailbox, "messageId": msg2_id, "receivedAt": MAIL_TS})),
            ),
            (
                Method::POST,
                format!("/api/notes/{page1}/mail-refs"),
                Some(op_key(94)),
                Some(json!({"bogus": true})),
            ),
            (
                Method::POST,
                "/api/notes/not-a-uuid/mail-refs".to_owned(),
                Some(op_key(95)),
                Some(json!({"mailboxId": alice.mailbox, "messageId": msg2_id, "receivedAt": MAIL_TS})),
            ),
            (
                Method::POST,
                format!("/api/notes/{page1}/mail-refs"),
                Some(op_key(96)),
                Some(json!({"mailboxId": 0, "messageId": msg2_id, "receivedAt": MAIL_TS})),
            ),
            (
                Method::DELETE,
                format!("/api/notes/{page1}/mail-refs/{ref1}"),
                None,
                None,
            ),
            (
                Method::DELETE,
                format!("/api/notes/not-a-uuid/mail-refs/{ref1}"),
                Some(op_key(97)),
                None,
            ),
            (
                Method::DELETE,
                format!("/api/notes/{page1}/mail-refs/not-a-uuid"),
                Some(op_key(98)),
                None,
            ),
        ] {
            let (st, _) = call_json(
                &route,
                method.clone(),
                &uri,
                Some(&alice_tok),
                idem.as_deref(),
                body.as_ref(),
            )
            .await;
            assert_eq!(st, 400, "expected 400 on {method} {uri}");
        }
    })
    .await;
}

// Read committed rows independently of the HTTP projection, which hides shared provenance
// and only resolves mail references belonging to the reader.
async fn share_state(
    owner: &tokio_postgres::Client,
    user: i64,
    section: &str,
    operation: u16,
) -> Value {
    let row = owner
        .query_one(
            "SELECT jsonb_build_object(
                'treeVersion', s.tree_version,
                'pages', (SELECT jsonb_agg(jsonb_build_array(p.id, p.copied_from_page_id))
                            FROM notes_pages p WHERE p.section_id = s.id AND p.notebook_id = n.id),
                'attachments', (SELECT count(*) FROM notes_page_attachments a
                                  JOIN notes_pages p ON p.id = a.page_id
                                 WHERE p.notebook_id = n.id),
                'refs', (SELECT jsonb_agg(jsonb_build_array(f.page_id, f.id))
                           FROM notes_page_email_refs f JOIN notes_pages p ON p.id = f.page_id
                          WHERE p.owner_user_id = $1),
                'receipts', (SELECT jsonb_agg(jsonb_build_array(
                                        r.operation_id, r.operation_kind, r.result_page_id))
                               FROM notes_operation_receipts r
                              WHERE r.owner_user_id = $1 AND (r.operation_id = $3::text::uuid
                                 OR r.operation_kind IN ('page_copy', 'page_share_copy'))),
                'audits', (SELECT jsonb_agg(jsonb_build_array(l.operation_id, l.action, l.target_id))
                             FROM notes_audit_log l
                            WHERE l.actor_user_id = $1 AND l.outcome = 'success'
                              AND (l.operation_id = $3::text::uuid
                                OR l.action IN ('page.copy', 'page.share_copy')))
             )::text
             FROM notes_sections s JOIN notes_notebooks n ON n.id = s.notebook_id
             WHERE s.id = $2::text::uuid AND n.owner_user_id = $1 AND n.is_shared",
            &[&user, &section, &op_key(operation)],
        )
        .await
        .expect("read committed share state");
    serde_json::from_str(row.get(0)).expect("share state JSON")
}

#[tokio::test]
async fn notes_e05_mail_quick_share_requires_current_confirmation_and_replays_once() {
    with_mail_fixture("notes-e05", async |owner, route, alice, bob| {
        set_toggle(owner, true).await;
        let alice_tok = sign_jwt(alice.user);
        let bob_tok = sign_jwt(bob.user);
        let read = async |token: &str, uri: &str| {
            let (status, body) = call_json(&route, Method::GET, uri, Some(token), None, None).await;
            assert_eq!(status, 200, "GET {uri}: {body}");
            body
        };
        let write = async |method: Method, uri: &str, seed: u16, body: &Value, expected: u16| {
            let (status, result) = call_json(
                &route,
                method,
                uri,
                Some(&alice_tok),
                Some(&op_key(seed)),
                Some(body),
            )
            .await;
            assert_eq!(status, expected, "operation {seed} on {uri}: {result}");
            result
        };

        let from_mail = "/api/notes/quick/from-mail";
        let mail = json!({
            "mailboxId": alice.mailbox, "messageId": FIRST_MAIL, "receivedAt": MAIL_TS
        });
        let mut quick = mail.clone();
        quick["title"] = json!("周报");
        quick["content"] = doc("周五汇总");
        let created = write(Method::POST, from_mail, 501, &quick, 201).await;
        assert_eq!(created["outcome"], "created");
        let page = created["pageId"].as_str().expect("private page");
        let reference = created["refId"].as_str().expect("mail reference");
        let source_uri = format!("/api/notes/{page}");
        let original = read(&alice_tok, &source_uri).await;
        let revision = original["revision"].as_i64().expect("source revision");
        assert_eq!(original["id"], page);
        assert_eq!(original["notebookId"], created["notebookId"]);
        assert_eq!(original["sectionId"], created["sectionId"]);
        assert_eq!(original["revision"], created["revision"]);
        assert_eq!(original["containerKind"], "quick_notes");
        assert_eq!(original["isShared"], false);
        assert_eq!(original["title"], quick["title"]);
        assert_eq!(original["content"], quick["content"]);
        let refs = original["mailRefs"].as_array().expect("mail refs");
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0]["id"], reference);
        assert_eq!(refs[0]["state"], "available");
        assert_eq!(refs[0]["subject"], "Board memo");
        assert_eq!(refs[0]["snippet"], "Prepare slides by Friday.");

        let book = write(
            Method::POST,
            "/api/notes/notebooks",
            502,
            &json!({"title": "Team", "isShared": true}),
            201,
        )
        .await;
        let notebook = book["id"].as_str().expect("shared notebook");
        assert_ne!(original["notebookId"], notebook);
        let base = format!("/api/notes/notebooks/{notebook}");
        let section = write(
            Method::POST,
            &format!("{base}/sections"),
            503,
            &json!({"title": "Reports"}),
            201,
        )
        .await;
        let target = section["id"].as_str().expect("shared section");
        let tree = section["treeVersion"]
            .as_i64()
            .expect("initial tree version");
        let members = format!("{base}/members");
        let audience = read(&alice_tok, &members).await;
        assert_eq!(audience["members"], json!([]));
        let acl = audience["aclVersion"].as_str().expect("ACL version");
        let copy_uri = format!("{source_uri}/copy");
        let share = |confirmed: bool, revision: i64, acl: &str| {
            json!({"targetSectionId": target, "share": {
                "confirmed": confirmed, "sourceRevision": revision,
                "expectedAclVersion": acl, "attachmentIds": []
            }})
        };
        let empty = json!({
            "treeVersion": tree, "pages": null, "attachments": 0,
            "refs": [[page, reference]], "receipts": null, "audits": null
        });
        let refuse = async |seed: u16, request: Value, status: u16, source: &Value| {
            assert_eq!(share_state(owner, alice.user, target, seed).await, empty);
            assert_eq!(&read(&alice_tok, &source_uri).await, source);
            let error = write(Method::POST, &copy_uri, seed, &request, status).await;
            let code = if status == 412 {
                "notes_precondition_failed"
            } else {
                "notes_invalid_request"
            };
            assert_eq!(error["code"], code);
            assert_eq!(share_state(owner, alice.user, target, seed).await, empty);
            assert_eq!(&read(&alice_tok, &source_uri).await, source);
        };
        refuse(504, json!({"targetSectionId": target}), 400, &original).await;
        refuse(505, share(false, revision, acl), 400, &original).await;

        // Change just the audience, then just the source, between confirmations.
        let grant = write(
            Method::POST,
            &members,
            506,
            &json!({
                "userId": bob.user.to_string(), "role": "viewer",
                "canDownloadAttachments": false, "expectedAclVersion": acl
            }),
            200,
        )
        .await;
        assert_eq!(grant["outcome"], "granted");
        let updated = read(&alice_tok, &members).await;
        let current_acl = updated["aclVersion"].as_str().expect("new ACL version");
        assert_eq!(
            current_acl,
            (acl.parse::<i64>().expect("decimal ACL") + 1).to_string()
        );
        assert_eq!(updated["members"][0]["userId"], bob.user.to_string());
        assert_eq!(updated["members"][0]["role"], "viewer");
        refuse(507, share(true, revision, acl), 412, &original).await;

        let edit = async |seed: u16, base_revision: i64, text: &str| {
            let patch = json!({
                "baseRevision": base_revision, "title": "周报", "content": doc(text),
                "categories": [], "color": null
            });
            let saved = write(Method::PATCH, &source_uri, seed, &patch, 200).await;
            assert_eq!(saved["outcome"], "saved");
            let source = read(&alice_tok, &source_uri).await;
            assert_eq!(source["id"], page);
            assert_eq!(source["title"], patch["title"]);
            assert_eq!(source["revision"], base_revision + 1);
            assert_eq!(source["content"], patch["content"]);
            assert_eq!(source["notebookId"], original["notebookId"]);
            assert_eq!(source["sectionId"], original["sectionId"]);
            assert_eq!(source["isShared"], false);
            assert_eq!(source["mailRefs"], original["mailRefs"]);
            source
        };
        let reviewed = edit(508, revision, "周四汇总").await;
        let current = reviewed["revision"].as_i64().expect("reviewed revision");
        refuse(509, share(true, revision, current_acl), 412, &reviewed).await;

        let confirmed = share(true, current, current_acl);
        let copied = write(Method::POST, &copy_uri, 510, &confirmed, 201).await;
        assert_eq!(copied["outcome"], "copied");
        let copy = copied["pageId"].as_str().expect("shared copy");
        assert_ne!(copy, page);
        let published = json!({
            "treeVersion": tree + 1, "pages": [[copy, null]], "attachments": 0,
            "refs": [[page, reference]],
            "receipts": [[op_key(510), "page_share_copy", copy]],
            "audits": [[op_key(510), "page.share_copy", copy]]
        });
        assert_eq!(share_state(owner, alice.user, target, 510).await, published);
        let replay = write(Method::POST, &copy_uri, 510, &confirmed, 201).await;
        assert_eq!(replay, copied);
        assert_eq!(share_state(owner, alice.user, target, 510).await, published);
        assert_eq!(read(&alice_tok, &source_uri).await, reviewed);

        let (status, _) =
            call_json(&route, Method::GET, &source_uri, Some(&bob_tok), None, None).await;
        assert_eq!(status, 404);
        let copy_uri = format!("/api/notes/{copy}");
        let visible = read(&bob_tok, &copy_uri).await;
        assert_eq!(visible["id"], copy);
        assert_eq!(visible["notebookId"], notebook);
        assert_eq!(visible["sectionId"], target);
        assert_eq!(visible["role"], "viewer");
        assert_eq!(visible["title"], reviewed["title"]);
        assert_eq!(visible["content"], doc("周四汇总"));
        assert_eq!(visible["mailRefs"], json!([]));
        assert_eq!(visible.get("copiedFromPageId"), Some(&Value::Null));
        let projection = visible.to_string();
        for private in [page, reference, "Board memo", "Prepare slides by Friday."] {
            assert!(!projection.contains(private), "private data in shared page");
        }

        let reopened = write(Method::POST, from_mail, 511, &mail, 200).await;
        assert_eq!(reopened["outcome"], "existing");
        assert_eq!(reopened["pageId"], page);
        assert_eq!(reopened["refId"], reference);
        assert_eq!(reopened["notebookId"], original["notebookId"]);
        edit(512, current, "仅自己可见").await;
        assert_eq!(read(&bob_tok, &copy_uri).await, visible);
        assert_eq!(share_state(owner, alice.user, target, 510).await, published);
    })
    .await;
}
