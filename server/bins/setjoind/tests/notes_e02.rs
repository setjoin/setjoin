//! E02 / V021 (#1036) HTTP import, repair, resolution and isolation.
include!("notes_http.inc.rs");

#[tokio::test]
async fn notes_e02_outlook_import() {
    let Some(db) = Db::for_case("notes-e02") else {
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

    let alice = fixture::account(&owner, "ne02a")
        .await
        .expect("alice account");
    let bob = fixture::account(&owner, "ne02b")
        .await
        .expect("bob account");
    let alice_tok = sign_jwt(alice.user);
    let bob_tok = sign_jwt(bob.user);

    let result = AssertUnwindSafe(async {
        let path = "/api/notes/imports";
        let rec = json!({"sourceAccountKey":"private","sourceItemId":"test","title":"First","content":doc("hello")});
        let package = json!({"targetMode":"quick_notes","items":[rec,{},{"mailRefs":[]}]});
        set_toggle(&owner,false).await;
        let (status,_) = call_json(&route,Method::GET,path,Some(&alice_tok),None,None).await;
        assert_eq!(status,404);
        set_toggle(&owner,true).await;
        set_entitlement(&owner,alice.user,"notes",true).await;
        set_entitlement(&owner,bob.user,"notes",true).await;
        let token = Some(alice_tok.as_str());
        let (status,created) = call_json(&route,Method::POST,path,token,Some(&op_key(1)),Some(&package)).await;
        assert_eq!(status,201,"{created}");
        assert!(!created.to_string().contains("private"));
        let batch = format!("{path}/{}",created["batchId"].as_str().unwrap());
        assert_eq!(call_json(&route,Method::GET,&batch,Some(&bob_tok),None,None).await.0,404);
        let (status,list) = call_json(&route,Method::GET,path,token,None,None).await;
        assert_eq!(status,200);
        assert_eq!(list["items"][0]["totalItems"],3);
        let run = format!("{batch}/run");
        let first = json!({"expectedRevision":1});
        let (status,ran) = call_json(&route,Method::POST,&run,token,Some(&op_key(2)),Some(&first)).await;
        assert_eq!(status,200,"{ran}");
        assert_eq!(ran["status"],"paused");
        assert_eq!(call_json(&route,Method::POST,&run,token,Some(&op_key(3)),Some(&first)).await.0,409);
        let (status,items) = call_json(&route,Method::GET,&format!("{batch}/items?state=missing_identity"),token,None,None).await;
        assert_eq!(status,200);
        let item = format!("{batch}/items/{}",items["items"][0]["itemId"].as_str().unwrap());
        let mut changed = rec.clone();
        changed["title"] = json!("Second");
        let fix = json!({"expectedRevision":2,"record":changed});
        let (status,fixed) = call_json(&route,Method::PATCH,&item,token,Some(&op_key(4)),Some(&fix)).await;
        assert_eq!(status,200,"{fixed}");
        assert_eq!(fixed["revision"],3);
        let second = json!({"expectedRevision":3});
        assert_eq!(call_json(&route,Method::POST,&run,token,Some(&op_key(5)),Some(&second)).await.0,200);
        let resolve = json!({"expectedRevision":4,"resolution":"apply_update","expectedPageRevision":1});
        let (status,resolved) = call_json(&route,Method::POST,&format!("{item}/resolve"),token,Some(&op_key(6)),Some(&resolve)).await;
        assert_eq!(status,200,"{resolved}");
        assert_eq!(resolved["outcome"],"resolved");
        let cancel = json!({"expectedRevision":5});
        let (status,cancelled) = call_json(&route,Method::POST,&format!("{batch}/cancel"),token,Some(&op_key(7)),Some(&cancel)).await;
        assert_eq!(status,200,"{cancelled}");
        let (_,detail) = call_json(&route,Method::GET,&batch,token,None,None).await;
        assert_eq!(detail["rawBytesTotal"],0);
        assert_eq!(detail["status"],"cancelled");
        let (_,replay) = call_json(&route,Method::POST,&run,token,Some(&op_key(2)),Some(&first)).await;
        assert_eq!(replay,ran);
        check_imported_list_search(&route, token).await;

        let large = json!({"targetMode":"quick_notes","items":vec![json!({"title":"x".repeat(190000)});3]});
        assert_eq!(call_json(&route,Method::POST,path,token,Some(&op_key(8)),Some(&large)).await.0,201);
        assert_eq!(call_json(&route,Method::PATCH,&item,token,Some(&op_key(9)),Some(&large)).await.0,413);
        let huge = json!({"items":"x".repeat(2*1024*1024)});
        assert_eq!(call_json(&route,Method::POST,path,token,Some(&op_key(10)),Some(&huge)).await.0,413);
    }).catch_unwind().await;
    let errors = cleanup_notes(&owner, &alice, &bob, &[], &[], original_toggle).await;
    assert!(errors.is_empty(), "{errors:?}");
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

async fn check_imported_list_search(route: &NotesRoute<TestKeys>, token: Option<&str>) {
    let task = json!({"type":"taskItem","content":[
        {"type":"paragraph","content":[]},
        {"type":"text","text":"Cup\t"},
        {"type":"text","text":"4"}
    ]});
    let row = json!({"type":"listItem","content":[
        {"type":"text","text":"Tea\t2"},
        {"type":"paragraph","content":[{"type":"text","text":"Total"}]},
        {"type":"taskList","content":[task,task]}
    ]});
    let record = json!({
        "sourceAccountKey":"private","sourceItemId":"supplies","title":"Supplies",
        "content":{"type":"doc","content":[{"type":"bulletList","content":[row]}]}
    });
    let package = json!({"targetMode":"quick_notes","items":[record]});
    let path = "/api/notes/imports";
    let (status, created) = call_json(
        route,
        Method::POST,
        path,
        token,
        Some(&op_key(11)),
        Some(&package),
    )
    .await;
    assert_eq!(status, 201, "{created}");
    let run = format!("{path}/{}/run", created["batchId"].as_str().unwrap());
    let revision = json!({"expectedRevision":1});
    let (status, ran) = call_json(
        route,
        Method::POST,
        &run,
        token,
        Some(&op_key(12)),
        Some(&revision),
    )
    .await;
    assert_eq!(status, 200, "{ran}");
    assert_eq!(ran["status"], "completed");

    let query = "/api/notes/search?q=2%20Total";
    let (status, hits) = call_json(route, Method::GET, query, token, None, None).await;
    assert_eq!(status, 200, "{hits}");
    assert_eq!(hits["items"].as_array().map(Vec::len), Some(1));
    assert_eq!(hits["items"][0]["title"], "Supplies");
    assert_eq!(hits["items"][0]["snippet"], "Tea 2 Total Cup 4 Cup 4");
}
