use super::*;
use crate::jmap_mail;

async fn create(e: &Env, websocket: bool, folders: Value) -> Value {
    let account = e.a.mailbox.to_string();
    let before = mailbox_state(e, e.a.mailbox).await;
    let next = before.parse::<i64>().unwrap() + 1;
    let mut events = e.db.listen(&format!("tag:{account}")).await.unwrap();
    let calls = json!([["Mailbox/set", {"accountId":account,"ifInState":before,
        "create":folders}, "create"]]);
    let replies = method_responses(e, websocket, calls).await;
    let notifications = events.drain(&e.owner).await.unwrap();
    assert_eq!(replies[0][0], "Mailbox/set", "{replies:?}");
    let reply = &replies[0][1];
    assert_eq!(reply["oldState"], before);
    assert_eq!(reply["newState"], next.to_string());
    assert_eq!(reply["notCreated"], json!({}));
    for key in folders.as_object().unwrap().keys() {
        assert!(reply["created"][key]["id"].is_string(), "{reply}");
    }
    assert_eq!(notifications.len(), 1);
    assert_eq!(
        serde_json::from_str::<Value>(&notifications[0]).unwrap(),
        json!({"event":"mailbox_created","state":next})
    );
    reply["created"].clone()
}

wave1_case!(root_query_changes_at_zero, |e| {
    let account = e.a.mailbox.to_string();
    assert_eq!(mailbox_state(&e, e.a.mailbox).await, "0");
    let filter = json!({"name":"Tree","parentId":null});
    let calls = json!([
        ["Mailbox/query", {"accountId":account,"filter":filter}, "roots"],
        ["Mailbox/queryChanges", {"accountId":account,"filter":filter}, "missing"],
        ["Mailbox/queryChanges", {"accountId":account,"filter":filter,"sinceQueryState":null}, "null"],
        ["Mailbox/queryChanges", {"accountId":account,"filter":filter,"sinceQueryState":""}, "empty"],
        ["Mailbox/queryChanges", {"accountId":account,"filter":filter,"sinceQueryState":"0"}, "legacy"],
        ["Mailbox/queryChanges", {"accountId":account,"filter":filter,"sinceQueryState":0}, "number"],
        ["Mailbox/queryChanges", {"accountId":account,"filter":filter,
            "sinceQueryState":"root1-0"}, "current"],
        ["Mailbox/queryChanges", {"accountId":account,"sinceQueryState":"root1-0"}, "unfiltered"]
    ]);
    let scope = jmap_mail::scope(&e.a, &e.b);
    let channels = jmap_mail::channels(&e.a, &e.b);
    for websocket in [false, true] {
        let watch = scope.watch(&e.db, &e.owner, &channels).await.unwrap();
        let replies = method_responses(&e, websocket, calls.clone()).await;
        watch
            .finish(&scope, &e.owner)
            .await
            .unwrap()
            .verify()
            .unwrap();
        assert_eq!(replies[0][0], "Mailbox/query");
        assert_eq!(replies[0][1]["ids"], json!([]));
        assert_eq!(replies[0][1]["state"], "root1-0");
        for reply in replies[1..5].iter().chain(&replies[7..]) {
            assert_eq!(reply[0], "error");
            assert_eq!(
                reply[1]["type"],
                "urn:ietf:params:jmap:error:cannotCalculateChanges"
            );
        }
        assert_eq!(replies[5][0], "error");
        assert_eq!(
            replies[5][1]["type"],
            "urn:ietf:params:jmap:error:invalidArguments"
        );
        assert_eq!(
            replies[6],
            json!(["Mailbox/queryChanges", {"accountId":account,"oldQueryState":"root1-0",
                "newQueryState":"root1-0","removed":[],"added":[]}, "current"])
        );
    }
});

wave1_case!(nested_rename_and_move_round_trip, |e| {
    let account = e.a.mailbox.to_string();
    let source = e.a.label.to_string();
    let parents = create(
        &e,
        false,
        json!({
            "branch":{"name":"Tree Pending","parentId":source,"sortOrder":30},
            "target":{"name":"Tree Projects","sortOrder":20}
        }),
    )
    .await;
    let branch = parents["branch"]["id"].as_str().unwrap();
    let target = parents["target"]["id"].as_str().unwrap();
    let children = create(
        &e,
        true,
        json!({
            "leaf":{"name":"Tree Receipts","parentId":branch,"sortOrder":12},
            "first":{"name":"Tree First","parentId":target,"sortOrder":3},
            "peer":{"name":"Tree Later","parentId":target,"sortOrder":40}
        }),
    )
    .await;
    let leaf = &children["leaf"]["id"];
    let first = &children["first"]["id"];
    let peer = children["peer"]["id"].as_str().unwrap();
    let scope = jmap_mail::scope(&e.a, &e.b);
    let channels = jmap_mail::channels(&e.a, &e.b);
    let state = mailbox_state(&e, e.a.mailbox).await;
    let edit = json!(["Mailbox/set", {"accountId":account,"ifInState":state,"update":{
        (peer):{"name":"Tree Zulu","sortOrder":8},
        (branch):{"name":"Tree Alpha","parentId":target,"sortOrder":8}
    }}, "edit"]);
    let get = json!(["Mailbox/get", {"accountId":account,"ids":[target,leaf,peer,branch,first],
        "properties":["name","parentId","sortOrder"]}, "tree"]);
    let query = |parent: &str| {
        json!(["Mailbox/query", {"accountId":account,"filter":{"parentId":parent},
            "sort":[{"property":"sortOrder"},{"property":"name"}]}, parent])
    };
    let mut page = query(target);
    page[1]["position"] = json!(1);
    page[1]["limit"] = json!(1);
    page[2] = json!("middle");
    let roots = json!({"name":"Tree","parentId":null});
    let since = |id| json!({"resultOf":id,"name":"Mailbox/query","path":"/state"});
    let calls = json!([
        edit, get, query(&source), query(target), query(branch), page,
        ["Mailbox/query", {"accountId":account,"filter":roots}, "roots"],
        ["Mailbox/query", {"accountId":account,"filter":{"name":"Tree"}}, "all"],
        ["Mailbox/queryChanges", {"accountId":account,"filter":roots,
            "#sinceQueryState":since("roots")}, "current"],
        ["Mailbox/queryChanges", {"accountId":account,"filter":roots,
            "#sinceQueryState":since("all")}, "legacy"],
        ["Mailbox/queryChanges", {"accountId":account,"filter":roots,
            "sinceQueryState":format!("root1-{state}")}, "previous"]
    ]);
    let watch = scope.watch(&e.db, &e.owner, &channels).await.unwrap();
    let replies = method_responses(&e, false, calls.clone()).await;
    let mut effects = watch.finish(&scope, &e.owner).await.unwrap();
    let branch_id = branch.parse::<i64>().unwrap();
    let peer_id = peer.parse::<i64>().unwrap();
    let target_id = target.parse::<i64>().unwrap();
    for (id, name, old_parent) in [
        (branch_id, "Tree Alpha", e.a.label),
        (peer_id, "Tree Zulu", target_id),
    ] {
        let key = json!({"mailbox_id":e.a.mailbox,"id":id});
        let original = effects.original("tags", key.clone()).unwrap();
        assert_eq!(original["parent_id"], old_parent);
        let row = effects.committed("tags", key.clone()).unwrap();
        let stamp = effects.stamp(&row["updated_at"]).unwrap();
        effects
            .patch(
                "tags",
                key,
                json!({"name":name,"parent_id":target_id,"sort_order":8,"updated_at":stamp}),
            )
            .unwrap();
    }
    let next = effects
        .bump(
            "mailboxes",
            json!({"id":e.a.mailbox}),
            "jmap_mailbox_state",
            1,
        )
        .unwrap();
    effects.notify(
        &channels[0],
        json!({"event":"mailbox_updated","state":next}),
    );
    effects.verify().unwrap();

    let mut ids = [branch_id, peer_id];
    ids.sort_unstable();
    assert_eq!(
        replies[0],
        json!(["Mailbox/set", {"accountId":account,"oldState":state,"newState":next.to_string(),
            "updated":ids,"notUpdated":{}}, "edit"])
    );
    assert_eq!(
        replies[1],
        json!(["Mailbox/get", {"accountId":account,"state":next.to_string(),"notFound":null,
            "list":[
                {"id":first,"name":"Tree First","parentId":target,"sortOrder":3},
                {"id":branch,"name":"Tree Alpha","parentId":target,"sortOrder":8},
                {"id":peer,"name":"Tree Zulu","parentId":target,"sortOrder":8},
                {"id":leaf,"name":"Tree Receipts","parentId":branch,"sortOrder":12},
                {"id":target,"name":"Tree Projects","parentId":null,"sortOrder":20}
            ]}, "tree"])
    );
    let counter = next.to_string();
    let root_state = format!("root1-{next}");
    let check_page = |index: usize, token: &str, position, total, ids: Value| {
        assert_eq!(replies[index][0], "Mailbox/query");
        assert_eq!(
            replies[index][1],
            json!({"accountId":account,"state":token,"canCalculateChanges":true,
                "position":position,"total":total,"ids":ids})
        );
    };
    check_page(2, &counter, 0, 0, json!([]));
    check_page(3, &counter, 0, 3, json!([first, branch, peer]));
    check_page(4, &counter, 0, 1, json!([leaf]));
    check_page(5, &counter, 1, 3, json!([branch]));
    check_page(6, &root_state, 0, 1, json!([target]));
    let all = json!([first, branch, peer, leaf, target]);
    check_page(7, &counter, 0, 5, all);
    assert_eq!(
        replies[8],
        json!(["Mailbox/queryChanges", {"accountId":account,"oldQueryState":root_state,
            "newQueryState":root_state,"removed":[],"added":[]}, "current"])
    );
    // Omitting parentId yields the token an old server returned for roots.
    // Both the old format and a prior versioned token require a refresh.
    let resync = wire::problem(
        "cannotCalculateChanges",
        400,
        "client must resync (sinceState too old)",
    );
    assert_eq!(replies[9], json!(["error", resync, "legacy"]));
    assert_eq!(replies[10], json!(["error", resync, "previous"]));

    // A second connection retries the same conditional edit. Its following
    // reads must still see the committed tree, with no second state change.
    let watch = scope.watch(&e.db, &e.owner, &channels).await.unwrap();
    let retry = method_responses(&e, true, calls).await;
    watch
        .finish(&scope, &e.owner)
        .await
        .unwrap()
        .verify()
        .unwrap();
    let stale = wire::problem(
        "stateMismatch",
        400,
        "ifInState does not match current state",
    );
    assert_eq!(retry[0], json!(["error", stale, "edit"]));
    assert_eq!(retry[1..], replies[1..]);
});
