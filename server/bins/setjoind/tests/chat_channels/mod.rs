//! Authenticated channel, conversation, federation and message workflows.
use crate::{
    chat_contract::{self, principal_pair, remove_principal, Reply, Subscriptions, Window, SERIAL},
    common::{self, BoxError},
};
use hyper::{Request, Response};
use serde_json::{json, Value};
use setjoin_conformance::{check, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};
use tokio_postgres::Client;

mod members;
mod messages;
mod observe;
mod replies;
mod requests;
mod rooms;
const PEER: &str = "chat2-peer.test";
const ROOM: &str = "00000000-0000-4000-8000-000000000001@chat2.test";

const REQUEST_ID: &str = "chat-channels";
fn token(user: i64) -> String {
    common::recovery_token_with(
        user,
        json!({"email":"chat-channels@test","admin":true,"perms":["chat.compliance_manage"],"jti":"chat2-test","fam":"chat2-test"}),
    )
}

crate::chat_contract::cases! {
    changes_empty => ("changes", "success"),
    changes_foreign => ("changes", "foreign"),
    changes_invalid_channel => ("changes", "invalid"),
    changes_negative_since => ("changes", "negative_since"),
    changes_duplicate_since => ("changes", "duplicate_since"),
    changes_zero_limit => ("changes", "zero_limit"),
    all_channel_routes_are_local => ("browse", "local"),
    send_success => ("send", "success"),
    send_repeat => ("send", "repeat"),
    poll_success => ("poll", "success"),
    poll_repeat => ("poll", "repeat"),
    schedule_success => ("schedule", "success"),
    schedule_repeat => ("schedule", "repeat"),
    send_commit_before => ("send", "commit-before"),
    send_commit_after => ("send", "commit-after"),
    send_url_native => ("send", "url_native"),
    send_url_cached => ("send", "url_cached"),
    send_url_claim => ("send", "url_claim"),
    send_url_malformed_path => ("send", "url_malformed"),
    send_url_raw_query => ("send", "url_raw_query"),
    send_url_repeat => ("send", "url_repeat"),
    send_url_budget_is_per_sender => ("send", "url_budget"),
    send_preserves_raw_payload => ("send", "raw_object"),
    space_success => ("space", "success"),
    space_repeat => ("space", "repeat"),
    federation_bind_success => ("federation_bind", "success"),
    federation_bind_repeat => ("federation_bind", "repeat"),
    federation_invite_success => ("federation_invite", "success"),
    federation_invite_repeat => ("federation_invite", "repeat"),
    federation_remove_success => ("federation_remove", "success"),
    federation_remove_repeat => ("federation_remove", "repeat"),
    dm_success => ("dm", "success"),
    dm_foreign => ("dm", "foreign"),
    dm_repeat => ("dm", "repeat"),
    create_success => ("create", "success"),
    create_foreign => ("create", "foreign"),
    create_repeat => ("create", "repeat"),
    join_success => ("join", "success"),
    join_repeat => ("join", "repeat"),
    typing_success => ("typing", "success"),
    typing_repeat => ("typing", "repeat"),
    mark_read_success => ("mark_read", "success"),
    mark_read_repeat => ("mark_read", "repeat"),
    notif_success => ("notif", "success"),
    notif_repeat => ("notif", "repeat"),
    add_member_success => ("add_member", "success"),
    add_member_repeat => ("add_member", "repeat"),
    update_success => ("update", "success"),
    update_repeat => ("update", "repeat"),
    remove_member_success => ("remove_member", "success"),
    remove_member_repeat => ("remove_member", "repeat"),
    typing_federation_native => ("typing", "federation_native"),
    join_as_new_public_member => ("join", "public_join"),
    browse_success => ("browse", "success"),
    browse_foreign => ("browse", "foreign"),
    browse_invalid => ("browse", "invalid"),
    browse_public => ("browse", "public"),
    conversations_success => ("conversations", "success"),
    conversations_foreign => ("conversations", "foreign"),
    conversations_invalid => ("conversations", "invalid"),
    roster_success => ("roster", "success"),
    roster_foreign => ("roster", "foreign"),
    roster_invalid => ("roster", "invalid"),
    mention_search_success => ("mention_search", "success"),
    mention_search_foreign => ("mention_search", "foreign"),
    mention_search_invalid => ("mention_search", "invalid"),
    pins_success => ("pins", "success"),
    pins_foreign => ("pins", "foreign"),
    pins_invalid => ("pins", "invalid"),
    readers_success => ("readers", "success"),
    readers_foreign => ("readers", "foreign"),
    readers_invalid => ("readers", "invalid"),
    messages_success => ("messages", "success"),
    messages_foreign => ("messages", "foreign"),
    messages_invalid => ("messages", "invalid"),
    since_success => ("since", "success"),
    since_foreign => ("since", "foreign"),
    since_invalid => ("since", "invalid"),
    roster_foreign_language => ("roster", "foreign_language"),
    create_invalid => ("create", "invalid"),
    create_invalid_name => ("create", "invalid_name"),
    join_foreign => ("join", "foreign"),
    join_invalid => ("join", "invalid"),
    typing_foreign => ("typing", "foreign"),
    typing_invalid => ("typing", "invalid"),
    mark_read_foreign => ("mark_read", "foreign"),
    mark_read_invalid => ("mark_read", "invalid"),
    notif_foreign => ("notif", "foreign"),
    notif_invalid => ("notif", "invalid"),
    add_member_foreign => ("add_member", "foreign"),
    add_member_invalid => ("add_member", "invalid"),
    update_foreign => ("update", "foreign"),
    update_invalid => ("update", "invalid"),
    remove_member_foreign => ("remove_member", "foreign"),
    remove_member_invalid => ("remove_member", "invalid"),
    dm_invalid => ("dm", "invalid"),
    space_foreign => ("space", "foreign"),
    space_invalid => ("space", "invalid"),
    preview_success => ("preview", "success"),
    preview_foreign => ("preview", "foreign"),
    preview_invalid => ("preview", "invalid"),
    send_foreign => ("send", "foreign"),
    send_invalid => ("send", "invalid"),
    poll_foreign => ("poll", "foreign"),
    poll_invalid => ("poll", "invalid"),
    schedule_foreign => ("schedule", "foreign"),
    schedule_invalid => ("schedule", "invalid"),
    federated_dm_success => ("federated_dm", "success"),
    federated_dm_foreign => ("federated_dm", "foreign"),
    federated_dm_invalid => ("federated_dm", "invalid"),
    federated_dm_repeat => ("federated_dm", "repeat"),
    federation_bind_foreign => ("federation_bind", "foreign"),
    federation_bind_invalid => ("federation_bind", "invalid"),
    federation_roster_success => ("federation_roster", "success"),
    federation_roster_foreign => ("federation_roster", "foreign"),
    federation_roster_invalid => ("federation_roster", "invalid"),
    federation_invite_foreign => ("federation_invite", "foreign"),
    federation_invite_invalid => ("federation_invite", "invalid"),
    federation_remove_foreign => ("federation_remove", "foreign"),
    federation_remove_invalid => ("federation_remove", "invalid"),
    send_bad_json => ("send", "bad_json"),
    send_body_cap => ("send", "body_cap"),
    create_bad_json => ("create", "bad_json"),
    dm_bad_json => ("dm", "bad_json"),
    preview_bad_json => ("preview", "bad_json"),
    notif_bad_json => ("notif", "bad_json"),
    mark_read_bad_json => ("mark_read", "bad_json"),
    add_member_bad_json => ("add_member", "bad_json"),
    update_bad_json => ("update", "bad_json"),
    poll_bad_json => ("poll", "bad_json"),
    schedule_bad_json => ("schedule", "bad_json"),
    federated_dm_bad_json => ("federated_dm", "bad_json"),
    federation_invite_bad_json => ("federation_invite", "bad_json"),
    federation_remove_bad_json => ("federation_remove", "bad_json"),
    federated_dm_disabled => ("federated_dm", "disabled"),
    federation_bind_disabled => ("federation_bind", "disabled"),
    federation_roster_disabled => ("federation_roster", "disabled"),
    federation_invite_disabled => ("federation_invite", "disabled"),
    federation_remove_disabled => ("federation_remove", "disabled"),
    federation_bind_no_domain => ("federation_bind", "no_domain"),
    browse_chat_disabled => ("browse", "chat_disabled"),
    space_drive_disabled => ("space", "drive_disabled"),
    send_drive_disabled => ("send", "drive_disabled"),
    preview_empty_email => ("preview", "empty_email"),
    preview_preview_unknown => ("preview", "preview_unknown"),
    federated_dm_empty_remote => ("federated_dm", "empty_remote"),
    dm_empty_dm => ("dm", "empty_dm"),
    remove_member_invalid_user => ("remove_member", "invalid_user"),
    messages_bad_before => ("messages", "bad_before"),
    messages_bad_limit => ("messages", "bad_limit"),
    messages_bad_around => ("messages", "bad_around"),
    since_bad_seq => ("since", "bad_seq"),
    send_invalid_attachments => ("send", "invalid_attachments"),
    send_invalid_msg_type => ("send", "invalid_msg_type"),
    poll_invalid_closes => ("poll", "invalid_closes"),
    schedule_invalid_fire => ("schedule", "invalid_fire"),
    send_empty_body => ("send", "empty_body"),
    poll_bad_options => ("poll", "bad_options"),
    schedule_missing_fire => ("schedule", "missing_fire"),
    send_attachment_shape => ("send", "attachment_shape"),
    send_url_foreign => ("send", "foreign_url"),
    send_url_invalid_type => ("send", "url_invalid_type"),
    conversations_query_fault => ("conversations", "query_fault"),
    send_raw_payload => ("send", "raw_payload"),
    send_raw_attachment => ("send", "raw_attachment"),
    send_rejects_ambiguous_keys => ("send", "ambiguous"),
    preview_trailing => ("preview", "trailing"),
    send_rejects_folded_body => ("send", "folded"),
    send_rejects_escaped_duplicate => ("send", "duplicate"),
    send_rejects_duplicate_payload => ("send", "duplicate_payload"),
    send_rejects_null_mention => ("send", "null_mention"),
    update_rejects_ambiguous_patch => ("update", "ambiguous_patch"),
    create_rejects_unknown_field => ("create", "unknown"),
    poll_rejects_null_option => ("poll", "null_option"),
}

fn gateway(app_dsn: &str, case: &str, blobs: Option<SocketAddr>) -> Result<Gateway, BoxError> {
    let exec = common::patient_exec(app_dsn, 1)?.with_audit_keys("22".repeat(32), String::new());
    let tx_factory = common::tx_factory(&exec, None);
    let unfurl = if let Some(endpoint) = blobs {
        let store = setjoin_worker_adapters::blob_store::S3Store::new(
            &format!("http://{endpoint}"),
            "mailblobs",
            "test-access",
            "test-secret",
        )?;
        Some(Arc::new(
            setjoin_http_adapters::chat_unfurl::Unfurl::production(
                tx_factory.clone(),
                Arc::new(store),
            ),
        ))
    } else {
        None
    };
    let adapter = setjoin_http_adapters::chat_channels::ChannelRoute {
        unfurl,
        federation_typing: None,
        federation_local_domain: if case == "no_domain" {
            String::new()
        } else {
            "chat2.test".into()
        },
        exec,
        keys: Arc::new(common::recovery_keys()),
        issuer: "mailserver".into(),
        tx_factory,
    };
    Ok(Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        RouteTable::default().with(adapter),
    )?)
}

async fn run(route: &str, case: &str) -> Result<(), BoxError> {
    let (method, canonical) = requests::route_info(route)?;
    common::assert_native_route(12, method, canonical);
    let writing = method != "GET";
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("chat2").ok_or("database required")?;
    let owner = db.connect().await?;
    let (account, foreign) = principal_pair(&owner, "chat2-actor", "chat2-foreign").await?;
    let channel: i64 = owner
        .query_one(
            "INSERT INTO chat_channels(kind,name,created_by,visibility)
             VALUES ('channel','chat2-fixture',$1,'private')
             RETURNING id",
            &[&account.user],
        )
        .await?
        .get(0);
    owner
        .execute(
            "INSERT INTO chat_channel_members(channel_id,user_id,role) VALUES ($1,$2,'owner')",
            &[&channel, &account.user],
        )
        .await?;
    let unfurl_previous = if matches!(
        case,
        "url_cached"
            | "url_claim"
            | "foreign_url"
            | "url_invalid_type"
            | "url_malformed"
            | "url_raw_query"
            | "url_repeat"
            | "url_budget"
    ) || case.starts_with("commit-")
    {
        use sha2::{Digest, Sha256};
        let link = match case {
            "url_claim" => "https://chat4-unfurl.invalid/article",
            "url_malformed" => "https://chat4-unfurl.invalid/%zz",
            "url_raw_query" => "https://chat4-unfurl.invalid/article?q=%zz",
            _ => "https://example.test/path",
        };
        let hash = format!("{:x}", Sha256::digest(link.as_bytes()));
        if matches!(
            case,
            "url_cached" | "foreign_url" | "url_invalid_type" | "url_repeat" | "url_budget"
        ) || case.starts_with("commit-")
        {
            owner
                .execute(
                    "INSERT INTO chat_link_previews(url_hash,url,title,description,status)
                     VALUES($1,'https://example.test/path','Cached URL title','Cached URL description',
                     'ok')",
                    &[&hash],
                )
                .await?;
        }
        Some(hash)
    } else {
        None
    };
    if case == "url_budget" {
        owner
            .execute(
                "INSERT INTO chat_channel_members(channel_id,user_id,role) VALUES($1,$2,'member')",
                &[&channel, &foreign.user],
            )
            .await?;
    }
    let prior: Option<bool> = owner
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key='feature.chat'",
            &[],
        )
        .await?
        .map(|r| r.get(0));
    owner
        .execute(
            "INSERT INTO feature_toggles(key,enabled)
             VALUES('feature.chat',true)
             ON CONFLICT(key) DO UPDATE
             SET enabled=true",
            &[],
        )
        .await?;
    if case == "chat_disabled" {
        owner
            .execute(
                "UPDATE feature_toggles SET enabled=false WHERE key='feature.chat'",
                &[],
            )
            .await?;
    }
    let drive_prior = if case == "drive_disabled" {
        let old = owner
            .query_one(
                "SELECT enabled FROM feature_toggles WHERE key='feature.drive'",
                &[],
            )
            .await?
            .get::<_, bool>(0);
        owner
            .execute(
                "UPDATE feature_toggles SET enabled=false WHERE key='feature.drive'",
                &[],
            )
            .await?;
        Some(old)
    } else {
        None
    };
    if case == "public" {
        owner
            .execute(
                "UPDATE chat_channels SET visibility='public' WHERE id=$1 AND created_by=$2",
                &[&channel, &account.user],
            )
            .await?;
    }
    let compliance_prior = if writing {
        let old = chat_contract::ComplianceSettings::open(&owner).await?;
        chat_contract::ComplianceSettings::set(&owner, true).await?;
        Some(old)
    } else {
        None
    };
    if route == "join" && !case.starts_with("foreign") {
        owner
            .execute(
                "UPDATE chat_channels SET visibility='public' WHERE id=$1 AND created_by=$2",
                &[&channel, &account.user],
            )
            .await?;
    }
    if route == "remove_member" {
        owner
            .execute(
                "INSERT INTO chat_channel_members(channel_id,user_id,role) VALUES($1,$2,'member')",
                &[&channel, &foreign.user],
            )
            .await?;
    }
    let federation_prior = if route == "federated_dm"
        || route.starts_with("federation_")
        || case == "local"
        || (route == "typing" && case == "federation_native")
    {
        let old = owner
            .query_one(
                "SELECT enabled FROM feature_toggles WHERE key='feature.federation'",
                &[],
            )
            .await?
            .get::<_, bool>(0);
        owner
            .execute(
                "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.federation'",
                &[&(!matches!(case, "disabled" | "local"))],
            )
            .await?;
        owner
            .execute(
                "INSERT INTO federation_allowlist(peer_domain,peer_anchor,scope,enabled)
                 VALUES('chat2-peer.test','fixture anchor','room',true)",
                &[],
            )
            .await?;
        Some(old)
    } else {
        None
    };
    if matches!(
        route,
        "federation_roster" | "federation_invite" | "federation_remove"
    ) {
        owner
            .execute(
                "INSERT INTO federation_rooms(room_id,hub_domain,channel_id)
                 VALUES('00000000-0000-4000-8000-000000000001@chat2.test','chat2.test',$1)",
                &[&channel],
            )
            .await?;
        owner
            .execute(
                "UPDATE chat_channels
                 SET federated_room_id='00000000-0000-4000-8000-000000000001@chat2.test'
                 WHERE id=$1 AND created_by=$2",
                &[&channel, &account.user],
            )
            .await?;
        if matches!(route, "federation_roster" | "federation_remove") {
            owner
                .execute(
                    "INSERT INTO federation_room_members(room_id,member_domain)
                     VALUES('00000000-0000-4000-8000-000000000001@chat2.test','chat2-peer.test')",
                    &[],
                )
                .await?;
        }
    }
    let mut app_dsn = db.app_dsn().to_owned();
    let mut cut_task = if case.starts_with("commit-") {
        let (dsn, task) = common::commit::commit_cut_proxy(
            &app_dsn,
            if case.ends_with("after") {
                common::commit::CommitCut::AfterCommit
            } else {
                common::commit::CommitCut::BeforeCommit
            },
        )
        .await;
        app_dsn = dsn;
        Some(task)
    } else {
        None
    };
    let schema = if case == "query_fault" {
        let schema = format!("chat2_query_{}", account.user);
        owner
            .batch_execute(&format!(
                "CREATE SCHEMA {schema};
                 GRANT USAGE ON SCHEMA {schema} TO PUBLIC;
                 CREATE FUNCTION {schema}.chat_conversation_list(bigint) RETURNS jsonb
                 LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'chat2 query fault';
                 END $$;"
            ))
            .await?;
        app_dsn = format!(
            "{app_dsn}{}options=-csearch_path%3D{schema}%2Cpublic",
            if app_dsn.contains('?') { "&" } else { "?" }
        );
        Some(schema)
    } else {
        None
    };
    // Release the owned test data even if a transport assertion panics.
    use futures_util::FutureExt;
    let result = std::panic::AssertUnwindSafe(async {
        let path = requests::path(
            canonical,
            case,
            writing,
            channel,
            account.user,
            foreign.user,
        );
        let body = requests::body(route, case, writing, account.user, foreign.user);
        let hits = Arc::new(AtomicUsize::new(0));
        let remote = hits.clone();
        let endpoint = common::fake_upstream(move |_| {
            remote.fetch_add(1, Ordering::SeqCst);
            async { Response::new(common::full("unused")) }
        })
        .await;
        let host = gateway(&app_dsn, case, unfurl_previous.as_ref().map(|_| endpoint))?;
        let host = if case == "local" {
            let bad = gateway(&app_dsn, case, None)?;
            if bad
                .with_rust_auth_upstream(format!("http://{endpoint}/chat/channels").parse()?)
                .is_ok()
            {
                return Err("non-origin auth endpoint accepted".into());
            }
            host.with_rust_auth_upstream(format!("http://{endpoint}").parse()?)?
        } else {
            host
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let mut server = tokio::task::JoinSet::new();
        server.spawn(host.serve(listener));
        let fixture = Fixture {
            db: &db,
            owner: &owner,
            address,
            route,
            method,
            path: &path,
            channel,
            user: account.user,
            other: foreign.user,
            mailboxes: [account.mailbox, foreign.mailbox],
            hash: unfurl_previous.as_deref(),
        };
        let outcome = fixture.exercise(case, &body).await;
        server.shutdown().await;
        outcome?;
        if let Some(task) = cut_task.take() {
            let actual = tokio::time::timeout(std::time::Duration::from_secs(10), task).await???;
            let expected = if case == "commit-after" {
                common::commit::CommitCut::AfterCommit
            } else {
                common::commit::CommitCut::BeforeCommit
            };
            if actual != expected {
                return Err("wrong COMMIT cut point".into());
            }
            chat_contract::on_host(
                gateway(db.app_dsn(), "success", None)?,
                |address| async move {
                    let conversations = Fixture {
                        address,
                        route: "conversations",
                        method: "GET",
                        path: "/api/chat/conversations",
                        ..fixture
                    };
                    let view = if case == "commit-after" {
                        "committed"
                    } else {
                        "success"
                    };
                    conversations.call(view, "", conversations.user).await?;
                    let path = format!("/api/chat/channels/{channel}/typing");
                    let next = Fixture {
                        address,
                        route: "typing",
                        method: "POST",
                        path: &path,
                        ..fixture
                    };
                    next.call("success", "{}", next.user).await
                },
            )
            .await?;
        }
        if hits.load(Ordering::SeqCst) != 0 {
            return Err("unexpected remote request".into());
        }
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;
    if let Some(hash) = unfurl_previous {
        owner
            .execute("DELETE FROM chat_link_previews WHERE url_hash=$1", &[&hash])
            .await?;
    }
    if let Some(task) = cut_task {
        task.abort();
        let _ = task.await;
    }
    if let Some(schema) = schema {
        owner
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await?;
    }
    if route == "schedule" {
        owner
            .execute(
                "DELETE FROM scheduled_actions
                 WHERE action_kind='chat_send'
                 AND payload->>'userId' IN($1::bigint::text,$2::bigint::text)",
                &[&account.user, &foreign.user],
            )
            .await?;
    }
    if writing {
        owner
            .execute(
                "DELETE FROM scope_revocations
                 WHERE scope_kind='channel'
                 AND scope_id=$1 AND user_id IN($2,$3)",
                &[&channel, &account.user, &foreign.user],
            )
            .await?;
        owner
            .batch_execute(&format!(
                "BEGIN;
                 SET LOCAL session_replication_role=replica;
                 DELETE FROM drive_audit_log
                 WHERE space_id IN(SELECT id
                 FROM drive_spaces WHERE chat_channel_id IN(SELECT id
                 FROM chat_channels WHERE created_by IN({},{})));
                 DELETE FROM admin_audit_log
                 WHERE user_id IN({},{});
                 DELETE FROM chat_audit_log
                 WHERE channel_id IN(SELECT id
                 FROM chat_channels WHERE created_by IN({},{}));
                 COMMIT;",
                account.user, foreign.user, account.user, foreign.user, account.user, foreign.user
            ))
            .await?;
    }
    owner
        .execute(
            "DELETE FROM drive_spaces
             WHERE chat_channel_id IN(SELECT id
             FROM chat_channels WHERE created_by IN($1,$2))",
            &[&account.user, &foreign.user],
        )
        .await?;
    if federation_prior.is_some() {
        owner
            .execute(
                "DELETE FROM federation_room_members
                 WHERE room_id IN(SELECT federated_room_id
                 FROM chat_channels WHERE created_by IN($1,$2))",
                &[&account.user, &foreign.user],
            )
            .await?;
        owner
            .execute(
                "DELETE FROM federation_rooms
                 WHERE channel_id IN(SELECT id
                 FROM chat_channels WHERE created_by IN($1,$2))",
                &[&account.user, &foreign.user],
            )
            .await?;
    }
    owner
        .execute(
            "DELETE FROM chat_channels WHERE created_by IN($1,$2)",
            &[&account.user, &foreign.user],
        )
        .await?;
    if let Some(old) = federation_prior {
        owner
            .execute(
                "DELETE FROM federation_outbox WHERE peer_domain='chat2-peer.test'",
                &[],
            )
            .await?;
        owner
            .execute(
                "DELETE FROM federation_peers WHERE peer_domain='chat2-peer.test'",
                &[],
            )
            .await?;
        owner
            .execute(
                "DELETE FROM federation_allowlist WHERE peer_domain='chat2-peer.test'",
                &[],
            )
            .await?;
        owner
            .execute(
                "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.federation'",
                &[&old],
            )
            .await?;
    }
    if let Some(old) = drive_prior {
        owner
            .execute(
                "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.drive'",
                &[&old],
            )
            .await?;
    }
    if let Some(old) = compliance_prior {
        old.restore(&owner).await?;
    }
    if let Some(prior) = prior {
        owner
            .execute(
                "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.chat'",
                &[&prior],
            )
            .await?;
    } else {
        owner
            .execute("DELETE FROM feature_toggles WHERE key='feature.chat'", &[])
            .await?;
    }
    remove_principal(&owner, &account).await?;
    remove_principal(&owner, &foreign).await?;
    match result {
        Ok(outcome) => outcome,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

struct Fixture<'a> {
    db: &'a Db,
    owner: &'a Client,
    address: SocketAddr,
    route: &'a str,
    method: &'a str,
    path: &'a str,
    channel: i64,
    user: i64,
    other: i64,
    mailboxes: [i64; 2],
    hash: Option<&'a str>,
}

impl Fixture<'_> {
    async fn exercise(&self, case: &str, body: &str) -> Result<(), BoxError> {
        let who = if case.starts_with("foreign") || case == "public_join" {
            self.other
        } else {
            self.user
        };
        // A request with client-supplied identity fields must not execute
        // the command. Also exercise its documented webmail input.
        let body = if self.route != "typing"
            && !matches!(case, "disabled" | "invalid")
            && body.contains(r#","actorId":0"#)
        {
            self.call("extra_identity", body, who).await?;
            body.replace(r#","actorId":0"#, "")
                .replace(r#","mailboxId":0"#, "")
        } else {
            body.to_owned()
        };
        if matches!(case, "repeat" | "url_repeat") {
            self.call(
                if case == "repeat" {
                    "success"
                } else {
                    "url_cached"
                },
                &body,
                who,
            )
            .await?;
        }
        if case == "local" {
            self.local_routes().await?;
        } else if case == "url_budget" {
            self.budget(&body).await?;
        } else {
            self.call(case, &body, who).await?;
        }
        chat_contract::metrics(self.address).await
    }

    async fn local_routes(&self) -> Result<(), BoxError> {
        let routes = common::chat_routes(true);
        if routes.len() != requests::CHANNEL_ROUTES.len() {
            return Err("missing channel route".into());
        }
        for route in routes {
            let (name, method, canonical) = requests::CHANNEL_ROUTES
                .iter()
                .copied()
                .find(|(_, method, canonical)| *method == route.method && *canonical == route.path)
                .ok_or("unexpected channel route")?;
            let path = format!(
                "/api{}?rollback=on&x=%2F",
                canonical.replace("{id}", "991").replace("{userId}", "992")
            );
            let test = Fixture {
                route: name,
                method,
                path: &path,
                ..*self
            };
            let case = match name {
                "browse" | "conversations" => "success",
                "federated_dm" | "federation_bind" | "federation_roster" | "federation_remove"
                | "federation_invite" => "disabled",
                "create" | "dm" | "mark_read" | "notif" | "add_member" | "update" | "preview"
                | "send" | "poll" | "schedule" => "extra_identity",
                _ => "foreign",
            };
            test.call(case, r#"{"opaque":"unchanged","actorId":0}"#, self.user)
                .await
                .map_err(|e| format!("local {method} {canonical}: {e}"))?;
        }
        Ok(())
    }

    async fn call(&self, case: &str, body: &str, actor: i64) -> Result<(), BoxError> {
        self.call_observed(case, body, actor, None).await.map(drop)
    }

    async fn call_observed(
        &self,
        case: &str,
        body: &str,
        actor: i64,
        subscriptions: Option<Subscriptions>,
    ) -> Result<Option<Subscriptions>, BoxError> {
        let mut before = self.snapshot().await?;
        let channels = self.channels();
        let window = match subscriptions {
            Some(set) => Window::reuse(self.owner, set, &channels).await?,
            None => Window::open(self.db, self.owner, &channels).await?,
        };
        let request = Request::builder()
            .method(self.method)
            .uri(self.path)
            .header("host", "mail.test")
            .header("origin", "http://mail.test")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", token(actor)))
            .header("x-request-id", REQUEST_ID)
            .header("x-chat2-trace", "preserved")
            .header(
                "accept-language",
                if case == "foreign_language" {
                    "zh-CN, en;q=0.8"
                } else {
                    "en"
                },
            )
            .body(common::full(body.to_owned()))?;
        let reply = Reply::receive(common::send(self.address, request).await).await;
        let read = self.read_or_refused(case, &reply, &before)?;
        self.before_observation(case, &before).await?;
        let after = self.snapshot().await?;
        let mut effects = observe::Effects::default();
        if !read || case == "commit-after" {
            let mut call = Call {
                fixture: self,
                case,
                actor,
                reply: &reply,
                window: &window,
                before: &mut before,
                after: &after,
                effects: &mut effects,
            };
            match self.route {
                "space" => call.space()?,
                "schedule" => call.schedule()?,
                "send" | "poll" => call.send().await?,
                "federation_bind" | "federation_invite" | "federation_remove" => {
                    call.federation()?
                }
                _ => call.members()?,
            }
        }
        effects.verify(self, window, &mut before, &after).await
    }

    fn channels(&self) -> Vec<String> {
        vec![
            format!("chat:{}", self.user),
            format!("chat:{}", self.other),
            "sync".into(),
            format!("tag:{}", self.mailboxes[0]),
            format!("tag:{}", self.mailboxes[1]),
            "chat_ephemeral".into(),
            "drive".into(),
            "scope_revoked".into(),
            "work".into(),
            "config_changed".into(),
            format!("federation_outbox:{PEER}"),
        ]
    }
}

struct Call<'a> {
    fixture: &'a Fixture<'a>,
    case: &'a str,
    actor: i64,
    reply: &'a Reply,
    window: &'a Window,
    before: &'a mut Value,
    after: &'a Value,
    effects: &'a mut observe::Effects,
}
