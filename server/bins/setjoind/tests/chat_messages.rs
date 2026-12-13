//! Member messages, polls and preview objects through the integrated host.
use crate::{
    chat_contract::{
        self, append, chat_problem, principal_pair, remove_principal, Reply, Window, SERIAL,
    },
    common::{self, BoxError},
    image_s3,
};
use hyper::{Request, Response};
use serde_json::{json, Value};
use setjoin_conformance::{check, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use tokio_postgres::Client;

mod request;
mod routes;
mod setup;
mod storage;

const REQUEST_ID: &str = "chat-messages";
fn token(user: i64) -> String {
    common::recovery_token_with(
        user,
        json!({"email":"chat-messages@test","admin":true,"perms":["chat.compliance_manage"],"jti":"chat3-test","fam":"chat3-test"}),
    )
}

crate::chat_contract::cases! {
    saves_success => ("saves", "success"),
    native_saves_contract => ("saves", "contract"),
    native_save_toggle_contract => ("save", "contract"),
    native_thread_contract => ("thread", "contract"),
    native_my_threads_contract => ("my-threads", "contract"),
    native_search_contract => ("search", "contract"),
    native_han_search_contract => ("search", "han-contract"),
    saves_foreign => ("saves", "foreign"),
    saves_invalid => ("saves", "invalid"),
    thread_success => ("thread", "success"),
    thread_foreign => ("thread", "foreign"),
    thread_invalid => ("thread", "invalid"),
    my_threads_success => ("my-threads", "success"),
    my_threads_foreign => ("my-threads", "foreign"),
    my_threads_invalid => ("my-threads", "invalid"),
    search_success => ("search", "success"),
    search_foreign => ("search", "foreign"),
    search_invalid => ("search", "invalid"),
    search_han => ("search", "han"),
    native_edit_contract => ("edit", "contract"),
    edit_success => ("edit", "success"),
    edit_foreign => ("edit", "foreign"),
    edit_invalid => ("edit", "invalid"),
    edit_repeat => ("edit", "repeat"),
    save_success => ("save", "success"),
    save_foreign => ("save", "foreign"),
    save_invalid => ("save", "invalid"),
    save_repeat => ("save", "repeat"),
    delete_success => ("delete", "success"),
    delete_foreign => ("delete", "foreign"),
    delete_invalid => ("delete", "invalid"),
    delete_repeat => ("delete", "repeat"),
    reaction_success => ("reaction", "success"),
    reaction_foreign => ("reaction", "foreign"),
    reaction_invalid => ("reaction", "invalid"),
    reaction_repeat => ("reaction", "repeat"),
    pin_success => ("pin", "success"),
    pin_foreign => ("pin", "foreign"),
    pin_invalid => ("pin", "invalid"),
    pin_repeat => ("pin", "repeat"),
    scheduled_success => ("scheduled", "success"),
    scheduled_foreign => ("scheduled", "foreign"),
    scheduled_invalid => ("scheduled", "invalid"),
    cancel_success => ("cancel", "success"),
    cancel_foreign => ("cancel", "foreign"),
    cancel_invalid => ("cancel", "invalid"),
    cancel_repeat => ("cancel", "repeat"),
    poll_vote_success => ("poll_vote", "success"),
    poll_vote_foreign => ("poll_vote", "foreign"),
    poll_vote_invalid => ("poll_vote", "invalid"),
    poll_vote_repeat => ("poll_vote", "repeat"),
    poll_close_success => ("poll_close", "success"),
    poll_close_foreign => ("poll_close", "foreign"),
    poll_close_invalid => ("poll_close", "invalid"),
    poll_close_repeat => ("poll_close", "repeat"),
    poll_results_success => ("poll_results", "success"),
    poll_results_foreign => ("poll_results", "foreign"),
    poll_results_invalid => ("poll_results", "invalid"),
    image_success => ("image", "success"),
    image_foreign => ("image", "foreign"),
    image_invalid => ("image", "invalid"),
    image_large => ("image", "large"),
    image_head => ("image", "head"),
    image_no_cache => ("image", "no_cache"),
    image_storage_missing => ("image", "storage_missing"),
    image_range => ("image", "range"),
    saves_raw_number => ("saves", "raw_number"),
    edit_trailing => ("edit", "trailing"),
    edit_null => ("edit", "null"),
    edit_oversize => ("edit", "oversize"),
    edit_unicode => ("edit", "unicode"),
    poll_vote_duplicate_null => ("poll_vote", "duplicate_null"),
    poll_vote_invalid_json => ("poll_vote", "invalid_json"),
    thread_encoded_invalid => ("thread", "encoded_invalid"),
    saves_encoded_mount => ("saves", "encoded_mount"),
    thread_foreign_language => ("thread", "foreign_language"),
    saves_disabled => ("saves", "disabled"),
    saves_app_denied => ("saves", "app_denied"),
    saves_query_fault => ("saves", "query_fault"),
    search_bad_channel => ("search", "bad_channel"),
    search_bad_author => ("search", "bad_author"),
    search_bad_before => ("search", "bad_before"),
    image_query_fault => ("image", "image_query_fault"),
    image_storage_partial => ("image", "storage_partial"),
    image_head_large => ("image", "head_large"),
    edit_rejects_uppercase_body => ("edit", "folded"),
    reaction_rejects_missing_emoji => ("reaction", "missing"),
    poll_vote_rejects_uppercase_option => ("poll_vote", "folded"),
    poll_vote_rejects_duplicate_escaped_option => ("poll_vote", "duplicate"),
    cancel_rejects_wrapped_uuid => ("cancel", "wrapped"),
    part_b_routes_and_deferred_paths_do_not_delegate => ("saves", "dispatch"),
}

async fn run(route: &str, case: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let (registered_method, registered_path) =
        canonical(route).split_once(' ').ok_or("incomplete route")?;
    common::assert_native_route(12, registered_method, registered_path);
    let mut db = Db::for_case("chat-messages").ok_or("missing Chat test DB")?;
    let owner = db.connect().await?;
    use sha2::{Digest, Sha256};
    let image = if matches!(case, "large" | "head_large") {
        format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><!--{}--></svg>",
            "x".repeat(8192)
        )
        .into_bytes()
    } else {
        br#"<svg xmlns="http://www.w3.org/2000/svg"><script>chat3</script></svg>"#.to_vec()
    };
    let image_hash = format!("{:x}", Sha256::digest(&image));

    let original_receipts = chat_contract::Receipts::open(&owner, "F12").await?;
    let (account, foreign) = principal_pair(&owner, "chat3-actor", "chat3-foreign").await?;
    let previous: Option<bool> = owner
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key='feature.chat'",
            &[],
        )
        .await?
        .map(|r| r.get(0));
    owner
        .batch_execute(
            "INSERT INTO feature_toggles(key,enabled)
             VALUES('feature.chat',true)
             ON CONFLICT(key) DO UPDATE
             SET enabled=true",
        )
        .await?;
    let channel: i64 = owner
        .query_one(
            "INSERT INTO chat_channels(kind,name,created_by)
             VALUES('channel','chat3-fixture',$1)
             RETURNING id",
            &[&account.user],
        )
        .await?
        .get(0);
    owner
        .execute(
            "INSERT INTO chat_channel_members(channel_id,user_id,role) VALUES($1,$2,'owner')",
            &[&channel, &account.user],
        )
        .await?;
    let audit_level = if case == "app_denied" {
        Some(
            owner
                .query_one("SELECT level FROM audit_policy WHERE id=1", &[])
                .await?
                .get::<_, String>(0),
        )
    } else {
        None
    };
    if audit_level.is_some() {
        owner
            .execute("UPDATE audit_policy SET level='full' WHERE id=1", &[])
            .await?;
    }
    let mut fault_schema = None;
    // Release the owned test data even if a transport assertion panics.
    use futures_util::FutureExt;
    let result = std::panic::AssertUnwindSafe(async {
        let initial = setup::create(&owner, account.user, channel, route, case).await?;
        if case == "app_denied" {
            owner
                .execute(
                    "INSERT INTO user_app_entitlements(user_id,app,enabled) VALUES($1,'chat',false)",
                    &[&account.user],
                )
                .await?;
        }
        if case == "disabled" {
            owner
                .execute(
                    "UPDATE feature_toggles SET enabled=false WHERE key='feature.chat'",
                    &[],
                )
                .await?;
        }
        if route == "image" {
            owner.execute("INSERT INTO blobs(sha256,minio_ref,size_bytes,content_type)
                    VALUES($1,$2,$3,'image/svg+xml')",&[&image_hash,&format!("mailblobs/{image_hash}"),&(image.len() as i64)]).await?;
            if case != "no_cache" {
                owner
                    .execute(
                        "SELECT chat_link_preview_claim($1,'https://chat3-fixture.test/image')",
                        &[&image_hash],
                    )
                    .await?;
                owner
                    .execute(
                        "SELECT chat_link_preview_cache_write($1,'title','description',$1,'ok')",
                        &[&image_hash],
                    )
                    .await?;
            }
        }
        fault_schema = setup::fault(&owner, &mut db, account.user, case).await?;
        let storage = storage::Storage::default();
        let store = if route == "image" {
            Some(storage.open(image.clone(), case).await?)
        } else {
            None
        };
        let seed = Fixture {
            user: account.user,
            other: foreign.user,
            channel,
            message: initial.message,
            reply: initial.reply,
            poll: initial.poll,
            options: &initial.options,
            action: initial.action.as_deref(),
            seed_body: initial.body,
            image_hash: &image_hash,
            image: &image,
        };
        let channels = [
            format!("chat:{}", account.user),
            format!("chat:{}", foreign.user),
            "sync".to_owned(),
            format!("tag:{}", account.mailbox),
            format!("tag:{}", foreign.mailbox),
            "chat_ephemeral".to_owned(),
            "config_changed".to_owned(),
        ];
        if case == "dispatch" {
            return seed.routes(&db,&owner,&channels).await;
        }
        let gateway=host(&db, store)?;
        let (method, path) = seed.endpoint(route, case)?;
        let request = |method: &str, payload: String| {
            Request::builder()
                .method(method)
                .uri(&path)
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header(
                    "authorization",
                    format!(
                        "Bearer {}",
                        token(if case.starts_with("foreign") {
                            foreign.user
                        } else {
                            account.user
                        })
                    ),
                )
                .header("x-request-id", REQUEST_ID)
                .header("content-type", "application/json")
                .header(
                    "accept-language",
                    if case == "foreign_language" {
                        "fr-FR"
                    } else {
                        "en"
                    },
                )
                .header("range", if case == "range" { "bytes=0-1" } else { "" })
                .body(common::full(payload))
        };
        let listen = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listen.local_addr()?;
        let mut server = tokio::task::JoinSet::new();
        server.spawn(gateway.serve(listen));
        let outcome = async {
            let steps = seed.requests(route, case, foreign.mailbox);
            for (variant, body) in steps {
                for n in 0..if variant == "repeat" { 2 } else { 1 } {
                    let step = if variant == "repeat" && n == 0 {
                        "success"
                    } else {
                        variant
                    };
                    let mut expected = seed.snapshot(&owner).await?;
                    let receipts = chat_contract::Receipts::open(&owner, "F12").await?;
                    let mut window = Window::open(&db, &owner, &channels).await?;
                    let response =
                        Reply::receive(common::send(address, request(method, body.clone())?).await)
                            .await;
                    let events = storage.take();
                    let instance = path.trim_start_matches("/api").split('?').next().unwrap();
                    let got = seed.snapshot(&owner).await?;
                    let call = Call {
                        route,
                        case: step,
                        path: instance,
                        seed: &seed,
                        window: &window,
                    };
                    let changes = call.check(&response, &mut expected, &got, &events)?;
                    check::same("message state", &expected, &got)?;
                    receipts
                        .check(&owner, &window, changes.command.as_slice(), None)
                        .await?;
                    window.audit(&owner, &changes.audits).await?;
                    let bells = window.drain(&owner, "sync").await?;
                    let wanted: Vec<_> = changes
                        .bell
                        .map(|seq| format!("channel:{channel}:{seq}"))
                        .into_iter()
                        .collect();
                    check::same("chat wakeups", &json!(wanted), &json!(bells))?;
                    window.quiet(&owner).await?;
                    if route == "image"
                        && matches!(
                            step,
                            "storage_missing" | "storage_partial" | "no_cache" | "image_query_fault"
                        )
                    {
                        let receipts = chat_contract::Receipts::open(&owner, "F12").await?;
                        let window = Window::open(&db, &owner, &channels).await?;
                        let head = Reply::receive(
                            common::send(address, request("HEAD", String::new())?).await,
                        )
                        .await;
                        let storage_fault = matches!(step, "storage_missing" | "storage_partial");
                        let extra = [("content-language", "en")];
                        head.head(
                            REQUEST_ID,
                            if storage_fault { 500 } else { 404 },
                            "application/problem+json",
                            response.bytes.len(),
                            if storage_fault { &extra } else { &[] },
                        )?;
                        let calls = if storage_fault {
                            json!([chat_contract::signed_get(&format!(
                                "/mailblobs/{image_hash}"
                            ))])
                        } else {
                            json!([])
                        };
                        check::same("preview HEAD calls", &calls, &json!(storage.take()))?;
                        check::same("preview HEAD state", &got, &seed.snapshot(&owner).await?)?;
                        receipts.check(&owner, &window, &[], None).await?;
                        window.audit(&owner, &[]).await?;
                        window.quiet(&owner).await?;
                    }
                }
            }
            chat_contract::metrics(address).await
        }
        .await;
        server.shutdown().await;
        outcome
    })
    .catch_unwind()
    .await;
    if let Some(level) = audit_level {
        owner
            .execute("UPDATE audit_policy SET level=$1 WHERE id=1", &[&level])
            .await?;
    }
    let _ = owner.batch_execute("ROLLBACK").await;
    if let Some(name) = fault_schema {
        owner
            .batch_execute(&format!("DROP SCHEMA {name} CASCADE"))
            .await?;
    }
    owner
        .execute(
            "DELETE FROM chat_saved_messages WHERE user_id=$1",
            &[&account.user],
        )
        .await?;
    owner
        .batch_execute(&format!(
            "BEGIN;
             SET LOCAL session_replication_role=replica;
             DELETE FROM chat_audit_log
             WHERE channel_id={channel};
             DELETE FROM admin_audit_log
             WHERE user_id IN ({},{});
             COMMIT;",
            account.user, foreign.user
        ))
        .await?;
    owner
        .execute("DELETE FROM chat_messages WHERE channel_id=$1", &[&channel])
        .await?;
    owner
        .execute(
            "DELETE FROM chat_channels WHERE id=$1 AND created_by=$2",
            &[&channel, &account.user],
        )
        .await?;
    original_receipts.cleanup(&owner).await?;
    match previous {
        Some(v) => {
            owner
                .execute(
                    "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.chat'",
                    &[&v],
                )
                .await?;
        }
        None => {
            owner
                .execute("DELETE FROM feature_toggles WHERE key='feature.chat'", &[])
                .await?;
        }
    }
    owner
        .execute(
            "DELETE FROM scheduled_actions WHERE action_kind='chat_send' AND payload->>'userId'=$1",
            &[&account.user.to_string()],
        )
        .await?;
    if route == "image" {
        owner
            .execute(
                "DELETE FROM chat_link_previews WHERE url_hash=$1",
                &[&image_hash],
            )
            .await?;
        owner
            .execute("DELETE FROM blobs WHERE sha256=$1", &[&image_hash])
            .await?;
    }
    remove_principal(&owner, &account).await?;
    remove_principal(&owner, &foreign).await?;
    match result {
        Ok(outcome) => outcome,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}
fn canonical(route: &str) -> &'static str {
    match route {
        "image" => "GET /chat/unfurl/image/{sha256}",
        "poll_results" => "GET /chat/polls/{id}/results",
        "poll_close" => "POST /chat/polls/{id}/close",
        "poll_vote" => "POST /chat/polls/{id}/vote",
        "cancel" => "DELETE /chat/scheduled/{actionId}",
        "scheduled" => "GET /chat/scheduled",
        "pin" => "POST /chat/messages/{id}/pin",
        "reaction" => "POST /chat/messages/{id}/reactions",
        "delete" => "DELETE /chat/messages/{id}",
        "edit" => "PATCH /chat/messages/{id}",
        "saves" => "GET /chat/saves",
        "save" => "POST /chat/messages/{id}/save",
        "thread" => "GET /chat/messages/{id}/thread",
        "my-threads" => "GET /chat/my-threads",
        "search" => "GET /chat/search",
        _ => panic!("unknown route"),
    }
}

fn host(
    db: &Db,
    store: Option<std::sync::Arc<setjoin_worker_adapters::recovery_worker::S3Store>>,
) -> Result<Gateway, BoxError> {
    let exec = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 1)
        .map_err(|e| e.0)?
        .with_audit_keys("22".repeat(32), String::new());
    let adapter = setjoin_http_adapters::chat_b::ChatBRoute {
        tx_factory: crate::common::tx_factory_with(&exec, &None::<setjoin_pg::WorkerPool>),
        exec,
        keys: std::sync::Arc::new(common::recovery_keys()),
        issuer: "mailserver".into(),
        store,
    };
    let table = RouteTable::default().with(adapter);
    Ok(Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        table,
    )?)
}

struct Fixture<'a> {
    user: i64,
    other: i64,
    channel: i64,
    message: i64,
    reply: Option<i64>,
    poll: Option<i64>,
    options: &'a [i64],
    action: Option<&'a str>,
    seed_body: &'a str,
    image_hash: &'a str,
    image: &'a [u8],
}

impl Fixture<'_> {
    async fn snapshot(&self, c: &Client) -> Result<Value, BoxError> {
        use chat_contract::rows;
        let users = &[self.user, self.other][..];
        let ch = self.channel;
        let enabled: bool = c
            .query_one(
                "SELECT EXISTS(SELECT 1
                 FROM feature_toggles
                 WHERE key='feature.chat_compliance'
                 AND enabled)",
                &[],
            )
            .await?
            .get(0);
        chat_contract::verify_chain(c, ch, true).await?;
        let mut snapshot = json!({
            "settings":chat_contract::ComplianceSettings::snapshot(c).await?,
            "mailboxes":rows(c,"SELECT to_jsonb(m)::text FROM mailboxes m WHERE user_id=ANY($1) ORDER BY id",&[&users]).await?,
            "channels":rows(c,"SELECT to_jsonb(t)::text
                 FROM chat_channels t
                 WHERE created_by=ANY($1)
                 ORDER BY id",&[&users]).await?,
            "members":rows(c,"SELECT to_jsonb(t)::text
                 FROM chat_channel_members t
                 WHERE channel_id=$1 OR user_id=ANY($2)
                 ORDER BY channel_id,user_id",&[&ch,&users]).await?,
            "messages":rows(c,"SELECT to_jsonb(t)::text FROM chat_messages t WHERE channel_id=$1 ORDER BY id",&[&ch]).await?,
            "raw_payloads":rows(c,"SELECT to_jsonb(coalesce(payload::text,''))::text
                 FROM chat_messages WHERE channel_id=$1
                 ORDER BY id",&[&ch]).await?,
            "changes":rows(c,"SELECT to_jsonb(t)::text
                 FROM chat_changes t
                 WHERE channel_id=$1
                 ORDER BY change_seq",&[&ch]).await?,
            "revisions":rows(c,"SELECT to_jsonb(t)::text
                 FROM chat_message_revisions t
                 WHERE channel_id=$1
                 ORDER BY id",&[&ch]).await?,
            "reactions":rows(c,"SELECT to_jsonb(t)::text
                 FROM chat_message_reactions t
                 JOIN chat_messages m ON m.id=t.message_id
                 WHERE m.channel_id=$1
                 ORDER BY message_id,user_id,emoji",&[&ch]).await?,
            "pins":rows(c,"SELECT to_jsonb(t)::text
                 FROM chat_message_pins t
                 WHERE channel_id=$1
                 ORDER BY message_id",&[&ch]).await?,
            "saves":rows(c,"SELECT to_jsonb(t)::text
                 FROM chat_saved_messages t
                 WHERE user_id=ANY($1)
                 ORDER BY user_id,message_id",&[&users]).await?,
            "audits":rows(c,"SELECT to_jsonb(t)::text
                 FROM chat_audit_log t
                 WHERE channel_id=$1 OR user_id=ANY($2)
                 ORDER BY channel_id,id",&[&ch,&users]).await?,
            "compliance":enabled,
            "intents":rows(c,"SELECT to_jsonb(t)::text
                 FROM chat_push_intents t
                 WHERE sender_user_id=ANY($1)
                 ORDER BY id",&[&users]).await?,
            "counters":rows(c,"SELECT to_jsonb(t)::text
                 FROM chat_send_counters t
                 WHERE user_id=ANY($1)
                 ORDER BY user_id",&[&users]).await?,
            "scheduled":rows(c,"SELECT to_jsonb(t)::text
                 FROM scheduled_actions t
                 WHERE action_kind='chat_send'
                 AND payload->>'userId'=ANY($1)
                 ORDER BY id",&[&vec![self.user.to_string(),self.other.to_string()]]).await?,
            "polls":rows(c,"SELECT to_jsonb(t)::text FROM chat_polls t WHERE channel_id=$1 ORDER BY id",&[&ch]).await?,
            "options":rows(c,"SELECT to_jsonb(t)::text
                 FROM chat_poll_options t
                 JOIN chat_polls p ON p.id=t.poll_id
                 WHERE p.channel_id=$1
                 ORDER BY p.id,t.ordinal",&[&ch]).await?,
            "votes":rows(c,"SELECT to_jsonb(t)::text
                 FROM chat_poll_votes t
                 JOIN chat_polls p ON p.id=t.poll_id
                 WHERE p.channel_id=$1
                 ORDER BY p.id,t.option_id,t.user_id",&[&ch]).await?
        });
        snapshot["previews"] = rows(
            c,
            "SELECT to_jsonb(t)::text FROM chat_link_previews t WHERE url_hash=$1",
            &[&self.image_hash],
        )
        .await?;
        snapshot["blobs"] = rows(
            c,
            "SELECT to_jsonb(t)::text FROM blobs t WHERE sha256=$1",
            &[&self.image_hash],
        )
        .await?;
        Ok(snapshot)
    }

    fn messages(&self, before: &Value) -> Value {
        let root = &before["messages"][0];
        let mut first = chat_contract::text_message(
            self.channel,
            self.message,
            self.user,
            1,
            self.seed_body,
            &root["created_at"],
        );
        first["payload"] = root["payload"].clone();
        if let Some(id) = self.reply {
            let ts = &before["messages"][1]["created_at"];
            first["replyCount"] = json!(1);
            first["lastReplyAt"] = ts.clone();
            let mut second =
                chat_contract::text_message(self.channel, id, self.user, 2, "chat3 reply", ts);
            second["parentMessageId"] = json!(self.message);
            json!([first, second])
        } else {
            json!([first])
        }
    }
}

struct Call<'a> {
    route: &'a str,
    case: &'a str,
    path: &'a str,
    seed: &'a Fixture<'a>,
    window: &'a Window,
}

#[derive(Default)]
struct Changes {
    command: Option<&'static str>,
    audits: Vec<Value>,
    bell: Option<i64>,
}

impl Call<'_> {
    fn problem(&self) -> Option<Value> {
        let bad = |detail| Some(check::problem(400, self.path, detail));
        let chat =
            |status, slug, code, detail| Some(chat_problem(status, self.path, slug, code, detail));
        match (self.route, self.case) {
            (_, "encoded_invalid") => Some(check::problem(400, "", "invalid URL encoding")),
            (_, "disabled") | ("image", "invalid" | "no_cache" | "image_query_fault") => {
                Some(check::problem(404, "", "not found"))
            }
            ("saves", "app_denied") => {
                let mut value = check::problem(
                    403,
                    self.path,
                    "Access to this application is not permitted for your account.",
                );
                value["type"] = json!("https://setjoin.com/errors/forbidden");
                Some(value)
            }
            ("saves", "query_fault") => Some(check::problem(500, self.path, "request failed")),
            ("edit" | "reaction", "invalid")
            | (
                _,
                "extra_identity" | "missing" | "folded" | "duplicate" | "duplicate_null"
                | "invalid_json" | "trailing" | "oversize" | "null" | "unicode",
            ) => bad("invalid JSON"),
            ("save" | "pin" | "thread" | "delete", "invalid") => bad("invalid message id"),
            ("my-threads", "invalid") => bad("invalid limit"),
            ("search", "invalid") => bad("q is required"),
            ("search", "bad_channel") => bad("invalid in"),
            ("search", "bad_author") => bad("invalid from"),
            ("search", "bad_before") => bad("invalid before"),
            ("cancel", "invalid" | "wrapped") => bad("invalid actionId"),
            ("poll_vote", "invalid") => bad("invalid id"),
            ("poll_close" | "poll_results", "invalid") => bad("invalid poll id"),
            ("thread", "foreign" | "foreign_language") => {
                chat(422, "invalid-arguments", "BZ165", "unprocessable")
            }
            ("edit" | "delete", "foreign") | ("delete", "repeat") => {
                chat(403, "forbidden", "BZ167", "forbidden")
            }
            ("save" | "pin" | "reaction", "foreign") => chat(404, "not-found", "BZ169", "notFound"),
            ("cancel", "foreign" | "repeat") => {
                chat(422, "invalid-arguments", "BZ179", "unprocessable")
            }
            ("poll_vote" | "poll_close" | "poll_results", "foreign") => {
                chat(422, "invalid-arguments", "BZ177", "unprocessable")
            }
            _ => None,
        }
    }

    fn check(
        &self,
        reply: &Reply,
        before: &mut Value,
        after: &Value,
        events: &[Value],
    ) -> Result<Changes, BoxError> {
        let mut effects = Changes::default();
        let seed = self.seed;
        if self.route == "image"
            && matches!(
                self.case,
                "success"
                    | "foreign"
                    | "head"
                    | "large"
                    | "head_large"
                    | "range"
                    | "storage_missing"
                    | "storage_partial"
            )
        {
            self.image(reply, events)?;
            return Ok(effects);
        }
        if !events.is_empty() {
            return Err("unexpected object request".into());
        }
        if let Some(error) = self.problem() {
            let language = if self.case == "foreign_language" {
                "fr-FR"
            } else {
                "en"
            };
            let extra = if error["instance"] != "" {
                vec![("content-language", language)]
            } else {
                vec![]
            };
            reply.json(
                REQUEST_ID,
                error["status"].as_u64().unwrap() as u16,
                &error,
                &extra,
            )?;
            if self.case == "app_denied" {
                effects.command = Some("app_blocked");
                let mut audit = chat_contract::audit(Some(seed.user), "app_blocked", "app", None);
                audit["ip"] = json!("127.0.0.1");
                audit["notes"] = json!("chat");
                effects.audits.push(audit);
            }
            return Ok(effects);
        }
        effects.command = match self.route {
            "save" => Some("chat_save_toggle"),
            "edit" => Some("chat_message_edit"),
            "delete" => Some("chat_message_delete"),
            "reaction" => Some("chat_reaction_toggle"),
            "pin" => Some("chat_pin_toggle"),
            "cancel" => Some("chat_scheduled_cancel"),
            "poll_vote" => Some("chat_poll_vote"),
            "poll_close" => Some("chat_poll_close"),
            _ => None,
        };
        let repeat = self.case == "repeat";
        let message = seed.message;
        let channel = seed.channel;
        let user = seed.user;
        let json_reply = |value: Value| reply.json(REQUEST_ID, 200, &value, &[]);
        let empty = || reply.api(REQUEST_ID, 204, None, &[]);
        let stamp = |value: &Value| self.window.generated(value);
        match (self.route, self.case) {
            ("saves", "encoded_mount") => {
                reply.api(REQUEST_ID, 404, Some("text/plain; charset=utf-8"), &[])?;
                if reply.bytes != b"404 page not found\n" {
                    return Err("wrong unmatched route body".into());
                }
            }
            ("saves" | "search" | "my-threads" | "scheduled", "foreign") => json_reply(json!([]))?,
            ("saves", "success" | "invalid" | "raw_number" | "contract")
            | ("thread", "success" | "contract")
            | ("search", "success" | "han" | "contract" | "han-contract") => {
                json_reply(seed.messages(before))?;
                if self.case == "raw_number" {
                    let raw: Vec<
                        std::collections::BTreeMap<String, Box<serde_json::value::RawValue>>,
                    > = serde_json::from_slice(&reply.bytes)?;
                    let payload = raw[0].get("payload").ok_or("missing raw payload")?;
                    let fields: std::collections::BTreeMap<
                        String,
                        Box<serde_json::value::RawValue>,
                    > = serde_json::from_str(payload.get())?;
                    if fields["n"].get() != "1234567890123456789012345678901234567890"
                        || fields["html"].get() != r#""<b>&""#
                    {
                        return Err("number precision or HTML text lost".into());
                    }
                }
            }
            ("my-threads", "success" | "contract") => json_reply(
                json!([{"messageId":message,"channelId":channel,"authorId":user,
                "body":seed.seed_body,"createdAt":before["messages"][0]["created_at"],"lastReplyAt":before["messages"][1]["created_at"],
                "replyCount":1,"unreadCount":2,"seq":1}]),
            )?,
            ("scheduled", "success" | "invalid") => json_reply(
                json!([{"actionId":seed.action,"channelId":channel,"status":"pending","body":"scheduled chat3",
                "fireAt":before["scheduled"][0]["fire_at"],"failureCode":null,"lastError":null}]),
            )?,
            ("cancel", "success") => {
                empty()?;
                let action = seed.action.ok_or("missing action fixture")?;
                check::row_mut(&mut before["scheduled"], "id", &json!(action))?;
                before["scheduled"] = json!([]);
            }
            ("save", "success" | "repeat" | "contract") => {
                json_reply(json!({"saved":repeat}))?;
                if repeat {
                    before["saves"] = json!([{"message_id":message,"user_id":user,"created_at":stamp(&after["saves"][0]["created_at"])?}]);
                } else {
                    check::row_mut(&mut before["saves"], "message_id", &json!(message))?;
                    before["saves"] = json!([]);
                }
            }
            ("reaction", "success" | "repeat") => {
                json_reply(json!({"present":!repeat}))?;
                before["reactions"] = if repeat {
                    json!([])
                } else {
                    json!([{"message_id":message,"user_id":user,"emoji":"👍","created_at":stamp(&after["reactions"][0]["created_at"])?}])
                };
                effects.bell = Some(0);
            }
            ("edit", "success" | "contract" | "repeat")
            | ("delete", "success")
            | ("pin", "success" | "repeat") => {
                let seq = if repeat { 3 } else { 2 };
                let ts = stamp(&after["changes"][seq as usize - 1]["created_at"])?;
                before["channels"][0]["change_seq"] = json!(seq);
                let row = check::row_mut(&mut before["messages"], "id", &json!(message))?;
                row["seq"] = json!(seq);
                let (op, action) = match self.route {
                    "edit" => {
                        json_reply(json!({"seq":seq}))?;
                        let prior = row["body"].clone();
                        row["body"] = json!("chat3 edited");
                        row["search_tsv"] = json!("'chat3':1 'edited':2");
                        row["edited_at"] = ts.clone();
                        let index = before["revisions"].as_array().unwrap().len();
                        let id = chat_contract::fresh_id(
                            &before["revisions"],
                            "id",
                            &after["revisions"][index]["id"],
                        )?;
                        append(
                            &mut before["revisions"],
                            json!({"id":id,"message_id":message,"channel_id":channel,"prior_body":prior,"edited_by":user,"created_at":ts}),
                        )?;
                        ("updated", "message.edit")
                    }
                    "delete" => {
                        json_reply(json!({"seq":seq}))?;
                        row["deleted_at"] = ts.clone();
                        ("destroyed", "message.delete")
                    }
                    "pin" => {
                        json_reply(json!({"pinned":!repeat}))?;
                        before["pins"] = if repeat {
                            json!([])
                        } else {
                            json!([{"message_id":message,"channel_id":channel,"pinned_by":user,"created_at":ts}])
                        };
                        if repeat {
                            ("unpinned", "pin.remove")
                        } else {
                            ("pinned", "pin.add")
                        }
                    }
                    _ => unreachable!(),
                };
                append(
                    &mut before["changes"],
                    json!({"message_id":message,"channel_id":channel,"change_seq":seq,"op":op,"created_at":ts}),
                )?;
                if before["compliance"] == true {
                    let index = before["audits"].as_array().unwrap().len();
                    let hash = &after["audits"][index]["after_state"]["_checksum"];
                    if hash.as_str().is_none_or(str::is_empty) {
                        return Err("missing message audit digest".into());
                    }
                    append(
                        &mut before["audits"],
                        json!({"id":index+1,"channel_id":channel,"user_id":user,
                        "target_type":"message","target_id":message,"action":action,"occurred_at":ts,"ip":null,"notes":null,
                        "before_state":null,"after_state":{"seq":seq,"_checksum":hash}}),
                    )?;
                }
                effects.bell = Some(if self.route == "pin" { 0 } else { seq });
            }
            ("poll_results", "success") => json_reply(
                json!({"pollId":seed.poll,"question":"Chat3 choice","multi":false,"closed":false,"closesAt":null,
                "options":[{"optionId":seed.options[0],"ordinal":1,"label":"one","count":1,"voters":[user]},
                 {"optionId":seed.options[1],"ordinal":2,"label":"two","count":0,"voters":[]}]}),
            )?,
            ("poll_vote", "success" | "repeat") => {
                empty()?;
                before["votes"] = json!([{"poll_id":seed.poll,"user_id":user,"option_id":seed.options[0],"created_at":stamp(&after["votes"][0]["created_at"])?}]);
                effects.bell = Some(0);
            }
            ("poll_close", "success" | "repeat") => {
                empty()?;
                before["polls"][0]["closes_at"] = stamp(&after["polls"][0]["closes_at"])?;
                effects.bell = Some(0);
            }
            _ => {
                return Err(format!("unhandled member action {}/{}", self.route, self.case).into())
            }
        }
        Ok(effects)
    }

    fn image(&self, reply: &Reply, events: &[Value]) -> Result<(), BoxError> {
        use crate::chat_contract::signed_get as get;
        let seed = self.seed;
        // image_s3 verifies the signature against the exact request and body.
        // Require the location lookup before the content GET, including HEAD
        // and ignored Range requests at the Chat endpoint.
        check::same(
            "signed preview GETs",
            &json!([
                get("/mailblobs/?location="),
                get(&format!("/mailblobs/{}", seed.image_hash))
            ]),
            &json!(events),
        )?;
        let head = matches!(self.case, "head" | "head_large");
        if matches!(self.case, "storage_missing" | "storage_partial") {
            return reply.json(
                REQUEST_ID,
                500,
                &check::problem(500, self.path, "failed to load preview image"),
                &[("content-language", "en")],
            );
        }
        let expected = seed.image;
        if reply.status != 200 || reply.bytes != if head { &[][..] } else { expected } {
            return Err(format!(
                "wrong cached image response (HTTP {}, {} bytes)",
                reply.status,
                reply.bytes.len()
            )
            .into());
        }
        let fields=[
            ("x-request-id",REQUEST_ID),("content-type","image/svg+xml"),
            ("x-content-type-options","nosniff"),("x-frame-options","DENY"),
            ("referrer-policy","strict-origin-when-cross-origin"),
            ("cross-origin-opener-policy","same-origin"),
            ("permissions-policy","camera=(self), microphone=(self), autoplay=(self), geolocation=(), payment=(), usb=(), magnetometer=(), gyroscope=(), accelerometer=()"),
            ("content-security-policy","default-src 'none'; sandbox"), ("cache-control","no-store"),
        ];
        for (key, value) in fields {
            check::header(&reply.headers, key, Some(value))?;
        }
        httpdate::parse_http_date(reply.header("date")?)?;
        let chunked = expected.len() > 2048;
        let length = expected.len().to_string();
        check::header(
            &reply.headers,
            "content-length",
            (!chunked).then_some(length.as_str()),
        )?;
        check::header(
            &reply.headers,
            "transfer-encoding",
            (chunked && !head).then_some("chunked"),
        )?;
        if reply.headers.len() != fields.len() + 1 + usize::from(!chunked || !head) {
            return Err("unexpected preview headers".into());
        }
        Ok(())
    }
}
