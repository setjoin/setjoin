//! Fixtures use production reducers to seed stored messages, polls and actions.
use super::{BoxError, Client, Db, Value};

pub(super) struct Seed {
    pub body: &'static str,
    pub message: i64,
    pub reply: Option<i64>,
    pub poll: Option<i64>,
    pub options: Vec<i64>,
    pub action: Option<String>,
}

pub(super) async fn create(
    owner: &Client,
    user: i64,
    channel: i64,
    route: &str,
    case: &str,
) -> Result<Seed, BoxError> {
    owner
        .batch_execute(&format!(
            "BEGIN; SELECT set_config('app.current_user_id','{}',true);",
            user
        ))
        .await?;
    let body = if matches!(case, "han" | "han-contract") {
        "聊天消息"
    } else {
        "chat3 root"
    };
    let seed_payload = if case == "raw_number" {
        Some(r#"{"n":1234567890123456789012345678901234567890,"html":"<b>&"}"#.to_string())
    } else {
        None
    };
    let raw: String = if route.starts_with("poll_") {
        owner
            .query_one(
                "SELECT chat_poll_create($1,$2,'Chat3 choice',ARRAY['one','two'],false,NULL)::text",
                &[&user, &channel],
            )
            .await?
            .get(0)
    } else {
        owner.query_one("SELECT chat_message_send($1,$2,$3,NULL,'{}',NULL,'[]','text',$4::text::jsonb)::text",&[&user,&channel,&body,&seed_payload]).await?.get(0)
    };
    let message_result = serde_json::from_str::<Value>(&raw)?;
    let poll = message_result["pollId"].as_i64();
    let options = if let Some(poll) = poll {
        owner
            .query(
                "SELECT id FROM chat_poll_options WHERE poll_id=$1 ORDER BY ordinal",
                &[&poll],
            )
            .await?
            .into_iter()
            .map(|r| r.get::<_, i64>(0))
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let message = message_result["messageId"]
        .as_i64()
        .ok_or("message ID absent")?;
    owner
        .execute("SELECT chat_save_toggle($1,$2)", &[&user, &message])
        .await?;
    let reply = if route == "my-threads" || (route == "thread" && !case.ends_with("contract")) {
        let raw: String = owner
            .query_one(
                "SELECT chat_message_send($1,$2,'chat3 reply',$3,'{}',NULL,'[]','text',NULL)::text",
                &[&user, &channel, &message],
            )
            .await?
            .get(0);
        Some(
            serde_json::from_str::<Value>(&raw)?["messageId"]
                .as_i64()
                .ok_or("reply ID missing")?,
        )
    } else {
        None
    };
    if route == "poll_results" {
        owner
            .execute(
                "SELECT chat_poll_vote($1,$2,$3)",
                &[&user, &poll.ok_or("poll ID missing")?, &options[0]],
            )
            .await?;
    }
    let action = if matches!(route, "scheduled" | "cancel") {
        Some(
            owner
                .query_one(
                    "SELECT chat_schedule_message($1,$2,'scheduled chat3',NULL,'{}',NULL,
                     date_trunc('second',now())+interval '1 day')::text",
                    &[&user, &channel],
                )
                .await?
                .get::<_, String>(0),
        )
    } else {
        None
    };
    owner.batch_execute("COMMIT").await?;

    Ok(Seed {
        body,
        message,
        reply,
        poll,
        options,
        action,
    })
}

pub(super) async fn fault(
    owner: &Client,
    db: &mut Db,
    user: i64,
    case: &str,
) -> Result<Option<String>, BoxError> {
    let name = format!("chat3_read_fault_{user}");
    let fault = match case {
        "image_query_fault" => format!(
            "CREATE FUNCTION {name}.fail_blob_type(text) RETURNS text LANGUAGE plpgsql AS $$
             BEGIN RAISE EXCEPTION 'chat3 injected blob read fault' USING ERRCODE='XX000'; END $$;
             CREATE VIEW {name}.blobs AS
             SELECT sha256,{name}.fail_blob_type(content_type) AS content_type FROM public.blobs;
             GRANT SELECT ON {name}.blobs TO PUBLIC;"
        ),
        "query_fault" => format!(
            "CREATE FUNCTION {name}.chat_saves_list(bigint) RETURNS jsonb LANGUAGE plpgsql AS $$
             BEGIN RAISE EXCEPTION 'chat3 injected read fault' USING ERRCODE='XX000'; END $$;"
        ),
        _ => return Ok(None),
    };
    owner
        .batch_execute(&format!(
            "CREATE SCHEMA {name}; GRANT USAGE ON SCHEMA {name} TO PUBLIC; {fault}"
        ))
        .await?;
    let base = db.app_dsn();
    let dsn = if base.contains("://") {
        let sep = if base.contains('?') { "&" } else { "?" };
        format!("{base}{sep}options=-csearch_path%3D{name}%2Cpublic")
    } else {
        format!("{base} options='-csearch_path={name},public'")
    };
    db.app = Some(dsn);
    Ok(Some(name))
}
