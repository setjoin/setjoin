//! Exercise provisioning through SCIM over a real local listener.
use crate::admin_cases as admin;
use crate::common::{self, BoxError};
use hyper::{Request, Response};
use serde_json::{json, Value};
use setjoin_admin_adapters::scim::ScimRoute;
use setjoin_conformance::{check, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoin_pg::AppPool;
use setjoind::{Config, Gateway, RouteTable};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

mod spec;
use spec::{spec, Tok};

const INTERNAL_KEY: &str = "scim-example-internal-key";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub struct World {
    pub unique: String,
    pub domain: String,
    pub src_a: i64,
    pub gen_a: i64,
    pub src_b: i64,
    pub gen_b: i64,
    pub alice: i64,
    pub bob: i64,
    pub carol: i64,
    pub group_a: i64,
    pub group_b: i64,
    pub tokens: Vec<(Tok, String)>,
}
impl World {
    pub fn token(&self, tok: Tok) -> Option<&str> {
        self.tokens
            .iter()
            .find(|(t, _)| *t == tok)
            .map(|(_, v)| v.as_str())
    }
}

async fn provision(
    owner: &tokio_postgres::Client,
    source: i64,
    generation: i64,
    external: &str,
    email: &str,
    name: (&str, &str, &str),
    department: &str,
) -> Result<i64, BoxError> {
    let payload = json!({
        "operation":"upsert","email":email,"displayName":name.0,"firstName":name.1,
        "lastName":name.2,"jobTitle":"Engineer","phone":"100","department":department,
        "enabled":true,"managerSubject":"","expectedUserId":0,"replaceAll":true
    })
    .to_string();
    let raw: String = owner
        .query_one(
            "SELECT identity_source_scim_apply($1,$2,gen_random_uuid(),$3,$4::text::jsonb)::text",
            &[&source, &generation, &external, &payload],
        )
        .await?
        .get(0);
    let result: Value = serde_json::from_str(&raw)?;
    result["userId"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("provision {external}: {raw}").into())
}

async fn source(owner: &tokio_postgres::Client, key: &str) -> Result<(i64, i64), BoxError> {
    let row = owner
        .query_one(
            "INSERT INTO identity_sources(source_key,display_name,kind,capabilities,state) VALUES($1,$1,'scim','{\"provision_lifecycle\":true,\"stable_immutable_subject\":true}'::jsonb,'active') RETURNING id,generation",
            &[&key],
        )
        .await?;
    Ok((row.get(0), row.get(1)))
}

async fn snapshot(owner: &tokio_postgres::Client, sources: &[i64]) -> Result<Value, BoxError> {
    let q = |sql: &'static str| {
        let owner = owner;
        async move {
            let rows = owner.query(sql, &[&sources]).await?;
            rows.iter()
                .map(|r| serde_json::from_str::<Value>(&r.get::<_, String>(0)))
                .collect::<Result<Vec<_>, _>>()
                .map_err(BoxError::from)
        }
    };
    Ok(json!({
        "users": q("SELECT jsonb_build_object('id',u.id,'source',l.source_id,'subject',l.external_subject,'state',l.state,'username',u.username,'email',u.email,'display',u.display_name,'first',u.first_name,'last',u.last_name,'title',u.job_title,'phone',u.phone,'enabled',u.enabled,'department',d.path)::text FROM user_identity_links l JOIN users u ON u.id=l.user_id LEFT JOIN departments d ON d.id=u.department_id WHERE l.source_id=ANY($1) ORDER BY l.source_id,l.external_subject").await?,
        "groups": q("SELECT jsonb_build_object('id',g.id,'source',g.scim_source_id,'external',g.scim_external_id,'display',m.display_name,'email',m.email,'members',COALESCE((SELECT jsonb_agg(l.external_subject ORDER BY l.external_subject) FROM distribution_group_members dgm JOIN mailboxes mb ON mb.id=dgm.mailbox_id JOIN user_identity_links l ON l.user_id=mb.user_id AND l.source_id=g.scim_source_id WHERE dgm.group_id=g.id),'[]'::jsonb))::text FROM distribution_groups g JOIN mailboxes m ON m.id=g.mailbox_id WHERE g.scim_source_id=ANY($1) ORDER BY g.scim_source_id,g.scim_external_id").await?,
        "welcome": q("SELECT jsonb_build_object('user',mb.user_id,'subject',m.subject,'from',m.from_addr,'to',m.to_addrs,'raw_ref',m.raw_ref)::text FROM messages m JOIN mailboxes mb ON mb.id=m.mailbox_id WHERE m.raw_ref LIKE 'system:welcome:%' AND mb.user_id IN (SELECT user_id FROM user_identity_links WHERE source_id=ANY($1)) ORDER BY mb.user_id").await?,
        "tokens": q("SELECT jsonb_build_object('source',source_id,'name',regexp_replace(name,'-[0-9a-f]{32}$',''),'used',last_used_at IS NOT NULL)::text FROM scim_tokens WHERE source_id=ANY($1) ORDER BY name").await?,
    }))
}

const CORE: &str = "urn:ietf:params:scim:schemas:core:2.0";
const API: &str = "urn:ietf:params:scim:api:messages:2.0";
const ENTERPRISE: &str = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";

fn service() -> Value {
    let unsupported = json!({"supported":false});
    json!({"schemas":[format!("{CORE}:ServiceProviderConfig")],"authenticationSchemes":[{"name":"OAuth Bearer Token","specUri":"http://tools.ietf.org/html/rfc6750","type":"oauthbearertoken","description":"SCIM API token","primary":true}],
        "bulk":{"supported":false,"maxOperations":0,"maxPayloadSize":0},"changePassword":unsupported,"sort":unsupported,"etag":unsupported,
        "patch":{"supported":true},"filter":{"maxResults":1000,"supported":true},"documentationUri":""})
}

fn refusal(action: &str, label: &str, status: u16, w: &World) -> Value {
    let invalid = "invalidValue";
    let (kind,detail)=match(action,label){
        (_,"bad-token"|"expired"|"legacy")=>("invalidToken","Invalid or expired SCIM token".into()),
        ("sp"|"groups-list","invalid")|(_,"empty-bearer"|"wrong-scheme")=>("invalidToken","Missing or invalid Authorization header".into()),
        ("users-list","invalid"|"filter-bad-op")=>("invalidFilter","Invalid filter syntax".into()),
        (_,"filter-unsupported")=>("invalidFilter","Unsupported filter attribute".into()),
        (_,"filter-co-bool")=>("invalidFilter","Operator not supported for filter attribute".into()),
        (_,"filter-bad-bool")=>("invalidFilter","Invalid boolean filter value".into()),
        (_,"sync-bad"|"sync-foreign")=>(invalid,"Invalid syncToken".into()),
        (_,"bad-content-type"|"no-content-type")=>(invalid,"Content-Type must be application/scim+json".into()),
        (_,"invalid-json"|"wrong-type"|"bad-json")=>("invalidSyntax","Invalid JSON body".into()),
        (_,"too-large")=>("","Request body exceeds the 1 MiB SCIM limit".into()),
        (_,"no-external")=>(invalid,"externalId is required as the immutable SCIM subject".into()),
        ("users-create","foreign")=>("","Failed to create user".into()),
        ("users-create"|"users-put","invalid")=>(invalid,"userName is required".into()),
        ("users-get","foreign")=>(invalid,format!("User {} not found",w.alice)),
        ("users-get","missing")=>(invalid,"User 999999999 not found".into()),
        ("users-patch"|"users-put"|"users-delete","foreign"|"missing")=>{
            let id=if label=="missing"{999999999}else if action=="users-delete"{w.bob}else{w.alice};
            (invalid,format!("User {id} is not managed by this SCIM source"))
        }
        (_,"hard")=>("mutability","hard delete is unavailable for normalized identities; use an identity transition so the subject tombstone is retained".into()),
        (_,"mismatch")=>("uniqueness","externalId is immutable for this SCIM source".into()),
        ("users-patch","invalid")=>(invalid,"Unsupported PATCH operation: move".into()),
        ("groups-patch","invalid")=>(invalid,"Unsupported PATCH operation: copy".into()),
        ("groups-patch","bad-path")=>("invalidPath","Unsupported PATCH path: externalId".into()),
        ("users-patch","bad-path")=>("invalidPath","Unsupported PATCH path: nickName".into()),
        (_,"null-active"|"object-active")=>(invalid,"Invalid value for active".into()),
        (_,"remove-active")=>("noTarget","Cannot remove required attribute: active".into()),
        (_,"members-unavailable"|"bad-user-row"|"bad-group-row"|"bad-member-row")=>("","Query failed".into()),
        ("groups-create","invalid")=>(invalid,"displayName is required".into()),
        ("groups-create","foreign"|"unknown-member")=>("","Failed to create group".into()),
        ("groups-patch","unknown-member")=>("","PATCH failed".into()),
        (_,"invalid"|"bad-id") if action.starts_with("groups-")=>(invalid,"Invalid group ID".into()),
        (_,"invalid"|"bad-id")=>(invalid,"Invalid user ID".into()),
        (_,"foreign"|"repeat") if action.starts_with("groups-")=>(invalid,format!("Group {} not found",w.group_a)),
        _=>panic!("unknown SCIM error {action} {label}")
    };
    let mut result =
        json!({"schemas":[format!("{API}:Error")],"status":status.to_string(),"detail":detail});
    if !kind.is_empty() {
        result["scimType"] = json!(kind);
    }
    result
}
fn user(row: &Value, created: &str, updated: &str, by_email: bool) -> Value {
    let id = row["id"].to_string();
    let mut name = json!({"formatted":format!("{} {}",row["first"].as_str().unwrap_or(""),row["last"].as_str().unwrap_or(""))});
    for (key, col) in [("givenName", "first"), ("familyName", "last")] {
        if !row[col].is_null() {
            name[key] = row[col].clone();
        }
    }
    let mut phone = json!({"type":"work"});
    if !row["phone"].is_null() {
        phone["value"] = row["phone"].clone();
    }
    let mut resource = json!({"schemas":[format!("{CORE}:User"),ENTERPRISE],"id":id,"externalId":row["subject"],
        "userName":row[if by_email{"email"}else{"username"}],"displayName":row["display"],"name":name,"active":row["enabled"],
        "emails":[{"value":row["email"],"type":"work","primary":true}],"phoneNumbers":[phone],
        "meta":{"resourceType":"User","created":created,"lastModified":updated,"location":format!("/scim/v2/Users/{id}")}});
    if !row["title"].is_null() {
        resource["title"] = row["title"].clone();
    }
    resource
}

fn table(rows: &Value) -> Result<&[Value], BoxError> {
    rows.as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| "expected row set".into())
}
fn find(rows: &Value, key: &str, id: &Value) -> Result<Value, BoxError> {
    table(rows)?
        .iter()
        .find(|r| r[key] == *id)
        .cloned()
        .ok_or_else(|| format!("missing row for {key}").into())
}
fn group(row: &Value, users: &Value, new: bool) -> Result<Value, BoxError> {
    let id = row["id"].to_string();
    let mut resource = json!({"schemas":[format!("{CORE}:Group")],"id":id,"externalId":row["external"],"displayName":row["display"],
        "meta":{"resourceType":"Group","location":format!("/scim/v2/Groups/{id}")}});
    if !new {
        resource["meta"]["created"] = json!("2026-10-01T12:00:06Z");
    }
    let mut members = Vec::new();
    for name in table(&row["members"])? {
        let u = find(users, "subject", name)?;
        members.push(json!({"value":name,"display":u["display"],"type":"User","$ref":format!("/scim/v2/Users/{}",u["id"])}));
    }
    if !members.is_empty() {
        resource["members"] = json!(members);
    }
    Ok(resource)
}

fn list(resources: &[Value], total: usize, page: bool) -> Value {
    json!({"schemas":[format!("{API}:ListResponse")],"startIndex":if page{2}else{1},"itemsPerPage":resources.len(),"totalResults":total,"Resources":resources})
}

fn known_user(state: &Value, w: &World, id: i64) -> Result<Value, BoxError> {
    let offset = if id == w.alice {
        0
    } else if id == w.bob {
        2
    } else {
        4
    };
    let time = |n| format!("2026-10-01T12:00:0{n}Z");
    Ok(user(
        &find(&state["users"], "id", &json!(id))?,
        &time(offset),
        &time(offset + 1),
        false,
    ))
}

fn new_id(body: &Value) -> Result<i64, BoxError> {
    let id = body["id"].as_str().ok_or("SCIM id")?.parse::<i64>()?;
    if id <= 0 {
        return Err("SCIM id must be positive".into());
    }
    Ok(id)
}
fn mutation_time(body: &Value, key: &str, from: i64, until: i64) -> Result<String, BoxError> {
    let wire = body["meta"][key].as_str().ok_or("SCIM instant")?;
    let time = wire.parse::<jiff::Timestamp>()?;
    if time.as_second() < from
        || time.as_second() > until
        || wire.len() != 20
        || !wire.ends_with('Z')
    {
        return Err("SCIM time outside request".into());
    }
    Ok(wire.to_string())
}
fn add(rows: &mut Value, value: Value, field: &str) -> Result<(), BoxError> {
    let rows = rows.as_array_mut().ok_or("table")?;
    rows.push(value);
    rows.sort_by(|a, b| {
        a["source"]
            .as_i64()
            .cmp(&b["source"].as_i64())
            .then_with(|| a[field].as_str().cmp(&b[field].as_str()))
    });
    Ok(())
}

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub async fn run(action: &str, kind: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    run_inner(action, kind).await
}

async fn run_inner(action: &str, label: &str) -> Result<(), BoxError> {
    let Some(db) = Db::for_case("scim-http") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let unique: String = owner
        .query_one("SELECT replace(gen_random_uuid()::text,'-','')", &[])
        .await?
        .get(0);
    let domain = format!("scim-{unique}.test");
    let domain_id: i64 = owner
        .query_one(
            "INSERT INTO domains(name,is_local) VALUES($1,TRUE) RETURNING id",
            &[&domain],
        )
        .await?
        .get(0);
    // Group ids must never coincide with user ids in recorded bodies.
    owner.batch_execute("SELECT setval('distribution_groups_id_seq', GREATEST((SELECT last_value FROM distribution_groups_id_seq), 5000000))").await?;
    let (src_a, gen_a) = source(&owner, &format!("scim:fixture-a-{unique}")).await?;
    let (src_b, gen_b) = source(&owner, &format!("scim:fixture-b-{unique}")).await?;
    let email = |n: &str| format!("{n}-{unique}@{domain}");
    let alice = provision(
        &owner,
        src_a,
        gen_a,
        "ext-alice",
        &email("alice"),
        ("Alice <A>", "Alice", "Anderson"),
        "",
    )
    .await?;
    let bob = provision(
        &owner,
        src_a,
        gen_a,
        "ext-bob",
        &email("bob"),
        ("Bob B", "Bob", "Brown"),
        "",
    )
    .await?;
    let carol = provision(
        &owner,
        src_b,
        gen_b,
        "ext-carol",
        &email("carol"),
        ("Carol C", "Carol", "Clark"),
        "",
    )
    .await?;
    let group_a: i64 = owner
        .query_one(
            "SELECT scim_upsert_group($1,$2,'ext-group-a','Team <A>')",
            &[&src_a, &gen_a],
        )
        .await?
        .get(0);
    owner
        .execute(
            "SELECT scim_apply_group_members($1,$2,'ext-group-a',ARRAY['ext-alice'],TRUE)",
            &[&src_a, &gen_a],
        )
        .await?;
    let group_b: i64 = owner
        .query_one(
            "SELECT scim_upsert_group($1,$2,'ext-group-b','Team B')",
            &[&src_b, &gen_b],
        )
        .await?
        .get(0);
    owner
        .execute(
            "SELECT scim_apply_group_members($1,$2,'ext-group-b',ARRAY['ext-carol'],TRUE)",
            &[&src_b, &gen_b],
        )
        .await?;
    owner
        .batch_execute(&format!(
            "BEGIN; SET LOCAL session_replication_role=replica; \
             UPDATE users SET created_at='2026-10-01T12:00:00Z',updated_at='2026-10-01T12:00:01.25Z' WHERE id={alice}; \
             UPDATE users SET created_at='2026-10-01T12:00:02Z',updated_at='2026-10-01T12:00:03Z' WHERE id={bob}; \
             UPDATE users SET created_at='2026-10-01T12:00:04Z',updated_at='2026-10-01T12:00:05Z' WHERE id={carol}; \
             UPDATE distribution_groups SET created_at='2026-10-01T12:00:06Z' WHERE id IN ({group_a},{group_b}); COMMIT;"
        ))
        .await?;
    // Tokens: one per case shape, all secrets random per run.
    let mut tokens = vec![];
    let mut token_ids = vec![];
    for (tok, source_id, key, policy, expires, legacy) in [
        (
            Tok::A,
            src_a,
            format!("scim:fixture-a-{unique}"),
            "soft",
            None,
            false,
        ),
        (
            Tok::Hard,
            src_a,
            format!("scim:fixture-a-{unique}"),
            "hard",
            None,
            false,
        ),
        (
            Tok::B,
            src_b,
            format!("scim:fixture-b-{unique}"),
            "soft",
            None,
            false,
        ),
        (
            Tok::Expired,
            src_a,
            format!("scim:fixture-a-{unique}"),
            "soft",
            Some("2020-01-01T00:00:00Z"),
            false,
        ),
        (
            Tok::Legacy,
            src_a,
            format!("scim:fixture-a-{unique}"),
            "soft",
            None,
            true,
        ),
    ] {
        let secret = hex(&Sha256::digest(format!("{unique}-{tok:?}").as_bytes()));
        let hash = bcrypt::hash(&secret, 4)?;
        let name = format!("{tok:?}-{unique}");
        if legacy {
            owner
                .execute("INSERT INTO scim_tokens(name,token_hash,deletion_policy,created_by,source_id) VALUES($1,$2,$3,'oracle',$4)", &[&name, &hash, &policy, &source_id])
                .await?;
        } else {
            let lookup = hex(&Sha256::digest(secret.as_bytes()));
            owner
                .execute(
                    "SELECT scim_token_create($1,$2,$3,$4::text::timestamptz,$5,'oracle',$6)",
                    &[&key, &name, &hash, &expires, &policy, &lookup],
                )
                .await?;
        }
        tokens.push((tok, secret));
        token_ids.push(name);
    }
    let world = World {
        unique: unique.clone(),
        domain: domain.clone(),
        src_a,
        gen_a,
        src_b,
        gen_b,
        alice,
        bob,
        carol,
        group_a,
        group_b,
        tokens,
    };
    let sources = [src_a, src_b];
    let audit_start: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);

    let result = async {
        let case = spec(action, label, &world);
        if (action, label) == ("users-list", "success") {
            // Exercise teardown with a local authority that has no source_id to sweep.
            owner
                .execute(
                    "INSERT INTO identity_attribute_authority(user_id,field,authority_kind) \
                     VALUES ($1,'manager_id','local')",
                    &[&alice],
                )
                .await?;
        }
        // Groups use the primary domain or the first local domain, independent of user emails.
        let group_domain: Option<String> = if action == "groups-create" && case.status == 201 {
            owner
                .query_one(
                    "SELECT COALESCE((SELECT name FROM domains WHERE is_primary), \
                                     (SELECT name FROM domains WHERE is_local LIMIT 1))",
                    &[],
                )
                .await?
                .try_get(0)?
        } else {
            None
        };
        let calls: Arc<Mutex<Vec<Value>>> = Arc::default();
        let sink = calls.clone();
        let authserver = common::fake_upstream(move |req| {
                let sink = sink.clone();
                async move {
                    let (parts, body) = req.into_parts();
                    use http_body_util::BodyExt;
                    let bytes = body.collect().await.map(|b| b.to_bytes()).unwrap_or_default();
                    sink.lock().unwrap().push(json!({
                        "method": parts.method.as_str(),
                        "path": parts.uri.path(),
                        "authorization": parts.headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or(""),
                        "content_type": parts.headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or(""),
                        "body": String::from_utf8_lossy(&bytes),
                    }));
                    Response::new(common::full(""))
                }
            })
            .await;
        let dsn = db.app.as_deref().ok_or("SCIM requires app credential")?;
        let mk = |dsn: &str| -> Result<AppPool, BoxError> {
            Ok(setjoin_pg::AppPool::from_dsn(dsn, 4)
                .map_err(|e| e.0)?
                .with_audit_keys("22".repeat(32), String::new()))
        };
        let adapter = ScimRoute {
            exec: mk(dsn)?,
            worker: setjoin_pg::WorkerPool::from_dsn(&db.dsn, 4)
                .map_err(|e| e.0)?
                .with_audit_keys("22".repeat(32), String::new()),
            keys: Arc::new(common::recovery_keys()),
            issuer: "mailserver".into(),
            authserver_url: format!("http://{authserver}"),
            internal_key: INTERNAL_KEY.into(),
            authority: None,
        };

        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::default().with(adapter),
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));

        let send = |request: &spec::Request| {
            let mut builder = Request::builder()
                .method(request.method)
                .uri(&request.target)
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header("x-request-id", admin::REQUEST);
            if let Some(ct) = &request.content_type {
                builder = builder.header("content-type", ct.as_str());
            }
            match &request.auth {
                spec::Auth::Token(tok) => {
                    builder = builder.header(
                        "authorization",
                        format!("Bearer {}", world.token(*tok).unwrap_or("missing")),
                    );
                }
                spec::Auth::Raw(value) => builder = builder.header("authorization", value.as_str()),
                spec::Auth::None => {}
            }
            let request = builder.body(common::full(request.body.clone()));
            async move { Ok::<_, BoxError>(common::send(address, request?).await) }
        };

        for attempt in 0..=usize::from(label == "repeat") {
            let again = attempt > 0;
            let status = if action == "groups-delete" && label == "repeat" && !again {
                204
            } else {
                case.status
            };
            let mut expected = snapshot(&owner, &sources).await?;
            let recent = owner
                .query_one(
                    "SELECT coalesce(max(id),0) FROM session_revocations WHERE user_id=$1",
                    &[&bob],
                )
                .await?
                .get::<_, i64>(0);
            let window = admin::Window::open(&db, &owner).await?;
            let from = jiff::Timestamp::now().as_second();
            // Only the private test database has a temporarily unavailable or mistyped column.
            let change = match label {
                "members-unavailable" => Some((
                    "ALTER TABLE distribution_group_members RENAME COLUMN group_id TO unavailable_group_id",
                    "ALTER TABLE distribution_group_members RENAME COLUMN unavailable_group_id TO group_id",
                )),
                "bad-user-row" | "bad-member-row" => Some((
                    "ALTER TABLE user_identity_links RENAME COLUMN external_subject TO saved_subject; \
                     ALTER TABLE user_identity_links ADD COLUMN external_subject integer DEFAULT 1",
                    "ALTER TABLE user_identity_links DROP COLUMN external_subject; \
                     ALTER TABLE user_identity_links RENAME COLUMN saved_subject TO external_subject",
                )),
                "bad-group-row" => Some((
                    "ALTER TABLE distribution_groups RENAME COLUMN scim_external_id TO saved_scim_id; \
                     ALTER TABLE distribution_groups ADD COLUMN scim_external_id integer DEFAULT 1",
                    "ALTER TABLE distribution_groups DROP COLUMN scim_external_id; \
                     ALTER TABLE distribution_groups RENAME COLUMN saved_scim_id TO scim_external_id",
                )),
                _ => None,
            };
            let response = common::with_read_fixture(&owner, change, send(&case.request)).await??;
            let reply = admin::Reply::read(response).await?;
            let until = jiff::Timestamp::now().as_second();
            wait_effects(&owner, &sources, &calls, &case).await?;
            let window = window.collect().await?;
            let after = snapshot(&owner, &sources).await?;
            let mut audits = vec![];
            let mut notices = vec![];
            let mut location = None;
            let w = &world;
            if let spec::Auth::Token(token @ (Tok::A | Tok::B | Tok::Hard)) = &case.request.auth {
                let name = format!("{token:?}");
                check::row_mut(&mut expected["tokens"], "name", &json!(name))?["used"] = json!(true);
            }
            check::reply(
                reply.status,
                &reply.headers,
                &reply.bytes,
                status,
                (status != 204).then_some("application/scim+json"),
            )?;
            let body = if status == 204 {
                Value::Null
            } else {
                reply.json()?
            };
            let value = if status >= 400 {
                refusal(action, label, status, w)
            } else {
                match action {
                    "sp" => service(),
                    "users-get" => known_user(&expected, w, alice)?,
                    "users-list" => {
                        let ids = match label {
                            "foreign" => vec![carol],
                            "filter-eq" | "filter-id" => vec![alice],
                            "filter-sw" | "filter-co" | "page" | "sync" => vec![bob],
                            "filter-empty" => vec![],
                            _ => vec![alice, bob],
                        };
                        if label == "sync" {
                            use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
                            let token = URL_SAFE_NO_PAD.encode(format!(
                                r#"{{"sourceId":"{src_a}","updatedAt":"2026-10-01T12:00:03Z","id":"{bob}"}}"#
                            ));
                            location = Some(format!("/scim/v2/Users?syncToken={token}"));
                        }
                        let resources = ids
                            .iter()
                            .map(|id| known_user(&expected, w, *id))
                            .collect::<Result<Vec<_>, _>>()?;
                        list(
                            &resources,
                            if label == "page" { 2 } else { resources.len() },
                            label == "page",
                        )
                    }
                    "users-create" => {
                        let id = new_id(&body)?;
                        let name = match label {
                            "json-content-type" => "new-json",
                            "disabled-on-create" => "new-off",
                            _ => "new-one",
                        };
                        let username = format!("{name}-{}", w.unique);
                        let address = format!("{username}@{}", w.domain);
                        let row = json!({"department":null,"display":"New <Person>","email":address,"enabled":label!="disabled-on-create","first":"New",
                            "id":id,"last":"Person","phone":"555","source":src_a,"state":"active","subject":name,"title":"Analyst","username":username});
                        let now = mutation_time(&body, "created", from, until)?;
                        if !again {
                            add(&mut expected["users"], row.clone(), "subject")?;
                            let mb:i64=owner.query_one("SELECT m.id FROM mailboxes m JOIN users u ON u.id=m.user_id WHERE m.user_id=$1 AND u.domain_id=$2 AND m.is_primary",&[&id,&domain_id]).await?.get(0);
                            let mut entry = admin::audit(0, "account_provision", "user", id);
                            entry["user_id"] = Value::Null;
                            entry["notes"] = json!("scim");
                            entry["after_state"] = json!({"domain_id":domain_id,"email":address,"guest":false,"mailbox_id":mb,"sync_source":"scim"});
                            audits.push(entry);
                            if case.welcome == 1 {
                                expected["welcome"] = json!([{"user":id,"subject":"Welcome to SetJoin — Your New Email Is Ready","from":format!("noreply@{}",w.domain),
                                    "to":[{"email":address,"name":""}],"raw_ref":format!("system:welcome:{id}")}]);
                            }
                        } else {
                            check::same(
                                "repeated user",
                                &row,
                                &find(&expected["users"], "subject", &json!(name))?,
                            )?;
                        }
                        user(&row, &now, &now, true)
                    }
                    "users-put" | "users-patch" => {
                        let replace = action == "users-put";
                        let target = if matches!(label, "disable" | "deactivate") {
                            bob
                        } else {
                            alice
                        };
                        let row = check::row_mut(&mut expected["users"], "id", &json!(target))?;
                        if replace {
                            row["display"] = if label == "disable" {
                                row["email"].clone()
                            } else {
                                json!("Alice Replaced")
                            };
                            row["first"] = json!((label == "success").then_some("Alicia"));
                            row["last"] = json!((label == "success").then_some("Anderson"));
                            row["phone"] = Value::Null;
                            row["title"] = json!((label == "success").then_some("Lead"));
                            row["enabled"] = json!(label != "disable");
                        } else {
                            match label {
                                "success" | "repeat" => {
                                    row["display"] = json!("Alice P");
                                    if label == "success" {
                                        row["first"] = json!("Al");
                                        row["title"] = json!("CTO");
                                    }
                                }
                                "deactivate" => row["enabled"] = json!(false),
                                "department" => row["department"] = json!("Platform"),
                                "emails-phones" => {
                                    row["email"] = json!("alice.new@example.test");
                                    row["phone"] = json!("777");
                                }
                                "remove-title" => row["title"] = Value::Null,
                                "empty-ops" => {}
                                _ => return Err("unexpected user patch".into()),
                            }
                        }
                        let updated = mutation_time(&body, "lastModified", from, until)?;
                        let created = if replace {
                            updated.as_str()
                        } else if target == alice {
                            "2026-10-01T12:00:00Z"
                        } else {
                            "2026-10-01T12:00:02Z"
                        };
                        user(row, created, &updated, replace)
                    }
                    "users-delete" => {
                        check::row_mut(&mut expected["users"], "id", &json!(bob))?["enabled"] =
                            json!(false);
                        Value::Null
                    }
                    "groups-get" => group(
                        &find(&expected["groups"], "id", &json!(group_a))?,
                        &expected["users"],
                        false,
                    )?,
                    "groups-list" => {
                        let mut groups = vec![];
                        if label != "page" {
                            let id = if label == "foreign" { group_b } else { group_a };
                            groups.push(group(
                                &find(&expected["groups"], "id", &json!(id))?,
                                &expected["users"],
                                false,
                            )?);
                        }
                        list(&groups, 1, label == "page")
                    }
                    "groups-create" => {
                        let id = new_id(&body)?;
                        let members = if label == "success" {
                            json!(["ext-alice", "ext-bob"])
                        } else {
                            json!(["ext-alice"])
                        };
                        let domain = group_domain.as_deref().ok_or("missing SCIM group domain")?;
                        let row = json!({
                            "id": id,
                            "display": if label == "rls-members" { "T" } else { "New <Team>" },
                            "email": format!("new-team-s{src_a}@{domain}"),
                            "external": "new-team",
                            "members": members,
                            "source": src_a
                        });
                        if again {
                            check::same(
                                "repeated group",
                                &row,
                                &find(&expected["groups"], "id", &json!(id))?,
                            )?;
                        } else {
                            add(&mut expected["groups"], row.clone(), "external")?;
                        }
                        group(&row, &expected["users"], true)?
                    }
                    "groups-patch" => {
                        let row = check::row_mut(&mut expected["groups"], "id", &json!(group_a))?;
                        if label == "success" {
                            row["display"] = json!("Team Renamed");
                        }
                        row["members"] = match label {
                            "remove-members" => json!([]),
                            "replace-members" => json!(["ext-bob"]),
                            _ => json!(["ext-alice", "ext-bob"]),
                        };
                        let saved = row.clone();
                        group(&saved, &expected["users"], false)?
                    }
                    "groups-delete" => {
                        expected["groups"]
                            .as_array_mut()
                            .ok_or("groups")?
                            .retain(|row| row["id"] != group_a);
                        Value::Null
                    }
                    _ => return Err("unknown SCIM method".into()),
                }
            };
            let extra = location
                .as_deref()
                .map(|v| ("location", v))
                .into_iter()
                .collect::<Vec<_>>();
            check::api_headers(&reply.headers, admin::REQUEST, &extra)?;
            check::same("SCIM document", &value, &body)?;
            let revoked=owner.query("SELECT jsonb_build_object('scope',scope,'user_id',user_id,'not_before',not_before,'jti',jti,'family_id',family_id,'expires_at',expires_at)::text,scope='all' AND jti IS NULL AND family_id IS NULL AND expires_at>not_before FROM session_revocations WHERE user_id=$1 AND id>$2",&[&bob,&recent]).await?;
            if revoked.len() != case.revokes {
                return Err("SCIM revocation count".into());
            }
            if case.revokes == 1 {
                let mut entry = admin::audit(0, "revoke_user_sessions", "user", bob);
                entry["user_id"] = Value::Null;
                if !revoked[0].get::<_, bool>(1) {
                    return Err("invalid revocation scope".into());
                }
                entry["after_state"] = serde_json::from_str(&revoked[0].get::<_, String>(0))?;
                window
                    .timestamp(&entry["after_state"]["not_before"])
                    .await?;
                audits.push(entry);
                notices.push(json!({"method":"POST","path":"/auth/scim/disable","authorization":format!("Bearer {INTERNAL_KEY}"),"content_type":"application/json","body":json!({"user_id":bob}).to_string()}));
            }
            let received = std::mem::take(&mut *calls.lock().unwrap());
            check::same("SCIM calls", &json!(notices), &json!(received))?;
            check::same("provisioned rows", &expected, &after)?;
            window.verify(&audits, &[])?;
        }

        let metrics = common::send(
            address,
            Request::get("/_gateway/metrics").body(common::full(""))?,
        )
        .await;
        let text = String::from_utf8(common::body_bytes(metrics).await.to_vec())?;
        if !setjoin_conformance::active_metrics(&text) {
            return Err("invalid host metrics".into());
        }
        server.abort();
        Ok::<_, BoxError>(())
    }
    .await;
    cleanup(&owner, &world, &sources, audit_start, &token_ids, domain_id).await?;
    result
}
async fn wait_effects(
    owner: &tokio_postgres::Client,
    sources: &[i64],
    calls: &Arc<Mutex<Vec<Value>>>,
    case: &spec::Case,
) -> Result<(), BoxError> {
    let wait_usage = matches!(
        case.request.auth,
        spec::Auth::Token(Tok::A | Tok::B | Tok::Hard)
    );
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(6);
    loop {
        let welcomed: i64 = owner
            .query_one("SELECT count(*) FROM messages m JOIN mailboxes mb ON mb.id=m.mailbox_id WHERE m.raw_ref LIKE 'system:welcome:%' AND mb.user_id IN (SELECT user_id FROM user_identity_links WHERE source_id=ANY($1) AND external_subject LIKE 'new-%')", &[&sources])
            .await?
            .get(0);
        let usage_updated = if wait_usage {
            owner
                .query_one(
                    "SELECT EXISTS(SELECT 1 FROM scim_tokens WHERE source_id=ANY($1) AND last_used_at IS NOT NULL)",
                    &[&sources],
                )
                .await?
                .get::<_, bool>(0)
        } else {
            true
        };
        let need = case.welcome;
        if (welcomed >= need as i64 && usage_updated && calls.lock().unwrap().len() >= case.revokes)
            || tokio::time::Instant::now() >= deadline
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    Ok(())
}

async fn cleanup(
    owner: &tokio_postgres::Client,
    world: &World,
    sources: &[i64],
    audit_start: i64,
    token_names: &[String],
    domain: i64,
) -> Result<(), BoxError> {
    let users: Vec<i64> = owner
        .query(
            "SELECT user_id FROM user_identity_links WHERE source_id=ANY($1)",
            &[&sources],
        )
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    owner
        .execute(
            "DELETE FROM scim_tokens WHERE name=ANY($1)",
            &[&token_names],
        )
        .await?;
    for group in owner
        .query(
            "SELECT id FROM distribution_groups WHERE scim_source_id=ANY($1)",
            &[&sources],
        )
        .await?
    {
        let id: i64 = group.get(0);
        let (src, generation): (i64, i64) = owner.query_one("SELECT scim_source_id, (SELECT generation FROM identity_sources WHERE id=scim_source_id) FROM distribution_groups WHERE id=$1", &[&id]).await.map(|r| (r.get(0), r.get(1)))?;
        owner
            .execute(
                "SELECT scim_delete_group($1,$2,$3)",
                &[&src, &generation, &id],
            )
            .await?;
    }
    let mailboxes: Vec<i64> = owner
        .query("SELECT id FROM mailboxes WHERE user_id=ANY($1)", &[&users])
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    // Membership rows go before users/mailboxes: an orphan row breaks the backup restore.
    owner
        .execute(
            "DELETE FROM distribution_group_members WHERE mailbox_id=ANY($1) \
             OR group_id IN (SELECT id FROM distribution_groups WHERE scim_source_id=ANY($2))",
            &[&mailboxes, &sources],
        )
        .await?;
    owner
        .batch_execute(&format!(
            "BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{audit_start}; \
             DELETE FROM mailbox_audit_log WHERE mailbox_id=ANY(ARRAY[{}]::bigint[]); COMMIT;",
            mailboxes.iter().map(i64::to_string).collect::<Vec<_>>().join(",")
        ))
        .await?;
    // The purge guard checks retention tags before the foreign key cascade runs.
    owner
        .execute(
            "DELETE FROM message_retention_tags t USING messages m \
             WHERE t.message_id = m.id AND t.received_at = m.received_at \
             AND m.mailbox_id = ANY($1)",
            &[&mailboxes],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM messages WHERE mailbox_id=ANY($1)",
            &[&mailboxes],
        )
        .await?;
    // Source-owned rows first (generic over every table that references the source).
    for row in owner
        .query("SELECT c.conrelid::regclass::text, a.attname FROM pg_constraint c JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=ANY(c.conkey) WHERE c.confrelid='identity_sources'::regclass AND c.contype='f'", &[])
        .await?
    {
        let (table, column): (String, String) = (row.get(0), row.get(1));
        owner
            .batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM {table} WHERE {column}=ANY(ARRAY[{},{}]::bigint[]); COMMIT;", sources[0], sources[1]))
            .await?;
    }
    // Ordinary deletes: the mailbox/user cascades (folders, journals, claims, lifecycle rows)
    // run, so no orphan survives to break the mailctl backup restore (#421).
    let user_ids = users
        .iter()
        .map(i64::to_string)
        .collect::<Vec<_>>()
        .join(",");
    owner
        .batch_execute(&format!(
            "BEGIN; SET LOCAL session_replication_role=replica; \
             DELETE FROM identity_link_events WHERE user_id=ANY(ARRAY[{user_ids}]::bigint[]) \
             OR actor_user_id=ANY(ARRAY[{user_ids}]::bigint[]) \
             OR link_id IN (SELECT id FROM user_identity_links WHERE user_id=ANY(ARRAY[{user_ids}]::bigint[])); \
             DELETE FROM identity_source_inbox i WHERE i.applied_event_id IS NOT NULL \
             AND NOT EXISTS (SELECT 1 FROM identity_link_events e WHERE e.id=i.applied_event_id); \
             COMMIT;"
        ))
        .await?;
    owner
        .batch_execute(&format!(
            "BEGIN; DELETE FROM message_trace WHERE details->>'mailbox_id' IN (SELECT id::text FROM mailboxes WHERE user_id=ANY(ARRAY[{user_ids}]::bigint[])); \
             DELETE FROM mailboxes WHERE user_id=ANY(ARRAY[{user_ids}]::bigint[]); \
             DELETE FROM identity_attribute_authority WHERE user_id=ANY(ARRAY[{user_ids}]::bigint[]); \
             DELETE FROM users WHERE id=ANY(ARRAY[{user_ids}]::bigint[]); COMMIT;"
        ))
        .await?;
    owner
        .batch_execute(&format!(
            "BEGIN; SET LOCAL session_replication_role=replica; \
             DELETE FROM identity_sources WHERE id=ANY(ARRAY[{},{}]::bigint[]); COMMIT;",
            sources[0], sources[1],
        ))
        .await?;
    owner
        .execute("DELETE FROM domains WHERE id=$1", &[&domain])
        .await?;
    let _ = world;
    Ok(())
}
