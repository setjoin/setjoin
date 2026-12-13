//! CardDAV cases run against both fixture accounts and their live database.
use crate::calendar_mail_checks::{clock, Reply, Window};
use crate::common::{self, BoxError};
use crate::dav_checks::{receipts, Delta, Watch};
use crate::dav_live::{self, RequestData};
use hyper::Request;
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::{net::SocketAddr, sync::Arc};
use tokio_postgres::Client;

pub mod accounting;
mod checks;
mod effects;
mod faults;
mod session;
mod spec;
mod vcard;

pub(super) async fn fixture_route(
    db: &Db,
    exec: setjoin_pg::AppPool,
    keys: Arc<setjoin_authz::jwks::Jwks>,
    basic: setjoin_http_adapters::dav_auth::DavBasicAuth,
) -> Result<setjoin_http_adapters::carddav::CardDavRoute<setjoin_authz::jwks::Jwks>, BoxError> {
    let worker = common::patient_worker(db.worker_dsn(), 4)?;
    let tx = common::tx_factory(&exec, Some(&worker));
    let gate = common::dav_policy_gate(
        &tx,
        keys.clone(),
        "mailserver",
        &basic,
        common::loaded_denylist(db).await?,
    );
    Ok(
        setjoin_http_adapters::carddav::CardDavRoute::new(exec, keys, "mailserver".into())
            .with_tx_factory(tx)
            .with_policy_gate(gate)
            .with_basic_auth(basic)
            .with_worker(worker),
    )
}

pub(super) static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const BOOK: i64 = 994271;
const OTHER: i64 = 994272;

struct Driver<'a> {
    db: &'a Db,
    owner: &'a Client,
    a: &'a fixture::Account,
    b: &'a fixture::Account,
    address: SocketAddr,
}

impl Driver<'_> {
    async fn exchange(
        &self,
        request: &RequestData,
        route: &str,
        label: &str,
        fault: Option<&str>,
    ) -> Result<Reply, BoxError> {
        let actor = if label == "peer" {
            self.b.user
        } else {
            self.a.user
        };
        let watch = Watch::start(
            self.owner,
            self.db,
            "contact",
            self.a.mailbox,
            self.b.mailbox,
        )
        .await?;
        let mut expected = self.snapshot().await?;
        let start = clock(self.owner).await?;
        let reply = request.send(self.address, actor).await?;
        let window = Window(start, clock(self.owner).await?);
        let after = self.snapshot().await?;
        let call = checks::Call {
            route,
            label,
            fault,
            request,
            window: &window,
            after: &after,
            a: self.a,
            b: self.b,
        };
        let mut changes = Delta::default();
        call.verify(&reply, &mut expected, &mut changes)?;
        // Require the ordinary comparisons to catch each injected fault.
        // A different error still fails the case and runs fixture cleanup.
        let state = check::same("CardDAV", &expected, &after);
        match (fault, state) {
            (Some("double-bump"), Err(mismatch))
                if mismatch == "CardDAV.books[0].jmap_state differs" => {}
            (Some("double-bump"), Ok(())) => {
                return Err("extra DAV state increment went undetected".into())
            }
            (_, result) => result?,
        }
        let effects = watch.finish(self.owner, &window, changes).await;
        match (fault, effects) {
            (Some("no-audit"), Err(error)) if error.to_string() == "expected 1 audits, got 0" => {}
            (Some("no-audit"), Ok(())) => return Err("missing DAV audit went undetected".into()),
            (Some("no-notify"), Err(error))
                if error.to_string() == "notifications expected 1 items, got 0" => {}
            (Some("no-notify"), Ok(())) => {
                return Err("missing DAV notification went undetected".into())
            }
            (_, result) => result?,
        }
        Ok(reply)
    }
}

pub async fn run(route: &str, label: &str, fault: Option<&'static str>) -> Result<(), BoxError> {
    let _lock = SERIAL.lock().await;
    let Some(mut db) = Db::for_case("cal5-http") else {
        return Ok(());
    };
    let owner = std::sync::Arc::new(db.connect().await?);
    for (table, floor) in [("users", 2_000_000), ("mailboxes", 3_000_000)] {
        owner.batch_execute(&format!("SELECT setval(pg_get_serial_sequence('{table}','id'),greatest({floor},(SELECT last_value FROM {table}_id_seq)))")).await?;
    }
    let a = fixture::account(&owner, "cal5-owner").await?;
    let b = fixture::account(&owner, "cal5-other").await?;
    let audit_level: String = owner
        .query_one("SELECT level FROM audit_policy WHERE id=1", &[])
        .await?
        .get(0);
    let saved=owner.query("SELECT key,enabled FROM feature_toggles WHERE key IN ('feature.carddav','feature.gal_carddav')",&[]).await?;
    let mut photo_owner = None;
    let mut department = None;
    let mut guest_user = None;
    let receipt_ids = receipts(&owner).await?;
    let mut restore = vec![];
    let result = async {
        owner.batch_execute(&format!("UPDATE feature_toggles SET enabled=true WHERE key IN ('feature.carddav','feature.gal_carddav'); DELETE FROM addressbooks WHERE mailbox_id IN ({},{}); INSERT INTO addressbooks(id,mailbox_id,name,description) VALUES({BOOK},{},'CAL5 Owner','Personal & shared'),({OTHER},{},'CAL5 Other','Foreign'); SELECT setval(pg_get_serial_sequence('addressbooks','id'),greatest(995000,(SELECT last_value FROM addressbooks_id_seq)))",a.mailbox,b.mailbox,a.mailbox,b.mailbox)).await?;
        if matches!(
            route,
            "get" | "query" | "multiget" | "sync" | "put-update" | "delete"
        ) || (route == "propfind"
            && !matches!(
                label,
                "success" | "cross-tenant" | "invalid-input" | "gal-off"
            ))
            || (route == "put" && matches!(label, "if-none" | "if-match-good"))
        {
            let uid = if matches!(route, "put" | "put-update" | "delete") {
                "cal5-write"
            } else {
                "cal5-contact"
            };
            let foreign_uid = if route == "multiget" && label == "cross-tenant" {
                "cal5-foreign"
            } else {
                uid
            };
            owner.batch_execute(&format!("INSERT INTO contacts(id,addressbook_id,vcard_uid,display_name,first_name,last_name,company,job_title,department,notes,emails,phones,addresses,urls,categories,birthday,anniversary,etag,updated_at) VALUES(2,{BOOK},'{uid}','CAL5 café, planning','Alice','Owner','Setjoin','Engineer','Platform','first\nsecond','[{{\"Type\":\"WORK\",\"Value\":\"alice@example.test\"}}]','[{{\"Type\":\"WORK\",\"Value\":\"+15550100\"}}]','[{{\"Type\":\"HOME\",\"Street\":\"One; Street\",\"City\":\"Paris\",\"Code\":\"75001\"}}]','[{{\"Type\":\"WORK\",\"Value\":\"https://example.test\"}}]',ARRAY['Friends','Work'],'2000-02-29','2020-03-04','cal5-etag','2100-01-02T03:04:05Z'),(3,{OTHER},'{foreign_uid}','Foreign private contact','','','','','','','[]','[]','[]','[]','{{}}',NULL,NULL,'other-etag','2100-01-02T03:04:05Z')")).await?;
        }
        if label == "typed" {
            owner.batch_execute(r#"UPDATE contacts SET emails='[{"type":"work","address":"alice@example.test"}]',
                phones='[{"type":"work","number":"+15550100"}]',
                addresses='[{"type":"home","street":"One; Street","city":"Paris","code":"75001"}]',
                urls='[{"type":"work","url":"https://example.test"}]' WHERE id=2"#).await?;
        }
        if matches!(route, "query" | "multiget" | "propfind")
            && matches!(label, "bad-json" | "unloaded" | "late-read")
        {
            owner.execute(
                "INSERT INTO contacts(id,addressbook_id,vcard_uid,display_name,etag)
                 VALUES(4,$1,'cal5-later','Z later contact','later')",
                &[&BOOK],
            ).await?;
        }
        if matches!(label, "bad-json" | "bad-resource") {
            let contact = if matches!(route, "query" | "multiget") || (route == "propfind" && label == "bad-json") { 4_i64 } else { 2 };
            owner.execute(
                "UPDATE contacts SET emails='[1]'::jsonb WHERE id=$1 AND addressbook_id=$2",
                &[&contact, &BOOK],
            ).await?;
        }
        if label == "photo" || label == "full-profile" {
            // Seed admission under the actual uploader. Directory photos
            // belong to the member being read, personal PUTs to the writer.
            let actor = if label == "photo" { a.user } else { b.user };
            seed_photo(&owner, actor).await?;
            photo_owner = Some(actor);
        }
        if route == "get" && label == "fold" {
            owner
                .execute(
                    "UPDATE contacts SET display_name=$1 WHERE id=2",
                    &[&"漢字é,;".repeat(30)],
                )
                .await?;
        }
        if route == "sync" {
            match label {
                "removed" => {
                    owner
                        .batch_execute("DELETE FROM contacts WHERE id=2")
                        .await?;
                }
                "updated" => {
                    owner
                        .batch_execute(
                            "UPDATE contacts SET display_name='Updated contact' WHERE id=2",
                        )
                        .await?;
                }
                "pruned" => {
                    owner.execute("DELETE FROM jmap_changes_journal WHERE mailbox_id=$1 AND datatype='ContactCard'",&[&a.mailbox]).await?;
                }
                "resync" => {
                    owner.execute("SELECT append_change($1,'ContactCard',bump_entity_state($1,'ContactCard'),NULL,'resync')",&[&a.mailbox]).await?;
                }
                _ => {}
            }
        }
        if label == "gal-off" {
            owner
                .batch_execute(
                    "UPDATE feature_toggles SET enabled=false WHERE key='feature.gal_carddav'",
                )
                .await?;
        }
        if route == "entitlement" {
            owner.execute("INSERT INTO user_app_entitlements(user_id,app,enabled) VALUES($1,'contacts',false) ON CONFLICT(user_id,app) DO UPDATE SET enabled=false",&[&a.user]).await?;
            owner
                .batch_execute("UPDATE audit_policy SET level='full' WHERE id=1")
                .await?;
        }
        if route.starts_with("gal-") || matches!(route, "client-session" | "client-executable") {
            owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; UPDATE users SET first_name='Alice',last_name='Owner',phone='+15550100',job_title='Engineer',manager_id={},ad_upn='alice@upn.example.test',updated_at='2100-01-02T03:04:05Z' WHERE id={}; UPDATE users SET first_name='Bob',last_name='Other',phone='+15550101',job_title='Manager',updated_at='2100-01-02T03:04:06Z' WHERE id={}; COMMIT",b.user,a.user,b.user)).await?;
            if label == "removed" {
                owner
                    .execute(
                        "SELECT gal_visibility_record($1,ARRAY[$2]::bigint[])",
                        &[&a.mailbox, &b.user],
                    )
                    .await?;
            }
            if matches!(
                label,
                "cross-tenant" | "hidden" | "hidden-manager" | "removed" | "never-visible"
            ) {
                owner
                    .execute(
                        "UPDATE mailboxes SET hidden_from_gal=true WHERE id=$1",
                        &[&b.mailbox],
                    )
                    .await?;
            }
            if label == "disabled" {
                owner
                    .execute("UPDATE users SET enabled=false WHERE id=$1", &[&b.user])
                    .await?;
            }
            if matches!(label, "removed" | "never-visible") {
                owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; UPDATE users SET updated_at='2100-01-02T03:04:06Z' WHERE id={}; COMMIT",b.user)).await?;
            }
            if label == "guest" {
                let email: String = owner
                    .query_one(
                        "SELECT 'cal5-guest-'||gen_random_uuid()::text||'@outside.test'",
                        &[],
                    )
                    .await?
                    .get(0);
                let user:i64=owner.query_one("INSERT INTO users(username,email,display_name,domain_id,password_hash) VALUES($1,$1,'CAL5 hidden guest',(SELECT id FROM domains WHERE name='guest.invalid'),'x') RETURNING id",&[&email]).await?.get(0);
                guest_user = Some(user);
                owner.execute("INSERT INTO guest_accounts(user_id,invited_email,invited_by_email,host_domain_id,status) VALUES($1,$2,'inviter@example.test',$3,'active')",&[&user,&email,&a.domain]).await?;
            }
            if label == "full-profile" {
                let id:i64=owner.query_one("INSERT INTO departments(name,path,ldap_ou) VALUES('CAL5 Platform','gofree_cal5_platform','OU=CAL5 Platform') RETURNING id",&[]).await?.get(0);
                department = Some(id);
                owner
                    .execute(
                        "UPDATE users SET department_id=$2,avatar_sha256=$3 WHERE id=$1",
                        &[&b.user, &id, &"c5".repeat(32)],
                    )
                    .await?;
                owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; UPDATE users SET updated_at='2100-01-02T03:04:06Z' WHERE id={}; COMMIT",b.user)).await?;
            }
            owner.execute("INSERT INTO aliases(mailbox_id,domain_id,email) SELECT $1,$2,'alias@'||name FROM domains WHERE id=$2",&[&b.mailbox,&b.domain]).await?;
        }
        if label == "bridge-disabled" {
            owner
                .batch_execute(
                    "UPDATE feature_toggles SET enabled=false WHERE key='feature.carddav'",
                )
                .await?;
        }
        restore.extend(faults::install(&owner, route, label).await?);
        restore.extend(install_fault(&owner, fault).await?);
        let fault_column = match label {
            "unloaded" => Some(("contacts", "display_name", "NULLIF(display_name,'Z later contact')")),
            "late-read" => Some(("contacts", "etag", "CASE WHEN id=4 THEN (1/(id-4))::text ELSE etag END")),
            "book-fault" => Some(("addressbooks", "name", "(1/(id-id))::text")),
            "directory-fault" if route == "gal-get" => Some(("users", "updated_at", "to_timestamp(1/(id-id))")),
            "directory-fault" => Some(("users", "updated_at", "CASE WHEN first_name='Alice' THEN to_timestamp(1/(id-id)) ELSE updated_at END")),
            "missing-revision" => Some(("users", "updated_at", "CASE WHEN first_name='Alice' THEN NULL ELSE updated_at END")),
            _ => None,
        };
        if let Some((table, column, expression)) = fault_column {
            crate::dav_checks::read_fault(&owner, &mut db, &mut restore, table, column, expression).await?;
        }
        if fault == Some("read-delta") {
            crate::dav_checks::incomplete_sync(&owner, route == "gal-sync", &mut restore).await?;
        }
        if fault == Some("missing-etag") {
            crate::dav_checks::missing_etag(&owner, "contacts", &mut restore).await?;
        }
        let app = db.app.as_deref().unwrap_or(&db.dsn);
        let cut = match fault {
            Some("commit-before") => Some(common::commit::CommitCut::BeforeCommit),
            Some("commit-after") => Some(common::commit::CommitCut::AfterCommit),
            _ => None,
        };
        let mut commit_wire = if let Some(cut) = cut {
            Some(common::commit::commit_cut_proxy(app, cut).await)
        } else {
            None
        };
        let target = commit_wire
            .as_ref()
            .map(|(dsn, _)| dsn.as_str())
            .unwrap_or(app);
        let exec = common::patient_exec(target, if cut.is_some() { 1 } else { 4 })?;
        let inner = fixture_route(
            &db,
            exec,
            Arc::new(common::recovery_keys()),
            Default::default(),
        )
        .await?;
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::default()
                .with(inner)
                .with_catchall(setjoin_http_adapters::catchall::CatchallRoute::new()),
        )?;
        let listener = setjoin_conformance::ports::listener().await;
        let address = listener.local_addr()?;
        let (executable, server) = if route == "client-executable" || label == "bridge-disabled" {
            drop(listener);
            (Some(dav_live::executable(address, app).await?), None)
        } else {
            (None, Some(tokio::spawn(gateway.serve(listener))))
        };
        let driver = Driver {
            db: &db,
            owner: &owner,
            a: &a,
            b: &b,
            address,
        };
        if matches!(route, "put" | "put-update" | "delete") {
            owner.batch_execute("SELECT setval(pg_get_serial_sequence('contacts','id'),greatest(9942780,(SELECT last_value FROM contacts_id_seq)))").await?;
        }

        if matches!(route, "client-session" | "client-executable") {
            let result = session::drive(&driver).await;
            if let Some(server) = server {
                server.abort();
                let _ = server.await;
            }
            drop(executable);
            return result;
        }
        let mut spec = spec::spec(
            route,
            label,
            a.user,
            if label == "guest" && route == "gal-get" {
                guest_user.unwrap_or(b.user)
            } else {
                b.user
            },
        );
        if matches!(fault, Some("missing-etag" | "read-delta")) {
            spec.wanted = 500;
        }
        let request = RequestData::new(spec.method, &spec.path, &spec.body, &spec.headers)?;
        if spec.repeat {
            driver.exchange(&request, route, "success", None).await?;
        }
        let reply = driver.exchange(&request, route, label, fault).await?;
        if cut.is_none() && reply.status != spec.wanted {
            return Err("CardDAV case status mismatch".into());
        }
        if fault == Some("no-tenant-filter") {
            driver.exchange(&request, "get", "peer", None).await?;
        }
        if let Some(cut) = cut {
            let text = reply
                .headers
                .get("x-operation-id")
                .ok_or("missing operation ID")?
                .to_str()?;
            if text.len() != 32 {
                return Err("invalid operation ID".into());
            }
            let mut raw = [0; 16];
            for (i, b) in raw.iter_mut().enumerate() {
                *b = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16)?;
            }
            let operation = setjoin_contracts::ids::OperationId(raw);
            let (_, task) = commit_wire.take().ok_or("cut proxy missing")?;
            if tokio::time::timeout(std::time::Duration::from_secs(30), task).await??? != cut {
                return Err("wrong COMMIT barrier".into());
            }
            let fresh = common::patient_exec(app, 1)?;
            let fresh_tx = crate::common::tx_factory(&fresh, None);
            let keys = std::sync::Arc::new(common::recovery_keys());
            use setjoin_calendar::carddav::OutcomeKind;
            let kind = match route {
                "put" => OutcomeKind::Create,
                "put-update" => OutcomeKind::Update,
                "delete" => OutcomeKind::Delete,
                _ => OutcomeKind::GalSync,
            };
            for (user, expected) in [
                (a.user, cut == common::commit::CommitCut::AfterCommit),
                (b.user, false),
            ] {
                let mut h = hyper::HeaderMap::new();
                h.insert(
                    "authorization",
                    format!("Bearer {}", common::recovery_token(user)).parse()?,
                );
                let proof =
                    setjoin_authz::authorize_user_request(&fresh, &keys, "mailserver", &h, "http")
                        .await
                        .ok_or("fresh recovery authority unavailable")?;
                let principal = fresh_tx
                    .mint_user_from_authorized(&proof, "127.0.0.1")
                    .await
                    .map_err(|_| "fresh recovery principal unavailable")?;
                let found = setjoin_calendar::carddav::lookup_operation(
                    &fresh_tx, &principal, operation, kind,
                )
                .await
                .map_err(|_| "recovery lookup unavailable")?;
                if found != expected {
                    return Err("actor-bound outcome mismatch".into());
                }
                let wrong = if route == "put" {
                    OutcomeKind::Delete
                } else {
                    OutcomeKind::Create
                };
                if setjoin_calendar::carddav::lookup_operation(
                    &fresh_tx, &principal, operation, wrong,
                )
                .await
                .map_err(|_| "wrong-kind lookup unavailable")?
                {
                    return Err("receipt command boundary bypassed".into());
                }
            }
        }
        let metrics = common::send(
            address,
            Request::get("/_gateway/metrics").body(common::full(""))?,
        )
        .await;
        if !setjoin_conformance::active_metrics(std::str::from_utf8(
            &common::body_bytes(metrics).await,
        )?) {
            return Err("invalid host metrics".into());
        }
        if let Some(server) = server {
            server.abort();
            let _ = server.await;
        }
        drop(executable);
        Ok::<_, BoxError>(())
    }.await;
    if let Err(error) = &result {
        eprintln!("CardDAV {route}/{label} failed before cleanup: {error}");
        owner.batch_execute("ROLLBACK").await?;
    }
    owner.execute("DELETE FROM rust_operation_receipts WHERE family='F17' AND operation_id::text<>ALL($1)",&[&receipt_ids]).await?;
    owner
        .execute(
            "DELETE FROM notify_intents WHERE channel='sync' AND payload IN ($1,$2)",
            &[
                &format!("mailbox:{}:0:Contact", a.mailbox),
                &format!("mailbox:{}:0:Contact", b.mailbox),
            ],
        )
        .await?;
    for definition in restore.into_iter().rev() {
        owner.batch_execute(&definition).await?;
    }
    owner.batch_execute(&format!("DELETE FROM jmap_changes_journal WHERE mailbox_id IN ({},{}); DELETE FROM addressbooks WHERE mailbox_id IN ({},{})",a.mailbox,b.mailbox,a.mailbox,b.mailbox)).await?;
    owner
        .execute(
            "UPDATE audit_policy SET level=$1 WHERE id=1",
            &[&audit_level],
        )
        .await?;
    owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE user_id IN ({},{}); COMMIT",a.user,b.user)).await?;
    for row in saved {
        let key: String = row.get(0);
        let value: bool = row.get(1);
        owner
            .execute(
                "UPDATE feature_toggles SET enabled=$2 WHERE key=$1",
                &[&key, &value],
            )
            .await?;
    }
    if let Some(user) = guest_user {
        owner
            .execute("DELETE FROM guest_accounts WHERE user_id=$1", &[&user])
            .await?;
        owner
            .execute("DELETE FROM users WHERE id=$1", &[&user])
            .await?;
    }
    for account in [&a, &b] {
        common::remove_blob_account(&owner, account).await?;
    }
    if let Some(id) = department {
        owner
            .execute("DELETE FROM departments WHERE id=$1", &[&id])
            .await?;
    }
    if let Some(actor) = photo_owner {
        owner
            .execute(
                "DELETE FROM blobs WHERE sha256=$1 AND minio_ref='gofree-cal5-photo'",
                &[&"c5".repeat(32)],
            )
            .await?;
        owner
            .execute(
                "DELETE FROM blob_user_usage WHERE user_id=$1 AND charged_bytes=0",
                &[&actor],
            )
            .await?;
    }
    result
}

async fn seed_photo(owner: &tokio_postgres::Client, actor: i64) -> Result<(), BoxError> {
    let sha = "c5".repeat(32);
    let result: String = owner
        .query_one(
            "SELECT blob_upload_account($1,$2,'gofree-cal5-photo',4::bigint,'image/png',60,0::bigint,NULL)::text
             WHERE NOT EXISTS (SELECT 1 FROM blobs WHERE sha256=$2)",
            &[&actor, &sha],
        )
        .await?
        .get(0);
    let admitted: serde_json::Value = serde_json::from_str(&result)?;
    if admitted["result"] != "stored" || admitted["charged"] != true {
        return Err("fixture avatar upload was not admitted".into());
    }
    owner
        .query_one(
            "SELECT 1 FROM blob_user_charges c
             JOIN blob_user_usage u ON u.user_id=c.user_id
             JOIN blobs b ON b.sha256=c.blob_sha256
             WHERE c.user_id=$1 AND c.blob_sha256=$2 AND c.size_bytes=4
               AND u.charged_bytes=4 AND b.minio_ref='gofree-cal5-photo'
               AND b.size_bytes=4 AND b.content_type='image/png'",
            &[&actor, &sha],
        )
        .await?;
    Ok(())
}

async fn install_fault(
    c: &tokio_postgres::Client,
    fault: Option<&str>,
) -> Result<Vec<String>, BoxError> {
    let replacement=match fault {
        Some("no-notify")=>Some(("app_notify(text,text)","CREATE OR REPLACE FUNCTION app_notify(p_channel text,p_payload text) RETURNS void LANGUAGE plpgsql AS $f$ BEGIN RETURN; END $f$")),
        Some("no-audit")=>Some(("audit_write(bigint,text,text,bigint,jsonb,jsonb,inet,text,text)","CREATE OR REPLACE FUNCTION audit_write(p_actor bigint,p_action text,p_target_type text,p_target_id bigint,p_before jsonb,p_after jsonb,p_ip inet,p_notes text,p_tier text) RETURNS void LANGUAGE plpgsql AS $f$ BEGIN RETURN; END $f$")),
        _=>None,
    };
    let mut restore = vec![];
    if let Some((signature, sql)) = replacement {
        let definition: String = c
            .query_one(
                "SELECT pg_get_functiondef($1::text::regprocedure)",
                &[&signature],
            )
            .await?
            .get(0);
        c.batch_execute(sql).await?;
        restore.push(definition);
    }
    if fault == Some("double-bump") {
        c.batch_execute("CREATE FUNCTION gofree_cal5_double_bump() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN IF NEW.jmap_state>OLD.jmap_state THEN NEW.jmap_state:=NEW.jmap_state+1; END IF; RETURN NEW; END $f$; CREATE TRIGGER gofree_cal5_double_bump BEFORE UPDATE ON addressbooks FOR EACH ROW EXECUTE FUNCTION gofree_cal5_double_bump()").await?;
        restore.push("DROP TRIGGER gofree_cal5_double_bump ON addressbooks; DROP FUNCTION gofree_cal5_double_bump()".into());
    }
    Ok(restore)
}
