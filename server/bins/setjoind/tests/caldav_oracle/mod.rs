//! CalDAV sessions, typed business results and live PostgreSQL effects.
use crate::calendar_mail_checks::{clock, Reply, Window};
use crate::common::{self, BoxError};
use crate::dav_checks::{fresh_actor, Delta, Watch};
use crate::dav_live::{self, RequestData};
use hyper::Request;
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::{net::SocketAddr, sync::Arc};
use tokio_postgres::Client;

mod checks;
mod effects;
mod inputs;
mod roundtrip;
mod session;
pub(super) static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const CAL: i64 = 994261;
const OTHER: i64 = 994262;

pub(super) async fn fixture_route(
    db: &Db,
    exec: setjoin_pg::AppPool,
    keys: Arc<setjoin_authz::jwks::Jwks>,
    basic: setjoin_http_adapters::dav_auth::DavBasicAuth,
) -> Result<setjoin_http_adapters::caldav::CalDavRoute<setjoin_authz::jwks::Jwks>, BoxError> {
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
        setjoin_http_adapters::caldav::CalDavRoute::new(exec, keys, "mailserver".into())
            .await
            .with_tx_factory(tx)
            .with_policy_gate(gate)
            .with_basic_auth(basic),
    )
}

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
            "calendar",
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
        };
        let mut changes = Delta::default();
        call.verify(&reply, &mut expected, &mut changes)?;
        // Require the ordinary comparisons to catch each injected fault.
        // A different error still fails the case and runs fixture cleanup.
        let state = check::same("CalDAV", &expected, &after);
        match (fault, state) {
            (Some("double-bump"), Err(mismatch))
                if mismatch == "CalDAV.calendars[0].jmap_state differs" => {}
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

#[tokio::test]
async fn wrong_detached_transparency_rolls_back_put() -> Result<(), BoxError> {
    run("put", "recurring", Some("wrong-transparency")).await
}

#[tokio::test]
async fn malformed_destroy_evidence_rolls_back_delete_state_and_notifications(
) -> Result<(), BoxError> {
    run("delete", "success", Some("malformed-destroy")).await
}

pub async fn run(route: &str, label: &str, fault: Option<&'static str>) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(mut db) = Db::for_case("cal4-http") else {
        return Ok(());
    };
    let owner = Arc::new(db.connect().await?);
    for (table, floor) in [("users", 2_000_000i64), ("mailboxes", 3_000_000i64)] {
        owner.batch_execute(&format!("SELECT setval(pg_get_serial_sequence('{table}','id'),greatest({floor},(SELECT last_value FROM {table}_id_seq)))")).await?;
    }
    let a = fixture::account(&owner, "cal4-owner").await?;
    let b = fixture::account(&owner, "cal4-other").await?;
    let saved = owner
        .query(
            "SELECT key,enabled FROM feature_toggles WHERE key='feature.caldav'",
            &[],
        )
        .await?;
    owner.batch_execute(&format!("UPDATE feature_toggles SET enabled=true WHERE key='feature.caldav'; DELETE FROM calendars WHERE mailbox_id IN ({},{}); INSERT INTO calendars(id,mailbox_id,name,timezone) VALUES({CAL},{},'CAL4 Owner','UTC'),({OTHER},{},'CAL4 Other','UTC'); SELECT setval(pg_get_serial_sequence('calendars','id'),greatest(995000,(SELECT last_value FROM calendars_id_seq)))",a.mailbox,b.mailbox,a.mailbox,b.mailbox)).await?;
    if matches!(
        route,
        "put" | "delete" | "mkcalendar" | "session" | "executable" | "roundtrip"
    ) {
        owner.batch_execute("SELECT setval(pg_get_serial_sequence('calendar_events','id'),greatest(9942700,(SELECT last_value FROM calendar_events_id_seq)))").await?;
    }
    let audit_level: String = owner
        .query_one("SELECT level FROM audit_policy WHERE id=1", &[])
        .await?
        .get(0);
    let mut s = inputs::spec(route, label);
    let mut restore = Vec::new();
    let result = async {
        if route == "entitlement" {
            owner.execute("INSERT INTO user_app_entitlements(user_id,app,enabled) VALUES($1,'calendar',false) ON CONFLICT(user_id,app) DO UPDATE SET enabled=false",&[&a.user]).await?;
            owner
                .batch_execute("UPDATE audit_policy SET level='full' WHERE id=1")
                .await?;
        }
        if matches!(
            label,
            "timezone-owned" | "timezone-foreign" | "timezone-cache"
        ) {
            let target = if label == "timezone-foreign" {
                OTHER
            } else {
                CAL
            };
            let marker = if label != "timezone-foreign" {
                "owned"
            } else {
                "cal4-foreign-private-definition"
            };
            owner.batch_execute(&format!("UPDATE calendars SET timezone='CAL4/Shared' WHERE id={CAL}; INSERT INTO vt_timezone(calendar_id,tzid,standard) VALUES({target},'CAL4/Shared','{{\"cal4\":\"{marker}\"}}')")).await?;
        }
        if matches!(route, "get" | "query" | "multiget" | "freebusy" | "sync")
            || (route == "propfind" && matches!(label, "members" | "event" | "length"))
        {
            owner.batch_execute(&format!("INSERT INTO calendar_events(id,calendar_id,uid,title,description,location,start_at,end_at,status,etag) VALUES(2,{CAL},'cal4-event','CAL4 café, planning','first\nsecond','Room; A','2026-12-01T09:00:00Z','2026-12-01T10:00:00Z','confirmed','cal4-etag')")).await?;
        }
        if route == "freebusy" && label == "unknown-zone" {
            owner.execute(
                "UPDATE calendar_events SET timezone='Invalid/Zone' WHERE id=2 AND calendar_id=$1",
                &[&CAL],
            ).await?;
        }
        if route == "delete" {
            let target = if label == "cross-tenant" { OTHER } else { CAL };
            owner.batch_execute(&format!("INSERT INTO calendar_events(id,calendar_id,uid,title,start_at,end_at,etag) VALUES(9942690,{target},'cal4-delete','Delete me','2100-01-02T10:00:00Z','2100-01-02T11:00:00Z','cal4-existing')")).await?;
        }
        if route == "put" && (matches!(label, "update" | "if-none" | "if-match") || fault == Some("read-recurrence")) {
            owner.batch_execute(&format!("INSERT INTO calendar_events(id,calendar_id,uid,title,start_at,end_at,etag) VALUES(9942690,{CAL},'cal4-write','Existing event','2100-01-02T10:00:00Z','2100-01-02T11:00:00Z','cal4-existing')")).await?;
        }
        if route == "put" && fault == Some("read-recurrence") {
            owner.execute(
                "INSERT INTO calendar_events(id,calendar_id,uid,title,start_at,end_at,recurrence_override,etag)
                 SELECT 3,calendar_id,uid,'Changed occurrence',start_at+interval '1 day',
                   end_at+interval '1 day',start_at+interval '1 day','existing-override'
                 FROM calendar_events WHERE id=9942690 AND calendar_id=$1",
                &[&CAL],
            ).await?;
        }
        if route == "get" && label == "cross-tenant" {
            owner.batch_execute(&format!("INSERT INTO calendar_events(id,calendar_id,uid,title,start_at,end_at,etag) VALUES(3,{OTHER},'cal4-event','Other owner event','2026-12-01T09:00:00Z','2026-12-01T10:00:00Z','other-etag')")).await?;
        }
        if route == "get" {
            let change = match label {
            "todo" => "UPDATE calendar_events SET component_type='VTODO',status='needs-action',priority=2,percent_complete=30,due_at='2026-12-02T12:00:00Z' WHERE id=2".to_owned(),
            "journal" => "UPDATE calendar_events SET component_type='VJOURNAL' WHERE id=2".to_owned(),
            "all-day" => "UPDATE calendar_events SET all_day=true WHERE id=2".to_owned(),
            "timezone" => "UPDATE calendar_events SET timezone='Asia/Kathmandu' WHERE id=2".to_owned(),
            "recurring" => format!("UPDATE calendar_events SET rrule='FREQ=DAILY;COUNT=3',rdate=ARRAY['2026-12-05T09:00:00Z'::timestamptz],exdate=ARRAY['2026-12-03T09:00:00Z'::timestamptz] WHERE id=2; INSERT INTO calendar_events(id,calendar_id,uid,title,start_at,end_at,recurrence_override,etag) VALUES(3,{CAL},'cal4-event','Moved occurrence','2026-12-02T11:00:00Z','2026-12-02T12:00:00Z','2026-12-02T09:00:00Z','cal4-override-etag')"),
            "fold" => format!("UPDATE calendar_events SET title='{}' WHERE id=2", "漢字é,;".repeat(30)),
            _ => String::new(),
        };
            if !change.is_empty() {
                owner.batch_execute(&change).await?;
            }
        }
        restore = install_fault(&owner, fault).await?;
        if fault == Some("partial-catalog") {
            crate::dav_checks::read_fault(&owner, &mut db, &mut restore, "vt_timezone", "standard", "standard").await?;
        }
        if fault == Some("malformed-destroy") {
            s.wanted = 500;
        } else if fault == Some("wrong-transparency") {
            s.body = s.body.replace(
                "SUMMARY:Changed occurrence",
                "SUMMARY:Changed occurrence\r\nTRANSP:TRANSPARENT",
            );
            s.wanted = 500;
        } else if fault == Some("read-delta") {
            crate::dav_checks::incomplete_sync(&owner, false, &mut restore).await?;
            s.wanted = 500;
        } else if matches!(fault, Some("read-busy" | "read-busy-interval")) {
            let original: String = owner.query_one(
                "SELECT pg_get_functiondef('calendar_free_busy(bigint,bigint[],timestamptz,timestamptz)'::regprocedure)",
                &[],
            ).await?.get(0);
            let (head, _) = original.split_once("$function$").ok_or("free/busy function body")?;
            let body = if fault == Some("read-busy") {
                "RAISE EXCEPTION 'calendar unavailable'"
            } else {
                r#"RETURN jsonb_build_array(jsonb_build_object('state','known','userId', p_user_ids[1]::text,
                   'intervals', '[
                       {"status":"busy","start":"2026-12-01T09:00:00Z","end":"2026-12-01T10:00:00Z"},
                       {"status":"busy","start":"2026-12-01T11:00:00Z","end":"2026-12-01T12:00:00Z[UTC]"}
                   ]'::jsonb))"#
            };
            owner.batch_execute(&format!("{head}$function$ BEGIN {body}; END $function$")).await?;
            restore.push(original);
            s.wanted = 500;
        } else if let Some(fault) = fault.filter(|name| name.starts_with("read-")) {
            if matches!(fault, "read-late" | "read-attendees" | "read-unloaded" | "read-title") {
                owner.execute(
                    "INSERT INTO calendar_events(id,calendar_id,uid,title,start_at,end_at,etag)
                     SELECT 3,calendar_id,'cal4-later','Later event',start_at+interval '1 hour',end_at+interval '1 hour','later'
                     FROM calendar_events WHERE id=2 AND calendar_id=$1",
                    &[&CAL],
                ).await?;
                if route == "multiget" {
                    s.body = s.body.replace(
                        "</r:calendar-multiget>",
                        &format!("<d:href>/{CAL}/cal4-later.ics</d:href></r:calendar-multiget>"),
                    );
                }
            }
            let (table, column, expression) = match fault {
                "read-late" | "read-overrides" => ("calendar_events", "etag", "CASE WHEN id=3 THEN (1/(id-3))::text ELSE etag END"),
                "read-unloaded" => ("calendar_events", "uid", "NULLIF(uid,'cal4-later')"),
                "read-title" => ("calendar_events", "title", "NULLIF(title,'Later event')"),
                "read-recurrence" => ("calendar_events", "recurrence_override", "CASE WHEN id=3 THEN 'infinity'::timestamptz ELSE recurrence_override END"),
                "read-event" => ("calendar_events", "etag", "(1/(id-id))::text"),
                "read-calendar" => ("calendars", "name", "(1/(id-id))::text"),
                "read-timezone" => ("vt_timezone", "standard", "to_jsonb(1/(id-id))"),
                "read-attendees" => {
                    owner.batch_execute("INSERT INTO event_attendees(event_id,email) VALUES (3,'later@example.test')").await?;
                    ("event_attendees", "email", "(1/(event_id-event_id))::text")
                }
                _ => return Err("unknown calendar read fault".into()),
            };
            crate::dav_checks::read_fault(&owner, &mut db, &mut restore, table, column, expression).await?;
            s.wanted = 500;
        }
        if fault == Some("missing-etag") {
            crate::dav_checks::missing_etag(&owner, "calendar_events", &mut restore).await?;
            s.wanted = 500;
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
        if label == "timezone-cache" {
            inner.start_timezone_listener(std::env::var("DB_DIRECT_DSN")?);
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
            while !inner.timezone_listening() {
                if tokio::time::Instant::now() > deadline {
                    return Err("timezone LISTEN unavailable".into());
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }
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
        let (executable, server) = if route == "executable" {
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
        if matches!(route, "session" | "executable" | "roundtrip") {
            let result = if route == "roundtrip" {
                roundtrip::drive(&driver, label).await
            } else {
                session::drive(&driver).await
            };
            if let Some(server) = server {
                server.abort();
                let _ = server.await;
            }
            drop(executable);
            return result;
        }
        let request = RequestData::new(s.method, &s.path, &s.body, &s.headers)?;
        if s.repeat {
            driver.exchange(&request, route, "success", None).await?;
        }
        let reply = driver.exchange(&request, route, label, fault).await?;
        if fault == Some("wrong-transparency") {
            let reached: bool = owner.query_one(
                "SELECT is_called FROM public.caldav_transp_witness", &[]
            ).await?.try_get(0)?;
            if !reached {
                return Err("the transparent move never reached storage".into());
            }
        }
        if fault == Some("malformed-destroy") {
            let reached: bool = owner.query_one(
                "SELECT is_called FROM caldav_destroy_witness", &[]
            ).await?.try_get(0)?;
            if !reached {
                return Err("destruction fault did not reach a real deletion".into());
            }
        }
        if cut.is_none() && fault != Some("reject-item") && reply.status != s.wanted {
            return Err("DAV case status mismatch".into());
        }
        if fault == Some("no-tenant-filter") {
            driver.exchange(&request, "get", "peer", None).await?;
        }
        if let Some(cut) = cut {
            let (_, task) = commit_wire.take().ok_or("missing cut proxy")?;
            let observed =
                tokio::time::timeout(std::time::Duration::from_secs(30), task).await???;
            if observed != cut {
                return Err("wrong COMMIT barrier".into());
            }
            for user in [a.user, b.user] {
                let (factory,principal) = fresh_actor(app,user).await?;
                let event = setjoin_calendar::dav::event(&factory,&principal,CAL,"cal4-write")
                    .await.map_err(|e| e.message)?;
                let present = user == a.user && cut == common::commit::CommitCut::AfterCommit;
                assert_eq!(event.is_some(),present,"calendar visibility after COMMIT barrier");
                if let Some(event) = event {
                    assert_eq!(event["uid"],"cal4-write");
                    assert_eq!(event["calendar_id"],CAL);
                    assert_eq!(event["title"],"CAL4 write");
                    assert!(event["etag"].as_str().is_some_and(|v| !v.is_empty()));
                }
            }
        }

        if label == "timezone-cache" {
            owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; UPDATE vt_timezone SET standard='{{\"cal4\":\"updated\"}}'::jsonb WHERE calendar_id={CAL} AND tzid='CAL4/Shared'; COMMIT")).await?;

            driver
                .exchange(&request, route, "timezone-cache", None)
                .await?;
            if fault == Some("partial-catalog") {
                // Only the unscoped cache refresh sees the incomplete catalog.
                // The verified owner can still load the new standard via RLS.
                owner.batch_execute(&format!(r#"
                    DROP VIEW dav_read_fault.vt_timezone;
                    CREATE VIEW dav_read_fault.vt_timezone WITH (security_invoker=true) AS
                        SELECT calendar_id,tzid,standard FROM public.vt_timezone
                        UNION ALL
                        SELECT * FROM (VALUES
                            ({CAL}::bigint,'CAL4/Shared','{{"cal4":"partial"}}'::jsonb),
                            ({CAL}::bigint,NULL,'{{}}'::jsonb)
                        ) broken WHERE coalesce(current_setting('app.current_user_id',true),'')='';
                    GRANT SELECT ON dav_read_fault.vt_timezone TO setjoin_app
                "#)).await?;
            }
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
            loop {
                owner.batch_execute("NOTIFY timezone_changed").await?;
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                let next = driver.exchange(&request, route, "reload", None).await?;
                if std::str::from_utf8(&next.body)?.contains("updated") {
                    break;
                }
                if tokio::time::Instant::now() > deadline {
                    return Err("timezone NOTIFY reload timed out".into());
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
        Ok::<_, BoxError>(())
    }.await;
    owner
        .execute(
            "DELETE FROM notify_intents WHERE channel='sync' AND payload IN ($1,$2)",
            &[
                &format!("mailbox:{}:0:Calendar", a.mailbox),
                &format!("mailbox:{}:0:Calendar", b.mailbox),
            ],
        )
        .await?;
    for definition in restore.into_iter().rev() {
        owner.batch_execute(&definition).await?;
    }
    owner.batch_execute(&format!("DELETE FROM jmap_changes_journal WHERE mailbox_id IN ({},{}); DELETE FROM calendars WHERE mailbox_id IN ({},{})",a.mailbox,b.mailbox,a.mailbox,b.mailbox)).await?;
    owner
        .execute(
            "UPDATE audit_policy SET level=$1 WHERE id=1",
            &[&audit_level],
        )
        .await?;
    owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE user_id IN ({},{}); COMMIT",a.user,b.user)).await?;
    for row in saved {
        let key: String = row.get(0);
        let enabled: bool = row.get(1);
        owner
            .execute(
                "UPDATE feature_toggles SET enabled=$2 WHERE key=$1",
                &[&key, &enabled],
            )
            .await?;
    }
    for account in [&a, &b] {
        common::remove_blob_account(&owner, account).await?;
    }
    result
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
    if fault == Some("malformed-destroy") {
        // Leave the real DELETE, state bump and notification in place. The
        // sequence is a nontransactional witness that survives the rollback.
        let original: String = c.query_one(
            "SELECT pg_get_functiondef('jmap_calendar_event_set_destroy(bigint,bigint[])'::regprocedure)",
            &[],
        ).await?.try_get(0)?;
        let (body, _) = original
            .rsplit_once("RETURN jsonb_build_object(")
            .ok_or("missing calendar destruction result")?;
        let injected = format!(
            r#"
            CREATE SEQUENCE caldav_destroy_witness;
            GRANT USAGE ON SEQUENCE caldav_destroy_witness TO setjoin_app;
            {body}
            IF v_destroyed = '[9942690]'::jsonb AND v_notDestroyed = jsonb_build_object()
               AND NOT EXISTS (SELECT FROM calendar_events WHERE id=9942690 AND calendar_id={CAL}) THEN
                PERFORM nextval('public.caldav_destroy_witness');
            END IF;
            RETURN jsonb_build_object('destroyed', v_destroyed, 'notDestroyed', NULL);
            END;
            $function$;"#
        );
        c.batch_execute(&injected).await?;
        restore.push("DROP SEQUENCE caldav_destroy_witness".into());
        restore.push(original);
    }
    if fault == Some("wrong-transparency") {
        // Simulate storage ignoring the requested value after a real master
        // write. The sequence proves the detached insert ran before rollback.
        c.batch_execute(&format!(
            r#"
            CREATE SEQUENCE public.caldav_transp_witness;
            GRANT USAGE ON SEQUENCE public.caldav_transp_witness TO setjoin_worker;
            CREATE FUNCTION public.caldav_test_opaque() RETURNS trigger LANGUAGE plpgsql AS $f$
            BEGIN
                PERFORM nextval('public.caldav_transp_witness');
                NEW.transp := 'OPAQUE';
                RETURN NEW;
            END;
            $f$;
            CREATE TRIGGER caldav_test_opaque BEFORE INSERT ON public.calendar_events
            FOR EACH ROW WHEN (NEW.calendar_id = {CAL} AND NEW.uid = 'cal4-write'
                AND NEW.recurrence_override = '2100-01-03 10:00Z'::timestamptz
                AND NEW.transp = 'TRANSPARENT')
            EXECUTE FUNCTION public.caldav_test_opaque();"#
        ))
        .await?;
        restore.push(
            "DROP TRIGGER caldav_test_opaque ON public.calendar_events;
             DROP FUNCTION public.caldav_test_opaque();
             DROP SEQUENCE public.caldav_transp_witness"
                .into(),
        );
    }
    if fault == Some("reject-item") {
        c.batch_execute("CREATE FUNCTION caldav_test_reject() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN RAISE EXCEPTION 'event unavailable'; END $f$; CREATE TRIGGER caldav_test_reject BEFORE INSERT OR UPDATE OR DELETE ON calendar_events FOR EACH ROW EXECUTE FUNCTION caldav_test_reject()").await?;
        restore.push("DROP TRIGGER caldav_test_reject ON calendar_events; DROP FUNCTION caldav_test_reject()".into());
    }
    if fault == Some("double-bump") {
        c.batch_execute("CREATE FUNCTION caldav_test_double_bump() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN IF NEW.jmap_state>OLD.jmap_state THEN NEW.jmap_state:=NEW.jmap_state+1; END IF; RETURN NEW; END $f$; CREATE TRIGGER caldav_test_double_bump BEFORE UPDATE ON calendars FOR EACH ROW EXECUTE FUNCTION caldav_test_double_bump()").await?;
        restore.push("DROP TRIGGER caldav_test_double_bump ON calendars; DROP FUNCTION caldav_test_double_bump()".into());
    }
    Ok(restore)
}
