//! CalDAV through the mounted gateway and a real external client.
mod caldav_oracle;
pub mod calendar_mail_checks;
mod common;
mod dav_checks;
mod dav_live;

#[tokio::test]
async fn incomplete_sync_returns_no_token() -> Result<(), common::BoxError> {
    caldav_oracle::run("sync", "success", Some("read-delta")).await
}

#[tokio::test]
async fn create_rolls_back_without_a_stored_etag() -> Result<(), common::BoxError> {
    caldav_oracle::run("put", "success", Some("missing-etag")).await
}

#[tokio::test]
async fn update_rolls_back_without_a_stored_etag() -> Result<(), common::BoxError> {
    caldav_oracle::run("put", "update", Some("missing-etag")).await
}

#[tokio::test]
async fn options_success() -> Result<(), common::BoxError> {
    caldav_oracle::run("options", "success", None).await
}

#[tokio::test]
async fn propfind_success() -> Result<(), common::BoxError> {
    caldav_oracle::run("propfind", "success", None).await
}

#[tokio::test]
async fn propfind_properties() -> Result<(), common::BoxError> {
    caldav_oracle::run("propfind", "properties", None).await
}

#[tokio::test]
async fn propfind_timezone_owned() -> Result<(), common::BoxError> {
    caldav_oracle::run("propfind", "timezone-owned", None).await
}

#[tokio::test]
async fn propfind_timezone_foreign() -> Result<(), common::BoxError> {
    caldav_oracle::run("propfind", "timezone-foreign", None).await
}

#[tokio::test]
async fn get_success() -> Result<(), common::BoxError> {
    caldav_oracle::run("get", "success", None).await
}

#[tokio::test]
async fn get_todo() -> Result<(), common::BoxError> {
    caldav_oracle::run("get", "todo", None).await
}

#[tokio::test]
async fn get_journal() -> Result<(), common::BoxError> {
    caldav_oracle::run("get", "journal", None).await
}

#[tokio::test]
async fn get_all_day() -> Result<(), common::BoxError> {
    caldav_oracle::run("get", "all-day", None).await
}

#[tokio::test]
async fn get_timezone() -> Result<(), common::BoxError> {
    caldav_oracle::run("get", "timezone", None).await
}

#[tokio::test]
async fn get_recurring() -> Result<(), common::BoxError> {
    caldav_oracle::run("get", "recurring", None).await
}

#[tokio::test]
async fn get_fold() -> Result<(), common::BoxError> {
    caldav_oracle::run("get", "fold", None).await
}

macro_rules! read_failure {
    ($name:ident, $route:literal, $label:literal, $fault:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            caldav_oracle::run($route, $label, Some($fault)).await
        }
    };
}

read_failure!(
    multiget_rejects_a_late_event_error,
    "multiget",
    "success",
    "read-late"
);
read_failure!(
    query_rejects_a_late_event_error,
    "query",
    "success",
    "read-late"
);
read_failure!(
    propfind_rejects_a_late_event_error,
    "propfind",
    "members",
    "read-late"
);
read_failure!(
    query_rejects_an_unloaded_event,
    "query",
    "success",
    "read-unloaded"
);
read_failure!(
    multiget_rejects_unloaded_attendees,
    "multiget",
    "success",
    "read-attendees"
);
read_failure!(
    propfind_rejects_unloaded_attendees,
    "propfind",
    "members",
    "read-attendees"
);
read_failure!(
    query_rejects_an_unloaded_title,
    "query",
    "success",
    "read-title"
);
read_failure!(
    get_rejects_a_broken_recurrence_id,
    "get",
    "recurring",
    "read-recurrence"
);
read_failure!(
    put_rejects_a_broken_recurrence_id_before_mutating,
    "put",
    "recurring",
    "read-recurrence"
);
read_failure!(
    get_rejects_unloaded_overrides,
    "get",
    "recurring",
    "read-overrides"
);
read_failure!(
    get_rejects_a_failed_event_lookup,
    "get",
    "success",
    "read-event"
);
read_failure!(
    put_rejects_a_failed_event_lookup,
    "put",
    "update",
    "read-event"
);
read_failure!(
    delete_rejects_a_failed_event_lookup,
    "delete",
    "success",
    "read-event"
);
read_failure!(
    propfind_rejects_a_failed_event_lookup,
    "propfind",
    "event",
    "read-event"
);
read_failure!(
    home_rejects_a_failed_calendar_list,
    "propfind",
    "success",
    "read-calendar"
);
read_failure!(
    query_rejects_a_failed_calendar_lookup,
    "query",
    "success",
    "read-calendar"
);
read_failure!(
    sync_rejects_a_failed_calendar_lookup,
    "sync",
    "success",
    "read-calendar"
);
read_failure!(
    freebusy_rejects_a_broken_interval_after_a_valid_one,
    "freebusy",
    "success",
    "read-busy-interval"
);
read_failure!(
    freebusy_rejects_failed_intervals,
    "freebusy",
    "success",
    "read-busy"
);
read_failure!(
    freebusy_rejects_a_failed_calendar_lookup,
    "freebusy",
    "success",
    "read-calendar"
);
read_failure!(
    propfind_rejects_a_failed_timezone_lookup,
    "propfind",
    "timezone-owned",
    "read-timezone"
);

#[tokio::test]
async fn report_query_success() -> Result<(), common::BoxError> {
    caldav_oracle::run("query", "success", None).await
}

#[tokio::test]
async fn report_query_cross_tenant() -> Result<(), common::BoxError> {
    caldav_oracle::run("query", "cross-tenant", None).await
}

#[tokio::test]
async fn report_query_invalid_input() -> Result<(), common::BoxError> {
    caldav_oracle::run("query", "invalid-input", None).await
}

#[tokio::test]
async fn report_multiget_success() -> Result<(), common::BoxError> {
    caldav_oracle::run("multiget", "success", None).await
}

#[tokio::test]
async fn report_multiget_cross_tenant() -> Result<(), common::BoxError> {
    caldav_oracle::run("multiget", "cross-tenant", None).await
}

#[tokio::test]
async fn report_multiget_invalid_input() -> Result<(), common::BoxError> {
    caldav_oracle::run("multiget", "invalid-input", None).await
}

#[tokio::test]
async fn report_freebusy_success() -> Result<(), common::BoxError> {
    caldav_oracle::run("freebusy", "success", None).await
}

#[tokio::test]
async fn report_freebusy_withholds_unknown_coverage() -> Result<(), common::BoxError> {
    caldav_oracle::run("freebusy", "unknown-zone", None).await
}

#[tokio::test]
async fn report_freebusy_cross_tenant() -> Result<(), common::BoxError> {
    caldav_oracle::run("freebusy", "cross-tenant", None).await
}

#[tokio::test]
async fn report_freebusy_invalid_input() -> Result<(), common::BoxError> {
    caldav_oracle::run("freebusy", "invalid-input", None).await
}

#[tokio::test]
async fn report_sync_success() -> Result<(), common::BoxError> {
    caldav_oracle::run("sync", "success", None).await
}

#[tokio::test]
async fn report_sync_cross_tenant() -> Result<(), common::BoxError> {
    caldav_oracle::run("sync", "cross-tenant", None).await
}

#[tokio::test]
async fn report_sync_invalid_input() -> Result<(), common::BoxError> {
    caldav_oracle::run("sync", "invalid-input", None).await
}

#[tokio::test]
async fn reads_get_cross_tenant() -> Result<(), common::BoxError> {
    caldav_oracle::run("get", "cross-tenant", None).await
}

#[tokio::test]
async fn reads_get_invalid_input() -> Result<(), common::BoxError> {
    caldav_oracle::run("get", "invalid-input", None).await
}

#[tokio::test]
async fn reads_options_cross_tenant() -> Result<(), common::BoxError> {
    caldav_oracle::run("options", "cross-tenant", None).await
}

#[tokio::test]
async fn reads_options_invalid_input() -> Result<(), common::BoxError> {
    caldav_oracle::run("options", "invalid-input", None).await
}

#[tokio::test]
async fn reads_propfind_cross_tenant() -> Result<(), common::BoxError> {
    caldav_oracle::run("propfind", "cross-tenant", None).await
}

#[tokio::test]
async fn reads_propfind_invalid_input() -> Result<(), common::BoxError> {
    caldav_oracle::run("propfind", "invalid-input", None).await
}

#[tokio::test]
async fn reads_propfind_members() -> Result<(), common::BoxError> {
    caldav_oracle::run("propfind", "members", None).await
}

#[tokio::test]
async fn reads_propfind_event() -> Result<(), common::BoxError> {
    caldav_oracle::run("propfind", "event", None).await
}

#[tokio::test]
async fn reads_propfind_length() -> Result<(), common::BoxError> {
    caldav_oracle::run("propfind", "length", None).await
}

#[tokio::test]
async fn put_success() -> Result<(), common::BoxError> {
    caldav_oracle::run("put", "success", None).await
}

#[tokio::test]
async fn put_more_cross_tenant() -> Result<(), common::BoxError> {
    caldav_oracle::run("put", "cross-tenant", None).await
}

#[tokio::test]
async fn put_more_invalid_input() -> Result<(), common::BoxError> {
    caldav_oracle::run("put", "invalid-input", None).await
}

#[tokio::test]
async fn put_more_update() -> Result<(), common::BoxError> {
    caldav_oracle::run("put", "update", None).await
}

#[tokio::test]
async fn put_more_repeat() -> Result<(), common::BoxError> {
    caldav_oracle::run("put", "repeat", None).await
}

#[tokio::test]
async fn put_more_if_none() -> Result<(), common::BoxError> {
    caldav_oracle::run("put", "if-none", None).await
}

#[tokio::test]
async fn put_more_if_match() -> Result<(), common::BoxError> {
    caldav_oracle::run("put", "if-match", None).await
}

#[tokio::test]
async fn put_more_if_match_create() -> Result<(), common::BoxError> {
    caldav_oracle::run("put", "if-match-create", None).await
}

#[tokio::test]
async fn put_more_uid_mismatch() -> Result<(), common::BoxError> {
    caldav_oracle::run("put", "uid-mismatch", None).await
}

#[tokio::test]
async fn put_more_bad_path() -> Result<(), common::BoxError> {
    caldav_oracle::run("put", "bad-path", None).await
}

#[tokio::test]
async fn put_more_todo() -> Result<(), common::BoxError> {
    caldav_oracle::run("put", "todo", None).await
}

#[tokio::test]
async fn put_more_journal() -> Result<(), common::BoxError> {
    caldav_oracle::run("put", "journal", None).await
}

#[tokio::test]
async fn put_rejects_journal_override_before_master_write() -> Result<(), common::BoxError> {
    caldav_oracle::run("put", "journal-override", None).await
}

#[tokio::test]
async fn put_more_attendees() -> Result<(), common::BoxError> {
    caldav_oracle::run("put", "attendees", None).await
}

#[tokio::test]
async fn put_more_recurring() -> Result<(), common::BoxError> {
    caldav_oracle::run("put", "recurring", None).await
}

#[tokio::test]
async fn writes_delete_success() -> Result<(), common::BoxError> {
    caldav_oracle::run("delete", "success", None).await
}

#[tokio::test]
async fn writes_delete_cross_tenant() -> Result<(), common::BoxError> {
    caldav_oracle::run("delete", "cross-tenant", None).await
}

#[tokio::test]
async fn writes_delete_invalid_input() -> Result<(), common::BoxError> {
    caldav_oracle::run("delete", "invalid-input", None).await
}

#[tokio::test]
async fn writes_delete_if_match() -> Result<(), common::BoxError> {
    caldav_oracle::run("delete", "if-match", None).await
}

#[tokio::test]
async fn writes_delete_repeat() -> Result<(), common::BoxError> {
    caldav_oracle::run("delete", "repeat", None).await
}

#[tokio::test]
async fn writes_mkcalendar_success() -> Result<(), common::BoxError> {
    caldav_oracle::run("mkcalendar", "success", None).await
}

#[tokio::test]
async fn writes_mkcalendar_preserves_calendar_properties() -> Result<(), common::BoxError> {
    caldav_oracle::run("mkcalendar", "properties", None).await
}

#[tokio::test]
async fn writes_mkcalendar_uses_collection_name_for_blank_displayname(
) -> Result<(), common::BoxError> {
    caldav_oracle::run("mkcalendar", "fallback-name", None).await
}

#[tokio::test]
async fn writes_mkcalendar_cross_tenant() -> Result<(), common::BoxError> {
    caldav_oracle::run("mkcalendar", "cross-tenant", None).await
}

#[tokio::test]
async fn writes_mkcalendar_invalid_input() -> Result<(), common::BoxError> {
    caldav_oracle::run("mkcalendar", "invalid-input", None).await
}

#[tokio::test]
async fn writes_unsupported_success() -> Result<(), common::BoxError> {
    caldav_oracle::run("unsupported", "success", None).await
}

#[tokio::test]
async fn writes_unsupported_cross_tenant() -> Result<(), common::BoxError> {
    caldav_oracle::run("unsupported", "cross-tenant", None).await
}

#[tokio::test]
async fn writes_unsupported_invalid_input() -> Result<(), common::BoxError> {
    caldav_oracle::run("unsupported", "invalid-input", None).await
}

#[tokio::test]
async fn writes_head_success() -> Result<(), common::BoxError> {
    caldav_oracle::run("head", "success", None).await
}

#[tokio::test]
async fn hardening_get_encoded() -> Result<(), common::BoxError> {
    caldav_oracle::run("get", "encoded", None).await
}

#[tokio::test]
async fn hardening_put_todo_date() -> Result<(), common::BoxError> {
    caldav_oracle::run("put", "todo-date", None).await
}

#[tokio::test]
async fn hardening_put_todo_mixed_dates() -> Result<(), common::BoxError> {
    caldav_oracle::run("put", "todo-mixed-dates", None).await
}

#[tokio::test]
async fn hardening_put_recurrence_invalid() -> Result<(), common::BoxError> {
    caldav_oracle::run("put", "recurrence-invalid", None).await
}

#[tokio::test]
async fn hardening_put_recurrence_parameters() -> Result<(), common::BoxError> {
    caldav_oracle::run("put", "recurrence-parameters", None).await
}

#[tokio::test]
async fn hardening_propfind_limit_invalid_input() -> Result<(), common::BoxError> {
    caldav_oracle::run("propfind-limit", "invalid-input", None).await
}

#[tokio::test]
async fn hardening_report_limit_invalid_input() -> Result<(), common::BoxError> {
    caldav_oracle::run("report-limit", "invalid-input", None).await
}

#[tokio::test]
async fn hardening_put_limit_invalid_input() -> Result<(), common::BoxError> {
    caldav_oracle::run("put-limit", "invalid-input", None).await
}

#[tokio::test]
async fn hardening_mkcalendar_limit_invalid_input() -> Result<(), common::BoxError> {
    caldav_oracle::run("mkcalendar-limit", "invalid-input", None).await
}

#[tokio::test]
async fn calendar_entitlement_denied() -> Result<(), common::BoxError> {
    caldav_oracle::run("entitlement", "denied", None).await
}

#[tokio::test]
async fn timezone_cache_discards_an_incomplete_refresh() -> Result<(), common::BoxError> {
    caldav_oracle::run("propfind", "timezone-cache", Some("partial-catalog")).await
}

#[tokio::test]
async fn timezone_cache_lifecycle() -> Result<(), common::BoxError> {
    caldav_oracle::run("propfind", "timezone-cache", None).await
}

#[tokio::test]
async fn mutants_reject_no_audit() -> Result<(), common::BoxError> {
    caldav_oracle::run("entitlement", "denied", Some("no-audit")).await
}

#[tokio::test]
async fn mutants_reject_no_notify() -> Result<(), common::BoxError> {
    caldav_oracle::run("put", "success", Some("no-notify")).await
}

#[tokio::test]
async fn mutants_reject_no_tenant_filter() -> Result<(), common::BoxError> {
    caldav_oracle::run("get", "cross-tenant", Some("no-tenant-filter")).await
}

#[tokio::test]
async fn mutants_reject_double_bump() -> Result<(), common::BoxError> {
    caldav_oracle::run("put", "success", Some("double-bump")).await
}

#[tokio::test]
async fn put_create_reducer_rejection() -> Result<(), common::BoxError> {
    caldav_oracle::run("put", "success", Some("reject-item")).await
}

#[tokio::test]
async fn put_update_reducer_rejection() -> Result<(), common::BoxError> {
    caldav_oracle::run("put", "update", Some("reject-item")).await
}

#[tokio::test]
async fn delete_reducer_rejection() -> Result<(), common::BoxError> {
    caldav_oracle::run("delete", "success", Some("reject-item")).await
}

#[tokio::test]
async fn recovery_before_commit() -> Result<(), common::BoxError> {
    caldav_oracle::run("put", "success", Some("commit-before")).await
}
#[tokio::test]
async fn recovery_after_commit() -> Result<(), common::BoxError> {
    caldav_oracle::run("put", "success", Some("commit-after")).await
}

#[tokio::test]
async fn real_client_sessions() -> Result<(), common::BoxError> {
    caldav_oracle::run("session", "python-caldav", None).await
}

#[tokio::test]
async fn executable_client_sessions() -> Result<(), common::BoxError> {
    caldav_oracle::run("executable", "python-caldav", None).await
}

#[tokio::test]
async fn entitlement_cross_tenant() -> Result<(), common::BoxError> {
    caldav_oracle::run("entitlement", "cross-tenant", None).await
}
#[tokio::test]
async fn entitlement_invalid_input() -> Result<(), common::BoxError> {
    caldav_oracle::run("entitlement", "invalid-input", None).await
}

mod basic_tests {
    use super::caldav_oracle::{fixture_route, SERIAL};
    use super::common::{self, BoxError};
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use futures_util::FutureExt;
    use hyper::{Request, Response};
    use setjoin_conformance::{fixture, harness::Db};
    use setjoin_http_adapters::{
        caldav::CalDavRoute, dav_auth::DavBasicAuth, Intercept, TrustedProxies,
    };
    use setjoin_threat::{ConnectionMeta, ThreatAction, ThreatGate};
    use setjoind::{Config, Gateway, RouteTable};
    use sha2::{Digest, Sha256};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    };

    struct MockThreat {
        action: ThreatAction,
        delay: std::time::Duration,
        intercepts: Mutex<Vec<ConnectionMeta>>,
        records: Mutex<Vec<(ConnectionMeta, bool, i64)>>,
    }

    impl MockThreat {
        fn new(action: ThreatAction, delay: std::time::Duration) -> Arc<Self> {
            Arc::new(Self {
                action,
                delay,
                intercepts: Mutex::new(Vec::new()),
                records: Mutex::new(Vec::new()),
            })
        }
    }

    impl ThreatGate for MockThreat {
        fn intercept<'a>(
            &'a self,
            meta: &'a ConnectionMeta,
        ) -> futures_util::future::BoxFuture<'a, (ThreatAction, std::time::Duration)> {
            Box::pin(async move {
                self.intercepts.lock().unwrap().push(meta.clone());
                (self.action, self.delay)
            })
        }
        fn record_result<'a>(
            &'a self,
            meta: &'a ConnectionMeta,
            success: bool,
            user_id: i64,
        ) -> futures_util::future::BoxFuture<'a, ()> {
            Box::pin(async move {
                self.records
                    .lock()
                    .unwrap()
                    .push((meta.clone(), success, user_id));
            })
        }
        fn evaluate_post_auth<'a>(
            &'a self,
            _meta: &'a mut ConnectionMeta,
        ) -> futures_util::future::BoxFuture<'a, (ThreatAction, String)> {
            Box::pin(async move { (ThreatAction::Allow, String::new()) })
        }
    }

    fn basic_header(email: &str, secret: &str) -> String {
        format!("Basic {}", STANDARD.encode(format!("{email}:{secret}")))
    }

    fn token_hash(token: &str) -> String {
        Sha256::digest(token.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    async fn with_fixture<F, Fut>(f: F) -> Result<(), BoxError>
    where
        F: FnOnce(
            Db,
            Arc<tokio_postgres::Client>,
            setjoin_pg::AppPool,
            Arc<setjoin_authz::jwks::Jwks>,
            fixture::Account,
            String,
        ) -> Fut,
        Fut: std::future::Future<Output = Result<(), BoxError>>,
    {
        let _serial = SERIAL.lock().await;
        let Some(db) = Db::for_case("caldav-basic-auth") else {
            return Ok(());
        };
        let owner = Arc::new(db.connect().await?);
        let a = fixture::account(&owner, "caldav-basic").await?;
        let email: String = owner
            .query_one("SELECT email FROM users WHERE id=$1", &[&a.user])
            .await?
            .get(0);
        let saved_basic = owner
            .query_opt(
                "SELECT enabled FROM feature_toggles WHERE key='feature.disable_basic_auth'",
                &[],
            )
            .await?
            .map(|r| r.get::<_, bool>(0));
        owner
            .execute(
                "INSERT INTO feature_toggles(key,enabled) VALUES('feature.disable_basic_auth',false) ON CONFLICT(key) DO UPDATE SET enabled=false",
                &[],
            )
            .await?;
        let exec = common::patient_exec(db.app.as_deref().unwrap_or(&db.dsn), 4)?;
        let keys = Arc::new(common::recovery_keys());
        let res = std::panic::AssertUnwindSafe(f(
            db,
            owner.clone(),
            exec,
            keys,
            a.clone(),
            email.clone(),
        ))
        .catch_unwind()
        .await;
        if let Some(on) = saved_basic {
            owner
                .execute(
                    "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.disable_basic_auth'",
                    &[&on],
                )
                .await?;
        } else {
            owner
                .execute(
                    "DELETE FROM feature_toggles WHERE key='feature.disable_basic_auth'",
                    &[],
                )
                .await?;
        }
        owner
            .execute(
                "DELETE FROM auth_event_log WHERE user_id=$1 OR lower(email)=lower($2)",
                &[&a.user, &email],
            )
            .await?;
        owner
            .execute("DELETE FROM guest_accounts WHERE user_id=$1", &[&a.user])
            .await?;
        owner
            .execute("DELETE FROM app_passwords WHERE user_id=$1", &[&a.user])
            .await?;
        owner
            .execute(
                "DELETE FROM session_revocations WHERE user_id=$1",
                &[&a.user],
            )
            .await?;
        fixture::remove(&owner, &a).await?;
        match res {
            Ok(inner) => inner,
            Err(panic) => std::panic::resume_unwind(panic),
        }
    }

    async fn spawn_gateway(
        upstream: Option<std::net::SocketAddr>,
        route: CalDavRoute<setjoin_authz::jwks::Jwks>,
    ) -> Result<(std::net::SocketAddr, tokio::task::JoinHandle<()>), BoxError> {
        let table = RouteTable::default()
            .with(route)
            .with_catchall(setjoin_http_adapters::catchall::CatchallRoute::new());
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            table,
        )?;
        let gateway = crate::common::with_auth_probe(gateway, upstream);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(gateway.serve(listener));
        Ok((addr, task))
    }

    async fn send_caldav(
        addr: std::net::SocketAddr,
        method: &str,
        auth: Option<&str>,
        cookie: Option<&str>,
    ) -> Result<(u16, Option<String>, String), BoxError> {
        let mut req = Request::builder()
            .method(method)
            .uri("/caldav/")
            .header("host", "mail.test")
            .header("origin", "http://mail.test")
            .header("depth", "0");
        if let Some(auth) = auth {
            req = req.header("authorization", auth);
        }
        if let Some(cookie) = cookie {
            req = req.header("cookie", cookie);
        }
        let resp = common::send(addr, req.body(common::full(""))?).await;
        let status = resp.status().as_u16();
        let www = resp
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let body = String::from_utf8(common::body_bytes(resp).await.to_vec())?;
        Ok((status, www, body))
    }

    #[tokio::test]
    async fn basic_app_password_succeeds_and_admits_member_skips_basic() -> Result<(), BoxError> {
        with_fixture(|db, owner, exec, keys, a, email| async move {
            let app_token = "caldav-basic-app-pw-1";
            owner
                .execute(
                    "INSERT INTO app_passwords(user_id,name,label,token_hash) VALUES($1,'caldav','caldav',$2)",
                    &[&a.user, &token_hash(app_token)],
                )
                .await?;
            let chain = Arc::new(setjoin_authz::auth_chain::Chain::default());
            chain.reload(&exec).await.unwrap();
            let threat = MockThreat::new(ThreatAction::Allow, std::time::Duration::ZERO);
            let basic = DavBasicAuth {
                chain: Some(chain),
                password_cache: Arc::new(setjoin_authz::basic::PasswordCache::new()),
                threat: Some(threat.clone()),
                kerberos: None,
            };
            let route = fixture_route(&db, exec, keys, basic).await?;
            let mut basic_headers = hyper::HeaderMap::new();
            basic_headers.insert(
                hyper::header::AUTHORIZATION,
                basic_header(&email, app_token).parse()?,
            );
            assert!(
                !route.admits_member(basic_headers, "http").await,
                "admits_member must stay JWT/cookie only"
            );
            assert!(threat.intercepts.lock().unwrap().is_empty());
            assert!(threat.records.lock().unwrap().is_empty());

            let (addr, server) = spawn_gateway(None, route).await?;
            let (status, _, _) =
                send_caldav(addr, "OPTIONS", Some(&basic_header(&email, app_token)), None).await?;
            assert_eq!(status, 200);
            let (status, _, body) = send_caldav(
                addr,
                "PROPFIND",
                Some(&basic_header(&email, app_token)),
                Some("access_token=invalid-jwt"),
            )
            .await?;
            assert_eq!(status, 207, "invalid cookie must not block Basic: {body}");
            assert!(body.contains("multistatus"));

            let intercepts = threat.intercepts.lock().unwrap().clone();
            assert_eq!(intercepts.len(), 2);
            assert!(intercepts.iter().all(|m| m.protocol == "caldav" && m.username == email));
            let records = threat.records.lock().unwrap().clone();
            assert_eq!(records.len(), 2);
            assert!(records.iter().all(|(m, ok, uid)| m.protocol == "caldav" && *ok && *uid == a.user));
            let metrics = String::from_utf8(
                common::body_bytes(
                    common::send(addr, Request::get("/_gateway/metrics").body(common::full(""))?).await,
                )
                .await
                .to_vec(),
            )?;
            assert!(setjoin_conformance::active_metrics(&metrics));
            server.abort();
            let _ = server.await;
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn basic_account_password_refused() -> Result<(), BoxError> {
        with_fixture(|db, owner, exec, keys, a, email| async move {
            let pw = "caldav-Account-Password1";
            let hash = bcrypt::hash_with_result(pw, 4)
                .unwrap()
                .format_for_version(bcrypt::Version::TwoA);
            owner
                .execute("UPDATE users SET password_hash=$1 WHERE id=$2", &[&hash, &a.user])
                .await?;
            let app_token = "caldav-basic-app-pw-guest";
            owner
                .execute(
                    "INSERT INTO app_passwords(user_id,name,label,token_hash) VALUES($1,'caldav','caldav',$2)",
                    &[&a.user, &token_hash(app_token)],
                )
                .await?;
            let chain = Arc::new(setjoin_authz::auth_chain::Chain::default());
            chain.reload(&exec).await.unwrap();
            let threat = MockThreat::new(ThreatAction::Allow, std::time::Duration::ZERO);
            let basic = DavBasicAuth {
                chain: Some(chain.clone()),
                password_cache: Arc::new(setjoin_authz::basic::PasswordCache::new()),
                threat: Some(threat.clone()),
                kerberos: None,
            };
            let route = fixture_route(&db, exec.clone(), keys.clone(), basic).await?;
            let (addr, server) = spawn_gateway(None, route).await?;

            // Account password refused
            let (status, www, _) =
                send_caldav(addr, "OPTIONS", Some(&basic_header(&email, pw)), None).await?;
            assert_eq!(status, 401);
            assert_eq!(www.as_deref(), Some("Negotiate, Bearer realm=\"mailserver\""));

            // TOTP account password refused
            owner
                .execute("UPDATE users SET totp_enabled=true WHERE id=$1", &[&a.user])
                .await?;
            let (status, www, _) =
                send_caldav(addr, "OPTIONS", Some(&basic_header(&email, pw)), None).await?;
            assert_eq!(status, 401);
            assert_eq!(www.as_deref(), Some("Negotiate, Bearer realm=\"mailserver\""));
            owner
                .execute("UPDATE users SET totp_enabled=false WHERE id=$1", &[&a.user])
                .await?;

            // Guest app password refused
            owner
                .execute(
                    "INSERT INTO guest_accounts(user_id,invited_email,invited_by_email,host_domain_id,status) VALUES($1,'guest@test','inviter@test',$2,'active')",
                    &[&a.user, &a.domain],
                )
                .await?;
            let (status, www, _) =
                send_caldav(addr, "OPTIONS", Some(&basic_header(&email, app_token)), None).await?;
            assert_eq!(status, 401);
            assert_eq!(www.as_deref(), Some("Negotiate, Bearer realm=\"mailserver\""));
            owner
                .execute("DELETE FROM guest_accounts WHERE user_id=$1", &[&a.user])
                .await?;

            // Missing / invalid Basic never touches ThreatGate or auth_event_log
            let intercepts_before = threat.intercepts.lock().unwrap().len();
            let events_before: i64 = owner
                .query_one(
                    "SELECT count(*) FROM auth_event_log WHERE user_id=$1 OR lower(email)=lower($2)",
                    &[&a.user, &email],
                )
                .await?
                .get(0);
            for bad in [None, Some("Basic !!!"), Some("Basic dXNlcg=="), Some("basic dXNlcjpwYXNz")] {
                let (status, www, _) = send_caldav(addr, "OPTIONS", bad, None).await?;
                assert_eq!(status, 401, "header {bad:?}");
                assert_eq!(www.as_deref(), Some("Negotiate, Bearer realm=\"mailserver\""));
            }
            assert_eq!(threat.intercepts.lock().unwrap().len(), intercepts_before);

            // basic_allowed=false -> 401 without ThreatGate or auth_event_log
            owner
                .execute(
                    "UPDATE feature_toggles SET enabled=true WHERE key='feature.disable_basic_auth'",
                    &[],
                )
                .await?;
            chain.reload(&exec).await.unwrap();
            let (status, www, _) =
                send_caldav(addr, "OPTIONS", Some(&basic_header(&email, app_token)), None).await?;
            assert_eq!(status, 401);
            assert_eq!(www.as_deref(), Some("Negotiate, Bearer realm=\"mailserver\""));
            assert_eq!(threat.intercepts.lock().unwrap().len(), intercepts_before);
            let events_after: i64 = owner
                .query_one(
                    "SELECT count(*) FROM auth_event_log WHERE user_id=$1 OR lower(email)=lower($2)",
                    &[&a.user, &email],
                )
                .await?
                .get(0);
            assert_eq!(events_after, events_before);
            server.abort();
            let _ = server.await;
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn basic_threat_gate_actions_and_negotiate_forward() -> Result<(), BoxError> {
        with_fixture(|db, owner, exec, keys, a, email| async move {
            let app_token = "caldav-basic-app-pw-threat";
            owner
                .execute(
                    "INSERT INTO app_passwords(user_id,name,label,token_hash) VALUES($1,'caldav','caldav',$2)",
                    &[&a.user, &token_hash(app_token)],
                )
                .await?;
            let chain = Arc::new(setjoin_authz::auth_chain::Chain::default());
            chain.reload(&exec).await.unwrap();

            for (action, delay) in [
                (ThreatAction::Reject, std::time::Duration::ZERO),
                (ThreatAction::Tarpitted, std::time::Duration::from_millis(40)),
                (ThreatAction::RateLimited, std::time::Duration::ZERO),
            ] {
                let threat = MockThreat::new(action, delay);
                let basic = DavBasicAuth {
                    chain: Some(chain.clone()),
                    password_cache: Arc::new(setjoin_authz::basic::PasswordCache::new()),
                    threat: Some(threat.clone()),
                    kerberos: None,
                };
                let route = fixture_route(&db, exec.clone(), keys.clone(), basic).await?;
                let (addr, server) = spawn_gateway(None, route).await?;
                let started = std::time::Instant::now();
                let (status, www, _) =
                    send_caldav(addr, "OPTIONS", Some(&basic_header(&email, app_token)), None).await?;
                assert_eq!(status, 401, "{action:?}");
                assert_eq!(www.as_deref(), Some("Negotiate, Bearer realm=\"mailserver\""));
                if !delay.is_zero() {
                    assert!(started.elapsed() >= std::time::Duration::from_millis(30));
                }
                assert!(threat.records.lock().unwrap().is_empty());
                server.abort();
                let _ = server.await;
            }

            // Missing ThreatGate (None) -> fail closed 503
            let basic = DavBasicAuth {
                chain: Some(chain.clone()),
                password_cache: Arc::new(setjoin_authz::basic::PasswordCache::new()),
                threat: None,
                kerberos: None,
            };
            let no_threat = fixture_route(&db, exec.clone(), keys.clone(), basic).await?;
            let (addr, server) = spawn_gateway(None, no_threat).await?;
            let (status, _, _) =
                send_caldav(addr, "OPTIONS", Some(&basic_header(&email, app_token)), None).await?;
            assert_eq!(status, 503);
            server.abort();
            let _ = server.await;

            // Kerberos is disabled. Require the local challenge and no upstream call.
            let upstream_hits = Arc::new(AtomicUsize::new(0));
            let hits = upstream_hits.clone();
            let upstream = common::fake_upstream(move |_| {
                let hits = hits.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    Response::builder()
                        .status(218)
                        .body(common::full("unexpected upstream invocation"))
                        .unwrap()
                }
            })
            .await;
            let threat = MockThreat::new(ThreatAction::Allow, std::time::Duration::ZERO);
            let basic = DavBasicAuth {
                chain: Some(chain),
                password_cache: Arc::new(setjoin_authz::basic::PasswordCache::new()),
                threat: Some(threat.clone()),
                kerberos: None,
            };
            let route = fixture_route(&db, exec, keys, basic).await?;
            let (addr, server) = spawn_gateway(Some(upstream), route).await?;
            let (status, www, _) =
                send_caldav(addr, "OPTIONS", Some("Negotiate YII="), None).await?;
            assert_eq!(status, 401);
            assert_eq!(
                www.as_deref(),
                Some("Negotiate, Bearer realm=\"mailserver\"")
            );
            assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);
            assert!(threat.intercepts.lock().unwrap().is_empty());
            server.abort();
            let _ = server.await;
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn rrule_put_validation_rejects_unsupported_and_accepts_rfc5545_vectors(
    ) -> Result<(), BoxError> {
        with_fixture(|db, owner, exec, keys, a, _email| async move {
            let cal_id: i64 = owner
                .query_one(
                    "INSERT INTO calendars(mailbox_id,name,timezone,is_default) \
                     VALUES($1,'CalDAV RRULE','UTC',true) RETURNING id",
                    &[&a.mailbox],
                )
                .await?
                .get(0);
            let route = fixture_route(&db, exec, keys, DavBasicAuth::default()).await?;
            let (addr, server) = spawn_gateway(None, route).await?;
            let bearer = format!("Bearer {}", common::recovery_token(a.user));

            let put_ics = |uid: &str, ics: String| {
                let bearer = bearer.clone();
                let uri = format!("/caldav/{cal_id}/{uid}.ics");
                async move {
                    let req = Request::builder()
                        .method("PUT")
                        .uri(uri)
                        .header("host", "mail.test")
                        .header("authorization", bearer)
                        .header("content-type", "text/calendar; charset=utf-8")
                        .body(common::full(ics))?;
                    let resp = common::send(addr, req).await;
                    let status = resp.status().as_u16();
                    let content_type = resp
                        .headers()
                        .get("content-type")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    let body = String::from_utf8(common::body_bytes(resp).await.to_vec())?;
                    Ok::<_, BoxError>((status, content_type, body))
                }
            };

            // Unsupported RRULEs must be rejected with 400 + CalDAV XML error without touching DB.
            for (uid, prop_line, expected_token) in [
                ("bad-hourly", "RRULE:FREQ=HOURLY;COUNT=3", "HOURLY"),
                (
                    "bad-minutely",
                    "RRULE:FREQ=MINUTELY;INTERVAL=15",
                    "MINUTELY",
                ),
                ("bad-secondly", "RRULE:FREQ=SECONDLY;COUNT=5", "SECONDLY"),
                (
                    "bad-dup-freq",
                    "RRULE:FREQ=HOURLY;FREQ=DAILY;COUNT=3",
                    "Duplicate FREQ",
                ),
                ("bad-byhour", "RRULE:FREQ=DAILY;BYHOUR=9,17", "BYHOUR"),
                ("bad-lower-rrule", "rrule:BYHOUR=9;FREQ=DAILY", "BYHOUR"),
                ("bad-bare-rrule", "rrule:", "FREQ"),
                ("bad-byminute", "RRULE:FREQ=DAILY;BYMINUTE=30", "BYMINUTE"),
                ("bad-bysecond", "RRULE:FREQ=DAILY;BYSECOND=0", "BYSECOND"),
                ("bad-byeaster", "RRULE:FREQ=YEARLY;BYEASTER=1", "BYEASTER"),
            ] {
                let ics = format!(
                    "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\n\
                     UID:{uid}\r\nSUMMARY:Bad RRULE\r\n\
                     DTSTART:19970902T090000Z\r\nDTEND:19970902T100000Z\r\n\
                     {prop_line}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
                );
                let (status, ct, body) = put_ics(uid, ics).await?;
                assert_eq!(
                    status, 400,
                    "{prop_line}: unexpected status {status} body={body}"
                );
                assert!(
                    ct.contains("application/xml"),
                    "{prop_line}: expected XML content-type, got {ct}"
                );
                assert!(
                    body.contains("<c:valid-calendar-data/>"),
                    "{prop_line}: missing valid-calendar-data tag in {body}"
                );
                assert!(
                    body.contains("<d:responsedescription>") && body.contains(expected_token),
                    "{prop_line}: missing description for {expected_token} in {body}"
                );
                let count: i64 = owner
                    .query_one(
                        "SELECT count(*) FROM calendar_events WHERE calendar_id=$1 AND uid=$2",
                        &[&cal_id, &uid],
                    )
                    .await?
                    .get(0);
                assert_eq!(
                    count, 0,
                    "{prop_line}: rejected PUT must not insert DB rows"
                );
            }

            // Valid RFC 5545 vectors (DATE-form UNTIL, inclusive UNTIL, WKST=SU, lowercase rrule:) must succeed.
            for (uid, dtstart, dtend, prop_line, expected_stored) in [
                (
                    "ok-date-until",
                    "DTSTART;VALUE=DATE:19970902",
                    "DTEND;VALUE=DATE:19970903",
                    "RRULE:FREQ=DAILY;UNTIL=19970905",
                    "FREQ=DAILY;UNTIL=19970905",
                ),
                (
                    "ok-inclusive-until",
                    "DTSTART:19970902T090000Z",
                    "DTEND:19970902T100000Z",
                    "RRULE:FREQ=DAILY;UNTIL=19970904T090000Z",
                    "FREQ=DAILY;UNTIL=19970904T090000Z",
                ),
                (
                    "ok-wkst-su",
                    "DTSTART:19970902T090000Z",
                    "DTEND:19970902T100000Z",
                    "RRULE:FREQ=WEEKLY;INTERVAL=2;BYDAY=TU,SU;WKST=SU;COUNT=3",
                    "FREQ=WEEKLY;INTERVAL=2;BYDAY=TU,SU;WKST=SU;COUNT=3",
                ),
                (
                    "ok-lower-rrule",
                    "DTSTART:19970902T090000Z",
                    "DTEND:19970902T100000Z",
                    "rrule:FREQ=DAILY;COUNT=3",
                    "FREQ=DAILY;COUNT=3",
                ),
            ] {
                let ics = format!(
                    "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\n\
                     UID:{uid}\r\nSUMMARY:Valid RRULE\r\n\
                     {dtstart}\r\n{dtend}\r\n\
                     {prop_line}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
                );
                let (status, _, body) = put_ics(uid, ics).await?;
                assert_eq!(
                    status, 201,
                    "{prop_line}: expected 201, got {status} body={body}"
                );
                let stored: String = owner
                    .query_one(
                        "SELECT rrule FROM calendar_events WHERE calendar_id=$1 AND uid=$2",
                        &[&cal_id, &uid],
                    )
                    .await?
                    .get(0);
                assert_eq!(stored, expected_stored);
            }

            server.abort();
            let _ = server.await;
            owner
                .execute("DELETE FROM calendars WHERE id=$1", &[&cal_id])
                .await?;
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn webcal_resource_tags_and_report_ranges() -> Result<(), BoxError> {
        with_fixture(|db, owner, exec, keys, a, _| async move {
            let route = fixture_route(&db, exec, keys, DavBasicAuth::default()).await?;
            let (addr, server) = spawn_gateway(None, route).await?;
            let bearer = format!("Bearer {}", common::recovery_token(a.user));
            let call = |method: &'static str, uri: String, body: String, tag: Option<String>| {
                let bearer = bearer.clone();
                async move {
                    let mut request = Request::builder().method(method).uri(uri)
                        .header("host", "mail.test").header("origin", "http://mail.test")
                        .header("authorization", bearer);
                    if let Some(tag) = tag {
                        request = request.header("if-match", tag);
                    }
                    let reply = common::send(addr, request.body(common::full(body))?).await;
                    let status = reply.status().as_u16();
                    let headers = reply.headers().clone();
                    let data = String::from_utf8(common::body_bytes(reply).await.to_vec())?;
                    Ok::<_, BoxError>((status, headers, data))
                }
            };
            let created = owner.query_one(
                "SELECT sub_id,calendar_id FROM calendar_subscription_create($1,$2,'Feed','https://feed.test/x.ics')",
                &[&a.mailbox, &a.user],
            ).await?;
            let (sub, cal) = (created.get::<_,i64>(0), created.get::<_,i64>(1));
            let href = format!("/caldav/{cal}/weekly.ics");
            // December 2015 has four Mondays starting on the 7th. Only the
            // second occurrence moves, to Wednesday the 23rd.
            let series = r#"[{
                "uid":"weekly","title":"Master","timeZone":"UTC","recurrenceRule":"FREQ=WEEKLY;COUNT=4",
                "start":"2015-12-07T09:00:00Z","end":"2015-12-07T10:00:00Z",
                "exdates":["2015-12-28T09:00:00Z"],
                "detached":[{"uid":"weekly","title":"Moved","timeZone":"UTC","recurrenceId":"2015-12-14T09:00:00Z",
                             "start":"2015-12-23T09:00:00Z","end":"2015-12-23T10:00:00Z"},
                            {"uid":"weekly","recurrenceId":"2015-12-21T09:00:00Z","status":"cancelled"}]
            }]"#;
            let refresh = "SELECT calendar_subscription_refresh($1,$2,$3::text::jsonb)";
            owner.query_one(refresh, &[&sub, &cal, &series]).await?;
            let (status, headers, data) = call("GET", href.clone(), String::new(), None).await?;
            assert_eq!(status, 200);
            let original = headers["etag"].to_str()?.to_owned();
            assert!(original.len() > 2 && original.starts_with('"') && original.ends_with('"'));
            assert_eq!(data.matches("BEGIN:VEVENT").count(), 2);
            assert!(data.contains("RECURRENCE-ID:20151214T090000Z"));
            assert!(data.contains("DTSTART:20151223T090000Z"));
            assert!(data.contains("EXDATE:20151221T090000Z"));
            assert!(data.contains("EXDATE:20151228T090000Z"));

            let changed = series.replace("Moved", "Changed");
            owner.query_one(refresh, &[&sub, &cal, &changed]).await?;
            let (status, headers, data) = call("GET", href.clone(), String::new(), None).await?;
            assert_eq!(status, 200);
            let updated = headers["etag"].to_str()?.to_owned();
            assert_ne!(updated, original);
            assert!(data.contains("SUMMARY:Changed"));
            let (status, _, _) = call("DELETE", href.clone(), String::new(), Some(original)).await?;
            assert_eq!(status, 412, "stale conditional delete");
            let report = |attrs: &str| {
                let body = format!(r#"<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
                    <d:prop><d:getetag/><c:calendar-data/></d:prop>
                    <c:filter><c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT">
                    <c:time-range {attrs}/></c:comp-filter></c:comp-filter></c:filter></c:calendar-query>"#);
                call("REPORT", format!("/caldav/{cal}/"), body, None)
            };
            for (attrs, want) in [
                (r#"start="20151208T000000Z""#,403),
                (r#"end="20151230T000000Z""#,403),
                (r#"start="" end="20151230T000000Z""#,400),
                (r#"start="20151301T000000Z" end="20151230T000000Z""#,400),
                (r#"start="20151230T000000Z" end="20151230T000000Z""#,400),
                (r#"start="20151230T000000Z" end="20151201T000000Z""#,400),
                ("",400),
            ] {
                let (status, _, body) = report(attrs).await?;
                assert_eq!(status, want, "{attrs}");
                assert!(!body.contains("weekly.ics") && !body.contains("multistatus"));
                if want == 403 {
                    assert!(body.contains("supported-filter"));
                }
            }
            for day in [14,21,23,28] {
                let attrs = format!(r#"start="201512{day}T000000Z" end="201512{day}T235959Z""#);
                let (status, _, body) = report(&attrs).await?;
                assert_eq!(status, 207, "{body}");
                assert_eq!(body.matches("weekly.ics").count(), usize::from(day == 23), "{body}");
                if day == 23 {
                    assert!(body.contains(updated.trim_matches('"')) && body.contains("SUMMARY:Changed"));
                }
            }
            server.abort();
            let _ = server.await;
            owner.execute("DELETE FROM calendars WHERE mailbox_id=$1", &[&a.mailbox]).await?;
            Ok(())
        }).await
    }

    /// End-to-end DB-backed regression tests for #302 (CalDAV fixes).
    #[tokio::test]
    async fn wave5c_caldav_fixes() -> Result<(), BoxError> {
        with_fixture(|db, owner, exec, keys, a, email| async move {
            let route = fixture_route(&db, exec, keys, DavBasicAuth::default()).await?;
            let (addr, server) = spawn_gateway(None, route).await?;
            let bearer = format!("Bearer {}", common::recovery_token(a.user));
            let call = |method: &'static str, uri: String, body: String, extra: Vec<(&'static str, String)>| {
                let bearer = bearer.clone();
                async move {
                    let mut req = Request::builder()
                        .method(method)
                        .uri(uri)
                        .header("host", "mail.test")
                        .header("origin", "http://mail.test")
                        .header("authorization", bearer);
                    for (k, v) in extra {
                        req = req.header(k, v);
                    }
                    let resp = common::send(addr, req.body(common::full(body))?).await;
                    let status = resp.status().as_u16();
                    let headers = resp.headers().clone();
                    let text = String::from_utf8(common::body_bytes(resp).await.to_vec())?;
                    Ok::<_, BoxError>((status, headers, text))
                }
            };

            // 1. MKCALENDAR succeeds (201 Created + Location) instead of 403.
            let mk_body = r#"<c:mkcalendar xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:"><d:set><d:prop><d:displayname>Wave5C Cal</d:displayname></d:prop></d:set></c:mkcalendar>"#.to_string();
            let (status, headers, body) = call("MKCALENDAR", "/caldav/w5c-new/".into(), mk_body, vec![]).await?;
            assert_eq!(status, 201, "MKCALENDAR failed: {body}");
            let loc = headers
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or("missing Location header")?
                .to_owned();
            let cal_id: i64 = loc
                .trim_start_matches("/caldav/")
                .trim_end_matches('/')
                .parse()?;

            // 2. PROPFIND root & calendar emit <collection/> and <calendar/> resourcetype markers.
            let (status, _, pf_root) = call(
                "PROPFIND",
                "/caldav/".into(),
                r#"<d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/><d:displayname/></d:prop></d:propfind>"#.into(),
                vec![("depth", "1".into())],
            )
            .await?;
            assert_eq!(status, 207);
            assert!(pf_root.contains("<collection></collection>"), "{pf_root}");
            assert!(
                pf_root.contains(r#"<calendar xmlns="urn:ietf:params:xml:ns:caldav"></calendar>"#),
                "{pf_root}"
            );

            // 3. PUT event with America/New_York TZID, ORGANIZER, ATTENDEE, SEQUENCE:3.
            let ics_create = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\n\
                UID:w5c-evt-1\r\nSEQUENCE:3\r\nSUMMARY:NY Standup\r\n\
                DTSTART;TZID=America/New_York:20260715T100000\r\n\
                DTEND;TZID=America/New_York:20260715T110000\r\n\
                ORGANIZER;CN=Lead:mailto:lead@w5c.test\r\n\
                ATTENDEE;CN=Alice;ROLE=REQ-PARTICIPANT;PARTSTAT=ACCEPTED;RSVP=TRUE:mailto:alice@w5c.test\r\n\
                END:VEVENT\r\nEND:VCALENDAR\r\n".to_string();
            let (status, headers1, body) = call(
                "PUT",
                format!("/caldav/{cal_id}/w5c-evt-1.ics"),
                ics_create.clone(),
                vec![("content-type", "text/calendar".into())],
            )
            .await?;
            assert_eq!(status, 201, "PUT create failed: {body}");
            let etag1 = headers1
                .get("etag")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            assert!(!etag1.is_empty() && etag1 != "\"\"", "create ETag empty: {etag1}");

            // 4. PUT update returns a non-empty ETag.
            let ics_update = ics_create.replace("NY Standup", "NY Standup Updated");
            let (status, headers2, body) = call(
                "PUT",
                format!("/caldav/{cal_id}/w5c-evt-1.ics"),
                ics_update,
                vec![("content-type", "text/calendar".into())],
            )
            .await?;
            assert_eq!(status, 204, "PUT update failed: {body}");
            let etag2 = headers2
                .get("etag")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            assert!(!etag2.is_empty() && etag2 != "\"\"", "update ETag empty: {etag2}");

            // 5. GET returns organizer, attendees, SEQUENCE, local-converted TZ wall clock, and DST VTIMEZONE.
            let (status, _, got_ics) = call("GET", format!("/caldav/{cal_id}/w5c-evt-1.ics"), String::new(), vec![]).await?;
            assert_eq!(status, 200);
            let unfolded = got_ics.replace("\r\n ", "");
            assert!(unfolded.contains("BEGIN:VTIMEZONE\r\n"), "{got_ics}");
            assert!(unfolded.contains("BEGIN:STANDARD\r\n"), "{got_ics}");
            assert!(unfolded.contains("BEGIN:DAYLIGHT\r\n"), "{got_ics}");
            assert!(unfolded.contains("DTSTART;TZID=America/New_York:20260715T100000\r\n"), "{got_ics}");
            assert!(unfolded.contains("DTEND;TZID=America/New_York:20260715T110000\r\n"), "{got_ics}");
            assert!(unfolded.contains("SEQUENCE:3\r\n"), "{got_ics}");
            assert!(unfolded.contains("ORGANIZER;CN=Lead:mailto:lead@w5c.test\r\n"), "{got_ics}");
            assert!(unfolded.contains("ATTENDEE;CN=Alice;ROLE=REQ-PARTICIPANT;PARTSTAT=ACCEPTED;RSVP=TRUE:mailto:alice@w5c.test\r\n"), "{got_ics}");

            // 6. VTODO GET returns DUE, PRIORITY, PERCENT-COMPLETE, COMPLETED.
            owner.execute(
                "INSERT INTO calendar_events(calendar_id,uid,component_type,title,start_at,end_at,due_at,completed_at,priority,percent_complete,status,etag) \
                 VALUES($1,'w5c-todo-1','VTODO','Finish docs','2026-07-15T14:00:00Z','2026-07-15T15:00:00Z','2026-07-16T18:00:00Z','2026-07-16T17:00:00Z',1,100,'completed','todo-etag')",
                &[&cal_id],
            ).await?;
            let (status, _, todo_ics) = call("GET", format!("/caldav/{cal_id}/w5c-todo-1.ics"), String::new(), vec![]).await?;
            assert_eq!(status, 200);
            assert!(todo_ics.contains("DUE:20260716T180000Z\r\n"), "{todo_ics}");
            assert!(todo_ics.contains("COMPLETED:20260716T170000Z\r\n"), "{todo_ics}");
            assert!(todo_ics.contains("PRIORITY:1\r\n"), "{todo_ics}");
            assert!(todo_ics.contains("PERCENT-COMPLETE:100\r\n"), "{todo_ics}");

            // 7. calendar-multiget works on both calendar path and root /caldav/.
            let mg_body = format!(
                r#"<c:calendar-multiget xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop><d:getetag/><c:calendar-data/></d:prop><d:href>/caldav/{cal_id}/w5c-evt-1.ics</d:href></c:calendar-multiget>"#
            );
            let (status, _, mg_cal) = call("REPORT", format!("/caldav/{cal_id}/"), mg_body.clone(), vec![]).await?;
            assert_eq!(status, 207, "calendar multiget failed: {mg_cal}");
            assert!(mg_cal.contains("NY Standup Updated"), "{mg_cal}");
            let (status, _, mg_root) = call("REPORT", "/caldav/".into(), mg_body, vec![]).await?;
            assert_eq!(status, 207, "root calendar multiget failed: {mg_root}");
            assert!(mg_root.contains("NY Standup Updated"), "{mg_root}");

            // 8. Nested comp-filter time-range filters events accurately.
            let q_miss = r#"<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop><d:getetag/></d:prop><c:filter><c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT"><c:time-range start="20260801T000000Z" end="20260802T000000Z"/></c:comp-filter></c:comp-filter></c:filter></c:calendar-query>"#.to_string();
            let (status, _, q_miss_body) = call("REPORT", format!("/caldav/{cal_id}/"), q_miss, vec![]).await?;
            assert_eq!(status, 207);
            assert!(!q_miss_body.contains("w5c-evt-1"), "out-of-range event leaked: {q_miss_body}");
            let q_hit = r#"<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop><d:getetag/></d:prop><c:filter><c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT"><c:time-range start="20260715T000000Z" end="20260716T000000Z"/></c:comp-filter></c:comp-filter></c:filter></c:calendar-query>"#.to_string();
            let (status, _, q_hit_body) = call("REPORT", format!("/caldav/{cal_id}/"), q_hit, vec![]).await?;
            assert_eq!(status, 207);
            assert!(q_hit_body.contains("w5c-evt-1"), "in-range event missing: {q_hit_body}");
            assert!(!q_hit_body.contains("w5c-todo-1"), "VTODO leaked into VEVENT filter: {q_hit_body}");

            // 9. free-busy-query returns mailto:<email> and VFREEBUSY interval.
            let fb_body = r#"<c:free-busy-query xmlns:c="urn:ietf:params:xml:ns:caldav"><c:time-range start="20260715T000000Z" end="20260716T000000Z"/></c:free-busy-query>"#.to_string();
            let (status, _, fb_resp) = call("REPORT", format!("/caldav/{cal_id}/"), fb_body, vec![]).await?;
            assert_eq!(status, 207, "free-busy-query failed: {fb_resp}");
            assert!(fb_resp.contains(&format!("mailto:{email}")), "{fb_resp}");
            assert!(fb_resp.contains("BEGIN:VFREEBUSY"), "{fb_resp}");
            assert!(fb_resp.contains("20260715T140000Z/20260715T150000Z"), "{fb_resp}");

            server.abort();
            let _ = server.await;
            owner
                .execute("DELETE FROM calendars WHERE mailbox_id=$1", &[&a.mailbox])
                .await?;
            Ok(())
        })
        .await
    }
}
