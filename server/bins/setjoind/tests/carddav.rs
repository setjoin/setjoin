//! CardDAV through the mounted gateway and a real external client.
pub mod calendar_mail_checks;
mod carddav_oracle;
mod common;
mod dav_checks;
mod dav_live;

#[tokio::test]
async fn incomplete_sync_returns_no_token() -> Result<(), common::BoxError> {
    carddav_oracle::run("sync", "success", Some("read-delta")).await
}

#[tokio::test]
async fn incomplete_directory_sync_returns_no_token() -> Result<(), common::BoxError> {
    carddav_oracle::run("gal-sync", "success", Some("read-delta")).await
}

#[tokio::test]
async fn create_rolls_back_without_a_stored_etag() -> Result<(), common::BoxError> {
    carddav_oracle::run("put", "success", Some("missing-etag")).await
}

#[tokio::test]
async fn update_rolls_back_without_a_stored_etag() -> Result<(), common::BoxError> {
    carddav_oracle::run("put-update", "success", Some("missing-etag")).await
}

#[tokio::test]
async fn options_success() -> Result<(), common::BoxError> {
    carddav_oracle::run("options", "success", None).await
}

#[tokio::test]
async fn propfind_success() -> Result<(), common::BoxError> {
    carddav_oracle::run("propfind", "success", None).await
}

#[tokio::test]
async fn get_success() -> Result<(), common::BoxError> {
    carddav_oracle::run("get", "success", None).await
}

#[tokio::test]
async fn propfind_members() -> Result<(), common::BoxError> {
    carddav_oracle::run("propfind", "members", None).await
}

#[tokio::test]
async fn reports_success() -> Result<(), common::BoxError> {
    for kind in ["query", "multiget", "sync"] {
        carddav_oracle::run(kind, "success", None).await?;
    }
    Ok(())
}

#[tokio::test]
async fn writes_success() -> Result<(), common::BoxError> {
    for kind in ["put", "put-update", "delete"] {
        carddav_oracle::run(kind, "success", None).await?;
    }
    Ok(())
}

#[tokio::test]
async fn gal_success() -> Result<(), common::BoxError> {
    for kind in [
        "gal-options",
        "gal-propfind",
        "gal-get",
        "gal-query",
        "gal-multiget",
        "gal-sync",
        "gal-put",
        "gal-delete",
    ] {
        carddav_oracle::run(kind, "success", None).await?;
    }
    Ok(())
}

macro_rules! case {
    ($name:ident,$route:literal,$label:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            carddav_oracle::run($route, $label, None).await
        }
    };
}
case!(
    qualification_options_cross_tenant,
    "options",
    "cross-tenant"
);
case!(
    qualification_options_invalid_input,
    "options",
    "invalid-input"
);
case!(
    qualification_propfind_cross_tenant,
    "propfind",
    "cross-tenant"
);
case!(
    qualification_propfind_invalid_input,
    "propfind",
    "invalid-input"
);
case!(qualification_get_cross_tenant, "get", "cross-tenant");
case!(qualification_get_invalid_input, "get", "invalid-input");
case!(qualification_query_cross_tenant, "query", "cross-tenant");
case!(qualification_query_invalid_input, "query", "invalid-input");
case!(
    qualification_multiget_cross_tenant,
    "multiget",
    "cross-tenant"
);
case!(
    qualification_multiget_invalid_input,
    "multiget",
    "invalid-input"
);
case!(qualification_sync_cross_tenant, "sync", "cross-tenant");
case!(qualification_sync_invalid_input, "sync", "invalid-input");
case!(qualification_put_cross_tenant, "put", "cross-tenant");
case!(qualification_put_invalid_input, "put", "invalid-input");
case!(
    qualification_put_update_cross_tenant,
    "put-update",
    "cross-tenant"
);
case!(
    qualification_put_update_invalid_input,
    "put-update",
    "invalid-input"
);
case!(qualification_delete_cross_tenant, "delete", "cross-tenant");
case!(
    qualification_delete_invalid_input,
    "delete",
    "invalid-input"
);
case!(
    qualification_unsupported_cross_tenant,
    "unsupported",
    "cross-tenant"
);
case!(
    qualification_unsupported_invalid_input,
    "unsupported",
    "invalid-input"
);
case!(qualification_unsupported_success, "unsupported", "success");
case!(
    qualification_gal_options_cross_tenant,
    "gal-options",
    "cross-tenant"
);
case!(
    qualification_gal_options_invalid_input,
    "gal-options",
    "invalid-input"
);
case!(
    qualification_gal_propfind_cross_tenant,
    "gal-propfind",
    "cross-tenant"
);
case!(
    qualification_gal_propfind_invalid_input,
    "gal-propfind",
    "invalid-input"
);
case!(
    qualification_gal_get_cross_tenant,
    "gal-get",
    "cross-tenant"
);
case!(
    qualification_gal_get_invalid_input,
    "gal-get",
    "invalid-input"
);
case!(
    qualification_gal_query_cross_tenant,
    "gal-query",
    "cross-tenant"
);
case!(
    qualification_gal_query_invalid_input,
    "gal-query",
    "invalid-input"
);
case!(
    qualification_gal_multiget_cross_tenant,
    "gal-multiget",
    "cross-tenant"
);
case!(
    qualification_gal_multiget_invalid_input,
    "gal-multiget",
    "invalid-input"
);
case!(
    qualification_gal_sync_cross_tenant,
    "gal-sync",
    "cross-tenant"
);
case!(
    qualification_gal_sync_invalid_input,
    "gal-sync",
    "invalid-input"
);
case!(
    qualification_gal_put_cross_tenant,
    "gal-put",
    "cross-tenant"
);
case!(
    qualification_gal_put_invalid_input,
    "gal-put",
    "invalid-input"
);
case!(
    qualification_gal_delete_cross_tenant,
    "gal-delete",
    "cross-tenant"
);
case!(
    qualification_gal_delete_invalid_input,
    "gal-delete",
    "invalid-input"
);
case!(
    qualification_entitlement_cross_tenant,
    "entitlement",
    "cross-tenant"
);
case!(
    qualification_entitlement_invalid_input,
    "entitlement",
    "invalid-input"
);
case!(qualification_entitlement_success, "entitlement", "success");
case!(edge_put_repeat, "put", "repeat");
case!(edge_put_update_repeat, "put-update", "repeat");
case!(edge_delete_repeat, "delete", "repeat");
case!(edge_gal_propfind_repeat, "gal-propfind", "repeat");
case!(edge_gal_get_repeat, "gal-get", "repeat");
case!(edge_gal_query_repeat, "gal-query", "repeat");
case!(edge_gal_multiget_repeat, "gal-multiget", "repeat");
case!(edge_gal_sync_repeat, "gal-sync", "repeat");
case!(edge_gal_put_repeat, "gal-put", "repeat");
case!(edge_gal_delete_repeat, "gal-delete", "repeat");
case!(edge_propfind_properties, "propfind", "properties");
case!(edge_propfind_resource, "propfind", "resource");
case!(edge_propfind_depth0, "propfind", "depth0");
case!(edge_propfind_limit, "propfind", "limit");
case!(edge_propfind_gal_off, "propfind", "gal-off");
case!(get_typed_contact, "get", "typed");
case!(edge_get_fold, "get", "fold");
case!(edge_get_encoded, "get", "encoded");
case!(edge_query_filter, "query", "filter");
case!(edge_query_no_match, "query", "no-match");
case!(edge_query_unknown, "query", "unknown");
case!(edge_query_wrong_namespace, "query", "wrong-namespace");
case!(edge_query_limit, "query", "limit");
case!(edge_multiget_uid_collision, "multiget", "uid-collision");
case!(edge_sync_current, "sync", "current");
case!(edge_sync_removed, "sync", "removed");
case!(edge_sync_updated, "sync", "updated");
case!(edge_sync_pruned, "sync", "pruned");
case!(edge_sync_resync, "sync", "resync");
case!(edge_sync_future, "sync", "future");
case!(edge_put_if_none, "put", "if-none");
case!(edge_put_if_match_missing, "put", "if-match-missing");
case!(edge_put_bad_path, "put", "bad-path");
case!(edge_put_limit, "put", "limit");
case!(edge_put_vcard4, "put", "vcard4");
case!(edge_put_photo, "put", "photo");
case!(edge_put_update_if_match, "put-update", "if-match");
case!(edge_put_update_if_match_good, "put-update", "if-match-good");
case!(edge_delete_if_match, "delete", "if-match");
case!(edge_delete_if_match_good, "delete", "if-match-good");
case!(edge_delete_bad_path, "delete", "bad-path");
case!(edge_unsupported_head, "unsupported", "head");
case!(edge_unsupported_mkcol, "unsupported", "mkcol");
case!(edge_unsupported_proppatch, "unsupported", "proppatch");
case!(edge_unsupported_copy, "unsupported", "copy");
case!(edge_unsupported_move, "unsupported", "move");
case!(edge_unsupported_lock, "unsupported", "lock");
case!(edge_unsupported_unlock, "unsupported", "unlock");
case!(edge_gal_get_disabled, "gal-get", "disabled");
case!(edge_gal_get_hidden, "gal-get", "hidden");
case!(edge_gal_get_guest, "gal-get", "guest");
case!(edge_gal_get_gal_off, "gal-get", "gal-off");
case!(edge_gal_get_full_profile, "gal-get", "full-profile");
case!(edge_gal_propfind_properties, "gal-propfind", "properties");
case!(edge_gal_propfind_depth0, "gal-propfind", "depth0");
case!(edge_gal_propfind_gal_off, "gal-propfind", "gal-off");
case!(edge_gal_propfind_limit, "gal-propfind", "limit");
case!(edge_gal_query_alias_filter, "gal-query", "alias-filter");
case!(edge_gal_query_hidden_manager, "gal-query", "hidden-manager");
case!(edge_gal_query_guest, "gal-query", "guest");
case!(edge_gal_query_gal_off, "gal-query", "gal-off");
case!(edge_gal_multiget_gal_off, "gal-multiget", "gal-off");
case!(edge_gal_sync_current, "gal-sync", "current");
case!(edge_gal_sync_removed, "gal-sync", "removed");
case!(edge_gal_sync_never_visible, "gal-sync", "never-visible");
case!(edge_gal_sync_count_mismatch, "gal-sync", "count-mismatch");
case!(edge_gal_sync_future, "gal-sync", "future");
case!(edge_gal_sync_gal_off, "gal-sync", "gal-off");
case!(edge_gal_put_gal_off, "gal-put", "gal-off");
case!(edge_gal_delete_gal_off, "gal-delete", "gal-off");

#[tokio::test]
async fn scan_errors_preserve_contacts() -> Result<(), common::BoxError> {
    for route in ["get", "put-update", "delete"] {
        carddav_oracle::run(route, "bad-json", None).await?;
    }
    Ok(())
}

#[tokio::test]
async fn recovery_before_commit() -> Result<(), common::BoxError> {
    for route in ["put", "put-update", "delete", "gal-sync"] {
        carddav_oracle::run(route, "success", Some("commit-before")).await?;
    }
    Ok(())
}
#[tokio::test]
async fn recovery_after_commit() -> Result<(), common::BoxError> {
    for route in ["put", "put-update", "delete", "gal-sync"] {
        carddav_oracle::run(route, "success", Some("commit-after")).await?;
    }
    Ok(())
}
macro_rules! mutant_case {
    ($name:ident,$route:literal,$label:literal,$mutant:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            carddav_oracle::run($route, $label, Some($mutant)).await
        }
    };
}
mutant_case!(mutants_no_notify, "put", "success", "no-notify");
mutant_case!(mutants_no_audit, "entitlement", "success", "no-audit");
mutant_case!(
    mutants_no_tenant_filter,
    "get",
    "cross-tenant",
    "no-tenant-filter"
);
mutant_case!(mutants_double_bump, "put", "success", "double-bump");
#[tokio::test]
async fn real_client_sessions() -> Result<(), common::BoxError> {
    carddav_oracle::run("client-session", "vdirsyncer", None).await
}
#[tokio::test]
async fn executable_client_sessions() -> Result<(), common::BoxError> {
    carddav_oracle::run("client-executable", "vdirsyncer", None).await
}
case!(multiget_rejects_an_unreadable_vcard, "multiget", "bad-json");
case!(query_rejects_an_unreadable_vcard, "query", "bad-json");
case!(propfind_rejects_an_unreadable_vcard, "propfind", "bad-json");
case!(
    resource_rejects_an_unreadable_vcard,
    "propfind",
    "bad-resource"
);
case!(multiget_rejects_an_unloaded_contact, "multiget", "unloaded");
case!(
    multiget_rejects_a_late_contact_error,
    "multiget",
    "late-read"
);
case!(query_rejects_a_late_contact_error, "query", "late-read");
case!(
    propfind_rejects_a_late_contact_error,
    "propfind",
    "late-read"
);
case!(home_rejects_a_failed_book_list, "propfind", "book-fault");
case!(query_rejects_a_failed_book_lookup, "query", "book-fault");
case!(sync_rejects_a_failed_book_lookup, "sync", "book-fault");
case!(
    gal_multiget_rejects_partial_disclosure,
    "gal-multiget",
    "directory-fault"
);
case!(
    gal_propfind_rejects_partial_disclosure,
    "gal-propfind",
    "directory-fault"
);
case!(
    gal_query_rejects_partial_disclosure,
    "gal-query",
    "directory-fault"
);
case!(gal_get_rejects_failed_read, "gal-get", "directory-fault");
case!(
    gal_multiget_rejects_unloaded_revision,
    "gal-multiget",
    "missing-revision"
);
case!(fault_put_db_fault, "put", "db-fault");
case!(fault_put_unaccounted, "put", "unaccounted");
case!(fault_put_bad_accounting, "put", "bad-accounting");
case!(fault_put_update_db_fault, "put-update", "db-fault");
case!(fault_put_update_unaccounted, "put-update", "unaccounted");
case!(
    fault_put_update_bad_accounting,
    "put-update",
    "bad-accounting"
);
case!(fault_delete_db_fault, "delete", "db-fault");
case!(fault_delete_unaccounted, "delete", "unaccounted");
case!(fault_delete_bad_accounting, "delete", "bad-accounting");
case!(fault_sync_db_fault, "sync", "db-fault");
case!(fault_gal_sync_db_fault, "gal-sync", "db-fault");

#[tokio::test]
async fn stale_contacts_are_accounted() -> Result<(), common::BoxError> {
    carddav_oracle::accounting::stale().await
}

case!(
    disabled_bridge_is_native_not_found,
    "options",
    "bridge-disabled"
);

mod basic_tests {
    use super::carddav_oracle::{fixture_route, SERIAL};
    use super::common::{self, BoxError};
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use futures_util::FutureExt;
    use hyper::{Request, Response};
    use setjoin_conformance::{fixture, harness::Db};
    use setjoin_http_adapters::{
        carddav::CardDavRoute, dav_auth::DavBasicAuth, Intercept, TrustedProxies,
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
        let Some(db) = Db::for_case("carddav-basic-auth") else {
            return Ok(());
        };
        let owner = Arc::new(db.connect().await?);
        let a = fixture::account(&owner, "carddav-basic").await?;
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
        route: CardDavRoute<setjoin_authz::jwks::Jwks>,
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

    async fn send_carddav(
        addr: std::net::SocketAddr,
        method: &str,
        auth: Option<&str>,
        cookie: Option<&str>,
    ) -> Result<(u16, Option<String>, String), BoxError> {
        let mut req = Request::builder()
            .method(method)
            .uri("/carddav/")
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
            let app_token = "carddav-basic-app-pw-1";
            owner
                .execute(
                    "INSERT INTO app_passwords(user_id,name,label,token_hash) VALUES($1,'carddav','carddav',$2)",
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
                send_carddav(addr, "OPTIONS", Some(&basic_header(&email, app_token)), None).await?;
            assert_eq!(status, 200);
            let (status, _, body) = send_carddav(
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
            assert!(intercepts.iter().all(|m| m.protocol == "carddav" && m.username == email));
            let records = threat.records.lock().unwrap().clone();
            assert_eq!(records.len(), 2);
            assert!(records.iter().all(|(m, ok, uid)| m.protocol == "carddav" && *ok && *uid == a.user));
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
            let pw = "carddav-Account-Password1";
            let hash = bcrypt::hash_with_result(pw, 4)
                .unwrap()
                .format_for_version(bcrypt::Version::TwoA);
            owner
                .execute("UPDATE users SET password_hash=$1 WHERE id=$2", &[&hash, &a.user])
                .await?;
            let app_token = "carddav-basic-app-pw-guest";
            owner
                .execute(
                    "INSERT INTO app_passwords(user_id,name,label,token_hash) VALUES($1,'carddav','carddav',$2)",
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
                send_carddav(addr, "OPTIONS", Some(&basic_header(&email, pw)), None).await?;
            assert_eq!(status, 401);
            assert_eq!(www.as_deref(), Some("Negotiate, Bearer realm=\"mailserver\""));

            // TOTP account password refused
            owner
                .execute("UPDATE users SET totp_enabled=true WHERE id=$1", &[&a.user])
                .await?;
            let (status, www, _) =
                send_carddav(addr, "OPTIONS", Some(&basic_header(&email, pw)), None).await?;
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
                send_carddav(addr, "OPTIONS", Some(&basic_header(&email, app_token)), None).await?;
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
                let (status, www, _) = send_carddav(addr, "OPTIONS", bad, None).await?;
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
                send_carddav(addr, "OPTIONS", Some(&basic_header(&email, app_token)), None).await?;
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
            let app_token = "carddav-basic-app-pw-threat";
            owner
                .execute(
                    "INSERT INTO app_passwords(user_id,name,label,token_hash) VALUES($1,'carddav','carddav',$2)",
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
                    send_carddav(addr, "OPTIONS", Some(&basic_header(&email, app_token)), None).await?;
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
                send_carddav(addr, "OPTIONS", Some(&basic_header(&email, app_token)), None).await?;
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
                send_carddav(addr, "OPTIONS", Some("Negotiate YII="), None).await?;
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
    async fn personal_queries_match_scoped_property_values_before_the_limit() -> Result<(), BoxError>
    {
        with_fixture(|db, owner, exec, keys, a, _email| async move {
            let books = owner.query(
                "INSERT INTO addressbooks(mailbox_id,name) VALUES($1,'Primary'),($1,'Other') RETURNING id",
                &[&a.mailbox]
            ).await?;
            let book: i64 = books[0].get(0);
            let other: i64 = books[1].get(0);
            // Same UID and values in another owned book must not match this collection.
            owner.execute(
                r#"INSERT INTO contacts(addressbook_id,vcard_uid,display_name,etag,emails,phones,urls,company,categories)
                   SELECT b.id,f.uid,f.name,'version',f.mail::jsonb,f.phone::jsonb,f.url::jsonb,f.company,f.categories
                   FROM addressbooks b CROSS JOIN (VALUES
                     ('a','Alpha','[{"type":"work","address":"Beta@example.test","value":"shadow"},{"address":"second@test"}]',
                      '[{"number":"+134"}]','[{"url":"https://test/a"}]','A & B',ARRAY['One,Two','Three']),
                     ('b','Beta@example.test','[{"address":"","value":"legacy%_\\box@test"}]',
                      '[{"value":"+235"}]','[{"value":"https://test/b"}]','',ARRAY[]::text[]),
                     ('c','Empty','[]','[]','[]',NULL,ARRAY[]::text[])
                   ) AS f(uid,name,mail,phone,url,company,categories)
                   WHERE b.mailbox_id=$1 AND b.id IN ($2,$3)"#,
                &[&a.mailbox, &book, &other]
            ).await?;
            let route = fixture_route(&db, exec, keys, DavBasicAuth::default()).await?;
            let (addr, server) = spawn_gateway(None, route).await?;
            let token = format!("Bearer {}", common::recovery_token(a.user));
            let report = |collection: &str, filter: &str| {
                let body = format!(
                    r#"<c:addressbook-query xmlns:c="urn:ietf:params:xml:ns:carddav" xmlns:d="DAV:"><d:prop><d:getetag/></d:prop>{filter}</c:addressbook-query>"#
                );
                let request = Request::builder().method("REPORT")
                    .uri(format!("/carddav/{collection}/"))
                    .header("host","mail.test").header("origin","http://mail.test")
                    .header("authorization",&token).body(common::full(body));
                async move {
                    let resp = common::send(addr, request?).await;
                    let status = resp.status().as_u16();
                    let text = String::from_utf8(common::body_bytes(resp).await.to_vec())?;
                    Ok::<_, BoxError>((status, text))
                }
            };
            let collection = book.to_string();
            for (conditions, test, expected) in [
                (r#"<c:prop-filter name="FN"><c:text-match match-type="equals">BETA@example.test</c:text-match></c:prop-filter>"#, "anyof", "b"),
                (r#"<c:prop-filter name="email"><c:text-match match-type="starts-with">beta@</c:text-match></c:prop-filter>"#, "anyof", "a"),
                (r#"<c:prop-filter name="EMAIL"><c:text-match match-type="equals">beta@</c:text-match></c:prop-filter>"#, "anyof", ""),
                (r#"<c:prop-filter name="EMAIL"><c:text-match match-type="ends-with">Beta@</c:text-match></c:prop-filter>"#, "anyof", ""),
                (r#"<c:prop-filter name="EMAIL"><c:text-match>work</c:text-match></c:prop-filter>"#, "anyof", ""),
                (r#"<c:prop-filter name="EMAIL"><c:text-match>address</c:text-match></c:prop-filter>"#, "anyof", ""),
                (r#"<c:prop-filter name="EMAIL"><c:text-match>shadow</c:text-match></c:prop-filter>"#, "anyof", ""),
                (r#"<c:prop-filter name="EMAIL"><c:text-match>%_\box</c:text-match></c:prop-filter>"#, "anyof", "b"),
                (r#"<c:prop-filter name="EMAIL"><c:text-match>_</c:text-match></c:prop-filter>"#, "anyof", "b"),
                (r#"<c:prop-filter name="EMAIL"><c:text-match>%</c:text-match></c:prop-filter>"#, "anyof", "b"),
                (r#"<c:prop-filter name="EMAIL"><c:text-match negate-condition="yes">second@test</c:text-match></c:prop-filter>"#, "anyof", "b"),
                (r#"<c:prop-filter name="EMAIL"><c:is-not-defined/></c:prop-filter>"#, "anyof", "c"),
                (r#"<c:prop-filter name="EMAIL"/>"#, "anyof", "ab"),
                (r#"<c:prop-filter name="TEL"><c:text-match match-type="ends-with">35</c:text-match></c:prop-filter>"#, "anyof", "b"),
                (r#"<c:prop-filter name="URL"><c:text-match match-type="ends-with">/b</c:text-match></c:prop-filter>"#, "anyof", "b"),
                (r#"<c:prop-filter name="ORG"><c:is-not-defined/></c:prop-filter>"#, "anyof", "bc"),
                (r#"<c:prop-filter name="ORG"><c:text-match>A &amp; B</c:text-match></c:prop-filter>"#, "anyof", "a"),
                (r#"<c:prop-filter name="CATEGORIES"><c:text-match match-type="equals">One,Two</c:text-match></c:prop-filter>"#, "anyof", "a"),
                (r#"<c:prop-filter name="UID"><c:text-match>a</c:text-match></c:prop-filter><c:prop-filter name="TEL"><c:text-match>35</c:text-match></c:prop-filter>"#, "anyof", "ab"),
                (r#"<c:prop-filter name="UID"><c:text-match>a</c:text-match></c:prop-filter><c:prop-filter name="TEL"><c:text-match>35</c:text-match></c:prop-filter>"#, "allof", ""),
                (r#"<c:prop-filter name="EMAIL"/><c:prop-filter name="TEL"><c:text-match>134</c:text-match></c:prop-filter>"#, "allof", "a"),
                (r#"<c:prop-filter name="FN"><c:text-match collation="i;octet">alpha</c:text-match></c:prop-filter>"#, "anyof", ""),
                (r#"<c:prop-filter name="FN"><c:text-match collation="i;ascii-casemap">alpha</c:text-match></c:prop-filter>"#, "anyof", "a"),
            ] {
                let filter = format!(r#"<c:filter test="{test}">{conditions}</c:filter>"#);
                let (status, xml) = report(&collection, &filter).await?;
                assert_eq!(status,207,"{filter} {xml}");
                assert_eq!(xml.matches("<response>").count(),expected.len(),"{filter} {xml}");
                for uid in expected.chars() {
                    assert!(xml.contains(&format!("<href>/carddav/{book}/{uid}.vcf</href>")),"{filter} {xml}");
                }
            }
            for (filter, code, marker) in [
                ("<d:filter/>", 400, ""),
                (r#"<c:filter><d:prop-filter name="EMAIL"/></c:filter>"#, 400, ""),
                (r#"<c:filter><c:prop-filter name="FN"><d:text-match>Alpha</d:text-match></c:prop-filter></c:filter>"#, 400, ""),
                (r#"<c:filter><c:prop-filter name="UNKNOWN"/></c:filter>"#, 403, "supported-filter"),
                (r#"<c:filter><c:prop-filter name="FN"><c:text-match collation="bad">Alpha</c:text-match></c:prop-filter></c:filter>"#, 403, "supported-collation"),
                (r#"<c:filter><c:prop-filter name="FN"><c:text-match match-type="regex">.*</c:text-match></c:prop-filter></c:filter>"#, 403, "supported-filter"),
                (r#"<c:filter><c:prop-filter name="FN"><c:text-match>Alpha</c:text-match><c:text-match>Beta</c:text-match></c:prop-filter></c:filter>"#, 403, "supported-filter"),
            ] {
                let (status, xml) = report(&collection, filter).await?;
                assert_eq!(status, code, "{filter} {xml}");
                assert!(!xml.contains("<response>") && !xml.contains("<href>"), "{xml}");
                if code == 400 {
                    assert!(xml.is_empty(), "{xml}");
                } else {
                    assert!(xml.contains(marker), "{xml}");
                }
            }
            for bad in ["0", "-1", "not-a-book"] {
                let (status, body) = report(bad, "").await?;
                assert_eq!((status, body), (404, String::new()));
            }
            owner.execute(
                "INSERT INTO contacts(addressbook_id,vcard_uid,display_name,etag) \
                 SELECT b.id,'filler-'||n,'A filler '||n,'v' FROM addressbooks b \
                 CROSS JOIN generate_series(1,1001) n WHERE b.mailbox_id=$1 AND b.id=$2",
                &[&a.mailbox, &book]
            ).await?;
            for (filter, expected) in [
                ("", 1000),
                ("<c:limit><c:nresults>2</c:nresults></c:limit>", 2),
                (r#"<c:filter><c:prop-filter name="TEL"><c:text-match>235</c:text-match></c:prop-filter></c:filter>"#, 1),
            ] {
                let (status, xml) = report(&collection, filter).await?;
                assert_eq!(status, 207);
                assert_eq!(xml.matches("<response>").count(), expected);
                if expected == 1 {
                    assert!(xml.contains(&format!("<href>/carddav/{book}/b.vcf</href>")), "{xml}");
                }
            }
            server.abort();
            let _ = server.await;
            owner.execute("DELETE FROM addressbooks WHERE mailbox_id=$1 AND id IN ($2,$3)", &[&a.mailbox, &book, &other]).await?;
            Ok(())
        }).await
    }

    // Compare each REPORT resource with its own GET, independent of response order.
    fn check_same_name_cards(
        xml: &str,
        display_name: &str,
        expected: [(&str, &str); 2],
    ) -> Result<Vec<String>, BoxError> {
        #[derive(serde::Deserialize)]
        struct Multistatus {
            response: Vec<Resource>,
        }
        #[derive(serde::Deserialize)]
        struct Resource {
            href: String,
            propstat: Propstat,
        }
        #[derive(serde::Deserialize)]
        struct Propstat {
            status: String,
            prop: Properties,
        }
        #[derive(serde::Deserialize)]
        struct Properties {
            displayname: String,
            getetag: String,
            #[serde(rename = "address-data")]
            data: String,
        }
        let result: Multistatus = quick_xml::de::from_str(xml)?;
        assert_eq!(result.response.len(), expected.len());
        let mut tags = Vec::new();
        for (href, card) in expected {
            let item = result
                .response
                .iter()
                .find(|item| item.href == href)
                .ok_or("missing CardDAV resource")?;
            assert_eq!(item.propstat.status, "HTTP/1.1 200 OK");
            assert_eq!(item.propstat.prop.displayname, display_name);
            assert_eq!(item.propstat.prop.data, card);
            let tag = &item.propstat.prop.getetag;
            assert!(tag.len() > 2 && tag.starts_with('"') && tag.ends_with('"'));
            tags.push(tag.clone());
        }
        Ok(tags)
    }

    async fn check_grouped_v3_put<F>(
        book: i64,
        call: impl Fn(&'static str, String, String, Vec<(&'static str, String)>) -> F,
    ) -> Result<(), BoxError>
    where
        F: std::future::Future<Output = Result<(u16, String), BoxError>>,
    {
        // The outer markers are bare. RFC 2426 §4 also allows these grouped
        // interior boundaries, so this is a pair even though both FNs match.
        let one = concat!(
            "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:one\r\nFN:Jane Doe\r\n",
            "N:Doe;Jane;;;\r\nEMAIL:one@example.test\r\na.END:VCARD\r\n"
        );
        let two = concat!(
            "b.BEGIN:VCARD\r\nVERSION:3.0\r\nUID:two\r\nFN:Jane Doe\r\n",
            "N:Doe;Jane;;;\r\nEMAIL:two@example.test\r\nEND:VCARD\r\n"
        );
        let pair = format!("{one}{two}");
        let grouped = two.replace("END:VCARD", "b.END:VCARD");
        let one_href = format!("/carddav/{book}/one.vcf");
        let two_href = format!("/carddav/{book}/two.vcf");
        let put = |href: &str, data: &str| call("PUT", href.into(), data.into(), vec![]);
        let get = |href: &str| call("GET", href.into(), String::new(), vec![]);
        assert_eq!(put(&two_href, &pair).await?, (400, String::new()));
        assert_eq!(get(&one_href).await?, (404, String::new()));
        assert_eq!(get(&two_href).await?, (404, String::new()));
        assert_eq!(put(&one_href, &grouped).await?, (409, String::new()));
        assert_eq!(put(&one_href, one).await?.0, 201);
        assert_eq!(put(&two_href, &grouped).await?.0, 201);

        let report = format!(
            r#"<c:addressbook-multiget xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:carddav">
                <d:prop><d:displayname/><d:getetag/><c:address-data/></d:prop>
                <d:href>{one_href}</d:href><d:href>{two_href}</d:href>
            </c:addressbook-multiget>"#
        );
        let snapshot = async || {
            let (status, left) = get(&one_href).await?;
            assert_eq!(status, 200);
            let (status, right) = get(&two_href).await?;
            assert_eq!(status, 200);
            for (card, uid) in [(&left, "one"), (&right, "two")] {
                assert!(card.contains(&format!("UID:{uid}\r\n")));
                assert_eq!(card.matches("\r\nEMAIL;").count(), 1);
                assert!(card.contains(&format!(":{uid}@example.test\r\n")));
            }
            let (status, xml) = call(
                "REPORT",
                format!("/carddav/{book}/"),
                report.clone(),
                vec![("depth", "0".into())],
            )
            .await?;
            assert_eq!(status, 207);
            let cards = [
                (one_href.as_str(), left.as_str()),
                (two_href.as_str(), right.as_str()),
            ];
            let tags = check_same_name_cards(&xml, "Jane Doe", cards)?;
            Ok::<_, BoxError>((left, right, tags))
        };
        let before = snapshot().await?;
        for _ in 0..2 {
            assert_eq!(put(&two_href, &pair).await?, (400, String::new()));
            assert_eq!(snapshot().await?, before);
        }
        Ok(())
    }

    /// End-to-end DB-backed regression tests for #304 (CardDAV & GAL fixes).
    #[tokio::test]
    async fn wave5c_carddav_gal_fixes() -> Result<(), BoxError> {
        with_fixture(|db, owner, exec, keys, a, _email| async move {
            owner
                .batch_execute(
                    "UPDATE feature_toggles SET enabled=true WHERE key IN ('feature.carddav','feature.gal_carddav')",
                )
                .await?;
            let book1: i64 = owner
                .query_one(
                    "INSERT INTO addressbooks(mailbox_id,name,is_default) VALUES($1,'Book One',true) RETURNING id",
                    &[&a.mailbox],
                )
                .await?
                .get(0);
            let book2: i64 = owner
                .query_one(
                    "INSERT INTO addressbooks(mailbox_id,name,is_default) VALUES($1,'Book Two',false) RETURNING id",
                    &[&a.mailbox],
                )
                .await?
                .get(0);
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
                    let text = String::from_utf8(common::body_bytes(resp).await.to_vec())?;
                    Ok::<_, BoxError>((status, text))
                }
            };

            // 1. PUT -> GET round-trip preserves email, phone, url, postal code, supplied FN, and single ROLE/NOTE.
            let vcard = concat!(
                "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:w5c-card-1\r\nFN:Dr. Jane Doe, MD\r\n",
                "N:Doe\\;MD;Jane\\, A;;;\r\nORG:Clinic\r\nTITLE:Doctor\r\nROLE:Surgeon\r\nNOTE:On call\r\n",
                "EMAIL;TYPE=WORK:jane@clinic.test\r\nTEL;TYPE=CELL:+15550123\r\n",
                "URL;TYPE=WORK:https://clinic.test/jane\r\n",
                "ADR;TYPE=WORK:PO\\;1;Suite\\,2;100 Med Way;Boston;MA;02115;USA\r\n",
                "ADR;TYPE=HOME:;;East\\\\;Town;;;\r\n",
                "CATEGORIES:Friends\\,Family,,Lab\\;Team,Slash\\\\,A\\nB,\r\n",
                "CATEGORIES:Fold\r\n  words\r\nEND:VCARD\r\n"
            ).to_owned();
            let (status, body) = call("PUT", format!("/carddav/{book1}/w5c-card-1.vcf"), vcard, vec![]).await?;
            assert_eq!(status, 201, "PUT failed: {body}");
            let (status, got) = call("GET", format!("/carddav/{book1}/w5c-card-1.vcf"), String::new(), vec![]).await?;
            assert_eq!(status, 200);
            assert!(got.contains("FN:Dr. Jane Doe\\, MD\r\n"), "FN overwritten: {got}");
            assert!(got.contains("EMAIL;TYPE=work:jane@clinic.test\r\n") || got.contains("EMAIL;TYPE=WORK:jane@clinic.test\r\n"), "{got}");
            assert!(got.contains("TEL;TYPE=cell:+15550123\r\n") || got.contains("TEL;TYPE=CELL:+15550123\r\n"), "{got}");
            assert!(got.contains("URL;TYPE=work:https://clinic.test/jane\r\n") || got.contains("URL;TYPE=WORK:https://clinic.test/jane\r\n"), "{got}");
            assert!(got.contains("02115"), "postal code lost: {got}");
            assert_eq!(got.matches("ROLE:Surgeon\r\n").count(), 1, "{got}");
            assert_eq!(got.matches("NOTE:On call\r\n").count(), 1, "{got}");

            let target = format!("/carddav/{book1}/w5c-card-1.vcf");
            // Update from the actual wire bytes. A malformed replacement must
            // leave the complete last version intact.
            let (status, _) = call("PUT", target.clone(), got.clone(), vec![]).await?;
            assert_eq!(status, 204);
            let (status, saved) = call("GET", target.clone(), String::new(), vec![]).await?;
            assert_eq!(status, 200);
            for wire in [&got, &saved] {
                assert!(wire.contains("N:Doe\\;MD;Jane\\, A;;;\r\n"), "{wire}");
                assert!(wire.contains("ADR;TYPE=work:PO\\;1;Suite\\,2;100 Med Way;Boston;MA;02115;USA\r\nADR;TYPE=home:;;East\\\\;Town;;;\r\n"), "{wire}");
                assert!(wire.contains("CATEGORIES:Friends\\,Family,,Lab\\;Team,Slash\\\\,A\\nB,,Fold words\r\n"), "{wire}");
                assert_eq!(wire.matches("CATEGORIES:").count(), 1);
            }
            // RFC 6352 §§5.1, 8.7. Two cards with the same FN are separate resources,
            // even when the last UID matches the PUT URL.
            assert!(saved.contains("UID:w5c-card-1\r\n"));
            assert!(saved.contains("EMAIL;TYPE=work:jane@clinic.test\r\n"));
            let second = format!("/carddav/{book1}/w5c-card-2.vcf");
            let namesake = concat!(
                "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:w5c-card-2\r\n",
                "FN:Dr. Jane Doe\\, MD\r\nN:Doe;Jane;;;\r\n",
                "NOTE:München & <Nord>\r\nEMAIL;TYPE=WORK:jane@north.test\r\nEND:VCARD\r\n"
            );
            let mismatch = call("PUT", second.clone(), saved.clone(), vec![]).await?;
            assert_eq!(mismatch, (409, String::new()));
            let combined = format!("{saved}{namesake}");
            let rejected = call("PUT", second.clone(), combined.clone(), vec![]).await?;
            assert_eq!(rejected, (400, String::new()));
            let absent = call("GET", second.clone(), String::new(), vec![]).await?;
            assert_eq!(absent, (404, String::new()));
            let created = call("PUT", second.clone(), namesake.into(), vec![]).await?;
            assert_eq!(created.0, 201);
            let (status, other) = call("GET", second.clone(), String::new(), vec![]).await?;
            assert_eq!(status, 200);
            assert!(other.contains("UID:w5c-card-2\r\n"));
            assert!(other.contains("NOTE:München & <Nord>\r\n"));
            assert!(other.contains("EMAIL;TYPE=work:jane@north.test\r\n"));
            assert!(!other.contains("jane@clinic.test"));

            let report = format!(
                r#"<c:addressbook-multiget xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:carddav">
                    <d:prop><d:displayname/><d:getetag/><c:address-data/></d:prop>
                    <d:href>/{book1}/w5c-card-2.vcf</d:href><d:href>{target}</d:href>
                </c:addressbook-multiget>"#
            );
            let expected = [
                (target.as_str(), saved.as_str()),
                (second.as_str(), other.as_str()),
            ];
            let read_pair = || {
                let request = call(
                    "REPORT",
                    format!("/carddav/{book1}/"),
                    report.clone(),
                    vec![("depth", "0".into())],
                );
                async move {
                    let (status, xml) = request.await?;
                    assert_eq!(status, 207);
                    check_same_name_cards(&xml, "Dr. Jane Doe, MD", expected)
                }
            };
            let tags = read_pair().await?;
            for _ in 0..2 {
                let rejected = call("PUT", second.clone(), combined.clone(), vec![]).await?;
                assert_eq!(rejected, (400, String::new()));
                assert_eq!(read_pair().await?, tags);
            }
            assert_eq!(call("GET", second, String::new(), vec![]).await?, (200, other));

            check_grouped_v3_put(book2, &call).await?;

            let bad = saved.replace("02115;USA", "02115;USA;extra");
            let (status, _) = call("PUT", target.clone(), bad, vec![]).await?;
            assert_eq!(status, 400);
            assert_eq!(call("GET", target, String::new(), vec![]).await?, (200, saved));
            let row = owner.query_one(
                "SELECT c.addresses::text, to_jsonb(c.categories)::text FROM contacts c \
                 JOIN addressbooks ab ON ab.id=c.addressbook_id \
                 WHERE ab.mailbox_id=$1 AND ab.id=$2 AND c.vcard_uid='w5c-card-1'",
                &[&a.mailbox, &book1]
            ).await?;
            let addresses: serde_json::Value = serde_json::from_str(row.get(0))?;
            let categories: serde_json::Value = serde_json::from_str(row.get(1))?;
            assert_eq!(addresses, serde_json::json!([
                {"type":"work","pobox":"PO;1","extaddr":"Suite,2","street":"100 Med Way","city":"Boston","region":"MA","code":"02115","country":"USA"},
                {"type":"home","pobox":"","extaddr":"","street":"East\\","city":"Town","region":"","code":"","country":""}
            ]));
            assert_eq!(categories, serde_json::json!(["Friends,Family","","Lab;Team","Slash\\","A\nB","","Fold words"]));

            // 2. PROPFIND emits mounted /carddav/ hrefs, <collection/>/<addressbook/>, and valid supported-report-set XML.
            let pf_body = r#"<d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:carddav"><d:prop><d:resourcetype/><d:displayname/><d:current-user-principal/><d:supported-report-set/></d:prop></d:propfind>"#.to_string();
            let (status, pf_root) = call("PROPFIND", "/carddav/".into(), pf_body.clone(), vec![("depth", "1".into())]).await?;
            assert_eq!(status, 207);
            assert!(pf_root.contains("<href>/carddav/</href>"), "{pf_root}");
            assert!(pf_root.contains(&format!("<href>/carddav/{book1}/</href>")), "{pf_root}");
            assert!(pf_root.contains(&format!("<href>/carddav/principals/{}/</href>", a.user)), "{pf_root}");
            assert!(pf_root.contains("<collection></collection>"), "{pf_root}");
            assert!(pf_root.contains(r#"<addressbook xmlns="urn:ietf:params:xml:ns:carddav"></addressbook>"#), "{pf_root}");
            assert!(!pf_root.contains("ADDRESSBOOK:"), "unbound prefix leaked: {pf_root}");
            let (status, pf_book) = call("PROPFIND", format!("/carddav/{book1}/"), pf_body, vec![("depth", "0".into())]).await?;
            assert_eq!(status, 207);
            assert!(!pf_book.contains("ADDRESSBOOK:"), "unbound prefix leaked: {pf_book}");
            assert!(pf_book.contains(r#"<addressbook-query xmlns="urn:ietf:params:xml:ns:carddav"/>"#), "{pf_book}");

            // 3. Advertised principal URL /carddav/principals/{user}/ responds 207 for self and 404 for foreign user.
            let (status, p_self) = call(
                "PROPFIND",
                format!("/carddav/principals/{}/", a.user),
                r#"<d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:carddav"><d:prop><d:resourcetype/><c:addressbook-home-set/></d:prop></d:propfind>"#.into(),
                vec![("depth", "0".into())],
            )
            .await?;
            assert_eq!(status, 207, "principal PROPFIND failed: {p_self}");
            assert!(p_self.contains("<href>/carddav/</href>"), "{p_self}");
            let (status, _) = call(
                "PROPFIND",
                format!("/carddav/principals/{}/", a.user + 999_999),
                String::new(),
                vec![("depth", "0".into())],
            )
            .await?;
            assert_eq!(status, 404, "foreign principal must be 404");
            let (status, _) = call(
                "REPORT",
                format!("/carddav/principals/{}/", a.user),
                r#"<c:addressbook-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:carddav"><d:prop><d:getetag/></d:prop></c:addressbook-query>"#.into(),
                vec![],
            )
            .await?;
            assert_eq!(status, 405, "REPORT on principal URL must return 405");

            // 4. addressbook-multiget accepts mounted /carddav/ hrefs AND enforces href book scoping.
            let mg_ok = format!(
                r#"<c:addressbook-multiget xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:carddav"><d:prop><d:getetag/><c:address-data/></d:prop><d:href>/carddav/{book1}/w5c-card-1.vcf</d:href></c:addressbook-multiget>"#
            );
            let (status, mg_body) = call("REPORT", format!("/carddav/{book1}/"), mg_ok, vec![]).await?;
            assert_eq!(status, 207);
            assert!(mg_body.contains("jane@clinic.test"), "{mg_body}");
            // Requesting book2's href against book1 must NOT return book1's contact.
            let mg_wrong_book = format!(
                r#"<c:addressbook-multiget xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:carddav"><d:prop><d:getetag/></d:prop><d:href>/carddav/{book2}/w5c-card-1.vcf</d:href></c:addressbook-multiget>"#
            );
            let (status, mg_wrong) = call("REPORT", format!("/carddav/{book1}/"), mg_wrong_book, vec![]).await?;
            assert_eq!(status, 207);
            assert!(!mg_wrong.contains("w5c-card-1"), "cross-book href matched: {mg_wrong}");

            // 5. GAL rejects malformed member names (missing 'u' prefix or '.vcf' extension).
            for bad in [
                format!("/carddav/gal/{}", a.user),
                format!("/carddav/gal/u{}", a.user),
                format!("/carddav/gal/{}.vcf", a.user),
                "/carddav/gal/u0.vcf".into(),
                "/carddav/gal/u01.vcf".into(),
            ] {
                let (status, _) = call("GET", bad.clone(), String::new(), vec![]).await?;
                assert_eq!(status, 404, "malformed GAL member {bad} should be 404");
            }
            let (status, gal_self) = call("GET", format!("/carddav/gal/u{}.vcf", a.user), String::new(), vec![]).await?;
            assert_eq!(status, 200, "valid GAL member failed: {gal_self}");

            // 6. GAL sync-collection rejects future sync tokens with 403 valid-sync-token.
            let sync_future = r#"<d:sync-collection xmlns:d="DAV:"><d:sync-token>999999999999999999-1</d:sync-token><d:sync-level>1</d:sync-level></d:sync-collection>"#.to_string();
            let (status, sf_body) = call("REPORT", "/carddav/gal/".into(), sync_future, vec![]).await?;
            assert_eq!(status, 403, "future GAL sync token must be 403: {sf_body}");
            assert!(sf_body.contains("valid-sync-token"), "{sf_body}");

            server.abort();
            let _ = server.await;
            owner
                .execute("DELETE FROM addressbooks WHERE mailbox_id=$1", &[&a.mailbox])
                .await?;
            Ok(())
        })
        .await
    }
}
