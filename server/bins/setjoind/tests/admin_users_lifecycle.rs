//! F01 slice `user-lifecycle` frozen-Go oracle, replayed without a Go upstream.
use crate::admin_users_lifecycle_oracle;
use crate::common;
macro_rules! case {
    ($name:ident, $action:literal, $kind:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            admin_users_lifecycle_oracle::run($action, $kind, None).await
        }
    };
}
macro_rules! fault {
    ($name:ident, $action:literal, $kind:literal, $fault:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            admin_users_lifecycle_oracle::run($action, $kind, Some($fault)).await
        }
    };
}

case!(create_success, "create", "success");
case!(create_derived_name, "create", "derived-name");
case!(create_folded, "create", "folded");
case!(create_quoted, "create", "quoted");
case!(create_outbox, "create", "outbox");
case!(create_scoped, "create", "scoped");
case!(create_bad_json, "create", "bad-json");
case!(create_required, "create", "required");
case!(create_bad_email, "create", "bad-email");
case!(create_reserved, "create", "reserved");
case!(create_display_long, "create", "display-long");
case!(create_weak, "create", "weak");
case!(create_no_upper, "create", "no-upper");
case!(create_too_long, "create", "too-long");
case!(create_contains_email, "create", "contains-email");
case!(create_common, "create", "common");
case!(create_non_local, "create", "non-local");
case!(create_scoped_foreign, "create", "scoped-foreign");
case!(create_duplicate, "create", "duplicate");
case!(create_oversize, "create", "oversize");
case!(create_denied, "create", "denied");
case!(create_repeat, "create", "repeat");
case!(create_status_mutant, "create", "success-status-mutant");

case!(update_success, "update", "success");
case!(update_disable, "update", "disable");
case!(update_enable, "update", "enable");
case!(update_all, "update", "all");
case!(update_folded, "update", "folded");
case!(update_no_fields, "update", "no-fields");
case!(update_empty_name, "update", "empty-name");
case!(update_typed, "update", "typed");
case!(update_bad_json, "update", "bad-json");
case!(update_bad_id, "update", "bad-id");
case!(update_missing, "update", "missing");
case!(update_foreign, "update", "foreign");
case!(update_self, "update", "self");
case!(update_guest, "update", "guest");
case!(update_denied, "update", "denied");
case!(update_outbox, "update", "outbox");
case!(update_repeat, "update", "repeat");
case!(update_status_mutant, "update", "success-status-mutant");

case!(delete_success, "delete", "success");
case!(delete_bad_id, "delete", "bad-id");
case!(delete_missing, "delete", "missing");
case!(delete_foreign, "delete", "foreign");
case!(delete_self, "delete", "self");
case!(delete_guest, "delete", "guest");
case!(delete_lifecycle, "delete", "lifecycle");
case!(delete_denied, "delete", "denied");
case!(delete_outbox, "delete", "outbox");
case!(delete_repeat, "delete", "repeat");
case!(delete_status_mutant, "delete", "success-status-mutant");

case!(password_success, "password", "success");
case!(password_keep, "password", "keep");
case!(password_must_change_null, "password", "must-change-null");
case!(password_weak, "password", "weak");
case!(password_empty, "password", "empty");
case!(password_contains_email, "password", "contains-email");
case!(password_common, "password", "common");
case!(password_bad_json, "password", "bad-json");
case!(password_bad_id, "password", "bad-id");
case!(password_missing, "password", "missing");
case!(password_foreign, "password", "foreign");
case!(password_guest, "password", "guest");
case!(password_denied, "password", "denied");
case!(password_repeat, "password", "repeat");
case!(password_status_mutant, "password", "success-status-mutant");

case!(secure_success, "secure", "success");
case!(secure_bad_id, "secure", "bad-id");
case!(secure_missing, "secure", "missing");
case!(secure_foreign, "secure", "foreign");
case!(secure_denied, "secure", "denied");
case!(secure_repeat, "secure", "repeat");
case!(secure_status_mutant, "secure", "success-status-mutant");

case!(sign_ins_success, "sign-ins", "success");
case!(sign_ins_empty, "sign-ins", "empty");
case!(sign_ins_bad_id, "sign-ins", "bad-id");
case!(sign_ins_missing, "sign-ins", "missing");
case!(sign_ins_foreign, "sign-ins", "foreign");
case!(sign_ins_denied, "sign-ins", "denied");
case!(sign_ins_status_mutant, "sign-ins", "success-status-mutant");

case!(
    app_password_revoke_success,
    "app-password-revoke",
    "success"
);
case!(app_password_revoke_repeat, "app-password-revoke", "repeat");
case!(app_password_revoke_bad_id, "app-password-revoke", "bad-id");
case!(app_password_revoke_bad_ap, "app-password-revoke", "bad-ap");
case!(
    app_password_revoke_missing,
    "app-password-revoke",
    "missing"
);
case!(
    app_password_revoke_missing_ap,
    "app-password-revoke",
    "missing-ap"
);
case!(
    app_password_revoke_foreign,
    "app-password-revoke",
    "foreign"
);
case!(app_password_revoke_denied, "app-password-revoke", "denied");
case!(
    app_password_revoke_status_mutant,
    "app-password-revoke",
    "success-status-mutant"
);

case!(import_success, "import", "success");
case!(import_headers_only, "import", "headers-only");
case!(import_malformed, "import", "malformed");
case!(import_bare_quote, "import", "bare-quote");
case!(import_missing_column, "import", "missing-column");
case!(import_missing_email, "import", "missing-email");
case!(import_empty_file, "import", "empty-file");
case!(import_common_row, "import", "common-row");
case!(import_scoped, "import", "scoped");
case!(import_crlf, "import", "crlf");
case!(import_blank_lines, "import", "blank-lines");
case!(import_single_row, "import", "single-row");
case!(import_no_file, "import", "no-file");
case!(import_value_file, "import", "value-file");
case!(import_not_multipart, "import", "not-multipart");
case!(import_no_boundary, "import", "no-boundary");
case!(import_truncated_form, "import", "truncated-form");
case!(import_denied, "import", "denied");
case!(import_repeat, "import", "repeat");
case!(import_status_mutant, "import", "success-status-mutant");

fault!(
    app_password_revoke_no_audit_fault,
    "app-password-revoke",
    "success",
    "no-audit"
);
fault!(secure_no_notify_mutant, "secure", "success", "no-notify");

#[tokio::test]
async fn wave7c_177_nul_password_csv_canonical_and_app_password_db_error(
) -> Result<(), common::BoxError> {
    use hyper::{Method, Request};
    use setjoin_conformance::{fixture, harness::Db};
    use setjoin_admin_adapters::admin_users_lifecycle::AdminUsersLifecycleRoute;
    use setjoind::RouteTable;
    use std::sync::Arc;

    let Some(db) = Db::for_case("admin6-wave7c-177") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "w7c177-admin").await?;
    let t = fixture::account(&owner, "w7c177-target").await?;
    let domain: String = owner
        .query_one("SELECT name FROM domains WHERE id=$1", &[&a.domain])
        .await?
        .get(0);
    let role_id: i64 = owner
        .query_one(
            "INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,'{users.create,users.password_reset}',NULL) RETURNING id",
            &[&format!("w7c177-role-{}", a.user)],
        )
        .await?
        .get(0);
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$1)",
            &[&a.user, &role_id],
        )
        .await?;
    let ap_id: i64 = owner
        .query_one(
            "INSERT INTO app_passwords(user_id,name,token_hash) VALUES($1,'w7c177-ap','x') RETURNING id",
            &[&t.user],
        )
        .await?
        .get(0);
    let audit_start: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let trig_schema = format!("w7c177_ap_fault_{}", a.user);

    let exec = common::patient_exec(db.app.as_deref().unwrap_or(&db.dsn), 4)?
        .with_audit_keys("22".repeat(32), String::new());
    let worker =
        common::patient_worker(&db.dsn, 4)?.with_audit_keys("22".repeat(32), String::new());
    let dispatcher = setjoin_worker_adapters::webhook::Dispatcher::unguarded_for_tests(
        setjoin_pg::WorkerPool::from_dsn(&db.dsn, 4)?,
        None,
    );
    let routes = RouteTable::proxy_all().with(AdminUsersLifecycleRoute {
        tx_factory: crate::common::tx_factory_with(&exec, &worker),
        exec,
        worker,
        keys: Arc::new(common::recovery_keys()),
        issuer: "mailserver".into(),
        authserver_url: String::new(),
        internal_key: String::new(),
        authority: None,
        dispatcher,
    });
    let upstream = common::fake_upstream(|_| async {
        hyper::Response::builder()
            .status(599)
            .body(common::full("unexpected forward"))
            .unwrap()
    })
    .await;
    let gw = common::gateway(upstream, "", routes).await;
    let token = common::recovery_token_with(
        a.user,
        serde_json::json!({"admin": true, "perms": ["forged"]}),
    );

    let csv_email = format!("w7c177-csv-{}@{domain}", a.user);
    let result = async {
        // 1. POST /admin/users with a NUL byte in password returns 400 (not 500 bcrypt crash).
        let create_body = serde_json::json!({
            "email": format!("w7c177-nul-{}@{domain}", a.user),
            "displayName": "Nul User",
            "password": "Str0ng!\u{0000}Passw0rd"
        })
        .to_string();
        let r1 = common::send(
            gw,
            Request::builder()
                .method(Method::POST)
                .uri("/api/admin/users")
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(common::full(create_body))?,
        )
        .await;
        let s1 = r1.status().as_u16();
        let b1 = String::from_utf8(common::body_bytes(r1).await.to_vec())?;
        assert_eq!(s1, 400, "create with NUL password must be 400: {b1}");
        assert!(b1.contains("NUL"), "detail should mention NUL: {b1}");

        // 2. PUT /admin/users/{id}/password with a NUL byte returns 400 (not 500).
        let reset_body = serde_json::json!({
            "password": "Str0ng!\u{0000}Passw0rd",
            "mustChange": true
        })
        .to_string();
        let r2 = common::send(
            gw,
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/api/admin/users/{}/password", t.user))
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(common::full(reset_body))?,
        )
        .await;
        let s2 = r2.status().as_u16();
        let b2 = String::from_utf8(common::body_bytes(r2).await.to_vec())?;
        assert_eq!(s2, 400, "password reset with NUL byte must be 400: {b2}");

        // 3. POST /admin/users/import resolves local domain from canonical address for
        //    `Name <a@domain>` and rejects a NUL-byte password row cleanly.
        let boundary = "----w7c177boundary";
        let csv_content = format!(
            "email,password,display_name\n\"CSV Quoted <{csv_email}>\",Str0ng!Passw0rd,CSV User\nw7c177-nulcsv@{domain},Str0ng!\0Passw0rd,Nul CSV\n"
        );
        let multipart = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"users.csv\"\r\nContent-Type: text/csv\r\n\r\n{csv_content}\r\n--{boundary}--\r\n"
        );
        let r3 = common::send(
            gw,
            Request::builder()
                .method(Method::POST)
                .uri("/api/admin/users/import")
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header(
                    "content-type",
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .header("authorization", format!("Bearer {token}"))
                .body(common::full(multipart))?,
        )
        .await;
        let s3 = r3.status().as_u16();
        let b3 = String::from_utf8(common::body_bytes(r3).await.to_vec())?;
        assert_eq!(s3, 200, "CSV import must return 200: {b3}");
        let v3: serde_json::Value = serde_json::from_str(&b3)?;
        assert_eq!(v3["created"], 1, "canonical RFC 5322 row must succeed: {b3}");
        let failed = v3["failed"].as_array().ok_or("failed array")?;
        assert_eq!(failed.len(), 1, "only NUL-password row should fail: {b3}");
        assert!(
            failed[0]["error"]
                .as_str()
                .unwrap_or("")
                .contains("NUL"),
            "NUL-password CSV row must report validation error, not hashing failed: {b3}"
        );

        // 4. DELETE /admin/users/{userId}/app-passwords/{apId}: DB error returns 500 (not 404).
        owner
            .batch_execute(&format!(
                "CREATE SCHEMA {trig_schema}; \
                 CREATE FUNCTION {trig_schema}.boom() RETURNS trigger LANGUAGE plpgsql AS $$ \
                 BEGIN IF OLD.id = {ap_id} THEN RAISE EXCEPTION 'simulated db failure' USING ERRCODE = 'XX000'; END IF; RETURN NEW; END $$; \
                 CREATE TRIGGER {trig_schema}_trg BEFORE UPDATE ON app_passwords FOR EACH ROW EXECUTE FUNCTION {trig_schema}.boom();"
            ))
            .await?;
        let r4 = common::send(
            gw,
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/admin/users/{}/app-passwords/{ap_id}", t.user))
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header("authorization", format!("Bearer {token}"))
                .body(common::full(""))?,
        )
        .await;
        let s4 = r4.status().as_u16();
        let b4 = String::from_utf8(common::body_bytes(r4).await.to_vec())?;
        assert_eq!(s4, 500, "DB error during app-password revoke must return 500, not 404: {b4}");

        // Missing app-password still returns 404.
        let r5 = common::send(
            gw,
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/admin/users/{}/app-passwords/99999999", t.user))
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header("authorization", format!("Bearer {token}"))
                .body(common::full(""))?,
        )
        .await;
        assert_eq!(r5.status().as_u16(), 404, "missing app password must still return 404");

        Ok::<_, common::BoxError>(())
    }
    .await;

    let _ = owner
        .batch_execute(&format!(
            "DROP TRIGGER IF EXISTS {trig_schema}_trg ON app_passwords; \
             DROP SCHEMA IF EXISTS {trig_schema} CASCADE;"
        ))
        .await;
    if let Ok(Some(row)) = owner
        .query_opt("SELECT id FROM users WHERE email=$1", &[&csv_email])
        .await
    {
        let uid: i64 = row.get(0);
        let _ = owner
            .batch_execute(&format!(
                "BEGIN; DELETE FROM mailboxes WHERE user_id={uid}; DELETE FROM users WHERE id={uid}; COMMIT;"
            ))
            .await;
    }
    let _ = owner
        .batch_execute(&format!(
            "BEGIN; SET LOCAL session_replication_role=replica; \
             DELETE FROM app_passwords WHERE id={ap_id}; \
             DELETE FROM admin_role_assignments WHERE role_group_id={role_id}; \
             DELETE FROM admin_role_groups WHERE id={role_id}; \
             DELETE FROM admin_audit_log WHERE id>{audit_start}; \
             COMMIT;"
        ))
        .await;
    for acct in [&t, &a] {
        let _ = common::remove_blob_account(&owner, acct).await;
    }
    result
}
