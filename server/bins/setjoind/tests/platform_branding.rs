//! Live platform branding contracts through the HTTP host and PostgreSQL.
use crate::common;
use crate::platform_oracle;
macro_rules! case {
    ($name:ident, $action:literal, $kind:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            platform_oracle::terms::run($action, $kind).await
        }
    };
}

case!(get_success, "branding-get", "success");
case!(get_denied, "branding-get", "denied");
case!(get_scoped, "branding-get", "scoped");
case!(get_defaults, "branding-get", "defaults");
case!(get_name_only, "branding-get", "name-only");
case!(get_number_name, "branding-get", "number-name");
case!(get_null_name, "branding-get", "null-name");
case!(get_object_name, "branding-get", "object-name");
case!(get_ignored_query, "branding-get", "ignored-query");

case!(set_success, "branding-set", "success");
case!(set_denied, "branding-set", "denied");
case!(set_scoped, "branding-set", "scoped");
case!(set_repeat, "branding-set", "repeat");
case!(set_name_bare, "branding-set", "name-bare");
case!(set_name_number, "branding-set", "name-number");
case!(set_name_null, "branding-set", "name-null");
case!(set_name_empty, "branding-set", "name-empty");
case!(set_name_twice, "branding-set", "name-twice");
case!(set_name_in_query, "branding-set", "name-in-query");
case!(set_name_query_only, "branding-set", "name-query-only");
case!(set_name_unicode, "branding-set", "name-unicode");
case!(set_name_escaped, "branding-set", "name-escaped");
case!(set_name_overwrites, "branding-set", "name-overwrites");
case!(set_logo, "branding-set", "logo");
case!(set_logo_default_type, "branding-set", "logo-default-type");
case!(set_logo_and_name, "branding-set", "logo-and-name");
case!(set_logo_empty, "branding-set", "logo-empty");
case!(set_logo_twice, "branding-set", "logo-twice");
case!(set_logo_no_filename, "branding-set", "logo-no-filename");
case!(
    set_logo_empty_filename,
    "branding-set",
    "logo-empty-filename"
);
case!(set_other_file, "branding-set", "other-file");
case!(set_unnamed_part, "branding-set", "unnamed-part");
case!(set_empty_form, "branding-set", "empty-form");
case!(set_no_body, "branding-set", "no-body");
case!(set_bad_boundary_body, "branding-set", "bad-boundary-body");
case!(set_wrong_content_type, "branding-set", "wrong-content-type");
case!(set_urlencoded, "branding-set", "urlencoded");
case!(set_no_boundary, "branding-set", "no-boundary");
case!(set_truncated, "branding-set", "truncated");
case!(set_bad_query_escape, "branding-set", "bad-query-escape");
case!(set_semicolon_query, "branding-set", "semicolon-query");
case!(set_oversize, "branding-set", "oversize");
case!(set_just_under, "branding-set", "just-under");

/// #243: `POST /admin/branding` must persist bare display names (e.g. `Acme`) and
/// `brand_logo_url` as valid JSONB strings that round-trip via `GET /admin/branding`,
/// and propagate database errors
/// as 500 instead of silently ignoring them.
#[tokio::test]
async fn bare_name_and_logo_persist_and_errors_propagate() -> Result<(), common::BoxError> {
    use hyper::Request;
    use setjoin_admin_adapters::platform_terms::PlatformTermsRoute;
    use setjoin_conformance::{fixture, harness::Db};
    use setjoind::RouteTable;
    use std::sync::Arc;

    let _serial = platform_oracle::SERIAL.lock().await;
    let Some(db) = Db::for_case("branding-roundtrip-243") else {
        return Err("dedicated test database required".into());
    };
    let owner = db.connect().await?;
    let admin = fixture::account(&owner, "brand243-admin").await?;
    let role = format!("brand243-role-{}", admin.user);
    let perms = vec!["domains.read", "mail.pipeline"];
    owner
        .execute(
            "INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,$2,NULL)",
            &[&role, &perms],
        )
        .await?;
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by,eligible) \
             SELECT $1,id,$1,false FROM admin_role_groups WHERE name=$2",
            &[&admin.user, &role],
        )
        .await?;

    let result: Result<(), common::BoxError> = async {
        owner
            .batch_execute("ALTER TABLE system_config DROP CONSTRAINT IF EXISTS test_fail_brand_write; DELETE FROM system_config WHERE key LIKE 'brand%'")
            .await?;

        let s3 = common::fake_upstream(|request| async move {
            if request.method() == hyper::Method::GET
                && request.uri().query().is_some_and(|q| q.contains("location"))
            {
                return hyper::Response::new(common::full(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><LocationConstraint xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"></LocationConstraint>",
                ));
            }
            let mut resp = hyper::Response::new(common::full(""));
            resp.headers_mut().insert(
                "etag",
                "\"d41d8cd98f00b204e9800998ecf8427e\"".parse().unwrap(),
            );
            resp
        })
        .await;

        let exec = common::patient_exec(db.app.as_deref().unwrap_or(&db.dsn), 4)?;
        let worker = common::patient_worker(db.worker_dsn(), 4)?;
        let route =
            PlatformTermsRoute::new(exec, Arc::new(common::recovery_keys()), "mailserver".into())
                .with_worker(worker)
                .with_store(Arc::new(setjoin_worker_adapters::recovery_worker::S3Store::new(
                    &format!("http://{s3}"),
                    "mailblobs",
                    "test-access",
                    "test-secret",
                )?));
        let upstream = common::fake_upstream(|_| async {
            hyper::Response::builder()
                .status(502)
                .body(common::full("unexpected proxy"))
                .unwrap()
        })
        .await;
        let gw = common::gateway(upstream, "", RouteTable::default().with(route)).await;
        let token = platform_oracle::admin_token(admin.user);

        let boundary = "b243";
        let multipart = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\nAcme\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"logo\"; filename=\"logo.png\"\r\nContent-Type: image/png\r\n\r\nPNGDATA\r\n\
             --{boundary}--\r\n"
        );
        let req = Request::builder()
            .method("POST")
            .uri("/api/admin/branding")
            .header("host", "mail.test")
            .header("origin", "http://mail.test")
            .header(
                "content-type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .header("authorization", format!("Bearer {token}"))
            .body(common::full(multipart))?;
        let resp = common::send(gw, req).await;
        assert_eq!(resp.status().as_u16(), 200);

        // Read back via GET /api/admin/branding.
        let req = Request::builder()
            .method("GET")
            .uri("/api/admin/branding")
            .header("host", "mail.test")
            .header("origin", "http://mail.test")
            .header("authorization", format!("Bearer {token}"))
            .body(common::full(""))?;
        let resp = common::send(gw, req).await;
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = serde_json::from_slice(&common::body_bytes(resp).await)?;
        assert_eq!(body["name"], serde_json::json!("Acme"));
        assert_eq!(body["logoUrl"], serde_json::json!("/blob/branding/logo"));

        // Reject an otherwise valid write in this private clone. The handler
        // must report 500 and preserve the previous display name.
        owner.batch_execute("ALTER TABLE system_config ADD CONSTRAINT test_fail_brand_write CHECK (key <> 'brand_name') NOT VALID").await?;
        let bad_multipart = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\nRejected name\r\n\
             --{boundary}--\r\n"
        );
        let req = Request::builder()
            .method("POST")
            .uri("/api/admin/branding")
            .header("host", "mail.test")
            .header("origin", "http://mail.test")
            .header(
                "content-type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .header("authorization", format!("Bearer {token}"))
            .body(common::full(bad_multipart))?;
        let resp = common::send(gw, req).await;
        assert_eq!(resp.status().as_u16(), 500);
        assert_eq!(owner.query_one("SELECT value #>> '{}' FROM system_config WHERE key='brand_name'",&[]).await?.get::<_,String>(0),"Acme");
        Ok(())
    }
    .await;

    owner
        .batch_execute("ALTER TABLE system_config DROP CONSTRAINT IF EXISTS test_fail_brand_write; DELETE FROM system_config WHERE key LIKE 'brand%'")
        .await?;
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE user_id=$1",
            &[&admin.user],
        )
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE name=$1", &[&role])
        .await?;
    common::remove_blob_account(&owner, &admin).await?;
    result
}

case!(set_name_nul, "branding-set", "name-nul");
case!(get_read_failure, "branding-get", "read-failure");
