//! F17 slice `contacts` frozen-Go oracle, replayed without a Go upstream.
use crate::common;
use crate::contacts_oracle;

macro_rules! case {
    ($name:ident, $route:literal, $label:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            contacts_oracle::run($route, $label, false).await
        }
    };
}
macro_rules! mutant {
    ($name:ident, $route:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            contacts_oracle::run($route, "success", true).await
        }
    };
}

case!(preview_success, "csv-preview", "success");
case!(preview_cross_tenant, "csv-preview", "cross-tenant");
case!(preview_invalid_input, "csv-preview", "invalid-input");
case!(preview_missing_file, "csv-preview", "missing-file");
case!(preview_empty, "csv-preview", "empty");
case!(preview_bad_header, "csv-preview", "bad-header");
case!(preview_bad_row, "csv-preview", "bad-row");
case!(preview_header_only, "csv-preview", "header-only");
case!(preview_bad_query, "csv-preview", "bad-query");
case!(preview_wrong_method, "csv-preview", "wrong-method");

case!(import_csv_success, "csv-import", "success");
case!(import_csv_repeat, "csv-import", "repeat");
case!(import_csv_cross_tenant, "csv-import", "cross-tenant");
case!(import_csv_invalid_input, "csv-import", "invalid-input");
case!(import_csv_missing_file, "csv-import", "missing-file");
case!(import_csv_bad_book, "csv-import", "bad-book");
case!(import_csv_no_book, "csv-import", "no-book");
case!(import_csv_unknown_book, "csv-import", "unknown-book");
case!(import_csv_bad_dialect, "csv-import", "bad-dialect");
case!(import_csv_bad_mapping, "csv-import", "bad-mapping");
case!(import_csv_mapping, "csv-import", "mapping");
case!(import_csv_skip, "csv-import", "skip");
case!(import_csv_overwrite, "csv-import", "overwrite");
case!(import_csv_setjoin_dialect, "csv-import", "setjoin-dialect");
case!(import_csv_parse_error, "csv-import", "parse-error");
case!(import_csv_empty, "csv-import", "empty");
case!(import_csv_blank_email, "csv-import", "blank-email");
case!(import_csv_no_email_column, "csv-import", "no-email-column");
case!(import_csv_query_wins, "csv-import", "query-wins");
case!(import_csv_nul_cell, "csv-import", "nul-cell");

case!(import_vcf_success, "vcf-import", "success");
case!(import_vcf_repeat, "vcf-import", "repeat");
case!(import_vcf_cross_tenant, "vcf-import", "cross-tenant");
case!(import_vcf_invalid_input, "vcf-import", "invalid-input");
case!(import_vcf_missing_uid, "vcf-import", "missing-uid");
case!(import_vcf_rename, "vcf-import", "rename");
case!(import_vcf_overwrite, "vcf-import", "overwrite");
case!(import_vcf_skip, "vcf-import", "skip");
case!(import_vcf_dates, "vcf-import", "dates");
case!(import_vcf_bad_date, "vcf-import", "bad-date");

case!(export_csv_success, "csv-export", "success");
case!(export_csv_cross_tenant, "csv-export", "cross-tenant");
case!(export_csv_invalid_input, "csv-export", "invalid-input");
case!(export_csv_empty_book, "csv-export", "empty-book");
case!(export_csv_bad_json, "csv-export", "bad-json");
case!(export_csv_wrong_method, "csv-export", "wrong-method");

case!(export_vcf_success, "vcf-export", "success");
case!(export_vcf_cross_tenant, "vcf-export", "cross-tenant");
case!(export_vcf_invalid_input, "vcf-export", "invalid-input");
case!(export_vcf_contact, "vcf-export", "contact");
case!(export_vcf_contact_foreign, "vcf-export", "contact-foreign");
case!(export_vcf_contact_missing, "vcf-export", "contact-missing");
case!(export_vcf_bad_contact, "vcf-export", "bad-contact");
case!(export_vcf_bad_json, "vcf-export", "bad-json");
case!(export_vcf_long_line, "vcf-export", "long-line");

mutant!(preview_status_mutant, "csv-preview");
mutant!(import_csv_status_mutant, "csv-import");
mutant!(import_vcf_status_mutant, "vcf-import");
mutant!(export_csv_status_mutant, "csv-export");
mutant!(export_vcf_status_mutant, "vcf-export");

/// End-to-end DB-backed regression tests for #210 (contacts import/export).
#[tokio::test]
async fn wave5c_contacts_import_export_fixes() -> Result<(), common::BoxError> {
    use hyper::{Request, Response};
    use setjoin_conformance::{fixture, harness::Db};
    use setjoin_gateway::{contacts::ContactsRoute, Config, Gateway, RouteTable, TrustedProxies};
    use std::sync::Arc;

    let _serial = contacts_oracle::SERIAL.lock().await;
    let Some(db) = Db::for_case("wave5c-contacts") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "w5c-cnt").await?;
    let book_id: i64 = owner
        .query_one(
            "INSERT INTO addressbooks(mailbox_id,name,is_default) VALUES($1,'Wave5C',true) RETURNING id",
            &[&a.mailbox],
        )
        .await?
        .get(0);
    let patient = std::time::Duration::from_secs(30);
    let exec = setjoin_pg::AppPool::from_dsn_with(
        db.app.as_deref().unwrap_or(&db.dsn),
        4,
        setjoin_pg::Timeouts {
            pool_wait: patient,
            create: patient,
            statement: patient,
        },
    )
    .map(|e| e.with_audit_keys("22".repeat(32), String::new()))
    .map_err(|e| e.0)?;
    let route = ContactsRoute {
        tx_factory: crate::common::tx_factory_with(&exec, &None::<setjoin_pg::WorkerPool>),
        exec,
        keys: Arc::new(common::recovery_keys()),
        issuer: "mailserver".into(),
    };
    let gateway = Gateway::new(
        Config {
            upstream: None,
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: setjoin_gateway::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        RouteTable::proxy_all().with(route),
    )?
    .with_inventory(setjoin_gateway::inventory::BUNDLED)?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(gateway.serve(listener));
    let token = common::recovery_token(a.user);
    let boundary = "w5cboundary99";
    let build_form = |parts: &[(&str, Option<&str>, &str)]| -> String {
        let mut out = String::new();
        for (name, filename, content) in parts {
            let f = filename
                .map(|s| format!("; filename=\"{s}\""))
                .unwrap_or_default();
            out.push_str(&format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"{f}\r\n\r\n{content}\r\n"
            ));
        }
        out.push_str(&format!("--{boundary}--\r\n"));
        out
    };

    let result = std::panic::AssertUnwindSafe(async {
        let book_s = book_id.to_string();
        // 1. Partial CSV mapping leaves omitted fields unmapped (-1), not column 0.
        let csv_body = build_form(&[
            ("addressBookId", None, &book_s),
            ("mapping", None, r#"{"email":2,"firstName":0,"lastName":1}"#),
            (
                "file",
                Some("c.csv"),
                "c0,c1,c2\nAda,Lovelace,ada@w5c.test\n",
            ),
        ]);
        let resp = common::send(
            addr,
            Request::builder()
                .method("POST")
                .uri("/api/contacts/import/csv")
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header("authorization", format!("Bearer {token}"))
                .header(
                    "content-type",
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(common::full(csv_body))?,
        )
        .await;
        assert_eq!(resp.status().as_u16(), 200);
        let row = owner
            .query_one(
                "SELECT display_name, company, job_title, notes, phones::text, emails::text \
                 FROM contacts WHERE addressbook_id=$1 AND first_name='Ada'",
                &[&book_id],
            )
            .await?;
        assert_eq!(row.get::<_, String>(0), "Ada Lovelace");
        assert_eq!(row.get::<_, String>(1), "");
        assert_eq!(row.get::<_, String>(2), "");
        assert_eq!(row.get::<_, String>(3), "");
        assert_eq!(row.get::<_, String>(4), "[]");
        assert!(row.get::<_, String>(5).contains("ada@w5c.test"));

        // 2. Lowercase vCard prefixes & TYPE= parse cleanly, and import writes jmap_changes_journal.
        let vcf_payload = "BEGIN:VCARD\r\nVERSION:3.0\r\nuid:w5c-lower-1\r\nfn:Grace Hopper\r\n\
            n:Hopper;Grace;;;\r\norg:Navy\r\ntitle:Admiral\r\nnote:COBOL\r\n\
            email;type=work:grace@w5c.test\r\ntel;type=cell:+15550199\r\nurl:https://grace.test\r\n\
            END:VCARD\r\n";
        let vcf_body = build_form(&[
            ("addressBookId", None, &book_s),
            ("file", Some("c.vcf"), vcf_payload),
        ]);
        let resp = common::send(
            addr,
            Request::builder()
                .method("POST")
                .uri("/api/contacts/import/vcf")
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header("authorization", format!("Bearer {token}"))
                .header(
                    "content-type",
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(common::full(vcf_body))?,
        )
        .await;
        assert_eq!(resp.status().as_u16(), 200);
        let uid_check: String = owner
            .query_one(
                "SELECT vcard_uid FROM contacts WHERE addressbook_id=$1 AND display_name='Grace Hopper'",
                &[&book_id],
            )
            .await?
            .get(0);
        assert_eq!(
            uid_check, "w5c-lower-1",
            "lowercase uid: must be stripped cleanly"
        );
        owner
            .execute(
                "UPDATE contacts SET department='Compiler' WHERE addressbook_id=$1 AND vcard_uid='w5c-lower-1'",
                &[&book_id],
            )
            .await?;

        // 3. Both CSV and vCard imports journaled ContactCard changes visible to jmap_contact_changes.
        let changes_json: String = owner
            .query_one("SELECT jmap_contact_changes($1, '0')::text", &[&a.mailbox])
            .await?
            .get(0);
        let changes: serde_json::Value = serde_json::from_str(&changes_json)?;
        let created_count = changes["created"].as_array().map_or(0, Vec::len);
        assert!(
            created_count >= 2,
            "imported contacts must appear in jmap_contact_changes: {changes}"
        );

        // 4. vCard export preserves canonical address/number/url values and emits single ROLE/NOTE.
        let resp = common::send(
            addr,
            Request::builder()
                .method("GET")
                .uri(format!("/api/contacts/export/vcf?addressBookId={book_id}"))
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header("authorization", format!("Bearer {token}"))
                .body(common::full(""))?,
        )
        .await;
        assert_eq!(resp.status().as_u16(), 200);
        let exported = String::from_utf8(common::body_bytes(resp).await.to_vec())?;
        assert!(
            exported.contains("EMAIL;TYPE=work:grace@w5c.test\r\n"),
            "{exported}"
        );
        assert!(
            exported.contains("TEL;TYPE=cell:+15550199\r\n"),
            "{exported}"
        );
        assert!(
            exported.contains("URL;TYPE=other:https://grace.test\r\n"),
            "{exported}"
        );
        assert_eq!(
            exported.matches("ROLE:Compiler\r\n").count(),
            1,
            "{exported}"
        );
        assert_eq!(exported.matches("NOTE:COBOL\r\n").count(), 1, "{exported}");
        assert!(
            exported.contains("EMAIL;TYPE=work:ada@w5c.test\r\n"),
            "{exported}"
        );
        let _: fn(Response<hyper::body::Incoming>) = drop;
        Ok::<_, common::BoxError>(())
    });
    let result = futures_util::FutureExt::catch_unwind(result).await;

    server.abort();
    let _ = server.await;
    owner
        .execute(
            "DELETE FROM jmap_changes_journal WHERE mailbox_id=$1",
            &[&a.mailbox],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM addressbooks WHERE mailbox_id=$1",
            &[&a.mailbox],
        )
        .await?;
    common::remove_blob_account(&owner, &a).await?;
    match result {
        Ok(r) => r,
        Err(p) => std::panic::resume_unwind(p),
    }
}
