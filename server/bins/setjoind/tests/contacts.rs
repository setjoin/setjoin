//! Contact CSV and vCard import and export through the HTTP listener.
use crate::common;
use crate::contacts_oracle;

macro_rules! case {
    ($name:ident, $route:literal, $label:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            contacts_oracle::run($route, $label).await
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
case!(
    import_csv_explicit_mapping,
    "csv-import",
    "explicit-mapping"
);
case!(
    import_csv_rejects_invalid_utf8,
    "csv-import",
    "invalid-utf8"
);
case!(
    import_csv_rejects_duplicate_file,
    "csv-import",
    "duplicate-file"
);
case!(
    import_csv_rejects_duplicate_field,
    "csv-import",
    "duplicate-field"
);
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

/// End-to-end DB-backed regression tests for #210 (contacts import/export).
#[tokio::test]
async fn wave5c_contacts_import_export_fixes() -> Result<(), common::BoxError> {
    use hyper::{Request, Response};
    use setjoin_conformance::{fixture, harness::Db};
    use setjoin_http_adapters::{contacts::ContactsRoute, TrustedProxies};
    use setjoind::{Config, Gateway, RouteTable};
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
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        RouteTable::default().with(route),
    )?;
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

#[tokio::test]
async fn vcf_import_atomic_overwrite_preserves_failed_originals() -> Result<(), common::BoxError> {
    use hyper::Request;
    use setjoin_conformance::{fixture, harness::Db};
    use setjoin_http_adapters::{contacts::ContactsRoute, TrustedProxies};
    use setjoind::{Config, Gateway, RouteTable};
    use std::sync::Arc;

    let _serial = contacts_oracle::SERIAL.lock().await;
    let Some(db) = Db::for_case("vcf-atomic-ow-864") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "vcf864").await?;
    let book_id: i64 = owner
        .query_one(
            "INSERT INTO addressbooks(mailbox_id,name,is_default) VALUES($1,'Atomic864',true) RETURNING id",
            &[&a.mailbox],
        )
        .await?
        .get(0);
    let group_id: i64 = owner
        .query_one(
            "INSERT INTO contact_groups(mailbox_id,name) VALUES($1,'Grp864') RETURNING id",
            &[&a.mailbox],
        )
        .await?
        .get(0);
    let bad_orig: (i64, String) = {
        let r = owner
            .query_one(
                "INSERT INTO contacts(addressbook_id,vcard_uid,display_name,notes,etag) \
                 VALUES($1,'u-bad','Orig Bad','keep','etag-bad-orig') RETURNING id, etag",
                &[&book_id],
            )
            .await?;
        (r.get(0), r.get(1))
    };
    let ok_orig: i64 = owner
        .query_one(
            "INSERT INTO contacts(addressbook_id,vcard_uid,display_name,notes,etag) \
             VALUES($1,'u-ok','Orig OK','replace','etag-ok-orig') RETURNING id",
            &[&book_id],
        )
        .await?
        .get(0);
    owner
        .execute(
            "INSERT INTO contact_group_members(group_id,contact_id) VALUES($1,$2)",
            &[&group_id, &bad_orig.0],
        )
        .await?;
    owner
        .execute(
            "INSERT INTO contact_group_members(group_id,contact_id) VALUES($1,$2)",
            &[&group_id, &ok_orig],
        )
        .await?;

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
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        RouteTable::default().with(route),
    )?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(gateway.serve(listener));
    let token = common::recovery_token(a.user);
    let boundary = "atomic864bound";
    let book_s = book_id.to_string();
    let overwrite = |vcf: &str| {
        let form = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"addressBookId\"\r\n\r\n{book_s}\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"strategy\"\r\n\r\noverwrite\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"c.vcf\"\r\n\r\n{vcf}\r\n\
             --{boundary}--\r\n"
        );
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
            .body(common::full(form))
    };

    let result = std::panic::AssertUnwindSafe(async {
        let mut notices = db.listen(&format!("contact:{}", a.mailbox)).await?;
        let mut bells = db.listen("sync").await?;
        let pre_state: i64 = owner
            .query_one(
                "SELECT jmap_state FROM addressbooks WHERE id=$1",
                &[&book_id],
            )
            .await?
            .get(0);
        let pre_journal: i64 = owner
            .query_one(
                "SELECT count(*) FROM jmap_changes_journal WHERE mailbox_id=$1 AND datatype='ContactCard'",
                &[&a.mailbox],
            )
            .await?
            .get(0);

        // 1. All-failed overwrite (bad BDAY) keeps ID, etag, notes, group membership, state, journal, and emits zero wakeups.
        let bad_vcf = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:u-bad\r\nFN:Bad Card\r\nBDAY:00000101\r\nEND:VCARD\r\n";
        let resp = common::send(addr, overwrite(bad_vcf)?).await;
        assert_eq!(resp.status().as_u16(), 200);
        let doc: serde_json::Value = serde_json::from_slice(&common::body_bytes(resp).await)?;
        assert_eq!(doc["imported"], 0, "{doc}");
        assert_eq!(
            doc["errors"],
            serde_json::json!(["contact u-bad: database error"]),
            "{doc}"
        );
        let yearless = "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:u-bad\r\nFN:Yearless\r\nBDAY:--0229\r\nEND:VCARD\r\n";
        let resp = common::send(addr, overwrite(yearless)?).await;
        assert_eq!(resp.status().as_u16(), 200);
        let doc: serde_json::Value = serde_json::from_slice(&common::body_bytes(resp).await)?;
        let bad_birthday = "vcard parse: contact u-bad: unsupported birthday (use BDAY:YYYYMMDD)";
        assert_eq!(
            doc,
            serde_json::json!({"imported": 0, "skipped": 0, "errors": [bad_birthday]})
        );
        let kept = owner
            .query_one(
                "SELECT id, etag, display_name, notes FROM contacts WHERE addressbook_id=$1 AND vcard_uid='u-bad'",
                &[&book_id],
            )
            .await?;
        assert_eq!(kept.get::<_, i64>(0), bad_orig.0);
        assert_eq!(kept.get::<_, String>(1), bad_orig.1);
        assert_eq!(kept.get::<_, String>(2), "Orig Bad");
        assert_eq!(kept.get::<_, String>(3), "keep");
        let grp_kept: i64 = owner
            .query_one(
                "SELECT count(*) FROM contact_group_members WHERE group_id=$1 AND contact_id=$2",
                &[&group_id, &bad_orig.0],
            )
            .await?
            .get(0);
        assert_eq!(grp_kept, 1);
        assert_eq!(
            owner
                .query_one(
                    "SELECT jmap_state FROM addressbooks WHERE id=$1",
                    &[&book_id]
                )
                .await?
                .get::<_, i64>(0),
            pre_state
        );
        assert_eq!(
            owner
                .query_one(
                    "SELECT count(*) FROM jmap_changes_journal WHERE mailbox_id=$1 AND datatype='ContactCard'",
                    &[&a.mailbox],
                )
                .await?
                .get::<_, i64>(0),
            pre_journal
        );
        assert!(notices.drain(&owner).await?.is_empty());
        assert!(bells.drain(&owner).await?.is_empty());

        // 2. Mixed batch: unsupported birthday, database failure, valid leap day and failing duplicate.
        // Keeps u-bad intact, replaces u-ok with a new ID, keeps that winning replacement on the duplicate failure,
        // and emits exactly one batch notice and sync wake.
        let mixed_vcf = "\
            BEGIN:VCARD\r\nVERSION:4.0\r\nUID:u-bad\r\nFN:No Year\r\nbDaY;VALUE=date:--02\r\n 29\r\nEND:VCARD\r\n\
            BEGIN:VCARD\r\nVERSION:3.0\r\nUID:u-bad\r\nFN:Still Bad\r\nBDAY:00000101\r\nEND:VCARD\r\n\
            BEGIN:VCARD\r\nVERSION:3.0\r\nUID:u-ok\r\nFN:Winner OK\r\nBDAY:20000229\r\nEND:VCARD\r\n\
            BEGIN:VCARD\r\nVERSION:3.0\r\nUID:u-ok\r\nFN:Loser Bad\r\nBDAY:00000101\r\nEND:VCARD\r\n";
        let resp = common::send(addr, overwrite(mixed_vcf)?).await;
        assert_eq!(resp.status().as_u16(), 200);
        let doc: serde_json::Value = serde_json::from_slice(&common::body_bytes(resp).await)?;
        assert_eq!(doc["imported"], 1, "{doc}");
        assert_eq!(doc["skipped"], 0, "{doc}");
        assert_eq!(
            doc["errors"],
            serde_json::json!([
                bad_birthday,
                "contact u-bad: database error",
                "contact u-ok: database error"
            ]),
            "{doc}"
        );
        let kept_bad: i64 = owner
            .query_one(
                "SELECT id FROM contacts WHERE addressbook_id=$1 AND vcard_uid='u-bad'",
                &[&book_id],
            )
            .await?
            .get(0);
        assert_eq!(kept_bad, bad_orig.0);
        let winner = owner
            .query_one(
                "SELECT id, display_name FROM contacts WHERE addressbook_id=$1 AND vcard_uid='u-ok'",
                &[&book_id],
            )
            .await?;
        assert_ne!(winner.get::<_, i64>(0), ok_orig);
        assert_eq!(winner.get::<_, String>(1), "Winner OK");

        // 3. A later yearless overwrite must leave the winning contact available by its exact ID.
        let winner_id = winner.get::<_, i64>(0);
        let resp = common::send(addr, overwrite(&yearless.replace("u-bad", "u-ok"))?).await;
        assert_eq!(resp.status().as_u16(), 200);
        let doc: serde_json::Value = serde_json::from_slice(&common::body_bytes(resp).await)?;
        assert_eq!(
            doc,
            serde_json::json!({
                "imported": 0, "skipped": 0,
                "errors": ["vcard parse: contact u-ok: unsupported birthday (use BDAY:YYYYMMDD)"]
            })
        );
        let resp = common::send(
            addr,
            Request::builder()
                .method("GET")
                .uri(format!("/api/contacts/export/vcf?contactId={winner_id}"))
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header("authorization", format!("Bearer {token}"))
                .body(common::full(""))?,
        )
        .await;
        assert_eq!(resp.status().as_u16(), 200);
        let exported = String::from_utf8(common::body_bytes(resp).await.to_vec())?;
        let identity: Vec<_> = exported
            .lines()
            .filter(|line| {
                line.starts_with("UID:") || line.starts_with("FN:") || line.starts_with("BDAY")
            })
            .collect();
        assert_eq!(identity, ["UID:u-ok", "FN:Winner OK", "BDAY:20000229"]);
        assert_eq!(notices.drain(&owner).await?.len(), 1);
        assert_eq!(
            bells.drain(&owner).await?,
            vec![format!("mailbox:{}:0:Contact", a.mailbox)]
        );
        let ops: Vec<(i64, String)> = owner
            .query(
                "SELECT entity_id, op FROM jmap_changes_journal \
                 WHERE mailbox_id=$1 AND datatype='ContactCard' ORDER BY state_seq",
                &[&a.mailbox],
            )
            .await?
            .into_iter()
            .skip(pre_journal as usize)
            .map(|r| (r.get(0), r.get(1)))
            .collect();
        assert_eq!(
            ops,
            vec![
                (ok_orig, "destroyed".to_string()),
                (winner.get::<_, i64>(0), "created".to_string()),
            ]
        );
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
            "DELETE FROM contact_groups WHERE mailbox_id=$1",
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

/// Issue #864: exercise `setjoin_calendar::contacts::write_contact` directly
/// across `Insert`, `Upsert`, failed atomic `Replace`, and successful `Replace`
/// so the public DB helper has full changed-line coverage and verified rollback.
#[tokio::test]
async fn contacts_db_write_contact_modes_and_atomic_replace() -> Result<(), common::BoxError> {
    use setjoin_calendar::contacts::{write_contact, ContactWriteMode, NewContact};
    use setjoin_conformance::{fixture, harness::Db};

    let Some(db) = Db::for_case("contacts-db-write-modes-864") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "cnt-db-write-864").await?;
    let book_id: i64 = owner
        .query_one(
            "INSERT INTO addressbooks (mailbox_id, name, is_default) \
             VALUES ($1, 'DB Modes 864', true) RETURNING id",
            &[&a.mailbox],
        )
        .await?
        .get(0);
    let exec = common::patient_exec(db.app.as_deref().ok_or("DB_APP_DSN required")?, 4)?;
    let worker = Some(common::patient_worker(
        db.worker.as_deref().ok_or("DB_WORKER_DSN required")?,
        1,
    )?);
    let tx_factory = common::tx_factory_with(&exec, &worker);

    let result = std::panic::AssertUnwindSafe(async {
        let mut headers = hyper::HeaderMap::new();
        headers.insert("host", "mail.test".parse()?);
        headers.insert("origin", "http://mail.test".parse()?);
        let token = common::recovery_token(a.user);
        headers.insert("authorization", format!("Bearer {token}").parse()?);
        let auth = setjoin_authz::authorize_request(
            &exec,
            &common::recovery_keys(),
            "mailserver",
            &headers,
            "http",
        )
        .await
        .ok_or("verified actor")?;
        let user = tx_factory
            .mint_user_from_authorized(&auth, "127.0.0.1")
            .await
            .map_err(|e| common::BoxError::from(e.to_string()))?;

        let make = |name: &'static str, bday: Option<&'static str>| NewContact {
            uid: "u-db-864",
            display_name: name,
            first_name: "DB",
            last_name: "Mode",
            company: "",
            job_title: "",
            emails: "[]",
            phones: "[]",
            urls: "[]",
            instant_msgs: "[]",
            addresses: "[]",
            notes: "",
            birthday: bday,
            anniversary: None,
        };

        // 1. Insert seeds the original row.
        assert_eq!(
            write_contact(
                &tx_factory,
                &user,
                a.mailbox,
                book_id,
                &make("DB Orig", None),
                ContactWriteMode::Insert,
            )
            .await
            .map_err(|e| common::BoxError::from(e.message))?,
            1
        );
        let orig_id: i64 = owner
            .query_one(
                "SELECT id FROM contacts WHERE addressbook_id=$1 AND vcard_uid='u-db-864'",
                &[&book_id],
            )
            .await?
            .get(0);

        // 2. Upsert updates in place and keeps the original ID.
        assert_eq!(
            write_contact(
                &tx_factory,
                &user,
                a.mailbox,
                book_id,
                &make("DB Upserted", None),
                ContactWriteMode::Upsert,
            )
            .await
            .map_err(|e| common::BoxError::from(e.message))?,
            1
        );
        let upserted = owner
            .query_one(
                "SELECT id, display_name FROM contacts WHERE addressbook_id=$1 AND vcard_uid='u-db-864'",
                &[&book_id],
            )
            .await?;
        assert_eq!(upserted.get::<_, i64>(0), orig_id);
        assert_eq!(upserted.get::<_, String>(1), "DB Upserted");

        // 3. Failed Replace rolls back delete and keeps original ID + display_name.
        assert!(write_contact(
            &tx_factory,
            &user,
            a.mailbox,
            book_id,
            &make("DB Bad Replace", Some("not-a-date")),
            ContactWriteMode::Replace,
        )
        .await
        .is_err());
        let kept = owner
            .query_one(
                "SELECT id, display_name FROM contacts WHERE addressbook_id=$1 AND vcard_uid='u-db-864'",
                &[&book_id],
            )
            .await?;
        assert_eq!(kept.get::<_, i64>(0), orig_id);
        assert_eq!(kept.get::<_, String>(1), "DB Upserted");

        // 4. Successful Replace swaps in a new ID.
        assert_eq!(
            write_contact(
                &tx_factory,
                &user,
                a.mailbox,
                book_id,
                &make("DB Replaced", Some("1993-04-05")),
                ContactWriteMode::Replace,
            )
            .await
            .map_err(|e| common::BoxError::from(e.message))?,
            1
        );
        let replaced = owner
            .query_one(
                "SELECT id, display_name FROM contacts WHERE addressbook_id=$1 AND vcard_uid='u-db-864'",
                &[&book_id],
            )
            .await?;
        assert_ne!(replaced.get::<_, i64>(0), orig_id);
        assert_eq!(replaced.get::<_, String>(1), "DB Replaced");

        Ok::<_, common::BoxError>(())
    });
    let result = futures_util::FutureExt::catch_unwind(result).await;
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
