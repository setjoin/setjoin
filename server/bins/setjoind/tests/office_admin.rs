//! Provider administration through the front door, including qualification, lifecycle and audit.
use crate::common;
use crate::common::BoxError;
use crate::drive_checks::{self as checks, appended, patch, push, Window};
use crate::fixture as office_fixture;
use crate::office_provider;
use futures_util::FutureExt;
use hyper::Request;
use serde_json::{json, Value};
use setjoin_conformance::check;
use setjoin_conformance::harness::Db;
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use sha2::{Digest, Sha256};
macro_rules! case {
    ($name:ident,$route:literal,$case:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            run($route, $case).await
        }
    };
}
case!(
    admin_configure_unicode_audit_reason,
    "configure",
    "unicode-header"
);
case!(
    admin_configure_body_limit_after_value,
    "configure",
    "body-limit"
);
case!(admin_qualify_missing_key, "qualify", "missing-key");
case!(admin_activate_bracketed_uuid, "activate", "uuid-wrapper");
case!(admin_configure_mixed_case_fields, "configure", "mixed-case");
case!(admin_activate_mixed_case_scope, "activate", "mixed-case");
case!(
    admin_configure_late_type_error,
    "configure",
    "late-type-error"
);
case!(
    admin_signed_nonadmin_is_denied,
    "configure",
    "signed-nonadmin"
);
case!(admin_list_success, "list", "success");
case!(admin_list_cross_tenant, "list", "foreign");
case!(admin_list_invalid_input, "list", "invalid");
case!(admin_configure_success, "configure", "success");
case!(admin_configure_cross_tenant, "configure", "foreign");
case!(admin_configure_invalid_input, "configure", "invalid");
case!(admin_configure_repeat, "configure", "repeat");
case!(admin_qualify_success, "qualify", "success");
case!(admin_qualify_cross_tenant, "qualify", "foreign");
case!(admin_qualify_invalid_input, "qualify", "invalid");
case!(admin_qualify_repeat, "qualify", "repeat");
case!(
    activate_qualified_build_then_refuse_stale_qualification,
    "qualify",
    "qualified-build"
);
case!(admin_activate_success, "activate", "success");
case!(admin_activate_cross_tenant, "activate", "foreign");
case!(admin_activate_invalid_input, "activate", "invalid");
case!(admin_activate_repeat, "activate", "repeat");
case!(admin_remove_success, "remove", "success");
case!(admin_remove_cross_tenant, "remove", "foreign");
case!(admin_remove_invalid_input, "remove", "invalid");
case!(admin_remove_repeat, "remove", "repeat");
async fn run(route: &str, case: &str) -> Result<(), common::BoxError> {
    let _serial = office_fixture::SERIAL.lock().await;
    let Some(db) = Db::for_case("office-admin") else {
        return Ok(());
    };
    let (c, seed) = office_fixture::seed(&db).await?;
    let exercise = async {
        if route == "activate" {
            c.batch_execute("UPDATE office_provider_qualifications SET provider_generation=2 WHERE provider_id='office1'")
                .await?;
        }
        if matches!(route, "configure" | "activate") {
            c.batch_execute("UPDATE office_provider_policies SET route_state='connected_inactive',enabled=false WHERE provider_id='office1'")
                .await?;
        }
        let provider = if route == "qualify" {
            Some(if case == "missing-key" {
                office_provider::start_with_document(b"<wopi-discovery/>").await?
            } else {
                office_provider::start().await?
            })
        } else {
            None
        };
        let mut receipt = 0i64;
        if let Some(provider) = &provider {
            let manifest = json!([{"sha256":"84d89877f0d4041efb6bf91a16f0248f2fd573e6af05c19f96bedb9f882f7882","size":10}]).to_string();
            c.query_one(
                "SELECT office_save_accept($1::text::uuid,$2,'qualification-save',$3,repeat('c',64),10,'application/octet-stream',$4::text::jsonb,NULL)",
                &[&seed.launch["launchId"].as_str().unwrap(), &setjoin_office::token_hash(&seed.token), &seed.version, &manifest],
            )
            .await?;
            receipt = c
                .query_one(
                    "SELECT id FROM office_save_receipts WHERE space_id=$1",
                    &[&seed.space],
                )
                .await?
                .get(0);
            let config = json!({"privateAllowHosts":[reqwest::Url::parse(&provider.origin)?.host_str().unwrap()],"privateAllowCidrs":["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"],"profile":"existing-provider","proofDiscoveryUrl":format!("{}/hosting/discovery",provider.origin),"editorUrl":format!("{}/browser/editor",provider.origin),"wopiPublicBaseUrl":"https://mail.test"}).to_string();
            c.execute("UPDATE office_provider_policies SET config=$1::text::jsonb,config_sha256=encode(digest(($1::text::jsonb)::text,'sha256'),'hex'),route_state='connected_inactive',enabled=false WHERE provider_id='office1'", &[&config])
                .await?;
        }
        if case == "foreign" {
            c.batch_execute(&format!(
                "BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_role_assignments WHERE user_id={}; COMMIT;",
                seed.account.user
            ))
            .await?;
        }
        let exec = common::patient_exec(db.app.as_deref().ok_or("Office app pool required")?, 4)?;
        let worker = common::patient_worker(db.worker_dsn(), 4)?;
        let adapter = setjoin_http_adapters::office::OfficeAdminRoute {
            tx_factory: common::tx_factory(&exec, Some(&worker)),
            exec,
            worker,
            keys: std::sync::Arc::new(common::recovery_keys()),
            issuer: "mailserver".into(),
            provider_client: provider.as_ref().map(office_provider::client).transpose()?,
        };
        let table = RouteTable::default().with(adapter);
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            table,
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let task = tokio::spawn(gateway.serve(listener));
        let (method, pattern, mut body) = match route {
            "configure" => (
                "PUT",
                "/admin/office/providers/{providerId}",
                json!({"expectedGeneration":2,"profile":"existing-provider","entitlementState":"valid","buildId":"test-1","config":{"editorUrl":"https://editor.test/browser","proofDiscoveryUrl":"https://editor.test/hosting/discovery","wopiPublicBaseUrl":"https://mail.test"}}).to_string(),
            ),
            "qualify" => ("POST", "/admin/office/providers/{providerId}/qualify", json!({"expectedGeneration":2,"syntheticReceiptId":if case=="invalid"{0}else{receipt},"routeRevision":1}).to_string()),
            "activate" => ("POST", "/admin/office/providers/{providerId}/activate", json!({"expectedGeneration":2,"qualificationId":if case=="invalid"{"invalid"}else{&seed.qualification},"scope":{}}).to_string()),
            "remove" => ("DELETE", "/admin/office/providers/{providerId}", String::new()),
            _ => ("GET", "/admin/office", String::new()),
        };
        if route == "activate" && case == "uuid-wrapper" {
            body = format!(
                r#"{{"expectedGeneration":2,"qualificationId":"[{}]","scope":{{}}}}"#,
                seed.qualification
            );
        }
        if route == "configure" && case == "body-limit" {
            body.push_str(&" ".repeat(65536));
        }
        if route == "configure" && case == "mixed-case" {
            body = r#"{"ExpectedGeneration":2,"expectedGeneration":null,"PROFILE":"existing-provider","profile":null,"entitlementState":"valid","config":{"editorUrl":"https://editor.test/browser","proofDiscoveryUrl":"https://editor.test/hosting/discovery","wopiPublicBaseUrl":"https://mail.test"}}"#.into();
        }
        if route == "activate" && case == "mixed-case" {
            body = format!(
                r#"{{"ExpectedGeneration":2,"qualificationId":"{}","ſcope":{{"parity":true}}}}"#,
                seed.qualification
            );
        }
        if route == "configure" && case == "late-type-error" {
            body = r#"{"expectedGeneration":"bad","expectedGeneration":2,"profile":"existing-provider","entitlementState":"valid","config":{"editorUrl":"https://editor.test/browser","proofDiscoveryUrl":"https://editor.test/hosting/discovery","wopiPublicBaseUrl":"https://mail.test"}}"#.into();
        }
        if route == "configure" && case == "invalid" {
            body = "{".into();
        }
        if route == "list" && case == "invalid" {
            body = "not-json".into();
        }
        let reason = if case == "unicode-header" {
            "Office1 审核原因"
        } else if route == "remove" && case == "invalid" {
            ""
        } else {
            "Office1 parity"
        };
        let mut notifications = db.listen("office_provider_changed").await?;
        let mut drive = db.listen("drive").await?;
        let mut before = office_fixture::snapshot(&c, &seed).await?;
        let config = json!({"editorUrl":"https://editor.test/browser","proofDiscoveryUrl":"https://editor.test/hosting/discovery","wopiPublicBaseUrl":"https://mail.test"});
        let canonical: String = c
            .query_one("SELECT ($1::text::jsonb)::text", &[&config.to_string()])
            .await?
            .get(0);
        let hash = format!("{:x}", Sha256::digest(&canonical));
        let mut calls = vec![];
        let build = format!("sha256:{:x}", Sha256::digest(b"fixture build"));
        let steps = match case {
            "qualified-build" => {
                body = json!({"expectedGeneration":2,"syntheticReceiptId":receipt,
                              "routeRevision":7,"buildDigest":build})
                .to_string();
                vec!["qualify", "activate", "qualify"]
            }
            "repeat" => vec![route, route],
            _ => vec![route],
        };
        for (index, route) in steps.into_iter().enumerate() {
            let (path, payload) = if case == "qualified-build" && route == "activate" {
                let selected = checks::uuid(&before["providers"][0]["active_qualification_id"])?;
                assert_ne!(selected, seed.qualification);
                (
                    "/admin/office/providers/office1/activate".to_owned(),
                    json!({"expectedGeneration":2,"qualificationId":selected,"scope":{}})
                        .to_string(),
                )
            } else {
                (pattern.replace("{providerId}", "office1"), body.clone())
            };
            let start = checks::clock(&c).await?;
            let uri = format!(
                "/api{}{}",
                path,
                if route == "list" && case == "invalid" {
                    "?limit=not-an-integer"
                } else {
                    ""
                }
            );
            let response = common::send(
                address,
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("x-request-id", "office1-admin")
                    .header("x-audit-reason", reason)
                    .header(
                        "authorization",
                        format!(
                            "Bearer {}",
                            office_fixture::token(seed.account.user, case != "signed-nonadmin")
                        ),
                    )
                    .body(common::full(payload))?,
            )
            .await;
            let window = Window {
                start,
                end: checks::clock(&c).await?,
            };
            let after = office_fixture::snapshot(&c, &seed).await?;
            let mut wanted = before.clone();
            let mut expected_notice = json!([]);
            let mut audit = None;
            let old = &before["providers"][0];
            let current = &after["providers"][0];
            let user = seed.account.user;
            let mut extra = vec![];
            let (status, answer) = match (route, case, index) {
                (_, "foreign" | "signed-nonadmin", _) => {
                    let permission = if route == "list" {
                        "office.view|office.manage"
                    } else {
                        "office.manage"
                    };
                    audit = Some(Audit {
                        action: "console.denied",
                        kind: "console",
                        actor: Value::Null,
                        ip: Value::Null,
                        before: json!({"actor":format!("office1+{user}@test"),"target":path,"missingPermission":permission}),
                        after: Value::Null,
                        reason: &path,
                    });
                    (403, check::problem(403, "", "Forbidden"))
                }
                ("list", _, _) => (200, list(&before)),
                ("remove", "invalid", _) => {
                    audit = Some(Audit {
                        action: "sensitive_action.reason_missing",
                        kind: "",
                        actor: json!(user),
                        ip: json!("127.0.0.1"),
                        before: Value::Null,
                        after: Value::Null,
                        reason: "office.manage",
                    });
                    (400, check::problem(400, "", "reason_required"))
                }
                ("activate", "invalid" | "uuid-wrapper", _) => (
                    400,
                    check::problem(400, "", "qualificationId must be a UUID"),
                ),
                ("qualify", "invalid", _) => (
                    400,
                    check::problem(400, "", "syntheticReceiptId must be positive"),
                ),
                (_, "invalid" | "body-limit" | "late-type-error" | "mixed-case", _) => {
                    (400, check::problem(400, "", "invalid JSON body"))
                }
                ("configure" | "activate", "repeat", 1) | ("qualify", "qualified-build", 2) => {
                    extra.push(("content-language", "en"));
                    let mut body = check::problem(409, &path, "stateMismatch");
                    body["type"] = json!("https://setjoin.com/problems/office/state-mismatch");
                    body["code"] = json!("BZ324");
                    (409, body)
                }
                ("configure", _, _) => {
                    let time = window.time(current, "updated_at")?;
                    patch(
                        &mut wanted["providers"][0],
                        json!({"generation":3,"config_sha256":hash,"updated_at":time,"config":config,"active_qualification_id":null,"updated_by":user}),
                    )?;
                    let facts = json!({"providerId":"office1","generation":3,"routeState":"connected_inactive","configSha256":hash,"profile":"existing-provider"});
                    audit = Some(Audit::change(
                        "office.provider.configured",
                        user,
                        reason,
                        without_config(old),
                        facts,
                    ));
                    expected_notice = json!([{"provider_id":"office1","generation":3,"route_state":"connected_inactive"}]);
                    (
                        200,
                        json!({"providerId":"office1","generation":3,"routeState":"connected_inactive","configSha256":hash,"qualified":false}),
                    )
                }
                ("qualify", _, _) => {
                    let accept = "application/xml,text/xml,*/*;q=0.1";
                    calls.push(json!({"method":"GET","path":"/hosting/discovery","accept":accept}));
                    if case == "missing-key" {
                        (
                            409,
                            check::problem(409, "", "Office provider qualification failed: proof key: invalid WOPI proof modulus"),
                        )
                    } else {
                        calls.push(
                            json!({"method":"HEAD","path":"/browser/editor","accept":accept}),
                        );
                        let xml = include_bytes!(
                            "../../../tests/conformance/office/provider/discovery.xml"
                        );
                        let fingerprint = format!("{:x}", Sha256::digest(xml));
                        let checks = json!({"discovery":"pass","proof":"pass","editor":"pass","wopiSave":"pass","discoveryBytes":xml.len()});
                        let time = window.time(current, "updated_at")?;
                        let qualification = &after["qualifications"][1];
                        let id = if index == 0 {
                            checks::uuid(&qualification["id"])?
                        } else {
                            checks::uuid(&old["active_qualification_id"])?
                        };
                        assert_ne!(id, seed.qualification);
                        let expires = window.expires(qualification, "expires_at", &time, 3600)?;
                        let mut record = json!({"id":id,"provider_id":"office1","provider_generation":2,"config_sha256":old["config_sha256"],"status":"passed","profile":"existing-provider","checks":checks,"discovery_fingerprint":fingerprint,"build_digest":null,"route_revision":1,"synthetic_receipt_id":receipt,"created_by":user,"created_at":time,"expires_at":expires,"app_revision_id":null});
                        if case == "qualified-build" {
                            record["build_digest"] = json!(build);
                            record["route_revision"] = json!(7);
                        }
                        if index == 0 {
                            push(&mut wanted, "qualifications", record)?;
                        } else {
                            wanted["qualifications"][1] = record;
                        }
                        patch(
                            &mut wanted["providers"][0],
                            json!({"active_qualification_id":id,"updated_at":time,"updated_by":user}),
                        )?;
                        health(&mut wanted, &after, window, "qualification", 2, id, &time)?;
                        let facts = json!({"providerId":"office1","generation":2,"qualificationId":id,"configSha256":old["config_sha256"]});
                        audit = Some(Audit::change(
                            "office.provider.qualified",
                            user,
                            reason,
                            Value::Null,
                            facts,
                        ));
                        expected_notice = json!([{"provider_id":"office1","generation":2,"route_state":"connected_inactive","qualification_id":id}]);
                        (
                            200,
                            json!({"providerId":"office1","generation":2,"routeState":"connected_inactive","qualificationId":id,"expiresAt":expires,"qualified":true}),
                        )
                    }
                }
                ("activate", _, _) => {
                    let time = window.time(current, "updated_at")?;
                    let id = if case == "qualified-build" {
                        checks::uuid(&old["active_qualification_id"])?
                    } else {
                        &seed.qualification
                    };
                    patch(
                        &mut wanted["providers"][0],
                        json!({"generation":3,"enabled":true,"route_state":"active_for_scope","default_modes":{},"updated_at":time,"updated_by":user}),
                    )?;
                    health(&mut wanted, &after, window, "activation", 3, id, &time)?;
                    audit = Some(Audit::change(
                        "office.provider.activated",
                        user,
                        reason,
                        json!({"routeState":"connected_inactive","generation":2}),
                        json!({"routeState":"active_for_scope","generation":3,"qualificationId":id,"scope":{}}),
                    ));
                    expected_notice = json!([{"provider_id":"office1","generation":3,"route_state":"active_for_scope"}]);
                    (
                        200,
                        json!({"providerId":"office1","generation":3,"routeState":"active_for_scope","qualificationId":id,"scope":{}}),
                    )
                }
                ("remove", _, _) => {
                    let time = window.time(current, "updated_at")?;
                    patch(
                        &mut wanted["providers"][0],
                        json!({"generation":3+index,"enabled":false,"config":{},"entitlement_state":"not_permitted","build_id":null,"removed_at":time,"updated_at":time,"updated_by":user}),
                    )?;
                    if index == 0 {
                        let fence = before["sessions"][0]["fence_generation"]
                            .as_i64()
                            .ok_or("fence generation")?;
                        let revocation = before["launches"][0]["revocation_generation"]
                            .as_i64()
                            .ok_or("launch generation")?;
                        patch(
                            &mut wanted["sessions"][0],
                            json!({"status":"revoked","terminal_reason":"provider_removed","fence_generation":fence+1,"updated_at":time}),
                        )?;
                        patch(
                            &mut wanted["launches"][0],
                            json!({"revoked_at":time,"revocation_generation":revocation+1}),
                        )?;
                    }
                    audit = Some(Audit::change(
                        "office.provider.remove",
                        user,
                        reason,
                        without_config(old),
                        without_config(&wanted["providers"][0]),
                    ));
                    (
                        200,
                        json!({"providerId":"office1","removed":true,"alreadyAbsent":false}),
                    )
                }
                _ => return Err("unknown Office administration scenario".into()),
            };
            checks::json_reply(response, "office1-admin", status, &extra, &answer).await?;
            if let Some(a) = audit {
                a.append(&mut wanted, &after, window)?;
            }
            check::same("provider state", &wanted, &after)?;
            check::same(
                "provider notifications",
                &expected_notice,
                &checks::notices(&notifications.drain(&c).await?)?,
            )?;
            assert!(drive.drain(&c).await?.is_empty());
            if let Some(peer) = &provider {
                check::same(
                    "discovery and editor requests",
                    &json!(calls),
                    &json!(*peer.requests.lock().unwrap()),
                )?;
            }
            before = after;
        }
        task.abort();
        let _ = task.await;
        Ok::<_, BoxError>(())
    };
    let result = std::panic::AssertUnwindSafe(exercise).catch_unwind().await;
    office_fixture::cleanup(&c, &seed).await?;
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

fn without_config(row: &Value) -> Value {
    let mut public = row.clone();
    public.as_object_mut().expect("provider").remove("config");
    public
}

fn health(
    wanted: &mut Value,
    after: &Value,
    window: Window,
    source: &str,
    generation: i64,
    id: &str,
    time: &Value,
) -> Result<(), BoxError> {
    let new = appended(wanted, after, "health")?;
    let expires = window.expires(new, "expires_at", time, 300)?;
    push(
        wanted,
        "health",
        json!({"id":new["id"],"provider_id":"office1","provider_generation":generation,"app_revision_id":null,"state":"healthy","capacity_state":"available","facts":{"source":source,"qualificationId":id},"observed_at":time,"expires_at":expires}),
    )
}

struct Audit<'a> {
    action: &'static str,
    kind: &'static str,
    actor: Value,
    ip: Value,
    before: Value,
    after: Value,
    reason: &'a str,
}
impl<'a> Audit<'a> {
    fn change(
        action: &'static str,
        user: i64,
        reason: &'a str,
        before: Value,
        after: Value,
    ) -> Self {
        Self {
            action,
            kind: "office_provider",
            actor: json!(user),
            ip: Value::Null,
            before,
            after,
            reason,
        }
    }
    fn append(self, wanted: &mut Value, after: &Value, window: Window) -> Result<(), BoxError> {
        let new = appended(wanted, after, "core_audit")?;
        let when = window.time(new, "occurred_at")?;
        push(
            wanted,
            "core_audit",
            json!({"id":new["id"],"occurred_at":when,"user_id":self.actor,"ip":self.ip,"action":self.action,"target_type":self.kind,"target_id":null,"before_state":self.before,"after_state":self.after,"notes":self.reason}),
        )
    }
}
fn list(before: &Value) -> Value {
    let provider = &before["providers"][0];
    let q = &before["qualifications"][0];
    let h = &before["health"][0];
    json!({"providers":[{"providerId":"office1","enabled":true,"draining":false,"generation":2,"routeState":"active_for_scope","configSha256":provider["config_sha256"],"activeQualificationId":q["id"],"allowedClassifications":provider["allowed_classifications"],"allowedPlatforms":provider["allowed_platforms"],"allowedFileFamilies":provider["allowed_file_families"],"entitlementState":"valid","entitlementRef":null,"buildId":"test-1","proofDiscoveryUrl":null,"wopiPublicBaseUrl":"https://setjoin.test","editorUrl":"https://editor.test/launch","removedAt":null,"updatedAt":provider["updated_at"]}],
        "qualifications":[{"qualificationId":q["id"],"providerId":"office1","providerGeneration":1,"configSha256":q["config_sha256"],"status":"passed","profile":"existing-provider","checks":{"discovery":"pass","proof":"pass","editor":"pass","wopiSave":"pass"},"buildDigest":null,"routeRevision":1,"createdAt":q["created_at"],"expiresAt":q["expires_at"]}],
        "health":[{"providerId":"office1","providerGeneration":2,"state":"healthy","capacityState":"available","facts":{},"observedAt":h["observed_at"],"expiresAt":h["expires_at"]}],
        "operations":[],"features":{"officeEditing":true,"officeLocalOpen":false,"officeManagedDelivery":false}})
}
