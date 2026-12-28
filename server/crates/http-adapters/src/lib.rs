//! HTTP, JMAP, DAV and streaming adapters. Authentication, transport and
//! service bindings live here. Untrusted requests cannot construct principals.

pub use setjoin_blobs::retention as blob_retention;
pub use setjoin_calendar::http::{contacts_csv, contacts_vcard};
pub use setjoin_calendar_format as ics;
pub use setjoin_http_wire::problem;
pub use setjoin_mail_security::http::link_protect_pages;
pub use setjoin_mail_security::http::{
    dlp as mail_security_dlp, input as mail_security_input, smime as mail_security_smime,
    spam as mail_security_spam, threat as mail_security_threat,
};
pub use setjoin_meet::livekit as meet_livekit;
pub use setjoin_platform::{acme, discovery};

pub mod autodiscover_oab_dispatch;
pub mod drive_git_service;
pub mod eas_dispatch;
pub mod ews_dispatch;
pub mod mapi_dispatch;
pub mod routes;
pub use forwarded::{ClientIdentity, TrustedProxies};
pub use proxy::Upstream;
pub use routes::{BoxFuture, Intercept, RequestContext};
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
/// Streaming body for adapters and the setjoind listener.
pub type Body = http_body_util::combinators::BoxBody<bytes::Bytes, BoxError>;
pub mod admin_identity_input;
pub mod assist;
pub mod attachment;
pub mod autodiscover_handler;
pub mod autodiscover_mobileconfig_adapter;
pub mod autodiscover_scp_adapter;
pub mod autodiscover_srv_adapter;
pub mod blobs;
pub mod booking_mail;
pub mod caldav;
pub mod calendar;
pub mod carddav;
pub mod catchall;
pub mod chat;
pub mod chat_b;
pub mod chat_channels;
pub mod chat_compliance;
mod chat_compliance_export;
pub mod chat_unfurl;
pub mod compliance;
mod compliance_export;
pub mod configuration;
pub mod contacts;
pub mod dav_auth;
pub mod deny;
pub mod drive;
pub mod drive_git_handler;
pub mod drive_git_repo_adapter;
pub mod drive_native;
pub mod eas_air_filter_adapter;
pub mod eas_attachment_fetch_adapter;
pub mod eas_command_adapter;
pub mod eas_handler;
pub mod eas_oof_settings_adapter;
pub mod eas_smart_reply_adapter;
pub mod erp_company_context_adapter;
pub mod erp_exchange_http_gate;
pub mod erp_http_router;
pub mod erp_v030_http;
pub mod erp_v031_http;
pub mod erp_v032_http;
pub mod erp_v033_http;
pub mod erp_v034_http;
pub mod ews_batch_item_ops_adapter;
pub mod ews_delegate_ops_adapter;
pub mod ews_folder_perms_adapter;
pub mod ews_handler;
pub mod ews_oof_adapter;
pub mod ews_streaming_notify_adapter;
pub mod exchange;
pub mod exchange_deletion;
pub mod exchange_evidence_bundle;
pub mod exchange_ga2;
pub mod exchange_ga_scorecard;
pub mod exchange_protocol_router;
pub mod f15;
pub mod f16;
pub mod federation_typing;
pub mod forwarded;
mod guest_allowlist;
pub mod guests_input;
pub mod http_gate;
pub mod jmap;
pub mod link_protect;
pub mod mailboxes;
pub mod mapi_emsmdb_adapter;
pub mod mapi_http_handler;
pub mod mapi_ics_sync_adapter;
pub mod mapi_nspi_oab_admission;
pub mod mapi_oof_rules_adapter;
pub mod mapi_rop_table_adapter;
pub mod mapi_submit_message_adapter;
pub mod meet;
pub mod meet_pin_verifier;
pub mod metrics;
pub mod notes;
pub mod notes_lock_verifier;
pub mod oab_handler;
pub mod oab_manifest_adapter;
pub mod office;
pub mod office_provider;
pub mod pdfset_sidecar;
pub mod proxy;
pub mod retention_audit;
pub mod rtc;
pub mod search_facade;
pub mod served_stats;
pub mod setup_control;
pub mod subscription_sync;
pub mod surface;
pub mod telemetry;
pub mod translate;

use setjoin_worker_adapters::{blob_gc, blob_store};

#[cfg(test)]
mod response_projection {
    use crate::{Body, RequestContext};
    use http_body_util::BodyExt;
    use hyper::Response;
    use serde_json::{json, Value};
    use setjoin_pg::StatementFailure;

    pub(crate) const REQUEST_ID: &str = "projection-test";

    pub(crate) fn context() -> RequestContext {
        RequestContext {
            identity: crate::ClientIdentity {
                client_ip: std::net::Ipv4Addr::LOCALHOST.into(),
                proto: "https",
            },
        }
    }

    pub(crate) fn failure(code: &str) -> StatementFailure {
        StatementFailure {
            sqlstate: Some(code.into()),
            message: "internal diagnostic".into(),
            hint: Some("internal hint".into()),
        }
    }

    // http-wire/DOX.md requires the entire RFC 9457 envelope, including
    // explicit false, and omits database diagnostics and lookup IDs.
    pub(crate) async fn assert_problem(
        response: Response<Body>,
        status: u16,
        detail: &str,
        instance: &str,
        language: Option<&str>,
        fields: Value,
    ) {
        assert_eq!(response.status().as_u16(), status);
        let headers = response.headers();
        assert_eq!(headers["content-type"], "application/problem+json");
        assert_eq!(headers["x-request-id"], REQUEST_ID);
        assert!(!headers.contains_key("x-operation-id"));
        assert_eq!(
            headers.get("content-language").map(|v| v.to_str().unwrap()),
            language
        );
        let mut expected = json!({
            "type": "about:blank",
            "title": hyper::StatusCode::from_u16(status).unwrap().canonical_reason().unwrap(),
            "status": status, "detail": detail, "instance": instance,
        });
        expected
            .as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), expected);
    }

    #[tokio::test]
    async fn chat_distinguishes_local_statuses_from_nested_drive_failures() {
        // domains/chat/DOX.md limits the Chat namespace to Chat codes.
        let path = "/chat/channels";
        let ctx = context();
        for (code, status, detail, slug) in [
            ("BZ205", 409, "conflict", Some("conflict")),
            ("BZ193", 409, "conflict", Some("immutable")),
            ("BZ198", 409, "conflict", Some("state-mismatch")),
            ("BZ196", 507, "overQuota", Some("sending-quota-exceeded")),
            ("BZ139", 404, "notFound", None),
            ("BZ140", 403, "forbidden", None),
            ("BZ147", 409, "conflict", None),
            ("BZ141", 422, "unprocessable", None),
            ("BZ148", 507, "overQuota", None),
        ] {
            let error = failure(code);
            let response =
                crate::chat_channels::failure(&error, path, &ctx, REQUEST_ID.into(), "fr");
            let fields = match slug {
                Some(slug) => {
                    json!({"type":format!("https://setjoin.com/problems/chat/{slug}"), "code":code})
                }
                None => json!({}),
            };
            assert_problem(response, status, detail, path, Some("fr"), fields).await;
        }
        let uncoded = StatementFailure {
            sqlstate: None,
            ..failure("XX000")
        };
        let response = crate::chat_channels::failure(&uncoded, path, &ctx, REQUEST_ID.into(), "fr");
        assert_problem(response, 500, "request failed", path, Some("fr"), json!({})).await;
    }
}
