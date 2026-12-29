//! Edge-only plain `serde` DTOs generated from `contracts/edge/openapi/edge.v1.yaml` (#561).
//!
//! Zero OpenAPI proc-macro dependencies (`utoipa`, `aide`, `schemars`, etc.) live
//! here or in any domain/pg/contracts crate. Re-run `npm run build` inside
//! `contracts/edge/` after editing TypeSpec sources.

#![forbid(unsafe_code)]

pub mod envelope;
pub mod erp_api_contract;
pub mod erp_sidecar_gate;
mod route_catalog;
pub mod routes;
#[macro_use]
mod wire;

include!(concat!(env!("OUT_DIR"), "/wire.rs"));

pub use generated::*;

#[cfg(test)]
mod tests {
    use super::generated::*;

    #[test]
    fn openapi_version_is_3_1_0_and_operations_non_empty() {
        assert_eq!(OPENAPI_VERSION, "3.1.0");
        assert!(CONTRACTED_OPERATIONS.contains(&("GET", "/health")));
        assert!(CONTRACTED_OPERATIONS.contains(&("GET", "/healthz")));
        assert!(CONTRACTED_OPERATIONS.contains(&("GET", "/_gateway/healthz")));
        assert!(CONTRACTED_OPERATIONS.contains(&("GET", "/ready")));
        assert!(CONTRACTED_OPERATIONS.contains(&("GET", "/api/settings/rules-list")));
        assert!(CONTRACTED_OPERATIONS.contains(&("POST", "/api/settings/rules")));
        assert!(CONTRACTED_OPERATIONS.contains(&("PUT", "/api/settings/rules/{id}")));
        assert!(CONTRACTED_OPERATIONS.contains(&("DELETE", "/api/settings/rules/{id}")));
        assert!(CONTRACTED_OPERATIONS.contains(&("POST", "/api/settings/rules/{id}/apply")));
        assert!(CONTRACTED_OPERATIONS.contains(&("GET", "/api/settings/rules/apply/{actionId}")));
        assert!(CONTRACTED_OPERATIONS.contains(&("GET", "/api/messages/{emailId}/trace")));
        assert!(CONTRACTED_OPERATIONS.contains(&("GET", "/api/offline/size-estimate")));
        assert!(CONTRACTED_OPERATIONS.contains(&("GET", "/api/user/quota")));
        assert!(CONTRACTED_OPERATIONS.contains(&("GET", "/api/settings/view")));
        assert!(CONTRACTED_OPERATIONS.contains(&("PUT", "/api/settings/view")));
        // Wave 3.7 (#562): Admin, Auth/Identity, Drive metadata/Range, Sharing
        assert!(CONTRACTED_OPERATIONS.contains(&("GET", "/api/admin/permissions")));
        assert!(CONTRACTED_OPERATIONS.contains(&("GET", "/api/admin/roles")));
        assert!(CONTRACTED_OPERATIONS.contains(&("POST", "/api/admin/roles")));
        assert!(CONTRACTED_OPERATIONS.contains(&("GET", "/api/admin/dengbao/sod-mode")));
        assert!(CONTRACTED_OPERATIONS.contains(&("GET", "/api/admin/access-reviews")));
        assert!(CONTRACTED_OPERATIONS.contains(&("GET", "/api/admin/guests")));
        assert!(CONTRACTED_OPERATIONS.contains(&("POST", "/auth/login")));
        assert!(CONTRACTED_OPERATIONS.contains(&("GET", "/auth/me")));
        assert!(CONTRACTED_OPERATIONS.contains(&("POST", "/auth/logout")));
        assert!(CONTRACTED_OPERATIONS.contains(&("POST", "/auth/refresh")));
        assert!(CONTRACTED_OPERATIONS.contains(&("GET", "/auth/password-policy")));
        assert!(CONTRACTED_OPERATIONS.contains(&("POST", "/auth/mfa/reauth")));
        assert!(CONTRACTED_OPERATIONS.contains(&("GET", "/auth/webauthn/credentials")));
        assert!(CONTRACTED_OPERATIONS.contains(&("GET", "/api/drive/spaces")));
        assert!(CONTRACTED_OPERATIONS.contains(&("GET", "/api/drive/spaces/{id}/tree")));
        assert!(CONTRACTED_OPERATIONS.contains(&("GET", "/api/drive/changes")));
        assert!(CONTRACTED_OPERATIONS.contains(&("GET", "/api/drive/nodes")));
        assert!(CONTRACTED_OPERATIONS.contains(&("HEAD", "/api/drive/chunks/{sha256}")));
        assert!(CONTRACTED_OPERATIONS.contains(&("PUT", "/api/drive/chunks/{sha256}")));
        assert!(CONTRACTED_OPERATIONS.contains(&("GET", "/api/drive/versions/{id}/content")));
        assert!(CONTRACTED_OPERATIONS.contains(&("GET", "/api/drive/versions/{id}/preview")));
        assert!(CONTRACTED_OPERATIONS.contains(&("GET", "/api/me/sharing")));
        assert!(CONTRACTED_OPERATIONS.len() >= 140);
    }

    #[test]
    fn agent_admin_requests_require_unique_known_fields() -> Result<(), serde_json::Error> {
        fn check<T: serde::de::DeserializeOwned>(valid: &str) -> Result<(), serde_json::Error> {
            serde_json::from_str::<T>(valid)?;
            for suffix in [r#","extra":1}"#, r#","reason":"second"}"#] {
                let invalid = format!("{}{suffix}", valid.trim_end_matches('}'));
                assert!(serde_json::from_str::<T>(&invalid).is_err(), "{invalid}");
            }
            Ok(())
        }
        check::<AdminAgentFeatureSetRequest>(r#"{"enabled":true,"reason":"review"}"#)?;
        check::<AdminAgentPolicySetRequest>(r#"{"maxScopes":[],"reason":"review"}"#)?;
        check::<AdminAgentOAuthClientUpsertRequest>(
            r#"{"clientId":"a","clientName":"A","redirectUris":[],"reason":"review"}"#,
        )?;
        check::<AdminAgentOAuthClientRevokeRequest>(r#"{"clientId":"a","reason":"review"}"#)?;
        check::<AdminAgentGrantRevokeRequest>(r#"{"reason":"review"}"#)
    }

    #[test]
    fn ready_status_enforces_exact_ok_literal() -> Result<(), serde_json::Error> {
        let ok: ReadyStatus = serde_json::from_str(r#"{"status":"ok"}"#)?;
        assert_eq!(ok.status, ReadyVerdict::Ok);
        assert_eq!(serde_json::to_string(&ok)?, r#"{"status":"ok"}"#);
        for verdict in [
            r#""degraded""#,
            r#""OK""#,
            r#"{"ok":null}"#,
            r#"["ok"]"#,
            "null",
            "true",
            "0",
        ] {
            assert!(
                serde_json::from_str::<ReadyVerdict>(verdict).is_err(),
                "{verdict}"
            );
            let wire = format!(r#"{{"status":{verdict}}}"#);
            assert!(
                serde_json::from_str::<ReadyStatus>(&wire).is_err(),
                "{wire}"
            );
        }
        assert!(serde_json::from_str::<ReadyStatus>(r#"{"status":"ok","status":"ok"}"#).is_err());
        Ok(())
    }

    #[test]
    fn generated_objects_reject_positional_arrays_at_every_level() {
        assert!(serde_json::from_str::<ReadyStatus>(r#"["ok"]"#).is_err());
        assert!(serde_json::from_str::<ApplyRetroRequest>("[]").is_err());
        assert!(serde_json::from_str::<AdminAgentFeatureSetRequest>(r#"[true,"review"]"#).is_err());
        let nested = serde_json::json!({"buckets":[["30d",12,4096]]});
        assert!(serde_json::from_value::<OfflineSizeEstimate>(nested).is_err());
        for wire in [
            r#"["subject","contains","news"]"#,
            r#"[["subject","contains","news"]]"#,
            r#"{"conditions":[["subject","contains","news"]]}"#,
        ] {
            assert!(
                serde_json::from_str::<RuleConditionProgram>(wire).is_err(),
                "{wire}"
            );
        }
    }

    #[test]
    fn rule_float_serialization_rejects_nonfinite_values() -> Result<(), serde_json::Error> {
        for number in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let value = RuleConditionValue::Float64(number);
            assert!(serde_json::to_string(&value).is_err());
            assert!(serde_json::to_value(&value).is_err());
            let leaf = RuleConditionLeaf {
                field: "spam_score".to_owned(),
                op: "lt".to_owned(),
                value: Some(value),
            };
            assert!(serde_json::to_vec(&leaf).is_err());
        }
        for number in [f64::MIN, -0.0, 0.75, f64::MAX] {
            let value = RuleConditionValue::Float64(number);
            assert_eq!(
                serde_json::to_string(&value)?,
                serde_json::to_string(&number)?
            );
        }
        Ok(())
    }

    #[test]
    fn problem_details_round_trips() -> Result<(), serde_json::Error> {
        let raw = r#"{"type":"https://setjoin.com/errors/not-found","title":"Not Found","status":404,"detail":"rule not found","code":"BZ121","instance":"/settings/rules/42"}"#;
        let parsed: ProblemDetails = serde_json::from_str(raw)?;
        assert_eq!(parsed.status, 404);
        assert_eq!(parsed.code.as_deref(), Some("BZ121"));
        assert_eq!(parsed.detail.as_deref(), Some("rule not found"));
        let reencoded = serde_json::to_string(&parsed)?;
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(raw)?,
            serde_json::from_str::<serde_json::Value>(&reencoded)?
        );
        Ok(())
    }

    #[test]
    fn all_family_nine_routes_are_contracted() {
        let routes: Vec<_> = crate::routes::rule_registrations().collect();
        assert!(routes.contains(&("POST", "/settings/rules/replay")));
        assert_eq!(routes.len(), 24);
        for (method, path) in routes {
            assert!(CONTRACTED_OPERATIONS.contains(&(method, format!("/api{path}").as_str())));
        }
    }

    #[test]
    fn rule_programs_round_trip_without_dropping_scalar_types_or_group_fields(
    ) -> Result<(), serde_json::Error> {
        use serde_json::{json, Value};
        let leaf = json!({"field":"has_attachments","op":"is_true"});
        let flat = json!([
            {"field":"subject","op":"contains","value":"news"},
            {"field":"has_attachments","op":"equals","value":false},
            {"field":"size_bytes","op":"gt_bytes","value":9223372036854775807_i64},
            {"field":"spam_score","op":"lt","value":0.75}
        ]);
        let nested = json!({"operator":"AND","conditions":[
            {"operator":"OR","conditions":[leaf.clone(),flat[0].clone()]},
            {"operator":"NOT","conditions":[flat[1].clone()]},
            {"conditions":[flat[2].clone(),flat[3].clone()]}
        ]});
        for original in [leaf, flat, nested] {
            let program: RuleConditionProgram = serde_json::from_value(original.clone())?;
            let encoded: Value = serde_json::to_value(program)?;
            assert_eq!(encoded, original);
        }

        for mixed in [
            json!({"field":"subject","op":"contains","value":"x","conditions":[]}),
            json!({"field":"has_attachments","op":"is_true","operator":"AND"}),
            json!({"operator":"AND","conditions":[],"value":"discarded"}),
            json!({"conditions":[{"field":"has_attachments","op":"is_true","conditions":[]}]}),
        ] {
            assert!(serde_json::from_value::<RuleConditionProgram>(mixed).is_err());
        }
        Ok(())
    }

    #[test]
    fn omitted_rule_patch_fields_and_retro_defaults_round_trip() -> Result<(), serde_json::Error> {
        let omitted: RuleUpdateInput = serde_json::from_str(r#"{"enabled":false}"#)?;
        assert_eq!(omitted.enabled, Some(false));
        assert_eq!(omitted.conditions, None);
        assert_eq!(omitted.actions, None);
        assert_eq!(serde_json::to_string(&omitted)?, r#"{"enabled":false}"#);
        assert!(serde_json::from_str::<RuleUpdateInput>(r#"{"conditions":null}"#).is_err());

        let empty_window: ApplyRetroRequest = serde_json::from_str(r#"{"window":""}"#)?;
        assert_eq!(empty_window.window, Some(RetroWindowInput::Empty));
        let omitted_window: ApplyRetroRequest = serde_json::from_str(r#"{}"#)?;
        assert_eq!(omitted_window.window, None);
        assert!(serde_json::from_str::<ApplyRetroRequest>(r#"{"window":null}"#).is_err());
        Ok(())
    }

    #[test]
    fn template_parameter_required_rejects_null() -> Result<(), serde_json::Error> {
        use serde_json::json;
        let mut wire = json!({"parameters":[{"key":"tag","label":"Tag","type":"text"}]});
        let patch: RuleTemplateUpdateInput = serde_json::from_value(wire.clone())?;
        assert_eq!(serde_json::to_value(patch)?, wire);
        for required in [false, true] {
            wire["parameters"][0]["required"] = json!(required);
            let patch: RuleTemplateUpdateInput = serde_json::from_value(wire.clone())?;
            assert_eq!(serde_json::to_value(patch)?, wire);
        }
        wire["parameters"][0]["required"] = json!(null);
        assert!(serde_json::from_value::<RuleTemplateUpdateInput>(wire).is_err());
        Ok(())
    }

    #[test]
    fn required_nullable_fields_preserve_null_and_reject_omission() -> Result<(), serde_json::Error>
    {
        let inbound_raw = r#"{"direction":"inbound","hopCount":0,"totalTransitMs":null,"slowestHopIndex":null,"hops":[]}"#;
        let parsed: MessageTrace = serde_json::from_str(inbound_raw)?;
        match &parsed {
            MessageTrace::InboundDeliveryTrace(t) => {
                assert_eq!(t.direction, InboundDirection::Inbound);
                assert_eq!(t.total_transit_ms, None);
                assert_eq!(t.slowest_hop_index, None);
            }
            other => panic!("expected InboundDeliveryTrace, got {other:?}"),
        }
        let reencoded = serde_json::to_string(&parsed)?;
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(inbound_raw)?,
            serde_json::from_str::<serde_json::Value>(&reencoded)?,
            "required nullable fields must serialize explicit null on round-trip"
        );

        // Omitting required nullable fields MUST fail deserialization (deserialize_required_nullable).
        let missing_required_nullable = r#"{"direction":"inbound","hopCount":0,"hops":[]}"#;
        assert!(
            serde_json::from_str::<InboundDeliveryTrace>(missing_required_nullable).is_err(),
            "omitting required nullable totalTransitMs/slowestHopIndex must fail"
        );
        Ok(())
    }

    #[test]
    fn role_member_requires_an_explicit_grant_source() -> Result<(), serde_json::Error> {
        let mut member = serde_json::json!({
            "userId": 1,
            "userEmail": "a@example.test",
            "displayName": "A",
            "grantedAt": "2026-01-01T00:00:00Z"
        });
        assert!(serde_json::from_value::<RoleMember>(member.clone()).is_err());
        for grantor in [None, Some(72_i64)] {
            member["grantedBy"] = serde_json::json!(grantor);
            let parsed: RoleMember = serde_json::from_value(member.clone())?;
            assert_eq!(parsed.granted_by, grantor);
            assert_eq!(serde_json::to_value(parsed)?, member);
        }
        Ok(())
    }

    #[test]
    fn offline_and_outbound_delivery_dtos_round_trip() -> Result<(), serde_json::Error> {
        let est_json = r#"{"buckets":[{"window":"30d","messageCount":12,"bodyBytes":4096},{"window":"all","messageCount":20,"bodyBytes":8192}]}"#;
        let est: OfflineSizeEstimate = serde_json::from_str(est_json)?;
        assert_eq!(est.buckets.len(), 2);
        assert_eq!(est.buckets[0].window, OfflineWindow::V30d);
        assert_eq!(est.buckets[1].window, OfflineWindow::All);

        let prefs_json = r#"{"defaultView":null,"offlineWindow":"90d","customFlag":true}"#;
        let prefs: ViewPreferences = serde_json::from_str(prefs_json)?;
        assert_eq!(prefs.default_view, Some(None));
        assert_eq!(prefs.offline_window, Some(Some("90d".to_owned())));
        assert_eq!(
            prefs.extra.get("customFlag"),
            Some(&serde_json::json!(true))
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(prefs_json)?,
            serde_json::from_str::<serde_json::Value>(&serde_json::to_string(&prefs)?)?
        );

        let trace_json = r#"{"direction":"outbound","auth":{},"raw":{"url":"/jmap/download/1/abc/msg.eml","sizeBytes":0},"overallStatus":"delivered","recipients":[{"email":"alice@example.test","status":"delivered","mxHost":"mx.example.test","deliveredAt":"2026-11-27T00:00:00Z","nextAttemptAt":null,"lastSmtpCode":250,"lastSmtpText":"OK","attempts":[{"n":1,"at":"2026-11-27T00:00:00Z","mxHost":"mx.example.test","smtpCode":250,"smtpText":"OK","outcome":"delivered","tls":true}]}]}"#;
        let trace: MessageTrace = serde_json::from_str(trace_json)?;
        match &trace {
            MessageTrace::OutboundDeliveryTrace(t) => {
                assert_eq!(t.direction, OutboundDirection::Outbound);
                assert_eq!(t.recipients.len(), 1);
            }
            other => panic!("expected OutboundDeliveryTrace, got {other:?}"),
        }
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(trace_json)?,
            serde_json::from_str::<serde_json::Value>(&serde_json::to_string(&trace)?)?
        );
        Ok(())
    }

    #[test]
    fn admin_auth_drive_and_sharing_dtos_round_trip() -> Result<(), serde_json::Error> {
        // Admin: EffectivePerms with explicit null consoles + AccessReviewItem required nulls
        let eff_json = r#"{"permissions":["roles.manage"],"sources":[{"roleGroupId":1,"roleName":"Super Admin","permissions":["roles.manage"]}],"consoles":null}"#;
        let eff: EffectivePerms = serde_json::from_str(eff_json)?;
        assert_eq!(eff.consoles, None);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(eff_json)?,
            serde_json::from_str::<serde_json::Value>(&serde_json::to_string(&eff)?)?
        );

        let item_json = r#"{"id":7,"userEmail":"admin@example.test","roleName":"Super Admin","scope":null,"grantedAt":null,"isSso":false,"isSelf":true,"decision":"undecided","appliedAt":null}"#;
        let item: AccessReviewItem = serde_json::from_str(item_json)?;
        assert_eq!(item.decision, AccessReviewDecision::Undecided);
        assert_eq!(item.scope, None);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(item_json)?,
            serde_json::from_str::<serde_json::Value>(&serde_json::to_string(&item)?)?
        );

        // Auth: AuthMeResponse with aliases and account_type
        let me_json = r#"{"user_id":1,"email":"alice@example.test","display_name":"Alice","is_admin":true,"has_mailbox":true,"totp_enabled":false,"totp_enabled_at":null,"delegates":[],"aliases":[{"email":"sales@example.test"}],"account_type":"member"}"#;
        let me: AuthMeResponse = serde_json::from_str(me_json)?;
        assert_eq!(me.account_type, AuthAccountType::Member);
        assert_eq!(me.aliases.len(), 1);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(me_json)?,
            serde_json::from_str::<serde_json::Value>(&serde_json::to_string(&me)?)?
        );

        // Drive: DriveAclGrantScope::SelfValue serializes as `"self"`
        let grant_input = DriveGrantInput {
            subject_kind: DriveAclSubjectKind::User,
            subject_id: "42".to_owned(),
            preset: DrivePreset::Viewer,
            scope: DriveAclGrantScope::SelfValue,
            starts_at: None,
            expires_at: None,
            max_uses: None,
            reason: None,
        };
        assert_eq!(
            serde_json::to_value(&grant_input)?,
            serde_json::json!({"subjectKind":"user","subjectId":"42","preset":"viewer","scope":"self"})
        );

        // Sharing: SharingOverview
        let sharing_json = r#"{"delegates":[],"calendarGrants":[],"myDefaults":[],"inheritedDefaults":[],"defaultsEnabled":true}"#;
        let sharing: SharingOverview = serde_json::from_str(sharing_json)?;
        assert!(sharing.defaults_enabled);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(sharing_json)?,
            serde_json::from_str::<serde_json::Value>(&serde_json::to_string(&sharing)?)?
        );
        Ok(())
    }

    #[test]
    fn route_catalog_registrations_are_covered() {
        for (method, external, pattern) in [
            (
                "GET",
                "/api/chat/channels/{id}/changes",
                "/chat/channels/{id}/changes",
            ),
            ("POST", "/auth/oidc/op/complete", "/auth/oidc/op/complete"),
        ] {
            assert!(CONTRACTED_OPERATIONS.contains(&(method, external)));
            assert!(crate::routes::edge_routes().any(|route| {
                route.method == method
                    && route.path == pattern
                    && route.mount.api_primary() == external.starts_with("/api/")
            }));
        }
    }
}
