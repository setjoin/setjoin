use super::*;
pub(super) fn rejection(
    action: &str,
    label: &str,
    tls: bool,
    again: bool,
) -> Option<(u16, &'static str)> {
    let bad = |detail| Some((400, detail));
    let db = (500, "database error");
    let absent = (404, "certificate not found");
    let policy="migration private-network policy is administrator-owned; per-job privateHosts/privateCIDRs are not accepted";
    let plain = "plaintext IMAP (tls_mode none) is not allowed; use tls or starttls";
    if label == "revoked-no-mailbox" {
        return Some((401, "Unauthorized"));
    }
    if again {
        return match action {
            "app-revoke" | "hook-delete" => Some((404, "not found")),
            "cert-delete" | "recipient-delete" => Some(absent),
            "migration-pause" | "migration-cancel" => Some((404, "no active migration job")),
            "migration-resume" => Some((404, "no paused migration job")),
            _ => None,
        };
    }
    Some(match (action, label) {
        (
            "app-create",
            "invalid-input" | "cross-tenant" | "array" | "duplicate" | "trailing" | "folded",
        ) => return bad("name is required"),
        ("app-create", "cap") => (409, "maximum 10 app passwords reached"),
        ("app-revoke" | "hook-delete", "invalid-input" | "overflow") => return bad("invalid id"),
        ("app-revoke" | "hook-delete", "cross-tenant") => (404, "not found"),
        (
            "hook-create",
            "invalid-input" | "folded-body" | "null-body" | "null-events" | "cross-tenant"
            | "null-item" | "array",
        ) => return bad("url and eventTypes required"),
        ("hook-create", "bad-scope") => return bad("self-service webhooks require self scope"),
        ("hook-create", "unknown-event") => return bad("unknown event type"),
        ("hook-create", "duplicate-event") => return bad("duplicate event type"),
        ("hook-create", "unsafe-url") => {
            return bad("webhook URL must be http(s) and point to a public host")
        }
        ("hook-create", "cap") => (
            409,
            "webhook subscription limit reached (20); remove one before creating another",
        ),
        ("hook-create", "count-error") => (503, "unable to verify webhook subscription budget"),
        ("hook-create", "db-error") => (500, "create failed"),
        ("org" | "tips", "db-error") => db,
        ("cert-upload", "bad-query") | ("tips", "invalid-input") => {
            return bad("invalid URL encoding")
        }
        ("dlp", "db-error") => (503, "DLP policy check unavailable"),
        ("org", "cross-tenant") => (403, "cannot view org chart for users in other domains"),
        ("org", "no-permission" | "live-deny") => (403, "users.read permission required"),
        ("org", "invalid-input" | "prefix-id" | "newline-id") => return bad("invalid userId"),
        ("dlp", "invalid-input" | "cross-tenant" | "array")
        | ("receipt", "invalid-body" | "null-body" | "array") => return bad("invalid body"),
        ("receipt", "invalid-input" | "overflow") => return bad("invalid messageId"),
        ("receipt", "cross-tenant") => db,
        ("cert-default", "invalid-input" | "overflow") => return bad("bad id"),
        ("cert-delete" | "recipient-delete", "invalid-input" | "overflow") => {
            return bad("invalid cert id")
        }
        ("cert-delete" | "recipient-delete" | "cert-default", "cross-tenant" | "missing") => absent,
        ("cert-delete", "db-error") => (500, "failed to delete cert"),
        ("cert-delete", "promote-error") => (500, "failed to promote survivor cert"),
        ("cert-default", "db-error") => (500, "lookup failed"),
        ("cert-default", "update-error") => (500, "update failed"),
        ("recipient-delete", "db-error") => (500, "failed to delete certificate"),
        ("cert-upload" | "recipient-upload", "db-error") => (500, "failed to store certificate"),
        ("cert-upload" | "recipient-upload", "invalid-input" | "oversize" | "invalid-utf8") => {
            return bad("failed to parse form")
        }
        ("cert-upload" | "recipient-upload", "missing-cert") => return bad("missing cert file"),
        ("cert-upload", "missing-key") => return bad("missing key file"),
        ("cert-upload", "invalid-cert") => {
            return bad("Invalid certificate format. Ensure the certificate is PEM-encoded.")
        }
        ("cert-upload", "invalid-key") => {
            return bad(
                "Invalid private key format. Ensure the key is PEM-encoded and not encrypted.",
            )
        }
        ("cert-upload", "mismatched-key") => {
            return bad("Certificate and private key do not match.")
        }
        ("recipient-upload", "no-email") => {
            return bad("Certificate has no email address in subject-alternative-name.")
        }
        ("recipient-upload", "invalid-cert") => {
            return bad("Invalid certificate format. Ensure it is PEM-encoded.")
        }
        ("recipient-upload", "expired") => return bad("Certificate is expired."),
        ("recipient-upload", "sign-only" | "ec") => {
            return bad("Certificate is not encryption-capable (signing-only or EC key).")
        }
        ("migration-delete", "db-error") => (500, "delete failed"),
        ("migration-pause", "stale") => (500, "failed to pause job"),
        ("migration-cancel", "stale") => (500, "failed to cancel job"),
        ("migration-pause" | "migration-cancel", "empty" | "cross-tenant" | "no-mailbox") => {
            (404, "no active migration job")
        }
        ("migration-resume", "empty" | "cross-tenant") => (404, "no paused migration job"),
        ("migration-upload", "cross-tenant" | "missing") => (404, "migration job not found"),
        ("migration-upload", "invalid-input" | "overflow") => return bad("invalid job_id"),
        ("migration-upload", "no-file") => return bad("no ICS or VCF file provided"),
        ("migration-upload", "bad-form" | "oversize") => {
            return bad("failed to parse multipart form")
        }
        ("migration-upload", "store-error" | "store-vcf-error") => (500, "failed to store upload"),
        ("migration-start", "cross-tenant") => (
            403,
            "bulk/impersonation migration is an admin operation; use the admin migration API",
        ),
        ("migration-start", "m365") => (
            403,
            "M365 migration is an admin operation; use the admin migration API",
        ),
        ("migration-start", "ews-no-config" | "ews-null-config") => {
            return bad("config is required for EWS migration")
        }
        ("migration-start", "ews-bad-config") => return bad("invalid EWS config JSON"),
        ("migration-start", "ews-impersonation") => {
            return bad("impersonation is admin-only; remove impersonateAs from migration config")
        }
        ("migration-start", "ews-missing-creds") => {
            return bad("self-service EWS migration requires your own username and password")
        }
        ("migration-start", "unknown-source") => {
            return bad("unsupported sourceType; must be ews or a combination of imap, ics, vcf")
        }
        ("migration-start", "no-host") => {
            return bad("imapConfig.host is required for IMAP migration")
        }
        ("migration-start", "no-mailbox") => return bad("no mailbox found for user"),
        ("migration-start", "db-error" | "invalid-strategy") => (500, "failed to create job"),
        ("migration-start", "cap") => (
            409,
            "an active migration job already exists; cancel it or wait for it to finish",
        ),
        ("migration-start" | "migration-test-imap", "private-policy" | "private-cidr") => {
            return bad(policy)
        }
        (
            "migration-start" | "migration-test-imap",
            "folded-imap" | "folded-body" | "null-body" | "invalid-input" | "array",
        )
        | ("migration-test-imap", "cross-tenant") => return bad("invalid JSON body"),
        ("migration-start", "imap") => return bad(plain),
        ("migration-test-imap", _) if !tls => return bad(plain),
        (
            "app-create" | "app-revoke" | "hook-list" | "hook-delete" | "cert-list"
            | "recipient-list" | "migration-status" | "migration-pause" | "migration-cancel"
            | "migration-resume" | "migration-upload",
            "db-error",
        ) => db,
        _ => return None,
    })
}

fn person(account: &fixture::Account, name: &str, email: &str) -> Value {
    json!({"id":account.user.to_string(),"email":email,"displayName":name,"avatar":null,"jobTitle":null,"lastName":null,"firstName":null,"department":null})
}

pub(super) fn organization(
    a: &fixture::Account,
    b: &fixture::Account,
    label: &str,
    emails: &[String; 2],
) -> Value {
    let mut user = person(a, "idlogin4-a", &emails[0]);
    let mut peer = person(b, "idlogin4-b", &emails[1]);
    let mut managers = vec![];
    let mut reports = vec![];
    match label {
        "managers" => managers.push(peer),
        "reports" => {
            peer["managerId"] = json!(a.user.to_string());
            peer["hasReports"] = json!(false);
            peer["depth"] = json!(0);
            reports.push(peer)
        }
        "unicode-profile" => {
            user["displayName"] = json!("Lead <&> 中文\u{2028}line");
            user["jobTitle"] = json!("Engineer");
            user["firstName"] = json!("Ada");
            user["lastName"] = json!("L");
        }
        _ => {}
    }
    json!({"managers":managers,"reports":reports,"user":user})
}

pub(super) fn tips(label: &str, emails: &[String; 2]) -> Value {
    let external = |recipient: &str| json!({"type":"external_recipient","domain":"example.net","recipient":recipient});
    let mut warnings = vec![];
    match label {
 "large-audience"=>{warnings.push(json!({"count":26,"message":"Your message will be sent to 26 recipients","type":"large_audience"}));
 warnings.extend((0..26).map(|i|external(&format!("rcpt{i:02}@EXAMPLE.NET"))));}
 "ooo"|"ooo-indefinite"=>warnings.push(json!({"recipient":emails[0],"type":"ooo","until":(label=="ooo").then_some("2099-12-31")})),
 "cross-tenant"|"wrong-delegate"=>warnings.push(json!({"type":"no_send_as","from":emails[1],"message":format!("You don't have permission to send as {}",emails[1])})),
 "success"=>warnings.push(external("outside@EXAMPLE.NET")),
 _=>{}
 }
    json!({"warnings":warnings})
}

pub(super) fn list(action: &str, label: &str, id: i64, rows: &Value) -> Result<Value, BoxError> {
    let time = "2026-10-01T10:00:00Z";
    Ok(match action {
        "app-list" if label == "timestamps" => {
            json!([{"id":id,"name":"app-a","createdAt":"2026-10-01T10:00:00.1234Z","lastUsedAt":"2026-10-01T10:15:00.45Z","expiresAt":"2026-10-01T12:00:00Z"}])
        }
        "app-list" => json!([{"id":id,"name":"app-a","createdAt":time}]),
        "hook-list" => {
            json!([{"id":id,"url":"https://example.net/hook-a","eventTypes":["mail.received"],"scope":"self","isActive":true,"createdAt":time,"updatedAt":time}])
        }
        "migration-status" if matches!(label, "empty" | "completed-only") => {
            json!({"status":"none"})
        }
        "migration-status" => {
            let stamp = (label != "null-dates").then_some(time);
            json!({"id":id,"completed_at":stamp,"started_at":stamp,"created_at":time,"conflict_strategy":"skip","source_type":"imap","status":"failed","progress":{"z":2,"a_long":1},"error_log":[{"code":7,"message":"finished <&>"}]})
        }
        "cert-list" | "recipient-list" if label == "empty" => json!({"certs":null}),
        "cert-list" | "recipient-list" => {
            let mut item = json!({"id":id});
            let personal = action == "cert-list";
            if personal {
                item["isDefault"] = json!(true);
                item["label"] = if label == "long-label" {
                    json!("<&>".repeat(800))
                } else {
                    json!("cert-a")
                };
            } else {
                item["email"] = json!("person@example.net");
                item["source"] = json!("harvested");
                item["fingerprint"] = rows["recipient_smime_certs"][0]["fingerprint"].clone();
                item["isEncryptCapable"] =
                    json!(!matches!(label, "sign-only" | "invalid-cert" | "ec"));
                if label != "empty-label" {
                    item["label"] = json!("recipient-a");
                }
            }
            if (personal && label != "invalid-cert") || (!personal && label != "no-dates") {
                item[if personal { "issuedAt" } else { "notBefore" }] =
                    json!("2026-10-01T00:00:00Z");
                item[if personal { "expiresAt" } else { "notAfter" }] =
                    json!("2095-10-01T00:00:00Z");
            }
            json!({"certs":[item]})
        }
        _ => return Err(format!("unhandled list {action}").into()),
    })
}
