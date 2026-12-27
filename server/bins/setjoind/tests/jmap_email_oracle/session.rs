//! Session discovery for the primary mailbox and the fixture's one optional
//! delegate. Build the standard capability set separately from grant-derived
//! account capabilities, feature flags and the requested native platform.
use super::*;

const MAIL: &str = "urn:ietf:params:jmap:mail";
const CALENDAR: &str = "urn:ietf:params:jmap:calendars";
const CONTACTS: &str = "urn:ietf:params:jmap:contacts";
const TASKS: &str = "urn:ietf:params:jmap:tasks";
const SUBMISSION: &str = "urn:ietf:params:jmap:submission";
const BLOB: &str = "urn:ietf:params:jmap:blob";
const VENDOR: &str = "urn:setjoin:params:jmap:mail";

impl Step<'_> {
    pub(super) fn discovery(&self, reply: &Reply<'_>, e: &mut Effects) -> Result<()> {
        let f = &self.fx.a;
        let account = f.mailbox.to_string();
        // Discovery names the signed-in actor. Its fixture address is
        // intentionally distinct from the generated delivery address.
        let address = "x@test";
        let mut primary = json!({});
        let mut capabilities = json!({});
        for cap in [MAIL, CALENDAR, CONTACTS, TASKS] {
            primary[cap] = json!(account);
            capabilities[cap] = json!({});
        }
        capabilities[TASKS] = json!({"sharedLists":true});
        capabilities[SUBMISSION] = json!({"maxDelayedSend":365*24*60*60,"submissionExtensions":{}});
        capabilities[VENDOR] = json!({});
        capabilities[BLOB] = json!({});
        let mut accounts = json!({account:{"name":address,"isPersonal":true,"isReadOnly":false,"accountCapabilities":capabilities}});
        if matches!(self.spec.seed, Seed::DelegatedRead | Seed::DelegatedSendAs) {
            let other = self.fx.f.as_ref().unwrap().mailbox;
            let send_as = self.spec.seed == Seed::DelegatedSendAs;
            let (grant, aliases) = if send_as {
                ("send_as", vec!["alias@gofree-jmap2-delegate.test"])
            } else {
                ("read", vec![])
            };
            let mut caps =
                json!({MAIL:{},VENDOR:{"delegateGrants":[grant],"sendAsAliases":aliases}});
            if send_as {
                caps[SUBMISSION] = capabilities[SUBMISSION].clone();
                caps[VENDOR]["inlineDelegatedSubmission"] = json!(true);
            }
            accounts[other.to_string()] = json!({"name":"delegate@gofree-jmap2-delegate.test","isPersonal":false,
                "isReadOnly":true,"accountCapabilities":caps});
        }
        let admin = if self.spec.seed == Seed::SessionAdmin {
            one(
                &e.before,
                "admin_role_assignments",
                &json!({"user_id":f.user,"role_group_id":4}),
            )?;
            json!({"consoles":["mail","logs"],"permissions":["audit.read","reports.read"]})
        } else {
            json!({"consoles":null,"permissions":[]})
        };
        capabilities["urn:ietf:params:jmap:core"] = json!({"maxSizeUpload":50*1024*1024,"maxConcurrentUpload":4,
            "maxSizeRequest":10_000_000,"maxConcurrentRequests":4,"maxCallsInRequest":32,
            "maxSizeMethodArguments":2_000_000,
            "maxObjectsInGet":256,"maxObjectsInSet":128,"collationAlgorithms":["i;unicode-casemap"]});
        capabilities[BLOB] = json!({"maxSizeBlobSet":50*1024*1024,"supportedTypeNames":["application/octet-stream"]});
        capabilities[VENDOR] = json!({"appsStrictEntitlements":true,"snoozeUntilOnEmailSet":true,"sendAtOnEmailSubmissionSet":true,
            "emailSubmissionGetAndQuery":true,"effectiveAccess":true,"newsletterBundles":true,"admin":admin});
        if self.spec.seed == Seed::DelegatedSendAs {
            capabilities[VENDOR]["inlineDelegatedSubmission"] = json!(true);
        }
        capabilities["urn:setjoin:params:jmap:reminders"] = json!({});
        let mut doc = json!({"capabilities":capabilities,"accounts":accounts,"primaryAccounts":primary,"username":address,
            "state":self.session,"apiUrl":"https://mail.test/jmap",
            "uploadUrl":"https://mail.test/jmap/upload/{accountId}",
            "downloadUrl":"https://mail.test/jmap/download/{accountId}/{blobId}/{name}?type={type}",
            "eventSourceUrl":"https://mail.test/jmap/eventsource?types={types}&closeafter={closeafter}&ping={ping}",
            "purgeConfig":{"deletedPurgeDays":30,"spamPurgeDays":30},
            "branding":{"name":"SetJoin","logoUrl":""},"effectiveCapabilities":self.effective(e)?});
        if self.spec.seed == Seed::SessionConfigured {
            doc["branding"] =
                json!({"name":"Go <Team>","logoUrl":"https://example.test/logo?a=1&b=2"});
            doc["helpEmail"] = json!("help@example.test");
            doc["dengbao"] = json!({"sodMode":true,"sodClass":""});
            doc["purgeConfig"] = json!({"deletedPurgeDays":7,"spamPurgeDays":11});
        }
        // #922. Zero disables the deleted-items job. A missing or invalid value
        // conveys no promised interval and must not erase the independent spam setting.
        if let Seed::SessionPurge { .. } = self.spec.seed {
            doc["purgeConfig"] = match self.spec.case {
                "purge-zero" | "purge-text-zero" | "purge-mailbox-off" => {
                    json!({"deletedPurgeDays":0, "spamPurgeDays":11})
                }
                "purge-text-days" => json!({"deletedPurgeDays":14, "spamPurgeDays":11}),
                "purge-mailbox-days" => json!({"deletedPurgeDays":7, "spamPurgeDays":11}),
                "purge-missing" | "purge-invalid" | "purge-negative" => json!({"spamPurgeDays":11}),
                "purge-spam-invalid" => json!({"deletedPurgeDays":14, "spamPurgeDays":30}),
                _ => return Err("missing deleted-items discovery expectation".into()),
            };
        }
        reply.framed(200, "application/json", &[("x-setjoin-sync-wakeup", "1")])?;
        check::same("discovery", &doc, &serde_json::from_slice(reply.bytes)?)?;
        Ok(())
    }

    fn effective(&self, e: &mut Effects) -> Result<Value> {
        let f = &self.fx.a;
        let flags = rows(&e.before, "feature_toggles")?;
        let flag = |key: &str, default: bool| {
            flags
                .iter()
                .find(|r| r["key"] == key)
                .and_then(|r| r["enabled"].as_bool())
                .unwrap_or(default)
        };
        let grants = rows(&e.before, "user_app_entitlements")?;
        let mut apps = json!({});
        for (name, switch) in [
            ("mail", ""),
            ("calendar", "feature.caldav"),
            ("contacts", "feature.carddav"),
            ("tasks", "feature.tasks"),
            ("drive", "feature.drive"),
            ("chat", "feature.chat"),
            ("meet", "feature.meet"),
        ] {
            let grant = grants
                .iter()
                .find(|r| r["user_id"] == f.user && r["app"] == name)
                .and_then(|r| r["enabled"].as_bool());
            apps[name] = json!(flag(switch, true) && grant.unwrap_or(true));
        }
        // Notes is fail-closed: both the toggle and explicit entitlement row
        // must be present and enabled.
        apps["notes"] = json!(
            flag("feature.notes", false)
                && grants
                    .iter()
                    .find(|r| r["user_id"] == f.user && r["app"] == "notes")
                    .and_then(|r| r["enabled"].as_bool())
                    .unwrap_or(false)
        );
        // None of these accounts has personal requests or pending assignments.
        // Administrator permissions alone do not grant access to the inbox.
        apps["approvals"] = json!(false);
        let guests = flag("feature.guest_accounts", false);
        let mut result = json!({"apps":apps,"features":{"guest_accounts":guests,"guest_invite":guests&&flag("approval.guest_invite",false),
            "device_lockdown":false,"external_labels":flag("feature.external_sender_warn",true),"agent_access":flag("feature.agent_access",false)}});
        if self.spec.seed == Seed::SessionNative {
            let key = json!({"id":self.fx.extra["native-device"],"user_id":f.user});
            let device = e.original("user_devices", key.clone())?;
            let seen = e.stamp(&e.committed("user_devices", key.clone())?["last_seen_at"])?;
            e.patch("user_devices", key, json!({"last_seen_at":seen}))?;
            let policy = e.original("offline_policies", json!({"scope_type":"global"}))?;
            let source = json!({"policyId":policy["id"].to_string(),"scope":"global"});
            result["offline"] = json!({"allowed":false,"approvalState":"pending","maxOfflineDays":policy["max_offline_days"],
                "wipeOnLogout":policy["wipe_on_logout"],"requireApproval":policy["require_approval"],
                "biometricUnlock":false,"windowsSsoUnlock":false,
                "syncQoS":{"schemaVersion":1,"backgroundAllowed":false,
                    "requested":{"optIn":false,"backgroundSyncEnabled":device["background_sync_enabled"],
                        "automaticNetwork":device["automatic_network_pref"],"attachmentPrefetch":device["attachment_prefetch_pref"]},
                    "effective":{"automaticNetwork":"never","attachmentPrefetch":"never"},
                    "sources":{"automaticNetwork":source,"attachmentPrefetch":source}}});
        }
        Ok(result)
    }
}
