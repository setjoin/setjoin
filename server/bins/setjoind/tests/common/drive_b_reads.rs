//! Public shapes of the fixture's file metadata, history and audit exports.
use super::*;
use std::cmp::Reverse;

// The action catalog is a public ordered vocabulary, independent of which rows exist.
const ACTIONS: &str = "space.create classification.change policy.change quota.change
member.grant member.revoke share.requested share.approved share.denied
node.create node.rename node.move node.trash node.restore node.destroy
version.create view preview export.request export.approve export.deny export.download export.print
branch.create branch.rename branch.review branch.merge branch.discard
label.set label.remove lock.acquire lock.release lock.break folderadmin.grant folderadmin.revoke
trash.adminRestore alarm.fire acl.grant acl.revoke acl.expire acl.inheritance.break
acl.inheritance.resume acl.emergency.grant acl.emergency.revoke acl.request acl.approve acl.deny acl.lease.consume
office.launch office.revoke office.lock office.unlock office.save office.save.reject office.cohort.finish
office.provider.policy office.local_open office.provider.remove
meet.recording.stopped meet.annotation.committed meet.presentation.pinned version.delete_protection.set";
impl VersionRequest<'_> {
    pub(super) fn read(&self, e: &Effects<'_>, data: &Value) -> Result<Value, BoxError> {
        let state = &e.wanted;
        let version = self.seed.version;
        let owner = self.owner();
        let space = self.seed.space;
        let node = self.seed.node;
        let file = &state["nodes"][0];
        let v = &state["versions"][0];
        let audit = rows(state, "audit")?;
        Ok(match self.route {
            "activity" => {
                let actor = &state["mailboxes"][0]["display_name"];
                let items = audit
                    .iter()
                    .rev()
                    .map(|a| json!({"id":a["id"],"action":a["action"],"actorId":owner,"actorName":actor,"targetType":a["target_type"],"targetId":a["target_id"],"at":a["occurred_at"],"notes":a["notes"]}))
                    .collect::<Vec<_>>();
                json!({"items":items})
            }
            "search" if self.case == "foreign" => json!({"items":[]}),
            "search" => {
                json!({"items":[{"id":node,"spaceId":space,"parentId":null,"kind":"file","name":"proposal.docx","sizeBytes":10,"contentType":"application/octet-stream","createdAt":file["created_at"]}]})
            }
            "list_versions" => {
                let draft = &state["versions"][1];
                let branch = &state["branches"][0];
                json!([
                    {"id":draft["id"],"parentVersionId":version,"conflictOf":null,"sha256":"b".repeat(64),
                     "size":0,"contentType":null,"author":owner,"authorName":"Drive author","deviceLabel":"laptop",
                     "note":null,"previewStatus":"none","createdAt":utc(&draft["created_at"])?,
                     "deleteProtected":false,"deleteProtectedBy":null,"deleteProtectedAt":null,
                     "legalHoldActive":false,"wormActive":false,"effectiveDeleteProtected":false,"canSetDeleteProtection":true,
                     "branchId":branch["id"],"labels":[]},
                    {"id":version,"parentVersionId":null,"conflictOf":null,"sha256":"a".repeat(64),
                     "size":10,"contentType":"application/octet-stream","author":owner,"authorName":"Drive author",
                     "deviceLabel":"test","note":"v1","previewStatus":"none","createdAt":utc(&v["created_at"])?,
                     "deleteProtected":false,"deleteProtectedBy":null,"deleteProtectedAt":null,
                     "legalHoldActive":false,"wormActive":false,"effectiveDeleteProtected":false,"canSetDeleteProtection":true,
                     "branchId":null,"labels":["Approved","Reviewed"]}
                ])
            }
            "list_branches" => {
                let branch = &state["branches"][0];
                json!([{"id":branch["id"],"name":"Fixture branch","status":"open","autoCreated":false,"headVersionId":version,"forkedFromVersionId":version,"createdBy":owner,"createdAt":utc(&branch["created_at"])?,"resolvedBy":null,"resolvedAt":null,"ffEligible":true}])
            }
            "list_alarms" => {
                let alarm = &state["alarms"][0];
                // V117 seeds the organization-wide denied-export alarm before any users exist.
                let system = one(state, "system_alarms", |_| true)?;
                json!([{"id":system["id"],"spaceId":null,"actionPattern":"export.deny","threshold":5,"windowMinutes":10,"enabled":true,"createdBy":null,"createdAt":utc(&system["created_at"])?},
                       {"id":alarm["id"],"spaceId":space,"actionPattern":"branch.*","threshold":5,"windowMinutes":10,"enabled":true,"createdBy":owner,"createdAt":utc(&alarm["created_at"])?}])
            }
            "verify_audit" => json!({"checked":audit.len(),"broken":[]}),
            "audit_actions" => json!(ACTIONS.split_ascii_whitespace().collect::<Vec<_>>()),
            "audit" => {
                let items = audit
                    .iter()
                    .rev()
                    .map(|a| json!({"id":a["id"],"occurredAt":a["occurred_at"],"userId":owner,"userEmail":self.email,"ip":"","action":a["action"],"targetType":a["target_type"],"targetId":a["target_id"],"notes":a["notes"].as_str().unwrap_or("")}))
                    .collect::<Vec<_>>();
                json!({"items":items,"hasMore":false})
            }
            "trash" => {
                json!({"items":[{"id":node,"name":"proposal.docx","kind":"file","purgedAt":file["purged_at"],"purgedBy":self.email,"deletedAt":file["deleted_at"],"sizeBytes":10}]})
            }
            "office_choices" => {
                json!({"fileFamily":"word","platform":if self.case=="electron"{"electron"}else{"web"},"localOpenAllowed":false,"choices":[{"providerId":"office1","mode":"edit_online","fileFamily":"word","available":true,"buildId":"test-1"}]})
            }
            "history" => self.history(e, data)?,
            other => return Err(format!("no version expectation for {other}").into()),
        })
    }
    fn history(&self, e: &Effects<'_>, data: &Value) -> Result<Value, BoxError> {
        let state = &e.wanted;
        let node = self.seed.node;
        let version = self.seed.version;
        let v = &state["versions"][0];
        let mut events = vec![
            json!({"occurredAt":v["created_at"],"sourceRank":10,"sourceId":version,"source":"version","kind":"version.accepted","details":{"versionId":version,"parentVersionId":null,"conflictOf":null,"branchId":null,"authorUserId":self.owner(),"authorName":"Drive author","deviceLabel":"test","note":"v1","sha256":"a".repeat(64),"size":10,"previewStatus":"none"}}),
        ];
        for a in rows(state, "audit")? {
            if (a["target_type"] == "node" && a["target_id"] == node)
                || (a["target_type"] == "version" && a["target_id"] == version)
            {
                events.push(json!({"occurredAt":a["occurred_at"],"sourceRank":30,"sourceId":a["id"],"source":"audit","kind":a["action"],"details":{"eventId":a["id"],"actorUserId":self.owner(),"actorName":"Drive author","targetType":a["target_type"],"targetId":a["target_id"],"before":a["before_state"],"after":a["after_state"],"notes":a["notes"]}}));
            }
        }
        for c in rows(state, "changes")?
            .iter()
            .filter(|r| r["node_id"] == node)
        {
            events.push(json!({"occurredAt":c["at"],"sourceRank":40,"sourceId":c["seq"],"source":"change","kind":c["op"],"details":{"seq":c["seq"],"nodeId":node,"operation":c["op"]}}));
        }
        events.sort_by_cached_key(|row| {
            (
                Reverse(
                    row["occurredAt"]
                        .as_str()
                        .unwrap()
                        .parse::<jiff::Timestamp>()
                        .unwrap(),
                ),
                row["sourceRank"].as_i64().unwrap(),
                Reverse(row["sourceId"].as_i64().unwrap()),
            )
        });
        let paged = self.case == "page";
        let cursor = if paged {
            let item = &events[self.attempt];
            let text = data["nextCursor"]
                .as_str()
                .ok_or("history cursor missing")?;
            let (raw, signature) = text
                .split_once('.')
                .ok_or("history cursor lacks signature")?;
            assert_eq!(B64.decode(signature)?.len(), 32);
            let wanted = json!({"occurredAt":item["occurredAt"],"sourceId":item["sourceId"],"sourceRank":item["sourceRank"]});
            check::same(
                "history cursor",
                &wanted,
                &serde_json::from_slice(&B64.decode(raw)?)?,
            )?;
            events = vec![item.clone()];
            json!(text)
        } else {
            Value::Null
        };
        Ok(
            json!({"items":events,"nextCursor":cursor,"hasMore":paged,"generatedAt":e.window.time(data,"generatedAt")?,"coverage":{"mode":"direct","freshnessSeconds":0,"coveredSources":["version","branch","audit","change","office"],"omissions":["provider callbacks before Office receipts are enabled"]}}),
        )
    }
    pub(super) fn csv(&self, e: &Effects<'_>, reply: &Reply) -> Result<(), BoxError> {
        let headers = &reply.headers;
        assert_eq!(reply.status, 200);
        assert!(!reply.failed);
        check::header(headers, "content-type", Some("text/csv; charset=utf-8"))?;
        check::header(headers, "content-length", None)?;
        check::header(headers, "transfer-encoding", Some("chunked"))?;
        let filename = headers
            .get("content-disposition")
            .ok_or("missing CSV filename")?
            .to_str()?;
        assert!([e.window.start, e.window.end].iter().any(|time| filename
            == format!(
                "attachment; filename=drive-audit-{}-{}.csv",
                self.seed.space,
                time.strftime("%Y%m%d")
            )));
        check::api_headers(
            headers,
            REQUEST_ID,
            &[
                ("transfer-encoding", "chunked"),
                ("content-disposition", filename),
            ],
        )?;
        let mut expected =
            String::from("ID,Timestamp,User,IP,Action,Target Type,Target ID,Notes\n");
        if self.case != "csv_foreign" {
            let events = rows(&e.wanted, "audit")?;
            if self.case == "csv_pages" {
                assert!(events.len() > 1000);
            }
            for a in events.iter().rev() {
                let cells = [
                    a["id"].to_string(),
                    a["occurred_at"].as_str().unwrap().to_owned(),
                    csv_cell(self.email),
                    String::new(),
                    csv_cell(a["action"].as_str().unwrap()),
                    csv_cell(a["target_type"].as_str().unwrap()),
                    a["target_id"]
                        .as_i64()
                        .map(|n| n.to_string())
                        .unwrap_or_default(),
                    csv_cell(a["notes"].as_str().unwrap_or("")),
                ];
                expected.push_str(&cells.join(","));
                expected.push('\n');
            }
        }
        assert!(expected.as_bytes() == reply.raw, "Drive audit CSV differed");
        Ok(())
    }
}
fn csv_cell(value: &str) -> String {
    let text = if value.starts_with(['=', '+', '-', '@', '\t', '\r', '\'']) {
        format!("'{value}")
    } else {
        value.to_owned()
    };
    if text.contains([',', '"', '\n', '\r']) || text.starts_with(char::is_whitespace) {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text
    }
}
#[test]
fn csv_escapes_formulas_before_quoting() {
    assert_eq!(csv_cell("=SUM(A1,A2)"), "\"'=SUM(A1,A2)\"");
    assert_eq!(csv_cell("'value"), "''value");
    assert_eq!(csv_cell("a,b\"c"), "\"a,b\"\"c\"");
}
