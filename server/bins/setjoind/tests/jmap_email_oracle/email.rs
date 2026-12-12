use super::*;

impl Step<'_> {
    pub(super) fn email_read(&self, e: &mut Effects) -> Result<Answer<'static>> {
        let a = &self.fx.a;
        let account = a.mailbox.to_string();
        let state = self.email_state(e)?.to_string();
        let first = a.two_labels.to_string();
        let last = a.inbox_only.to_string();
        let case = self.spec.case;
        if self.spec.route == "POST /jmap Email/get" && case != "email-get-cross-tenant" {
            self.audit(e, "email_get")?;
        }
        let query = |position: i64, total: i64, ids: Value| {
            (
                "Email/query",
                json!({
                    "accountId":account,"state":state,"canCalculateChanges":false,"position":position,"total":total,"ids":ids
                }),
            )
        };
        let get = |list: Value, absent: Value| {
            (
                "Email/get",
                json!({"accountId":account,"state":state,"list":list,"notFound":absent}),
            )
        };
        Ok(match case {
            "email-changes" => {
                let update = e.original("jmap_changes_journal", json!({"mailbox_id":a.mailbox,"datatype":"email","op":"updated","entity_id":a.two_labels}))?;
                if update["state_seq"] != 1 || state != "1" {
                    return Err("expected one fixture change".into());
                }
                (
                    "Email/changes",
                    json!({"accountId":account,"oldState":"0","newState":state,
                    "hasMoreChanges":false,"created":[],"updated":[a.two_labels],"destroyed":[]}),
                )
            }
            "email-changes-state-ahead" => problem(
                "cannotCalculateChanges",
                400,
                "client must resync (sinceState too old)",
            ),
            "email-changes-malformed-state" => problem(
                "cannotCalculateChanges",
                400,
                "client must resync (malformed sinceState)",
            ),
            "email-get-cross-tenant"
            | "email-query-cross-tenant"
            | "email-changes-cross-tenant" => wrong_account(),
            "email-get-foreign-message" => get(
                json!([]),
                json!([self.fx.f.as_ref().unwrap().two_labels.to_string()]),
            ),
            "email-get-malformed-ids" => get(json!([]), json!(["abc", "-1"])),
            "email-get-properties-not-found" => get(
                json!([mail::message(a, e, a.two_labels, true)?]),
                json!(["999999999", "abc"]),
            ),
            "email-get" => get(
                json!([
                    mail::message(a, e, a.inbox_only, false)?,
                    mail::message(a, e, a.two_labels, false)?
                ]),
                Value::Null,
            ),
            // The fixture inserts two_labels before inbox_only. No sort
            // means newest first, including when a negative limit is clamped.
            "inbox-list" | "inbox-list-invalid-limit" => query(0, 2, json!([last, first])),
            "inbox-list-cross-tenant" | "email-query-foreign-tag" => query(0, 0, json!([])),
            "email-query-text" => query(0, 2, json!([first, last])),
            "email-query-combined-filter" => query(0, 1, json!([first])),
            "email-query-clamped-paging" => query(1, 2, json!([first])),
            "email-query-bad-date" => failed(),
            _ => return Err(format!("missing email read case {case}").into()),
        })
    }

    pub(super) fn relabel(
        &self,
        e: &mut Effects,
        id: i64,
        target: i64,
        trash: bool,
    ) -> Result<i64> {
        let a = &self.fx.a;
        let m = a.mailbox;
        let stamp = e.stamp(
            &e.committed("message_tags", json!({"message_id":id,"tag_id":target}))?["added_at"],
        )?;
        Membership::new(m, id, a.inbox).retire(e, &stamp, self.email_state(e)? + 2)?;
        Membership::new(m, id, target).add(e, &stamp, trash, "user")?;
        if !trash {
            e.bump("mailboxes", json!({"id":m}), "jmap_tag_state", 1)?;
        }
        self.email_change(e, id, if trash { "destroyed" } else { "updated" }, a.inbox)
    }
}

impl Step<'_> {
    pub(super) fn views(&self, e: &mut Effects) -> Result<Answer<'static>> {
        let a = &self.fx.a;
        let case = self.spec.case;
        let account = a.mailbox.to_string();
        let row = |id| e.original("messages", json!({"mailbox_id":a.mailbox,"id":id}));
        Ok(match case {
            // This fixture has no recovery signer. The separate live receipt
            // test covers requests with signing enabled.
            "email-recovery-receipt-disabled"
            | "email-recovery-receipt-invalid"
            | "email-recovery-receipt-cross-tenant" => {
                problem("forbidden", 500, "client recovery receipts are disabled")
            }
            "email-bundles-cross-tenant"
            | "email-deleted-query-cross-tenant"
            | "email-nudges-cross-tenant"
            | "email-nudge-dismiss-cross-tenant" => wrong_account(),
            "email-bundles" | "email-bundles-clamped" => {
                let (position, bundles) = if case == "email-bundles" {
                    (
                        0,
                        json!([{"listId":"<news.oracle.test>","count":2,"latestEmailId":a.inbox_only,
                        "latestReceivedAt":row(a.inbox_only)?["received_at"]}]),
                    )
                } else {
                    (2, json!([]))
                };
                (
                    "Email/bundles",
                    json!({"accountId":account,"bundles":bundles,"position":position}),
                )
            }
            "email-deleted-query" | "email-deleted-query-clamped" => {
                let (position, ids, list) = if case == "email-deleted-query" {
                    let mut msg = mail::message(a, e, a.inbox_only, false)?;
                    let fields = msg.as_object_mut().unwrap();
                    fields.remove("inlineImages");
                    fields.remove("attachments");
                    msg["mailboxIds"] = json!({});
                    msg["deletedAt"] = row(a.inbox_only)?["deleted_at"].clone();
                    (0, json!([a.inbox_only.to_string()]), json!([msg]))
                } else {
                    (1, Value::Null, json!([]))
                };
                (
                    "Email/deletedQuery",
                    json!({"accountId":account,"ids":ids,"list":list,"total":1,"position":position}),
                )
            }
            "email-nudges" | "email-nudges-clamped" | "email-nudges-later-page" => {
                let id = self.fx.extra["stale"];
                let (position, nudges) = if case == "email-nudges" {
                    (
                        0,
                        json!([{"threadId":"thr-stale","emailId":id,"subject":"stale","counterpart":"sender@elsewhere.test",
                        "kind":"stale_unanswered","lastActivityAt":row(id)?["received_at"]}]),
                    )
                } else {
                    let position = if case == "email-nudges-later-page" {
                        3
                    } else {
                        1
                    };
                    (position, json!([]))
                };
                (
                    "Email/nudges",
                    json!({"accountId":account,"nudges":nudges,"position":position}),
                )
            }
            "email-nudge-dismiss-empty-thread" => (
                "Email/nudgeDismiss",
                json!({"accountId":account,"dismissed":[]}),
            ),
            "email-nudge-dismiss"
            | "email-nudge-dismiss-repeat"
            | "email-nudge-dismiss-preserves-preferences" => {
                let prefs = if case == "email-nudge-dismiss-preserves-preferences" {
                    json!(["already-hidden", "thr-stale"])
                } else {
                    json!(["thr-stale"])
                };
                if self.turn == 0 {
                    let key = json!({"id":a.user});
                    let mut current = e.original("users", key.clone())?["view_prefs"].clone();
                    current["nudgeDismissed"] = prefs.clone();
                    e.patch("users", key, json!({"view_prefs":current}))?;
                }
                (
                    "Email/nudgeDismiss",
                    json!({"accountId":account,"dismissed":prefs}),
                )
            }
            _ => return Err(format!("missing view {case}").into()),
        })
    }

    pub(super) fn recovery<'a>(&self, e: &mut Effects, method: &'a str) -> Result<Answer<'a>> {
        let a = &self.fx.a;
        let id = a.inbox_only;
        let m = a.mailbox;
        let case = self.spec.case;
        let (audit, done, missing) = if method == "Email/purge" {
            ("email_purge", "purged", "notPurged")
        } else {
            ("email_recover", "recovered", "notRecovered")
        };
        if case.ends_with("-cross-tenant") {
            return Ok(wrong_account());
        }
        self.audit(e, audit)?;
        let mut result = json!({"accountId":m.to_string(),"newState":self.email_state(e)?.to_string(),done:[],missing:{}});
        let absent = json!({"type":"notFound"});
        if case.ends_with("-malformed") {
            result[missing] = json!({"abc":absent,"999999999":absent});
        } else if case.ends_with("-foreign-message") {
            result[missing][self.fx.f.as_ref().unwrap().inbox_only.to_string()] = absent;
        } else if self.turn == 1 {
            result[missing][id.to_string()] = absent;
        } else {
            let key = json!({"mailbox_id":m,"id":id,"is_deleted":true});
            let state = if method == "Email/purge" {
                let row = e.delete("messages", key)?;
                let orphan = json!({"raw_ref":row["raw_ref"]});
                let stamp =
                    e.stamp(&e.committed("orphaned_message_blobs", orphan.clone())?["created_at"])?;
                e.insert(
                    "orphaned_message_blobs",
                    orphan,
                    json!({"created_at":stamp}),
                )?;
                self.email_change(e, id, "destroyed", self.fx.extra["trash"])?
            } else {
                e.patch(
                    "messages",
                    key,
                    json!({"is_deleted":false,"deleted_at":null}),
                )?;
                e.bump("mailboxes", json!({"id":m}), "used_bytes", 10)?;
                let member = json!({"message_id":id,"tag_id":a.inbox});
                let stamp = e.stamp(&e.committed("message_tags", member)?["added_at"])?;
                Membership::new(m, id, a.inbox).add(e, &stamp, true, "user")?;
                self.email_change(e, id, "created", a.inbox)?
            };
            result["newState"] = json!(state.to_string());
            result[done] = json!([id.to_string()]);
        }
        Ok((method, result))
    }
}
