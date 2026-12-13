//! Compute expected JMAP tuples from the input case and unmodified baseline.
use super::*;
use crate::jmap_mail::{self as mail, journal, Seen};
use effects::{generated_id, one, rows, Result};
#[path = "directory.rs"]
mod directory;
#[path = "email.rs"]
mod email;
#[path = "files.rs"]
mod files;
#[path = "mailboxes.rs"]
mod mailboxes;
#[path = "messages.rs"]
mod messages;
#[path = "session.rs"]
mod session;
use mail::Membership;
#[path = "actions.rs"]
mod actions;
#[path = "submission.rs"]
mod submission;

type Answer<'a> = (&'a str, Value);

fn problem(kind: &str, status: u16, detail: &str) -> Answer<'static> {
    ("error", wire::problem(kind, status, detail))
}
fn wrong_account() -> Answer<'static> {
    problem(
        "accountNotFound",
        400,
        "accountId does not match authenticated user",
    )
}
fn invalid(detail: &str) -> Answer<'static> {
    problem("invalidArguments", 400, detail)
}
fn failed() -> Answer<'static> {
    problem("serverFail", 500, "database error")
}

impl Step<'_> {
    pub(super) fn check(
        &self,
        reply: &Reply<'_>,
        e: &mut Effects,
        unknown: Option<&(CommitCut, String)>,
    ) -> Result<()> {
        let Some(method) = self.spec.route.strip_prefix("POST /jmap ") else {
            if self.spec.route == "GET /.well-known/jmap" {
                return self.discovery(reply, e);
            }
            if matches!(
                self.spec.route,
                "POST /messages/{id}/undo" | "POST /messages/{id}/recall"
            ) {
                return self.submission_action(reply, e);
            }
            if self.spec.route.contains(" /messages/") {
                return self.messages(reply, e);
            }
            return self.files(reply, e);
        };
        let request: Value = serde_json::from_str(self.body)?;
        let calls = request["methodCalls"]
            .as_array()
            .ok_or("missing methodCalls")?;
        let [call] = calls.as_slice() else {
            return Err("expected one mail call".into());
        };
        if call[0] != method || call[2] != "0" {
            return Err(format!("wrong request tuple for {}", self.spec.case).into());
        }
        let (name, value) = match method {
            "EmailSubmission/get"
            | "EmailSubmission/query"
            | "EmailSubmission/cancel"
            | "EmailSubmission/set" => self.submission(e, method, unknown)?,
            "Mailbox/get"
            | "Mailbox/query"
            | "Mailbox/queryChanges"
            | "Mailbox/changes"
            | "Mailbox/set" => self.mailboxes(e, method)?,
            "Identity/get" | "Identity/changes" | "Identity/set" => self.identities(e, method)?,
            "Thread/get" | "Thread/changes" | "SearchSnippet/get" => self.threads(e, method)?,
            "Core/echo" => (method, call[1].clone()),
            "Blob/copy" | "Blob/get" | "Blob/lookup" => self.blobs(method)?,
            "Email/set" => self.email_set(e)?,
            "Email/get" | "Email/changes" | "Email/query" => self.email_read(e)?,
            "Email/recover" | "Email/purge" => self.recovery(e, method)?,
            "Email/bundles" | "Email/deletedQuery" | "Email/nudges" | "Email/nudgeDismiss" => {
                self.views(e)?
            }
            _ => return Err(format!("missing mail case {}", self.spec.case).into()),
        };
        let created = value["created"]
            .as_object()
            .filter(|m| !m.is_empty())
            .map(|entries| {
                let mut ids = json!({});
                for (key, entry) in entries {
                    ids[key] = entry["id"].clone();
                }
                ids
            });
        let wanted = wire::answer(self.session, None, json!([[name, value, "0"]]), created);
        if let Some((_, operation)) = unknown {
            reply.framed(200, "application/json", &[("x-operation-id", operation)])?;
            assert_eq!(reply.headers.get_all("x-operation-id").iter().count(), 1);
            setjoin_conformance::check::same(
                "response",
                &wanted,
                &serde_json::from_slice(reply.bytes)?,
            )?;
            Ok(())
        } else {
            assert!(!reply.headers.contains_key("x-operation-id"));
            reply.json(200, &wanted)
        }
    }

    fn mailbox(&self, e: &Effects) -> Result<Value> {
        e.original("mailboxes", json!({"id":self.fx.a.mailbox}))
    }
    fn email_state(&self, e: &Effects) -> Result<i64> {
        Ok(self.mailbox(e)?["jmap_email_state"]
            .as_i64()
            .ok_or("email state")?)
    }
    fn audit(&self, e: &mut Effects, action: &str) -> Result<Value> {
        mail::audit(&self.fx.a, e, action)
    }

    fn email_set(&self, e: &mut Effects) -> Result<Answer<'static>> {
        let f = &self.fx.a;
        let old = self.email_state(e)?;
        let case = self.spec.case;
        match case {
            "email-set-cross-tenant" => return Ok(wrong_account()),
            "email-set-foreign-tag" => return Ok(problem("forbidden", 500, "access denied")),
            _ => (),
        }
        let seen = match case {
            "mark-read" | "mark-read-repeat" => Some((f.two_labels, Seen::Set(true))),
            "mark-read-cross-tenant" => Some((
                self.fx
                    .f
                    .as_ref()
                    .ok_or("missing foreign actor")?
                    .two_labels,
                Seen::Missing,
            )),
            "mark-read-invalid-seen" | "email-set-invalid-keyword" => {
                Some((f.two_labels, Seen::Rejected))
            }
            _ => None,
        };
        if let Some((id, expected)) = seen {
            return Ok(("Email/set", mail::seen(e, f, id, expected)?));
        }
        self.audit(e, "email_set")?;
        let mut result = json!({"accountId":f.mailbox.to_string(),"oldState":old.to_string(),"newState":old.to_string(),"updated":{},"notUpdated":{}});
        match case {
            "email-set-destroy-malformed" => {
                let absent = json!({"type":"notFound"});
                result = json!({"accountId":f.mailbox.to_string(),"oldState":old.to_string(),"newState":old.to_string(),
                "destroyed":[],"notDestroyed":{"abc":absent,"-3":absent,"999999999":absent}});
            }
            "email-set-update-flag" | "email-set-update-repeat" => {
                let set_seen = case != "email-set-update-repeat";
                let id = if set_seen { f.two_labels } else { f.inbox_only };
                if self.turn == 0 {
                    let key = json!({"mailbox_id":f.mailbox,"id":id});
                    if set_seen {
                        e.patch("messages", key.clone(), json!({"is_read":true}))?;
                        for tag in [f.inbox, f.label] {
                            let key = json!({"mailbox_id":f.mailbox,"id":tag});
                            e.bump("tags", key.clone(), "unread_count", -1)?;
                            e.bump("tags", key, "jmap_state", 1)?;
                        }
                    }
                    e.patch("messages", key, json!({"is_flagged":true}))?;
                    let state = self.email_change(e, id, "updated", f.inbox)?;
                    result["newState"] = json!(state.to_string());
                }
                result["updated"][id.to_string()] = Value::Null;
            }
            "email-set-move-label" | "email-set-destroy" => {
                // A whole-map relabel keeps the original folder for a
                // label-only target. A first destroy moves to Trash.
                let remove = case == "email-set-destroy";
                let target = self.fx.extra[if remove { "trash" } else { "starred" }];
                let id = f.inbox_only;
                let new = self.relabel(e, id, target, remove)?;
                if remove {
                    result = json!({"accountId":f.mailbox.to_string(),"oldState":old.to_string(),"newState":new.to_string(),
                        "destroyed":[id.to_string()],"notDestroyed":{}});
                } else {
                    result["newState"] = json!(new.to_string());
                    result["updated"][id.to_string()] = Value::Null;
                }
            }
            _ => return Err(format!("missing Email/set case {case}").into()),
        }
        Ok(("Email/set", result))
    }

    /// Email journal sequences also determine IMAP MODSEQ. The journal
    /// collection can be the *old* primary tag, even after a move.
    fn email_change(&self, e: &mut Effects, id: i64, op: &str, collection: i64) -> Result<i64> {
        let m = self.fx.a.mailbox;
        let state = e.bump("mailboxes", json!({"id":m}), "jmap_email_state", 1)?;
        let tag_id = (self.spec.seed == Seed::Focus).then_some(collection);
        if tag_id.is_some() {
            e.bump("mailboxes", json!({"id":m}), "jmap_tag_state", 1)?;
        }
        e.notify(
            format!("tag:{m}"),
            json!({"event":"state_change","state":state,"tag_id":tag_id}),
        );
        journal(e, m, id, op, collection, state)?;
        Ok(state)
    }
}
