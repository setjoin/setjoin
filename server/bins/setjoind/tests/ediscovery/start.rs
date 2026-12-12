//! Check pending responses and asynchronous search settlement separately.
//! A weighted predicate is never re-run by the test. The two original
//! messages have subject "oracle" and an empty body.
use super::*;
use chat_contract::{append, fresh_id};

pub(super) const PRECISE_MAILBOX: i64 = 9_007_199_254_740_993;

pub(super) async fn precise_mailbox(c: &Client, a: &fixture::Account) -> Result<(), BoxError> {
    c.execute(
        "INSERT INTO mailboxes(id,user_id,domain_id,email,display_name,type,is_primary)
         SELECT $1,user_id,domain_id,'second-'||email,'Precision mailbox','personal',false
         FROM mailboxes WHERE user_id=$2 AND id=$3",
        &[&PRECISE_MAILBOX, &a.user, &a.mailbox],
    )
    .await?;
    let inbox: i64 = c
        .query_one(
            "SELECT id FROM tags WHERE mailbox_id=$1 AND name='Inbox'",
            &[&PRECISE_MAILBOX],
        )
        .await?
        .get(0);
    fixture::message(c, PRECISE_MAILBOX, inbox, &[inbox], false).await?;
    Ok(())
}

pub(super) async fn drop_precise_mailbox(c: &Client, a: &fixture::Account) -> Result<(), BoxError> {
    c.execute(
        "DELETE FROM messages WHERE mailbox_id=$1 AND EXISTS
         (SELECT 1 FROM mailboxes WHERE id=$1 AND user_id=$2)",
        &[&PRECISE_MAILBOX, &a.user],
    )
    .await?;
    c.execute(
        "DELETE FROM mailboxes WHERE id=$1 AND user_id=$2",
        &[&PRECISE_MAILBOX, &a.user],
    )
    .await?;
    Ok(())
}

pub(super) async fn settled(c: &Client, user: i64, response: &Reply) -> Result<(), BoxError> {
    let id = response.body()?["id"]
        .as_i64()
        .ok_or("missing accepted search id")?;
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            let status: String = c
                .query_one(
                    "SELECT status FROM ediscovery_searches WHERE id=$1 AND created_by=$2",
                    &[&id, &user],
                )
                .await?
                .get(0);
            match status.as_str() {
                "pending" | "running" => {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await
                }
                "complete" | "failed" => return Ok::<_, BoxError>(()),
                _ => return Err("unknown search job state".into()),
            }
        }
    })
    .await??;
    Ok(())
}

impl Call<'_> {
    pub(super) fn search_start(&mut self) -> Result<Expected, BoxError> {
        let expected = match self.label {
            "kql-control" | "kql-unicode" => {
                Expected::error(400, "invalid KQL query: unexpected token at position 6")
            }
            "kql-field" => Expected::error(400, "invalid KQL query: expected value for subject"),
            "kql-empty" => Expected::error(400, "invalid KQL query: empty query"),
            "kql-terms" => {
                Expected::error(400, "invalid KQL query: query exceeds maximum of 128 terms")
            }
            "kql-depth" => Expected::error(
                400,
                "invalid KQL query: query exceeds maximum nesting depth of 32",
            ),
            "kql-length" => Expected::error(
                400,
                "invalid KQL query: query exceeds maximum length of 4096 characters",
            ),
            "kql-mixed" => Expected::error(
                400,
                "invalid KQL query: cannot mix AND and OR at the same level; use parentheses",
            ),
            "kql-unclosed-quote" => {
                Expected::error(400, "invalid KQL query: unterminated quoted string")
            }
            "kql-trailing-operator" => {
                Expected::error(400, "invalid KQL query: expected term after AND")
            }
            "invalid" => Expected::error(400, "keywords, fromAddr, or kql required"),
            "oversize"
            | "alias-search"
            | "mailboxes-null-entry"
            | "bad-json"
            | "typed"
            | "null"
            | "folded" => Expected::error(400, "invalid request"),
            "case-zero" | "missing-case" => Expected::error(500, "failed to create search"),
            _ => self.job()?,
        };
        Ok(expected)
    }

    fn job(&mut self) -> Result<Expected, BoxError> {
        let a = self.fixture.account;
        let ids = match self.label {
            "success"
            | "repeat"
            | "no-case"
            | "from-only"
            | "mailboxes-empty"
            | "kql"
            | "kql-mailbox"
            | "kql-negated-body"
            | "kql-quote"
            | "kql-ignores-filters" => vec![a.two_labels, a.inbox_only],
            "from-filter"
            | "date-from"
            | "date-to"
            | "mailboxes"
            | "kql-negated-subject"
            | "kql-date-empty"
            | "date-invalid" => Vec::new(),
            "precise-mailbox" => vec![self.before["messages"][2]["id"]
                .as_i64()
                .ok_or("precision fixture id")?],
            _ => return Err("unhandled search fixture".into()),
        };
        let searches = &mut self.before["searches"];
        let index = searches.as_array().ok_or("search records")?.len();
        let row = &self.after["searches"][index];
        let id = fresh_id(searches, "id", &row["id"])?;
        let created = self.window.generated(&row["created_at"])?;
        let started = self.window.generated(&row["started_at"])?;
        let completed = self.window.generated(&row["completed_at"])?;
        let time = |v: &Value| -> Result<jiff::Timestamp, BoxError> {
            Ok(v.as_str().ok_or("job timestamp")?.parse()?)
        };
        if time(&created)? > time(&started)? || time(&started)? > time(&completed)? {
            return Err("search timestamps out of order".into());
        }
        let request: Value = serde_json::from_str(&self.fixture.input.body)?;
        let mut query = json!({"keywords":"","kql":"","fromAddr":"","dateFrom":"","dateTo":"","mailboxIds":null});
        for key in [
            "keywords",
            "kql",
            "fromAddr",
            "dateFrom",
            "dateTo",
            "mailboxIds",
        ] {
            if let Some(field) = request.get(key) {
                query[key] = field.clone();
            }
        }
        let (status, count) = if self.label == "date-invalid" {
            ("failed", Value::Null)
        } else {
            ("complete", json!(ids.len()))
        };
        append(
            searches,
            json!({
                "id":id,"name":request["name"],"created_by":a.user,"query":query,"status":status,
                "result_count":count,"export_ref":null,"created_at":created,"started_at":started,
                "completed_at":completed,"case_id":request["caseId"],"search_provenance":null
            }),
        )?;
        for message in ids {
            append(
                &mut self.before["results"],
                json!({"search_id":id,"message_id":message,"bound_at":completed}),
            )?;
        }
        Ok(Expected::json(202, json!({"id":id,"status":"pending"})).command("search.start"))
    }
}
