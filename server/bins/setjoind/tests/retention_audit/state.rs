//! Disposable policy, audit and two-mailbox fixtures.
use super::*;
use chat_contract::rows;

pub(super) struct Saved {
    policies: Vec<i64>,
    config: Value,
    audit_policy: Value,
    cutover: Value,
    last: i64,
}

async fn config(c: &Client) -> Result<Value, BoxError> {
    rows(c,"SELECT to_jsonb(t)::text FROM system_config t WHERE key LIKE 'log_retention_%' ORDER BY key",&[]).await
}
async fn policies(c: &Client) -> Result<Value, BoxError> {
    rows(
        c,
        "SELECT to_jsonb(t)::text FROM retention_policies t ORDER BY id",
        &[],
    )
    .await
}
async fn audit_policy(c: &Client) -> Result<Value, BoxError> {
    rows(
        c,
        "SELECT to_jsonb(t)::text FROM audit_policy t WHERE id=1",
        &[],
    )
    .await
}
async fn cutover(c: &Client) -> Result<Value, BoxError> {
    rows(
        c,
        "SELECT to_jsonb(t)::text FROM audit_chain_cutover t",
        &[],
    )
    .await
}

impl Saved {
    pub(super) async fn open(c: &Client) -> Result<Self, BoxError> {
        Ok(Self {
            policies: c
                .query("SELECT id FROM retention_policies", &[])
                .await?
                .iter()
                .map(|r| r.get(0))
                .collect(),
            config: config(c).await?,
            audit_policy: audit_policy(c).await?,
            cutover: cutover(c).await?,
            last: c
                .query_one("SELECT coalesce(max(id),0) FROM admin_audit_log", &[])
                .await?
                .get(0),
        })
    }

    pub(super) async fn restore(
        &self,
        f: &Fixture<'_>,
        action: &str,
        label: &str,
    ) -> Result<(), BoxError> {
        let c = f.owner;
        match (action, label) {
            ("purge", "query-failure") => {
                c.batch_execute(
                    "DROP TRIGGER IF EXISTS retention_test_message_fault ON messages;
                     DROP FUNCTION IF EXISTS retention_test_message_fault();",
                )
                .await?
            }
            (_, "config-failure") => {
                c.batch_execute(
                    "DROP TRIGGER IF EXISTS retention_test_config_fault ON system_config;
                     DROP FUNCTION IF EXISTS retention_test_config_fault();",
                )
                .await?
            }
            (_, "audit-failure") => {
                c.batch_execute(
                    "DROP TRIGGER IF EXISTS retention_test_fault ON admin_audit_log;
                     DROP FUNCTION IF EXISTS retention_test_fault();",
                )
                .await?
            }
            _ => {}
        }
        if label == "keyed" {
            c.execute("DELETE FROM audit_chain_cutover", &[]).await?;
            for row in self.cutover.as_array().ok_or("saved cutover")? {
                c.execute("INSERT INTO audit_chain_cutover SELECT (jsonb_populate_record(NULL::audit_chain_cutover,
                        $1::text::jsonb)).*",&[&row.to_string()]).await?;
            }
        }
        c.execute(
            "DELETE FROM message_trace WHERE id=940001 AND message_id='compl2-prune'",
            &[],
        )
        .await?;
        c.execute(
            "DELETE FROM retention_policies WHERE NOT(id=ANY($1))",
            &[&self.policies],
        )
        .await?;
        if action.starts_with("log_") || action == "routes" {
            c.execute(
                "DELETE FROM system_config WHERE key LIKE 'log_retention_%'",
                &[],
            )
            .await?;
            for row in self.config.as_array().ok_or("saved settings")? {
                c.execute(
                    "INSERT INTO system_config SELECT (jsonb_populate_record(NULL::system_config,
                     $1::text::jsonb)).*",
                    &[&row.to_string()],
                )
                .await?;
            }
        }
        if action.starts_with("audit_") || action == "routes" {
            c.execute("DELETE FROM audit_policy WHERE id=1", &[])
                .await?;
            for row in self.audit_policy.as_array().ok_or("saved audit policy")? {
                c.execute(
                    "INSERT INTO audit_policy SELECT (jsonb_populate_record(NULL::audit_policy,
                     $1::text::jsonb)).*",
                    &[&row.to_string()],
                )
                .await?;
            }
        }
        c.batch_execute(&format!(
            "BEGIN; SET LOCAL session_replication_role=replica;
             DELETE FROM admin_audit_log WHERE id>{} AND (user_id={} OR user_id IS NULL); COMMIT;",
            self.last, f.a.user
        ))
        .await?;
        c.execute(
            "UPDATE messages SET held=false WHERE mailbox_id=ANY($1) AND held",
            &[&vec![f.a.mailbox, f.other.mailbox]],
        )
        .await?;
        c.execute(
            "UPDATE mailboxes SET litigation_hold=false
             WHERE id=$1 AND user_id=$2
             AND litigation_hold",
            &[&f.a.mailbox, &f.a.user],
        )
        .await?;
        Ok(())
    }
}

impl Fixture<'_> {
    pub(super) async fn snapshot(&self, last: i64) -> Result<Value, BoxError> {
        let c = self.owner;
        let mailboxes = vec![self.a.mailbox, self.other.mailbox];
        let params: &[&(dyn tokio_postgres::types::ToSql + Sync)] = &[&mailboxes];
        Ok(json!({
            "policies":policies(c).await?,
            "config":config(c).await?,
            "audit_policy":audit_policy(c).await?,
            "cutover":cutover(c).await?,
            "log":rows(c,"SELECT to_jsonb(l)::text FROM admin_audit_log l WHERE id<=$1 ORDER BY id",&[&last]).await?,
            "traces":rows(c,"SELECT to_jsonb(t)::text
                 FROM message_trace t
                 WHERE message_id='compl2-prune'
                 ORDER BY id",&[]).await?,
            "messages":rows(c,"SELECT to_jsonb(m)::text FROM messages m WHERE mailbox_id=ANY($1) ORDER BY id",params).await?,
            "message_tags":rows(c,"SELECT to_jsonb(t)::text
                 FROM message_tags t
                 JOIN messages m ON m.id=t.message_id
                 AND m.received_at=t.received_at
                 WHERE m.mailbox_id=ANY($1)
                 ORDER BY t.message_id,t.tag_id",params).await?,
            "mailboxes":rows(c,"SELECT to_jsonb(m)::text FROM mailboxes m WHERE id=ANY($1) ORDER BY id",params).await?,
            "journal":rows(c,"SELECT to_jsonb(j)::text
                 FROM jmap_changes_journal j
                 WHERE mailbox_id=ANY($1)
                 ORDER BY mailbox_id,state_seq,entity_id",params).await?,
            "mailbox_audit":rows(c,"SELECT to_jsonb(t)::text
                 FROM mailbox_audit_log t
                 WHERE mailbox_id=ANY($1)
                 ORDER BY id",params).await?,
            "tags":rows(c,"SELECT to_jsonb(t)::text FROM tags t WHERE mailbox_id=ANY($1) ORDER BY id",params).await?
        }))
    }

    pub(super) async fn seed(&self, action: &str, label: &str) -> Result<(), BoxError> {
        let owner = self.owner;
        let a = self.a;
        let other = self.other;
        owner
            .execute(
                "INSERT INTO retention_policies(id,name,description,retain_days,action,is_default,
                 domain_id,created_at)
                 OVERRIDING SYSTEM VALUE
                 VALUES(960001,'Global <policy>','Forever',NULL,'hold',true,NULL,'2026-01-01'),
                 (960002,'Domain policy','',30,'delete',false,$1,'2026-01-02')",
                &[&a.domain],
            )
            .await?;
        if action.starts_with("log_") || action == "routes" {
            for (key, value) in [
                ("message_trace", 2),
                ("mailbox_audit", 3),
                ("auth_event", 4),
                ("webhook_delivery", 5),
            ] {
                owner
                    .execute(
                        "INSERT INTO system_config(key,value)
                         VALUES($1,$2::text::jsonb)
                         ON CONFLICT(key) DO UPDATE
                         SET value=EXCLUDED.value",
                        &[&format!("log_retention_{key}_days"), &value.to_string()],
                    )
                    .await?;
            }
        }
        if action == "log_prune" {
            owner.execute("INSERT INTO message_trace(id,message_id,event,from_addr,rcpt_addr,occurred_at)
                    VALUES(940001,'compl2-prune','received','sender@test','recipient@test','2000-01-01')",&[]).await?;
        }
        if action.starts_with("audit_") || action == "routes" {
            owner.execute("UPDATE audit_policy
                    SET level='lean',reason_required_areas=ARRAY['audit'],updated_by=NULL,updated_at='2026-01-01'
                    WHERE id=1",&[]).await?;
        }
        if matches!(action, "audit_list" | "audit_csv" | "audit_verify") {
            if label == "keyed" {
                owner
                    .query_one(
                        "SELECT set_config('app.audit_hmac_key',$1,false)",
                        &[&"33".repeat(32)],
                    )
                    .await?;
            }
            owner.query_one("SELECT audit_write($1,'compl2.seed','message',42,'{\"old\":1,\"a\":\"<note>\",\"nullable\":null}'::jsonb,
                    '{\"new\":2}'::jsonb,'127.0.0.1','=formula, \"line\"'||chr(10)||'next','core')",&[&a.user]).await?;
            if label != "rows" {
                owner
                    .query_one(
                        "SELECT audit_write($1,'compl2.null',NULL,NULL,NULL,NULL,NULL,'','core')",
                        &[&a.user],
                    )
                    .await?;
            }
        }
        if label == "keyed" {
            owner
                .query_one("SELECT audit_chain_activate_v3()", &[])
                .await?;
        }
        if label == "null-subject" {
            owner
                .execute(
                    "UPDATE messages SET subject=NULL WHERE mailbox_id=$1 AND id=$2",
                    &[&a.mailbox, &a.two_labels],
                )
                .await?;
        }
        if action == "purge" {
            owner
                .execute(
                    "UPDATE messages SET held=true WHERE id=$1 AND mailbox_id=$2",
                    &[&a.inbox_only, &a.mailbox],
                )
                .await?;
        }
        if label == "null-description" {
            owner
                .execute(
                    "UPDATE retention_policies SET description=NULL WHERE id=960002",
                    &[],
                )
                .await?;
        }
        if label == "broken-config" {
            for (key, value) in [
                ("message_trace", r#""7""#),
                ("mailbox_audit", "3.0"),
                ("auth_event", "-1"),
                ("webhook_delivery", "null"),
            ] {
                owner
                    .execute(
                        "UPDATE system_config SET value=$2::text::jsonb WHERE key=$1",
                        &[&format!("log_retention_{key}_days"), &value],
                    )
                    .await?;
            }
        }
        if label == "missing-config" {
            owner
                .execute(
                    "DELETE FROM system_config WHERE key LIKE 'log_retention_%'",
                    &[],
                )
                .await?;
        }
        if action == "log_prune" && label == "query-failure" {
            owner
                .execute(
                    "UPDATE system_config
                     SET value='\"bad\"'::jsonb
                     WHERE key='log_retention_message_trace_days'",
                    &[],
                )
                .await?;
        }
        if label == "config-failure" {
            owner
                .batch_execute(
                    "CREATE FUNCTION retention_test_config_fault() RETURNS trigger
                     LANGUAGE plpgsql AS $$BEGIN IF NEW.key='log_retention_auth_event_days' THEN RAISE
                     EXCEPTION 'compl2 config failure';
                     END IF;
                     RETURN NEW;
                     END;
                     $$;
                     CREATE TRIGGER retention_test_config_fault BEFORE INSERT OR UPDATE ON system_config
                     FOR EACH ROW EXECUTE FUNCTION retention_test_config_fault();",
                )
                .await?;
        }
        if label == "missing-policy" {
            owner
                .execute("DELETE FROM audit_policy WHERE id=1", &[])
                .await?;
        }
        if label == "invalid-storage" {
            owner
                .execute(
                    "UPDATE audit_policy SET reason_required_areas=ARRAY['audit',NULL] WHERE id=1",
                    &[],
                )
                .await?;
        }
        if label == "empty-areas" {
            owner
                .execute(
                    "UPDATE audit_policy SET reason_required_areas='{}' WHERE id=1",
                    &[],
                )
                .await?;
        }
        if label == "tampered" {
            owner
                .batch_execute(&format!(
                    "BEGIN;
                     SET LOCAL session_replication_role=replica;
                     UPDATE admin_audit_log
                     SET notes='tampered'
                     WHERE user_id={} AND action='compl2.seed';
                     COMMIT;",
                    a.user
                ))
                .await?;
        }
        if label == "all-held" {
            let mut expected = Vec::new();
            for account in [a, other] {
                let received_at: String = owner
                    .query_one(
                        "SELECT to_jsonb(received_at) #>> '{}' FROM messages
                         WHERE mailbox_id=$1 AND id=$2 AND NOT held",
                        &[&account.mailbox, &account.two_labels],
                    )
                    .await?
                    .try_get(0)?;
                expected.push((account.two_labels, received_at));
            }
            let raw: String = owner
                .query_one(
                    "SELECT rust_compliance_message_hold($1,$2,true,'127.0.0.1',true)::text",
                    &[&a.user, &vec![a.two_labels, other.two_labels]],
                )
                .await?
                .try_get(0)?;
            let mut changed: Vec<_> = setjoin_compliance::decode_held_messages(&raw)
                .map_err(|_| "invalid held message references")?
                .into_iter()
                .map(|message| (message.id, message.received_at))
                .collect();
            expected.sort_unstable();
            changed.sort_unstable();
            check::same(
                "exact newly held references across both mailboxes",
                &json!(expected),
                &json!(changed),
            )?;
        }
        if label == "mailbox-held" {
            owner
                .execute(
                    "UPDATE mailboxes SET litigation_hold=true WHERE id=$1 AND user_id=$2",
                    &[&a.mailbox, &a.user],
                )
                .await?;
        }
        if action == "purge" && label == "query-failure" {
            owner.batch_execute(&format!("CREATE FUNCTION retention_test_message_fault() RETURNS trigger
                    LANGUAGE plpgsql AS $$$$BEGIN IF OLD.id={} THEN RAISE EXCEPTION 'compl2 purge failure'
                    USING ERRCODE='22000';
                    END IF;
                    RETURN OLD;
                    END;
                    $$$$;
                    CREATE TRIGGER retention_test_message_fault BEFORE DELETE ON messages
                    FOR EACH ROW EXECUTE FUNCTION retention_test_message_fault();",other.two_labels).replace("$$$$","$$")).await?;
        }
        if label == "audit-failure" {
            owner
                .batch_execute(
                    "CREATE FUNCTION retention_test_fault() RETURNS trigger
                     LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'compl2 audit failure';
                     END;
                     $$;
                     CREATE TRIGGER retention_test_fault BEFORE INSERT ON admin_audit_log
                     FOR EACH ROW EXECUTE FUNCTION retention_test_fault();",
                )
                .await?;
        }
        Ok(())
    }
}
