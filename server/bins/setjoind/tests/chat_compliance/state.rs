//! Local chat compliance fixtures, fault hooks and scoped row observations.
use super::*;
use chat_contract::rows;
pub(super) struct Saved {
    settings: chat_contract::ComplianceSettings,
    last: i64,
}
impl Saved {
    pub(super) async fn open(c: &Client) -> Result<Self, BoxError> {
        let settings = chat_contract::ComplianceSettings::open(c).await?;
        let last = c
            .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
            .await?
            .get(0);
        Ok(Self { settings, last })
    }
    pub(super) async fn restore(
        self,
        owner: &Client,
        a: &fixture::Account,
        action: &str,
        label: &str,
    ) -> Result<(), BoxError> {
        faults::cleanup(owner, action, label).await?;
        if label == "chain-failure" {
            owner
                .batch_execute(
                    "DROP TRIGGER IF EXISTS compliance_test_chain_fault ON chat_audit_log;
                     DROP FUNCTION IF EXISTS compliance_test_chain_fault()",
                )
                .await?;
        }
        if label == "audit-failure" {
            owner
                .batch_execute(
                    "DROP TRIGGER IF EXISTS compliance_test_audit_fault ON admin_audit_log;
                     DROP FUNCTION IF EXISTS compliance_test_audit_fault()",
                )
                .await?;
        }
        export_fixture::cleanup(owner).await?;
        owner
            .batch_execute(
                "DELETE FROM federation_room_members
                 WHERE room_id='compl3-room';
                 DELETE FROM federation_rooms
                 WHERE room_id='compl3-room'",
            )
            .await?;
        owner
            .execute(
                "DELETE FROM scheduled_actions WHERE id::text LIKE '29100000-%'",
                &[],
            )
            .await?;

        owner
            .batch_execute(&format!(
                "BEGIN; SET LOCAL session_replication_role=replica;
                 DELETE FROM chat_case_hold_channels WHERE channel_id=961001;
                 DELETE FROM chat_case_holds WHERE case_id IN (970001,970002);
                 DELETE FROM chat_ediscovery_searches WHERE case_id IN (970001,970002);
                 DELETE FROM chat_audit_log WHERE channel_id=961001;
                 DELETE FROM chat_message_revisions WHERE channel_id=961001;
                 DELETE FROM chat_messages WHERE channel_id=961001;
                 DELETE FROM chat_channel_members WHERE channel_id=961001;
                 DELETE FROM chat_channels WHERE id=961001;
                 DELETE FROM chat_retention_policies WHERE id IN (962001,962002,962101,962102);
                 DELETE FROM ediscovery_cases WHERE id IN (970001,970002);
                 DELETE FROM admin_audit_log WHERE id>{} AND (user_id={} OR notes='compl3-last-run' OR before_state->>'actor'='compl3@test');
                 COMMIT;",
                self.last, a.user
            ))
            .await?;
        self.settings.restore(owner).await
    }
}

impl Fixture<'_> {
    pub(super) async fn seed(&self, action: &str, label: &str) -> Result<(), BoxError> {
        let owner = self.owner;
        let a = self.a;
        chat_contract::ComplianceSettings::set(owner, true).await?;
        owner
            .execute(
                "INSERT INTO ediscovery_cases(id,name,description,created_by)
                 OVERRIDING SYSTEM VALUE
                 VALUES (970001,'Investigation','Chat <evidence>',$1)",
                &[&a.user],
            )
            .await?;
        owner
            .execute(
                "INSERT INTO chat_channels(id,kind,name,created_by)
                 OVERRIDING SYSTEM VALUE
                 VALUES (961001,'channel','compl3-channel',$1)",
                &[&a.user],
            )
            .await?;
        owner
            .execute(
                "INSERT INTO chat_channel_members(channel_id,user_id,role)
                 VALUES (961001,$1,'owner')",
                &[&a.user],
            )
            .await?;
        owner.batch_execute("INSERT INTO chat_retention_policies(id,name,applies_to,duration_days,enabled,
                effective_at,created_at,updated_at)
                OVERRIDING SYSTEM VALUE
                VALUES (962001,'Shield <A>','channel',90,true,'2025-01-01','2025-01-01','2025-01-01');").await?;
        if matches!(action, "hold" | "holds" | "release") {
            owner
                .batch_execute("SELECT setval('chat_case_holds_id_seq',965100,true)")
                .await?;
            if matches!(action, "holds" | "release") {
                owner
                    .query_one(
                        "SELECT chat_case_hold_set($1,970001,NULL,961001,'Hold evidence')",
                        &[&a.user],
                    )
                    .await?;
            }
        }
        if matches!(action, "preview" | "search" | "read" | "export") {
            owner
                .execute(
                    "INSERT INTO chat_messages(id,channel_id,seq,author_id,body,created_at)
                     OVERRIDING SYSTEM VALUE
                     VALUES (966001,961001,1,$1,'Evidence oracle <A>','2020-01-01')",
                    &[&a.user],
                )
                .await?;
        }
        if action == "overview" {
            owner
                .batch_execute(
                    "UPDATE chat_channels
                     SET legal_hold=true,legal_hold_reason='Matter <O>',retention_days=180
                     WHERE id=961001",
                )
                .await?;
        }
        if label == "last-run" {
            owner.batch_execute("SELECT audit_write(NULL,'chat.purge_run','chat',NULL,NULL,'{\"channels\":2,\"messages\":7,\"drained\":true}'::jsonb,
                    NULL,'compl3-last-run','core')").await?;
        }
        if matches!(label, "last-null" | "last-invalid") {
            let data = if label == "last-null" {
                json!({"channels":null,"messages":0,"drained":true})
            } else {
                json!({"channels":"bad","messages":0,"drained":true})
            };
            owner
                .query_one(
                    "SELECT audit_write(NULL,'chat.purge_run','chat',NULL,NULL,$1::text::jsonb,
                     NULL,'compl3-last-run','core')",
                    &[&data.to_string()],
                )
                .await?;
        }

        if matches!(label, "disabled" | "locale-disabled") {
            owner
                .batch_execute(
                    "UPDATE feature_toggles SET enabled=false WHERE key='feature.chat_compliance'",
                )
                .await?;
        }
        if action == "create" {
            owner
                .batch_execute("SELECT setval('chat_retention_policies_id_seq',962100,true)")
                .await?;
        }
        if label == "audit-failure" {
            owner.batch_execute("CREATE FUNCTION compliance_test_audit_fault() RETURNS trigger
                    LANGUAGE plpgsql AS $$BEGIN IF NEW.action LIKE 'chat_retention_policy_%' OR NEW.action
                    IN('chat_case_hold_list','chat_case_hold_set','chat_case_hold_release','chat_ediscovery_search',
                    'chat_ediscovery_read','chat_ediscovery_export') THEN RAISE EXCEPTION 'compl3 audit fault';
                    END IF;
                    RETURN NEW;
                    END;
                    $$;
                    CREATE TRIGGER compliance_test_audit_fault BEFORE INSERT ON admin_audit_log
                    FOR EACH ROW EXECUTE FUNCTION compliance_test_audit_fault()").await?;
        }
        if label == "grace-disable-shield"
            || (action == "delete" && matches!(label, "exposure" | "confirm" | "wrong-confirm"))
        {
            owner
                .batch_execute(
                    "INSERT INTO chat_retention_policies(id,name,applies_to,duration_days,enabled,
                     effective_at) OVERRIDING SYSTEM VALUE
                     VALUES (962002,'Short ceiling','all',30,true,'2025-01-01')",
                )
                .await?;
        }
        if label.starts_with("commit-") {
            owner
                .execute(
                    "INSERT INTO ediscovery_cases(id,name,created_by)
                     OVERRIDING SYSTEM VALUE
                     VALUES(970002,'Follow-up',$1)",
                    &[&a.user],
                )
                .await?;
        }
        if label == "closed" {
            owner
                .execute(
                    "UPDATE ediscovery_cases
                     SET status='closed',closed_at=now(),closed_by=$1
                     WHERE id=970001",
                    &[&a.user],
                )
                .await?;
        }
        if label == "chain-failure" {
            owner
                .batch_execute(
                    "CREATE FUNCTION compliance_test_chain_fault() RETURNS trigger
                     LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'compl3 mandatory chain fault';
                     END;
                     $$;
                     CREATE TRIGGER compliance_test_chain_fault BEFORE INSERT ON chat_audit_log
                     FOR EACH ROW EXECUTE FUNCTION compliance_test_chain_fault()",
                )
                .await?;
        }
        if action == "release" && label == "other-hold" {
            owner
                .execute(
                    "INSERT INTO ediscovery_cases(id,name,created_by)
                     OVERRIDING SYSTEM VALUE
                     VALUES (970002,'Other matter',$1)",
                    &[&a.user],
                )
                .await?;
            owner
                .query_one(
                    "SELECT chat_case_hold_set($1,970002,NULL,961001,'Other matter')",
                    &[&a.user],
                )
                .await?;
        }
        if matches!(action, "search" | "read" | "export") {
            owner
                .batch_execute("SELECT setval('chat_ediscovery_searches_id_seq',964100,true)")
                .await?;
        }
        if matches!(label, "han" | "han-mark") {
            let value = if label == "han" {
                "机密记录"
            } else {
                "々abc"
            };
            owner
                .execute(
                    "UPDATE chat_messages SET body=$1 WHERE id=966001",
                    &[&value],
                )
                .await?;
        }
        if label == "nonmember" {
            owner
                .batch_execute("DELETE FROM chat_channel_members WHERE channel_id=961001")
                .await?;
        }
        if action == "read" && label == "zero-limit" {
            owner
                .execute(
                    "INSERT INTO chat_messages(id,channel_id,seq,author_id,body,created_at)
                     OVERRIDING SYSTEM VALUE
                     VALUES (966002,961001,2,$1,'Second oracle','2020-01-01')",
                    &[&a.user],
                )
                .await?;
        }
        if label == "huge-json" {
            owner
                .batch_execute(
                    "UPDATE chat_messages
                     SET payload=jsonb_build_object('enormous',('1'||repeat('0',1000))::numeric)
                     WHERE id=966001",
                )
                .await?;
        }
        if action == "export" && label == "scheduled" {
            owner.execute("INSERT INTO scheduled_actions(id,action_kind,fire_at,payload,status,mailbox_id)
                    VALUES ('29100000-0000-0000-0000-000000000001','chat_send','2100-01-02T03:04:05.120Z',
                    jsonb_build_object('channelId',961001,'userId',$1::bigint,'body','Pending <A>'),
                    'pending',$2),('29100000-0000-0000-0000-000000000002','chat_send','2100-01-02',
                    jsonb_build_object('channelId',961001),'failed',$2),('29100000-0000-0000-0000-000000000003',
                    'chat_send','2100-01-02',jsonb_build_object('channelId',961001),'done',$2)",&[&a.user,&a.mailbox]).await?;
        }
        if action == "export"
            && (matches!(
                label,
                "federated-hub" | "federated-spoke" | "federated-empty" | "bad-coverage"
            ) || label.starts_with("coverage-"))
        {
            owner.batch_execute("UPDATE chat_channels
                    SET federated_room_id='compl3-room'
                    WHERE id=961001;
                    INSERT INTO federation_rooms(room_id,hub_domain,channel_id)
                    VALUES ('compl3-room','hub.example',961001);
                    INSERT INTO federation_room_members(room_id,member_domain,invited_at,left_at,
                    left_reason,coverage_epochs)
                    VALUES ('compl3-room','alpha.example','2020-01-01',NULL,NULL,'[{\"parkedAt\":\"2021-01-01T00:00:00Z\",\"resumedAt\":\"2021-01-02T00:00:00Z\",\"reason\":\"backpressure\"}]'),
                    ('compl3-room','beta.example','2020-02-01','2022-03-01','revoked','[{\"parkedAt\":\"2022-03-01T00:00:00Z\",\"reason\":\"revoked\"}]')").await?;
        }
        if label == "federated-spoke" {
            owner
                .batch_execute(
                    "UPDATE chat_channels SET federated_peer_domain='hub.example' WHERE id=961001",
                )
                .await?;
        }
        if label == "federated-dm" {
            owner
                .batch_execute(
                    "UPDATE chat_channels
                     SET kind='dm',federated_peer_domain='peer.example'
                     WHERE id=961001",
                )
                .await?;
        }
        if label == "federated-empty" {
            owner
                .batch_execute("DELETE FROM federation_room_members WHERE room_id='compl3-room'")
                .await?;
        }
        let epochs = match label {
            "coverage-empty" => Some("[]"),
            "coverage-null" => Some("null"),
            "coverage-null-entry" => {
                Some(r#"[{"parkedAt":"2021-01-01T00:00:00Z","reason":"removed"},null]"#)
            }
            "coverage-no-start" => Some(r#"[{"reason":"removed"}]"#),
            "coverage-no-reason" => Some(r#"[{"parkedAt":"2021-01-01T00:00:00Z"}]"#),
            "coverage-bad-reason" => {
                Some(r#"[{"parkedAt":"2021-01-01T00:00:00Z","reason":"other"}]"#)
            }
            "coverage-offset" => Some(
                r#"[{"parkedAt":"2021-01-01T00:00:00.010000000+08:00","resumedAt":"2021-01-02T00:00:00+00:00","reason":"backpressure"}]"#,
            ),
            "coverage-offset24" => {
                Some(r#"[{"parkedAt":"2021-01-01T00:00:00+24:00","reason":"removed"}]"#)
            }
            "bad-coverage" => Some(r#"[{"parkedAt":"bad"}]"#),
            _ => None,
        };
        if let Some(epochs) = epochs {
            let rows = owner
                .execute(
                    "UPDATE federation_room_members
                    SET coverage_epochs=$1::text::jsonb
                  WHERE room_id='compl3-room' AND member_domain='alpha.example'",
                    &[&epochs],
                )
                .await?;
            assert_eq!(rows, 1, "coverage fixture requires an existing member");
        }
        if matches!(label, "revisions" | "revision") {
            owner.execute("INSERT INTO chat_message_revisions(id,channel_id,message_id,prior_body,edited_by,
                    created_at) OVERRIDING SYSTEM VALUE
                    VALUES(967001,961001,966001,'Prior <A>',$1,'2020-01-01')",&[&a.user]).await?;
        }
        if label == "scheduled-second-bad" {
            owner.execute("INSERT INTO scheduled_actions(id,action_kind,fire_at,payload,status,mailbox_id)
                    VALUES('29100000-0000-0000-0000-000000000000','chat_send','2100-01-01',
                    jsonb_build_object('channelId',961001,'userId',$1::bigint,'body','First'),'pending',$2)",&[&a.user,&a.mailbox]).await?;
        }
        if matches!(
            label,
            "scheduled-bad" | "head-scheduled-bad" | "scheduled-second-bad"
        ) {
            owner.batch_execute("INSERT INTO scheduled_actions(id,action_kind,fire_at,payload,status)
                    VALUES('29100000-0000-0000-0000-000000000001','chat_send','2100-01-01','{\"channelId\":961001,\"userId\":\"broken\"}',
                    'pending')").await?;
        }
        if action == "export" && label.starts_with("attachments") {
            export_fixture::attachments(owner, a.user).await?;
        }
        faults::install(owner, label).await?;
        if matches!(label, "large" | "head-large" | "attachments-late-corrupt") {
            let text = export_fixture::large_body();
            owner
                .execute("UPDATE chat_messages SET body=$1 WHERE id=966001", &[&text])
                .await?;
        }
        Ok(())
    }
    pub(super) async fn state(&self) -> Result<Value, BoxError> {
        let c = self.owner;
        let mailboxes = vec![self.a.mailbox, self.other.mailbox];
        let mut state = json!({"mailboxes":rows(c,"SELECT to_jsonb(t)::text FROM mailboxes t WHERE id=ANY($1) ORDER BY id",&[&mailboxes]).await?});
        state["settings"] = chat_contract::ComplianceSettings::snapshot(c).await?;
        for (key, table, order) in [
            ("policies", "chat_retention_policies", "id"),
            ("cases", "ediscovery_cases", "id"),
            ("holds", "chat_case_holds", "id"),
            ("coverage", "chat_case_hold_channels", "hold_id,channel_id"),
            ("searches", "chat_ediscovery_searches", "id"),
            ("acts", "chat_audit_log", "id"),
            ("channels", "chat_channels", "id"),
            ("members", "chat_channel_members", "channel_id,user_id"),
            ("revisions", "chat_message_revisions", "id"),
            ("attachments", "chat_message_attachments", "id"),
            ("scheduled", "scheduled_actions", "id"),
            ("rooms", "federation_rooms", "room_id"),
            (
                "room_members",
                "federation_room_members",
                "room_id,member_domain",
            ),
        ] {
            state[key] = rows(
                c,
                &format!("SELECT to_jsonb(t)::text FROM {table} t ORDER BY {order}"),
                &[],
            )
            .await?;
        }
        state["runs"] = rows(
            c,
            "SELECT to_jsonb(t)::text
             FROM admin_audit_log t
             WHERE action='chat.purge_run'
             ORDER BY id DESC",
            &[],
        )
        .await?;
        // Keep the payload as JSON text so a 1001-digit number survives the observation.
        state["messages"] = rows(
            c,
            "SELECT ((to_jsonb(t)-'payload')||jsonb_build_object('payload',t.payload::text))::text
             FROM chat_messages t
             ORDER BY id",
            &[],
        )
        .await?;
        chat_contract::verify_chain(c, 961001, true).await?;
        Ok(state)
    }
}
