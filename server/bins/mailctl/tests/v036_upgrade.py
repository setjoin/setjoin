"""Rehearse the populated V035 -> V036 -> V037 -> V038 upgrade with the current mailctl.

Run v036_upgrade.py <mailctl> serially on the disposable direct_db fixture.
Set REDUCERS_ROOT to the pinned V035 checkout (88bc6c9f), TEST_DB_DSN to
the fixture administrator, and DB_APP_DSN and DB_WORKER_DSN to the same
database. The usual TEST_OWNER_DSN / dormant owner rules apply.
"""

import fcntl
import hashlib
import json
import os
import select
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlsplit

from backup_support import clean_dsn, exclusive_database, pg_env, preserve_database, sql
from direct_checks import CATALOG
from identity_transition_race import (
    exercise_identity_transition,
    seed_identity_transition,
)
from report_settlement_race import exercise_report_race
from schema_preimage import (
    LOCAL_PASS,
    ROOT,
    advisory_lock,
    check_catalog,
    load_owned_catalog,
    migration_owner,
    owner_refusals,
)

COPY = "public.imap_batch_copy(bigint,bigint,bigint,bigint[],timestamptz[],bigint[])"
RECOVER = "public.jmap_email_recover(bigint,bigint[])"
VANISHED = "public.imap_vanished_uids_since(bigint,bigint,bigint,boolean,bigint[])"
RESERVE = "public.smtp_submission_reserve(bigint,bigint,text,text,jsonb,text)"
CONTACT = "public.jmap_contact_query(bigint,jsonb,jsonb,integer,integer)"
BATCH = "public.identity_source_batch_begin(bigint,bigint,uuid,jsonb,jsonb,uuid)"
MAILBOX_QUERY = "public.jmap_mailbox_query(bigint,jsonb,jsonb,integer,integer)"
MAILBOX_DELTA = "public.jmap_mailbox_query_changes(bigint,jsonb,jsonb,text)"
DRIVE_LOCK = "public.drive_file_lock(bigint,bigint,text,bigint,bigint,text,integer)"
IMPORT_MESSAGE = (
    "public.import_message(bigint,bigint,text,text,text,text,jsonb,jsonb,jsonb,text,text,"
    "text,text,bigint,boolean,boolean,text,timestamptz,bigint,text,bigint,bigint,timestamptz)"
)
PROJECTION_ARGS = (
    "bigint,uuid,text,text,text,text,text,bigint,text,text,text,text,jsonb,jsonb,jsonb,"
    "text,text,text,text,bigint,boolean,boolean,text,timestamptz"
)
PROJECTION = f"public.migration_apply_mail_object({PROJECTION_ARGS})"
PROJECTION_V2 = f"public.migration_apply_mail_object_v2({PROJECTION_ARGS},timestamptz)"
LIVE = "public.blob_live_catalog()"
LOBBY = "public.meeting_join_request_create(text,text,bigint)"
POLICY = "public.trg_drive_worm_policy_fn()"
REFCOUNT = "public.trg_drive_vc_refcount_inc_fn()"
EVENT_GET = "public.jmap_calendar_event_get(bigint,bigint[])"
OCCURRENCE = (
    "public.jmap_calendar_event_set_occurrence("
    "bigint,bigint,timestamptz,text,jsonb,bigint,integer,boolean)"
)
DRAIN = "public.drain_outbound_hot()"
DMARC_SETTLE = "public.dmarc_report_settle(text,text,text[],text,text,text[],text)"
EMAIL_GET = "public.jmap_email_get(bigint,bigint[],text[])"
SUBMIT_SET = "public.jmap_email_submission_set(bigint,bigint,jsonb,jsonb,jsonb)"
SUBMIT_GET = "public.jmap_email_submission_get(bigint,bigint[])"
SUBMIT_QUERY = "public.jmap_email_submission_query(bigint,jsonb,integer,integer)"
RULE_ACTION = "public.rule_apply_action(bigint,timestamptz,bigint,jsonb,bigint,boolean)"
DELIVER_V3 = (
    "public.mail_deliver_attributed_v3(bigint,bigint,text,text,text,text,text,jsonb,jsonb,"
    "jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,"
    "text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,"
    "timestamptz,bigint,text,text)"
)
APPROVE = "public.mail_external_approval_decide(bigint,bigint,text,text,bigint)"
EMAIL_UPDATE = "public.jmap_email_set_update(bigint,jsonb)"
SEEN = "public.jmap_email_set_seen(bigint,bigint,text,bigint[],boolean[],text)"
CHAT = "public.chat_channel_set_classification(bigint,bigint,text)"
CA_IMPACT = "public.ca_policy_impact(bigint,text,text)"
CA_REACH = "public.rust_ca_policy_impact_reach(bigint,bigint,text,text[])"
CA_PROMOTE = "public.ca_policy_promote(bigint,bigint)"
CA_APPEND = "public.ca_signin_log_append(jsonb)"
CA_PRUNE = "public.ca_signin_log_prune(integer)"
CA_COVERAGE = "public.ca_coverage_report()"
CA_GUARD = "public.ca_lockout_guard(text,text,jsonb,jsonb,jsonb)"
CA_REVALIDATE = "public.ca_revalidate_active_lockout_policies()"
CA_RAW = f"{CA_IMPACT}, {CA_PROMOTE}, {CA_APPEND}, {CA_PRUNE}, {CA_COVERAGE}"
EAS_ARGS = "(bigint,bigint,text,bigint,bigint,bigint,text,numeric,numeric,numeric)"
EAS_BOUND = "public.eas_partnership_apply_bound" + EAS_ARGS
EAS_TRANSITION = "public.eas_partnership_transition" + EAS_ARGS
EAS_APPLY = "public.eas_partnership_apply(bigint,bigint,text,bigint,bigint)"
EAS_SOURCE_FAILURE = "V036 requires the V035 partnership status and wipe guard"
EAS_EVIDENCE_FAILURE = "V036 requires intact EAS evidence, grants and isolation"
EAS_SHAPE_FAILURE = "V036 requires exact EAS enrollment and activation constraints"
APPEND_FAILURE = (
    "V036 IMAP APPEND Message-ID metadata differs from the installed ledger"
)
BANK_IMPORT = (
    "public.erp_bank_statement_import(bigint,bigint,text,date,bigint,text,text,bigint)"
)
ALLOCATION_INDEX = "erp_bank_statement_full_invoice_uidx"
ERP_FAILURE = "V036 requires the ERP allocation indexes, isolation and migration guards"
DRIVE_FAILURE = "V036 requires isolated Drive data and exact retention triggers"
ACL_FAILURE = "V036 unexpected owner, settings or privileges"
DEFINER_PREFLIGHT = (
    "schema owner preflight failed: non-extension SECURITY DEFINER function(s) have "
    "PUBLIC EXECUTE or unpinned search_path: "
)
CA_IMPACT_PREFLIGHT_FAILURE = DEFINER_PREFLIGHT + CA_IMPACT.removeprefix("public.")
BATCH_PREFLIGHT_FAILURE = DEFINER_PREFLIGHT + BATCH.removeprefix("public.")
OCCURRENCE_PREFLIGHT_FAILURE = DEFINER_PREFLIGHT + OCCURRENCE.removeprefix(
    "public."
).replace("timestamptz", "timestamp with time zone")
QUEUE_FAILURE = (
    "V036 requires persistent queues, matching defaults and an available outbound ID"
)
SEQUENCE = "public.outbound_queue_id_seq"
GRANTS = (
    (ROOT / "scripts/provision-roles.sql")
    .read_text(encoding="utf-8")
    .split(LOCAL_PASS)[1]
)
INSPECT = (ROOT / "server/crates/pg/src/operator/schema/ownership.sql").read_text(
    encoding="utf-8"
)

PARAMETER_ACL = """
    SELECT p.parname, g.grantor, g.grantee, g.privilege_type, g.is_grantable
      FROM pg_catalog.pg_parameter_acl p, LATERAL pg_catalog.aclexplode(p.paracl) g
     WHERE p.parname IN ('app.drive_protection_write','app.smtp_moderation_replay',
                         'app.smtp_submission_phase','app.smtp_vacation_creates')
"""


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def check_parameter_bootstrap(dsn, owner):
    # The normal cluster bootstrap runs before this fixture. Replay only
    # its parameter grants inside a rollback, never its role/password DDL.
    cluster = (
        (ROOT / "scripts/provision-roles.sql")
        .read_text(encoding="utf-8")
        .split(LOCAL_PASS)[0]
    )
    start = cluster.index("-- Begin function parameter grants.")
    grants = cluster[start : cluster.index("-- End function parameter grants.", start)]
    sql(
        dsn,
        f"""
        BEGIN;
        CREATE TEMP TABLE prior_parameter_grants ON COMMIT DROP AS {PARAMETER_ACL};
        {grants}
        {grants}
        DO $verify$
        BEGIN
            IF EXISTS (
                (TABLE pg_temp.prior_parameter_grants EXCEPT {PARAMETER_ACL})
                UNION ALL
                ({PARAMETER_ACL} EXCEPT TABLE pg_temp.prior_parameter_grants)
            ) THEN RAISE EXCEPTION 'cluster parameter grants changed on replay'; END IF;
        END $verify$;
        ROLLBACK;
    """,
    )
    require(
        sql(
            owner,
            f"""
        SELECT current_user=session_user AND current_user='setjoin_owner'
          AND NOT (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname=current_user)
          AND (SELECT count(DISTINCT parname)=4 FROM ({PARAMETER_ACL}) a
                WHERE grantee=current_user::regrole AND privilege_type='SET')
          AND NOT EXISTS (SELECT FROM ({PARAMETER_ACL}) a
                WHERE grantee IN ('setjoin_app'::regrole::oid,'setjoin_worker'::regrole::oid,0::oid)
                   OR (grantee=current_user::regrole AND (privilege_type<>'SET' OR is_grantable)))
    """,
        )
        == "t",
        "requires the dedicated owner-only function parameter grants",
    )


# Distinct MIME keys ensure no queue, message or attachment can mask a missing
# approval root. Keep the protected run separate from the unfenced COPY probe.
SEED = """
INSERT INTO public.domains (id,name,is_local) VALUES (73600,'v036.invalid',true);
INSERT INTO public.users (id,username,domain_id,email,display_name,enabled) VALUES
    (73601,'sender',73600,'sender@v036.invalid','Sender',true),
    (73602,'holder',73600,'holder@v036.invalid','Holder',true),
    (73603,'journal',73600,'journal@v036.invalid','Journal',true);
INSERT INTO public.mailboxes (id,user_id,domain_id,email,display_name,type,is_primary)
SELECT id+10,id,domain_id,email,display_name,'personal',true FROM public.users
WHERE domain_id=73600 AND id IN (73601,73602,73603);

-- CA-1 C4/C5 distinguish blocked sign-ins, distinct people and all outcomes.
INSERT INTO public.user_group_members(user_id,group_id)
VALUES (73601,75600),(73602,75600),(73603,75600);
INSERT INTO public.conditional_access_policies(id,priority,name,state,scope_type,scope_target,actions)
VALUES (75601,75601,'V036 scoped block','report_only','group','75600','{"action":"block"}');
INSERT INTO public.ca_signin_log(user_id,matched_policy_id,decision,would_decision,report_only)
SELECT actor,75601,'allow',outcome,true FROM (VALUES
    (73602,'block'),(73602,'block'),(73603,'block'),(73603,'block'),(73601,'step_up')
) AS events(actor,outcome);
INSERT INTO public.conditional_access_policies(id,priority,name,state,deleted_at) VALUES
    (75607,75600,'V035 own history','on',NULL),
    (75608,75608,'V035 disabled','off',NULL),
    (75609,75609,'V035 tombstone','on',now()),
    (75610,75610,'V035 empty history','report_only',NULL);
INSERT INTO public.ca_signin_log(user_id,matched_policy_id,decision,would_decision,report_only)
VALUES (73602,75607,'allow','block',true);

-- Identity IDs have an independent namespace. An alias can share the
-- owner's numeric suffix, or even repeat their primary address.
INSERT INTO public.users(id,username,domain_id,email,display_name,enabled)
VALUES (73604,'submit',73600,'submit@v036.invalid','Submitter',true);
INSERT INTO public.mailboxes(id,user_id,domain_id,email,display_name,type,is_primary)
VALUES (73614,73604,73600,'submit@v036.invalid','Submitter','personal',true),
       (74502,NULL,73600,'team@v036.invalid','Team','personal',false);
INSERT INTO public.aliases(id,mailbox_id,domain_id,email)
VALUES (73604,73614,73600,'selector@v036.invalid'),(73605,73614,73600,'submit@v036.invalid');
INSERT INTO public.mailbox_delegates(mailbox_id,user_id,permission,granted_by)
VALUES (73614,73603,'read',73604),(74502,73604,'send_as',73602),(74502,73604,'full_access',73602);

-- Two equal wire headers are separate live messages. Only the persisted
-- ID, receipt timestamp and header can identify a saved draft's parent.
INSERT INTO public.messages
    (id,mailbox_id,folder_id,message_id,from_addr,thread_id,raw_ref,size_bytes,received_at,
     is_draft,submission_handed_off,in_reply_to,reply_parent_id,reply_parent_received_at)
SELECT n,73614,public.get_tag_id(CASE WHEN n<75103 THEN 'Inbox' ELSE 'Drafts' END,73614),
       CASE WHEN n<75103 THEN '<parent@v036.invalid>' ELSE '<draft-'||n||'@v036.invalid>' END,
       'submit@v036.invalid','reply','reply-'||n,10,now(),n>=75103,false,
       CASE WHEN n>=75103 THEN '<parent@v036.invalid>' END,
       CASE WHEN n>=75103 THEN 75101 END,
       CASE WHEN n=75103 THEN now() WHEN n=75104 THEN now()-interval '1 day' END
  FROM generate_series(75101,75104) n;
INSERT INTO public.messages
    (id,mailbox_id,folder_id,message_id,subject,from_addr,to_addrs,cc_addrs,bcc_addrs,
     size_bytes,thread_id,raw_ref,received_at,is_draft,submission_handed_off)
SELECT n,mb,public.get_tag_id('Drafts',mb),'<schedule-'||n||'@v036.invalid>','Scheduled',
       CASE WHEN mb=74502 THEN 'team@v036.invalid' WHEN n IN (75112,75114,75119)
            THEN 'selector@v036.invalid' ELSE 'submit@v036.invalid' END,
       '[{"email":"reader@outside.invalid"}]','[]','[]',10,'schedule-'||n,
       CASE WHEN mb=74502 THEN 'From: team@v036.invalid'||chr(10)||'Subject: Schedule'||chr(10)||chr(10)||'body'
            ELSE 'wire-'||n END,now(),true,false
  FROM (SELECT n,CASE WHEN n>=75120 THEN 74502 ELSE 73614 END AS mb FROM generate_series(75110,75121) n) drafts;
INSERT INTO public.message_tags(message_id,received_at,tag_id,added_by,is_primary)
SELECT id,received_at,folder_id,'user',true FROM public.messages
 WHERE (mailbox_id=73614 AND id BETWEEN 75101 AND 75119)
    OR (mailbox_id=74502 AND id IN (75120,75121));

-- Direct fixture IDs give independent expectations for cached root, child
-- and foreign matches. Keep the historical state away from the default 0.
INSERT INTO public.tags(id,mailbox_id,name,parent_id,sort_order) VALUES
    (74601,73611,'V036 tree root',NULL,1),
    (74602,73611,'V036 tree child',74601,2),
    (74603,73612,'V036 tree foreign',NULL,3);
-- Keep an ordinary labelled Inbox message, an independently archived
-- whole-map message and a foreign control on the old schema.
INSERT INTO public.tags(id,mailbox_id,name) VALUES
    (74611,73611,'Retained'),(74612,73611,'Retired'),(74613,73611,'Recent');
INSERT INTO public.messages(id,mailbox_id,folder_id,imap_uid,message_id,from_addr,thread_id,raw_ref,size_bytes)
SELECT k,mb,public.get_tag_id('Inbox',mb),uid,'archive-'||k,'outside@v036.invalid',
       'archive-'||k,'archive-'||k,10
  FROM (VALUES (74701,73611,91),(74702,73611,92),(74703,73612,93)) AS fixture(k,mb,uid);
INSERT INTO public.message_tags(message_id,received_at,tag_id,is_primary,imap_uid)
SELECT id,received_at,folder_id,true,imap_uid FROM public.messages
 WHERE (mailbox_id,id) IN ((73611,74701),(73611,74702),(73612,74703));
INSERT INTO public.message_tags(message_id,received_at,tag_id,is_primary)
SELECT m.id,m.received_at,t.id,false FROM public.messages m
  JOIN public.tags t ON t.mailbox_id=m.mailbox_id AND t.id IN (74611,74612)
 WHERE m.mailbox_id=73611 AND m.id=74701;

UPDATE public.mailboxes SET jmap_mailbox_state=37,used_bytes=20 WHERE id=73611 AND user_id=73601;

-- RFC 7162 applies to the disappearing location independently of JMAP's
-- creation. A V035 recovery recorded Inbox at state 2 (MODSEQ 3). Later
-- operations recorded a different UID. Also retain incomplete evidence.
INSERT INTO public.tags(mailbox_id,name) VALUES (73613,'Kept');
INSERT INTO public.messages
    (mailbox_id,folder_id,imap_uid,message_id,from_addr,thread_id,raw_ref,size_bytes)
VALUES (73613,public.get_tag_id('Sent',73613),701,'<recover@v036.invalid>',
        'journal@v036.invalid','journal','recovery-source',60);
INSERT INTO public.message_tags(message_id,received_at,tag_id,is_primary,imap_uid)
SELECT m.id,m.received_at,t.id,true,CASE WHEN t.name='Sent' THEN 73 ELSE 75 END
  FROM public.messages m JOIN public.tags t ON t.mailbox_id=m.mailbox_id
 WHERE m.mailbox_id=73613 AND m.message_id='<recover@v036.invalid>' AND t.name IN ('Sent','Kept')
 ORDER BY t.name DESC;
UPDATE public.mailboxes SET used_bytes=60,jmap_email_state=5 WHERE id=73613 AND user_id=73603;
INSERT INTO public.jmap_changes_journal(mailbox_id,state_seq,entity_id,op,collection_id,imap_uid)
SELECT t.mailbox_id,j.state,j.entity,j.op,t.id,j.uid FROM (VALUES
    (1,73901,'destroyed','Sent',501), (2,73901,'created','Inbox',501),
    (3,73901,'updated','Inbox',902), (5,73901,'destroyed','Inbox',902),
    (3,73902,'created','Sent',502), (3,73903,'created','Sent',NULL),
    (4,73904,'created','Trash',504), (4,73905,'created','Sent',505),
    (4,73906,'created','Sent',506), (4,73907,'created','Sent',507)
) j(state,entity,op,folder,uid)
JOIN public.tags t ON t.mailbox_id=73613 AND t.name=j.folder;
INSERT INTO public.imap_membership_uid_ledger
    (tag_id,imap_uid,message_id,received_at,active,retired_at,retired_modseq)
SELECT t.id,l.uid,l.entity,now(),false,now(),l.modseq FROM (VALUES
    ('Sent',101,73901,3), ('Kept',108,73901,3), ('Sent',102,73902,5),
    ('Sent',103,73903,4), ('Sent',104,73904,5), ('Sent',106,73906,NULL),
    ('Sent',107,73907,5)
) l(folder,uid,entity,modseq)
JOIN public.tags t ON t.mailbox_id=73613 AND t.name=l.folder;

-- An existing send-as selector may have a different external blind copy
-- from the visible envelope recipient, even with the same lowercased address.
INSERT INTO public.mailboxes
    (id,user_id,domain_id,email,display_name,type,is_primary,message_copy_for_sent_as_enabled,
     message_copy_for_send_on_behalf_enabled)
VALUES (74501,NULL,73600,'shared@v036.invalid','Shared','personal',false,true,true);
INSERT INTO public.mailbox_delegates(mailbox_id,user_id,permission,granted_by)
VALUES (74501,73601,'send_as',73602);
INSERT INTO public.aliases(mailbox_id,domain_id,email,bcc_send)
VALUES (74501,73600,'as@v036.invalid','Archive@Z.TEST');

-- Two companies share a statement reference but never an invoice. Leave
-- the tenant disabled across the actual migration and all role replays.
INSERT INTO public.erp_tenant_settings(tenant_id) VALUES (73600);
INSERT INTO public.erp_companies(tenant_id,company_id,code,name,currency_code)
VALUES (73600,74401,'A','Company A','CNY'),(73600,74402,'B','Company B','CNY');
INSERT INTO public.erp_company_memberships(tenant_id,company_id,user_id,role_key,granted_by)
VALUES (73600,74401,73601,'company_admin',73602);
INSERT INTO public.erp_parties
    (tenant_id,company_id,party_id,code,legal_name,is_customer,is_vendor,currency_code)
VALUES (73600,74401,74411,'P','A customer',true,false,'CNY'),
       (73600,74402,74412,'P','B customer',true,false,'CNY');
INSERT INTO public.erp_invoices
    (tenant_id,company_id,invoice_id,invoice_number,invoice_kind,party_id,currency_code,total_minor,state)
VALUES (73600,74401,74421,'I1','customer_invoice',74411,'CNY',100,'posted'),
       (73600,74401,74422,'I2','customer_invoice',74411,'CNY',100,'posted'),
       (73600,74402,74423,'I1','customer_invoice',74412,'CNY',100,'posted');
INSERT INTO public.erp_bank_statements
    (tenant_id,company_id,statement_id,external_ref,statement_date,amount_minor,currency_code,
     format_kind,reconciled_invoice_id)
VALUES (73600,74401,74431,'R1','2024-03-01',100,'CNY','csv',74421),
       (73600,74401,74432,'R2','2024-03-01',100,'CNY','csv',74422),
       (73600,74402,74433,'R1','2024-03-01',100,'CNY','csv',74423),
       (73600,74401,74434,'R3','2024-03-01',100,'CNY','csv',NULL),
       (73600,74401,74435,'R4','2024-03-01',100,'CNY','csv',NULL);
-- V035 permitted an empty frozen batch and a mapping to a nonlocal party.
-- They must survive intact but cannot progress into cutover.
INSERT INTO public.erp_migration_batches(tenant_id,company_id,batch_id,source_ref,created_by)
VALUES (73600,74401,74441,'empty',73601),(73600,74401,74442,'wrong-party',73601);
INSERT INTO public.erp_migration_mappings(tenant_id,company_id,batch_id,entity_kind,legacy_id,target_id)
VALUES (73600,74401,74442,'party','P',74412);
UPDATE public.erp_migration_batches SET state='frozen'
 WHERE tenant_id=73600 AND company_id=74401 AND batch_id IN (74441,74442);
INSERT INTO public.erp_consolidation_groups
    (tenant_id,company_id,group_id,group_code,currency_code,owner_user_id)
VALUES (73600,74401,74451,'FX','CNY',73601),(73600,74402,74452,'FX','USD',73602),
       (73600,74401,74453,'MAIN','CNY',73601),(73600,74402,74454,'MAIN','CNY',73602);

INSERT INTO public.outbound_queue_hot
    (mailbox_id,message_id,from_addr,rcpt_addrs,raw_ref,dedup_key)
VALUES (73611,'v036-hot','sender@v036.invalid',ARRAY['to@outside.invalid'],
        'blobs/'||repeat('a',64),'v036-hot');
INSERT INTO public.outbound_queue
    (mailbox_id,message_id,from_addr,rcpt_addrs,raw_ref,dedup_key)
VALUES (73611,'v036-cold','sender@v036.invalid',ARRAY['to@outside.invalid'],
        'blobs/'||repeat('b',64),'v036-cold');

-- The old sender could lose its final response or the local settlement.
-- Keep a rejected prefix lookalike and a terminal control alongside those rows.
INSERT INTO public.outbound_queue
    (mailbox_id,message_id,from_addr,rcpt_addrs,raw_ref,dedup_key,status,
     attempt_count,last_error,delivered_at)
SELECT 73611,k,'sender@v036.invalid',ARRAY['first@outside.invalid','next@outside.invalid'],
       'legacy/'||k,k,s,n,e,at_time
  FROM (VALUES
    ('v036-sending','sending',0,'connection interrupted',NULL::timestamptz),
    ('v036-reset','pending',0,'reset by startup_recovery after crash',NULL),
    ('v036-failed','deferred',0,'failed to mark delivered',NULL),
    ('v036-detail','deferred',3,'failed to mark delivered: stale response','2025-02-03 04:05Z'),
    ('v036-ordinary','deferred',1,'failed to mark deliveredness',NULL),
    ('v036-terminal','delivered',2,'failed to mark delivered: prior attempt','2025-03-04 05:06Z')
  ) AS evidence(k,s,n,e,at_time);

-- Historical devices include an offered renewal, permanent revocation
-- without a wipe and every retained stage of an administrative wipe.
INSERT INTO public.devices(id,user_id,fingerprint,enroll_state) OVERRIDING SYSTEM VALUE
SELECT n,73601,'v036-device-'||n,'approved' FROM generate_series(73801,73809) n;
INSERT INTO public.eas_device_partnerships
    (tenant_id,mailbox_id,user_id,device_id,policy_key,policy_key_generation,policy_status,
     grant_generation,last_sync_at,revoked_at,wipe_state,wipe_requested_by,wipe_requested_at)
SELECT 73600,73611,73601,d.id,v.key,v.key,v.status,v.generation,
       CASE WHEN d.id=73802 THEN now()-interval '2 days' END,
       CASE WHEN v.status='revoked' THEN now()-interval '1 day' END,
       CASE WHEN d.id>=73805 THEN 'pending' ELSE 'none' END,
       CASE WHEN d.id>=73805 THEN 73602 END,
       CASE WHEN d.id>=73805 THEN now()-interval '20 hours' END
  FROM (VALUES (73801,1,'offered',1),(73802,2,'active',2),(73803,3,'offered',3),
               (73804,1,'revoked',2),(73805,2,'revoked',3),(73806,2,'revoked',3),
               (73807,2,'revoked',3),(73808,2,'revoked',3)) v(id,key,status,generation)
  JOIN public.devices d ON d.id=v.id AND d.user_id=73601;

INSERT INTO public.addressbooks(id,mailbox_id,name)
VALUES (73631,73611,'Local'),(73632,73612,'Other');
INSERT INTO public.contacts(id,addressbook_id,vcard_uid,display_name)
SELECT n,73631,'card-'||n,'Same name' FROM generate_series(73703,73701,-1) n ORDER BY n DESC;
INSERT INTO public.contacts(id,addressbook_id,vcard_uid,display_name)
VALUES (73700,73632,'foreign','Same name'),(73704,73631,'first','A');

-- Model a V035 global branch shared across two GXP spaces. The Chat
-- attachment belongs only to its ordinary Drive satellite. Rollout stays off.
INSERT INTO public.chat_channels
    (id,kind,name,created_by,classification,retention_days,worm_mode,change_seq)
OVERRIDING SYSTEM VALUE VALUES (73640,'channel','Drive satellite',73601,'gxp',90,'compliance',1);
INSERT INTO public.chat_channel_members(channel_id,user_id,role) VALUES (73640,73601,'owner');
INSERT INTO public.chat_messages(id,channel_id,seq,author_id,body)
OVERRIDING SYSTEM VALUE VALUES (73649,73640,1,73601,'attachment');
INSERT INTO public.drive_spaces
    (id,name,owner_user_id,classification,retention_days,worm_mode,chat_channel_id)
OVERRIDING SYSTEM VALUE VALUES
    (73641,'Long',73601,'gxp',90,'governance',NULL),
    (73642,'Strict',73601,'gxp',30,'compliance',NULL),
    (73643,'Chat',73601,'regular',NULL,NULL,73640);
INSERT INTO public.drive_nodes(id,space_id,kind,name,created_by) OVERRIDING SYSTEM VALUE
SELECT s.id+10,s.id,'file','file.bin',s.owner_user_id FROM public.drive_spaces s
 WHERE s.owner_user_id=73601 AND s.id IN (73641,73642,73643);
INSERT INTO public.drive_files(node_id,space_id,size_bytes)
SELECT n.id,n.space_id,10 FROM public.drive_nodes n
 WHERE n.created_by=73601 AND n.space_id IN (73641,73642,73643);
INSERT INTO public.drive_file_versions
    (id,file_node_id,space_id,content_sha256,size_bytes,author_user_id,created_at)
OVERRIDING SYSTEM VALUE
SELECT v.id,v.space+10,v.space,repeat(v.digest,64),10,s.owner_user_id,now()-v.age*interval '1 day'
  FROM (VALUES (73661,73641,'1',0),(73662,73642,'1',0),(73663,73641,'2',0),
               (73664,73641,'3',0),(73665,73642,'4',0),(73666,73642,'5',100),
               (73667,73643,'7',0),(73668,73642,'1',0),(73669,73641,'9',0),
               (73670,73641,'8',0),(73671,73643,'8',0),
               (73672,73641,'0',0),(73673,73643,'0',0))
       AS v(id,space,digest,age)
  JOIN public.drive_spaces s ON s.id=v.space AND s.owner_user_id=73601;
INSERT INTO public.drive_chunks(scope_key,sha256,size_bytes,storage_ref,retain_until,worm_applied_until)
SELECT scope,repeat(digest,64),10,'drive/'||scope||'/'||repeat(digest,64),
       now()+term*interval '1 day',
       CASE WHEN digest='9' THEN 'infinity'::timestamptz ELSE now()+proof*interval '1 day' END
  FROM (VALUES ('g','1',40,120),('g','2',10,10),('g','3',90,90),('g','4',NULL,NULL),
               ('g','5',-15,-15),('g','6',10,10),('g','7',45,45),('s73642','1',55,55),
               ('g','9',95,NULL),('g','8',90,91),('g','0',90,90)) AS keys(scope,digest,term,proof);
INSERT INTO public.drive_version_chunks(version_id,ordinal,scope_key,chunk_sha256)
SELECT v.id,0,CASE WHEN v.id=73668 THEN 's73642' ELSE 'g' END,v.content_sha256
  FROM public.drive_file_versions v
 WHERE v.author_user_id=73601 AND v.id BETWEEN 73661 AND 73673;
INSERT INTO public.drive_version_chunks(version_id,stream,ordinal,scope_key,chunk_sha256)
VALUES (73662,'preview',0,'g',repeat('6',64));
-- Revision 73671 is attached. Revision 73673 of the same file is not.
-- Both share their respective digests with 90-day Drive governance records.
INSERT INTO public.chat_message_attachments(channel_id,message_id,file_node_id,version_id,filename,size_bytes,ordinal)
VALUES (73640,73649,73653,73667,'file.bin',10,0),(73640,73649,73653,73671,'mixed.bin',10,1);

INSERT INTO public.calendars(id,mailbox_id,name)
VALUES (73621,73611,'Subscribed'),(73622,73612,'Mismatched'),(73623,73611,'Ordinary');
INSERT INTO public.calendar_subscriptions(user_id,calendar_id,url,etag,last_modified,updated_at)
SELECT 73601,c.id,'https://v036.invalid/'||c.id,'feed-validator','remote-time','2001-01-01 00:00Z'
FROM public.calendars c WHERE c.id IN (73621,73622);
INSERT INTO public.calendar_events(calendar_id,uid,title,etag,start_at,end_at)
SELECT c.id,'event-'||c.id,'Existing event',NULL,'2024-01-01 09:00Z','2024-01-01 10:00Z'
FROM public.calendars c WHERE c.id IN (73621,73622,73623);

-- Independent, stored V035 rows. The fourth calendar has no subscription.
-- Both live exceptions also have EXDATEs. July 4 is a pure exclusion.
INSERT INTO public.calendars(id,mailbox_id,name,timezone)
VALUES (73624,73613,'Stored series','Europe/London'),(73625,73612,'Foreign series','Europe/London');
INSERT INTO public.calendar_events
    (id,calendar_id,uid,title,start_at,end_at,timezone,rrule,transp,exdate,etag)
SELECT id,cal,key,key,'2026-07-01 09:00Z','2026-07-01 10:00Z','Europe/London',
       'FREQ=DAILY;COUNT=4',opacity,dates,key||'-master'
FROM (VALUES
    (74801,73624,'busy-master','OPAQUE',ARRAY['2026-07-02 09:00Z','2026-07-04 09:00Z']::timestamptz[]),
    (74803,73624,'free-master','TRANSPARENT',ARRAY['2026-07-02 09:00Z']::timestamptz[]),
    (74805,73624,'new-move','OPAQUE',NULL),
    (74806,73625,'busy-master','OPAQUE',NULL)
) AS masters(id,cal,key,opacity,dates);
INSERT INTO public.calendar_events
    (id,calendar_id,uid,title,start_at,end_at,timezone,transp,recurrence_override,parent_event_uid,etag)
SELECT id,73624,key,key,'2026-07-02 10:00Z','2026-07-02 11:00Z','Europe/London',
       opacity,'2026-07-02 09:00Z',key,key||'-move'
FROM (VALUES (74802,'busy-master','TRANSPARENT'),(74804,'free-master','OPAQUE')) AS moved(id,key,opacity);

INSERT INTO public.blobs (sha256,minio_ref,size_bytes)
SELECT repeat(k,64),'blobs/'||repeat(k,64),10 FROM unnest(ARRAY['c','d','e','f']) k;
INSERT INTO public.approval_requests
    (consumer_type,requester_user_id,subject,payload,status,approver_kind,
     approver_ref,expires_at,domain_id)
SELECT 'mail.external_send',73601,'V036 '||s,jsonb_build_object('p_raw_ref',repeat(k,64)),
       s,'user',73602,now()+interval '1 day',73600
FROM (VALUES ('pending','c'),('approved','d'),('denied','e')) AS a(s,k);

-- V035 stored untagged deletion receipts under both historical algorithms.
INSERT INTO public.exchange_assessment_receipts
    (kind,subject_digest,receipt,signature_algorithm,signing_key_id,signature,created_by)
SELECT 'deletion',repeat(digit,64),'{}',alg,'historical',decode(repeat('ab',size),'hex'),73601
FROM (VALUES ('a','ed25519',64),('b','sm2',512)) old(digit,alg,size);

INSERT INTO public.tags (mailbox_id,name) VALUES (73611,'Copy target');
INSERT INTO public.messages
    (mailbox_id,folder_id,imap_uid,message_id,from_addr,thread_id,raw_ref,
     size_bytes,has_attachments)
VALUES (73611,public.get_tag_id('Inbox',73611),7,'v036-source','from@outside.invalid',
        'v036-thread','v036-source-mime',10,true);
INSERT INTO public.message_tags (message_id,received_at,tag_id,is_primary,imap_uid)
SELECT id,received_at,folder_id,true,imap_uid FROM public.messages
WHERE mailbox_id=73611 AND message_id='v036-source';
INSERT INTO public.message_attachments
    (message_id,received_at,blob_sha256,filename,content_type,size_bytes)
SELECT id,received_at,repeat('f',64),'sample.txt','text/plain',10 FROM public.messages
WHERE mailbox_id=73611 AND message_id='v036-source';

-- An old APPEND retained a valid outer Message-ID only in its raw MIME.
-- Neither that header nor the body decoy may be projected during upgrade.
WITH legacy(wire) AS (VALUES (
    E'From: sender@v036.invalid\\r\\nTo: reader@v036.invalid\\r\\n' ||
    E'Date: Mon, 01 Jan 2024 09:00:00 +0000\\r\\nSubject: Before upgrade\\r\\n' ||
    E'Message-ID: <Legacy.Outer@v036.invalid>\\r\\nMIME-Version: 1.0\\r\\n' ||
    E'Content-Type: text/plain; charset=UTF-8\\r\\n\\r\\nMessage-ID: <Body@v036.invalid>\\r\\n'
))
INSERT INTO public.messages
    (mailbox_id,folder_id,imap_uid,message_id,from_addr,thread_id,raw_ref,body_text,subject,size_bytes)
SELECT 73611,t.id,8,'<append-8@setjoin.local>','','append-73611-'||t.id||'-8',
       'append-73611-'||t.id||'-8',legacy.wire,'Before upgrade',octet_length(legacy.wire)
  FROM legacy CROSS JOIN public.tags t
 WHERE t.mailbox_id=73611 AND t.id=public.get_tag_id('Inbox',73611);
INSERT INTO public.message_tags (message_id,received_at,tag_id,is_primary,imap_uid)
SELECT id,received_at,folder_id,true,imap_uid FROM public.messages
 WHERE mailbox_id=73611 AND message_id='<append-8@setjoin.local>';

-- #2126 and #2128. Keep both a missing IP and a non-null V035 conflict key.
INSERT INTO public.tls_rpt_sessions
    (id,policy_domain,policy_type,mx_host,mx_ip,result,session_count,report_uri,report_date)
VALUES (78101,'reports.invalid','sts','mx.reports.invalid','192.0.2.1','success',7,
        'mailto:tls@reports.invalid','2026-05-01'),
       (78102,'reports.invalid','tlsa','mx.reports.invalid',NULL,'validation-failure',4,
        'mailto:tls@reports.invalid','2026-05-01');
INSERT INTO public.dmarc_reports
    (id,domain,report_uri,begin_time,end_time,total_count,count_pass,created_at)
SELECT 78200+n,'reports.invalid','mailto:'||target||'@reports.invalid',
       now()-(5-n)*interval '1 day',now()-(4-n)*interval '1 day',n,n,now()-interval '2 hours'
  FROM (VALUES (1,'rua'),(2,'rua'),(3,'other')) AS period(n,target);

INSERT INTO public.migration_jobs (user_id,target_mailbox_id,source_type,status)
VALUES (73602,73612,'ews','completed');
INSERT INTO public.ews_cutover_heads
    (run_id,tenant_id,mailbox_id,holder_id,fence_epoch,authority_epoch,version_sha256)
SELECT id,73600,target_mailbox_id,user_id,1,1,decode(repeat('01',32),'hex')
FROM public.migration_jobs WHERE user_id=73602 AND target_mailbox_id=73612;
WITH binding AS (
    SELECT run_id,jsonb_build_object('run_id',run_id,'tenant_id',tenant_id,
           'mailbox_id',mailbox_id,'holder_id',holder_id) AS scope
    FROM public.ews_cutover_heads WHERE mailbox_id=73612 AND holder_id=73602
)
UPDATE public.migration_jobs j SET progress=jsonb_build_object('ewsFenceV2',
    jsonb_build_object(
        'version',jsonb_build_object('scope',b.scope,'fence_epoch',1,
                                     'sha256',array_fill(1,ARRAY[32])),
        'checkpoint',jsonb_build_object('scope',b.scope,'fence_epoch',1,
                                        'authority_epoch',1,'head',NULL)))
FROM binding b WHERE j.id=b.run_id AND j.user_id=73602 AND j.target_mailbox_id=73612;
"""


MAILBOX_SCOPE = """
    SET LOCAL app.current_user_id='73601';
    SET LOCAL app.current_mailbox_id='73611';
    SET LOCAL app.current_tenant_id='73600';
"""
ROOT_FILTER = """'{"name":"V036 tree","parentId":null}'::jsonb"""


def cached_root_query(app):
    # Keep the actual V035 token, including its wire type. A recomputed
    # counter alone would miss a preimage that already filters descendants.
    result = sql(
        app,
        f"""
        BEGIN;
        {MAILBOX_SCOPE}
        SELECT jsonb_build_array(m.jmap_mailbox_state, public.jmap_mailbox_query(m.id,{ROOT_FILTER}))
          FROM public.mailboxes m WHERE m.id=73611 AND m.user_id=73601;
        ROLLBACK;
        """,
    )
    counter, page = json.loads(result.splitlines()[-2])
    require(
        counter == 37
        and page["accountId"] == "73611"
        and page["state"] == str(counter)
        and page["ids"] == ["74601", "74602"]
        and page["total"] == 2,
        "expected a populated V035 root query containing the child",
    )
    return page["state"]


def exercise_root_query(app, old_token):
    sql(
        app,
        f"""
        BEGIN;
        {MAILBOX_SCOPE}
        DO $root$
        DECLARE
            legacy text := '{int(old_token)}';
            roots jsonb := {ROOT_FILTER};
            page jsonb := public.jmap_mailbox_query(73611,roots);
            token text := page->>'state';
            other jsonb;
        BEGIN
            IF token IS DISTINCT FROM 'root1-' || legacy
               OR token = legacy
               OR page IS DISTINCT FROM jsonb_build_object(
                    'accountId','73611','state',token,'canCalculateChanges',true,
                    'position',0,'total',1,'ids',jsonb_build_array('74601'))
               OR public.jmap_mailbox_query(73611,roots) IS DISTINCT FROM page THEN
                RAISE EXCEPTION 'unstable or incorrect root mailbox query';
            END IF;
            BEGIN
                PERFORM public.jmap_mailbox_query_changes(73611,roots,NULL,legacy);
                RAISE EXCEPTION 'old query retained a cached child';
            EXCEPTION WHEN SQLSTATE 'BZ011' THEN NULL;
            END;
            IF public.jmap_mailbox_query_changes(73611,roots,NULL,token)
               IS DISTINCT FROM jsonb_build_object('accountId','73611','oldQueryState',token,
                      'newQueryState',token,'added','[]'::jsonb,'removed','[]'::jsonb) THEN
                RAISE EXCEPTION 'a fresh root token must give an empty delta';
            END IF;
            FOR other IN SELECT * FROM (VALUES (roots-'parentId'),
                       (roots || jsonb_build_object('parentId','74601'))) AS filters(f)
            LOOP
                page := public.jmap_mailbox_query(73611,other);
                IF page->>'state' IS DISTINCT FROM legacy
                   OR page->'ids' IS DISTINCT FROM (CASE WHEN other ? 'parentId'
                      THEN jsonb_build_array('74602') ELSE jsonb_build_array('74601','74602') END)
                   OR public.jmap_mailbox_query_changes(73611,other,NULL,legacy)->>'newQueryState'
                      IS DISTINCT FROM legacy THEN
                    RAISE EXCEPTION 'ordinary mailbox query changed after upgrade';
                END IF;
            END LOOP;
            IF (SELECT m.jmap_mailbox_state::text FROM public.mailboxes m
                 WHERE m.id=73611 AND m.user_id=73601) IS DISTINCT FROM legacy THEN
                RAISE EXCEPTION 'root filter upgrade advanced the mailbox state';
            END IF;
        END $root$;
        ROLLBACK;
        """,
    )
    # A fresh app connection starts with no scope. The second target
    # belongs to another owner without any delegation to the first.
    sql(
        app,
        """
        BEGIN;
        DO $denied$
        DECLARE target bigint;
        BEGIN
            FOREACH target IN ARRAY ARRAY[73611,73612] LOOP
                IF target=73612 THEN
                    PERFORM set_config('app.current_user_id','73601',true),
                            set_config('app.current_mailbox_id','73611',true),
                            set_config('app.current_tenant_id','73600',true);
                END IF;
                BEGIN
                    PERFORM public.jmap_mailbox_query(target,'{"parentId":null}');
                    RAISE EXCEPTION 'unscoped mailbox query granted';
                EXCEPTION WHEN SQLSTATE 'BZ006' THEN NULL;
                END;
                BEGIN
                    PERFORM public.jmap_mailbox_query_changes(target,'{"parentId":null}');
                    RAISE EXCEPTION 'unscoped mailbox delta granted';
                EXCEPTION WHEN SQLSTATE 'BZ006' THEN NULL;
                END;
            END LOOP;
            BEGIN
                PERFORM public.identity_source_batch_begin(4,1,gen_random_uuid(),'{}','[]');
                RAISE EXCEPTION 'app staged an identity batch';
            EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
            END;
        END $denied$;
        ROLLBACK;
        """,
    )


# Reuse the original input, never reconstruct a retry from the upgraded inbox.
# Reacquire the lease on every attempt so long rehearsals remain deterministic.
AD_BEGIN = """
    DO $ad$
    DECLARE
        src bigint;
        gen bigint;
        instance uuid := '00000000-0000-4000-8000-000000000036';
        older uuid := '00000000-0000-4000-8000-000000000041';
        newer uuid := '00000000-0000-4000-8000-000000000042';
        cursor_41 jsonb := '{"usn":"41"}';
        entries jsonb := '[{"objectKey":"ad-41","immutableSubject":"e73ff49b-947a-41d5-857d-c1ab9fa96736",
            "payload":{"operation":"upsert","email":"ad-41@v036.invalid","displayName":"Historical AD",
                       "enabled":true,"cursorValue":"41"}}]';
        receipt jsonb;
    BEGIN
        SELECT id,generation INTO STRICT src,gen FROM public.identity_sources
         WHERE source_key='legacy:ad' AND kind='ad' AND state='active';
        IF public.identity_source_lease_acquire(src,gen,instance,60) IS NOT TRUE THEN
            RAISE EXCEPTION 'could not reacquire the AD fixture lease';
        END IF;
"""


def ad_evidence(worker):
    # Include full receipts, terminal entries, timestamps and both digests.
    return sql(
        worker,
        """
        SELECT jsonb_build_array(
            s.committed_cursor,s.committed_cursor_digest,s.pending_cursor,s.pending_cursor_digest,
            s.updated_at,s.last_success_at,
            (SELECT jsonb_agg(b ORDER BY b.batch_id) FROM public.identity_source_batches b
              WHERE b.source_id=s.id),
            (SELECT jsonb_agg(i ORDER BY i.batch_id,i.object_key) FROM public.identity_source_inbox i
              WHERE i.source_id=s.id),
            (SELECT jsonb_agg(e ORDER BY e.id) FROM public.identity_link_events e WHERE e.source_id=s.id),
            (SELECT jsonb_agg(l ORDER BY l.id) FROM public.identity_sync_log l WHERE l.source_id=s.id))
          FROM public.identity_sources s
         WHERE s.source_key='legacy:ad' AND s.kind='ad' AND s.state='active'
           AND s.committed_cursor='{"usn":"42"}' AND s.pending_cursor IS NULL
           AND s.pending_cursor_digest IS NULL AND s.committed_cursor_digest=digest(s.committed_cursor::text,'sha256')
        """,
    )


def seed_ad_history(worker):
    sql(
        worker,
        AD_BEGIN
        + """
            PERFORM public.identity_source_batch_begin(src,gen,older,cursor_41,entries,instance);
            receipt := public.identity_source_entry_apply(src,gen,older,'ad-41');
            IF receipt->>'state' IS DISTINCT FROM 'applied' THEN
                RAISE EXCEPTION 'V035 AD object did not apply';
            END IF;
            receipt := public.identity_source_batch_finish(src,gen,older,1,instance);
            IF receipt->'cursor' IS DISTINCT FROM cursor_41 THEN
                RAISE EXCEPTION 'V035 AD cursor 41 did not commit';
            END IF;
            PERFORM public.identity_source_batch_begin(src,gen,newer,'{"usn":"42"}','[]',instance);
            receipt := public.identity_source_batch_finish(src,gen,newer,0,instance);
            IF receipt->'cursor' IS DISTINCT FROM '{"usn":"42"}'::jsonb THEN
                RAISE EXCEPTION 'V035 AD cursor 42 did not commit';
            END IF;
        END $ad$;
        """,
    )
    evidence = ad_evidence(worker)
    batches, inbox, events, syncs = json.loads(evidence)[6:]
    require(
        [row["state"] for row in batches] == ["completed", "completed"]
        and [row["state"] for row in inbox] == ["applied"]
        and sum(e["action"] == "source_cursor_committed" for e in events) == 2
        and len(syncs) == 2,
        "missing V035 AD history",
    )
    return evidence


def exercise_ad_retry(worker, evidence):
    require(ad_evidence(worker) == evidence, "V035 AD evidence changed before replay")
    sql(
        worker,
        AD_BEGIN
        + """
            receipt := public.identity_source_batch_begin(src,gen,older,cursor_41,entries,instance);
            IF receipt IS DISTINCT FROM jsonb_build_object(
                'sourceId',src::text,'batchId',older,'generation',gen::text,'entries',1,'replayed',true)
               OR public.identity_source_batch_resume(src,gen,instance) IS DISTINCT FROM '{"found":false}'::jsonb THEN
                RAISE EXCEPTION 'completed AD page was staged again';
            END IF;
        END $ad$;
        """,
    )
    require(ad_evidence(worker) == evidence, "AD retry republished a stale cursor")
    sql(
        worker,
        AD_BEGIN
        + """
            BEGIN
                PERFORM public.identity_source_batch_begin(src,gen,older,cursor_41,
                    jsonb_set(entries,'{0,objectKey}','"replacement"'),instance);
                RAISE EXCEPTION 'completed AD page accepted a replacement key';
            EXCEPTION WHEN SQLSTATE 'BZ240' THEN NULL;
            END;
            BEGIN
                PERFORM public.identity_source_batch_begin(src,gen+1,older,cursor_41,entries,instance);
                RAISE EXCEPTION 'completed AD page accepted stale generation';
            EXCEPTION WHEN SQLSTATE 'BZ229' THEN NULL;
            END;
            BEGIN
                PERFORM public.identity_source_batch_begin(src,gen,older,cursor_41,entries,gen_random_uuid());
                RAISE EXCEPTION 'completed AD page accepted another process';
            EXCEPTION WHEN SQLSTATE 'BZ229' THEN NULL;
            END;
        END $ad$;
        """,
    )
    require(ad_evidence(worker) == evidence, "rejected AD retry changed history")


def exercise_batch_limits(worker, evidence):
    sql(
        worker,
        "BEGIN;"
        + AD_BEGIN
        + """
            SELECT jsonb_agg(jsonb_build_object('objectKey',n::text,'immutableSubject',n::text,'payload','{}'::jsonb)
                       ORDER BY n) INTO entries FROM generate_series(1,501) n;
            BEGIN
                PERFORM public.identity_source_batch_begin(src,gen,gen_random_uuid(),'{"usn":"43"}',entries,instance);
                RAISE EXCEPTION 'AD worker staged an oversized batch';
            EXCEPTION WHEN SQLSTATE 'BZ228' THEN NULL;
            END;
            receipt := public.identity_source_batch_begin(src,gen,gen_random_uuid(),'{"usn":"43"}',entries-500,instance);
            IF receipt->>'entries' IS DISTINCT FROM '500' OR
               (SELECT count(*) FROM public.identity_source_inbox i
                 WHERE i.source_id=src AND i.batch_id=(receipt->>'batchId')::uuid)<>500 THEN
                RAISE EXCEPTION 'AD worker did not stage all 500 entries';
            END IF;
            -- The SCIM worker definer still calls begin with five arguments.
            SELECT public.identity_source_scim_apply(s.id,s.generation,gen_random_uuid(),'scim-36',
                '{"operation":"upsert","email":"scim-36@v036.invalid","enabled":true}') INTO STRICT receipt
              FROM public.identity_sources s WHERE s.source_key='legacy:scim' AND s.kind='scim' AND s.state='active';
            IF receipt->>'state' IS DISTINCT FROM 'applied' OR receipt->>'cursorAdvanced' IS DISTINCT FROM 'true' THEN
                RAISE EXCEPTION 'worker SCIM entry point lost its default argument';
            END IF;
        END $ad$;
        ROLLBACK;
        """,
    )
    require(ad_evidence(worker) == evidence, "batch boundary probe leaked staged rows")


def archive_history(worker):
    return sql(
        worker,
        """
        SELECT jsonb_build_array(
            (SELECT jsonb_agg(jsonb_build_array(m.id,m.folder_id,mt.tag_id,mt.is_primary,mt.imap_uid)
                              ORDER BY m.id,mt.tag_id)
               FROM public.messages m JOIN public.message_tags mt
                 ON (mt.message_id,mt.received_at)=(m.id,m.received_at)
              WHERE (m.mailbox_id,m.id) IN ((73611,74701),(73611,74702),(73612,74703))),
            (SELECT jsonb_agg(jsonb_build_array(id,jmap_email_state,jmap_tag_state,used_bytes) ORDER BY id)
               FROM public.mailboxes WHERE (id,user_id) IN ((73611,73601),(73612,73602))),
            (SELECT jsonb_agg(j ORDER BY j.state_seq,j.entity_id) FROM public.jmap_changes_journal j
              WHERE j.datatype='email' AND j.mailbox_id=73611 AND j.entity_id IN (74701,74702)),
            (SELECT jsonb_agg(n ORDER BY n.id) FROM public.notify_intents n WHERE n.channel='tag:73611'))
        """,
    )


def seed_archive_history(app, worker):
    # Use the actual legacy reducer to produce a label without any primary.
    sql(
        app,
        "BEGIN;"
        + MAILBOX_SCOPE
        + """
        SELECT public.jmap_email_set_update(73611,'{"74702":{"mailboxIds":{"74611":true}}}');
        COMMIT;
        """,
    )
    history = archive_history(worker)
    rows = json.loads(history)[0]
    require(
        [row[0] for row in rows] == [74701, 74701, 74701, 74702, 74703]
        and [r[2] for r in rows[:3] if not r[3]] == [74611, 74612]
        and rows[3][2:4] == [74611, False]
        and rows[3][4] > 0,
        "V035 whole-map Archive must preserve a label without a primary",
    )
    return history


def exercise_archive(app, worker, history):
    require(archive_history(worker) == history, "upgrade changed Archive history")
    sql(
        app,
        "BEGIN;"
        + MAILBOX_SCOPE
        + """
        DO $archive$
        DECLARE
            inbox bigint := public.get_tag_id('Inbox',73611);
            remove_inbox jsonb := jsonb_build_object('mailboxIds/'||inbox,NULL);
            add_inbox jsonb := jsonb_build_object('mailboxIds/'||inbox,true);
            step record;
            result jsonb;
            old_uids jsonb;
            memberships record;
            before_mb record;
            after_mb record;
        BEGIN
            -- The current owner cannot use another mailbox's tag or message.
            BEGIN
                PERFORM public.jmap_email_set_update(73611,'{"74701":{"mailboxIds/74603":true}}');
                RAISE EXCEPTION 'Archive admitted a foreign tag';
            EXCEPTION WHEN SQLSTATE 'BZ002' THEN NULL;
            END;
            result := public.jmap_email_set_update(73611,jsonb_build_object('74703',remove_inbox));
            IF result->'notUpdated' IS DISTINCT FROM '{"74703":{"type":"notFound"}}'::jsonb
               OR result->>'newState' IS DISTINCT FROM result->>'oldState' THEN
                RAISE EXCEPTION 'Archive admitted a foreign message';
            END IF;
            FOR step IN SELECT * FROM (VALUES
                (1,74702,remove_inbox,ARRAY[74611]::bigint[],NULL::bigint,0),
                (2,74701,remove_inbox,ARRAY[74611,74612],74611,1),
                (3,74701,remove_inbox,ARRAY[74611,74612],74611,0),
                (4,74701,'{"mailboxIds/74612":null,"mailboxIds/74613":true}'::jsonb,ARRAY[74611,74613],74611,1),
                (5,74701,add_inbox,ARRAY[inbox,74611,74613],inbox,1),
                (6,74701,add_inbox,ARRAY[inbox,74611,74613],inbox,0)
            ) AS cases(ordinal,msg,patch,labels,primary_tag,delta) ORDER BY ordinal
            LOOP
                SELECT jmap_email_state,jmap_tag_state,used_bytes,
                       (SELECT count(*) FROM public.jmap_changes_journal j
                         WHERE j.mailbox_id=73611 AND j.datatype='email') AS journal
                  INTO STRICT before_mb
                  FROM public.mailboxes WHERE id=73611 AND user_id=73601;
                SELECT jsonb_agg(jsonb_build_array(m.folder_id,mt.tag_id,mt.imap_uid) ORDER BY mt.tag_id) INTO old_uids
                  FROM public.messages m JOIN public.message_tags mt
                    ON (mt.message_id,mt.received_at)=(m.id,m.received_at)
                 WHERE m.mailbox_id=73611 AND m.id=step.msg;
                result := public.jmap_email_set_update(73611,jsonb_build_object(step.msg::text,step.patch));
                SELECT jmap_email_state,jmap_tag_state,used_bytes,
                       (SELECT count(*) FROM public.jmap_changes_journal j
                         WHERE j.mailbox_id=73611 AND j.datatype='email') AS journal
                  INTO STRICT after_mb
                  FROM public.mailboxes WHERE id=73611 AND user_id=73601;
                SELECT m.folder_id,array_agg(mt.tag_id ORDER BY mt.tag_id) AS labels,
                       count(*) FILTER (WHERE mt.is_primary) AS primaries,
                       max(mt.tag_id) FILTER (WHERE mt.is_primary) AS primary_tag,
                       jsonb_agg(jsonb_build_array(m.folder_id,mt.tag_id,mt.imap_uid) ORDER BY mt.tag_id) AS uids
                  INTO STRICT memberships FROM public.messages m JOIN public.message_tags mt
                    ON (mt.message_id,mt.received_at)=(m.id,m.received_at)
                 WHERE m.mailbox_id=73611 AND m.id=step.msg GROUP BY m.folder_id;
                IF result IS DISTINCT FROM jsonb_build_object('accountId','73611',
                      'oldState',before_mb.jmap_email_state::text,'newState',after_mb.jmap_email_state::text,
                      'updated',jsonb_build_object(step.msg::text,NULL),'notUpdated','{}'::jsonb)
                   OR after_mb.jmap_email_state<>before_mb.jmap_email_state+step.delta
                   OR after_mb.jmap_tag_state<>before_mb.jmap_tag_state+step.delta
                   OR after_mb.used_bytes<>before_mb.used_bytes
                   OR after_mb.journal<>before_mb.journal+step.delta
                   OR memberships.labels IS DISTINCT FROM ARRAY(SELECT t FROM unnest(step.labels) t ORDER BY t)
                   OR memberships.primaries<>(step.primary_tag IS NOT NULL)::integer
                   OR memberships.primary_tag IS DISTINCT FROM step.primary_tag
                   OR (step.primary_tag IS NOT NULL AND memberships.folder_id IS DISTINCT FROM step.primary_tag)
                   OR (step.delta=0 AND memberships.uids IS DISTINCT FROM old_uids)
                   OR (SELECT count(*) FROM public.jmap_changes_journal j WHERE j.mailbox_id=73611
                         AND j.datatype='email' AND j.entity_id=step.msg AND j.op='updated'
                         AND j.state_seq>before_mb.jmap_email_state)<>step.delta THEN
                    RAISE EXCEPTION 'wrong Archive/Undo state or IMAP membership at step %',step.ordinal;
                END IF;
            END LOOP;
        END $archive$;
        ROLLBACK;
        """,
    )
    require(archive_history(worker) == history, "Archive probe left changes")


# Another source accepts the same batch UUID as the completed page. One
# object is applied before the upgrade, while the other still needs a worker.
OPEN_PAGE = """
    DO $page$
    DECLARE
        src bigint;
        gen bigint;
        instance uuid := '00000000-0000-4000-8000-000000000046';
        batch uuid := '00000000-0000-4000-8000-000000000041';
        remote jsonb := '{"usn":"71"}';
        entries jsonb := '[
            {"objectKey":"first","immutableSubject":"d4f80518-b071-4c09-b63d-05321fb74c21",
             "payload":{"operation":"upsert","email":"ad-open@v036.invalid","enabled":true,"cursorValue":"71"}},
            {"objectKey":"second","immutableSubject":"d4f80518-b071-4c09-b63d-05321fb74c22",
             "payload":{"operation":"upsert","email":"ad-pending@v036.invalid","enabled":true,"cursorValue":"71"}}
        ]';
        receipt jsonb;
    BEGIN
        SELECT id,generation INTO STRICT src,gen FROM public.identity_sources
         WHERE source_key='v036:open' AND kind='ad' AND state='active';
        IF public.identity_source_lease_acquire(src,gen,instance,60) IS NOT TRUE THEN
            RAISE EXCEPTION 'missing open AD page lease';
        END IF;
"""


def open_page_history(worker):
    # The heartbeat may change. No cursor, attempt or audit row may change.
    return sql(
        worker,
        """
        SELECT jsonb_build_array(
            s.generation,s.pending_cursor,s.pending_cursor_digest,s.updated_at,
            (SELECT jsonb_agg(b ORDER BY b.batch_id) FROM public.identity_source_batches b WHERE b.source_id=s.id),
            (SELECT jsonb_agg(i ORDER BY i.object_key) FROM public.identity_source_inbox i WHERE i.source_id=s.id),
            (SELECT jsonb_agg(e ORDER BY e.id) FROM public.identity_link_events e WHERE e.source_id=s.id),
            (SELECT jsonb_agg(l ORDER BY l.id) FROM public.identity_sync_log l WHERE l.source_id=s.id))
          FROM public.identity_sources s WHERE s.source_key='v036:open' AND s.state='active'
           AND s.pending_cursor='{"usn":"71"}' AND s.pending_cursor_digest=digest(s.pending_cursor::text,'sha256')
           AND s.committed_cursor IS NULL AND s.committed_cursor_digest IS NULL
        """,
    )


def seed_open_page(worker):
    sql(
        worker,
        """
        INSERT INTO public.identity_sources(id,source_key,display_name,kind,capabilities,state)
        SELECT 74661,'v036:open','V035 partial page',kind,capabilities,'active'
          FROM public.identity_sources WHERE source_key='legacy:ad';
        """
        + OPEN_PAGE
        + """
            PERFORM public.identity_source_batch_begin(src,gen,batch,remote,entries,instance);
            receipt := public.identity_source_entry_apply(src,gen,batch,'first');
            IF receipt->>'state' IS DISTINCT FROM 'applied' THEN
                RAISE EXCEPTION 'first AD entry did not apply before upgrade';
            END IF;
        END $page$;
        """,
    )
    history = open_page_history(worker)
    batches, inbox = json.loads(history)[4:6]
    status = [(r["object_key"], r["state"]) for r in inbox]
    require(
        len(batches) == 1
        and batches[0]["state"] == "draining"
        and batches[0]["entry_count"] == 2
        and status == [("first", "applied"), ("second", "pending")],
        "missing V035 partial AD page",
    )
    return history


def exercise_open_page(worker, history):
    require(open_page_history(worker) == history, "upgrade changed the open AD page")
    sql(
        worker,
        OPEN_PAGE
        + """
            BEGIN
                PERFORM public.identity_source_batch_begin(src,gen,batch,remote,
                    jsonb_set(entries,'{1,objectKey}','"substitute"'),instance);
                RAISE EXCEPTION 'open AD page accepted a substitute';
            EXCEPTION WHEN SQLSTATE 'BZ240' THEN NULL;
            END;
            BEGIN
                PERFORM public.identity_source_batch_begin(src,gen,batch,remote,
                    jsonb_build_array(entries->0,entries->0),instance);
                RAISE EXCEPTION 'open AD page accepted a duplicate';
            EXCEPTION WHEN SQLSTATE 'BZ240' THEN NULL;
            END;
            receipt := public.identity_source_batch_begin(src,gen,batch,remote,
                jsonb_build_array(entries->1,entries->0),instance);
            IF receipt IS DISTINCT FROM jsonb_build_object(
                 'sourceId',src::text,'batchId',batch,'generation',gen::text,'entries',2,'replayed',true)
               OR public.identity_source_batch_resume(src,gen,instance) IS DISTINCT FROM jsonb_build_object(
                 'found',true,'batchId',batch,'generation',gen::text,'entryCount',2,'objectKeys','["second"]'::jsonb)
            THEN RAISE EXCEPTION 'open AD replay changed the pending work list'; END IF;
        END $page$;
        """,
    )
    require(open_page_history(worker) == history, "retry changed AD page membership")


CALENDAR_SCOPE = """
    BEGIN;
    SET LOCAL TIME ZONE 'UTC';
    SET LOCAL app.current_user_id='73603';
    SET LOCAL app.current_mailbox_id='73613';
    SET LOCAL app.current_tenant_id='73600';
"""


def calendar_history(worker):
    # Read durable notify_intents outside the app's deny-all policy.
    # Include complete rows after committed edits, no-ops and refusals.
    result = sql(
        worker,
        """
        BEGIN;
        SET LOCAL TIME ZONE 'UTC';
        SELECT jsonb_build_object(
            'calendar',to_jsonb(c),
            'state',public.entity_state(c.mailbox_id,'CalendarEvent'),
            'events',(SELECT jsonb_object_agg(e.id::text,to_jsonb(e) ORDER BY e.id)
                        FROM public.calendar_events e WHERE e.calendar_id=c.id),
            'journal',(SELECT jsonb_agg(j ORDER BY j.state_seq,j.entity_id)
                         FROM public.jmap_changes_journal j
                        WHERE j.mailbox_id=c.mailbox_id AND j.datatype='CalendarEvent'
                          AND j.collection_id=c.id),
            'pushes',COALESCE((SELECT jsonb_agg(n ORDER BY n.id) FROM public.notify_intents n
                              WHERE n.channel='calendar:'||c.mailbox_id),'[]'::jsonb))
          FROM public.calendars c WHERE c.id=73624 AND c.mailbox_id=73613;
        COMMIT;
        """,
    )
    return json.loads(result.splitlines()[-2])


def calendar_call(app, statement):
    result = sql(app, CALENDAR_SCOPE + statement + "; COMMIT;")
    return json.loads(result.splitlines()[-2])


def check_stored_moves(app, worker, history, *, upgraded):
    require(calendar_history(worker) == history, "stored series changed before read")
    response = calendar_call(
        app,
        "SELECT public.jmap_calendar_event_get(73613,ARRAY[74801,74802,74803,74804,74806]::bigint[])",
    )
    events = {item["id"]: item for item in response["list"]}
    require(
        response["accountId"] == "73613"
        and response["state"] == str(history["state"])
        and response["notFound"] == ["74806"]
        and len(response["list"]) == 4,
        "personal calendar read escaped its mailbox or changed state",
    )
    key = "2026-07-02T10:00:00"
    for master, detached, original, moved in (
        ("74801", "74802", "busy", "free"),
        ("74803", "74804", "free", "busy"),
    ):
        patch = {
            "start": "2026-07-02T10:00:00+00:00",
            "end": "2026-07-02T11:00:00+00:00",
        }
        if upgraded:
            patch["freeBusyStatus"] = moved
        expected = {key: patch}
        if master == "74801":
            expected["2026-07-04T10:00:00"] = {"excluded": True}
        require(
            events[master]["freeBusyStatus"] == original
            and events[master]["recurrenceOverrides"] == expected
            and events[detached]["recurrenceId"] == key
            and events[detached]["freeBusyStatus"] == moved,
            f"wrong detached transparency on {master} (upgraded={upgraded})",
        )
    require(calendar_history(worker) == history, "calendar read changed evidence")


def replay_occurrence(app, worker, history):
    moved = next(
        e for e in history["events"].values() if e["parent_event_uid"] == "new-move"
    )
    status = "free" if moved["transp"] == "TRANSPARENT" else "busy"
    # Omission, including the default patch, preserves the stored snapshot.
    patch = json.dumps({"freeBusyStatus": status})
    for suffix in ("", f",'{patch}'"):
        receipt = calendar_call(
            app,
            "SELECT public.jmap_calendar_event_set_occurrence("
            f"73613,74805,'2026-07-02 09:00Z','this'{suffix})",
        )
        require(
            receipt
            == {
                "ok": True,
                "eventId": str(moved["id"]),
                "scope": "this",
                "newState": str(history["calendar"]["jmap_state"]),
                "invitePayload": None,
            }
            and calendar_history(worker) == history,
            "occurrence replay changed rows, ETags, sequence, journal or notifications",
        )

    current = calendar_call(
        app, "SELECT public.jmap_calendar_event_get(73613,ARRAY[74805]::bigint[])"
    )
    expected = {
        "start": "2026-07-02T10:00:00+00:00",
        "end": "2026-07-02T11:00:00+00:00",
    }
    if status == "free":
        expected["freeBusyStatus"] = "free"
    require(
        current["list"][0]["recurrenceOverrides"] == {"2026-07-02T10:00:00": expected}
        and calendar_history(worker) == history,
        "new override did not reflect the effective free/busy difference",
    )


def exercise_calendar(app, worker, history):
    check_stored_moves(app, worker, history, upgraded=True)
    sql(
        app,
        CALENDAR_SCOPE
        + """
        DO $denied$
        BEGIN
            BEGIN
                PERFORM public.jmap_calendar_event_set_occurrence(73613,74806,'2026-07-02 09:00Z','this','{}');
                RAISE EXCEPTION 'foreign calendar edit granted';
            EXCEPTION WHEN SQLSTATE 'BZ001' THEN NULL;
            END;
            BEGIN
                PERFORM public.jmap_calendar_event_set_occurrence(73613,74805,'2026-07-02 09:00Z','this','{}',73601);
                RAISE EXCEPTION 'forged occurrence actor granted';
            EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
            END;
            BEGIN
                PERFORM public.jmap_calendar_event_set_occurrence(
                    73613,74805,'2026-07-02 09:00Z','this','{}',73603,7,true);
                RAISE EXCEPTION 'app supplied worker sequence';
            EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
            END;
        END $denied$;
        COMMIT;
        """,
    )
    require(calendar_history(worker) == history, "refused calendar edit left effects")
    for action, patch, opacity in (
        (
            "created",
            '{"start":"2026-07-02T10:00Z","end":"2026-07-02T11:00Z","freeBusyStatus":"free"}',
            "TRANSPARENT",
        ),
        ("updated", '{"freeBusyStatus":"busy"}', "OPAQUE"),
    ):
        receipt = calendar_call(
            app,
            "SELECT public.jmap_calendar_event_set_occurrence("
            f"73613,74805,'2026-07-02 09:00Z','this','{patch}')",
        )
        after = calendar_history(worker)
        master = after["events"]["74805"]
        moved = after["events"][receipt["eventId"]]
        if action == "updated":
            previous = history["events"][receipt["eventId"]]
            require(moved["etag"] != previous["etag"], "unchanged occurrence ETag")
        require(
            receipt["ok"] is True
            and receipt["scope"] == "this"
            and receipt["invitePayload"] is None
            and receipt["newState"] == str(after["calendar"]["jmap_state"])
            and len(after["events"]) == 6
            and all(
                after["events"][key] == history["events"][key]
                for key in ("74801", "74802", "74803", "74804")
            )
            and master["transp"] == "OPAQUE"
            and master["exdate"] == ["2026-07-02T09:00:00+00:00"]
            and master["etag"] != history["events"]["74805"]["etag"]
            and moved["parent_event_uid"] == "new-move"
            and moved["etag"]
            and moved["jmap_state"] == (1 if action == "created" else 2)
            and moved["recurrence_override"] == "2026-07-02T09:00:00+00:00"
            and moved["start_at"] == "2026-07-02T10:00:00+00:00"
            and moved["end_at"] == "2026-07-02T11:00:00+00:00"
            and moved["transp"] == opacity
            and moved["sequence"] == (1 if action == "created" else 2),
            f"invalid {action} calendar override",
        )
        require(
            after["calendar"]["jmap_state"] == history["calendar"]["jmap_state"] + 1
            and after["state"] == history["state"] + 2
            and after["journal"][:-2] == history["journal"]
            and [(j["entity_id"], j["op"]) for j in after["journal"][-2:]]
            == [(74805, "updated"), (moved["id"], action)]
            and after["pushes"][:-1] == history["pushes"]
            and json.loads(after["pushes"][-1]["payload"])
            == {
                "event": "event_updated",
                "calendar_id": 73624,
                "event_id": moved["id"],
            },
            "calendar edit lost its exact journal or notification",
        )
        replay_occurrence(app, worker, after)
        history = after
    return history


SUBMISSION_SCOPE = """
    BEGIN;
    SET LOCAL TIME ZONE 'UTC';
    SET LOCAL app.current_tenant_id='73600';
    SET LOCAL app.current_user_id='73604';
    SET LOCAL app.current_mailbox_id='73614';
"""


def submission_history(worker, *, expect_upgrade=False):
    message = "to_jsonb(m)"
    if expect_upgrade:
        message = """jsonb_build_object('imap_append_message_id',NULL,
                      'imap_internal_date',NULL,'imap_internal_zone',NULL) || to_jsonb(m)"""
    return sql(
        worker,
        f"""
        SELECT jsonb_build_array(
            (SELECT jsonb_agg({message} ORDER BY m.id,m.received_at)
               FROM public.messages m WHERE m.mailbox_id IN (73614,74502)),
            (SELECT jsonb_agg(t ORDER BY t.message_id,t.received_at,t.tag_id)
               FROM public.messages m JOIN public.message_tags t
                 ON (t.message_id,t.received_at)=(m.id,m.received_at)
              WHERE m.mailbox_id IN (73614,74502)),
            (SELECT jsonb_agg(s ORDER BY s.id) FROM public.scheduled_actions s
              WHERE s.mailbox_id IN (73614,74502) AND s.action_kind='send'),
            (SELECT jsonb_agg(a ORDER BY a.id) FROM public.approval_requests a
              WHERE a.requester_user_id=73604 AND a.consumer_type='mail.external_send'),
            (SELECT jsonb_agg(jsonb_build_array(id,jmap_email_state,jmap_tag_state,used_bytes,sending_sent_today)
                              ORDER BY id) FROM public.mailboxes WHERE id IN (73614,74502)),
            (SELECT jsonb_agg(j ORDER BY mailbox_id,state_seq,entity_id) FROM public.jmap_changes_journal j
              WHERE j.mailbox_id IN (73614,74502) AND j.datatype='email'),
            (SELECT jsonb_agg(n ORDER BY n.id) FROM public.notify_intents n
              WHERE n.channel IN ('tag:73614','tag:74502')))
        """,
    )


def seed_submission_history(worker):
    # Produce real V035 V017 schedules and holds with no identity or SMTP
    # declaration. Keep the grant and address still live across the upgrade.
    sql(
        worker,
        SUBMISSION_SCOPE
        + """
        DO $legacy$
        DECLARE previous boolean; policy bigint; result jsonb; sent bigint;
        BEGIN
            PERFORM public.message_schedule(73614,75110,'2100-01-01 00:00Z');
            result := public.jmap_email_submission_set(73614,73604,'{
                "primary":{"emailId":"75111","sendAt":"2100-01-02T00:00:00Z"},
                "alias":{"emailId":"75112","sendAt":"2100-01-03T00:00:00Z"}}');
            IF result#>>'{created,primary,id}' IS DISTINCT FROM '75111'
               OR result#>>'{created,alias,id}' IS DISTINCT FROM '75112' THEN
                RAISE EXCEPTION 'missing V035 owner schedules: %', result;
            END IF;
            result := public.jmap_email_submission_set(74502,73604,
                '{"shared":{"emailId":"75120","delegateMode":"send_as","sendAt":"2100-01-04T00:00:00Z"}}');
            IF result#>>'{created,shared,id}' IS DISTINCT FROM '75120' THEN
                RAISE EXCEPTION 'missing V035 delegated schedule: %', result;
            END IF;

            SELECT enabled INTO STRICT previous FROM public.feature_toggles
             WHERE key='approval.mail_external' FOR UPDATE;
            UPDATE public.feature_toggles SET enabled=true WHERE key='approval.mail_external';
            INSERT INTO public.approval_policies(consumer_type,name,priority,conditions,approver_spec)
            VALUES ('mail.external_send','V035 review',1,'{"external":true}','{"kind":"named","user_id":73602}')
            RETURNING id INTO policy;
            SELECT message_id INTO STRICT sent FROM public.smtp_submission_send(
                73604,73614,'legacy-held','<legacy@v036.invalid>','submit@v036.invalid',
                '[]','[]','[]','legacy approval',NULL,NULL,'body',NULL,4,false,NULL,'["reader@outside.invalid"]');
            result := public.jmap_email_submission_set(73614,73604,
                '{"held":{"emailId":"75119","sendAt":"2100-01-05T00:00:00Z"}}');
            IF sent IS NOT NULL OR result#>>'{created,held,heldForApproval}' IS DISTINCT FROM 'true' THEN
                RAISE EXCEPTION 'missing V035 SMTP or JMAP approval: %', result;
            END IF;
            UPDATE public.approval_policies SET enabled=false WHERE id=policy AND consumer_type='mail.external_send';
            UPDATE public.feature_toggles SET enabled=previous WHERE key='approval.mail_external';
        END $legacy$;
        COMMIT;
        """,
    )
    history = submission_history(worker)
    actions, approvals = json.loads(history)[2:4]
    payloads = {a["payload"]["message_id"]: a["payload"] for a in actions}
    require(
        len(actions) == 4
        and set(payloads) == {75110, 75111, 75112, 75120}
        and "version" not in payloads[75110]
        and payloads[75111]["authority"]["mode"] == "owner"
        and payloads[75112]["authority"]["authorized_from"] == "selector@v036.invalid"
        and payloads[75120]["authority"]["mode"] == "send_as"
        and all("jmap_identity_id" not in p for p in payloads.values())
        and len(approvals) == 2
        and {a["payload"]["p_webhook_origin"] for a in approvals}
        == {"smtp_submission", "jmap_submission"}
        and all(
            a["status"] == "pending"
            and "requires_binarymime" not in a["payload"]
            and "jmap_identity_id" not in a["payload"].get("evidence", {})
            for a in approvals
        ),
        "invalid pre-upgrade submission history",
    )
    return history


def check_personal_reply(app, *, upgraded):
    result = sql(
        app,
        SUBMISSION_SCOPE
        + """
        SELECT jsonb_build_array(
            public.jmap_email_get(73614,ARRAY[75103]::bigint[],ARRAY['replyParentId'])#>'{list,0}',
            public.jmap_email_get(73614,ARRAY[75103]::bigint[],NULL)#>'{list,0}',
            public.jmap_email_get(73614,ARRAY[75103]::bigint[],ARRAY['id'])#>'{list,0}',
            public.jmap_email_get(73614,ARRAY[75104]::bigint[],ARRAY['replyParentId'])#>'{list,0}',
            public.jmap_email_get(73614,ARRAY[75101]::bigint[],ARRAY['replyParentId'])#>'{list,0}');
        COMMIT;
        """,
    )
    exact, full, narrow, stale, ordinary = json.loads(result.splitlines()[-2])
    expected = {"id": "75103"}
    if upgraded:
        expected["replyParentId"] = "75101"
    require(
        exact == expected
        and "replyParentId" not in full
        and narrow == {"id": "75103"}
        and stale == {"id": "75104"}
        and ordinary == {"id": "75101"},
        "saved reply parent must be requested and match the original tuple",
    )
    return full


def check_submission_reads(app, worker, history, full):
    require(submission_history(worker) == history, "submission evidence changed")
    require(check_personal_reply(app, upgraded=True) == full, "legacy draft changed")
    sql(
        app,
        SUBMISSION_SCOPE
        + """
        DO $read$
        DECLARE result jsonb; request_id bigint;
        BEGIN
            BEGIN
                PERFORM public.drain_outbound_hot();
                RAISE EXCEPTION 'app drained the outbound queue';
            EXCEPTION WHEN insufficient_privilege THEN NULL;
            END;
            BEGIN
                PERFORM public.jmap_email_submission_set(73614,73604,'{}');
                RAISE EXCEPTION 'app admitted to worker submission path';
            EXCEPTION WHEN insufficient_privilege THEN NULL;
            END;
            BEGIN
                PERFORM public.send(73604,73614,'denied','<denied@v036.invalid>','submit@v036.invalid',
                    '[]','[]','[]','denied',NULL,NULL,'body',NULL,4,false,NULL,false,false,NULL,NULL,'owner','{}');
                RAISE EXCEPTION 'app admitted to extended send';
            EXCEPTION WHEN insufficient_privilege THEN NULL;
            END;
            SELECT id INTO STRICT request_id FROM public.approval_requests
             WHERE requester_user_id=73604 AND consumer_type='mail.external_send'
               AND payload->>'p_raw_ref'='legacy-held' AND status='pending';
            BEGIN
                PERFORM public.mail_external_approval_decide(request_id,73602,'approve','wrong role');
                RAISE EXCEPTION 'app released a protected approval';
            EXCEPTION WHEN insufficient_privilege THEN
                IF SQLERRM<>'Mail release requires worker authority' THEN RAISE; END IF;
            END;

            result := public.agent_mail_upsert_draft(73614,73604,75119,'{"subject":"Changed"}');
            IF result IS DISTINCT FROM '{"status":"forbidden","reason":"pending_approval"}'::jsonb
               OR (SELECT subject FROM public.messages WHERE mailbox_id=73614 AND id=75119)
                   IS DISTINCT FROM 'Scheduled' THEN
                RAISE EXCEPTION 'agent modified a pending draft: %',result;
            END IF;
            result := public.jmap_email_submission_get(73614,ARRAY[75110,75111,75112,75112,75120]::bigint[]);
            IF result->'notFound' IS DISTINCT FROM '["75120"]'::jsonb
               OR (SELECT jsonb_agg(e->>'id' ORDER BY e->>'id') FROM jsonb_array_elements(result->'list') e)
                    IS DISTINCT FROM '["75110","75111","75112"]'::jsonb
               OR EXISTS (SELECT FROM jsonb_array_elements(result->'list') e WHERE e ? 'identityId')
               OR public.jmap_email_submission_query(73614,
                    '{"identityIds":["i73604","a73604","73614"],"emailIds":["75110","75111","75112"]}')->'ids'
                    IS DISTINCT FROM '[]'::jsonb THEN
                RAISE EXCEPTION 'legacy actions acquired invented identities';
            END IF;
            PERFORM set_config('app.current_user_id','',true);
            IF public.jmap_email_get(73614,ARRAY[75103]::bigint[],ARRAY['replyParentId'])#>'{list,0}'
                IS DISTINCT FROM '{"id":"75103"}'::jsonb THEN
                RAISE EXCEPTION 'missing actor acquired the reply parent';
            END IF;
            PERFORM set_config('app.current_user_id','73603',true);
            IF public.jmap_email_get(73614,ARRAY[75103]::bigint[],ARRAY['replyParentId'])#>'{list,0}'
                IS DISTINCT FROM '{"id":"75103"}'::jsonb THEN
                RAISE EXCEPTION 'delegate acquired the personal reply parent';
            END IF;
            IF (SELECT public.agent_mail_draft_pending_approval(m.mailbox_id,m.id,m.received_at)
                  FROM public.messages m WHERE m.mailbox_id=73614 AND m.id=75119) IS NOT TRUE THEN
                RAISE EXCEPTION 'delegate missed a pending draft hold';
            END IF;
            PERFORM set_config('app.current_user_id','73601',true);
            BEGIN
                PERFORM public.jmap_email_get(73614,ARRAY[75103]::bigint[],ARRAY['replyParentId']);
                RAISE EXCEPTION 'foreign actor read a draft';
            EXCEPTION WHEN SQLSTATE 'BZ006' THEN NULL;
            END;
        END $read$;
        ROLLBACK;
        """,
    )
    require(submission_history(worker) == history, "read or refusal changed a draft")


def create_scheduled_identities(worker):
    sql(
        worker,
        SUBMISSION_SCOPE
        + """
        DO $schedule$
        DECLARE result jsonb; before_draft jsonb;
        BEGIN
            SELECT to_jsonb(m) INTO STRICT before_draft FROM public.messages m WHERE m.mailbox_id=73614 AND m.id=75116;
            result := public.jmap_email_submission_set(73614,73604,'{
              "sameAddress":{"emailId":"75113","identityId":"a73605","sendAt":"2101-01-01T00:00:00Z"},
              "alias":{"emailId":"75114","identityId":"a73604","sendAt":"2101-01-02T00:00:00Z"},
              "primary":{"emailId":"75115","identityId":"i73604","sendAt":"2101-01-03T00:00:00Z"},
              "refused":{"emailId":"75116","identityId":"a73604","sendAt":"2101-01-04T00:00:00Z"},
              "omitted":{"emailId":"75117","sendAt":"2101-01-05T00:00:00Z"}}');
            IF (SELECT jsonb_object_agg(key,value->>'id') FROM jsonb_each(result->'created')) IS DISTINCT FROM
                    '{"sameAddress":"75113","alias":"75114","primary":"75115","omitted":"75117"}'::jsonb
               OR result->'notCreated' IS DISTINCT FROM
                    '{"refused":{"type":"invalidProperties","description":"Invalid submission identity"}}'::jsonb
               OR (SELECT to_jsonb(m) FROM public.messages m WHERE m.mailbox_id=73614 AND m.id=75116)
                      IS DISTINCT FROM before_draft
               OR EXISTS (SELECT FROM public.scheduled_actions WHERE mailbox_id=73614 AND payload->>'message_id'='75116')
               OR EXISTS (SELECT FROM public.outbound_queue_hot WHERE mailbox_id=73614)
               OR EXISTS (SELECT FROM public.outbound_queue WHERE mailbox_id=73614)
            THEN RAISE EXCEPTION 'invalid mixed submission effects: %',result; END IF;
            result := public.jmap_email_submission_set(74502,73604,
                '{"delegated":{"emailId":"75121","delegateMode":"send_as","sendAt":"2101-01-06T00:00:00Z"}}');
            IF result#>>'{created,delegated,id}' IS DISTINCT FROM '75121' THEN
                RAISE EXCEPTION 'missing delegated submission: %',result;
            END IF;
            UPDATE public.scheduled_actions SET status='enqueued'
             WHERE mailbox_id=73614 AND action_kind='send' AND payload->>'message_id'='75114';
        END $schedule$;
        COMMIT;
        """,
    )


def check_identity_projection(app):
    sql(
        app,
        SUBMISSION_SCOPE
        + """
        DO $identities$
        DECLARE result jsonb;
        BEGIN
            result := public.jmap_email_submission_get(73614,ARRAY[75113,75114,75114,75115,75116,75116,75117]::bigint[]);
            IF result->'notFound' IS DISTINCT FROM '["75116"]'::jsonb
               OR jsonb_array_length(result->'list')<>4
               OR (SELECT jsonb_object_agg(e->>'id',e->>'identityId') FROM jsonb_array_elements(result->'list') e)
                    IS DISTINCT FROM '{"75113":"a73605","75114":"a73604","75115":"i73604","75117":"i73604"}'::jsonb
               OR public.jmap_email_submission_query(73614,'{"identityIds":["i73604"]}')->'ids'
                    IS DISTINCT FROM '["75115","75117"]'::jsonb
               OR public.jmap_email_submission_query(73614,'{"identityIds":["a73604"]}')->'ids'
                    IS DISTINCT FROM '["75114"]'::jsonb
               OR public.jmap_email_submission_query(73614,'{"identityIds":["a73605"]}',1,1)
                    @> '{"total":1,"ids":[]}'::jsonb IS NOT TRUE
               OR public.jmap_email_submission_query(73614,'{"identityIds":["i73604",1]}')->'ids'
                    IS DISTINCT FROM '[]'::jsonb THEN
                RAISE EXCEPTION 'incorrect immutable identities or paging: %',result;
            END IF;
            PERFORM set_config('app.current_mailbox_id','74502',true);
            result := public.jmap_email_submission_get(74502,ARRAY[75120,75121]::bigint[]);
            IF jsonb_array_length(result->'list') IS DISTINCT FROM 2
               OR EXISTS (SELECT FROM jsonb_array_elements(result->'list') e WHERE e ? 'identityId')
               OR public.jmap_email_submission_query(74502,'{"identityIds":["i73604","a73604"]}')->'ids'
                    IS DISTINCT FROM '[]'::jsonb THEN
                RAISE EXCEPTION 'delegated action disclosed a personal identity';
            END IF;
        END $identities$;
        COMMIT;
        """,
    )


def exercise_binary_drain(worker):
    # Reach the actual SMTP reservation twice for one object. Also issue
    # an unstaged legacy call in the same transaction to detect leakage.
    sql(
        worker,
        SUBMISSION_SCOPE
        + """
        DO $stage$
        DECLARE
            rcpts jsonb := '["reader@outside.invalid"]';
            mode boolean;
            plan jsonb;
            sent bigint;
        BEGIN
            FOREACH mode IN ARRAY ARRAY[true,false,NULL::boolean] LOOP
                IF mode IS NOT NULL THEN
                    plan := public.smtp_submission_reserve(73604,73614,'submit@v036.invalid','owner',rcpts,'same-object');
                    PERFORM set_config('app.smtp_submission_transfer',jsonb_build_object(
                        'xid',pg_current_xact_id()::text,'authority',plan->'authority','envelope',rcpts,
                        'raw_ref','same-object','message_id','<same@v036.invalid>','requires_binarymime',mode)::text,true);
                    BEGIN
                        PERFORM public.smtp_submission_send(73604,73614,'same-object','<wrong@v036.invalid>',
                            'submit@v036.invalid','[]','[]','[]','same',NULL,NULL,'body',NULL,4,false,NULL,rcpts);
                        RAISE EXCEPTION 'transfer mode crossed Message-IDs';
                    EXCEPTION WHEN serialization_failure THEN
                        IF SQLERRM<>'SMTP transfer Message-ID changed' THEN RAISE; END IF;
                    END;
                END IF;
                SELECT message_id INTO STRICT sent FROM public.smtp_submission_send(
                    73604,73614,'same-object','<same@v036.invalid>','submit@v036.invalid',
                    '[]','[]','[]','same',NULL,NULL,'body',NULL,4,false,NULL,rcpts);
                IF sent IS NULL OR NULLIF(current_setting('app.smtp_submission_transfer',true),'') IS NOT NULL THEN
                    RAISE EXCEPTION 'transfer mode was not consumed';
                END IF;
            END LOOP;
            IF (SELECT array_agg(requires_binarymime ORDER BY id) FROM public.outbound_queue_hot
                 WHERE mailbox_id=73614 AND raw_ref='same-object' AND message_id='<same@v036.invalid>')
                 IS DISTINCT FROM ARRAY[true,false,false]
               OR EXISTS (SELECT FROM public.outbound_queue_hot WHERE mailbox_id=73614 AND message_id='<wrong@v036.invalid>')
            THEN RAISE EXCEPTION 'binary declaration did not follow the accepted envelope'; END IF;
        END $stage$;

        -- A terminal cold key is not a lifetime identity. Keep both accepted
        -- IDs. Within the staged heap itself a live key must still be unique.
        UPDATE public.outbound_queue_hot SET dedup_key='v036-terminal'
         WHERE mailbox_id=73614 AND raw_ref='same-object' AND requires_binarymime;
        CREATE TEMP TABLE accepted_hot ON COMMIT DROP AS TABLE public.outbound_queue_hot;
        CREATE TEMP TABLE previous_cold ON COMMIT DROP AS TABLE public.outbound_queue;
        DO $key$
        BEGIN
            BEGIN
                UPDATE public.outbound_queue_hot SET dedup_key='v036-terminal'
                 WHERE mailbox_id=73614 AND raw_ref='same-object' AND NOT requires_binarymime;
                RAISE EXCEPTION 'duplicate hot key accepted';
            EXCEPTION WHEN unique_violation THEN NULL;
            END;
        END $key$;
        SAVEPOINT collision;
        INSERT INTO public.outbound_queue(id,mailbox_id,message_id,from_addr,rcpt_addrs,raw_ref)
        SELECT id,mailbox_id,'different-id',from_addr,rcpt_addrs,'conflicting-object'
          FROM public.outbound_queue_hot WHERE mailbox_id=73614 AND raw_ref='same-object' AND requires_binarymime;
        DO $conflict$
        BEGIN
            BEGIN
                PERFORM public.drain_outbound_hot();
                RAISE EXCEPTION 'drain suppressed a cold ID collision';
            EXCEPTION WHEN unique_violation THEN
                IF NOT EXISTS (SELECT FROM public.outbound_queue q JOIN pg_temp.accepted_hot h USING (id)
                                WHERE q.mailbox_id=73614 AND q.raw_ref='conflicting-object' AND h.requires_binarymime)
                   OR EXISTS (TABLE pg_temp.accepted_hot EXCEPT TABLE public.outbound_queue_hot)
                   OR EXISTS (TABLE public.outbound_queue_hot EXCEPT TABLE pg_temp.accepted_hot)
                   OR EXISTS (TABLE pg_temp.previous_cold EXCEPT TABLE public.outbound_queue)
                THEN RAISE EXCEPTION 'collision altered an accepted envelope'; END IF;
            END;
        END $conflict$;
        ROLLBACK TO collision;
        SAVEPOINT interrupted;
        SELECT public.drain_outbound_hot();
        DO $moved$
        BEGIN
            IF EXISTS (TABLE public.outbound_queue_hot)
               OR EXISTS (TABLE pg_temp.accepted_hot EXCEPT TABLE public.outbound_queue)
            THEN RAISE EXCEPTION 'drain did not transfer all columns before interruption'; END IF;
        END $moved$;
        ROLLBACK TO interrupted;
        DO $retry$
        BEGIN
            IF EXISTS (TABLE pg_temp.accepted_hot EXCEPT TABLE public.outbound_queue_hot)
               OR EXISTS (TABLE public.outbound_queue_hot EXCEPT TABLE pg_temp.accepted_hot)
               OR EXISTS (TABLE pg_temp.previous_cold EXCEPT TABLE public.outbound_queue)
               OR EXISTS (TABLE public.outbound_queue EXCEPT TABLE pg_temp.previous_cold)
            THEN RAISE EXCEPTION 'interruption left partial queue work'; END IF;
            PERFORM public.drain_outbound_hot();
            PERFORM public.drain_outbound_hot();
            IF EXISTS (TABLE public.outbound_queue_hot)
               OR EXISTS (TABLE pg_temp.accepted_hot EXCEPT TABLE public.outbound_queue)
               OR EXISTS (TABLE pg_temp.previous_cold EXCEPT TABLE public.outbound_queue)
               OR (SELECT count(*) FROM public.outbound_queue) <>
                  (SELECT count(*) FROM pg_temp.previous_cold)+(SELECT count(*) FROM pg_temp.accepted_hot)
               OR (SELECT count(*) FROM public.outbound_queue WHERE dedup_key='v036-terminal')<>2
            THEN RAISE EXCEPTION 'repeat drain lost, duplicated or altered a handoff'; END IF;
        END $retry$;
        ROLLBACK;
        """,
    )


def exercise_schedule_replay(worker):
    # Two UUIDs can name one public message. An earlier row without evidence
    # cannot borrow the alias from a later row, even when fire_at ties.
    sql(
        worker,
        SUBMISSION_SCOPE
        + """
        DO $actions$
        DECLARE
            first_id uuid := '00000000-0000-0000-0000-000000000001';
            action public.scheduled_actions%ROWTYPE;
            reply jsonb;
        BEGIN
            INSERT INTO public.scheduled_actions(id,action_kind,mailbox_id,fire_at,payload,dedup_key)
            SELECT first_id,'send',mailbox_id,'2101-01-01 00:00Z',
                   jsonb_build_object('message_id',id,'received_at',received_at,'undo',true),first_id::text
              FROM public.messages WHERE mailbox_id=73614 AND id=75114;
            FOR i IN 1..2 LOOP
                reply := public.jmap_email_submission_get(73614,ARRAY[75114]::bigint[]);
                IF jsonb_array_length(reply->'list') IS DISTINCT FROM 1
                   OR (reply#>'{list,0}') ? 'identityId'
                   OR reply#>>'{list,0,undoSendBefore}' IS NULL
                   OR public.jmap_email_submission_query(73614,
                       '{"identityIds":["a73604"],"emailIds":["75114"]}')->>'total' IS DISTINCT FROM '0'
                THEN RAISE EXCEPTION 'query chose a hidden identity'; END IF;
                UPDATE public.scheduled_actions SET fire_at='2101-01-02 00:00Z'
                 WHERE id=first_id AND mailbox_id=73614 AND action_kind='send';
            END LOOP;
            reply := public.message_cancel(73614,75114);
            IF reply->>'cancelled' IS DISTINCT FROM 'true'
               OR public.jmap_email_submission_get(73614,ARRAY[75114]::bigint[])#>>'{list,0,identityId}'
                  IS DISTINCT FROM 'a73604' THEN
                RAISE EXCEPTION 'cancellation retagged the surviving schedule';
            END IF;
            -- The same scheduled action must remain consumed after a drain.
            UPDATE public.scheduled_actions SET fire_at=now()-interval '1 second'
             WHERE mailbox_id=73614 AND action_kind='send' AND payload->>'message_id'='75115'
             RETURNING * INTO STRICT action;
            reply := public.scheduled_action_send(action);
            IF reply IS DISTINCT FROM '{"status":"ok","note":"sent"}'::jsonb THEN
                RAISE EXCEPTION 'scheduled handoff failed: %',reply;
            END IF;
            PERFORM public.drain_outbound_hot();
            reply := public.scheduled_action_send(action);
            IF reply IS DISTINCT FROM '{"status":"ok","note":"already handed off"}'::jsonb
               OR EXISTS (SELECT FROM public.outbound_queue_hot WHERE mailbox_id=73614)
               OR (SELECT count(*) FROM public.outbound_queue
                    WHERE mailbox_id=73614 AND dedup_key=action.dedup_key AND NOT requires_binarymime)<>1
            THEN RAISE EXCEPTION 'scheduled replay duplicated or lost the original handoff'; END IF;

            UPDATE public.scheduled_actions SET payload=payload #- '{authority,personal_mailbox_id}'
             WHERE mailbox_id=73614 AND action_kind='send' AND payload->>'message_id'='75117';
            IF (public.jmap_email_submission_get(73614,ARRAY[75117]::bigint[])#>'{list,0}') ? 'identityId'
               OR public.jmap_email_submission_query(73614,
                   '{"emailIds":["75117"],"identityIds":["i73604"]}')->>'total' IS DISTINCT FROM '0'
            THEN RAISE EXCEPTION 'primary identity lacked stored personal mailbox evidence'; END IF;
        END $actions$;
        ROLLBACK;
        """,
    )


def exercise_historical_approvals(worker):
    sql(
        worker,
        SUBMISSION_SCOPE
        + """
        -- Exercise an independent writer, then replay the unchanged control.
        SAVEPOINT changed_source;
        DO $changed$
        DECLARE request_id bigint; decision text;
        BEGIN
            SELECT id INTO STRICT request_id FROM public.approval_requests
             WHERE requester_user_id=73604 AND consumer_type='mail.external_send'
               AND status='pending' AND payload->>'p_source_message_id'='75119'
               AND payload#>>'{evidence,source_fingerprint}' IS NOT NULL;
            UPDATE public.messages SET body_text='Changed after review'
             WHERE mailbox_id=73614 AND id=75119 AND is_draft;
            IF NOT FOUND THEN RAISE EXCEPTION 'missing held draft'; END IF;
            decision := public.mail_external_approval_decide(request_id,73602,'approve','changed');
            IF decision IS DISTINCT FROM 'apply_failed'
               OR EXISTS (SELECT FROM public.scheduled_actions WHERE mailbox_id=73614
                           AND action_kind='send' AND payload->>'message_id'='75119')
               OR EXISTS (SELECT FROM public.outbound_queue_hot WHERE mailbox_id=73614)
            THEN RAISE EXCEPTION 'stale draft approval returned %',decision; END IF;
        END $changed$;
        ROLLBACK TO changed_source;
        DO $holds$
        DECLARE
            legacy public.approval_requests%ROWTYPE;
            bad_id bigint;
            binary_id bigint;
            alias_id bigint;
            decision text;
            modes boolean[];
        BEGIN
            SELECT * INTO STRICT legacy FROM public.approval_requests
             WHERE requester_user_id=73604 AND consumer_type='mail.external_send'
               AND status='pending' AND payload->>'p_raw_ref'='legacy-held';
            SELECT id INTO STRICT alias_id FROM public.approval_requests
             WHERE requester_user_id=73604 AND consumer_type='mail.external_send'
               AND status='pending' AND payload->>'p_source_message_id'='75119';
            bad_id := public.approval_request_create(legacy.consumer_type,73604,legacy.subject,
                legacy.payload||'{"requires_binarymime":null}',legacy.policy_id,'user',73602,60);
            binary_id := public.approval_request_create(legacy.consumer_type,73604,legacy.subject,
                legacy.payload||'{"requires_binarymime":true}',legacy.policy_id,'user',73602,60);
            BEGIN
                PERFORM public.mail_external_approval_decide(bad_id,73602,'approve','malformed');
                RAISE EXCEPTION 'approval accepted a null mode';
            EXCEPTION WHEN SQLSTATE 'BZ301' THEN
                IF SQLERRM<>'Invalid SMTP transfer mode' THEN RAISE; END IF;
            END;
            IF NOT EXISTS (SELECT FROM public.approval_requests
                            WHERE id=bad_id AND requester_user_id=73604 AND status='pending')
               OR EXISTS (SELECT FROM public.outbound_queue_hot WHERE mailbox_id=73614)
            THEN RAISE EXCEPTION 'invalid declaration changed approval or queued mail'; END IF;
            -- Observe each release from a separate statement. A subquery in
            -- the deciding expression can still see the pre-release queue.
            decision := public.mail_external_approval_decide(binary_id,73602,'approve','binary');
            SELECT array_agg(requires_binarymime ORDER BY id) INTO modes FROM public.outbound_queue_hot
             WHERE mailbox_id=73614 AND raw_ref='legacy-held';
            IF decision IS DISTINCT FROM 'applied' OR modes IS DISTINCT FROM ARRAY[true]
               OR NULLIF(current_setting('app.smtp_submission_transfer',true),'') IS NOT NULL THEN
                RAISE EXCEPTION 'binary SMTP approval returned %, queue modes %',decision,modes;
            END IF;
            decision := public.mail_external_approval_decide(legacy.id,73602,'approve','legacy');
            SELECT array_agg(requires_binarymime ORDER BY id) INTO modes FROM public.outbound_queue_hot
             WHERE mailbox_id=73614 AND raw_ref='legacy-held';
            IF decision IS DISTINCT FROM 'applied' OR modes IS DISTINCT FROM ARRAY[true,false]
               OR NULLIF(current_setting('app.smtp_submission_transfer',true),'') IS NOT NULL THEN
                RAISE EXCEPTION 'legacy SMTP approval returned %, queue modes %',decision,modes;
            END IF;
            decision := public.mail_external_approval_decide(alias_id,73602,'approve','alias');
            IF decision IS DISTINCT FROM 'applied' THEN
                RAISE EXCEPTION 'historical owner alias approval returned %',decision;
            END IF;
            IF NOT EXISTS (SELECT FROM public.scheduled_actions WHERE mailbox_id=73614
                AND action_kind='send' AND payload->>'message_id'='75119'
                AND NOT (payload ? 'jmap_identity_id')) THEN
                RAISE EXCEPTION 'legacy approval acquired a new alias ID';
            END IF;
        END $holds$;
        ROLLBACK;
        """,
    )


def check_stale_reply(dsn):
    # These corruptions exist only in a rollback on the disposable fixture.
    # Project as the application after every change to the physical tuple.
    sql(
        dsn,
        SUBMISSION_SCOPE
        + """
        SAVEPOINT stale;
        UPDATE public.messages SET is_deleted=true
         WHERE mailbox_id=73614 AND id=75101 AND message_id='<parent@v036.invalid>';
        SET LOCAL ROLE setjoin_app;
        DO $deleted$
        BEGIN
            IF public.jmap_email_get(73614,ARRAY[75103]::bigint[],ARRAY['replyParentId'])#>'{list,0}'
               IS DISTINCT FROM '{"id":"75103"}'::jsonb THEN
                RAISE EXCEPTION 'a duplicate header displaced a deleted parent';
            END IF;
        END $deleted$;
        ROLLBACK TO stale;
        INSERT INTO public.messages(id,mailbox_id,folder_id,message_id,from_addr,thread_id,raw_ref,size_bytes,received_at)
        SELECT id,mailbox_id,folder_id,'<other@v036.invalid>',from_addr,thread_id,'ambiguous',10,
               received_at+interval '1 microsecond' FROM public.messages WHERE mailbox_id=73614 AND id=75101;
        SET LOCAL ROLE setjoin_app;
        DO $ambiguous$
        BEGIN
            IF public.jmap_email_get(73614,ARRAY[75103]::bigint[],ARRAY['replyParentId'])#>'{list,0}'
               IS DISTINCT FROM '{"id":"75103"}'::jsonb THEN
                RAISE EXCEPTION 'an ambiguous local ID supplied a new reply parent';
            END IF;
        END $ambiguous$;
        ROLLBACK;
        """,
    )


def exercise_submission_upgrade(app, worker, history, full):
    check_submission_reads(app, worker, history, full)
    check_identity_projection(app)
    exercise_historical_approvals(worker)
    exercise_schedule_replay(worker)
    exercise_binary_drain(worker)
    require(submission_history(worker) == history, "submission replay leaked changes")


def deliver_legacy_wipes(worker):
    # The V035 guard checks device identity and rejects acknowledgement
    # in the same transaction as delivery. Preserve the actual commit cut.
    for action, devices in (
        ("deliver", [73806, 73807, 73808]),
        ("ack", [73807, 73808]),
    ):
        updates = (
            "wipe_delivered_at=now()-interval '10 hours',wipe_delivery_generation=4,grant_generation=4"
            if action == "deliver"
            else "wipe_state='acknowledged',wipe_acked_at=now()-interval '5 hours',grant_generation=5"
        )
        sql(
            worker,
            f"""
            BEGIN;
            SET LOCAL app.current_tenant_id='73600';
            SET LOCAL app.current_user_id='73601';
            SET LOCAL app.current_mailbox_id='73611';
            DO $fixture$
            DECLARE device bigint;
            BEGIN
                FOREACH device IN ARRAY ARRAY{devices} LOOP
                    PERFORM set_config('app.current_device_id',device::text,true);
                    UPDATE public.eas_device_partnerships SET {updates}
                     WHERE tenant_id=73600 AND mailbox_id=73611 AND user_id=73601 AND device_id=device
                       AND wipe_state='pending';
                    IF NOT FOUND THEN RAISE EXCEPTION 'missing V035 wipe fixture'; END IF;
                END LOOP;
            END;
            $fixture$;
            COMMIT;
        """,
        )
    sql(
        worker,
        """
        UPDATE public.eas_device_partnerships SET wipe_state='executed',grant_generation=6,
               wipe_executed_at=now()-interval '1 hour'
         WHERE tenant_id=73600 AND mailbox_id=73611 AND user_id=73601 AND device_id=73808
           AND wipe_state='acknowledged'
    """,
    )


CA_STATE = """
    SELECT jsonb_build_array(
        (SELECT jsonb_agg(p ORDER BY id) FROM public.conditional_access_policies p),
        (SELECT jsonb_agg(l ORDER BY id) FROM public.ca_signin_log l),
        (SELECT jsonb_agg(a ORDER BY id) FROM public.admin_audit_log a WHERE action='ca_policy_promote'),
        (SELECT jsonb_agg(n ORDER BY id) FROM public.notify_intents n WHERE channel='conditional_access'))
"""


def seed_journal(dsn, worker):
    # The audit trigger requires the actor's live grant. Never commit the grant.
    sql(
        dsn,
        """
        BEGIN;
        INSERT INTO public.admin_role_groups(id,name,permissions)
        VALUES (78301,'V035 journal fixture',ARRAY['compliance.write']);
        INSERT INTO public.admin_role_assignments(user_id,role_group_id) VALUES (73601,78301);
        SET LOCAL ROLE setjoin_app;
        SET LOCAL app.current_user_id='73601';
        SET LOCAL app.current_tenant_id='73600';
        SELECT public.journaling_rule_apply(78301,0,'Global',NULL,73613,73612,'defer',true);
        RESET ROLE;
        DELETE FROM public.admin_role_assignments WHERE user_id=73601 AND role_group_id=78301;
        DELETE FROM public.admin_role_groups WHERE id=78301;
        COMMIT;
        """,
    )
    sql(
        worker,
        """
        SELECT public.journaling_failure(73600,78301,1,'00000000-0000-4000-8000-000000078301',
            73613,73612,'journal@v036.invalid','holder@v036.invalid','<archive@v036.invalid>',
            ARRAY['sender@v036.invalid','reader@outside.invalid'],decode('0041ff0d0a','hex'),true,'transient');
        """,
    )


REPORT_STATE = """
    SELECT jsonb_build_object(
        'tls',(SELECT jsonb_agg(t ORDER BY t.id) FROM public.tls_rpt_sessions t
                WHERE t.policy_domain='reports.invalid'),
        'dmarc',(SELECT jsonb_agg(d ORDER BY d.id) FROM public.dmarc_reports d
                  WHERE d.domain='reports.invalid'),
        'journal',(SELECT jsonb_agg(jsonb_build_array(e,d,n) ORDER BY e.incident_id,d.generation,n.id)
                     FROM public.journaling_envelopes e JOIN public.journaling_dead_letter d
                       USING (tenant_id,incident_id)
                     JOIN public.notify_intents n ON n.channel='admin:alert'
                      AND n.payload LIKE '%'||e.incident_id::text||'%'
                    WHERE e.tenant_id=73600 AND e.journal_mailbox_id=73613),
        'transport_key',(SELECT k.oid FROM pg_constraint k
                          WHERE k.conrelid='public.journaling_envelopes'::regclass AND k.contype='u'
                            AND pg_get_constraintdef(k.oid)='UNIQUE (tenant_id, journal_mailbox_id, transport_id)'))
"""


def snapshot(dsn):
    """Compare entire rows, including queue IDs, deduplication and partition keys."""
    return sql(
        dsn,
        """
        SELECT jsonb_build_array(
            (SELECT jsonb_agg(q ORDER BY id) FROM public.outbound_queue_hot q),
            (SELECT jsonb_agg(q ORDER BY id) FROM public.outbound_queue q),
            (SELECT jsonb_agg(a ORDER BY id) FROM public.approval_requests a
             WHERE requester_user_id=73601 AND domain_id=73600),
            (SELECT jsonb_agg(jsonb_build_array(m,t,a) ORDER BY m.id,t.tag_id,a.id)
             FROM public.messages m JOIN public.message_tags t
               ON (t.message_id,t.received_at)=(m.id,m.received_at)
             JOIN public.message_attachments a
               ON (a.message_id,a.received_at)=(m.id,m.received_at)
             WHERE m.mailbox_id=73611),
            (SELECT jsonb_agg(jsonb_build_array(j,h) ORDER BY j.id)
             FROM public.migration_jobs j JOIN public.ews_cutover_heads h
               ON (h.run_id,h.mailbox_id,h.holder_id)=(j.id,j.target_mailbox_id,j.user_id)
             WHERE j.target_mailbox_id=73612 AND j.user_id=73602 AND j.progress ? 'ewsFenceV2'),
            (SELECT jsonb_agg(s ORDER BY version) FROM public.schema_migrations s WHERE version<=35),
            'public.outbound_queue_hot'::regclass::oid,
            'public.outbound_queue_id_seq'::regclass::oid,
            (SELECT jsonb_agg(jsonb_build_array(c,e,s) ORDER BY c.id)
               FROM public.calendars c JOIN public.calendar_events e ON e.calendar_id=c.id
               LEFT JOIN public.calendar_subscriptions s ON s.calendar_id=c.id
              WHERE c.id IN (73621,73622,73623)),
            (SELECT jsonb_agg(jsonb_build_array(b,c) ORDER BY c.id)
               FROM public.addressbooks b JOIN public.contacts c ON c.addressbook_id=b.id
              WHERE (b.mailbox_id,b.id) IN ((73611,73631),(73612,73632))),
            (SELECT jsonb_agg(e ORDER BY e.device_id) FROM public.eas_device_partnerships e
              WHERE e.tenant_id=73600 AND e.mailbox_id=73611 AND e.user_id=73601),
            (SELECT jsonb_agg(jsonb_build_array(m,t) ORDER BY m.id,t.tag_id)
               FROM public.messages m JOIN public.message_tags t
                 ON (t.message_id,t.received_at)=(m.id,m.received_at)
              WHERE m.mailbox_id=73611 AND m.message_id='<append-8@setjoin.local>'),
            (SELECT jsonb_agg(j ORDER BY j.state_seq,j.entity_id)
               FROM public.jmap_changes_journal j WHERE mailbox_id=73613 AND datatype='email'),
            (SELECT jsonb_agg(l ORDER BY l.tag_id,l.imap_uid)
               FROM public.imap_membership_uid_ledger l JOIN public.tags t ON t.id=l.tag_id
              WHERE t.mailbox_id=73613),
            (SELECT jsonb_build_array(m.jmap_email_state,m.used_bytes)
               FROM public.mailboxes m WHERE m.id=73613 AND m.user_id=73603),
            (SELECT jsonb_agg(b ORDER BY statement_id) FROM public.erp_bank_statements b
              WHERE tenant_id=73600 AND company_id IN (74401,74402)),
            (SELECT jsonb_agg(i ORDER BY invoice_id) FROM public.erp_invoices i
              WHERE tenant_id=73600 AND company_id IN (74401,74402)),
            (SELECT jsonb_agg(b ORDER BY batch_id) FROM public.erp_migration_batches b
              WHERE tenant_id=73600 AND company_id=74401),
            (SELECT jsonb_agg(m ORDER BY mapping_id) FROM public.erp_migration_mappings m
              WHERE tenant_id=73600 AND company_id=74401),
            (SELECT jsonb_agg(g ORDER BY group_id) FROM public.erp_consolidation_groups g
              WHERE tenant_id=73600 AND company_id IN (74401,74402)),
            (SELECT jsonb_agg(e ORDER BY elimination_id) FROM public.erp_intercompany_eliminations e
              WHERE tenant_id=73600 AND company_id IN (74401,74402)),
            (SELECT erp_enabled FROM public.erp_tenant_settings WHERE tenant_id=73600),
            (SELECT count(*) FROM public.admin_audit_log WHERE user_id=73601 AND action LIKE 'erp.%'),
            (SELECT count(*) FROM public.notify_intents WHERE channel IN ('erp:73600:74401','erp:73600:74402')),
            (SELECT jsonb_agg(jsonb_build_array(i.indexrelid,pg_get_indexdef(i.indexrelid))
                              ORDER BY i.indexrelid)
               FROM pg_index i LEFT JOIN pg_constraint k ON k.conindid=i.indexrelid AND k.contype='u'
              WHERE i.indrelid='public.erp_bank_statements'::regclass
                AND (i.indexrelid=to_regclass('public.erp_statement_invoice_idx') OR k.oid IS NOT NULL)),
            (SELECT jsonb_agg(r ORDER BY r.signature_algorithm)
               FROM public.exchange_assessment_receipts r
              WHERE created_by=73601 AND signing_key_id='historical'),
            ("""
        + CA_STATE
        + "),("
        + REPORT_STATE
        + "))",
    )


def check_preserved(before, after):
    expected, actual = json.loads(before), json.loads(after)
    reports = expected[-1]
    require(
        [t["session_count"] for t in reports["tls"]] == [7, 4]
        and reports["tls"][1]["mx_ip"] is None
        and [d["total_count"] for d in reports["dmarc"]] == [1, 2, 3]
        and reports["transport_key"]
        and len(reports["journal"]) == 1,
        "missing V035 reporting or journal fixture",
    )
    envelope, attempt, alert = reports["journal"][0]
    require(
        envelope["report"] == "\\x0041ff0d0a"
        and attempt["status"] == "deferred"
        and attempt["attempt_count"] == 1
        and "@" not in alert["payload"],
        "missing historical journal bytes, initial attempt or redacted alert",
    )
    for row in reports["tls"]:
        require("policy_evidence" not in row, "TLS evidence predates V036")
        row["policy_evidence"] = {}
    require(actual[-1] == reports, "V036 rewrote reporting or journal history")
    held = {"v036-sending", "v036-reset", "v036-failed", "v036-detail"}
    require(
        {row["message_id"] for row in expected[1]} >= held,
        "legacy delivery fixture lacks a quarantinable sender",
    )
    for row in expected[0] + expected[1]:
        require("requires_binarymime" not in row, "binary flag predates V036")
        row["requires_binarymime"] = False
    for row in expected[1]:
        if row["message_id"] in held:
            row["status"] = "uncertain"
    # Exactly one verified subscription can change. Compare every other
    # value, including unknown delivery diagnostics and zero-attempt rows.
    calendar, event, subscription = expected[8][0]
    new_calendar, new_event, new_subscription = actual[8][0]
    require(
        calendar["id"] == 73621 and len(actual[8]) == 3,
        "expected one repaired and two control calendars",
    )
    require(
        new_event["etag"]
        and new_subscription["updated_at"] > subscription["updated_at"],
        "verified subscription did not receive a new validator and fetch stamp",
    )
    calendar.update(
        jmap_state=calendar["jmap_state"] + 1, updated_at=new_calendar["updated_at"]
    )
    event.update(
        jmap_state=event["jmap_state"] + 1,
        updated_at=new_event["updated_at"],
        etag=new_event["etag"],
    )
    subscription.update(
        etag=None, last_modified=None, updated_at=new_subscription["updated_at"]
    )
    require(len(expected[11]) == 1, "missing V035 APPEND and Inbox membership")
    appended = expected[11][0][0]
    require(
        appended["message_id"] == "<append-8@setjoin.local>"
        and appended["imap_uid"] == 8
        and appended["size_bytes"] == len(appended["body_text"].encode())
        and "\r\nMessage-ID: <Legacy.Outer@v036.invalid>\r\n" in appended["body_text"]
        and "\r\n\r\nMessage-ID: <Body@v036.invalid>\r\n" in appended["body_text"],
        "invalid historical APPEND fixture",
    )
    for message in (appended, expected[3][0][0]):
        for field in (
            "imap_append_message_id",
            "imap_internal_date",
            "imap_internal_zone",
        ):
            require(field not in message, f"unexpected V035 column {field}")
            message[field] = None
    require(
        actual[11] == expected[11] and actual[3] == expected[3],
        "upgrade rewrote message identity, MIME, flags, membership or attachment evidence",
    )
    require(
        len(expected[12]) == 10 and len(expected[13]) == 9 and expected[14] == [5, 60],
        "missing recovery journal, retained memberships or historical retirement records",
    )
    require(
        actual[12:15] == expected[12:15],
        "V036 changed a stored locator, retirement, mailbox state or quota",
    )
    require(
        [len(rows) for rows in expected[15:20]] == [5, 3, 2, 1, 4]
        and expected[20:24] == [None, False, 0, 0]
        and len(expected[24]) == 2,
        "missing V035 allocation, migration, consolidation or disabled-tenant evidence",
    )
    require(
        actual[15:25] == expected[15:25], "V036 edited ERP records or activated ERP"
    )
    require(
        [r["signature_algorithm"] for r in expected[25]] == ["ed25519", "sm2"]
        and actual[25] == expected[25],
        "V036 failed to preserve both historical Exchange receipts",
    )
    require(actual[26] == expected[26], "V036 changed CA policies, history or effects")
    legacy = expected[10]
    require(
        [(e["policy_status"], e["policy_key"], e["wipe_state"]) for e in legacy]
        == [
            ("offered", 1, "none"),
            ("active", 2, "none"),
            ("offered", 3, "none"),
            ("revoked", 1, "none"),
            ("revoked", 2, "pending"),
            ("revoked", 2, "pending"),
            ("revoked", 2, "acknowledged"),
            ("revoked", 2, "executed"),
        ],
        "incomplete legacy EAS policy or wipe fixture",
    )
    require(
        legacy[4]["wipe_delivery_generation"] is None
        and legacy[5]["wipe_delivery_generation"] == 4,
        "pending wipe fixtures must distinguish committed delivery from an undelivered request",
    )
    for row in legacy:
        row.update(
            company_id=None,
            wire_device_id=None,
            enrollment_generation=None,
            revocation_generation=None,
            policy_version=None,
            has_been_active=row["policy_key"] >= 2,
        )
    require(
        actual[10] == legacy,
        "EAS backfill changed a binding, key, generation or wipe record",
    )
    require(actual == expected, "unexpected data change across V036, V037 and V038")


def check_state(dsn, worker, *, upgraded):
    check_catalog(dsn, CATALOG if upgraded else CATALOG[:35])
    storage = sql(
        dsn,
        """
        SELECT string_agg(c.relpersistence::text,',' ORDER BY c.relname COLLATE "C")
        FROM pg_class c
        WHERE (c.oid='public.outbound_queue_id_seq'::regclass AND c.relkind='S')
           OR (c.oid IN ('public.outbound_queue'::regclass,'public.outbound_queue_hot'::regclass)
               AND c.relkind='r' AND EXISTS (
                   SELECT FROM pg_attrdef d JOIN pg_attribute a
                     ON a.attrelid=d.adrelid AND a.attnum=d.adnum
                   WHERE d.adrelid=c.oid AND a.attname='id'
                     AND pg_get_expr(d.adbin,d.adrelid) =
                         format('nextval(%L::regclass)','public.outbound_queue_id_seq'::regclass)))
    """,
    )
    require(storage == ("p,p,p" if upgraded else "p,u,p"), storage)
    roots = json.loads(
        sql(
            worker,
            """
        SELECT json_agg(json_build_array(
            public.blob_has_live_reference(sha),
            public.blob_gc_live_sources(sha),
            EXISTS (SELECT FROM public.blob_live_catalog() c WHERE c.sha256=sha)
        ) ORDER BY sha)
        FROM (VALUES (repeat('c',64)),(repeat('d',64)),(repeat('e',64))) AS refs(sha)
    """,
        )
    )
    absent = [False, [], False]
    live = [True, ["approval_requests.payload"], True] if upgraded else absent
    require(roots == [live, live, absent], roots)
    if not upgraded:
        require(
            sql(
                dsn,
                f"""
            SELECT to_regprocedure('{COPY}') IS NULL AND to_regprocedure('{RESERVE}') IS NULL
               AND to_regprocedure('{DMARC_SETTLE}') IS NULL
               AND NOT EXISTS (SELECT FROM pg_attribute
                    WHERE attrelid='public.tls_rpt_sessions'::regclass AND NOT attisdropped
                      AND attname='policy_evidence')
               AND to_regprocedure('{PROJECTION_V2}') IS NULL
               AND to_regprocedure('{IMPORT_MESSAGE}') IS NULL
               AND has_function_privilege('setjoin_app','public.drain_outbound_hot()','EXECUTE')
               AND NOT EXISTS (SELECT FROM pg_attribute
                     WHERE attrelid IN ('public.outbound_queue'::regclass,'public.outbound_queue_hot'::regclass)
                       AND attname='requires_binarymime' AND NOT attisdropped)
               AND to_regclass('public.smtp_outbound_claims') IS NULL
               AND to_regclass('public.{ALLOCATION_INDEX}') IS NULL
               AND NOT EXISTS (SELECT FROM pg_attribute
                    WHERE attrelid IN (SELECT relid FROM pg_partition_tree('public.messages'))
                      AND NOT attisdropped
                      AND attname IN ('imap_append_message_id','imap_internal_date','imap_internal_zone'))
               AND to_regprocedure('{EAS_BOUND}') IS NULL AND to_regprocedure('{EAS_TRANSITION}') IS NULL
               AND NOT EXISTS (SELECT FROM pg_attribute
                    WHERE attrelid='public.eas_device_partnerships'::regclass AND NOT attisdropped
                      AND attname IN ('company_id','wire_device_id','enrollment_generation',
                                      'revocation_generation','policy_version','has_been_active'))
               AND NOT EXISTS (SELECT FROM pg_constraint
                    WHERE conrelid='public.outbound_queue_hot'::regclass
                      AND conname='outbound_queue_hot_staging_check')
        """,
            )
            == "t",
            "V036 objects survived a refused migration",
        )
        return
    require(sql(dsn, REPORT_ACCESS) == "t", "unexpected report or journal authority")
    require(sql(dsn, SUBMISSION_INSTALLED) == "t", "invalid submission catalog")
    require(sql(dsn, TRANSFER_COLUMNS) == "t", "invalid BINARYMIME column layout")
    require(sql(dsn, ROUTINES) == "t", "unexpected V036 function settings or grants")
    require(
        sql(dsn, OUTBOUND) == "t", "unexpected SMTP checkpoint authority or triggers"
    )
    require(sql(dsn, DEFINERS) == "t", "worker definers require exact direct grants")
    require(
        sql(dsn, MAILBOX_INVOKERS) == "t", "unexpected mail or Drive invoker grants"
    )
    require(
        sql(
            dsn,
            f"""
        SELECT NOT p.prosecdef AND p.proowner='setjoin_owner'::regrole
           AND p.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']
           AND strpos(p.prosrc,'c.display_name ASC, c.id ASC') > 0
           AND NOT has_function_privilege('public',p.oid,'EXECUTE')
           AND has_function_privilege('setjoin_app',p.oid,'EXECUTE')
           AND has_function_privilege('setjoin_worker',p.oid,'EXECUTE')
        FROM pg_proc p WHERE p.oid='{CONTACT}'::regprocedure
    """,
        )
        == "t",
        "missing V036 stable contact paging or invoker authority",
    )


DEFINERS = """
    WITH expected(signature, app_entry) AS (VALUES
        ('public.admin_reset_password(bigint,bigint,bigint,text,boolean)', true),
        ('public.agent_mail_draft_pending_approval(bigint,bigint,timestamptz)', true),
        ('public.chat_ediscovery_message_json(bigint)', false),
        ('public.guest_active_preview(bigint,bigint,text)', true),
        ('public.guest_transfer(bigint,bigint,bigint)', true),
        ('public.revoke_user_sessions(bigint,text,text,bigint,text,text)', true),
        ('public.rust_compliance_chat_command(bigint,boolean,text,jsonb,text)', true),
        ('public.blob_live_catalog()', false),
        ('public.ca_revalidate_active_lockout_policies()', false),
        ('public.chat_channel_set_classification(bigint,bigint,text)', false),
        ('public.drive_bound_chunk_size_matches(bigint,bigint,bigint,bigint,text,text,bigint)', true),
        ('public.drive_member_grant(bigint,bigint,bigint,text)', true),
        ('public.agent_pending_action_execution_policy(bigint,uuid,jsonb)', true),
        ('public.drive_export_approval_decide(bigint,bigint,text,text)', true),
        ('public.drive_export_approval_decide(bigint,bigint,text,text,bigint)', true),
        ('public.drive_share_approval_decide(bigint,bigint,text,text,bigint)', true),
        ('public.exchange_assessment_delete_finalize(bigint,text,jsonb,text,text,bytea)', true),
        ('public.exchange_assessment_publish_signed(bigint,bigint,text,text,text,text,text,bigint,bytea,bytea,text,jsonb,text,text,bytea)', true),
        ('public.identity_source_rebind_preview(bigint,bigint,bigint,text,uuid)', true),
        ('public.identity_transition_execute(bigint,uuid,text,uuid,bigint,text,uuid)', true),
        ('public.office_save_accept(uuid,text,text,bigint,text,bigint,text,jsonb,text)', true),
        ('public.office_wopi_lock_apply(uuid,text,text,text,text,integer)', true),
        ('public.drive_share_approval_decide(bigint,bigint,text,text)', true),
        ('public.drive_space_members_list(bigint,bigint)', true),
        ('public.drive_worm_pending(bigint)', true),
        ('public.eas_partnership_apply(bigint,bigint,text,bigint,bigint)', true),
        ('public.eas_partnership_apply_bound(bigint,bigint,text,bigint,bigint,bigint,text,numeric,numeric,numeric)', true),
        ('public.erp_bank_statement_import(bigint,bigint,text,date,bigint,text,text,bigint)', true),
        ('public.erp_intercompany_elimination_post(bigint,bigint,bigint,bigint,text,bigint,bigint)', true),
        ('public.guest_set_status(bigint,bigint,text,timestamptz)', true),
        ('public.identity_source_batch_begin(bigint,bigint,uuid,jsonb,jsonb,uuid)', false),
        ('public.jmap_calendar_event_set_occurrence(bigint,bigint,timestamptz,text,jsonb,bigint,integer,boolean)', true),
        ('public.calendar_lock_rsvp_grant(bigint,bigint)', true),
        ('public.jmap_calendar_share_set(bigint,bigint,jsonb,jsonb)', true),
        ('public.mail_draft_replace(bigint,bigint,uuid,uuid,bigint,bigint,jsonb,text)', true),
        ('public.mail_draft_submission_authorize(bigint,bigint,uuid,bigint,bigint,bigint,timestamptz)', false),
        ('public.imap_batch_copy(bigint,bigint,bigint,bigint[],timestamptz[],bigint[])', true),
        ('public.meeting_join_request_create(text,text,bigint)', true),
        ('public.meeting_join_request_poll(text,bigint,text)', true),
        ('public.meeting_local_capture_lease_expire(integer)', false),
        ('public.meeting_participant_event(uuid,text,text,timestamptz)', true),
        ('public.migration_apply_mail_object_v2(bigint,uuid,text,text,text,text,text,bigint,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,bigint,boolean,boolean,text,timestamptz,timestamptz)', false),
        ('public.migration_apply_mail_object(bigint,uuid,text,text,text,text,text,bigint,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,bigint,boolean,boolean,text,timestamptz)', false),
        ('public.trg_drive_vc_refcount_inc_fn()', true),
        ('public.trg_drive_worm_policy_fn()', false)
    )
    SELECT count(*)=(SELECT count(*) FROM expected) AND bool_and(
        p.proowner='setjoin_worker'::regrole AND p.prosecdef
        AND CASE WHEN p.proname='guest_active_preview' THEN 'search_path=pg_catalog, public'
            ELSE 'search_path=pg_catalog, public, pg_temp' END=ANY(p.proconfig)
        AND (p.proname<>'identity_source_batch_begin' OR (
            p.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']
            AND pg_get_expr(p.proargdefaults,0)='NULL::uuid') IS TRUE)
        AND NOT has_function_privilege('public',p.oid,'EXECUTE')
        AND has_function_privilege('setjoin_app',p.oid,'EXECUTE')=r.app_entry
        AND (SELECT count(*)=2+r.app_entry::integer
                 AND bool_and(g.grantor=p.proowner AND NOT g.is_grantable
                              AND g.privilege_type='EXECUTE')
                 AND count(*) FILTER (WHERE g.grantee='setjoin_owner'::regrole)=1
                 AND count(*) FILTER (WHERE g.grantee='setjoin_worker'::regrole)=1
                 AND count(*) FILTER (WHERE g.grantee='setjoin_app'::regrole)=r.app_entry::integer
               FROM aclexplode(p.proacl) g) IS TRUE)
    FROM expected r JOIN pg_proc p ON p.oid=to_regprocedure(r.signature)
"""


# Both fixtures check the precise overloads and every direct EXECUTE grant.
SUBMISSION_CATALOG = """
WITH expected(signature,app_entry,worker_owned,utc,dispatch,defaults,expressions,result,body_hash) AS (VALUES
    ('public.drain_outbound_hot()',
     false, false, false, false, 0, NULL::text,
     'void', '883bb5abcecc89993837ae364331951a6f0cbfe718effee711442aadb49ede4f'),
    ('public.jmap_email_get(bigint,bigint[],text[])',
     true, false, false, false, 1, 'NULL::text[]',
     'jsonb', '8e943184db22017b04df5892247d8d8098e9bd1758ce123003895857ecbed2e5'),
    ('public.jmap_email_submission_set(bigint,bigint,jsonb,jsonb,jsonb)',
     false, true, true, false, 2, 'NULL::jsonb, NULL::jsonb',
     'jsonb', '79b02ec577173858ab57f5aab3da1f6c37e121f71d2e22d47cc7852c829825df'),
    ('public.jmap_email_submission_get(bigint,bigint[])',
     true, false, true, false, 1, 'NULL::bigint[]',
     'jsonb', '52a8cbb2f8af4623e53423b94e4545e658aebdbd1d70f31772e2fa1bed81d630'),
    ('public.jmap_email_submission_query(bigint,jsonb,integer,integer)',
     true, false, false, false, 3, 'NULL::jsonb, 0, 50',
     'jsonb', 'd9008b0c497ba7f596f1dcf14cdf1be8a26b4fc6b75864f6c2516ca9305a8407'),
    ('public.mail_deliver_attributed_v3(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz,bigint,text,text)',
     false, true, false, false, 0, NULL::text,
     'jsonb', '6b4f9e491b795215fb482f7247c9cf5a2ce113b6a36e39411ebf30c1856ddfe8'),
    ('public.mail_external_approval_decide(bigint,bigint,text,text,bigint)',
     true, true, false, false, 0, NULL::text,
     'text', '1db685b52553eee005274e36c6fc2b18a8a80a9fc18c725945bd8d6245e916c7'),
    ('public.mail_external_approval_decide(bigint,bigint,text,text)',
     true, true, false, false, 0, NULL::text,
     'text', '9c1c85d384e2b24d2a62d62dc56c574662264d3fc92cc1fdece55c42bef57fbc'),
    ('public.rule_apply_action(bigint,timestamptz,bigint,jsonb,bigint,boolean)',
     true, false, false, false, 0, NULL::text,
     'boolean', 'ef418ea713a47bac72bc03f8f9b9ca7f90298b0d7d641804ed17235831b33d81'),
    ('public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz)',
     true, false, true, false, 5, 'NULL::timestamp with time zone, false, false, NULL::bigint, NULL::timestamp with time zone',
     'bigint', '5daf82cf61655bb2eee42cefe14128a29aa8cd2851da0dbd9fdf6666789b1e60'),
    ('public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz,text,jsonb)',
     false, true, true, false, 0, NULL::text,
     'bigint', 'c17f9257c38f0e62b0d98e7d7ba911f50287ac688d943065ff52d2901f882c60'),
    ('public.smtp_submission_reserve(bigint,bigint,text,text,jsonb,text)',
     false, true, true, false, 0, NULL::text,
     'jsonb', '7417d60e96781102ac53986fa46ef78baed9fd6dce6bc80e7c7bad92b20bd52e'),
    ('public.smtp_submission_send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,jsonb)',
     false, true, false, true, 0, NULL::text,
     'TABLE(message_id bigint, subject_user_id bigint, subject_mailbox_id bigint, publication_enrolled boolean)', '51acfe7a75df8ba846b0009d018115c7d54a28c9ef6d97d4687e70fcd431e8ff'),
    ('public.smtp_submit_resolved(bigint,bigint,text,text,text,jsonb,jsonb,text,text,text,text,text,bigint,boolean,jsonb,text,text,text,text)',
     false, true, false, true, 0, NULL::text,
     'TABLE(message_id bigint, subject_user_id bigint, subject_mailbox_id bigint, publication_enrolled boolean)', 'ed3874a3666b91d7f3c9c14487c30cef5bacc4c65c3964a86e224ea57ac5fbb0')
), observed AS (
    SELECT p.proname,p.pronargs,p.proconfig,
        (p.prokind='f' AND NOT p.prosecdef AND NOT p.proisstrict AND p.provolatile='v'
         AND p.proretset=e.dispatch AND pg_get_function_result(p.oid)=e.result
         AND p.pronargdefaults=e.defaults
         AND pg_get_expr(p.proargdefaults,0) IS NOT DISTINCT FROM e.expressions
         AND encode(sha256(convert_to(replace(p.prosrc,chr(13),''),'UTF8')),'hex')=e.body_hash
         AND p.proowner=CASE WHEN e.worker_owned THEN 'setjoin_worker'::regrole ELSE c.relowner END
         AND NOT has_function_privilege('public',p.oid,'EXECUTE')
         AND has_function_privilege('setjoin_app',p.oid,'EXECUTE')=e.app_entry
         AND has_function_privilege('setjoin_worker',p.oid,'EXECUTE')
         AND (SELECT bool_and(g.grantor=p.proowner AND NOT g.is_grantable AND g.privilege_type='EXECUTE')
                     AND array_agg(g.grantee ORDER BY g.grantee)=ARRAY(
                        SELECT DISTINCT role_id FROM (VALUES
                            (p.proowner,true),('setjoin_worker'::regrole::oid,true),
                            ('setjoin_app'::regrole::oid,e.app_entry)
                        ) AS allowed(role_id,admitted) WHERE admitted ORDER BY role_id)
                FROM aclexplode(p.proacl) g)) IS TRUE AS valid,
        (cardinality(p.proconfig)=1+e.utc::int+e.dispatch::int
         AND 'search_path=pg_catalog, public, pg_temp'=ANY(p.proconfig)
         AND (NOT e.utc OR EXISTS (SELECT FROM unnest(p.proconfig) cfg WHERE lower(cfg)='timezone=utc'))
         AND (NOT e.dispatch OR 'app.smtp_submission_phase=dispatch'=ANY(p.proconfig))) IS TRUE AS settings
      FROM expected e JOIN pg_proc p ON p.oid=to_regprocedure(e.signature)
      JOIN pg_class c ON c.oid='public.schema_migrations'::regclass
)
"""
SUBMISSION_INSTALLED = (
    SUBMISSION_CATALOG
    + """
SELECT count(*)=14 AND bool_and(valid AND settings) FROM observed
"""
)

# Standalone replay restores these four source declarations before the
# operator normalizes paths. The actual definitions and ACLs must still match.
SUBMISSION_RELOADED = (
    SUBMISSION_CATALOG
    + """
SELECT count(*)=14 AND bool_and((valid AND CASE
    WHEN proname='mail_deliver_attributed_v3' THEN proconfig=ARRAY['search_path=pg_catalog, public']
    WHEN proname IN ('jmap_email_submission_query','drain_outbound_hot') THEN proconfig IS NULL
    WHEN proname='send' AND pronargs=22 THEN
        cardinality(proconfig)=2 AND 'search_path=pg_catalog, public'=ANY(proconfig)
        AND EXISTS (SELECT FROM unnest(proconfig) cfg WHERE lower(cfg)='timezone=utc')
    ELSE settings END) IS TRUE) FROM observed
"""
)

TRANSFER_COLUMNS = """
SELECT count(*)=2 AND bool_and((
    c.relnatts=17 AND a.attnum=17 AND NOT a.attisdropped AND a.attnotnull AND a.atthasdef
    AND a.attidentity='' AND a.attgenerated='' AND a.atttypid='boolean'::regtype
    AND pg_get_expr(d.adbin,d.adrelid)='false'
    AND NOT EXISTS (SELECT FROM aclexplode(a.attacl) g WHERE g.grantee<>c.relowner
                    OR g.grantor<>c.relowner OR g.is_grantable)
) IS TRUE)
FROM pg_class c JOIN pg_attribute a ON a.attrelid=c.oid AND a.attname='requires_binarymime'
 JOIN pg_attrdef d ON d.adrelid=c.oid AND d.adnum=a.attnum
WHERE c.oid IN ('public.outbound_queue_hot'::regclass,'public.outbound_queue'::regclass)
"""


MAILBOX_INVOKERS = f"""
    SELECT count(*)=6
      AND (SELECT count(*) FROM pg_proc
            WHERE pronamespace='public'::regnamespace AND proname='import_message')=1
      AND bool_and((
        NOT p.prosecdef AND p.proowner='setjoin_owner'::regrole
        AND (p.oid NOT IN ('{EMAIL_UPDATE}'::regprocedure,'{EVENT_GET}'::regprocedure) OR
             (p.pronargdefaults=0 AND p.proargdefaults IS NULL AND NOT p.proisstrict))
        AND p.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']
        AND NOT has_function_privilege('public',p.oid,'EXECUTE')
        AND has_function_privilege('setjoin_app',p.oid,'EXECUTE')
        AND has_function_privilege('setjoin_worker',p.oid,'EXECUTE')
        AND (SELECT array_agg(g.grantee::regrole::text ORDER BY g.grantee::regrole::text)
                    = ARRAY['setjoin_app','setjoin_owner','setjoin_worker']
               AND bool_and(g.grantor=p.proowner AND NOT g.is_grantable AND g.privilege_type='EXECUTE')
               FROM aclexplode(p.proacl) g)
    ) IS TRUE)
    FROM pg_proc p WHERE p.oid IN ('{MAILBOX_QUERY}'::regprocedure,'{MAILBOX_DELTA}'::regprocedure,
                                   '{DRIVE_LOCK}'::regprocedure,'{IMPORT_MESSAGE}'::regprocedure,
                                   '{EMAIL_UPDATE}'::regprocedure,'{EVENT_GET}'::regprocedure)
"""


CA_AUTHORITY = f"""
    WITH relations(id, runtime, rights) AS (VALUES
        ('public.conditional_access_policies'::regclass,'setjoin_worker',ARRAY['DELETE','INSERT','SELECT','UPDATE']),
        ('public.ca_signin_log'::regclass,'setjoin_worker',ARRAY['DELETE','INSERT','SELECT','UPDATE']),
        ('public.conditional_access_policies_id_seq'::regclass,'setjoin_worker',ARRAY['SELECT','USAGE']),
        ('public.ca_signin_log_id_seq'::regclass,'setjoin_worker',ARRAY['SELECT','USAGE']),
        ('public.ca_runtime_policies'::regclass,'setjoin_app',ARRAY['SELECT'])
    )
    SELECT (SELECT count(*)=5 AND bool_and((
        c.relowner='setjoin_owner'::regrole
        AND (SELECT array_agg(g.privilege_type ORDER BY g.privilege_type COLLATE "C")=r.rights
                    AND bool_and(g.grantee=r.runtime::regrole AND g.grantor=c.relowner AND NOT g.is_grantable)
               FROM aclexplode(c.relacl) g WHERE g.grantee<>c.relowner)
        AND NOT EXISTS (SELECT FROM pg_attribute a, LATERAL aclexplode(a.attacl) g
                         WHERE a.attrelid=c.oid AND g.grantee<>c.relowner)
        AND CASE WHEN c.relkind='S'
            THEN NOT has_sequence_privilege('setjoin_app',c.oid,'SELECT,USAGE,UPDATE')
            WHEN r.runtime='setjoin_worker'
            THEN NOT has_table_privilege('setjoin_app',c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
             AND NOT has_any_column_privilege('setjoin_app',c.oid,'SELECT,INSERT,UPDATE,REFERENCES')
            ELSE c.relkind='v' AND c.reloptions @> ARRAY['security_barrier=true']
             AND pg_relation_is_updatable(c.oid,true)=0
             AND (SELECT array_agg(a.attname::text ORDER BY a.attnum)
                    FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped)
                 = ARRAY['id','name','priority','state','scope_type','scope_target',
                         'exclude_users','exclude_groups','conditions','actions']
            END
    ) IS TRUE) FROM relations r JOIN pg_class c ON c.oid=r.id)
    AND (SELECT count(*)=3 AND bool_and(relrowsecurity AND relforcerowsecurity)
           FROM pg_class WHERE oid IN ('public.ca_signin_log'::regclass,'public.users'::regclass,
                                        'public.user_group_members'::regclass))
    AND NOT EXISTS (SELECT FROM pg_policy WHERE polrelid='public.ca_signin_log'::regclass)
    AND (SELECT count(*)=8 AND bool_and((
        p.proowner='setjoin_owner'::regrole AND NOT p.prosecdef
        AND p.proconfig=ARRAY[CASE WHEN p.proname='rust_ca_policy_promote'
            THEN 'search_path=pg_catalog, public' ELSE 'search_path=pg_catalog, public, pg_temp' END]
        AND NOT has_function_privilege('setjoin_app',p.oid,'EXECUTE')
        AND has_function_privilege('setjoin_worker',p.oid,'EXECUTE')
        AND (SELECT array_agg(g.grantee::regrole::text ORDER BY g.grantee::regrole::text)
                    = ARRAY['setjoin_owner','setjoin_worker']
               AND bool_and(g.grantor=p.proowner AND NOT g.is_grantable AND g.privilege_type='EXECUTE')
               FROM aclexplode(p.proacl) g)
    ) IS TRUE) FROM pg_proc p WHERE p.oid IN (
        '{CA_IMPACT}'::regprocedure,'{CA_PROMOTE}'::regprocedure,'{CA_APPEND}'::regprocedure,
        '{CA_PRUNE}'::regprocedure,'{CA_COVERAGE}'::regprocedure,'{CA_GUARD}'::regprocedure,
        '{CA_REACH}'::regprocedure,'public.rust_ca_policy_promote(bigint,bigint)'::regprocedure))
    AND (SELECT proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']
                AND provolatile='v' AND pronargs=0
           FROM pg_proc WHERE oid='{CA_REVALIDATE}'::regprocedure)
"""


REPORT_ACCESS = f"""
    SELECT NOT p.prosecdef AND NOT p.proisstrict AND p.provolatile='v'
       AND p.proowner='setjoin_owner'::regrole AND p.prorettype='bigint'::regtype
       AND p.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']
       AND NOT has_function_privilege('setjoin_app',p.oid,'EXECUTE')
       AND has_function_privilege('setjoin_worker',p.oid,'EXECUTE')
       AND (SELECT array_agg(g.grantee::regrole::text ORDER BY g.grantee::regrole::text)
                    = ARRAY['setjoin_owner','setjoin_worker']
               AND bool_and(g.grantor=p.proowner AND NOT g.is_grantable AND g.privilege_type='EXECUTE')
              FROM aclexplode(p.proacl) g)
       AND (SELECT count(*)=2 AND bool_and(
                   NOT has_function_privilege('public',j.oid,'EXECUTE')
               AND NOT has_function_privilege('setjoin_app',j.oid,'EXECUTE')
               AND has_function_privilege('setjoin_worker',j.oid,'EXECUTE'))
              FROM pg_proc j WHERE j.pronamespace='public'::regnamespace
                AND j.proname IN ('journaling_failure','journaling_retry'))
       AND EXISTS (SELECT FROM pg_attribute WHERE attrelid='public.tls_rpt_sessions'::regclass
                    AND attname='policy_evidence' AND atttypid='jsonb'::regtype AND attnotnull AND atthasdef)
       AND (SELECT count(*)=3 AND bool_and((c.relrowsecurity AND c.relforcerowsecurity
               AND NOT has_table_privilege('setjoin_app',c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
               AND NOT has_any_column_privilege('setjoin_app',c.oid,'SELECT,INSERT,UPDATE,REFERENCES')
               AND NOT EXISTS (SELECT FROM pg_attribute a, LATERAL aclexplode(a.attacl) g
                                WHERE a.attrelid=c.oid AND g.grantee<>c.relowner)
               AND (SELECT array_agg(g.privilege_type ORDER BY g.privilege_type COLLATE "C")
                           = CASE WHEN c.relname='tls_rpt_sessions' THEN ARRAY['DELETE','INSERT','SELECT','UPDATE']
                                  ELSE ARRAY['INSERT','SELECT'] END
                       AND bool_and(g.grantee='setjoin_worker'::regrole AND g.grantor=c.relowner AND NOT g.is_grantable)
                      FROM aclexplode(c.relacl) g WHERE g.grantee<>c.relowner)) IS TRUE)
              FROM pg_class c WHERE c.relnamespace='public'::regnamespace
                AND c.relname IN ('tls_rpt_sessions','journaling_envelopes','journaling_dead_letter'))
      FROM pg_proc p WHERE p.oid='{DMARC_SETTLE}'::regprocedure
"""


ROUTINES = f"""
    SELECT count(*)=2 AND bool_and(
        p.proowner='setjoin_worker'::regrole AND p.prosecdef=r.is_copy
        AND ('search_path=pg_catalog, public, pg_temp'=ANY(p.proconfig)) IS TRUE
        AND EXISTS (SELECT FROM unnest(p.proconfig) cfg WHERE lower(cfg)='timezone=utc')
        AND NOT has_function_privilege('public',p.oid,'EXECUTE')
        AND has_function_privilege('setjoin_worker',p.oid,'EXECUTE')
        AND has_function_privilege('setjoin_app',p.oid,'EXECUTE')=r.is_copy)
    FROM (VALUES ('{COPY}'::regprocedure,true),('{RESERVE}'::regprocedure,false))
         AS r(signature,is_copy)
    JOIN pg_proc p ON p.oid=r.signature
"""


OUTBOUND = """
    SELECT EXISTS (
        SELECT FROM pg_class c WHERE c.oid='public.smtp_outbound_claims'::regclass
          AND c.relowner='setjoin_owner'::regrole AND c.relpersistence='p'
          AND c.relrowsecurity AND c.relforcerowsecurity
          AND NOT EXISTS (SELECT FROM pg_policy WHERE polrelid=c.oid)
          AND NOT has_any_column_privilege('setjoin_app',c.oid,'SELECT,INSERT,UPDATE,REFERENCES')
          AND NOT has_table_privilege('setjoin_app',c.oid,'DELETE,TRUNCATE,TRIGGER,MAINTAIN')
          AND NOT EXISTS (SELECT FROM aclexplode(c.relacl) g
                          WHERE g.grantee NOT IN (c.relowner,'setjoin_worker'::regrole))
          AND NOT EXISTS (SELECT FROM pg_attribute a, LATERAL aclexplode(a.attacl) g
                          WHERE a.attrelid=c.oid AND g.grantee<>c.relowner)
          AND (SELECT array_agg(g.privilege_type ORDER BY g.privilege_type)
               FROM aclexplode(c.relacl) g WHERE g.grantee='setjoin_worker'::regrole)
              = ARRAY['DELETE','INSERT','SELECT','UPDATE']
    ) AND (
        SELECT count(*)=3 FROM pg_trigger
        WHERE tgrelid='public.outbound_queue'::regclass AND NOT tgisinternal AND tgenabled='O'
          AND tgfoid='public.trg_outbound_queue_status_guard()'::regprocedure
          AND tgqual IS NULL AND tgattr::text='' AND tgnargs=0 AND tgconstraint=0
          AND (tgname::text,tgtype) IN (('outbound_queue_insert_guard',7),
              ('outbound_queue_delete_guard',11),('outbound_queue_status_guard',19))
    ) AND (
        SELECT count(*)=7 AND bool_and(
            NOT p.prosecdef AND p.proowner=CASE WHEN r.worker_owned
                THEN 'setjoin_worker'::regrole ELSE 'setjoin_owner'::regrole END
            AND ('search_path=pg_catalog, public, pg_temp'=ANY(p.proconfig)) IS TRUE
            AND NOT EXISTS (SELECT FROM unnest(p.proconfig) cfg WHERE cfg LIKE 'synchronous_commit=%')
            AND NOT has_function_privilege('public',p.oid,'EXECUTE')
            AND NOT has_function_privilege('setjoin_app',p.oid,'EXECUTE')
            AND has_function_privilege('setjoin_worker',p.oid,'EXECUTE'))
        FROM (VALUES
            ('public.smtp_outbound_claim(bigint,bigint,integer,text)'::regprocedure,true),
            ('public.smtp_outbound_progress(bigint,bigint,integer,text,text,integer,text)'::regprocedure,true),
            ('public.smtp_outbound_settle(bigint,bigint,integer,text,boolean[],text,text)'::regprocedure,true),
            ('public.smtp_outbound_recover(bigint,bigint,integer,text)'::regprocedure,true),
            ('public.startup_recovery()'::regprocedure,false),
            ('public.rust_mailsec_queue_retry(bigint)'::regprocedure,false),
            ('public.rust_mailsec_queue_bounce(bigint)'::regprocedure,false)
        ) AS r(signature,worker_owned) JOIN pg_proc p ON p.oid=r.signature
    ) AND (
        SELECT count(*)=5 AND bool_and((r.setting=ANY(p.proconfig)) IS TRUE)
        FROM (VALUES
            ('smtp_submission_send','app.smtp_submission_phase=dispatch'),
            ('smtp_submit_resolved','app.smtp_submission_phase=dispatch'),
            ('group_moderation_approval_decide','app.smtp_moderation_replay=true'),
            ('mail_vacation_reply','app.smtp_vacation_creates=[]')
        ) AS r(name,setting) JOIN pg_proc p ON p.proname=r.name AND p.pronamespace='public'::regnamespace
    )
"""


def drive_state(dsn):
    return json.loads(
        sql(
            dsn,
            """
        SELECT jsonb_object_agg(c.scope_key||':'||left(c.sha256,1), to_jsonb(c))
          FROM public.drive_chunks c WHERE EXISTS (
            SELECT FROM public.drive_version_chunks vc
              JOIN public.drive_file_versions v ON v.id=vc.version_id
             WHERE v.author_user_id=73601 AND v.space_id IN (73641,73642,73643)
               AND vc.scope_key=c.scope_key AND vc.chunk_sha256=c.sha256
          )
    """,
        )
    )


def check_drive_backfill(before, after):
    require(
        set(before) == {"s73642:1"} | {f"g:{i}" for i in range(10)},
        "incomplete physical Drive key fixture",
    )
    expected = {key: dict(row) for key, row in before.items()}
    require(
        expected["g:1"]["ref_count"] == 2,
        "expected two references to the shared Drive key",
    )
    require(
        all(expected[key]["ref_count"] == 2 for key in ("g:0", "g:8")),
        "mixed retention fixture needs both content revisions",
    )
    require(
        all(not row["worm_pending"] for row in before.values()),
        "Drive fixture must start with settled receipts",
    )
    # The shared key keeps the longest finite promise. A separate local
    # object with the same digest retains its own, shorter deadline.
    for key in ("g:1", "g:8"):
        expected[key]["retain_until"] = before[key]["worm_applied_until"]
    for key in ("g:1", "g:8", "s73642:1", "g:9"):
        expected[key].update(worm_applied_until=None, worm_pending=True)
    expected["g:2"].update(
        retain_until=before["g:3"]["retain_until"], worm_pending=True
    )
    # Check every field of the settled, unretained, expired, preview and
    # Chat-only controls, including original storage keys and refcounts.
    require(
        after["g:0"] == before["g:0"],
        "an unattached revision lost its governance receipt",
    )
    require(
        after["g:8"]["worm_pending"],
        "an attached compliance revision kept weaker evidence",
    )
    require(
        after == expected, "Drive backfill changed unrelated content or lost a deadline"
    )


def refusal_state(dsn, upgraded):
    """Include all catalog grants, definitions, queue defaults and ledger stamps."""
    catalog = sql(
        dsn,
        """
        SELECT jsonb_build_array(
            (SELECT jsonb_agg(m ORDER BY version) FROM public.schema_migrations m),
            (SELECT jsonb_agg(e ORDER BY schema_version) FROM public.schema_migration_evidence e),
            (SELECT md5(string_agg(md5(to_jsonb(p)::text),'' ORDER BY p.oid))
               FROM pg_proc p WHERE p.pronamespace='public'::regnamespace),
            (SELECT md5(jsonb_agg(jsonb_build_array(c.oid,c.relname,c.relowner,c.relacl,
                      c.relpersistence,c.relrowsecurity,c.relforcerowsecurity,c.reloptions) ORDER BY c.oid)::text)
               FROM pg_class c WHERE c.relnamespace='public'::regnamespace),
            (SELECT md5(jsonb_agg(jsonb_build_array(a.attrelid,a.attnum,a.attacl,d.adbin)
                      ORDER BY a.attrelid,a.attnum)::text)
               FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid
               LEFT JOIN pg_attrdef d ON d.adrelid=c.oid AND d.adnum=a.attnum
              WHERE c.relnamespace='public'::regnamespace AND a.attnum>0
                AND (a.attacl IS NOT NULL OR d.oid IS NOT NULL)),
            (SELECT jsonb_agg(t ORDER BY t.oid) FROM pg_trigger t
              WHERE t.tgrelid IN ('public.outbound_queue'::regclass,
                                  'public.drive_version_chunks'::regclass,'public.drive_spaces'::regclass,
                                  'public.eas_device_partnerships'::regclass,'public.ca_signin_log'::regclass)),
            (SELECT jsonb_agg(k ORDER BY k.oid) FROM pg_constraint k
              WHERE k.conrelid IN ('public.eas_device_partnerships'::regclass,
                                   'public.exchange_assessment_receipts'::regclass)),
            (SELECT jsonb_agg(p ORDER BY p.oid) FROM pg_policy p
              WHERE p.polrelid IN ('public.eas_device_partnerships'::regclass,'public.ca_signin_log'::regclass)),
            (SELECT jsonb_agg(a ORDER BY a.attnum) FROM pg_attribute a
              WHERE a.attrelid='public.eas_device_partnerships'::regclass AND a.attnum>0),
            (SELECT jsonb_agg(a ORDER BY a.attrelid,a.attnum)
               FROM pg_partition_tree('public.messages') tree
               JOIN pg_attribute a ON a.attrelid=tree.relid
              WHERE a.attname IN ('imap_append_message_id','imap_internal_date','imap_internal_zone')
                AND NOT a.attisdropped),
            (SELECT jsonb_agg(k ORDER BY k.oid)
               FROM pg_partition_tree('public.messages') tree
               JOIN pg_constraint k ON k.conrelid=tree.relid
              WHERE k.conname='messages_imap_internal_date_check'),
            (SELECT nspacl FROM pg_namespace WHERE nspname='public'),
            (SELECT jsonb_agg(a ORDER BY a.oid) FROM pg_default_acl a),
            (SELECT jsonb_build_array(last_value,is_called,log_cnt) FROM public.outbound_queue_id_seq),
            (SELECT to_jsonb(m) FROM pg_sequence m WHERE m.seqrelid='public.outbound_queue_id_seq'::regclass))
    """,
    )
    claims = (
        sql(
            dsn,
            "SELECT jsonb_agg(c ORDER BY queue_id) FROM public.smtp_outbound_claims c",
        )
        if upgraded
        else None
    )
    return (
        snapshot(dsn),
        catalog,
        claims,
        drive_state(dsn),
        calendar_history(dsn),
        submission_history(dsn),
    )


def inspect_target(owner, valid, *, append_valid=True, source=False, v035_valid=True):
    # The column contract applies even when ordinary role repair is allowed.
    grants = "false" if source else "true"
    flags = sql(
        owner,
        f"PREPARE probe(boolean) AS {INSPECT}; EXECUTE probe({grants})",
    )
    # Both versions protect occurrence execution. Only V036 also inspects
    # the direct owner grant, the exact declaration and the getter.
    expected = ["t"] * 4 + [
        "t" if v035_valid else "f",
        "t" if valid else "f",
        "t" if append_valid else "f",
    ]
    require(flags.splitlines()[-1].split("|") == expected, flags)


def standalone(owner, failure=None, *, source=GRANTS):
    result = subprocess.run(
        [
            "psql",
            clean_dsn(owner),
            "-Xwq",
            "-v",
            "ON_ERROR_STOP=1",
            "--single-transaction",
            "-f",
            "-",
        ],
        input=source,
        env=pg_env(owner),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if failure is None:
        require(
            result.returncode == 0,
            f"standalone grants failed ({result.returncode}) {result.stderr}",
        )
    else:
        require(
            result.returncode == 3 and failure in result.stderr,
            f"expected standalone refusal {failure} ({result.returncode}) {result.stderr}",
        )


def reject_drift(
    dsn, owner, run, damage, repair, failure, *, upgraded, local=True, v035_valid=True
):
    sql(owner, damage)
    try:
        before = refusal_state(dsn, upgraded)
        if upgraded:
            inspect_target(owner, False, v035_valid=v035_valid)
            for action in ("provision-roles", "provision-roles", "apply"):
                run(action, failure=failure, current=True)
                require(refusal_state(dsn, True) == before, (action, damage))
        else:
            run(failure=failure)
            require(refusal_state(dsn, False) == before, damage)
        if local:
            standalone(owner, failure)
            require(refusal_state(dsn, upgraded) == before, damage)
    finally:
        # The fixture administrator revokes as the object owner even when
        # setjoin_owner itself has just received a grant option.
        sql(dsn, repair)
    if upgraded:
        inspect_target(owner, True)


def apply_while_acknowledging(dsn, worker, run):
    """A previous worker extends its receipt while V036 waits on the exact key."""
    with (
        ThreadPoolExecutor(max_workers=1) as pool,
        subprocess.Popen(
            ["psql", clean_dsn(worker), "-XwqAt", "-v", "ON_ERROR_STOP=1"],
            env=pg_env(worker),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        ) as writer,
    ):
        try:
            writer.stdin.write("""
                BEGIN;
                SELECT pg_backend_pid() FROM pg_advisory_xact_lock(
                    hashtextextended('drive-chunk:g:'||repeat('1',64),0));
            """)
            writer.stdin.flush()
            pid = int(writer.stdout.readline())
            result = pool.submit(run)
            sql(
                dsn,
                f"""
                DO $wait$
                BEGIN
                    FOR attempt IN 1..1000 LOOP
                        IF EXISTS (
                            SELECT FROM pg_locks l WHERE l.locktype='advisory' AND NOT l.granted
                               AND {pid}=ANY(pg_blocking_pids(l.pid))
                        ) THEN RETURN; END IF;
                        PERFORM pg_sleep(0.01);
                    END LOOP;
                    RAISE EXCEPTION 'V036 did not wait for the Drive storage worker';
                END;
                $wait$;
            """,
            )
            writer.stdin.write("""
                UPDATE public.drive_chunks c
                   SET worm_applied_until=c.worm_applied_until+interval '1 day'
                 WHERE c.scope_key='g' AND c.sha256=repeat('1',64)
                RETURNING to_jsonb(c);
                COMMIT;
            """)
            writer.stdin.flush()
            receipt = json.loads(writer.stdout.readline())
        finally:
            writer.stdin.close()
            require(
                writer.wait(timeout=10) == 0, "concurrent storage worker did not commit"
            )
        return result.result(), receipt


def worker_race(worker, first, second, late, end):
    def session():
        return subprocess.Popen(
            ["psql", clean_dsn(worker), "-XwqAt", "-v", "ON_ERROR_STOP=1"],
            env=pg_env(worker) | {"PGCONNECT_TIMEOUT": "10"},
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )

    def start(actor, command):
        actor.stdin.write(f"SET statement_timeout='15s'; {command};\n")
        actor.stdin.flush()
        require(
            select.select([actor.stdout], [], [], 15)[0], "worker transaction stalled"
        )
        return int(actor.stdout.readline())

    with session() as holder, session() as waiter:
        try:
            require(start(holder, f"BEGIN; {first}") == 1, "missing locked target")
            pid = start(waiter, "SELECT pg_backend_pid()")
            waiter.stdin.write(f"{second};\n")
            waiter.stdin.flush()
            output, _ = holder.communicate(
                f"""
                DO $wait$
                BEGIN
                    FOR attempt IN 1..1000 LOOP
                        IF pg_backend_pid()=ANY(pg_blocking_pids({pid})) THEN RETURN; END IF;
                        PERFORM pg_sleep(0.01);
                    END LOOP;
                    RAISE EXCEPTION 'worker transaction did not block';
                END $wait$;
                {late}
                {end};
                """,
                timeout=20,
            )
            result, _ = waiter.communicate(timeout=20)
            require(
                holder.returncode == waiter.returncode == 0, "worker transaction failed"
            )
            require(output.strip() == ("1" if late else ""), "missing late edit")
            return result.strip()
        finally:
            for actor in (holder, waiter):
                if actor.poll() is None:
                    actor.kill()


def exercise_retention(worker):
    """V029 forbids physical deletion after a hold. Only committed removals publish."""
    sql(
        worker,
        """
        INSERT INTO public.mailboxes(id,domain_id,email,display_name,type,is_primary)
        VALUES (75411,73600,'retain@v036.invalid','Retention','personal',false);
        INSERT INTO public.retention_policies(id,name,domain_id,retain_days,action)
        VALUES (75401,'V036 expiry',73600,1,'delete'), (75402,'V036 replacement',73600,1,'delete');
        """,
    )
    policy = "WHERE domain_id=73600 AND id=75401"
    hold = f"UPDATE public.retention_policies SET action='hold' {policy} RETURNING 1"
    lock_policy = f"SELECT 1 FROM public.retention_policies {policy} FOR UPDATE"
    tag = """WHERE EXISTS (
        SELECT FROM public.messages m WHERE m.mailbox_id=75411
          AND (m.id,m.received_at)=(t.message_id,t.received_at))"""
    lock_tag = f"SELECT 1 FROM public.message_retention_tags t {tag} FOR UPDATE OF t"

    def edit(change):
        return f"UPDATE public.message_retention_tags t SET {change} {tag} RETURNING 1"

    extend = edit("expires_at='2099-01-01 UTC'")
    forever = edit("expires_at=NULL")
    replace = edit("policy_id=75402")
    expire = edit("expires_at='2000-01-01 UTC'")
    sweep = "SELECT public.enforce_retention(1)"
    # The policy's FK probe needs KEY SHARE on the tag while the sweep waits
    # for the policy. An exclusive tag lock would deadlock here.
    refuse = f"""
        DO $fk$
        BEGIN
            DELETE FROM public.retention_policies {policy};
            RAISE EXCEPTION 'referenced policy was not protected';
        EXCEPTION WHEN SQLSTATE '23503' THEN NULL;
        END $fk$;
        SELECT 1;
    """
    # Each expected survivor carries policy ID, action and UTC expiry date.
    held = [75401, "hold", "2000-01-01"]
    extended = [75401, "delete", "2099-01-01"]
    replaced = [75402, "delete", "2000-01-01"]
    number = 0
    for name, first, second, late, on_commit, on_rollback in (
        ("late hold", lock_tag, sweep, hold + ";", held, None),
        ("policy first", hold, sweep, "", held, None),
        ("extend", extend, sweep, "", extended, None),
        ("forever", forever, sweep, "", [75401, "delete", None], None),
        ("replace", replace, sweep, "", replaced, None),
        ("policy FK", lock_policy, sweep, refuse, None, None),
        ("sweep first", sweep, hold, "", None, held),
    ):
        for end, live in (("COMMIT", on_commit), ("ROLLBACK", on_rollback)):
            number += 1
            mid = 75420 + number
            ref = f"inbound/{mid:064x}"
            sql(
                worker,
                f"""
                UPDATE public.mailboxes SET used_bytes=30 WHERE id=75411 AND domain_id=73600;
                WITH m AS (
                    INSERT INTO public.messages
                        (id,mailbox_id,folder_id,message_id,from_addr,thread_id,size_bytes,raw_ref)
                    VALUES ({mid},75411,public.get_tag_id('Inbox',75411),'ret-{mid}',
                            'retain@v036.invalid','ret-{mid}',10,'{ref}')
                    RETURNING id,received_at
                )
                INSERT INTO public.message_retention_tags(message_id,received_at,policy_id,expires_at)
                SELECT id,received_at,75401,'2000-01-01 UTC' FROM m;
                """,
            )
            effects = f"""
                SELECT jsonb_build_array(used_bytes,jmap_email_state,jmap_mailbox_state,
                    (SELECT count(*) FROM public.messages WHERE mailbox_id=75411 AND id={mid}),
                    (SELECT jsonb_build_array(t.policy_id,p.action,(t.expires_at AT TIME ZONE 'UTC')::date)
                       FROM public.message_retention_tags t JOIN public.retention_policies p ON p.id=t.policy_id
                      WHERE t.message_id={mid} AND p.domain_id=73600),
                    (SELECT count(*) FROM public.jmap_changes_journal WHERE mailbox_id=75411
                      AND entity_id={mid} AND datatype='email' AND op='destroyed'),
                    (SELECT count(*) FROM public.message_trace WHERE message_id='ret-{mid}'
                      AND event='expired' AND details->>'mailbox_id'='75411'),
                    (SELECT count(*) FROM public.orphaned_message_blobs WHERE raw_ref='{ref}'))
                FROM public.mailboxes WHERE id=75411 AND domain_id=73600
            """
            result = worker_race(worker, first, second, late, end)
            expected = "0" if live and second == sweep else "1"
            require(result == expected, (name, end, result))
            if live:
                state = json.loads(sql(worker, effects))
                require(
                    state == [30, number - 1, number - 1, 1, live, 0, 0, 0],
                    (name, end, state),
                )
            sql(
                worker,
                f"UPDATE public.retention_policies SET action='delete' {policy}; {expire}",
            )
            if live:
                require(sql(worker, sweep) == "1", (name, end, "release"))
            require(sql(worker, sweep) == "0", (name, end, "retry"))
            state = json.loads(sql(worker, effects))
            require(state == [20, number, number, 0, None, 1, 1, 1], (name, end, state))
    sql(
        worker,
        "DELETE FROM public.retention_policies WHERE domain_id=73600 AND id IN (75401,75402)",
    )


def exercise_drive_drift(dsn, owner, run, *, upgraded):
    table = "public.drive_version_chunks"
    name = "trg_drive_vc_refcount_inc"
    reject_drift(
        dsn,
        owner,
        run,
        f"ALTER TABLE {table} DISABLE TRIGGER {name}",
        f"ALTER TABLE {table} ENABLE TRIGGER {name}",
        DRIVE_FAILURE,
        upgraded=upgraded,
        local=upgraded,
    )
    if not upgraded:
        return
    prefix = "CREATE OR REPLACE TRIGGER trg_drive_worm_policy"
    source = (ROOT / "sql/reducers/trg_drive_worm_policy_fn.sql").read_text(
        encoding="utf-8"
    )
    trigger = source[source.index(prefix) :]
    for broken in (
        trigger.replace(
            "classification,retention_days,worm_mode ON", "classification ON"
        ),
        trigger.replace("NEW.classification='gxp'", "NEW.classification='regular'"),
        trigger.replace(POLICY, REFCOUNT),
    ):
        require(
            broken != trigger, "trigger mutation fixture did not change the trigger"
        )
        reject_drift(dsn, owner, run, broken, trigger, DRIVE_FAILURE, upgraded=True)
    reject_drift(
        dsn,
        owner,
        run,
        f"CREATE TRIGGER duplicate_refcount AFTER INSERT ON {table} FOR EACH ROW EXECUTE FUNCTION {REFCOUNT}",
        f"DROP TRIGGER duplicate_refcount ON {table}",
        DRIVE_FAILURE,
        upgraded=True,
    )


def exercise_append_drift(dsn, owner, run, *, upgraded):
    """An unexpected column or stale COPY requires a deliberate repair."""
    table = "public.messages"
    column = "imap_append_message_id"
    old = f"ALTER TABLE {table} ADD COLUMN {column}"
    drop = f"ALTER TABLE {table} DROP COLUMN {column}"
    if not upgraded:
        cases = [(f"{old} text", drop), (f"{old} varchar(80)", drop)]
    else:
        leaf = sql(
            owner,
            """
            SELECT t.relid FROM pg_partition_tree('public.messages') t
              JOIN pg_class c ON c.oid=t.relid
             WHERE t.isleaf AND c.relnamespace='public'::regnamespace
             ORDER BY t.relid::oid LIMIT 1
            """,
        )
        require(leaf, "missing physical message partition")
        restore = f"ALTER TABLE {table} RENAME COLUMN v036_saved_mid TO {column}"
        rename = f"ALTER TABLE {table} RENAME COLUMN {column} TO v036_saved_mid"
        original = sql(owner, f"SELECT pg_get_functiondef('{COPY}'::regprocedure)")
        stale = original.replace("v_message.imap_append_message_id", "NULL::text", 1)
        require(stale != original, "COPY fixture lacks the APPEND source value")
        cases = [
            (rename, restore),
            (f"{rename}; {old} varchar", f"{drop}; {restore}"),
            (
                f"ALTER TABLE {table} ALTER COLUMN {column} SET DEFAULT ''",
                f"ALTER TABLE {table} ALTER COLUMN {column} DROP DEFAULT",
            ),
            (
                f"ALTER TABLE ONLY {leaf} ALTER COLUMN {column} SET DEFAULT ''",
                f"ALTER TABLE ONLY {leaf} ALTER COLUMN {column} DROP DEFAULT",
            ),
            (
                f"CREATE UNIQUE INDEX v036_unique_mid ON {leaf} (lower({column}))",
                "DROP INDEX public.v036_unique_mid",
            ),
            (stale, original),
        ]
    for damage, repair in cases:
        sql(owner, damage)
        try:
            before = refusal_state(dsn, upgraded)
            inspect_target(owner, True, append_valid=False, source=True)
            if upgraded:
                inspect_target(owner, True, append_valid=False)
                run("provision-roles", failure=APPEND_FAILURE)
                require(
                    refusal_state(dsn, True) == before, "grant repair hid column drift"
                )
            # Source inspection fails before the runner opens a migration
            # transaction. Exercise the embedded SQL path separately below.
            run(failure=APPEND_FAILURE, preflight=True)
            require(refusal_state(dsn, upgraded) == before, "apply hid column drift")
            standalone(owner, APPEND_FAILURE)
            require(
                refusal_state(dsn, upgraded) == before, "role pass hid column drift"
            )
            if not upgraded:
                migration = ROOT / "sql/dbschema" / CATALOG[35][1]
                standalone(owner, APPEND_FAILURE, source=migration.read_text("utf-8"))
                require(
                    refusal_state(dsn, False) == before,
                    "V036 failed to roll back a preexisting column",
                )
        finally:
            sql(owner, repair)
        inspect_target(owner, True, source=not upgraded)


def exercise_eas_drift(dsn, owner, run, *, upgraded):
    table = "public.eas_device_partnerships"
    for damage, repair in (
        (
            f"ALTER TABLE {table} DISABLE TRIGGER trg_eas_wipe_transition_guard",
            f"ALTER TABLE {table} ENABLE TRIGGER trg_eas_wipe_transition_guard",
        ),
        (
            f"GRANT UPDATE (policy_key) ON {table} TO setjoin_app",
            f"REVOKE UPDATE (policy_key) ON {table} FROM setjoin_app",
        ),
        (
            f"CREATE POLICY v036_eas_extra ON {table} FOR SELECT TO setjoin_app USING (true)",
            f"DROP POLICY v036_eas_extra ON {table}",
        ),
    ):
        reject_drift(
            dsn, owner, run, damage, repair, EAS_EVIDENCE_FAILURE, upgraded=upgraded
        )
    for constraint in (
        "eas_policy_phase",
        "eas_wipe_evidence",
        "eas_delivery_evidence",
        "eas_device_partnerships_policy_status_check",
        *(
            (
                "eas_enrollment_binding",
                "eas_enrollment_limits",
                "eas_activation_history",
            )
            if upgraded
            else ()
        ),
    ):
        before = sql(
            owner,
            f"""
            SELECT pg_get_constraintdef(oid) FROM pg_constraint
             WHERE conrelid='{table}'::regclass AND conname='{constraint}' AND convalidated
        """,
        )
        require(before.startswith("CHECK ("), f"missing {constraint}")
        change = f"ALTER TABLE {table} DROP CONSTRAINT {constraint}, ADD CONSTRAINT {constraint} "
        if constraint in (
            "eas_policy_phase",
            "eas_wipe_evidence",
            "eas_delivery_evidence",
        ):
            expected = EAS_EVIDENCE_FAILURE
        else:
            expected = EAS_SHAPE_FAILURE if upgraded else EAS_SOURCE_FAILURE
        reject_drift(
            dsn,
            owner,
            run,
            change + "CHECK (true)",
            change + before,
            expected,
            upgraded=upgraded,
            local=upgraded or expected == EAS_EVIDENCE_FAILURE,
        )
    saved = sql(
        owner,
        "SELECT pg_get_functiondef('public.eas_wipe_transition_guard()'::regprocedure)",
    )
    stale = saved.replace("BEGIN", "BEGIN\n  -- stale wipe implementation", 1)
    require(stale != saved, "missing EAS wipe guard fixture")
    reject_drift(
        dsn,
        owner,
        run,
        stale,
        saved,
        "V036 enrollment or retention definition drift"
        if upgraded
        else EAS_SOURCE_FAILURE,
        upgraded=upgraded,
        local=upgraded,
    )
    if upgraded:
        reject_drift(
            dsn,
            owner,
            run,
            f"ALTER TABLE {table} ALTER COLUMN has_been_active SET DEFAULT true",
            f"ALTER TABLE {table} ALTER COLUMN has_been_active SET DEFAULT false",
            EAS_SHAPE_FAILURE,
            upgraded=True,
        )


def exercise_eas_contract(app, worker):
    # Exercise actual constraints independently of the bound wrapper's
    # input validation. Every invalid insert must fail on its stated CHECK.
    sql(
        worker,
        """
        BEGIN;
        DO $invalid$
        DECLARE r record; failed text;
        BEGIN
            FOR r IN SELECT * FROM (VALUES
                ('eas_activation_history','active',2,false,NULL,NULL,NULL,NULL,NULL),
                ('eas_activation_history','offered',1,true,NULL,NULL,NULL,NULL,NULL),
                ('eas_policy_phase','active',3,true,NULL,NULL,NULL,NULL,NULL),
                ('eas_policy_phase','offered',2,true,NULL,NULL,NULL,NULL,NULL),
                ('eas_device_partnerships_policy_status_check','unknown',1,false,NULL,NULL,NULL,NULL,NULL),
                ('eas_enrollment_binding','offered',1,false,7,NULL,1,1,1),
                ('eas_enrollment_binding','blocked',1,false,NULL,NULL,NULL,NULL,NULL),
                ('eas_enrollment_binding','unprovisioned',1,false,NULL,NULL,NULL,NULL,NULL),
                ('eas_enrollment_limits','offered',1,false,0,'Phone9',1,1,1),
                ('eas_enrollment_limits','offered',1,false,7,'Phone-9',1,1,1),
                ('eas_enrollment_limits','offered',1,false,7,repeat('A',33),1,1,1),
                ('eas_enrollment_limits','offered',1,false,7,'Phone9',1.5,1,1),
                ('eas_enrollment_limits','offered',1,false,7,'Phone9',1,0,1),
                ('eas_enrollment_limits','offered',1,false,7,'Phone9',1,1,18446744073709551616)
            ) AS v(reason,status,key,activated,company,wire,enrollment,revocation,version) LOOP
                BEGIN
                    INSERT INTO public.eas_device_partnerships
                        (tenant_id,mailbox_id,user_id,device_id,policy_status,policy_key,
                         policy_key_generation,grant_generation,has_been_active,company_id,wire_device_id,
                         enrollment_generation,revocation_generation,policy_version)
                    VALUES (73600,73611,73601,73809,r.status,r.key,r.key,r.key,r.activated,
                            r.company,r.wire,r.enrollment,r.revocation,r.version);
                    RAISE EXCEPTION 'missing EAS check %',r.reason;
                EXCEPTION WHEN check_violation THEN
                    GET STACKED DIAGNOSTICS failed=CONSTRAINT_NAME;
                    IF failed IS DISTINCT FROM r.reason THEN RAISE; END IF;
                END;
            END LOOP;
        END;
        $invalid$;
        ROLLBACK;
    """,
    )
    sql(
        app,
        """
        BEGIN;
        SET LOCAL app.current_tenant_id='73600';
        SET LOCAL app.current_user_id='73601';
        SET LOCAL app.current_mailbox_id='73611';
        DO $eas$
        DECLARE p public.eas_device_partnerships%ROWTYPE;
        BEGIN
            PERFORM set_config('app.current_device_id','73801',true);
            SELECT * INTO STRICT p FROM public.eas_partnership_apply(73611,73801,'ack_policy',1,1);
            IF NOT p.has_been_active OR p.policy_key<>2 OR p.company_id IS NOT NULL THEN
                RAISE EXCEPTION 'legacy acknowledgement changed enrollment';
            END IF;
            PERFORM set_config('app.current_device_id','73802',true);
            BEGIN
                PERFORM public.eas_partnership_apply_bound(73611,73802,'sync',2,2,7,'Phone9',1,1,1);
                RAISE EXCEPTION 'a legacy device fabricated a wire binding';
            EXCEPTION WHEN insufficient_privilege THEN NULL;
            END;
            SELECT * INTO STRICT p FROM public.eas_partnership_apply(73611,73802,'sync',2,2);
            IF p.policy_status<>'active' OR NOT p.has_been_active OR p.grant_generation<>2 THEN
                RAISE EXCEPTION 'legacy active key failed to sync';
            END IF;
            PERFORM set_config('app.current_device_id','73804',true);
            BEGIN
                PERFORM public.eas_partnership_apply(73611,73804,'offer',2,1);
                RAISE EXCEPTION 'legacy unswept revocation was reversible';
            EXCEPTION WHEN insufficient_privilege THEN NULL;
            END;
            PERFORM set_config('app.current_device_id','73805',true);
            BEGIN
                PERFORM public.eas_partnership_apply(73611,73805,'ack_wipe',3);
                RAISE EXCEPTION 'unobserved delivery was acknowledged';
            EXCEPTION WHEN insufficient_privilege THEN NULL;
            END;
            PERFORM set_config('app.current_device_id','73806',true);
            SELECT * INTO STRICT p FROM public.eas_partnership_apply(73611,73806,'ack_wipe',4);
            IF p.wipe_state<>'acknowledged' OR p.wipe_delivery_generation<>4 OR p.grant_generation<>5 THEN
                RAISE EXCEPTION 'committed legacy delivery lost its generation';
            END IF;
            PERFORM set_config('app.current_device_id','73809',true);
            SELECT * INTO STRICT p FROM public.eas_partnership_apply_bound(
                73611,73809,'offer',0,0,7,'Phone9',1,1,18446744073709551615);
            SELECT * INTO STRICT p FROM public.eas_partnership_apply_bound(
                73611,73809,'block_policy',p.grant_generation,p.policy_key,7,'Phone9',1,1,18446744073709551615);
            IF p.policy_status<>'blocked' OR p.revoked_at IS NOT NULL OR p.has_been_active
               OR p.policy_key<>1 OR p.grant_generation<>2 OR p.policy_version<>18446744073709551615 THEN
                RAISE EXCEPTION 'bound refusal rewrote the original key or evidence';
            END IF;
        END;
        $eas$;
        ROLLBACK;
    """,
    )


def exercise_replay_drift(dsn, owner, run):
    # A default can change without changing either pronargdefaults or prosrc.
    for signature, default, changed in (
        (DRIVE_LOCK, "DEFAULT 480", "DEFAULT 481"),
        (IMPORT_MESSAGE, "DEFAULT NULL::timestamp with time zone", "DEFAULT now()"),
        (BATCH, "DEFAULT NULL::uuid", "DEFAULT gen_random_uuid()"),
        (MAILBOX_QUERY, "DEFAULT 0", "DEFAULT 1"),
        (MAILBOX_DELTA, "DEFAULT '0'::text", "DEFAULT '1'::text"),
        (OCCURRENCE, "DEFAULT false", "DEFAULT true"),
        (EMAIL_GET, "DEFAULT NULL::text[]", "DEFAULT ARRAY['id']::text[]"),
        (SUBMIT_SET, "DEFAULT NULL::jsonb", "DEFAULT '{}'::jsonb"),
        (SUBMIT_GET, "DEFAULT NULL::bigint[]", "DEFAULT ARRAY[1]::bigint[]"),
        (SUBMIT_QUERY, "DEFAULT 50", "DEFAULT 49"),
    ):
        saved = sql(owner, f"SELECT pg_get_functiondef('{signature}'::regprocedure)")
        for old, new in (
            (default, changed),
            ("BEGIN", "BEGIN\n  -- previous implementation"),
        ):
            stale = saved.replace(old, new, 1)
            require(stale != saved, f"missing definition control for {signature}")
            reject_drift(
                dsn,
                owner,
                run,
                stale,
                saved,
                "V036 enrollment or retention definition drift",
                upgraded=True,
            )

    for signature, old, new in (
        (PROJECTION_V2, "p_sent_at => p_sent_at", "p_sent_at => NULL"),
        (PROJECTION, "p_date,NULL::timestamptz", "p_date,p_date"),
        (
            DRAIN,
            "SELECT * FROM drained;",
            "SELECT * FROM drained ON CONFLICT DO NOTHING;",
        ),
        (RULE_ACTION, "p_received_at=transaction_timestamp()", "true"),
        (RULE_ACTION, "'rule_target'", "'wrong_target'"),
        (DELIVER_V3, "'rule_target'", "'wrong_target'"),
        (RESERVE, "Unexpected SMTP transfer metadata", "previous transfer check"),
        (APPROVE, "Invalid SMTP transfer mode", "previous approval check"),
    ):
        saved = sql(owner, f"SELECT pg_get_functiondef('{signature}'::regprocedure)")
        stale = saved.replace(old, new, 1)
        require(stale != saved, f"missing definition control for {signature}")
        reject_drift(
            dsn,
            owner,
            run,
            stale,
            saved,
            "V036 enrollment or retention definition drift",
            upgraded=True,
        )

    saved = sql(owner, f"SELECT pg_get_functiondef('{EVENT_GET}'::regprocedure)")
    stale = saved.replace("END, v_free_busy_status)", "END, NULL)", 1)
    require(stale != saved, "missing event override comparison")
    reject_drift(
        dsn,
        owner,
        run,
        stale,
        saved,
        "V036 enrollment or retention definition drift",
        upgraded=True,
    )

    saved = sql(owner, f"SELECT pg_get_functiondef('{EMAIL_UPDATE}'::regprocedure)")
    stale = saved.replace("COALESCE(v_added_location, v_old_folder)", "v_old_folder", 1)
    require(stale != saved, "missing Archive Undo implementation")
    reject_drift(
        dsn,
        owner,
        run,
        stale,
        saved,
        "V036 enrollment or retention definition drift",
        upgraded=True,
    )


def exercise_definer_preflight(dsn, owner, run, signature, diagnostic):
    # A pending apply checks every definer before entering the migration.
    # Exercise both SQL guards independently against the same damaged ACL.
    sql(owner, f"GRANT EXECUTE ON FUNCTION {signature} TO PUBLIC")
    try:
        before = refusal_state(dsn, False)
        run(failure=diagnostic, preflight=True)
        require(refusal_state(dsn, False) == before, "preflight changed V035")
        migration = ROOT / "sql/dbschema" / CATALOG[35][1]
        for source in (migration.read_text("utf-8"), GRANTS):
            standalone(owner, f"{ACL_FAILURE} for {signature}", source=source)
            require(refusal_state(dsn, False) == before, "ACL refusal changed V035")
    finally:
        sql(dsn, f"REVOKE EXECUTE ON FUNCTION {signature} FROM PUBLIC")


def exercise_grant_drift(dsn, owner, run, *, upgraded):
    """Preexisting ACLs survive CREATE OR REPLACE. Never conceal a delegated right."""
    cases = [
        (CA_PROMOTE, "setjoin_worker", True),
        (DRIVE_LOCK, "PUBLIC", False),
        (BANK_IMPORT, "pg_monitor", False),
        ("public.erp_migration_mapping_guard()", "pg_monitor", False),
        (BATCH, "pg_monitor", False),
        (DRAIN, "pg_monitor", False),
        (RULE_ACTION, "setjoin_app", True),
        (EMAIL_GET, "pg_monitor", False),
        (SUBMIT_SET, "PUBLIC", False),
        (SUBMIT_QUERY, "setjoin_worker", True),
        (SUBMIT_GET, "setjoin_app", True),
        (EVENT_GET, "PUBLIC", False),
        (EVENT_GET, "setjoin_worker", True),
        (OCCURRENCE, "pg_monitor", False),
        (OCCURRENCE, "setjoin_app", True),
        (EMAIL_UPDATE, "PUBLIC", False),
        (EMAIL_UPDATE, "setjoin_app", True),
        (MAILBOX_QUERY, "pg_monitor", False),
        (MAILBOX_DELTA, "setjoin_worker", True),
        (RECOVER, "pg_monitor", False),
        (VANISHED, "setjoin_app", True),
        (CONTACT, "PUBLIC", False),
        (CONTACT, "pg_monitor", False),
        (CONTACT, "setjoin_app", True),
        (CONTACT, "setjoin_worker", True),
        (LOBBY, "pg_monitor", False),
        (LOBBY, "setjoin_app", True),
        (LIVE, "pg_monitor", False),
        (LIVE, "setjoin_owner", True),
        (REFCOUNT, "setjoin_app", True),
        (EAS_APPLY, "pg_monitor", False),
    ]
    if not upgraded:
        exercise_definer_preflight(
            dsn, owner, run, CA_IMPACT, CA_IMPACT_PREFLIGHT_FAILURE
        )
        exercise_definer_preflight(dsn, owner, run, BATCH, BATCH_PREFLIGHT_FAILURE)
        exercise_definer_preflight(
            dsn, owner, run, OCCURRENCE, OCCURRENCE_PREFLIGHT_FAILURE
        )
    else:
        cases.extend(
            [
                (CA_IMPACT, "PUBLIC", False),
                (CA_REVALIDATE, "PUBLIC", False),
                (CA_GUARD, "pg_monitor", False),
                (DMARC_SETTLE, "setjoin_worker", True),
                (IMPORT_MESSAGE, "setjoin_app", True),
                (PROJECTION_V2, "PUBLIC", False),
                (PROJECTION, "setjoin_owner", True),
                (BATCH, "PUBLIC", False),
                (OCCURRENCE, "PUBLIC", False),
                (LIVE, "PUBLIC", False),
                (POLICY, "PUBLIC", False),
                (POLICY, "pg_monitor", False),
                (EAS_BOUND, "setjoin_app", True),
                (EAS_TRANSITION, "setjoin_owner", False),
                (CHAT, "pg_monitor", False),
                (SEEN, "setjoin_app", True),
                (COPY, "pg_monitor", False),
                (COPY, "setjoin_app", True),
                (RESERVE, "setjoin_owner", False),
                (DELIVER_V3, "pg_monitor", False),
                (
                    "public.smtp_outbound_claim(bigint,bigint,integer,text)",
                    "pg_monitor",
                    False,
                ),
            ]
        )
    for fn, role, delegate in cases:
        grant = f"GRANT EXECUTE ON FUNCTION {fn} TO {role}"
        revoke = f"EXECUTE ON FUNCTION {fn} FROM {role}"
        if delegate:
            grant += " WITH GRANT OPTION"
            revoke = "GRANT OPTION FOR " + revoke
        reject_drift(
            dsn,
            owner,
            run,
            grant,
            "REVOKE " + revoke,
            ACL_FAILURE,
            upgraded=upgraded,
            v035_valid=(fn, role) != (OCCURRENCE, "PUBLIC"),
        )


def exercise_queue_drift(dsn, owner, run, *, upgraded):
    last_value, is_called, cold_max, hot_max = json.loads(
        sql(
            owner,
            f"""
        SELECT jsonb_build_array(last_value, is_called,
                   (SELECT max(id) FROM public.outbound_queue),
                   (SELECT max(id) FROM public.outbound_queue_hot))
          FROM {SEQUENCE}
    """,
        )
    )
    maximum = max(cold_max, hot_max)
    next_id = last_value + int(is_called)
    require(
        1 < maximum < next_id,
        f"invalid queue fixture: {cold_max=}, {hot_max=}, {last_value=}, {is_called=}",
    )
    restore = f"SELECT setval('{SEQUENCE}',{last_value},{str(is_called).lower()})"

    def refuse(damage, repair):
        reject_drift(
            dsn,
            owner,
            run,
            damage,
            repair,
            QUEUE_FAILURE if upgraded else "(SQLSTATE P0001)",
            upgraded=upgraded,
            local=upgraded,
        )

    # A shared dependency alone does not prove that nextval supplies both IDs.
    default = f"nextval('{SEQUENCE}'::regclass)"
    for table in ("public.outbound_queue_hot", "public.outbound_queue"):
        alter = f"ALTER TABLE {table} ALTER COLUMN id"
        fix = f"{alter} SET DEFAULT {default}"
        refuse(f"{alter} DROP DEFAULT", fix)
        refuse(f"{alter} SET DEFAULT {default} + {default}", fix)
        refuse(f"{alter} SET DEFAULT nextval('public.users_id_seq'::regclass)", fix)
    for invalid, valid in (
        ("OWNED BY NONE", "OWNED BY public.outbound_queue.id"),
        ("CACHE 2", "CACHE 1"),
        ("CYCLE", "NO CYCLE"),
        ("INCREMENT BY 2", "INCREMENT BY 1"),
    ):
        refuse(
            f"ALTER SEQUENCE {SEQUENCE} {invalid}", f"ALTER SEQUENCE {SEQUENCE} {valid}"
        )
    # Rolled-back sends consume sequence values even though their rows vanish.
    # Test a real cold ID collision and an ID beyond the next allocation.
    for queue_id in (cold_max, next_id + 1):
        refuse(
            f"""
            DO $stage$
            DECLARE inserted integer;
            BEGIN
                INSERT INTO public.outbound_queue_hot
                    (id,mailbox_id,message_id,from_addr,rcpt_addrs,raw_ref,dedup_key)
                SELECT {queue_id},mailbox_id,'bad-id',from_addr,rcpt_addrs,'bad-id','bad-id'
                  FROM public.outbound_queue WHERE mailbox_id=73611 AND dedup_key='v036-cold';
                GET DIAGNOSTICS inserted = ROW_COUNT;
                IF inserted <> 1 THEN
                    RAISE EXCEPTION 'expected one staged row for ID {queue_id}, got %', inserted;
                END IF;
            END $stage$;
            """,
            f"""DELETE FROM public.outbound_queue_hot
                 WHERE id={queue_id} AND mailbox_id=73611 AND dedup_key='bad-id'""",
        )
    for value, called in ((maximum, "false"), (maximum - 1, "true")):
        refuse(f"SELECT setval('{SEQUENCE}',{value},{called})", restore)
    if upgraded:
        try:
            for value, called in ((maximum + 1, "false"), (maximum, "true")):
                sql(owner, f"SELECT setval('{SEQUENCE}',{value},{called})")
                expected = sql(owner, f"SELECT last_value,is_called FROM {SEQUENCE}")
                inspect_target(owner, True)
                standalone(owner)
                run("provision-roles")
                require(
                    sql(owner, f"SELECT last_value,is_called FROM {SEQUENCE}")
                    == expected,
                    "queue inspection consumed an ID or changed is_called",
                )
        finally:
            sql(owner, restore)


def exercise_transfer_drift(dsn, owner, run):
    # Damage one heap at a time. Any positional or default mismatch can
    # change the meaning of the drain's INSERT SELECT *.
    for table in ("public.outbound_queue_hot", "public.outbound_queue"):
        prefix = f"ALTER TABLE {table} ALTER COLUMN requires_binarymime"
        for damage, repair in (
            (f"{prefix} SET DEFAULT true", f"{prefix} SET DEFAULT false"),
            (f"{prefix} DROP DEFAULT", f"{prefix} SET DEFAULT false"),
            (f"{prefix} DROP NOT NULL", f"{prefix} SET NOT NULL"),
            (
                f"ALTER TABLE {table} RENAME requires_binarymime TO bad_transfer",
                f"ALTER TABLE {table} RENAME bad_transfer TO requires_binarymime",
            ),
            (
                f"GRANT UPDATE (requires_binarymime) ON {table} TO pg_monitor",
                f"REVOKE UPDATE (requires_binarymime) ON {table} FROM pg_monitor",
            ),
        ):
            reject_drift(dsn, owner, run, damage, repair, QUEUE_FAILURE, upgraded=True)


def exercise_authority_drift(dsn, owner, run):
    """An extra grantee or even a partially effective status trigger must block repair."""
    guard = "public.trg_outbound_queue_status_guard()"
    update = "CREATE OR REPLACE TRIGGER outbound_queue_status_guard BEFORE UPDATE"
    target = "ON public.outbound_queue FOR EACH ROW"
    correct = f"{update} {target} EXECUTE FUNCTION {guard}"
    failure = "V036 requires private durable claims and complete outbound guards"
    for damage, restore in (
        (
            "GRANT SELECT ON public.smtp_outbound_claims TO pg_monitor",
            "REVOKE SELECT ON public.smtp_outbound_claims FROM pg_monitor",
        ),
        (
            "GRANT SELECT (token) ON public.smtp_outbound_claims TO pg_monitor",
            "REVOKE SELECT (token) ON public.smtp_outbound_claims FROM pg_monitor",
        ),
        (
            "GRANT SELECT ON public.smtp_outbound_claims TO PUBLIC",
            "REVOKE SELECT ON public.smtp_outbound_claims FROM PUBLIC",
        ),
        (
            "GRANT SELECT ON public.smtp_outbound_claims TO setjoin_worker WITH GRANT OPTION",
            "REVOKE GRANT OPTION FOR SELECT ON public.smtp_outbound_claims FROM setjoin_worker",
        ),
        (
            "GRANT TRUNCATE ON public.smtp_outbound_claims TO setjoin_worker",
            "REVOKE TRUNCATE ON public.smtp_outbound_claims FROM setjoin_worker",
        ),
        (
            "ALTER TABLE public.outbound_queue DISABLE TRIGGER outbound_queue_delete_guard",
            "ALTER TABLE public.outbound_queue ENABLE TRIGGER outbound_queue_delete_guard",
        ),
        (f"{update} OF status {target} EXECUTE FUNCTION {guard}", correct),
        (
            f"{update} {target} WHEN (OLD.status <> NEW.status) EXECUTE FUNCTION {guard}",
            correct,
        ),
        (
            f"{update} {target} EXECUTE FUNCTION public.trg_outbound_queue_dsn()",
            correct,
        ),
    ):
        reject_drift(dsn, owner, run, damage, restore, failure, upgraded=True)
    # Fail late, after blanket grants and the V036 matrix have executed.
    # The unrelated missing grant must also remain missing after each failure.
    reject_drift(
        dsn,
        owner,
        run,
        f"ALTER FUNCTION {CONTACT} SET statement_timeout='10s'; REVOKE EXECUTE ON FUNCTION {COPY} FROM setjoin_app",
        f"ALTER FUNCTION {CONTACT} RESET statement_timeout; GRANT EXECUTE ON FUNCTION {COPY} TO setjoin_app",
        ACL_FAILURE,
        upgraded=True,
    )


def exercise_checkpoint(dsn, app, worker):
    """Leave one real in-flight attempt for the double provisioning check."""
    sql(
        worker,
        """
        BEGIN;
        SET LOCAL synchronous_commit=off;
        DO $claim$
        DECLARE q bigint; version text; token text;
        BEGIN
            SELECT id,xmin::text INTO STRICT q,version FROM public.outbound_queue
             WHERE mailbox_id=73611 AND dedup_key='v036-cold';
            SELECT claim INTO STRICT token FROM public.smtp_outbound_claim(q,73611,0,version);
            IF current_setting('synchronous_commit') <> 'on' THEN
                RAISE EXCEPTION 'claim did not require durable commit';
            END IF;
            PERFORM set_config('synchronous_commit','off',true);
            IF public.smtp_outbound_progress(q,73611,0,token,'begin',1,NULL) IS NOT TRUE THEN
                RAISE EXCEPTION 'body checkpoint was refused';
            END IF;
            IF current_setting('synchronous_commit') <> 'on' THEN
                RAISE EXCEPTION 'body checkpoint was not made durable';
            END IF;
            IF public.rust_mailsec_queue_bounce(q) OR public.rust_mailsec_queue_retry(q) THEN
                RAISE EXCEPTION 'admin operation interrupted a live transfer';
            END IF;
        END $claim$;
        COMMIT;
    """,
    )
    for role in (app, worker):
        sql(
            role,
            """
            DO $guard$
            DECLARE key text;
            BEGIN
                FOREACH key IN ARRAY ARRAY['v036-cold','v036-reset'] LOOP
                    BEGIN
                        UPDATE public.outbound_queue SET last_error='overwrite'
                         WHERE mailbox_id=73611 AND dedup_key=key;
                        RAISE EXCEPTION 'protected evidence was writable';
                    EXCEPTION WHEN SQLSTATE 'BZ012' THEN NULL;
                    END;
                    BEGIN
                        DELETE FROM public.outbound_queue WHERE mailbox_id=73611 AND dedup_key=key;
                        RAISE EXCEPTION 'protected evidence was removable';
                    EXCEPTION WHEN SQLSTATE 'BZ012' THEN NULL;
                    END;
                END LOOP;
                BEGIN
                    INSERT INTO public.outbound_queue(message_id,from_addr,rcpt_addrs,raw_ref,status)
                    VALUES ('forged','from@v036.invalid',ARRAY['to@outside.invalid'],'forged','sending');
                    RAISE EXCEPTION 'runtime inserted a protected state';
                EXCEPTION WHEN SQLSTATE 'BZ012' THEN NULL;
                END;
            END $guard$;
        """,
        )
    sql(
        dsn,
        """
        DO $probe$
        BEGIN
            BEGIN
                DELETE FROM public.outbound_queue WHERE mailbox_id=73611 AND dedup_key='v036-cold';
                RAISE EXCEPTION 'deletion cascaded through a live claim';
            EXCEPTION WHEN foreign_key_violation THEN NULL;
            END;
            BEGIN
                UPDATE public.outbound_queue_hot SET status='uncertain'
                 WHERE mailbox_id=73611 AND dedup_key='v036-hot';
                RAISE EXCEPTION 'undrainable staging row admitted';
            EXCEPTION WHEN check_violation THEN NULL;
            END;
        END $probe$;
    """,
    )


def live_claim(dsn):
    return sql(
        dsn,
        """
        SELECT to_jsonb(c) FROM public.smtp_outbound_claims c
        JOIN public.outbound_queue q ON q.id=c.queue_id AND q.mailbox_id=c.mailbox_id
        WHERE q.mailbox_id=73611 AND q.dedup_key='v036-cold' AND q.status='sending'
          AND c.attempt=q.attempt_count AND c.in_flight=1 AND c.accepted=ARRAY[false]
    """,
    )


def exercise_duplicate_allocation(dsn, owner, run):
    """A forced-RLS owner cannot use a row query to find every duplicate."""
    prior = refusal_state(dsn, False)
    # This disposable fixture has two invoices with matching amounts. The
    # recorded mapping of R2 to I2 is the independent correction authority.
    sql(
        dsn,
        """
        UPDATE public.erp_bank_statements SET reconciled_invoice_id=74421
         WHERE tenant_id=73600 AND company_id=74401 AND statement_id=74432
           AND external_ref='R2' AND reconciled_invoice_id=74422
    """,
    )
    try:
        duplicate = refusal_state(dsn, False)
        count = """
            SELECT count(*) FROM public.erp_bank_statements
             WHERE tenant_id=73600 AND company_id=74401 AND reconciled_invoice_id=74421
        """
        require(sql(dsn, count) == "2", "missing historical duplicate allocation")
        require(sql(owner, count) == "0", "migration owner unexpectedly bypassed RLS")
        for _ in range(2):
            run(failure="(SQLSTATE 23505)")
            require(
                refusal_state(dsn, False) == duplicate,
                "index rejection changed historical ERP receipts or other evidence",
            )
            require(
                sql(owner, f"SELECT to_regclass('public.{ALLOCATION_INDEX}') IS NULL")
                == "t",
                "a failed allocation build left an index behind",
            )
    finally:
        sql(
            dsn,
            """
            UPDATE public.erp_bank_statements b SET reconciled_invoice_id=i.invoice_id
              FROM public.erp_invoices i
             WHERE b.tenant_id=73600 AND b.company_id=74401 AND b.statement_id=74432
               AND b.external_ref='R2' AND b.reconciled_invoice_id=74421
               AND i.tenant_id=b.tenant_id AND i.company_id=b.company_id
               AND i.invoice_id=74422 AND i.invoice_number='I2'
               AND i.currency_code=b.currency_code AND i.total_minor=abs(b.amount_minor)
        """,
        )
    require(
        refusal_state(dsn, False) == prior,
        "fixture correction changed more than the independently verified invoice link",
    )


def exercise_erp_drift(dsn, owner, run):
    index = f"public.{ALLOCATION_INDEX}"
    table = "public.erp_bank_statements"
    columns = "(tenant_id,company_id,reconciled_invoice_id)"
    create = f"CREATE UNIQUE INDEX {ALLOCATION_INDEX} ON {table} {columns}"
    original = f"{create} WHERE reconciled_invoice_id IS NOT NULL"
    for damaged in (
        f"{create} WHERE reconciled_invoice_id>0",
        original.replace("UNIQUE ", ""),
        original.replace(columns, "(company_id,tenant_id,reconciled_invoice_id)"),
    ):
        reject_drift(
            dsn,
            owner,
            run,
            f"DROP INDEX {index}; {damaged}",
            f"DROP INDEX {index}; {original}",
            ERP_FAILURE,
            upgraded=True,
        )
    reject_drift(
        dsn,
        owner,
        run,
        "ALTER INDEX public.erp_statement_invoice_idx RENAME TO v036_missing_fk_index",
        "ALTER INDEX public.v036_missing_fk_index RENAME TO erp_statement_invoice_idx",
        ERP_FAILURE,
        upgraded=True,
    )
    for relation, trigger in (
        ("erp_migration_batches", "erp_migration_batch_guard"),
        ("erp_migration_mappings", "erp_migration_mapping_guard"),
    ):
        reject_drift(
            dsn,
            owner,
            run,
            f"ALTER TABLE public.{relation} DISABLE TRIGGER {trigger}",
            f"ALTER TABLE public.{relation} ENABLE TRIGGER {trigger}",
            ERP_FAILURE,
            upgraded=True,
        )


def exercise_erp_contract(dsn, app):
    # The migration and all committed fixtures leave ERP disabled. Opt in
    # only inside this rollback transaction to test the app's actual grants.
    sql(
        app,
        """
        BEGIN;
        SET LOCAL app.current_user_id='73601';
        DO $disabled$
        BEGIN
            BEGIN
                PERFORM public.erp_company_tx_enter(73600,74401);
                RAISE EXCEPTION 'upgrade activated ERP';
            EXCEPTION WHEN insufficient_privilege THEN NULL;
            END;
        END;
        $disabled$;
        ROLLBACK;
    """,
    )
    sql(
        dsn,
        """
        BEGIN;
        UPDATE public.erp_tenant_settings SET erp_enabled=true WHERE tenant_id=73600 AND NOT erp_enabled;
        SET LOCAL ROLE setjoin_app;
        SET LOCAL app.current_user_id='73601';
        DO $erp$
        DECLARE v_batch bigint; v_old bigint;
        BEGIN
            IF public.erp_company_tx_enter(73600,74401) IS DISTINCT FROM ARRAY['company_admin'] THEN
                RAISE EXCEPTION 'missing active CompanyTx';
            END IF;
            IF public.erp_bank_statement_import(73600,74401,'R1','2024-03-01',100,'CNY','csv',74421)<>74431
               OR public.erp_bank_statement_import(73600,74401,'R3','2024-03-01',100,'CNY','csv')<>74434 THEN
                RAISE EXCEPTION 'allocation retry lost historical identity';
            END IF;
            BEGIN
                PERFORM public.erp_bank_statement_import(73600,74401,'R5','2024-03-01',100,'CNY','csv',74421);
                RAISE EXCEPTION 'second full allocation was accepted';
            EXCEPTION WHEN unique_violation THEN
                IF SQLERRM<>'Conflicting bank allocation' THEN RAISE; END IF;
            END;
            BEGIN
                PERFORM public.erp_bank_statement_import(73600,74401,'R1','2024-03-01',100,'CNY','csv',74422);
                RAISE EXCEPTION 'changed-reference retry was accepted';
            EXCEPTION WHEN SQLSTATE 'BZ040' THEN NULL;
            END;
            IF (SELECT count(*) FROM public.erp_bank_statements WHERE tenant_id=73600 AND company_id=74401)<>4
               OR EXISTS (SELECT FROM public.erp_bank_statements WHERE tenant_id=73600 AND company_id=74402) THEN
                RAISE EXCEPTION 'allocation conflict changed a receipt or exposed another company';
            END IF;
            FOREACH v_old IN ARRAY ARRAY[74441,74442] LOOP
                BEGIN
                    PERFORM public.erp_migration_batch_transition(73600,74401,v_old,'cutover');
                    RAISE EXCEPTION 'unverified legacy batch reached cutover';
                EXCEPTION WHEN insufficient_privilege THEN NULL;
                END;
                PERFORM public.erp_migration_batch_transition(73600,74401,v_old,'rolled_back');
            END LOOP;
            v_batch := public.erp_migration_batch_create(73600,74401,'new-batch');
            BEGIN
                PERFORM public.erp_migration_batch_transition(73600,74401,v_batch,'frozen');
                RAISE EXCEPTION 'empty migration was frozen';
            EXCEPTION WHEN insufficient_privilege THEN NULL;
            END;
            BEGIN
                PERFORM public.erp_migration_mapping_add(73600,74401,v_batch,'party','P',74412);
                RAISE EXCEPTION 'foreign party accepted';
            EXCEPTION WHEN insufficient_privilege THEN NULL;
            END;
            PERFORM public.erp_migration_mapping_add(73600,74401,v_batch,'party','P',74411);
            PERFORM public.erp_migration_batch_transition(73600,74401,v_batch,'frozen');
            PERFORM public.erp_migration_batch_transition(73600,74401,v_batch,'cutover');
            BEGIN
                PERFORM public.erp_intercompany_elimination_post(73600,74401,74451,74402,'FX',100,100);
                RAISE EXCEPTION 'mixed-currency elimination accepted';
            EXCEPTION WHEN insufficient_privilege THEN NULL;
            END;
            PERFORM public.erp_intercompany_elimination_post(73600,74401,74453,74402,'MAIN',100,100);
        END;
        $erp$;
        RESET ROLE;
        DO $effects$
        BEGIN
            IF EXISTS (SELECT FROM public.admin_audit_log WHERE user_id=73601 AND action='erp.bank_statement.import')
               OR EXISTS (SELECT FROM public.notify_intents WHERE channel='erp:73600:74401'
                             AND payload::jsonb->>'event'='bank_statement.import')
               OR NOT EXISTS (SELECT FROM public.erp_intercompany_eliminations
                               WHERE tenant_id=73600 AND company_id=74401 AND group_id=74453
                                 AND counterparty_company_id=74402 AND reference_key='MAIN') THEN
                RAISE EXCEPTION 'unexpected allocation or consolidation side effect';
            END IF;
        END;
        $effects$;
        ROLLBACK;
    """,
    )


def exercise_partition_rotation(owner, app, worker):
    """Exercise the embedded UTC rotator before any canonical reload."""
    require(
        sql(
            owner,
            """
            SELECT current_user=session_user AND current_user='setjoin_owner'
               AND NOT p.prosecdef AND p.proowner=current_user::regrole
               AND p.pronargdefaults=1 AND pg_get_expr(p.proargdefaults,0)='1'
               AND p.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']
               AND to_regprocedure('public.create_monthly_partitions()') IS NULL
               AND NOT has_schema_privilege('setjoin_worker','public','CREATE')
               AND NOT has_schema_privilege('setjoin_app','public','CREATE')
              FROM pg_proc p WHERE p.oid='public.create_monthly_partitions(integer)'::regprocedure
            """,
        )
        == "t",
        "invalid partition provisioning role, default or search path",
    )
    sql(
        owner,
        """
        CREATE TABLE public.v036_rotation_probe(at_utc timestamptz NOT NULL)
          PARTITION BY RANGE(at_utc)
        """,
    )
    try:
        for runtime in (app, worker):
            sql(
                runtime,
                """
                DO $probe$
                BEGIN
                    PERFORM public.create_monthly_partitions();
                    RAISE EXCEPTION 'runtime partition creation succeeded';
                EXCEPTION WHEN SQLSTATE 'P0001' THEN
                    IF position('42501' in SQLERRM)=0 THEN RAISE; END IF;
                END $probe$;
                """,
            )
        sql(
            owner,
            """
            BEGIN;
            SET LOCAL TIME ZONE 'Asia/Kathmandu';
            DO $probe$
            DECLARE
                month_utc timestamp := date_trunc('month', now() AT TIME ZONE 'UTC') + interval '1 month';
                child text := 'public.v036_rotation_probe_' || to_char(month_utc,'YYYY_MM');
                leaf oid;
            BEGIN
                IF to_regclass(child) IS NOT NULL THEN RAISE EXCEPTION 'rotation probe already exists'; END IF;
                PERFORM public.create_monthly_partitions();
                leaf := to_regclass(child);
                PERFORM set_config('TimeZone','UTC',true);
                IF NOT EXISTS (
                    SELECT FROM pg_class c JOIN pg_inherits i ON i.inhrelid=c.oid
                     WHERE c.oid=leaf AND c.relowner=current_user::regrole AND c.relispartition
                       AND i.inhparent='public.v036_rotation_probe'::regclass
                       AND pg_get_expr(c.relpartbound,c.oid)=format('FOR VALUES FROM (%L) TO (%L)',
                           month_utc::timestamptz,(month_utc+interval '1 month')::timestamptz)
                ) THEN RAISE EXCEPTION 'incorrect UTC partition owner or bounds'; END IF;
                PERFORM public.create_monthly_partitions(1);
                IF to_regclass(child) IS DISTINCT FROM leaf THEN RAISE EXCEPTION 'rotation replaced a leaf'; END IF;
            END $probe$;
            ROLLBACK;
            """,
        )
    finally:
        sql(owner, "DROP TABLE public.v036_rotation_probe")


def exercise_recovery_journal(app):
    """Exercise both UID namespaces from the pre-reload upgrade, then roll back."""
    sql(
        app,
        """
        BEGIN;
        SET LOCAL app.current_user_id='73603';
        SET LOCAL app.current_mailbox_id='73613';
        SET LOCAL app.current_tenant_id='73600';
        DO $recovery$
        DECLARE
            sent bigint := public.get_tag_id('Sent',73613);
            inbox bigint := public.get_tag_id('Inbox',73613);
            kept bigint := public.get_tag_id('Kept',73613);
            src public.messages%ROWTYPE;
            checkpoint bigint;
            result jsonb;
        BEGIN
            IF public.imap_vanished_uids_since(73613,sent,2,true)
                   IS DISTINCT FROM '{"highestModseq":6,"vanished":[101,103,107],"resyncRequired":false}'::jsonb
               OR public.imap_vanished_uids_since(73613,sent,2)
                   IS DISTINCT FROM '{"highestModseq":6,"vanished":[501,507],"resyncRequired":false}'::jsonb
               OR public.imap_vanished_uids_since(73613,sent,2,true,ARRAY[107,101,101,102])->'vanished'
                   IS DISTINCT FROM '[101,107]'::jsonb
               OR public.imap_vanished_uids_since(73613,sent,3,false,ARRAY[501,502,504,505,506,902])->'vanished'
                   IS DISTINCT FROM '[]'::jsonb
               OR public.imap_vanished_uids_since(73613,sent,3,true,ARRAY[101])->'vanished'
                   IS DISTINCT FROM '[]'::jsonb
               OR public.imap_vanished_uids_since(73613,kept,2,true)->'vanished'
                   IS DISTINCT FROM '[]'::jsonb THEN
                RAISE EXCEPTION 'pre-V036 locators require exact retirement evidence';
            END IF;

            SELECT * INTO STRICT src FROM public.messages
             WHERE mailbox_id=73613 AND message_id='<recover@v036.invalid>';
            PERFORM public.imap_store_deleted(73613,sent,ARRAY[src.id],true);
            checkpoint := public.imap_mailbox_highestmodseq(73613);
            IF checkpoint IS DISTINCT FROM 7 OR NOT EXISTS (
                SELECT FROM public.mailboxes WHERE id=73613 AND user_id=73603 AND used_bytes=0
            ) THEN RAISE EXCEPTION 'missing post-STORE checkpoint'; END IF;
            result := public.jmap_email_recover(73613,ARRAY[src.id]);
            IF result IS DISTINCT FROM jsonb_build_object(
                'accountId','73613','newState',checkpoint::text,
                'recovered',jsonb_build_array(src.id::text),'notRecovered','{}'::jsonb)
               OR NOT (
                SELECT count(*)=1 AND bool_and(
                    op='created' AND entity_id=src.id AND state_seq=checkpoint
                    AND collection_id IS NOT DISTINCT FROM sent AND imap_uid IS NOT DISTINCT FROM 701)
                  FROM public.jmap_changes_journal
                 WHERE mailbox_id=73613 AND datatype='email' AND state_seq>=checkpoint
               ) OR NOT EXISTS (
                SELECT FROM public.imap_membership_uid_ledger l
                 WHERE l.tag_id=sent AND l.imap_uid=73 AND NOT l.active AND l.message_id=src.id
                   AND l.received_at=src.received_at AND l.retired_modseq=checkpoint+1
               ) OR NOT (
                SELECT count(*)=2 AND count(*) FILTER (WHERE mt.tag_id=inbox AND mt.is_primary)=1
                   AND count(*) FILTER (WHERE mt.tag_id=kept AND mt.imap_uid=75 AND NOT mt.is_primary)=1
                   AND bool_and(mt.imap_modseq=checkpoint+1)
                  FROM public.message_tags mt JOIN public.tags t ON t.id=mt.tag_id
                 WHERE t.mailbox_id=73613 AND mt.message_id=src.id AND mt.received_at=src.received_at
               ) THEN RAISE EXCEPTION 'recovery lost its source or changed the surviving label'; END IF;

            IF public.imap_vanished_uids_since(73613,sent,checkpoint,true,ARRAY[73,701])->'vanished'
                    IS DISTINCT FROM '[73]'::jsonb
               OR public.imap_vanished_uids_since(73613,sent,checkpoint,false,ARRAY[73,701])->'vanished'
                    IS DISTINCT FROM '[701]'::jsonb
               OR public.imap_vanished_uids_since(73613,inbox,checkpoint,true)->'vanished'
                    IS DISTINCT FROM '[]'::jsonb
               OR public.imap_vanished_uids_since(73613,kept,checkpoint,false)->'vanished'
                    IS DISTINCT FROM '[]'::jsonb THEN
                RAISE EXCEPTION 'the displaced Sent UID must vanish in its own namespace only';
            END IF;
            result := public.jmap_email_recover(73613,ARRAY[src.id]);
            IF result->'notRecovered'->(src.id::text)->>'type' IS DISTINCT FROM 'notFound'
               OR public.imap_vanished_uids_since(73613,sent,checkpoint+1,true)->'vanished'
                    IS DISTINCT FROM '[]'::jsonb
               OR NOT EXISTS (
                SELECT FROM public.mailboxes WHERE id=73613 AND user_id=73603
                  AND jmap_email_state=checkpoint AND used_bytes=60
               ) THEN RAISE EXCEPTION 'replay repeated a state change, quota charge or retirement'; END IF;
        END;
        $recovery$;
        ROLLBACK;
    """,
    )


def exercise_report_constraints(dsn, owner, run):
    key = "journaling_envelopes_tenant_id_journal_mailbox_id_report_sh_key"
    rename = "ALTER TABLE public.journaling_envelopes RENAME CONSTRAINT"
    reject_drift(
        dsn,
        owner,
        run,
        f"{rename} {key} TO v036_digest_drift",
        f"{rename} v036_digest_drift TO {key}",
        "V036 unexpected journal digest constraint",
        upgraded=False,
        local=False,
    )
    reject_drift(
        dsn,
        owner,
        run,
        """CREATE TABLE public.v036_digest_reader (
               tenant_id bigint,journal_mailbox_id bigint,report_sha256 bytea,
               FOREIGN KEY (tenant_id,journal_mailbox_id,report_sha256)
                 REFERENCES public.journaling_envelopes(tenant_id,journal_mailbox_id,report_sha256))""",
        "DROP TABLE public.v036_digest_reader",
        "cannot drop constraint " + key,
        upgraded=False,
        local=False,
    )


def exercise_reports(app, worker):
    sql(
        app,
        """
        BEGIN;
        DO $denied$
        BEGIN
            PERFORM public.dmarc_report_settle('reports.invalid','mailto:rua@reports.invalid',
                ARRAY['78201:1:(0,1)'],'<denied@v036.invalid>','sender@v036.invalid',
                ARRAY['rua@reports.invalid'],'denied');
            RAISE EXCEPTION 'application settled a DMARC snapshot';
        EXCEPTION WHEN insufficient_privilege THEN NULL;
        END $denied$;
        ROLLBACK;
        """,
    )
    sql(
        worker,
        """
        BEGIN;
        SAVEPOINT reports;
        DO $tls$
        DECLARE
            testing jsonb := '{"policy_string":["mode: testing"],"mx_host":["mx.reports.invalid"]}';
            enforcing jsonb := '{"policy_string":["mode: enforce"],"mx_host":["mx.reports.invalid"]}';
            evidence jsonb;
        BEGIN
            FOREACH evidence IN ARRAY ARRAY[testing,testing,enforcing] LOOP
                INSERT INTO public.tls_rpt_sessions AS t
                    (policy_domain,mx_host,mx_ip,result,report_date,policy_type,policy_evidence)
                VALUES ('reports.invalid','mx.reports.invalid','192.0.2.1','success','2026-05-01','sts',evidence)
                ON CONFLICT (policy_domain,mx_host,mx_ip,result,report_date,policy_type,
                             sha256(jsonb_send(policy_evidence)))
                DO UPDATE SET session_count=t.session_count+1
                  WHERE t.policy_evidence=excluded.policy_evidence;
            END LOOP;
            IF (SELECT count(*)=3
                   AND count(*) FILTER (WHERE policy_evidence='{}' AND session_count=7)=1
                   AND count(*) FILTER (WHERE policy_evidence=testing AND session_count=2)=1
                   AND count(*) FILTER (WHERE policy_evidence=enforcing AND session_count=1)=1
                  FROM public.tls_rpt_sessions WHERE policy_domain='reports.invalid' AND mx_ip='192.0.2.1')
               IS NOT TRUE THEN RAISE EXCEPTION 'TLS policy evidence merged or split sessions'; END IF;
        END $tls$;
        DO $journal$
        DECLARE
            prior public.journaling_envelopes%ROWTYPE;
            wire bytea;
            next_transport uuid := '00000000-0000-4000-8000-000000078302';
        BEGIN
            SELECT * INTO STRICT prior FROM public.journaling_envelopes
             WHERE tenant_id=73600 AND journal_mailbox_id=73613
               AND transport_id='00000000-0000-4000-8000-000000078301';
            FOREACH wire IN ARRAY ARRAY[prior.report,prior.report||decode('00','hex')] LOOP
                BEGIN
                    PERFORM public.journaling_failure(73600,78301,1,prior.transport_id,73613,73612,
                        prior.journal_address,prior.alternate_address,prior.message_id,prior.participants,
                        wire,true,'transient');
                    RAISE EXCEPTION 'same journal transport restarted its attempts';
                EXCEPTION WHEN unique_violation THEN NULL;
                END;
            END LOOP;
            PERFORM public.journaling_failure(73600,78301,1,next_transport,73613,73612,
                prior.journal_address,prior.alternate_address,prior.message_id,prior.participants,
                prior.report,true,'transient');
            IF (SELECT count(*)=2 AND count(DISTINCT e.incident_id)=2
                   AND bool_and(e.report=prior.report AND e.report_sha256 IS NOT DISTINCT FROM sha256(prior.report)
                                AND d.status='deferred' AND d.attempt_count=1 AND d.generation=1)
                  FROM public.journaling_envelopes e JOIN public.journaling_dead_letter d USING (tenant_id,incident_id)
                 WHERE e.tenant_id=73600 AND e.journal_mailbox_id=73613
                   AND e.transport_id IN (prior.transport_id,next_transport))
               IS NOT TRUE THEN RAISE EXCEPTION 'identical journal bytes lost a transport'; END IF;
        END $journal$;
        DO $dmarc$
        DECLARE
            versions text[];
            refreshed text;
            queued bigint;
            mid text := '<settle@v036.invalid>';
            target text := 'mailto:rua@reports.invalid';
            recipients text[] := ARRAY['rua@reports.invalid'];
        BEGIN
            SELECT array_agg(id::text||':'||xmin::text||':'||ctid::text ORDER BY id) INTO versions
              FROM public.dmarc_reports WHERE domain='reports.invalid' AND report_uri=target;
            IF cardinality(versions) IS DISTINCT FROM 2 THEN RAISE EXCEPTION 'missing DMARC pair'; END IF;
            UPDATE public.dmarc_reports SET total_count=total_count
             WHERE domain='reports.invalid' AND report_uri=target AND id=78202
             RETURNING id::text||':'||xmin::text||':'||ctid::text INTO STRICT refreshed;
            BEGIN
                PERFORM public.dmarc_report_settle('reports.invalid',target,versions,mid,
                    'sender@v036.invalid',recipients,'report');
                RAISE EXCEPTION 'worker accepted a partially stale DMARC snapshot';
            EXCEPTION WHEN serialization_failure THEN NULL;
            END;
            IF (SELECT array_agg(id ORDER BY id) FROM public.dmarc_reports WHERE domain='reports.invalid')
                 IS DISTINCT FROM ARRAY[78201,78202,78203]::bigint[]
               OR EXISTS (SELECT FROM public.outbound_queue WHERE message_id=mid)
            THEN RAISE EXCEPTION 'stale DMARC snapshot had partial effects'; END IF;

            versions[2] := refreshed;
            INSERT INTO public.dmarc_reports(id,domain,report_uri,begin_time,end_time,total_count)
            VALUES (78204,'reports.invalid',target,now()-interval '1 day',now(),1);
            queued := public.dmarc_report_settle('reports.invalid',target,versions,mid,
                'sender@v036.invalid',recipients,'report');
            BEGIN
                PERFORM public.dmarc_report_settle('reports.invalid',target,versions,mid,
                    'sender@v036.invalid',recipients,'report');
                RAISE EXCEPTION 'worker replayed a retired DMARC snapshot';
            EXCEPTION WHEN serialization_failure THEN NULL;
            END;
            IF (SELECT array_agg(id ORDER BY id) FROM public.dmarc_reports WHERE domain='reports.invalid')
                 IS DISTINCT FROM ARRAY[78203,78204]::bigint[]
               OR (SELECT count(*)=1 AND bool_and(id=queued AND from_addr='sender@v036.invalid'
                          AND mailbox_id IS NULL AND rcpt_addrs=recipients AND raw_ref='report' AND status='pending')
                     FROM public.outbound_queue WHERE message_id=mid) IS NOT TRUE
            THEN RAISE EXCEPTION 'DMARC receipt, destination or retirement drifted'; END IF;
        END $dmarc$;
        ROLLBACK TO reports;
        ROLLBACK;
        """,
    )


def exercise_report_queue_failure(dsn):
    sql(
        dsn,
        """
        BEGIN;
        SAVEPOINT refusal;
        ALTER TABLE public.outbound_queue ADD CONSTRAINT v036_refuse_report
            CHECK (message_id <> '<refused@v036.invalid>') NOT VALID;
        SET LOCAL ROLE setjoin_worker;
        DO $refusal$
        DECLARE
            versions text[];
            rejected text;
        BEGIN
            SELECT array_agg(id::text||':'||xmin::text||':'||ctid::text ORDER BY id) INTO versions
              FROM public.dmarc_reports WHERE domain='reports.invalid' AND report_uri='mailto:rua@reports.invalid';
            BEGIN
                PERFORM public.dmarc_report_settle('reports.invalid','mailto:rua@reports.invalid',versions,
                    '<refused@v036.invalid>','sender@v036.invalid',ARRAY['rua@reports.invalid'],'report');
                RAISE EXCEPTION 'queue accepted the rejected DMARC report';
            EXCEPTION WHEN check_violation THEN
                GET STACKED DIAGNOSTICS rejected = CONSTRAINT_NAME;
                IF rejected IS DISTINCT FROM 'v036_refuse_report' THEN RAISE; END IF;
            END;
            IF (SELECT array_agg(id::text||':'||xmin::text||':'||ctid::text ORDER BY id)
                  FROM public.dmarc_reports WHERE domain='reports.invalid' AND report_uri='mailto:rua@reports.invalid')
                 IS DISTINCT FROM versions
               OR EXISTS (SELECT FROM public.outbound_queue WHERE message_id='<refused@v036.invalid>')
            THEN RAISE EXCEPTION 'rejected enqueue changed the DMARC snapshot or queue'; END IF;
        END $refusal$;
        ROLLBACK TO refusal;
        ROLLBACK;
        """,
    )


def exercise_smtp_recipients(worker):
    # RFC 5321 section 2.4 preserves remote local-part case. Neither
    # transaction reaches an external server or commits queue rows.
    sql(
        worker,
        """
        BEGIN;
        SET LOCAL app.current_user_id='73601';
        DO $owner$
        DECLARE
            envelope jsonb := '["A@X.test","a@x.TEST","A@x.test","Blind@X.TEST"]';
            plan jsonb;
            sent bigint;
        BEGIN
            plan := public.smtp_submission_plan(73601,73611,'sender@v036.invalid','owner',
                envelope || '["JOURNAL@V036.INVALID","journal@v036.invalid"]'::jsonb);
            IF (SELECT jsonb_agg(jsonb_build_array(r->>'email',r->'ord') ORDER BY (r->>'ord')::int)
                  FROM jsonb_array_elements(plan->'recipients') r)
                IS DISTINCT FROM '[["A@x.test",1],["a@x.test",2],["Blind@x.test",4],["journal@v036.invalid",5]]'::jsonb
               OR jsonb_array_length(plan->'envelope') IS DISTINCT FROM 6 THEN
                RAISE EXCEPTION 'SMTP recipient reservation lost case or publication ordinals';
            END IF;
            SELECT message_id INTO STRICT sent FROM public.smtp_submission_send(
                73601,73611,'v036-owner-case','<owner-case@v036.invalid>','sender@v036.invalid',
                '[{"email":"A@X.TEST","name":"First"},{"email":"blind@x.test"}]',
                '[{"email":"a@x.test"}]','[]','owner-case',NULL,NULL,'body',NULL,4,false,NULL,envelope);
            IF NOT EXISTS (
                SELECT FROM public.messages m JOIN public.outbound_queue_hot q
                  ON q.message_pk=m.id AND q.mailbox_id=m.mailbox_id
                 WHERE m.mailbox_id=73611 AND m.id=sent AND m.raw_ref='v036-owner-case'
                   AND m.to_addrs='[{"email":"A@x.test","name":"First"}]'
                   AND m.cc_addrs='[{"email":"a@x.test"}]' AND m.bcc_addrs='[{"email":"Blind@x.test"}]'
                   AND q.rcpt_addrs=ARRAY['A@x.test','a@x.test','Blind@x.test']
            ) THEN RAISE EXCEPTION 'owner send lost visibility or remote case'; END IF;
        END;
        $owner$;
        ROLLBACK;
    """,
    )
    sql(
        worker,
        """
        BEGIN;
        SET LOCAL app.current_user_id='73601';
        DO $delegate$
        DECLARE grant_id text; sent bigint; plan jsonb;
        BEGIN
            SELECT grant_instance::text INTO STRICT grant_id FROM public.mailbox_delegates
             WHERE mailbox_id=74501 AND user_id=73601 AND permission='send_as';
            plan := public.smtp_submission_plan(
                73601,74501,'as@v036.invalid','send_as','["archive@z.test"]');
            IF plan#>>'{sender_alias,mailbox_id}' IS DISTINCT FROM '74501'
               OR plan#>>'{sender_alias,target}' IS DISTINCT FROM 'Archive@z.test'
               OR plan#>>'{sender_alias,route,addr}' IS DISTINCT FROM 'Archive@z.test' THEN
                RAISE EXCEPTION 'sender alias copy missing from reservation';
            END IF;
            SELECT message_id INTO STRICT sent FROM public.smtp_submit_resolved(
                73601,74501,'v036-delegate-case','<delegated@v036.invalid>','as@v036.invalid',
                '[{"email":"archive@z.test"}]','[]','delegate-case',NULL,NULL,'body',NULL,4,false,
                '["archive@z.test"]','send_as','as@v036.invalid','sender@v036.invalid',grant_id);
            IF NOT EXISTS (
                SELECT FROM public.outbound_queue_hot WHERE mailbox_id=74501 AND message_pk=sent
                  AND raw_ref='v036-delegate-case' AND rcpt_addrs=ARRAY['archive@z.test','Archive@z.test']
            ) OR (SELECT count(DISTINCT mailbox_id) FROM public.messages
                   WHERE mailbox_id IN (74501,73611) AND raw_ref='v036-delegate-case'
                     AND to_addrs='[{"email":"archive@z.test"}]' AND bcc_addrs='[{"email":"Archive@z.test"}]')<>2
            THEN RAISE EXCEPTION 'delegated submission lost the selected blind copy'; END IF;
        END;
        $delegate$;
        ROLLBACK;
    """,
    )


def exercise_ca_denials(app, worker, *, stale):
    before = sql(worker, CA_STATE)
    sql(
        app,
        """
        BEGIN;
        SET LOCAL app.current_user_id='73602';
        DO $denial$
        DECLARE command text;
        BEGIN
            FOREACH command IN ARRAY ARRAY[
                $q$SELECT public.ca_policy_impact(75601,'7d',NULL)$q$,
                $q$SELECT public.ca_policy_impact(75601,'7d','blocked_users')$q$,
                $q$SELECT public.ca_policy_impact(75607,'7d','blocked_users')$q$,
                $q$SELECT public.ca_policy_impact(75610,'7d','blocked_users')$q$,
                $q$SELECT public.ca_policy_impact(75601,'bad',NULL)$q$,
                $q$SELECT public.ca_policy_promote(75601,73602)$q$,
                $q$SELECT public.ca_policy_promote(75607,73602)$q$,
                $q$SELECT public.ca_signin_log_append('{"user_id":73602,"decision":"allow"}')$q$,
                $q$SELECT public.ca_signin_log_append('{"user_id":"invalid"}')$q$,
                $q$SELECT public.ca_signin_log_prune(0)$q$,
                $q$SELECT public.ca_signin_log_prune(1)$q$,
                $q$SELECT public.ca_coverage_report()$q$,
                $q$SELECT public.ca_lockout_guard('off','global','{}','[]','[]')$q$,
                $q$SELECT public.ca_lockout_guard('on','global','{"action":"block"}','[73601]','[]')$q$,
                $q$SELECT public.rust_ca_policy_impact_reach(73602,75601,'7d','{access.policy_write}')$q$
            ] LOOP
                BEGIN
                    EXECUTE command;
                    RAISE EXCEPTION 'app executed %',command;
                EXCEPTION WHEN insufficient_privilege THEN
                    -- With EXECUTE, a later table denial must not mask a missing caller check.
                    IF """
        + ("true" if stale else "false")
        + """ AND SQLERRM <> 'insufficient privilege for worker-only reducer' THEN
                        RAISE;
                    END IF;
                END;
            END LOOP;
        END $denial$;
        COMMIT;
        """,
    )
    require(
        sql(worker, CA_STATE) == before, "denied app calls changed CA data or effects"
    )


def exercise_ca_grants(dsn, owner, app, worker, run):
    for grant, revoke in (
        (
            "SELECT ON public.ca_signin_log TO PUBLIC",
            "SELECT ON public.ca_signin_log FROM PUBLIC",
        ),
        (
            "SELECT (name) ON public.conditional_access_policies TO pg_monitor",
            "SELECT (name) ON public.conditional_access_policies FROM pg_monitor",
        ),
        (
            "SELECT ON public.ca_runtime_policies TO setjoin_app WITH GRANT OPTION",
            "GRANT OPTION FOR SELECT ON public.ca_runtime_policies FROM setjoin_app",
        ),
        (
            "USAGE ON SEQUENCE public.conditional_access_policies_id_seq TO pg_monitor",
            "USAGE ON SEQUENCE public.conditional_access_policies_id_seq FROM pg_monitor",
        ),
    ):
        reject_drift(
            dsn,
            owner,
            run,
            "GRANT " + grant,
            "REVOKE " + revoke,
            "V036 unexpected conditional access relation privileges",
            upgraded=True,
        )
    for damage, repair in (
        (
            "ALTER VIEW public.ca_runtime_policies SET (security_barrier=false)",
            "ALTER VIEW public.ca_runtime_policies SET (security_barrier=true)",
        ),
        (
            "CREATE POLICY v036_history ON public.ca_signin_log FOR SELECT USING (true)",
            "DROP POLICY v036_history ON public.ca_signin_log",
        ),
        (
            "ALTER TABLE public.ca_signin_log DISABLE TRIGGER ca_signin_log_append_only_trg",
            "ALTER TABLE public.ca_signin_log ENABLE TRIGGER ca_signin_log_append_only_trg",
        ),
    ):
        reject_drift(
            dsn,
            owner,
            run,
            damage,
            repair,
            "V036 requires private conditional access history and a read-only policy projection",
            upgraded=True,
        )
    sql(
        owner,
        f"GRANT EXECUTE ON FUNCTION {CA_RAW}, {CA_REACH}, {CA_GUARD} TO setjoin_app",
    )
    require(
        sql(app, f"SELECT has_function_privilege(current_user,'{CA_GUARD}','EXECUTE')")
        == "t",
        "missing stale app grant on the lockout guard",
    )
    inspect_target(owner, False)
    exercise_ca_denials(app, worker, stale=True)
    run("provision-roles")
    inspect_target(owner, True)
    require(sql(owner, CA_AUTHORITY) == "t", "stale CA execution survived repair")
    sql(
        owner,
        """
        GRANT SELECT (id) ON public.ca_signin_log TO setjoin_app;
        GRANT UPDATE (name) ON public.conditional_access_policies TO setjoin_app;
        GRANT USAGE ON SEQUENCE public.ca_signin_log_id_seq TO setjoin_app;
        GRANT SELECT ON SEQUENCE public.conditional_access_policies_id_seq TO setjoin_app;
        REVOKE INSERT ON public.ca_signin_log FROM setjoin_worker;
        REVOKE SELECT ON public.ca_runtime_policies FROM setjoin_app;
        GRANT UPDATE ON public.ca_runtime_policies TO setjoin_app;
        """,
    )
    inspect_target(owner, False)
    standalone(owner)
    inspect_target(owner, True)
    require(sql(owner, CA_AUTHORITY) == "t", "standalone repair left CA relation drift")


def exercise_ca_deferred_app(app, worker):
    # The scoped backend must see a committed policy whose only escape it cannot see.
    sql(
        worker,
        """
        BEGIN;
        INSERT INTO public.admin_role_groups(id,name,permissions)
        VALUES (75611,'V036 emergency admin',ARRAY['access.policy_write']);
        INSERT INTO public.admin_role_assignments(user_id,role_group_id) VALUES (73601,75611);
        INSERT INTO public.conditional_access_policies(id,priority,name,state,exclude_users,actions)
        VALUES (75611,75611,'V036 foreign escape','on','[73601]','{"action":"block"}');
        COMMIT;
        """,
    )
    try:
        sql(
            app,
            """
            BEGIN;
            SET LOCAL app.current_user_id='73602';
            DO $authority$
            BEGIN
                IF NOT EXISTS (SELECT FROM public.ca_runtime_policies WHERE id=75611 AND state='on')
                   OR EXISTS (SELECT FROM public.users WHERE id=73601)
                   OR EXISTS (SELECT FROM public.user_group_members WHERE user_id=73601) THEN
                    RAISE EXCEPTION 'expected a global policy with only an invisible escape';
                END IF;
                BEGIN
                    PERFORM public.ca_lockout_guard('on','global','{"action":"block"}','[73601]','[]');
                    RAISE EXCEPTION 'app evaluated a foreign-only candidate';
                EXCEPTION WHEN insufficient_privilege THEN NULL;
                END;
                UPDATE public.user_group_members SET created_at=now()
                 WHERE user_id=73602 AND group_id=75600;
                IF NOT FOUND THEN RAISE EXCEPTION 'missing scoped membership'; END IF;
            END $authority$;
            SET CONSTRAINTS ALL IMMEDIATE;
            ROLLBACK;
            """,
        )
    finally:
        sql(
            worker,
            """
            BEGIN;
            DELETE FROM public.conditional_access_policies WHERE id=75611;
            DELETE FROM public.admin_role_assignments WHERE user_id=73601 AND role_group_id=75611;
            DELETE FROM public.admin_role_groups WHERE id=75611;
            COMMIT;
            """,
        )


def exercise_ca_global(worker):
    setup = """
        BEGIN;
        UPDATE public.system_config SET value='[]' WHERE key='ca_break_glass_user_ids';
        INSERT INTO public.admin_role_groups(id,name,permissions)
        VALUES (75611,'V036 global writer',ARRAY['access.policy_write']);
        INSERT INTO public.admin_role_assignments(user_id,role_group_id)
        VALUES (73602,75611),(73603,75611);
        INSERT INTO public.user_group_members(user_id,group_id) VALUES (73603,75612);
        INSERT INTO public.conditional_access_policies(id,priority,name,state,scope_type,actions,exclude_users)
        VALUES (75613,75613,'V036 global block','report_only','global','{"action":"block"}','[73603]');
        INSERT INTO public.ca_signin_log(user_id,matched_policy_id,decision,would_decision,report_only)
        SELECT user_id,75613,decision,would_decision,report_only FROM public.ca_signin_log
         WHERE matched_policy_id=75601;
        SET CONSTRAINTS ALL IMMEDIATE;
        SET CONSTRAINTS ALL DEFERRED;
    """
    denied = """
        DO $denied$
        DECLARE prior jsonb;
        BEGIN
            SELECT to_jsonb(p) INTO STRICT prior FROM public.conditional_access_policies p WHERE id=75613;
            BEGIN
                PERFORM public.rust_ca_policy_promote(73602,75613);
                RAISE EXCEPTION 'unsafe global promotion for %',prior;
            EXCEPTION WHEN SQLSTATE 'BZ080' THEN NULL;
            END;
            IF (SELECT to_jsonb(p) FROM public.conditional_access_policies p WHERE id=75613)
                     IS DISTINCT FROM prior
               OR EXISTS (SELECT FROM public.admin_audit_log WHERE action='ca_policy_promote')
               OR EXISTS (SELECT FROM public.notify_intents WHERE channel='conditional_access'
                          AND payload::jsonb->>'reason'='ca_policy_promote') THEN
                RAISE EXCEPTION 'failed promotion changed policy, audit or notification';
            END IF;
        END $denied$;
        SET CONSTRAINTS ALL IMMEDIATE;
        ROLLBACK;
    """
    accepted = """
        DO $accepted$
        DECLARE receipt jsonb; people integer;
        BEGIN
            FOREACH people IN ARRAY ARRAY[2,0] LOOP
                receipt := public.rust_ca_policy_promote(73602,75613);
                IF receipt IS DISTINCT FROM jsonb_build_object('id',75613,'state','on',
                        'promoted_from','report_only','would_block_users',people)
                   OR (SELECT state FROM public.conditional_access_policies WHERE id=75613)
                        IS DISTINCT FROM 'on'
                   OR (SELECT jsonb_agg(after_state->'would_block_snapshot') FROM public.admin_audit_log
                        WHERE user_id=73602 AND action='ca_policy_promote'
                          AND target_type='conditional_access_policy' AND target_id=75613)
                        IS DISTINCT FROM '[4]'::jsonb
                   OR (SELECT count(*) FROM public.notify_intents WHERE channel='conditional_access'
                        AND payload::jsonb->>'reason'='ca_policy_promote') <> 1 THEN
                    RAISE EXCEPTION 'unexpected global promotion effects for % people: %',people,receipt;
                END IF;
            END LOOP;
        END $accepted$;
        SET CONSTRAINTS ALL IMMEDIATE;
        SET CONSTRAINTS ALL DEFERRED;
    """
    no_escape = "UPDATE public.conditional_access_policies SET exclude_users='[]' WHERE id=75613;"
    step_up = """
        UPDATE public.conditional_access_policies
           SET actions='{"operator":"all","grants":[{"type":"allow"},{"type":"step_up"}]}'
         WHERE id=75613;
    """
    for damage in (
        no_escape,
        no_escape + step_up,
        "UPDATE public.users SET enabled=false WHERE id=73603 AND domain_id=73600;",
        """UPDATE public.admin_role_assignments SET expires_at=now()+interval '1 day'
             WHERE user_id=73603 AND role_group_id=75611;""",
        """UPDATE public.admin_role_assignments SET eligible=true,activated_until=now()+interval '1 hour'
             WHERE user_id=73603 AND role_group_id=75611;""",
        # 75611 is an admin role, never a USER group.
        no_escape
        + "UPDATE public.conditional_access_policies SET exclude_groups='[75611]' WHERE id=75613;",
    ):
        sql(worker, setup + damage + denied)
    sql(worker, setup + accepted + "ROLLBACK;")
    sql(
        worker,
        setup
        + no_escape
        + step_up
        + "UPDATE public.system_config SET value='[73603]' WHERE key='ca_break_glass_user_ids';"
        + accepted
        + "ROLLBACK;",
    )
    sql(
        worker,
        setup
        + no_escape
        + "UPDATE public.conditional_access_policies SET exclude_groups='[75612]' WHERE id=75613;"
        + accepted
        + """
        DELETE FROM public.user_group_members WHERE user_id=73603 AND group_id=75612;
        INSERT INTO public.user_group_members(user_id,group_id) VALUES (73602,75612);
        SET CONSTRAINTS ALL IMMEDIATE;
        SET CONSTRAINTS ALL DEFERRED;
        DO $deferred$
        BEGIN
            BEGIN
                DELETE FROM public.user_group_members WHERE user_id=73602 AND group_id=75612;
                IF NOT FOUND THEN RAISE EXCEPTION 'missing replacement membership'; END IF;
                SET CONSTRAINTS ALL IMMEDIATE;
                RAISE EXCEPTION 'removed the last escape';
            EXCEPTION WHEN SQLSTATE 'BZ080' THEN NULL;
            END;
            IF NOT EXISTS (SELECT FROM public.user_group_members WHERE user_id=73602 AND group_id=75612)
               OR EXISTS (SELECT FROM public.user_group_members WHERE user_id=73603 AND group_id=75612) THEN
                RAISE EXCEPTION 'failed deferred check changed the final memberships';
            END IF;
        END $deferred$;
        SET CONSTRAINTS ALL IMMEDIATE;
        ROLLBACK;
        """,
    )


def exercise_ca_history(worker):
    sql(
        worker,
        """
        BEGIN;
        DO $history$
        DECLARE original bigint;
        BEGIN
            SELECT count(*) INTO original FROM public.ca_signin_log;
            PERFORM public.ca_signin_log_append(
                '{"user_id":73602,"decision":"allow","protocol":"web","correlation_id":"v036-fresh"}');
            INSERT INTO public.ca_signin_log(user_id,decision,correlation_id,occurred_at)
            VALUES (73602,'allow','v036-old',now()-interval '31 days');
            IF (SELECT count(*) FROM public.ca_signin_log) <> original+2
               OR (public.ca_coverage_report() ?& ARRAY['gaps','shadowed']) IS NOT TRUE THEN
                RAISE EXCEPTION 'worker append or coverage failed';
            END IF;
            BEGIN
                PERFORM public.ca_signin_log_prune(0);
                RAISE EXCEPTION 'worker accepted an invalid retention period';
            EXCEPTION WHEN SQLSTATE 'BZ040' THEN NULL;
            END;
            BEGIN
                DELETE FROM public.ca_signin_log WHERE user_id=73602 AND correlation_id='v036-old';
                RAISE EXCEPTION 'worker deleted history directly';
            EXCEPTION WHEN SQLSTATE 'BZ083' THEN NULL;
            END;
            IF public.ca_signin_log_prune(30) IS DISTINCT FROM 1 THEN
                RAISE EXCEPTION 'worker failed to prune exactly one expired event';
            END IF;
            IF (SELECT count(*) FROM public.ca_signin_log) <> original+1
               OR EXISTS (SELECT FROM public.ca_signin_log WHERE correlation_id='v036-old')
               OR (SELECT count(*) FROM public.ca_signin_log WHERE correlation_id='v036-fresh'
                    AND user_id=73602 AND protocol='web' AND decision='allow') <> 1 THEN
                RAISE EXCEPTION 'prune removed fresh history or retained old events';
            END IF;
        END $history$;
        ROLLBACK;
        BEGIN;
        INSERT INTO public.ca_signin_log(user_id,matched_policy_id,decision,would_decision,report_only)
        VALUES (NULL,75601,'allow','block',true);
        DO $invalid$
        BEGIN
            BEGIN
                PERFORM public.ca_policy_impact(75601,'7d','blocked_users');
                RAISE EXCEPTION 'missing blocked identity escaped impact validation';
            EXCEPTION WHEN SQLSTATE '22000' THEN
                IF SQLSTATE <> '22000' THEN RAISE; END IF;
            END;
            BEGIN
                PERFORM public.ca_policy_promote(75601,73602);
                RAISE EXCEPTION 'missing blocked identity escaped promotion validation';
            EXCEPTION WHEN SQLSTATE '22000' THEN
                IF SQLSTATE <> '22000' THEN RAISE; END IF;
            END;
            IF (SELECT state FROM public.conditional_access_policies WHERE id=75601)
                    IS DISTINCT FROM 'report_only'
               OR EXISTS (SELECT FROM public.admin_audit_log WHERE action='ca_policy_promote')
               OR EXISTS (SELECT FROM public.notify_intents WHERE channel='conditional_access'
                          AND payload::jsonb->>'reason'='ca_policy_promote') THEN
                RAISE EXCEPTION 'invalid blocked identity changed promotion effects';
            END IF;
        END $invalid$;
        ROLLBACK;
        """,
    )


def exercise_ca_promotion(app, worker):
    require(sql(worker, CA_AUTHORITY) == "t", "unexpected installed CA authority")
    exercise_ca_denials(app, worker, stale=False)
    exercise_ca_deferred_app(app, worker)
    exercise_ca_global(worker)
    exercise_ca_history(worker)
    sql(
        app,
        """
        BEGIN;
        SET LOCAL app.current_user_id='73602';
        DO $scope$
        DECLARE command text;
        BEGIN
            IF NOT EXISTS (SELECT FROM pg_class WHERE oid='public.users'::regclass
                            AND relrowsecurity AND relforcerowsecurity)
               OR (SELECT array_agg(id) FROM public.users WHERE id IN (73602,73603))
                    IS DISTINCT FROM ARRAY[73602::bigint] THEN
                RAISE EXCEPTION 'app did not see exactly its own user';
            END IF;
            IF (SELECT array_agg(user_id) FROM public.user_group_members WHERE group_id=75600)
                    IS DISTINCT FROM ARRAY[73602::bigint] THEN
                RAISE EXCEPTION 'app did not see exactly its own membership';
            END IF;
            IF (SELECT array_agg(id ORDER BY priority) FROM public.ca_runtime_policies
                 WHERE id IN (75601,75607,75608,75609,75610))
                    IS DISTINCT FROM ARRAY[75607,75601,75610]::bigint[]
               OR NOT EXISTS (SELECT FROM public.ca_runtime_policies
                    WHERE id=75601 AND name='V036 scoped block' AND priority=75601
                      AND state='report_only' AND scope_type='group' AND scope_target='75600'
                      AND exclude_users='[]' AND exclude_groups='[]' AND conditions='{}'
                      AND actions='{"action":"block"}') THEN
                RAISE EXCEPTION 'app projection changed live policy data or exposed hidden rows';
            END IF;
            FOREACH command IN ARRAY ARRAY[
                $q$SELECT id FROM public.ca_signin_log$q$,
                $q$INSERT INTO public.ca_signin_log(user_id,decision) VALUES (73602,'allow')$q$,
                $q$DELETE FROM public.ca_signin_log WHERE user_id=73602$q$,
                $q$SELECT id FROM public.conditional_access_policies$q$,
                $q$UPDATE public.conditional_access_policies SET state='on' WHERE id=75601$q$,
                $q$SELECT nextval('public.conditional_access_policies_id_seq')$q$,
                $q$SELECT nextval('public.ca_signin_log_id_seq')$q$,
                $q$SELECT public.ca_revalidate_active_lockout_policies()$q$
            ] LOOP
                BEGIN
                    EXECUTE command;
                    RAISE EXCEPTION 'app obtained direct access via %',command;
                EXCEPTION WHEN insufficient_privilege THEN NULL;
                END;
            END LOOP;
            BEGIN
                UPDATE public.ca_runtime_policies SET state='on' WHERE id=75601;
                RAISE EXCEPTION 'app updated the runtime projection';
            EXCEPTION WHEN insufficient_privilege OR object_not_in_prerequisite_state THEN NULL;
            END;
            IF has_function_privilege('public','public.rust_ca_policy_impact_reach(bigint,bigint,text,text[])','EXECUTE')
               OR has_function_privilege('public.rust_ca_policy_impact_reach(bigint,bigint,text,text[])','EXECUTE') THEN
                RAISE EXCEPTION 'policy history reach exposed to app or PUBLIC';
            END IF;
            IF has_function_privilege('public','public.rust_ca_policy_promote(bigint,bigint)','EXECUTE')
               OR has_function_privilege('public.rust_ca_policy_promote(bigint,bigint)','EXECUTE') THEN
                RAISE EXCEPTION 'worker promotion exposed to app or PUBLIC';
            END IF;
            BEGIN
                PERFORM public.rust_ca_policy_promote(73602,75601);
                RAISE EXCEPTION 'app promoted a policy';
            EXCEPTION WHEN insufficient_privilege THEN NULL;
            END;
        END $scope$;
        ROLLBACK;
        """,
    )
    sql(
        worker,
        """
        BEGIN;
        INSERT INTO public.admin_role_groups(id,name,permissions,sod_class)
        VALUES (75602,'V036 policy writer',ARRAY['access.policy_write'],'security');
        INSERT INTO public.admin_role_assignments(user_id,role_group_id) VALUES (73602,75602);
        -- A retargeted policy can have blocked sign-ins from outside the current writer's domain.
        SAVEPOINT scoped_history;
        INSERT INTO public.admin_role_assignments(id,user_id,role_group_id,domain_override)
        VALUES (75603,73604,75602,73600);
        UPDATE public.conditional_access_policies SET scope_type='user',scope_target='73601'
         WHERE id=75601 AND scope_type='group' AND scope_target='75600';
        DO $history$
        DECLARE
            perms CONSTANT text[] := ARRAY['access.policy_write'];
            blocked jsonb;
            summary jsonb;
        BEGIN
            SELECT public.ca_policy_impact(75601,'7d','blocked_users') INTO blocked
            WHERE public.rust_ca_policy_impact_reach(73604,75601,'7d',perms);
            IF public.admin_org_wide_grant(73604,perms) IS NOT FALSE
               OR (blocked @> '{"total":2,"users":[{"id":73602},{"id":73603}]}') IS NOT TRUE THEN
                RAISE EXCEPTION 'expected domain writer to see both local blocked users';
            END IF;
            INSERT INTO public.domains(id,name,is_local) VALUES (75604,'other-v036.invalid',true);
            INSERT INTO public.users(id,username,domain_id,email,display_name,enabled)
            VALUES (75605,'outside',75604,'outside@other-v036.invalid','Outside',true);
            INSERT INTO public.ca_signin_log(id,user_id,matched_policy_id,decision,would_decision,report_only,occurred_at)
            OVERRIDING SYSTEM VALUE VALUES (75606,75605,75601,'allow','block',true,now()-interval '7 days');
            IF public.rust_ca_policy_impact_reach(73604,75601,'7d',perms) IS NOT FALSE THEN
                RAISE EXCEPTION 'domain writer reached foreign blocked history';
            END IF;
            SELECT public.ca_policy_impact(75601,'7d',NULL) INTO summary
            WHERE public.rust_ca_policy_impact_reach(73604,75601,NULL,perms);
            IF (summary @> '{"would_block":5,"distinct_users":4}') IS NOT TRUE THEN
                RAISE EXCEPTION 'domain writer lost aggregate impact after a foreign block';
            END IF;
        END $history$;
        ROLLBACK TO scoped_history;
        DO $promotion$
        DECLARE summary jsonb; blocked jsonb; receipt jsonb; expected_users integer;
        BEGIN
            SELECT public.ca_policy_impact(75601,'7d',NULL),
                   public.ca_policy_impact(75601,'7d','blocked_users') INTO summary,blocked
            WHERE public.rust_ca_policy_impact_reach(73602,75601,'7d','{access.policy_write}');
            IF (summary @> '{"matched":5,"would_block":4,"would_step_up":1,
                             "distinct_users":3,"would_block_admins":1}') IS NOT TRUE
               OR blocked IS DISTINCT FROM '{"total":2,"shown":2,"users":[
                   {"id":73602,"address":"holder@v036.invalid","is_admin":true},
                   {"id":73603,"address":"journal@v036.invalid","is_admin":false}],
                   "admin_users":[{"id":73602,"address":"holder@v036.invalid"}]}'::jsonb THEN
                RAISE EXCEPTION 'worker lost V035 impact counts or identities';
            END IF;
            FOREACH expected_users IN ARRAY ARRAY[2,0] LOOP
                receipt := public.rust_ca_policy_promote(73602,75601);
                IF receipt IS DISTINCT FROM jsonb_build_object('id',75601,'state','on',
                        'promoted_from','report_only','would_block_users',expected_users)
                   OR (SELECT state FROM public.conditional_access_policies WHERE id=75601)
                        IS DISTINCT FROM 'on' THEN
                    RAISE EXCEPTION 'expected promotion receipt for % blocked users',expected_users;
                END IF;
                IF (SELECT jsonb_agg(after_state->'would_block_snapshot') FROM public.admin_audit_log
                     WHERE user_id=73602 AND action='ca_policy_promote'
                       AND target_type='conditional_access_policy' AND target_id=75601) IS DISTINCT FROM '[4]'::jsonb
                   OR (SELECT count(*) FROM public.notify_intents WHERE channel='conditional_access'
                        AND payload::jsonb->>'reason'='ca_policy_promote') <> 1 THEN
                    RAISE EXCEPTION 'expected one four-event promotion audit and one notification';
                END IF;
            END LOOP;
        END $promotion$;
        ROLLBACK;
        """,
    )


def exercise_actor_boundaries(app, worker):
    sql(
        app,
        SUBMISSION_SCOPE
        + """
        DO $actors$
        DECLARE command text;
        BEGIN
            FOREACH command IN ARRAY ARRAY[
                $q$SELECT public.guest_set_status(NULL,73601,'expire')$q$,
                $q$SELECT public.guest_set_status(73602,73601,'disable')$q$,
                $q$SELECT public.guest_active_preview(73602,73640,'')$q$,
                $q$SELECT public.guest_transfer(73602,73601,73603)$q$,
                $q$SELECT public.meeting_join_request_create('absent','member',73602)$q$,
                $q$SELECT public.admin_reset_password(73602,73601,NULL,NULL,false)$q$,
                $q$SELECT public.rust_compliance_chat_command(73602,false,'read','{}','')$q$,
                $q$SELECT public.rust_compliance_chat_command(73604,true,'read','{}','')$q$,
                $q$SELECT public.drive_share_approval_decide(0,73602,'approve','')$q$,
                $q$SELECT public.rust_platform_sod_mode_set(73602,false,'')$q$,
                $q$SELECT public.revoke_user_sessions(73602,'all','test',73604,NULL,NULL)$q$,
                $q$SELECT public.revoke_user_sessions(73604,'all','test',73602,NULL,NULL)$q$
            ] LOOP
                BEGIN
                    EXECUTE command;
                    RAISE EXCEPTION 'unbound actor accepted by %',command;
                EXCEPTION WHEN insufficient_privilege THEN
                    IF SQLERRM <> 'Forbidden' THEN RAISE; END IF;
                END;
            END LOOP;
            IF public.rust_sessions_revoke_all(73604) IS NULL THEN
                RAISE EXCEPTION 'self-service revocation failed';
            END IF;
            BEGIN
                PERFORM public.rust_platform_sod_mode_set(73604,false,'');
                RAISE EXCEPTION 'SoD changed without an organization-wide grant';
            EXCEPTION WHEN insufficient_privilege THEN
                IF SQLERRM <> 'Organization-wide security.write grant required' THEN RAISE; END IF;
            END;
            PERFORM set_config('app.current_user_id','',true);
            BEGIN
                PERFORM public.meeting_join_request_create('absent','member',73604);
                RAISE EXCEPTION 'unbound member admitted';
            EXCEPTION WHEN insufficient_privilege THEN
                IF SQLERRM <> 'Forbidden' THEN RAISE; END IF;
            END;
        END $actors$;
        ROLLBACK;
        """,
    )
    sql(
        worker,
        """
        BEGIN;
        DO $sod$
        DECLARE grant_id bigint;
        BEGIN
            INSERT INTO public.admin_role_groups(name,permissions,sod_class)
            VALUES ('V036 security',ARRAY['security.write'],'security') RETURNING id INTO grant_id;
            INSERT INTO public.admin_role_assignments(user_id,role_group_id,domain_override)
            VALUES (73604,grant_id,73600);
            BEGIN
                PERFORM public.rust_platform_sod_mode_set(73604,false,'');
                RAISE EXCEPTION 'domain grant changed global SoD';
            EXCEPTION WHEN insufficient_privilege THEN
                IF SQLERRM <> 'Organization-wide security.write grant required' THEN RAISE; END IF;
            END;
            UPDATE public.admin_role_assignments SET domain_override=NULL
             WHERE user_id=73604 AND role_group_id=grant_id;
            IF public.rust_platform_sod_mode_set(73604,false,'') IS DISTINCT FROM '{"enabled":false}'::jsonb THEN
                RAISE EXCEPTION 'organization-wide grant failed to disable SoD';
            END IF;
        END $sod$;
        UPDATE public.feature_toggles SET enabled=true WHERE key='meet.guest_access';
        DO $lobby$
        DECLARE meeting bigint; room text;
        BEGIN
            INSERT INTO public.meetings(title,owner_user_id,settings)
            VALUES ('Lobby limits',73601,'{"guestAllowed":true}') RETURNING id,slug INTO meeting,room;
            INSERT INTO public.meeting_join_requests(meeting_id,display_name,user_id,expires_at)
            SELECT meeting,'Waiting',actor,CASE WHEN n=100 THEN now() ELSE now()+interval '1 minute' END
              FROM generate_series(1,100) n CROSS JOIN (VALUES (NULL::bigint),(73602)) AS callers(actor);
            PERFORM public.meeting_join_request_create(room,'Guest',NULL);
            PERFORM public.meeting_join_request_create(room,'Member',73604);
            BEGIN
                PERFORM public.meeting_join_request_create(room,'Guest',NULL);
                RAISE EXCEPTION 'anonymous cap exceeded';
            EXCEPTION WHEN SQLSTATE 'BZ188' THEN NULL;
            END;
            BEGIN
                PERFORM public.meeting_join_request_create(room,'Member',73603);
                RAISE EXCEPTION 'authenticated cap exceeded';
            EXCEPTION WHEN SQLSTATE 'BZ188' THEN NULL;
            END;
        END $lobby$;
        ROLLBACK;
        """,
    )


def exercise_reducers(app, worker):
    # Separate transactions preserve the submission-before-mailbox lock order.
    sql(
        worker,
        """
        BEGIN;
        DO $probe$
        DECLARE plan jsonb;
        BEGIN
            plan := public.smtp_submission_reserve(
                73601,73611,'sender@v036.invalid','owner','["to@outside.invalid"]'::jsonb,
                'blobs/'||repeat('9',64));
            IF jsonb_typeof(plan) IS DISTINCT FROM 'object' OR plan='{}'::jsonb THEN
                RAISE EXCEPTION 'missing submission plan';
            END IF;
        END $probe$;
        ROLLBACK;
    """,
    )
    sql(
        app,
        """
        BEGIN;
        SET LOCAL app.current_user_id='73601';
        SET LOCAL app.current_mailbox_id='73611';
        SET LOCAL app.current_tenant_id='73600';
        DO $probe$
        DECLARE
            src public.messages%ROWTYPE;
            dst bigint := public.get_tag_id('Copy target',73611);
            copied record;
        BEGIN
            IF public.jmap_contact_query(73611,NULL,NULL,0,2)->'ids'
                    IS DISTINCT FROM '["73704","73701"]'::jsonb
               OR public.jmap_contact_query(73611,NULL,NULL,2,2)->'ids'
                    IS DISTINCT FROM '["73702","73703"]'::jsonb
               OR public.jmap_contact_query(73611,'{"inAddressBook":"73632"}',NULL,0,2)->'ids'
                    IS DISTINCT FROM '[]'::jsonb THEN
                RAISE EXCEPTION 'unscoped or unstable V036 contact pages';
            END IF;
            SELECT * INTO STRICT src FROM public.messages
            WHERE mailbox_id=73611 AND message_id='v036-source';
            SELECT * INTO STRICT copied FROM public.imap_batch_copy(
                73611,src.folder_id,dst,ARRAY[src.id],ARRAY[src.received_at],ARRAY[src.imap_uid]);
            IF (copied.ordinal,copied.source_id,copied.source_received_at,copied.source_uid)
                IS DISTINCT FROM (1::bigint,src.id,src.received_at,src.imap_uid)
               OR copied.destination_id=src.id OR NOT EXISTS (
                SELECT FROM public.messages m
                JOIN public.message_tags t ON (t.message_id,t.received_at)=(m.id,m.received_at)
                WHERE m.mailbox_id=73611 AND m.id=src.id AND m.received_at=src.received_at
                  AND t.tag_id=src.folder_id AND t.imap_uid=src.imap_uid
            ) OR NOT EXISTS (
                SELECT FROM public.messages m
                JOIN public.message_tags t ON (t.message_id,t.received_at)=(m.id,m.received_at)
                JOIN public.message_attachments a ON (a.message_id,a.received_at)=(m.id,m.received_at)
                WHERE m.mailbox_id=73611 AND m.id=copied.destination_id
                  AND m.received_at=src.received_at AND m.received_at=copied.destination_received_at
                  AND m.message_id=src.message_id AND m.imap_append_message_id IS NULL
                  AND m.imap_internal_date IS NULL AND m.imap_internal_zone IS NULL
                  AND m.raw_ref=src.raw_ref AND m.body_text IS NOT DISTINCT FROM src.body_text
                  AND t.tag_id=dst AND t.imap_uid=copied.destination_uid
                  AND a.blob_sha256=repeat('f',64)
            ) THEN RAISE EXCEPTION 'invalid independent COPY mapping'; END IF;
        END $probe$;
        ROLLBACK;
    """,
    )


def runtime_dsn(dsn, variable, role):
    candidate = os.environ[variable]
    target = urlsplit(clean_dsn(dsn))
    runtime = urlsplit(clean_dsn(candidate))
    require(runtime.username == role, "unexpected runtime username")
    require(
        (runtime.hostname, runtime.port, runtime.path, runtime.query)
        == (target.hostname, target.port, target.path, target.query),
        f"{variable} must use the assigned disposable database",
    )
    require(
        sql(candidate, "SELECT current_user WHERE current_user=session_user") == role,
        "runtime role must use a direct login",
    )
    return candidate


def rehearse(binary, dsn, owner, app, worker, predecessor_grants):
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("DB_", "MAILCTL_", "TEST_"))
    }
    env["DB_OWNER_DSN"] = owner

    def run(action="apply", *, failure=None, current=False, preflight=False):
        proc = subprocess.run(
            [binary, "schema", action, "--yes"],
            env=env,
            text=True,
            capture_output=True,
            timeout=120,
            check=False,
        )
        if failure is not None:
            require(
                proc.returncode == 1 and failure in proc.stderr,
                f"expected {action} refusal {failure} ({proc.returncode}) {proc.stderr}",
            )
            if failure in (
                CA_IMPACT_PREFLIGHT_FAILURE,
                BATCH_PREFLIGHT_FAILURE,
                OCCURRENCE_PREFLIGHT_FAILURE,
            ):
                require(
                    proc.stderr.strip() == f"Error: {failure}",
                    f"unexpected definer preflight diagnostic: {proc.stderr}",
                )
            if failure == "(SQLSTATE 23505)":
                require(ALLOCATION_INDEX in proc.stderr, "unexpected unique index")
            if action == "apply" and not (current or preflight):
                require(
                    f"{CATALOG[35][1]} failed (rolled back, schema unchanged)"
                    in proc.stderr,
                    "missing rollback diagnostic for V036 apply",
                )
        else:
            require(
                proc.returncode == 0,
                f"{action} failed ({proc.returncode}) {proc.stderr}",
            )
        return proc.stdout

    check_parameter_bootstrap(dsn, owner)
    load_owned_catalog(dsn, CATALOG[:35], local_grants=predecessor_grants)
    sql(dsn, SEED)
    seed_journal(dsn, worker)
    archived = seed_archive_history(app, worker)
    old_token = cached_root_query(app)
    history = seed_ad_history(worker)
    pending = seed_open_page(worker)
    seed_identity_transition(worker)
    events = calendar_history(worker)
    check_stored_moves(app, worker, events, upgraded=False)
    deliver_legacy_wipes(worker)
    submissions = seed_submission_history(worker)
    upgraded_submissions = submission_history(worker, expect_upgrade=True)
    full_draft = check_personal_reply(app, upgraded=False)
    before = snapshot(dsn)
    before_drive = drive_state(dsn)
    require(
        [len(rows) for rows in json.loads(before)[:6]] == [1, 7, 3, 1, 1, 35],
        "incomplete V035 rollback fixture",
    )
    check_state(dsn, worker, upgraded=False)

    with advisory_lock(dsn, 21848):
        run(failure="V036 operator lock unavailable")
    require(snapshot(dsn) == before, "operator lock refusal changed the ledger or rows")
    check_state(dsn, worker, upgraded=False)

    exercise_report_constraints(dsn, owner, run)
    exercise_append_drift(dsn, owner, run, upgraded=False)
    exercise_eas_drift(dsn, owner, run, upgraded=False)
    exercise_drive_drift(dsn, owner, run, upgraded=False)
    exercise_grant_drift(dsn, owner, run, upgraded=False)
    exercise_queue_drift(dsn, owner, run, upgraded=False)
    reject_drift(
        dsn,
        owner,
        run,
        "ALTER TABLE public.outbound_queue RENAME message_pk TO requires_binarymime",
        "ALTER TABLE public.outbound_queue RENAME requires_binarymime TO message_pk",
        "V036 incompatible queue layout or ID default",
        upgraded=False,
        local=False,
    )
    require(snapshot(dsn) == before, "pre-upgrade drift checks left changes behind")
    check_state(dsn, worker, upgraded=False)

    # The migration must reject incompatible drain layouts and conflicting
    # queue IDs without consuming, rewriting or re-enqueuing either row.
    for damage, repair in (
        *(
            (
                f"""UPDATE public.outbound_queue_hot SET status='{status}'
                     WHERE mailbox_id=73611 AND dedup_key='v036-hot'""",
                """UPDATE public.outbound_queue_hot SET status='pending'
                    WHERE mailbox_id=73611 AND dedup_key='v036-hot'""",
            )
            for status in ("sending", "uncertain", "bounced", "invalid")
        ),
        (
            """UPDATE public.outbound_queue_hot SET dedup_key='v036-cold'
               WHERE mailbox_id=73611 AND dedup_key='v036-hot'""",
            """UPDATE public.outbound_queue_hot SET dedup_key='v036-hot'
               WHERE mailbox_id=73611 AND dedup_key='v036-cold'""",
        ),
        (
            "ALTER TABLE public.outbound_queue_hot RENAME forward_unwrap_links TO drifted",
            "ALTER TABLE public.outbound_queue_hot RENAME drifted TO forward_unwrap_links",
        ),
        (
            """INSERT INTO public.outbound_queue
                   (id,mailbox_id,message_id,from_addr,rcpt_addrs,raw_ref,dedup_key)
               SELECT id,mailbox_id,'conflict',from_addr,rcpt_addrs,'other','v036-conflict'
               FROM public.outbound_queue_hot WHERE mailbox_id=73611 AND dedup_key='v036-hot'""",
            """DELETE FROM public.outbound_queue
               WHERE mailbox_id=73611 AND dedup_key='v036-conflict'""",
        ),
    ):
        sql(dsn, damage)
        damaged = snapshot(dsn)
        require(damaged != before, "queue fault fixture did not change a row")
        run(failure="(SQLSTATE P0001)")
        require(snapshot(dsn) == damaged, "refused queue layout changed the preimage")
        check_state(dsn, worker, upgraded=False)
        sql(dsn, repair)
        require(snapshot(dsn) == before, "failed to restore the queue fault fixture")

    exercise_duplicate_allocation(dsn, owner, run)
    check_state(dsn, worker, upgraded=False)

    # Fail only after the migration itself has installed its DDL and grants.
    sql(
        owner,
        f"""
        CREATE FUNCTION public.v036_abort() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF ({ROUTINES}) IS NOT TRUE OR ({OUTBOUND}) IS NOT TRUE
               OR (SELECT encode(sha256(convert_to(replace(prosrc,chr(13),''),'UTF8')),'hex')
                     FROM pg_proc WHERE oid='{COPY}'::regprocedure)
                  IS DISTINCT FROM '2d9c8425f60615e550bdf0566937c66059a2a2bf8c2e5aa2d8e257e2024acdcc'
               OR EXISTS (SELECT FROM pg_attribute
                           WHERE attrelid IN (SELECT relid FROM pg_partition_tree('public.messages'))
                             AND attname IN ('imap_internal_date','imap_internal_zone') AND NOT attisdropped)
               OR ({REPORT_ACCESS}) IS NOT TRUE
               OR ({SUBMISSION_INSTALLED}) IS NOT TRUE
               OR ({TRANSFER_COLUMNS}) IS NOT TRUE
               OR ({CA_AUTHORITY}) IS NOT TRUE
               OR ({MAILBOX_INVOKERS}) IS NOT TRUE
               OR ({DEFINERS}) IS NOT TRUE OR NOT EXISTS (
                SELECT FROM pg_class WHERE oid='public.outbound_queue_hot'::regclass
                  AND relkind='r' AND relpersistence='p'
            ) THEN RAISE EXCEPTION 'premature V036 ledger insert'; END IF;
            RAISE EXCEPTION 'V036 fixture ledger fault';
        END $$;
        CREATE TRIGGER v036_abort BEFORE INSERT ON public.schema_migrations
        FOR EACH ROW WHEN (NEW.version=36) EXECUTE FUNCTION public.v036_abort();
    """,
    )
    before_abort = refusal_state(dsn, False)
    run(failure="V036 fixture ledger fault (SQLSTATE P0001)")
    require(
        refusal_state(dsn, False) == before_abort,
        "ledger rejection left catalog, definition or grant changes behind",
    )
    require(snapshot(dsn) == before, "ledger rejection left data changes behind")
    require(submission_history(worker) == submissions, "ledger fault changed schedules")
    require(check_personal_reply(app, upgraded=False) == full_draft, "draft drift")
    require(cached_root_query(app) == old_token, "ledger rejection changed V035 query")
    require(ad_evidence(worker) == history, "ledger rejection changed AD history")
    require(open_page_history(worker) == pending, "ledger rejection changed AD work")
    require(archive_history(worker) == archived, "ledger rejection changed Archive")
    check_stored_moves(app, worker, events, upgraded=False)
    check_state(dsn, worker, upgraded=False)
    sql(
        owner,
        """
        DROP TRIGGER v036_abort ON public.schema_migrations;
        DROP FUNCTION public.v036_abort();
    """,
    )

    require(drive_state(dsn) == before_drive, "failed upgrade changed a Drive receipt")
    output, late = apply_while_acknowledging(dsn, worker, run)
    # Test the embedded migration before any separate provisioning or replay.
    report_definition = f"SELECT pg_get_functiondef('{DMARC_SETTLE}'::regprocedure)"
    embedded_report = sql(owner, report_definition)
    exercise_reports(app, worker)
    exercise_report_race(worker, worker_race)
    exercise_report_queue_failure(dsn)
    exercise_root_query(app, old_token)
    exercise_ad_retry(worker, history)
    exercise_open_page(worker, pending)
    exercise_archive(app, worker, archived)
    exercise_batch_limits(worker, history)
    exercise_identity_transition(worker, worker_race)
    events = exercise_calendar(app, worker, events)
    submissions = upgraded_submissions
    check_submission_reads(app, worker, submissions, full_draft)
    check_stale_reply(dsn)
    create_scheduled_identities(worker)
    submissions = submission_history(worker)
    exercise_submission_upgrade(app, worker, submissions, full_draft)
    head = CATALOG[-1][0]
    pending = [name for _, name in CATALOG[35:]]
    require(
        output.splitlines()
        == [
            f"pending (current=35 → target={head}): {', '.join(pending)}",
            *(f"  applied {name}" for name in pending),
            f"database schema is now at version {head}",
        ],
        f"mailctl did not report expected pending chain through {head}",
    )
    require(
        late["worm_applied_until"] > before_drive["g:1"]["worm_applied_until"],
        "late receipt did not extend the original deadline",
    )
    before_drive["g:1"] = late
    check_drive_backfill(before_drive, drive_state(dsn))
    # Provisioning must never repeat the one-time invalidation after the
    # upgraded storage worker obtains a fresh compliance acknowledgement.
    sql(
        worker,
        """
        UPDATE public.drive_chunks SET worm_applied_until=retain_until
         WHERE scope_key='g' AND sha256=repeat('1',64) AND worm_pending
    """,
    )
    acknowledged = drive_state(dsn)
    require(
        not acknowledged["g:1"]["worm_pending"],
        "storage acknowledgement did not settle the live key",
    )
    installed_snapshot = snapshot(dsn)
    check_preserved(before, installed_snapshot)
    check_state(dsn, worker, upgraded=True)
    exercise_partition_rotation(owner, app, worker)
    exercise_recovery_journal(app)
    exercise_erp_contract(dsn, app)
    exercise_smtp_recipients(worker)
    exercise_ca_promotion(app, worker)
    exercise_actor_boundaries(app, worker)
    exercise_reducers(app, worker)
    inspect_target(owner, True)
    exercise_queue_drift(dsn, owner, run, upgraded=True)
    exercise_transfer_drift(dsn, owner, run)
    exercise_erp_drift(dsn, owner, run)
    exercise_eas_contract(app, worker)
    exercise_append_drift(dsn, owner, run, upgraded=True)
    exercise_eas_drift(dsn, owner, run, upgraded=True)
    exercise_drive_drift(dsn, owner, run, upgraded=True)
    exercise_authority_drift(dsn, owner, run)
    exercise_replay_drift(dsn, owner, run)
    require(
        snapshot(dsn) == installed_snapshot,
        "post-upgrade drift tests changed protected rows",
    )
    exercise_checkpoint(dsn, app, worker)
    checkpoint = live_claim(worker)
    require(checkpoint, "missing in-flight delivery checkpoint")
    with_claim = snapshot(dsn)
    exercise_grant_drift(dsn, owner, run, upgraded=True)
    exercise_ca_grants(dsn, owner, app, worker, run)
    require(
        live_claim(worker) == checkpoint, "grant refusal changed a delivery checkpoint"
    )
    # Effective owner access through membership must not hide missing direct grants.
    for function in (
        LIVE,
        COPY,
        POLICY,
        REFCOUNT,
        CHAT,
        CA_REVALIDATE,
        EAS_APPLY,
        EAS_BOUND,
        BATCH,
        OCCURRENCE,
        PROJECTION_V2,
        PROJECTION,
    ):
        sql(owner, f"REVOKE EXECUTE ON FUNCTION {function} FROM setjoin_owner")
        require(
            sql(
                owner,
                f"SELECT has_function_privilege(current_user,'{function}','EXECUTE')",
            )
            == "t",
            "missing inherited worker execution in the owner grant control",
        )
        inspect_target(owner, False)
        run("provision-roles")
        inspect_target(owner, True)
        require(
            sql(owner, DEFINERS) == "t",
            "repair did not restore all direct definer grants",
        )
    sql(
        owner,
        f"""
        REVOKE EXECUTE ON FUNCTION {DMARC_SETTLE} FROM setjoin_worker;
        REVOKE EXECUTE ON FUNCTION {CONTACT}, {RECOVER}, {VANISHED} FROM setjoin_app, setjoin_worker;
        REVOKE EXECUTE ON FUNCTION {DRIVE_LOCK}, {IMPORT_MESSAGE} FROM setjoin_app, setjoin_worker;
        GRANT EXECUTE ON FUNCTION {PROJECTION_V2}, {PROJECTION} TO setjoin_app;
        REVOKE EXECUTE ON FUNCTION {MAILBOX_QUERY}, {MAILBOX_DELTA} FROM setjoin_app, setjoin_worker;
        REVOKE EXECUTE ON FUNCTION {CA_RAW}, {CA_GUARD} FROM setjoin_worker;
        GRANT EXECUTE ON FUNCTION {CA_GUARD}, {CA_REVALIDATE} TO setjoin_app;
        REVOKE EXECUTE ON FUNCTION {CA_REACH} FROM setjoin_worker;
        GRANT EXECUTE ON FUNCTION {CA_REACH} TO setjoin_app;
        REVOKE EXECUTE ON FUNCTION {EMAIL_UPDATE} FROM setjoin_app, setjoin_worker;
        REVOKE EXECUTE ON FUNCTION {EMAIL_GET}, {SUBMIT_GET}, {SUBMIT_QUERY}, {RULE_ACTION}
            FROM setjoin_app, setjoin_worker;
        GRANT EXECUTE ON FUNCTION {DRAIN}, {SUBMIT_SET} TO setjoin_app;
        REVOKE EXECUTE ON FUNCTION {EVENT_GET} FROM setjoin_app, setjoin_worker;
        REVOKE EXECUTE ON FUNCTION {OCCURRENCE} FROM setjoin_app;
        GRANT EXECUTE ON FUNCTION {BATCH} TO setjoin_app;
        GRANT EXECUTE ON FUNCTION {LIVE}, {POLICY}, {CHAT}, {EAS_TRANSITION} TO setjoin_app;
        REVOKE EXECUTE ON FUNCTION {EAS_BOUND}, {BANK_IMPORT} FROM setjoin_app;
        GRANT EXECUTE ON FUNCTION public.erp_migration_batch_guard() TO setjoin_app;
        GRANT EXECUTE ON FUNCTION {SEEN} TO setjoin_worker;
        REVOKE EXECUTE ON FUNCTION {REFCOUNT} FROM setjoin_app;
        GRANT EXECUTE ON FUNCTION public.imap_store_deleted(bigint,bigint,bigint[],boolean) TO setjoin_worker;
        GRANT SELECT (token) ON public.smtp_outbound_claims TO setjoin_app;
        GRANT EXECUTE ON FUNCTION public.startup_recovery() TO setjoin_app;
        ALTER FUNCTION public.smtp_outbound_progress(bigint,bigint,integer,text,text,integer,text)
            SET synchronous_commit='off';
        ALTER FUNCTION public.mail_vacation_reply(bigint,text,text) RESET app.smtp_vacation_creates;
    """,
    )
    inspect_target(owner, False, v035_valid=False)
    stamps = "SELECT version, applied_at FROM public.schema_migrations ORDER BY version"
    installed = sql(dsn, stamps)
    for _ in range(2):
        run("provision-roles")
        check_state(dsn, worker, upgraded=True)
        inspect_target(owner, True)
        exercise_ca_promotion(app, worker)
        exercise_actor_boundaries(app, worker)
        exercise_reports(app, worker)
        exercise_root_query(app, old_token)
        exercise_ad_retry(worker, history)
        exercise_open_page(worker, pending)
        exercise_archive(app, worker, archived)
        check_stored_moves(app, worker, events, upgraded=True)
        replay_occurrence(app, worker, events)
        exercise_submission_upgrade(app, worker, submissions, full_draft)
        require(
            live_claim(worker) == checkpoint,
            "provisioning changed the live delivery checkpoint",
        )
    head = CATALOG[-1][0]
    require(
        run() == f"database schema is up to date (version {head})\n",
        "current schema apply was not a no-op",
    )
    require(
        sql(dsn, stamps) == installed,
        "repeated provisioning changed migration timestamps",
    )
    require(
        snapshot(dsn) == with_claim, "repeated provisioning mutated a protected row"
    )
    require(
        drive_state(dsn) == acknowledged,
        "role repair invalidated a post-upgrade Drive receipt",
    )
    require(
        live_claim(worker) == checkpoint,
        "current apply changed the in-flight delivery checkpoint",
    )
    require(
        submission_history(worker) == submissions, "current apply changed schedules"
    )
    check_state(dsn, worker, upgraded=True)
    exercise_partition_rotation(owner, app, worker)
    exercise_recovery_journal(app)
    exercise_erp_contract(dsn, app)
    exercise_smtp_recipients(worker)
    exercise_retention(worker)
    # Replay the candidate source files, never the predecessor in
    # REDUCERS_ROOT. Examine the private footer before repair can hide drift.
    for _ in range(2):
        for reducer in (
            "drive_file_lock.sql",
            "imap_batch_copy.sql",
            "import_export.sql",
            "migration_apply_mail_object.sql",
            "identity_source_batch_begin.sql",
            "jmap_mailbox.sql",
            "jmap_email.sql",
            "jmap_email_submission.sql",
            "dmarc_report_settle.sql",
            "drain_outbound_hot.sql",
            "mail_deliver_attributed.sql",
            "mail_external_approval_decide.sql",
            "rule_apply_action.sql",
            "send.sql",
            "smtp_submission_reserve.sql",
            "smtp_submission_send.sql",
            "smtp_submit_resolved.sql",
            "jmap_calendar.sql",
            "calendar_recurrence.sql",
            "ca_lockout_guard.sql",
            "ca_signin_log_append.sql",
            "ca_signin_log_prune.sql",
            "ca_coverage_report.sql",
            "ca_policy_impact.sql",
            "ca_policy_promote.sql",
        ):
            standalone(
                owner, source=(ROOT / "sql/reducers" / reducer).read_text("utf-8")
            )
        require(sql(owner, DEFINERS) == "t", "reload changed worker definer grants")
        exercise_ca_promotion(app, worker)
        exercise_actor_boundaries(app, worker)
        require(sql(owner, REPORT_ACCESS) == "t", "reload changed report authority")
        require(
            sql(owner, report_definition) == embedded_report,
            "canonical DMARC settlement differs from the embedded migration",
        )
        require(
            sql(owner, SUBMISSION_RELOADED) == "t",
            "reload changed submission bodies, defaults or authority",
        )
        run("provision-roles")
        inspect_target(owner, True)
        check_state(dsn, worker, upgraded=True)
        exercise_ca_promotion(app, worker)
        exercise_actor_boundaries(app, worker)
        exercise_reports(app, worker)
        exercise_root_query(app, old_token)
        exercise_ad_retry(worker, history)
        exercise_open_page(worker, pending)
        exercise_archive(app, worker, archived)
        check_stored_moves(app, worker, events, upgraded=True)
        replay_occurrence(app, worker, events)
        exercise_submission_upgrade(app, worker, submissions, full_draft)
        require(sql(dsn, stamps) == installed, "reducer reload changed the ledger")
        require(snapshot(dsn) == with_claim, "reducer reload changed protected rows")
        require(live_claim(worker) == checkpoint, "reducer reload changed a live claim")
    exercise_batch_limits(worker, history)
    check_parameter_bootstrap(dsn, owner)


def main(binary):
    # load_owned_catalog invokes reload-reducers.sh, which honors REDUCERS_ROOT.
    # Replaying HEAD here would preinstall exactly the fixes under test.
    with exclusive_database() as dsn:
        head = CATALOG[-1][0]
        require(
            [v for v, _ in CATALOG] == list(range(1, head + 1)) and head >= 38,
            "V038+ catalog required",
        )
        root = Path(os.environ["REDUCERS_ROOT"]).resolve(strict=True)
        require(
            sorted(p.name for p in (root / "sql/dbschema").glob("V*.sql"))
            == [name for _, name in CATALOG[:35]],
            "REDUCERS_ROOT must point to the pinned V035 tree",
        )
        # Use V035's own grant phase to finish V035's worker-owned reducers.
        # V036 must inspect a completed install before any repair can hide drift.
        roles = (root / "scripts/provision-roles.sql").read_bytes()
        require(
            hashlib.sha256(roles).hexdigest()
            == "c8181b1b087c30b9210c04af5e29a82f9567726daf2a43fc3facc9a292ab36d8",
            "expected the pinned V035 database grants",
        )
        _, predecessor_grants = roles.decode("utf-8").split(LOCAL_PASS)
        # Share direct_db.py's fixture lock before acquiring the owner login.
        key = hashlib.sha256(dsn.encode()).hexdigest()[:16]
        lockfile = Path(tempfile.gettempdir()) / f"gofree-mctl3-{key}.lock"
        with (
            lockfile.open("a") as lock,
            tempfile.TemporaryDirectory(prefix="gofree-v036-") as tmp,
        ):
            fcntl.flock(lock, fcntl.LOCK_EX)
            app = runtime_dsn(dsn, "DB_APP_DSN", "setjoin_app")
            worker = runtime_dsn(dsn, "DB_WORKER_DSN", "setjoin_worker")
            with migration_owner(dsn) as owner, preserve_database(dsn, Path(tmp)):
                rehearse(binary, dsn, owner, app, worker, predecessor_grants)
                owner_refusals(binary, dsn, owner)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True))
