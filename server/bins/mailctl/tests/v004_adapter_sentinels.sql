-- #756.19. Only the assigned, newly restored CLI predecessor may run this file.
-- Only the inert-data pass may commit. No earlier transaction is reused.
BEGIN;
SET LOCAL search_path = pg_catalog, public;
SET LOCAL TIME ZONE 'UTC';
LOCK TABLE public.message_tags, public.scheduled_actions IN SHARE ROW EXCLUSIVE MODE;
DO $empty$
BEGIN
    IF current_database() !~ '^(gofree_[a-zA-Z0-9_]+|[a-zA-Z0-9_]+_test)$'
       OR row_security_active('public.users'::regclass)
       OR EXISTS (SELECT FROM public.users)
       OR EXISTS (SELECT FROM public.message_tags)
       OR EXISTS (SELECT FROM public.scheduled_actions)
       OR EXISTS (SELECT FROM public.outbound_queue)
    THEN RAISE EXCEPTION 'V005 requires an empty disposable predecessor';
    END IF;
END
$empty$;

INSERT INTO domains (id,name) VALUES (70500,'v005.invalid');
INSERT INTO users (id,username,domain_id,email,display_name,enabled) VALUES
    (70501,'first',70500,'first@v005.invalid','First',false),
    (70502,'other',70500,'other@v005.invalid','Other',false);
INSERT INTO mailboxes (id,user_id,domain_id,email,display_name,is_primary)
SELECT id+10,id,domain_id,email,display_name,true FROM users
 WHERE domain_id=70500 AND id IN (70501,70502);
INSERT INTO user_devices (id,user_id,device_name,platform,offline_approval,offline_window_days,
                          background_sync_enabled,automatic_network_pref,attachment_prefetch_pref)
SELECT 70521,user_id,'adapter fixture','desktop','approved',7,false,'never','always'
  FROM account_scope(70511);
INSERT INTO messages (id,mailbox_id,folder_id,message_id,subject,from_addr,thread_id,raw_ref,received_at)
SELECT 70531,t.mailbox_id,t.id,'<snooze@v005.invalid>','Prior snooze','first@v005.invalid',
       'fixture-snooze','fixture/70531','2026-12-15 00:00:00+00'
  FROM tags t WHERE t.mailbox_id=70511 AND t.name='Inbox';
INSERT INTO message_tags (message_id,received_at,tag_id,added_by,snooze_until)
SELECT m.id,m.received_at,t.id,'snooze','9999-01-01 00:00:00+00'
  FROM messages m JOIN tags t ON t.mailbox_id=m.mailbox_id AND t.name='Snoozed'
 WHERE m.mailbox_id=70511 AND m.id=70531;

\if :legacy
-- Only the rollback-only invocation sees this compatibility branch. It has
-- one synthetic snooze, no scheduled-send tags, no recipients and no work.
DO $history$
DECLARE
    old_device user_devices%ROWTYPE;
    audits bigint;
    notices bigint;
BEGIN
    SELECT * INTO STRICT old_device FROM user_devices WHERE id=70521 AND user_id=70501;
    UPDATE audit_policy SET level='full' WHERE id=1;
    IF NOT FOUND THEN RAISE EXCEPTION 'missing fixture audit policy'; END IF;
    SELECT count(*) INTO audits FROM admin_audit_log WHERE user_id IN (70501,70502);
    SELECT count(*) INTO notices FROM notify_intents;
    PERFORM offline_device_opt_in(-1,70521,true,1);
    IF (SELECT d FROM user_devices d WHERE id=70521 AND user_id=70501)
           IS DISTINCT FROM old_device
       OR (SELECT count(*) FROM admin_audit_log WHERE user_id IN (70501,70502)) <> audits
       OR (SELECT count(*) FROM notify_intents) <> notices
    THEN RAISE EXCEPTION 'unknown legacy mailbox changed the device or emitted effects';
    END IF;
    IF (SELECT count(*) FROM message_tags) <> 1
       OR EXISTS (SELECT FROM message_tags WHERE scheduled_at IS NOT NULL)
       OR EXISTS (SELECT FROM message_tags mt JOIN tags t ON mt.tag_id=t.id WHERE t.name='Scheduled')
       OR EXISTS (SELECT FROM scheduled_actions)
       OR EXISTS (SELECT FROM outbound_queue)
    THEN RAISE EXCEPTION 'expected an isolated snooze with no send work';
    END IF;
    IF backfill_scheduled_actions() IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'legacy snooze was not backfilled';
    END IF;
    IF backfill_scheduled_actions() IS DISTINCT FROM 0 THEN
        RAISE EXCEPTION 'duplicate legacy snooze';
    END IF;
    IF (SELECT count(*) FROM scheduled_actions) <> 1
       OR NOT EXISTS (SELECT FROM scheduled_actions WHERE action_kind='snooze'
               AND mailbox_id=70511 AND payload @> '{"message_id":70531}'
               AND fire_at='9999-01-01 00:00:00+00' AND status='pending')
       OR EXISTS (SELECT FROM outbound_queue)
    THEN RAISE EXCEPTION 'unexpected historical timer effects';
    END IF;
END
$history$;
ROLLBACK;
\else
-- Preserve both orphan tags on the actual upgrade path. No send is queued.
INSERT INTO messages (id,mailbox_id,folder_id,message_id,subject,from_addr,thread_id,raw_ref,received_at)
SELECT 70532,t.mailbox_id,t.id,'<scheduled@v005.invalid>','Prior schedule','first@v005.invalid',
       'fixture-scheduled','fixture/70532','2026-12-15 00:01:00+00'
  FROM tags t WHERE t.mailbox_id=70511 AND t.name='Inbox';
INSERT INTO message_tags (message_id,received_at,tag_id,added_by,scheduled_at)
SELECT m.id,m.received_at,t.id,'schedule','9999-01-02 00:00:00+00'
  FROM messages m JOIN tags t ON t.mailbox_id=m.mailbox_id AND t.name='Scheduled'
 WHERE m.mailbox_id=70511 AND m.id=70532;
INSERT INTO messages (id,mailbox_id,folder_id,message_id,subject,from_addr,thread_id,raw_ref,received_at)
SELECT 70533,t.mailbox_id,t.id,'<queued@v005.invalid>','Existing timer','other@v005.invalid',
       'fixture-queued','fixture/70533','2026-12-15 00:02:00+00'
  FROM tags t WHERE t.mailbox_id=70512 AND t.name='Inbox';
INSERT INTO scheduled_actions (id,action_kind,mailbox_id,fire_at,payload)
SELECT '00000000-0000-4000-8000-000000070541','snooze',mailbox_id,'9999-01-03 00:00:00+00',
       jsonb_build_object('message_id',id,'received_at',received_at)
  FROM messages WHERE mailbox_id=70512 AND id=70533;
INSERT INTO work_items (id,kind,payload,run_at)
VALUES (70542,'fixture.v005','{"fixture":true}','9999-01-04 00:00:00+00');
INSERT INTO migration_jobs (id,user_id,target_mailbox_id,source_type,status,resume_cursor)
SELECT 70551,user_id,mailbox_id,'imap','paused','{"uids":{"Other":7},"delta":{"Team":"retained"}}'
  FROM account_scope(70511);
INSERT INTO migration_source_instances (id,job_id,source_type,source_mailbox_key,selector_digest)
VALUES ('00000000-0000-4000-8000-000000070552',70551,'imap','fixture/source',repeat('a',64));
DO $current$
BEGIN
    PERFORM migration_checkpoint_commit_v2(70551,'folder-id','Inbox','imap_uid',
            '{"uidValidity":5,"uid":19}',1,19);
    IF NOT EXISTS (SELECT FROM migration_jobs WHERE id=70551 AND user_id=70501
                   AND target_mailbox_id=70511
                   AND resume_cursor::jsonb='{"uids":{"Other":7,"Inbox":19},"delta":{"Team":"retained"}}')
       OR NOT EXISTS (SELECT FROM migration_checkpoints WHERE job_id=70551
                   AND scope_key='folder-id' AND cursor_kind='imap_uid' AND source_generation=1
                   AND cursor_value='{"uidValidity":5,"uid":19}' AND committed_count=19)
    THEN RAISE EXCEPTION 'checkpoint projection missing';
    END IF;
    IF (SELECT count(*) FROM message_tags mt JOIN tags t ON mt.tag_id=t.id
          WHERE t.mailbox_id=70511 AND t.exclusive_group='snooze'
            AND ((t.name='Snoozed' AND mt.message_id=70531 AND mt.snooze_until>now())
              OR (t.name='Scheduled' AND mt.message_id=70532 AND mt.scheduled_at>now()))) <> 2
       OR (SELECT count(*) FROM scheduled_actions) <> 1
       OR EXISTS (SELECT FROM scheduled_actions WHERE mailbox_id=70511 OR action_kind='send')
       OR EXISTS (SELECT FROM outbound_queue)
    THEN RAISE EXCEPTION 'orphan tags must not schedule work';
    END IF;
END
$current$;
COMMIT;
\endif
