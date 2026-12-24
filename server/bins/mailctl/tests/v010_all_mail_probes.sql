-- #924. Run against the synthetic identity fixture before and after mailctl
-- applies the migration, including after the injected ledger failure.
BEGIN;
DO $fixture$
BEGIN
    IF current_database() !~ '^(gofree_[a-zA-Z0-9_]+|[a-zA-Z0-9_]+_test)$'
       OR current_user IN ('setjoin_app','setjoin_worker','setjoin_owner')
       OR row_security_active('public.messages'::regclass)
       OR NOT EXISTS (SELECT FROM public.mailboxes
                       WHERE id=70611 AND user_id=70601 AND domain_id=70600
                         AND email='single@v006.invalid')
       OR EXISTS (SELECT FROM public.messages WHERE mailbox_id=70611) THEN
        RAISE EXCEPTION 'V010 sentinel mailbox required';
    END IF;
END
$fixture$;

INSERT INTO public.tags(mailbox_id,name) VALUES (70611,'Ocean'),(70611,'Blue');
INSERT INTO public.messages
    (id, mailbox_id, folder_id, message_id, subject, body_text, from_addr,
     thread_id, raw_ref, received_at, is_deleted, deleted_at)
SELECT i,70611,get_tag_id('Inbox',70611),'v010-'||i,'Ocean','Ocean','fixture@v010.invalid',
       'v010-'||i,'raw-'||i,'2026-06-03 11:00:00+00',i=71006,
       CASE WHEN i=71006 THEN timestamptz '2026-06-04 11:00:00+00' END
FROM generate_series(71001,71006) AS numbers(i);

SELECT tag_message(id,received_at,
    CASE id WHEN 71003 THEN 'Trash' WHEN 71004 THEN 'Spam'
            ELSE 'Inbox' END,mailbox_id,'system',true)
FROM public.messages WHERE mailbox_id=70611 AND id BETWEEN 71002 AND 71005;
-- The system quarantine tag is created lazily by the real decision path.
SELECT public.quarantine_message(71005,70611,'V010 synthetic hold','virus',NULL,false);
SELECT tag_message(id,received_at,label,mailbox_id,'user',false)
FROM public.messages CROSS JOIN (VALUES ('Ocean'),('Blue')) AS labels(label)
WHERE mailbox_id=70611 AND id=71002;

-- Like jmap_all_mail_rls.pg, narrow just this disposable connection to the
-- application login's privileges for the reads. No connection pool is used.
SET LOCAL ROLE setjoin_app;
SELECT set_config('app.current_user_id','',true);
SELECT set_config('app.current_mailbox_id','70611',true);
DO $verify$
DECLARE
    historical CONSTANT boolean := :historical;
    ordinary jsonb;
    filtered jsonb;
    wanted jsonb;
    actual jsonb;
BEGIN
    IF NOT row_security_active('public.messages'::regclass)
       OR NOT row_security_active('public.message_tags'::regclass)
       OR NOT row_security_active('public.quarantined_messages'::regclass) THEN
        RAISE EXCEPTION 'V010 role did not activate row isolation';
    END IF;
    ordinary := public.jmap_email_query(70611,'{}');
    IF ordinary->'ids' IS DISTINCT FROM '["71005","71004","71003","71002","71001"]'::jsonb
       OR ordinary->>'total' IS DISTINCT FROM '5' THEN
        RAISE EXCEPTION 'V010 ordinary query changed';
    END IF;
    FOR i IN 0..5 LOOP
        IF public.jmap_email_query(70611,'{"inAllMail":false}',NULL,i,2)
           IS DISTINCT FROM public.jmap_email_query(70611,'{}',NULL,i,2) THEN
            RAISE EXCEPTION 'V010 false did not preserve the ordinary slice';
        END IF;
    END LOOP;
    filtered := public.jmap_email_query(70611,'{"inAllMail":true}');
    wanted := CASE WHEN historical THEN ordinary->'ids' ELSE '["71002","71001"]'::jsonb END;
    IF filtered->'ids' IS DISTINCT FROM wanted OR
       (filtered->>'total')::int IS DISTINCT FROM jsonb_array_length(wanted) THEN
        RAISE EXCEPTION 'V010 inclusion set or count differs';
    END IF;
    FOR i IN 0..jsonb_array_length(wanted) LOOP
        actual := public.jmap_email_query(70611,'{"inAllMail":true}',NULL,i,1);
        IF actual->'ids' IS DISTINCT FROM
             (CASE WHEN i < jsonb_array_length(wanted)
                   THEN jsonb_build_array(wanted->i) ELSE '[]'::jsonb END)
           OR actual->'total' IS DISTINCT FROM filtered->'total' THEN
            RAISE EXCEPTION 'V010 pagination differs';
        END IF;
    END LOOP;
    BEGIN
        actual := public.jmap_email_query(70611,'{"inAllMail":"true"}');
        IF NOT historical OR actual IS DISTINCT FROM ordinary THEN
            RAISE EXCEPTION 'V010 invalid flag handling differs';
        END IF;
    EXCEPTION WHEN SQLSTATE 'BZ040' THEN
        IF historical THEN RAISE; END IF;
    END;
    -- Compare the legacy reader with its own ordered rows. It is not a
    -- substitute for the enhanced filter and has no implicit sort order.
    SELECT jsonb_agg(jsonb_build_array(id,received_at) ORDER BY id,received_at)
      INTO actual FROM public.all_mail(70611);
    SELECT jsonb_agg(jsonb_build_array(i,timestamptz '2026-06-03 11:00:00+00') ORDER BY i)
      INTO wanted FROM (VALUES (71002),(71005)) AS old_rows(i);
    IF actual IS DISTINCT FROM wanted THEN
        RAISE EXCEPTION 'V010 legacy all_mail membership changed';
    END IF;
END
$verify$;
ROLLBACK;
