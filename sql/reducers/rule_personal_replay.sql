-- Personal Settings operates on the signed-in owner's primary mailbox only.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_personal_replay(
    p_mailbox_id bigint, p_conditions jsonb, p_actions jsonb
) RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_hiding boolean;
    v_body boolean;
    v_filter_protected boolean;
    v_summary jsonb;
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM public.mailboxes b
         WHERE b.id = p_mailbox_id AND b.is_primary
           AND b.user_id = NULLIF(current_setting('app.current_user_id', true), '')::bigint
           AND b.id = NULLIF(current_setting('app.current_mailbox_id', true), '')::bigint
    ) THEN
        RAISE insufficient_privilege USING MESSAGE = 'primary mailbox required';
    END IF;

    PERFORM public.rule_validate_conditions(p_conditions, true);
    PERFORM public.rule_validate_actions(p_actions, true);
    SELECT EXISTS (
        SELECT 1 FROM jsonb_array_elements(p_actions) a
         WHERE a->>'type' IN ('archive','delete','discard','mute_thread')
            OR (
                a->>'type' = 'move_to'
                AND COALESCE(NULLIF(a->'params'->>'folder', ''), NULLIF(a->'params'->>'role', ''))
                    IS DISTINCT FROM 'Inbox'
                AND EXISTS (
                    SELECT 1 FROM public.tags t
                     WHERE t.mailbox_id = p_mailbox_id
                       AND t.name = COALESCE(NULLIF(a->'params'->>'folder', ''), NULLIF(a->'params'->>'role', ''))
                )
            )
    ) INTO v_hiding;
    v_filter_protected := p_conditions @? '$.** ? (@.field == "protected")';
    v_body := p_conditions @? '$.** ? (@.field == "body")';

    WITH recent AS MATERIALIZED (
        SELECT m.id, m.mailbox_id, m.received_at, m.thread_id, m.from_addr,
               m.is_flagged, m.pinned_at, m.subject, m.list_id, m.to_addrs,
               m.cc_addrs, m.spam_score, m.size_bytes, m.has_attachments,
               CASE WHEN v_body THEN m.body_text END AS body_text
          FROM public.messages m
         WHERE m.mailbox_id = p_mailbox_id
           AND m.received_at BETWEEN now() - interval '90 days' AND now()
           AND NOT m.is_deleted
           AND public.rule_replay_eligible(m.mailbox_id, m.id, m.received_at, m.is_draft,
                                          m.scheduled_at, m.submission_handed_off)
         ORDER BY m.received_at DESC, m.id DESC LIMIT 1000
    ), candidates AS MATERIALIZED (
        -- A normal program is evaluated once before the signal lookups. A
        -- protected leaf needs the signals first and is evaluated only below.
        SELECT m.* FROM recent m
         WHERE CASE WHEN v_filter_protected THEN true ELSE public.rule_replay_match(m, p_conditions, false) END
    ), trusted AS MATERIALIZED (
        SELECT sender FROM public.rule_trusted_senders(p_mailbox_id,
            ARRAY(SELECT DISTINCT from_addr FROM candidates))
         WHERE v_hiding OR v_filter_protected
    ), signals AS MATERIALIZED (
        SELECT m.id, m.received_at, s.*
          FROM candidates m
          LEFT JOIN trusted t ON t.sender = lower(btrim(m.from_addr))
         CROSS JOIN LATERAL public.rule_protection(p_mailbox_id, m.id, m.received_at,
              m.thread_id, m.from_addr, m.is_flagged, m.pinned_at, t.sender IS NOT NULL) s
         WHERE v_hiding OR v_filter_protected
    ), hits AS MATERIALIZED (
        SELECT m.id, m.received_at,
               jsonb_build_object('messageId', m.id,
                   'receivedAt', to_char(m.received_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
                   'fromAddr', left(m.from_addr, 320), 'subject', left(COALESCE(m.subject, ''), 998)) AS header,
               array_remove(ARRAY[CASE WHEN s.replied THEN 'replied' END,
                                  CASE WHEN s.marked THEN 'marked' END,
                                  CASE WHEN s.trusted THEN 'trusted' END,
                                  CASE WHEN s.rescued THEN 'rescued' END], NULL) AS reasons
          FROM candidates m
          LEFT JOIN signals s USING (id, received_at)
         WHERE CASE WHEN v_filter_protected THEN public.rule_replay_match(m, p_conditions,
                   s.replied OR s.marked OR s.trusted OR s.rescued)
               ELSE true END
    ), collisions AS MATERIALIZED (
        SELECT * FROM hits WHERE v_hiding AND cardinality(reasons) > 0
    )
    SELECT jsonb_build_object(
        'totalScanned', (SELECT count(*) FROM recent),
        'matchCount', (SELECT count(*) FROM hits),
        'sampleMatches', (SELECT COALESCE(jsonb_agg(h.header ORDER BY h.received_at DESC, h.id DESC), '[]')
            FROM (SELECT * FROM hits ORDER BY received_at DESC, id DESC LIMIT 25) h),
        'hurtCount', (SELECT count(*) FROM collisions),
        'hurtMatches', (SELECT COALESCE(jsonb_agg(h.header || jsonb_build_object('reasons', h.reasons)
            ORDER BY h.received_at DESC, h.id DESC), '[]')
            FROM (SELECT * FROM collisions ORDER BY received_at DESC, id DESC LIMIT 25) h),
        'suggestedException', CASE WHEN EXISTS (SELECT 1 FROM collisions)
            THEN '{"operator":"NOT","conditions":[{"field":"protected","op":"is_true"}]}'::jsonb END)
      INTO v_summary;
    RETURN v_summary;
END;
$$;

REVOKE ALL ON FUNCTION public.rule_personal_replay(bigint,jsonb,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_personal_replay(bigint,jsonb,jsonb) TO setjoin_app;
