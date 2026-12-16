-- Org scope requires the audited AdminRead transaction on the worker credential.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.admin_transport_replay(p_conditions jsonb, p_actions jsonb)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_summary jsonb;
    v_always_hiding boolean;
    v_move_targets text[];
BEGIN
    PERFORM public.rule_validate_conditions(p_conditions, false);
    PERFORM public.rule_validate_actions(p_actions, false);

    v_always_hiding := EXISTS (
        SELECT 1 FROM jsonb_array_elements(p_actions) a
         WHERE a->>'type' IN ('archive','delete','discard','mute_thread')
    );
    SELECT COALESCE(array_agg(DISTINCT COALESCE(NULLIF(a->'params'->>'folder', ''), NULLIF(a->'params'->>'role', ''))), '{}')
      INTO v_move_targets
      FROM jsonb_array_elements(p_actions) a
     WHERE a->>'type' = 'move_to'
       AND COALESCE(NULLIF(a->'params'->>'folder', ''), NULLIF(a->'params'->>'role', ''))
           IS DISTINCT FROM 'Inbox';

    WITH recent AS MATERIALIZED (
        SELECT m.id, m.mailbox_id, m.received_at, m.thread_id, m.from_addr,
               m.is_flagged, m.pinned_at, m.subject, m.body_text, m.list_id, m.to_addrs,
               m.cc_addrs, m.spam_score, m.size_bytes, m.has_attachments
          FROM public.messages m
         WHERE m.received_at BETWEEN now() - interval '90 days' AND now()
           AND NOT m.is_deleted
           AND public.rule_replay_eligible(m.mailbox_id, m.id, m.received_at, m.is_draft, m.scheduled_at, m.submission_handed_off)
         ORDER BY m.received_at DESC, m.id DESC LIMIT 1000
    ), matched AS MATERIALIZED (
        SELECT m.id, m.mailbox_id, m.received_at, m.thread_id, m.from_addr,
               m.is_flagged, m.pinned_at, m.subject,
               (v_always_hiding OR EXISTS (
                   SELECT 1 FROM public.tags t
                    WHERE t.mailbox_id = m.mailbox_id AND t.name = ANY(v_move_targets)
               )) AS is_hiding
          FROM recent m WHERE public.rule_replay_match(m, p_conditions, NULL)
    ), trusted AS MATERIALIZED (
        SELECT b.mailbox_id, t.sender
          FROM (SELECT mailbox_id, array_agg(DISTINCT from_addr) AS senders
                  FROM matched WHERE is_hiding
                 GROUP BY mailbox_id) b
         CROSS JOIN LATERAL public.rule_trusted_senders(b.mailbox_id, b.senders) t
    ), hits AS MATERIALIZED (
        SELECT m.id, m.received_at, s.*,
               jsonb_build_object('messageId', m.id,
                   'receivedAt', to_char(m.received_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
                   'fromAddr', left(m.from_addr, 320), 'subject', left(COALESCE(m.subject,''), 998)) AS header,
               COALESCE(s.replied OR s.marked OR s.trusted OR s.rescued, false) AS hurt
          FROM matched m
          LEFT JOIN trusted t ON t.mailbox_id = m.mailbox_id AND t.sender = lower(btrim(m.from_addr))
          LEFT JOIN LATERAL public.rule_protection(m.mailbox_id, m.id, m.received_at,
              m.thread_id, m.from_addr, m.is_flagged, m.pinned_at, t.sender IS NOT NULL) s ON m.is_hiding
    )
    SELECT jsonb_build_object(
        'totalScanned', (SELECT count(*) FROM recent),
        'matchCount', count(*),
        'sampleMatches', (SELECT COALESCE(jsonb_agg(h.header ORDER BY h.received_at DESC, h.id DESC), '[]')
            FROM (SELECT * FROM hits ORDER BY received_at DESC, id DESC LIMIT 25) h),
        'hurtMatches', (SELECT COALESCE(jsonb_agg(h.header ORDER BY h.received_at DESC, h.id DESC), '[]')
            FROM (SELECT * FROM hits WHERE hurt ORDER BY received_at DESC, id DESC LIMIT 25) h),
        'hurtCount', count(*) FILTER (WHERE hurt),
        'hurtBreakdown', jsonb_build_object(
            'replied', count(*) FILTER (WHERE replied),
            'marked', count(*) FILTER (WHERE marked),
            'trusted', count(*) FILTER (WHERE trusted),
            'rescued', count(*) FILTER (WHERE rescued)))
      INTO v_summary FROM hits;
    RETURN v_summary;
END;
$$;

REVOKE ALL ON FUNCTION public.admin_transport_replay(jsonb,jsonb) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.admin_transport_replay(jsonb,jsonb) TO setjoin_worker;
