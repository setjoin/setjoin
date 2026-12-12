-- A single statement under the audited org-wide read deadline. Only counts
-- and a closed vocabulary of reasons cross the SQL boundary.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.admin_dlp_replay(
    p_regex_patterns text[], p_keywords text[], p_min_confidence real,
    p_blocked_file_types text[], p_max_attachment_size bigint, p_action text
) RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_summary jsonb;
    v_pattern text;
    v_files boolean := cardinality(p_blocked_file_types) > 0 OR p_max_attachment_size > 0;
BEGIN
    IF p_action IS NULL OR p_action NOT IN ('block','quarantine','warn','notify_admin')
       OR p_min_confidence IS NULL OR NOT (p_min_confidence BETWEEN 0 AND 1)
       OR p_max_attachment_size IS NULL OR p_max_attachment_size < 0
       OR p_keywords IS NULL OR p_regex_patterns IS NULL OR p_blocked_file_types IS NULL
       OR cardinality(p_keywords) > 100 OR cardinality(p_regex_patterns) > 20
       OR cardinality(p_blocked_file_types) > 100
       OR (NOT v_files AND cardinality(p_keywords) + cardinality(p_regex_patterns) = 0)
       OR EXISTS (SELECT 1 FROM unnest(p_regex_patterns || p_keywords || p_blocked_file_types) term
                   WHERE term IS NULL OR btrim(term) = '' OR length(term) > 1000) THEN
        RAISE invalid_text_representation USING MESSAGE = 'invalid DLP policy';
    END IF;
    -- Validate every expression even with no history or an earlier match.
    BEGIN
        FOREACH v_pattern IN ARRAY p_regex_patterns LOOP
            PERFORM '' ~* v_pattern;
        END LOOP;
    EXCEPTION WHEN invalid_regular_expression THEN
        RAISE invalid_regular_expression USING MESSAGE = 'invalid DLP regular expression';
    END;

    WITH recent AS MATERIALIZED (
        SELECT m.id, m.mailbox_id, m.received_at, m.thread_id, m.from_addr, m.is_flagged,
               m.pinned_at, m.subject, m.body_text, m.body_html
          FROM public.messages m
         WHERE m.received_at BETWEEN now() - interval '90 days' AND now()
           AND NOT m.is_deleted
           AND public.rule_replay_eligible(m.mailbox_id, m.id, m.received_at, m.is_draft, m.scheduled_at, m.submission_handed_off)
         ORDER BY m.received_at DESC, m.id DESC LIMIT 1000
    ), files AS (
        SELECT m.id, m.received_at,
               jsonb_agg(jsonb_build_object('filename', a.filename, 'size_bytes', a.size_bytes)
                         ORDER BY a.id) AS items
          FROM recent m JOIN public.message_attachments a ON a.message_id = m.id AND a.received_at = m.received_at
         WHERE v_files
         GROUP BY m.id, m.received_at
    ), scored AS MATERIALIZED (
        SELECT m.id, m.mailbox_id, m.received_at, m.thread_id, m.from_addr, m.is_flagged, m.pinned_at,
               public.dlp_candidate_reason(p_regex_patterns, p_keywords, p_min_confidence,
                   p_blocked_file_types, p_max_attachment_size, m.subject, m.body_text,
                   m.body_html, f.items) AS kind
          FROM recent m LEFT JOIN files f ON f.id = m.id AND f.received_at = m.received_at
    ), matched AS MATERIALIZED (
        SELECT * FROM scored WHERE kind IS NOT NULL
    ), trusted AS MATERIALIZED (
        SELECT b.mailbox_id, t.sender
          FROM (SELECT mailbox_id, array_agg(DISTINCT from_addr) AS senders
                  FROM matched WHERE p_action IN ('block','quarantine')
                 GROUP BY mailbox_id) b
         CROSS JOIN LATERAL public.rule_trusted_senders(b.mailbox_id, b.senders) t
    ), hits AS MATERIALIZED (
        SELECT m.kind, s.*, s.replied OR s.marked OR s.trusted OR s.rescued AS hurt
          FROM matched m
          LEFT JOIN trusted t ON t.mailbox_id = m.mailbox_id AND t.sender = lower(btrim(m.from_addr))
          LEFT JOIN LATERAL public.rule_protection(m.mailbox_id, m.id, m.received_at,
              m.thread_id, m.from_addr, m.is_flagged, m.pinned_at, t.sender IS NOT NULL) s ON p_action IN ('block','quarantine')
    ), reasons AS (
        SELECT kind, count(*) AS matches, count(*) FILTER (WHERE hurt) AS collisions
          FROM hits GROUP BY kind
    )
    SELECT jsonb_build_object(
        'totalScanned', (SELECT count(*) FROM recent),
        'matchCount', count(*),
        'hurtCount', count(*) FILTER (WHERE hurt),
        'hurtBreakdown', jsonb_build_object(
            'replied', count(*) FILTER (WHERE replied),
            'marked', count(*) FILTER (WHERE marked),
            'trusted', count(*) FILTER (WHERE trusted),
            'rescued', count(*) FILTER (WHERE rescued)),
        'reasons', (SELECT COALESCE(jsonb_agg(jsonb_build_object('reasonKind', kind,
            'matchCount', matches, 'hurtCount', collisions)
            ORDER BY array_position(ARRAY['regex','keywords','attachment_type','attachment_size'],kind)), '[]')
            FROM reasons))
      INTO v_summary FROM hits;
    RETURN v_summary;
END;
$$;

REVOKE ALL ON FUNCTION public.admin_dlp_replay(text[],text[],real,text[],bigint,text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.admin_dlp_replay(text[],text[],real,text[],bigint,text) TO setjoin_worker;
