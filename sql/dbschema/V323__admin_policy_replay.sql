-- #769. Read-only previews of admin policy drafts and shared mail protection.
BEGIN;
SET LOCAL search_path = public, pg_catalog;

-- Source: sql/reducers/rule_protection.sql
-- A bounded key keeps malformed imported addresses from exceeding the GIN
-- entry size. The candidate is checked again in full before granting trust.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_contact_addresses(p_emails jsonb)
RETURNS text[] LANGUAGE sql IMMUTABLE STRICT SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT ARRAY(
        SELECT left(lower(btrim(e->>'address')),320)
          FROM jsonb_array_elements(CASE WHEN jsonb_typeof(p_emails) = 'array'
                                       THEN p_emails ELSE '[]'::jsonb END) e
         WHERE NULLIF(btrim(e->>'address'),'') IS NOT NULL
    );
$$;

REVOKE ALL ON FUNCTION public.rule_contact_addresses(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_contact_addresses(jsonb) TO setjoin_app, setjoin_worker;

-- One address-book scan per mailbox, including under FORCE RLS. Only
-- senders in the caller's bounded, already-scoped candidate set are returned.
-- account_scope is installed by the reducer loader after schema migrations.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_trusted_senders(p_mailbox_id bigint, p_from_addrs text[])
RETURNS TABLE(sender text) LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF cardinality(p_from_addrs) > 1000 THEN
        RAISE invalid_parameter_value USING MESSAGE = 'too many rule candidates';
    END IF;
    RETURN QUERY
    WITH wanted AS MATERIALIZED (
        SELECT DISTINCT lower(btrim(addr)) AS address
          FROM unnest(p_from_addrs) addr WHERE NULLIF(btrim(addr),'') IS NOT NULL
    )
    SELECT w.address FROM wanted w
    JOIN public.user_sender_list s ON s.list_type = 'safe' AND lower(btrim(s.sender)) = w.address
    JOIN public.account_scope(p_mailbox_id) owner ON owner.user_id = s.user_id
    UNION
    SELECT w.address FROM public.addressbooks ab
    JOIN public.contacts c ON c.addressbook_id = ab.id
    CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(c.emails) = 'array'
                                               THEN c.emails ELSE '[]'::jsonb END) e
    JOIN wanted w ON w.address = lower(btrim(e->>'address'))
     WHERE ab.mailbox_id = p_mailbox_id
       AND public.rule_contact_addresses(c.emails) && ARRAY(SELECT left(address,320) FROM wanted);
END;
$$;

REVOKE ALL ON FUNCTION public.rule_trusted_senders(bigint,text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_trusted_senders(bigint,text[]) TO setjoin_app, setjoin_worker;

-- One result per candidate. Accept the caller's already-scoped message metadata
-- so delivery, sweeps and replay never have to fetch the body a second time.
-- p_trusted comes exclusively from rule_trusted_senders for the candidate mailbox.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_protection(
    p_mailbox_id bigint, p_message_id bigint, p_received_at timestamptz,
    p_thread_id text, p_from_addr text, p_is_flagged boolean, p_pinned_at timestamptz,
    p_trusted boolean
) RETURNS TABLE (replied boolean, marked boolean, trusted boolean, rescued boolean)
LANGUAGE plpgsql STABLE SECURITY INVOKER ROWS 1
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    RETURN QUERY SELECT EXISTS (
        SELECT 1 FROM public.messages r
         WHERE r.mailbox_id = p_mailbox_id AND r.thread_id = NULLIF(p_thread_id, '')
           AND NOT r.is_deleted AND NOT r.is_draft
           AND (r.is_answered OR (r.in_reply_to IS NOT NULL AND r.sent_at <= now()
                AND (r.reply_parent_id IS NOT NULL OR EXISTS (
                    SELECT 1 FROM public.message_tags mt
                    JOIN public.tags t ON t.id = mt.tag_id AND t.mailbox_id = p_mailbox_id
                     WHERE mt.message_id = r.id AND mt.received_at = r.received_at AND t.name = 'Sent'
                ))))
    ),
    COALESCE(p_is_flagged, false) OR p_pinned_at IS NOT NULL,
    COALESCE(p_trusted, false),
    public.rule_was_rescued(p_mailbox_id, p_message_id, p_received_at, p_from_addr);
END;
$$;

REVOKE ALL ON FUNCTION public.rule_protection(bigint,bigint,timestamptz,text,text,boolean,timestamptz,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_protection(bigint,bigint,timestamptz,text,text,boolean,timestamptz,boolean)
    TO setjoin_app, setjoin_worker;


-- Single-message callers use the same lookup without having to build a batch.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_protection(
    p_mailbox_id bigint, p_message_id bigint, p_received_at timestamptz,
    p_thread_id text, p_from_addr text, p_is_flagged boolean, p_pinned_at timestamptz
) RETURNS TABLE (replied boolean, marked boolean, trusted boolean, rescued boolean)
LANGUAGE sql STABLE SECURITY INVOKER ROWS 1
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT * FROM public.rule_protection(p_mailbox_id, p_message_id, p_received_at,
        p_thread_id, p_from_addr, p_is_flagged, p_pinned_at,
        EXISTS (SELECT 1 FROM public.rule_trusted_senders(p_mailbox_id, ARRAY[p_from_addr])));
$$;

REVOKE ALL ON FUNCTION public.rule_protection(bigint,bigint,timestamptz,text,text,boolean,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_protection(bigint,bigint,timestamptz,text,text,boolean,timestamptz)
    TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/rule_hides_message.sql
-- Compare the exact same folder/role names as apply_action.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_hides_message(p_actions jsonb)
RETURNS boolean LANGUAGE sql IMMUTABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1 FROM jsonb_array_elements(p_actions) a
         WHERE a->>'type' IN ('archive','delete','discard','mute_thread')
            OR (a->>'type' = 'move_to'
                AND (a->'params'->>'folder' <> 'Inbox' OR a->'params'->>'role' <> 'Inbox'))
    );
$$;

REVOKE ALL ON FUNCTION public.rule_hides_message(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_hides_message(jsonb) TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/dlp_candidate_reason.sql
-- dlp_check's first-hit precedence and PostgreSQL POSIX / LIKE semantics,
-- without its persisted policy loop, timeout override or diagnostic text.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.dlp_candidate_reason(
    p_regex_patterns text[], p_keywords text[], p_min_confidence real,
    p_blocked_file_types text[], p_max_attachment_size bigint,
    p_subject text, p_body_text text, p_body_html text, p_attachments jsonb
) RETURNS text LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_content text;
    v_pattern text;
    v_hits integer;
    v_file jsonb;
BEGIN
    IF cardinality(p_regex_patterns) > 0 OR cardinality(p_keywords) > 0 THEN
        v_content := lower(COALESCE(p_subject,'') || ' ' || COALESCE(p_body_text,'')
            || ' ' || COALESCE(p_body_html,''));
        FOREACH v_pattern IN ARRAY p_regex_patterns LOOP
            IF v_content ~* v_pattern THEN
                RETURN 'regex';
            END IF;
        END LOOP;
        IF cardinality(p_keywords) > 0 THEN
            SELECT count(*) INTO v_hits FROM unnest(p_keywords) k
             WHERE v_content LIKE '%' || lower(k) || '%';
            IF v_hits::real / cardinality(p_keywords) >= p_min_confidence THEN
                RETURN 'keywords';
            END IF;
        END IF;
    END IF;
    FOR v_file IN SELECT value FROM jsonb_array_elements(p_attachments) LOOP
        IF EXISTS (SELECT 1 FROM unnest(p_blocked_file_types) ext
                    WHERE lower(v_file->>'filename') LIKE '%.' || lower(ext)) THEN
            RETURN 'attachment_type';
        END IF;
        IF p_max_attachment_size > 0 AND (v_file->>'size_bytes')::bigint > p_max_attachment_size THEN
            RETURN 'attachment_size';
        END IF;
    END LOOP;
    RETURN NULL;
END;
$$;

REVOKE ALL ON FUNCTION public.dlp_candidate_reason(text[],text[],real,text[],bigint,text,text,text,jsonb)
    FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.dlp_candidate_reason(text[],text[],real,text[],bigint,text,text,text,jsonb)
    TO setjoin_worker;

-- Source: sql/reducers/admin_transport_replay.sql
-- Org scope requires the audited AdminRead transaction on the worker credential.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.admin_transport_replay(p_conditions jsonb, p_actions jsonb)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_summary jsonb;
    v_hiding boolean;
BEGIN
    PERFORM public.rule_validate_conditions(p_conditions, false);
    PERFORM public.rule_validate_actions(p_actions, false);

    v_hiding := public.rule_hides_message(p_actions);
    WITH recent AS MATERIALIZED (
        SELECT m.id, m.mailbox_id, m.received_at, m.thread_id, m.from_addr,
               m.is_flagged, m.pinned_at, m.subject, m.body_text, m.list_id, m.to_addrs,
               m.cc_addrs, m.spam_score, m.size_bytes, m.has_attachments
          FROM public.messages m
         WHERE m.received_at BETWEEN now() - interval '90 days' AND now()
           AND NOT m.is_deleted AND NOT m.is_draft
         ORDER BY m.received_at DESC, m.id DESC LIMIT 1000
    ), matched AS MATERIALIZED (
        SELECT m.id, m.mailbox_id, m.received_at, m.thread_id, m.from_addr,
               m.is_flagged, m.pinned_at, m.subject
          FROM recent m WHERE public.rule_conditions_match(m, p_conditions)
    ), trusted AS MATERIALIZED (
        SELECT b.mailbox_id, t.sender
          FROM (SELECT mailbox_id, array_agg(DISTINCT from_addr) AS senders
                  FROM matched WHERE v_hiding
                 GROUP BY mailbox_id) b
         CROSS JOIN LATERAL public.rule_trusted_senders(b.mailbox_id, b.senders) t
    ), hits AS MATERIALIZED (
        SELECT m.id, m.received_at, s.*,
               jsonb_build_object('messageId', m.id,
                   'receivedAt', to_char(m.received_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
                   'fromAddr', left(m.from_addr, 320), 'subject', left(COALESCE(m.subject,''), 998)) AS header,
               s.replied OR s.marked OR s.trusted OR s.rescued AS hurt
          FROM matched m
          LEFT JOIN trusted t ON t.mailbox_id = m.mailbox_id AND t.sender = lower(btrim(m.from_addr))
          LEFT JOIN LATERAL public.rule_protection(m.mailbox_id, m.id, m.received_at,
              m.thread_id, m.from_addr, m.is_flagged, m.pinned_at, t.sender IS NOT NULL) s ON v_hiding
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

-- Source: sql/reducers/admin_dlp_replay.sql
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
           AND NOT m.is_deleted AND NOT m.is_draft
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

-- Cover the per-sender lookups used by both personal and admin rules.
CREATE INDEX IF NOT EXISTS contacts_rule_addresses_idx ON public.contacts
    USING gin (public.rule_contact_addresses(emails));
CREATE INDEX IF NOT EXISTS user_sender_list_safe_idx ON public.user_sender_list
    (user_id, lower(btrim(sender))) WHERE list_type = 'safe';

INSERT INTO public.schema_migrations(version, applied_at) VALUES (323, now())
    ON CONFLICT (version) DO NOTHING;
COMMIT;
