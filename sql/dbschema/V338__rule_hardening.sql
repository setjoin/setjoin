-- V338: rule hardening (sweep error propagation, transport numeric replay,
-- admin/forwarding rule cap + sync state, unambiguous move_to, single-function files).
LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
SET LOCAL search_path = public, pg_catalog, pg_temp;

DO $preflight$
BEGIN
    IF (SELECT max(version) FROM public.schema_migrations) IS DISTINCT FROM 337 THEN
        RAISE EXCEPTION 'V338 requires the V337 schema';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname=current_user AND
                   (rolsuper OR (rolname='setjoin_owner' AND NOT rolbypassrls)))
       OR NOT EXISTS (SELECT FROM pg_roles WHERE rolname='setjoin_worker' AND rolbypassrls
                   AND NOT rolsuper AND pg_has_role(current_user,oid,'SET')
                   AND pg_has_role(current_user,oid,'USAGE')) THEN
        RAISE EXCEPTION 'V338 requires DDL authority and the dedicated worker role';
    END IF;
END;
$preflight$;

DO $worker_schema$
BEGIN
    IF NOT has_schema_privilege('setjoin_worker','public','CREATE') THEN
        GRANT CREATE ON SCHEMA public TO setjoin_worker;
        PERFORM set_config('setjoin.v338_create_grant','yes',true);
    ELSE
        PERFORM set_config('setjoin.v338_create_grant','no',true);
    END IF;
END;
$worker_schema$;

-- Source: sql/reducers/rule_sender_hash.sql
-- Pin normalization for application and replay. Never consider two unknown
-- senders related, or expose an address digest shared across mailboxes.
CREATE OR REPLACE FUNCTION public.rule_sender_hash(p_mailbox_id bigint, p_from_addr text)
RETURNS bytea LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT sha256(convert_to(p_mailbox_id::text || '/' ||
        lower(NULLIF(btrim(p_from_addr, E' \t\r\n\f\013'), '')), 'UTF8'));
$$;

REVOKE ALL ON FUNCTION public.rule_sender_hash(bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_sender_hash(bigint,text) TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/rule_was_rescued.sql
-- A candidate can match by exact message, by sender, or by both. Separate
-- probes let the planner stop at one hit in either mailbox-leading index.
CREATE OR REPLACE FUNCTION public.rule_was_rescued(
    p_mailbox_id bigint, p_message_id bigint, p_received_at timestamptz, p_from_addr text
) RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1 FROM public.rule_applications
         WHERE mailbox_id = p_mailbox_id AND message_id = p_message_id
           AND received_at = p_received_at AND rescued_at IS NOT NULL AND rescued_at <= now()
           AND applied_at > now() - interval '168 hours' AND applied_at <= now()
    ) OR EXISTS (
        SELECT 1 FROM public.rule_applications
         WHERE mailbox_id = p_mailbox_id AND sender_hash = public.rule_sender_hash(p_mailbox_id, p_from_addr)
           AND rescued_at IS NOT NULL AND rescued_at <= now()
           AND applied_at > now() - interval '168 hours' AND applied_at <= now()
    );
$$;

REVOKE ALL ON FUNCTION public.rule_was_rescued(bigint,bigint,timestamptz,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_was_rescued(bigint,bigint,timestamptz,text) TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/rule_message_in_inbox.sql
-- Observe persisted membership. Relabel operations may rewrite unchanged
-- memberships, and scheduled wakes also use added_by = 'user'.
CREATE OR REPLACE FUNCTION public.rule_message_in_inbox(
    p_mailbox_id bigint, p_message_id bigint, p_received_at timestamptz
) RETURNS boolean LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1 FROM public.message_tags mt
        JOIN public.tags t ON t.id = mt.tag_id AND t.mailbox_id = p_mailbox_id
         WHERE mt.message_id = p_message_id AND mt.received_at = p_received_at
           AND t.name = 'Inbox' AND t.exclusive_group = 'location'
    );
$$;

REVOKE ALL ON FUNCTION public.rule_message_in_inbox(bigint,bigint,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_message_in_inbox(bigint,bigint,timestamptz) TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/rule_rescue.sql
-- The app has SELECT only. Only the Inbox branch can run on a request
-- credential, after the caller has applied a user-initiated tag transition.
CREATE OR REPLACE FUNCTION public.rule_rescue(
    p_mailbox_id bigint, p_message_id bigint, p_received_at timestamptz,
    p_kind text, p_actor bigint DEFAULT NULL
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_actor bigint;
    v_rule record;
BEGIN
    IF NULLIF(current_setting('app.current_agent_grant_id', true), '') IS NOT NULL THEN
        RETURN;
    END IF;
    SELECT user_id INTO v_actor FROM public.account_scope(p_mailbox_id);
    IF v_actor IS NULL OR (NOT public.rls_caller_is_privileged() AND (
        v_actor IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint OR
        p_mailbox_id IS DISTINCT FROM NULLIF(current_setting('app.current_mailbox_id', true), '')::bigint
    )) THEN
        RETURN;
    END IF;
    IF p_kind = 'reply' THEN
        IF NOT public.rls_caller_is_privileged() OR p_actor IS DISTINCT FROM v_actor THEN
            RETURN;
        END IF;
    ELSIF p_kind IS DISTINCT FROM 'inbox' OR
        public.rule_message_in_inbox(p_mailbox_id, p_message_id, p_received_at) IS NOT TRUE THEN
        RETURN;
    END IF;

    -- The row lock and recheck of rescued_at win a race exactly once.
    FOR v_rule IN
        WITH rescued AS (
            UPDATE public.rule_applications a
               SET rescued_at = now(), rescue_kind = p_kind,
                   sender_hash = public.rule_sender_hash(p_mailbox_id, m.from_addr)
              FROM public.messages m
             WHERE a.mailbox_id = p_mailbox_id AND a.message_id = p_message_id
               AND a.received_at = p_received_at AND a.rescued_at IS NULL
               AND a.applied_at > now() - interval '168 hours' AND a.applied_at <= now()
               AND m.mailbox_id = p_mailbox_id AND m.id = a.message_id
               AND m.received_at = a.received_at AND NOT m.is_deleted
            RETURNING a.rule_id
        )
        SELECT rule_id, count(*) AS n FROM rescued GROUP BY rule_id ORDER BY rule_id
    LOOP
        UPDATE public.rules SET rescue_count = rescue_count + v_rule.n
         WHERE mailbox_id = p_mailbox_id AND id = v_rule.rule_id AND NOT is_transport_rule;
        IF FOUND THEN
            PERFORM public.rule_personal_changed(p_mailbox_id, v_actor, 'rule.rescue', v_rule.rule_id);
        END IF;
    END LOOP;
END;
$$;

DO $$
DECLARE
    v_granted_create boolean := NOT has_schema_privilege('setjoin_worker', 'public', 'CREATE');
BEGIN
    IF v_granted_create THEN
        GRANT CREATE ON SCHEMA public TO setjoin_worker;
    END IF;
    ALTER FUNCTION public.rule_rescue(bigint,bigint,timestamptz,text,bigint) OWNER TO setjoin_worker;
    IF v_granted_create THEN
        REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
    END IF;
END;
$$;
REVOKE ALL ON FUNCTION public.rule_rescue(bigint,bigint,timestamptz,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_rescue(bigint,bigint,timestamptz,text,bigint) TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/resolve_reply_parent.sql
-- Webmail sends a local Email id as a string. RFC 8621 supplies an array
-- of Message-IDs. A textual header can identify a parent only if it selects a
-- single message in this mailbox. Never choose an arbitrary duplicate.
CREATE OR REPLACE FUNCTION public.resolve_reply_parent(p_mailbox_id bigint, p_reference jsonb)
RETURNS TABLE (id bigint, received_at timestamptz, message_id text, thread_id text)
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_ref text;
    v_id bigint;
BEGIN
    CASE jsonb_typeof(p_reference)
        WHEN 'string' THEN
            v_ref := p_reference #>> '{}';
            IF v_ref ~ '^[1-9][0-9]{0,18}$' THEN
                IF v_ref::numeric > 9223372036854775807 THEN
                    RETURN;
                END IF;
                v_id := v_ref::bigint;
            END IF;
        WHEN 'array' THEN
            IF jsonb_array_length(p_reference) <> 1 OR jsonb_typeof(p_reference->0) <> 'string' THEN
                RETURN;
            END IF;
            v_ref := p_reference->>0;
        ELSE RETURN;
    END CASE;

    IF left(v_ref, 1) = '<' AND right(v_ref, 1) = '>' THEN
        v_ref := substr(v_ref, 2, length(v_ref) - 2);
    END IF;
    IF v_ref = '' OR v_ref ~ '[[:space:]<>]' THEN
        RETURN;
    END IF;
    RETURN QUERY
        SELECT min(m.id), min(m.received_at), min(m.message_id), min(m.thread_id)
          FROM (
            SELECT candidate.id, candidate.received_at, candidate.message_id, candidate.thread_id
              FROM public.messages candidate
             WHERE v_id IS NOT NULL AND candidate.id = v_id
               AND candidate.mailbox_id = p_mailbox_id AND NOT candidate.is_deleted
            UNION ALL
            SELECT candidate.id, candidate.received_at, candidate.message_id, candidate.thread_id
              FROM public.messages candidate
             WHERE v_id IS NULL AND candidate.message_id IN (v_ref, '<' || v_ref || '>')
               AND candidate.mailbox_id = p_mailbox_id AND NOT candidate.is_deleted
             LIMIT 2
          ) m
        HAVING count(*) = 1;
END;
$$;

REVOKE ALL ON FUNCTION public.resolve_reply_parent(bigint,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.resolve_reply_parent(bigint,jsonb) TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/verified_reply_parent.sql
-- Recheck a stored key at handoff. Unlike a new RFC lookup, a duplicate
-- header cannot displace this parent or invalidate a previously exact choice.
CREATE OR REPLACE FUNCTION public.verified_reply_parent(
    p_mailbox_id bigint, p_parent_id bigint, p_parent_received_at timestamptz, p_header text
) RETURNS TABLE (id bigint, received_at timestamptz, thread_id text)
LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT m.id, m.received_at, m.thread_id
      FROM public.messages m
     WHERE m.mailbox_id = p_mailbox_id AND m.id = p_parent_id
       AND m.received_at = p_parent_received_at AND NOT m.is_deleted
       AND (m.message_id = p_header OR m.message_id = '<' || p_header || '>'
            OR '<' || m.message_id || '>' = p_header);
$$;

REVOKE ALL ON FUNCTION public.verified_reply_parent(bigint,bigint,timestamptz,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.verified_reply_parent(bigint,bigint,timestamptz,text) TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/rule_contact_addresses.sql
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

-- Source: sql/reducers/rule_trusted_senders.sql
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

-- Source: sql/reducers/rule_protection.sql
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
           AND NOT r.is_deleted
           AND (r.is_answered OR (r.in_reply_to IS NOT NULL
                AND (r.submission_handed_off OR r.is_draft OR r.scheduled_at IS NOT NULL OR r.sent_at <= now())))
           -- Without a local parent, a header alone can be an inbound reply.
           AND public.rule_replay_eligible(r.mailbox_id, r.id, r.received_at, r.is_draft,
                   r.scheduled_at, r.submission_handed_off, NOT r.is_answered AND r.reply_parent_id IS NULL)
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
-- Compare the exact same folder/role names as rule_apply_action.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_hides_message(p_actions jsonb)
RETURNS boolean LANGUAGE sql IMMUTABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1 FROM jsonb_array_elements(p_actions) a
         WHERE a->>'type' IN ('archive','delete','discard','mute_thread')
            OR (a->>'type' = 'move_to'
                AND COALESCE(NULLIF(a->'params'->>'folder', ''), NULLIF(a->'params'->>'role', ''))
                    IS DISTINCT FROM 'Inbox')
    );
$$;

REVOKE ALL ON FUNCTION public.rule_hides_message(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_hides_message(jsonb) TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/rule_apply_action.sql
-- TRUE means the action was admitted, including an idempotent repeat.
-- Suppression is decided here, beside each action, for every caller.
CREATE OR REPLACE FUNCTION public.rule_apply_action(
  p_message_id  BIGINT,
  p_received_at TIMESTAMPTZ,
  p_mailbox_id  BIGINT,
  p_action      JSONB,
  p_rule_id     BIGINT,
  p_organize_only BOOLEAN
) RETURNS BOOLEAN LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  v_type      TEXT := p_action->>'type';
  v_params    JSONB := p_action->'params';
  v_folder_id      BIGINT;
  v_forward_to     TEXT;
  v_was_primary    BOOLEAN;
  v_location_count BIGINT;
  v_muted_tag_id   BIGINT;
  v_muted_added    BOOLEAN := FALSE;
  v_email_state    BIGINT;
BEGIN
  -- Retro sweep (organize_only) must NOT re-fire send-time actions: forward_to /
  -- redirect / bcc queue or mutate the outbound recipient set, add_header /
  -- append_footer inject into outbound MIME — replaying any of them over
  -- historical mail would mass re-send. Organize actions (move_to / flag /
  -- mark_read / categorize / archive / mute_thread / delete / discard) reshape only
  -- the local mailbox and still run. Single root-cause guard in the shared reducer
  -- (all callers route through here), not a fork.
  IF p_organize_only AND v_type IN ('forward_to','redirect','bcc','append_footer','add_header') THEN
    RETURN FALSE;
  END IF;

  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;

  CASE v_type

    WHEN 'move_to' THEN
      SELECT id INTO v_folder_id FROM tags
      WHERE mailbox_id = p_mailbox_id
        AND name = COALESCE(NULLIF(v_params->>'folder', ''), NULLIF(v_params->>'role', ''))
      LIMIT 1;
      IF v_folder_id IS NULL THEN
        RETURN FALSE;
      END IF;
      PERFORM transition_message_location(
        p_message_id, p_received_at,
        (SELECT name FROM tags WHERE id = v_folder_id AND mailbox_id = p_mailbox_id),
        p_mailbox_id, 'rule');

    WHEN 'archive', 'mute_thread' THEN
      -- Check target tag existence before locking/removing the location tag so a
      -- missing Muted tag fails closed without partial archival.
      IF v_type = 'mute_thread' THEN
        SELECT id INTO v_muted_tag_id FROM tags
        WHERE mailbox_id = p_mailbox_id AND name = 'Muted';
        IF v_muted_tag_id IS NULL THEN
          RETURN FALSE;
        END IF;
      END IF;

      -- The shared KEY SHARE above remains compatible with a second archiver.
      -- Serialize membership changes before locking the exact message.
      PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR NO KEY UPDATE;
      PERFORM 1 FROM messages
       WHERE id = p_message_id AND received_at = p_received_at AND mailbox_id = p_mailbox_id
       FOR NO KEY UPDATE;
      IF NOT FOUND THEN
        RETURN FALSE;
      END IF;

      WITH removed AS (
        DELETE FROM message_tags mt USING tags t, messages m
         WHERE mt.tag_id = t.id AND t.mailbox_id = p_mailbox_id AND t.exclusive_group = 'location'
           AND m.id = p_message_id AND m.received_at = p_received_at AND m.mailbox_id = p_mailbox_id
           AND mt.message_id = m.id AND mt.received_at = m.received_at
        RETURNING mt.tag_id, mt.is_primary
      )
      SELECT count(*), min(tag_id), bool_or(is_primary)
        INTO v_location_count, v_folder_id, v_was_primary FROM removed;
      IF v_location_count > 1 THEN
        RAISE EXCEPTION 'message % carries % location tags (expected <=1)', p_message_id, v_location_count
          USING ERRCODE = 'BZ035',
                HINT = jsonb_build_object('type', 'location_invariant_violation',
                                          'message_id', p_message_id, 'count', v_location_count)::text;
      END IF;

      IF v_type = 'mute_thread' THEN
        -- Skip INSERT when Muted already exists under the mailbox lock so the
        -- BEFORE INSERT UID trigger never creates an orphan UID ledger row.
        IF NOT EXISTS (
          SELECT 1 FROM message_tags mt
           WHERE mt.message_id = p_message_id
             AND mt.received_at = p_received_at
             AND mt.tag_id = v_muted_tag_id
        ) THEN
          INSERT INTO message_tags (message_id, received_at, tag_id, added_by, is_primary)
          VALUES (p_message_id, p_received_at, v_muted_tag_id, 'rule', FALSE)
          ON CONFLICT (message_id, received_at, tag_id) DO NOTHING;
          v_muted_added := FOUND;
        END IF;
        IF v_location_count = 0 AND NOT v_muted_added THEN
          RETURN TRUE;
        END IF;
      ELSIF v_location_count = 0 THEN
        RETURN TRUE;
      END IF;

      -- Match Email/set's choice among surviving labels without reallocating
      -- their IMAP membership UIDs or replacing snooze and provenance fields.
      IF v_was_primary THEN
        UPDATE message_tags mt SET is_primary = TRUE
         WHERE (mt.message_id, mt.received_at, mt.tag_id) = (
           SELECT s.message_id, s.received_at, s.tag_id
             FROM message_tags s
             JOIN tags t ON t.id = s.tag_id AND t.mailbox_id = p_mailbox_id
             JOIN messages m ON m.id = s.message_id AND m.received_at = s.received_at
            WHERE m.id = p_message_id AND m.received_at = p_received_at AND m.mailbox_id = p_mailbox_id
            ORDER BY s.is_primary DESC, s.tag_id LIMIT 1
         ) AND NOT mt.is_primary;
      END IF;
      v_email_state := notify_state_change(
        p_mailbox_id, COALESCE(v_folder_id, v_muted_tag_id), p_message_id, 'updated');
      IF v_folder_id IS NOT NULL AND v_muted_added AND v_email_state IS NOT NULL THEN
        UPDATE tags
           SET imap_modseq = GREATEST(COALESCE(imap_modseq, 0), GREATEST(v_email_state, 0) + 1)
         WHERE id = v_muted_tag_id
           AND mailbox_id = p_mailbox_id;
      END IF;

    WHEN 'flag' THEN
      UPDATE messages SET is_flagged = TRUE
      WHERE id = p_message_id AND received_at = p_received_at
        AND mailbox_id = p_mailbox_id;
      -- Mailbox-wide change (no single tag) → bump email state and push.
      PERFORM notify_state_change(p_mailbox_id, NULL, p_message_id, 'updated');

    WHEN 'mark_read' THEN
      DECLARE
        v_already_read BOOL;
      BEGIN
        SELECT is_read INTO v_already_read FROM messages
        WHERE id = p_message_id AND received_at = p_received_at AND mailbox_id = p_mailbox_id;
        UPDATE messages SET is_read = TRUE
        WHERE id = p_message_id AND received_at = p_received_at
          AND mailbox_id = p_mailbox_id;
        -- Adjust tag unread counts for all tags on this message. The per-tag
        -- jmap_state bump here is the counter side (orthogonal to the
        -- mailbox-level email-state bump done by notify_state_change below).
        IF NOT v_already_read THEN
          UPDATE tags SET
            unread_count = GREATEST(0, unread_count - 1),
            jmap_state = jmap_state + 1
          WHERE mailbox_id = p_mailbox_id AND id IN (
            SELECT tag_id FROM message_tags
            WHERE message_id = p_message_id AND received_at = p_received_at
          );
        END IF;
      END;
      -- Mailbox-wide change (read flag) → bump email state and push.
      PERFORM notify_state_change(p_mailbox_id, NULL, p_message_id, 'updated');

    WHEN 'categorize' THEN
      UPDATE messages SET
        categories = array_append(categories, v_params->>'category')
      WHERE id = p_message_id AND received_at = p_received_at
        AND mailbox_id = p_mailbox_id
        AND NOT (v_params->>'category' = ANY(categories));
      -- Mailbox-wide change → bump email state and push only if row changed.
      IF FOUND THEN
        PERFORM notify_state_change(p_mailbox_id, NULL, p_message_id, 'updated');
      END IF;

    WHEN 'delete' THEN
      -- Move to Trash + notify consolidated into the single location seam (it
      -- resolves the Trash tag id and emits the one notify_state_change).
      PERFORM transition_message_location(p_message_id, p_received_at, 'Trash', p_mailbox_id, 'rule');

    WHEN 'discard' THEN
      IF NOT (SELECT litigation_hold FROM mailboxes WHERE id = p_mailbox_id) THEN
        -- Single owning reducer: remove location tags (mailbox-scoped, R3) +
        -- delete the message + push the mailbox-wide state change exactly once.
        PERFORM delete_draft_message(p_message_id, p_received_at, p_mailbox_id);
      ELSE
        RETURN FALSE;
      END IF;

    WHEN 'forward_to' THEN
      v_forward_to := v_params->>'address';
      IF NOT rule_forwarding_address_valid(v_params->'address') THEN
        RAISE invalid_parameter_value USING MESSAGE = 'invalid forwarding recipient';
      END IF;

      -- Queue a copy for forwarding via the outbound SMTP pipeline.
      -- LINK-PROTECT rail (security correctness): the stored raw_ref body of an
      -- inbound message has had external URLs rewritten to the RECIPIENT's
      -- /link-protect?token=… redirects, which (a) are broken for the forward
      -- target and (b) leak the recipient mailbox_id + message_id encoded in the
      -- HMAC token. forward_unwrap_links=TRUE makes SMTP egress un-rewrite those
      -- tokens back to the original URLs before signing/transmission, so the
      -- forwarded copy never re-emits the recipient's protected redirects.
      INSERT INTO outbound_queue (message_id, from_addr, rcpt_addrs, raw_ref, status, forward_unwrap_links)
      SELECT message_id,
             'noreply-forward@' || COALESCE(
               (SELECT name FROM domains WHERE is_primary = TRUE LIMIT 1),
               (SELECT name FROM domains WHERE is_local = TRUE LIMIT 1),
               'localhost'
             ),
             ARRAY[v_forward_to],
             raw_ref,
             'pending',
             TRUE
      FROM messages
      WHERE id = p_message_id AND received_at = p_received_at AND mailbox_id = p_mailbox_id
        AND raw_ref ~ '[^[:space:]]';
      IF NOT FOUND THEN
        RAISE no_data_found USING MESSAGE = 'forwarding source message or raw data unavailable';
      END IF;

    WHEN 'add_header' THEN
      -- Stored as metadata; Go SMTP layer injects into outbound messages.
      UPDATE messages SET spam_headers =
        coalesce(spam_headers,'{}') || jsonb_build_object(
          'X-Rule-' || p_rule_id::TEXT, v_params->>'value')
      WHERE id = p_message_id AND received_at = p_received_at
        AND mailbox_id = p_mailbox_id;

    WHEN 'bcc' THEN
      -- Silent copy: appended to bcc_addrs — never a visible header (that's the
      -- definition of BCC). Mirrors the existing per-identity auto-BCC in
      -- send.sql (the "Auto-BCC" step); send() re-reads bcc_addrs from this row
      -- right after apply_rules() so a rule-added BCC reaches the real outbound
      -- recipient set (SMTP envelope RCPT TO / local deliver() fan-out), not
      -- just this row. Deduped so a stacked/repeated bcc action targeting the
      -- same address doesn't add it twice.
      UPDATE messages SET bcc_addrs =
        COALESCE(bcc_addrs, '[]'::JSONB) || jsonb_build_array(
          jsonb_build_object('email', lower(v_params->>'address')))
      WHERE id = p_message_id AND received_at = p_received_at
        AND mailbox_id = p_mailbox_id
        AND NOT COALESCE(bcc_addrs, '[]'::JSONB) @> jsonb_build_array(
          jsonb_build_object('email', lower(v_params->>'address')));

    WHEN 'append_footer' THEN
      -- Disclaimer/footer append. Idempotent (skips if the exact text is
      -- already present, so stacked footer actions append once) — same guard
      -- style as the identity-signature append in send.sql. Reaches the Sent
      -- copy, any local recipient's stored copy, and JMAP body rendering
      -- (message_to_jmap_email reads body_text/body_html directly). KNOWN
      -- CEILING (ponytail): this does NOT rewrite the wire raw_ref MIME blob,
      -- so an externally-SMTP-relayed recipient's own mail client (or this
      -- server's IMAP FETCH, which serves raw_ref verbatim) will not see it —
      -- the same pre-existing gap the identity-signature append already has.
      -- Upgrade path if wire-level disclaimer injection becomes a real need:
      -- Go-side raw_ref MIME rewrite in the outbound worker, mirroring the
      -- existing link-protect-unwrap/DKIM-sign step (internal/smtp/outbound.go).
      -- SP1: skipped entirely on the encrypted-at-rest path (crypto_type =
      -- 'smime-encrypted') — body_text/body_html are NULL by design there
      -- (raw_ref carries the ciphertext); appending would inject a cleartext
      -- footer into a column that must stay NULL.
      UPDATE messages SET
        body_text = CASE
          WHEN COALESCE(body_text,'') LIKE '%' || (v_params->>'text') || '%' THEN body_text
          ELSE COALESCE(body_text,'') || E'\n\n' || (v_params->>'text')
        END,
        body_html = CASE
          WHEN body_html IS NULL THEN NULL
          WHEN body_html LIKE '%' || replace(v_params->>'text', E'\n', '<br>') || '%' THEN body_html
          ELSE body_html || '<br><br>' || replace(v_params->>'text', E'\n', '<br>')
        END
      WHERE id = p_message_id AND received_at = p_received_at
        AND mailbox_id = p_mailbox_id
        AND crypto_type IS DISTINCT FROM 'smime-encrypted';
      RETURN FOUND;

    WHEN 'redirect' THEN
      -- Exchange-parity semantics: REDIRECT REPLACES the recipient set (to/cc/
      -- bcc all become just the redirect target) — the original addressee is
      -- never notified (no bounce, no forward-marker; their copy is simply
      -- never queued/delivered). This differs deliberately from forward_to,
      -- which ADDS a copy alongside normal delivery. send() re-reads to/cc/
      -- bcc_addrs from this row right after apply_rules() so the replacement
      -- reaches the real outbound recipient set.
      -- Loop protection: no new primitive is needed. Unlike distribution-group
      -- expansion (deliver()'s p_depth recursion guard, capped at 10), redirect
      -- fires once per send() call and does not re-invoke apply_rules against
      -- the new target — there is nothing here that can recurse within a
      -- single send.
      UPDATE messages SET
        to_addrs = jsonb_build_array(jsonb_build_object('email', lower(v_params->>'address'))),
        cc_addrs = '[]'::JSONB,
        bcc_addrs = '[]'::JSONB
      WHERE id = p_message_id AND received_at = p_received_at
        AND mailbox_id = p_mailbox_id;

    ELSE
      RAISE WARNING 'rule_engine: unknown action type % for rule_id=%', p_action, p_rule_id;
      RETURN FALSE;
  END CASE;
  RETURN TRUE;
END;
$$;
REVOKE ALL ON FUNCTION public.rule_apply_action(bigint,timestamptz,bigint,jsonb,bigint,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_apply_action(bigint,timestamptz,bigint,jsonb,bigint,boolean)
  TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/rule_engine.sql
-- apply_rules is defined in rule_engine_or.sql (OR-grouping version)

-- Evaluate a single condition against a message record.
CREATE OR REPLACE FUNCTION eval_condition(v_msg RECORD, v_cond JSONB) RETURNS BOOL AS $$
DECLARE
  v_field  TEXT := v_cond->>'field';
  v_op     TEXT := v_cond->>'op';
  v_value  TEXT := v_cond->>'value';
  v_actual TEXT;
  v_choices TEXT[];
  v_negative BOOL := v_op IN ('not_equals', 'not_contains');
  v_trim_chars CONSTANT TEXT := E' \t\r\n\f\013';
BEGIN
  IF v_field IN ('list_id', 'to_or_cc') THEN
    v_value := btrim(v_value, v_trim_chars);
    IF v_field = 'list_id' AND v_op IN ('equals', 'not_equals') THEN
      v_value := btrim(normalize_list_id(v_value), v_trim_chars);
    END IF;
    IF jsonb_typeof(v_cond->'value') IS DISTINCT FROM 'string' OR NULLIF(v_value, '') IS NULL THEN
      RETURN FALSE;
    END IF;

    IF v_op = 'in_list' THEN
      SELECT array_agg(CASE WHEN v_field = 'list_id' THEN btrim(normalize_list_id(item), v_trim_chars)
                            ELSE lower(btrim(item, v_trim_chars)) END)
        INTO v_choices
        FROM unnest(string_to_array(v_value, ',')) AS choices(item);
    END IF;

    -- A negative comparison needs a visible candidate and no positive match.
    -- With no candidates bool_or returns NULL, which makes either polarity false.
    RETURN (
      WITH candidates(value) AS (
        SELECT btrim(v_msg.list_id, v_trim_chars) WHERE v_field = 'list_id'
        UNION ALL
        SELECT lower(btrim(address->>'email', v_trim_chars))
          FROM (VALUES (v_msg.to_addrs), (v_msg.cc_addrs)) AS headers(items)
          CROSS JOIN LATERAL jsonb_array_elements(
            CASE WHEN jsonb_typeof(items) = 'array' THEN items ELSE '[]'::jsonb END
          ) AS recipients(address)
         WHERE v_field = 'to_or_cc' AND jsonb_typeof(address->'email') = 'string'
      )
      SELECT coalesce(bool_or(CASE
               WHEN v_op IN ('equals', 'not_equals') THEN value = lower(v_value)
               WHEN v_op IN ('contains', 'not_contains') THEN strpos(value, lower(v_value)) > 0
               WHEN v_op = 'starts_with' THEN starts_with(value, lower(v_value))
               WHEN v_op = 'matches_regex' THEN value ~* v_value
               WHEN v_op = 'in_list' THEN value = ANY(v_choices)
               ELSE FALSE
             END) <> v_negative, FALSE)
        FROM candidates
       WHERE value <> ''
    );
  END IF;

  -- Resolve the field value from the message record
  v_actual := CASE v_field
    WHEN 'from_addr'    THEN lower(v_msg.from_addr)
    WHEN 'subject'      THEN lower(coalesce(v_msg.subject,''))
    WHEN 'body'         THEN lower(coalesce(v_msg.body_text,''))
    WHEN 'spam_score'   THEN v_msg.spam_score::TEXT
    WHEN 'size_bytes'   THEN v_msg.size_bytes::TEXT
    WHEN 'has_attachments' THEN v_msg.has_attachments::TEXT
    WHEN 'sender_domain' THEN lower(split_part(v_msg.from_addr,'@',2))
    ELSE NULL
  END;

  IF v_actual IS NULL THEN RETURN FALSE; END IF;

  RETURN CASE v_op
    WHEN 'contains'     THEN v_actual LIKE '%' || lower(v_value) || '%'
    WHEN 'not_contains' THEN v_actual NOT LIKE '%' || lower(v_value) || '%'
    WHEN 'equals'       THEN v_actual = lower(v_value)
    WHEN 'not_equals'   THEN v_actual != lower(v_value)
    WHEN 'starts_with'  THEN v_actual LIKE lower(v_value) || '%'
    WHEN 'gt'           THEN v_actual::NUMERIC > v_value::NUMERIC
    WHEN 'lt'           THEN v_actual::NUMERIC < v_value::NUMERIC
    WHEN 'gt_bytes'     THEN v_actual::BIGINT > v_value::BIGINT
    WHEN 'lt_bytes'     THEN v_actual::BIGINT < v_value::BIGINT
    WHEN 'is_true'      THEN v_actual = 'true'
    WHEN 'matches_regex' THEN v_actual ~ lower(v_value)
    WHEN 'in_list'      THEN v_actual = ANY(string_to_array(lower(v_value), ','))
    ELSE FALSE
  END;
END;
$$ LANGUAGE plpgsql STABLE;

-- Preserve the void signature, argument names and default used by Quick Steps
-- and standalone callers. Only the evaluator consumes the action outcome.
CREATE OR REPLACE FUNCTION apply_action(
  p_message_id  BIGINT,
  p_received_at TIMESTAMPTZ,
  p_mailbox_id  BIGINT,
  v_action      JSONB,
  p_rule_id     BIGINT,
  p_organize_only BOOLEAN DEFAULT FALSE
) RETURNS VOID AS $$
BEGIN
  PERFORM public.rule_apply_action(p_message_id, p_received_at, p_mailbox_id,
                                   v_action, p_rule_id, p_organize_only);
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/rule_validate_program.sql
-- JSONB renders separators with whitespace. Strip spaces outside JSON strings
-- when measuring the effective stored program against the personal wire cap.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_program_bytes(p_program jsonb)
RETURNS integer LANGUAGE sql IMMUTABLE STRICT SECURITY INVOKER AS $$
    SELECT octet_length(regexp_replace(p_program::text, $pattern$("(?:[^"\\]|\\.)*")| $pattern$, '\1', 'g'))
$$;

-- Syntax validation uses the same operand casts and POSIX regex engine as delivery.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_validate_conditions(
    p_program jsonb, p_personal boolean, p_template boolean DEFAULT false
) RETURNS void LANGUAGE plpgsql STABLE SECURITY INVOKER AS $$
DECLARE
    v_bad boolean;
    v_count integer;
BEGIN
    IF jsonb_typeof(p_program) IS DISTINCT FROM 'array'
       AND jsonb_typeof(p_program) IS DISTINCT FROM 'object' THEN
        RAISE invalid_text_representation USING MESSAGE = 'invalid rule conditions';
    END IF;

    WITH RECURSIVE nodes(node, depth) AS (
        SELECT value, 1
        FROM jsonb_array_elements(CASE WHEN jsonb_typeof(p_program) = 'array'
            THEN p_program ELSE jsonb_build_array(p_program) END)
        UNION ALL
        SELECT child.value, n.depth + 1
        FROM nodes n
        CROSS JOIN LATERAL jsonb_array_elements(CASE
            WHEN jsonb_typeof(n.node->'conditions') = 'array'
            THEN n.node->'conditions' ELSE '[]'::jsonb END) child
        WHERE n.depth <= 8
    )
    SELECT count(*), bool_or(
        (depth > 8 AND NOT (node ? 'field')) OR jsonb_typeof(node) <> 'object'
        OR CASE WHEN node ? 'field' THEN
            node - ARRAY['field','op','value'] <> '{}'::jsonb
            OR (NOT p_personal AND node->>'field' = 'protected')
            OR jsonb_typeof(node->'field') IS DISTINCT FROM 'string'
            OR jsonb_typeof(node->'op') IS DISTINCT FROM 'string'
            OR (node ? 'value' AND jsonb_typeof(node->'value') NOT IN ('string','number','boolean'))
        ELSE
            node - ARRAY['operator','conditions'] <> '{}'::jsonb
            OR (node ? 'operator' AND upper(COALESCE(node->>'operator','')) NOT IN ('AND','OR','NOT'))
        END)
    INTO v_count, v_bad FROM nodes;

    IF p_personal AND public.rule_program_bytes(p_program) > 16384 THEN
        RAISE invalid_text_representation USING MESSAGE = 'conditions is too long';
    END IF;
    IF v_bad OR (p_personal AND v_count > 20) THEN
        RAISE invalid_text_representation USING MESSAGE = 'invalid rule condition shape, depth or entry count';
    END IF;
    -- Template placeholders are checked again after binding. At save time the
    -- declaration supplies an operand of the appropriate type for validation.
    IF p_template THEN
        p_program := public.rule_template_condition_sample(p_program);
    END IF;
    PERFORM public.rule_condition_node(NULL::public.messages,
        CASE WHEN jsonb_typeof(p_program) = 'array'
            THEN jsonb_build_object('conditions', p_program) ELSE p_program END, false);
END;
$$;

-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_template_condition_sample(p_node jsonb)
RETURNS jsonb LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER AS $$
DECLARE
    v_children jsonb;
    v_value text := p_node->>'value';
BEGIN
    IF jsonb_typeof(p_node) = 'array' THEN
        SELECT COALESCE(jsonb_agg(public.rule_template_condition_sample(value) ORDER BY ordinality), '[]')
        INTO v_children FROM jsonb_array_elements(p_node) WITH ORDINALITY;
        RETURN v_children;
    ELSIF jsonb_typeof(p_node->'conditions') = 'array' THEN
        RETURN jsonb_set(p_node, '{conditions}', public.rule_template_condition_sample(p_node->'conditions'));
    ELSIF v_value ~ '^\{\{[^{}]+\}\}$' THEN
        RETURN jsonb_set(p_node, '{value}', '"1"');
    END IF;
    RETURN p_node;
END;
$$;

-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_validate_actions(
    p_actions jsonb, p_personal boolean, p_template boolean DEFAULT false
) RETURNS void LANGUAGE plpgsql STABLE SECURITY INVOKER AS $$
DECLARE
    v_action jsonb;
    v_kind text;
    v_params jsonb;
    v_keys text[];
BEGIN
    IF jsonb_typeof(p_actions) IS DISTINCT FROM 'array' THEN
        RAISE invalid_text_representation USING MESSAGE = 'rule actions must be an array';
    END IF;
    IF p_personal AND public.rule_program_bytes(p_actions) > 16384 THEN
        RAISE invalid_text_representation USING MESSAGE = 'actions is too long';
    END IF;
    IF p_personal AND jsonb_array_length(p_actions) > 20 THEN
        RAISE invalid_text_representation USING MESSAGE = 'actions has too many entries';
    END IF;

    FOR v_action IN SELECT value FROM jsonb_array_elements(p_actions) LOOP
        v_kind := v_action->>'type';
        v_params := COALESCE(v_action->'params', '{}'::jsonb);
        IF jsonb_typeof(v_action) IS DISTINCT FROM 'object'
           OR jsonb_typeof(v_params) IS DISTINCT FROM 'object'
           OR v_action - ARRAY['type','params'] <> '{}'::jsonb THEN
            RAISE invalid_text_representation USING MESSAGE = 'invalid rule action';
        END IF;
        IF p_personal AND v_kind IN ('forward_to','redirect','bcc','append_footer','add_header') THEN
            RAISE invalid_text_representation USING MESSAGE =
                format('action type "%s" is not allowed on personal rules (organize-only)', v_kind);
        END IF;

        CASE v_kind
            WHEN 'move_to' THEN
                v_keys := ARRAY['folder','role'];
                IF (v_params ? 'folder') = (v_params ? 'role') THEN
                    RAISE invalid_text_representation USING MESSAGE = 'move_to requires exactly one of folder or role';
                END IF;
                IF lower(btrim(COALESCE(v_params->>'folder', v_params->>'role', ''))) = 'archive' THEN
                    RAISE invalid_text_representation USING MESSAGE = 'use the archive action instead of move_to Archive';
                END IF;
            WHEN 'forward_to', 'redirect', 'bcc' THEN
                v_keys := ARRAY['address'];
                IF NOT COALESCE(public.rule_forwarding_address_valid(v_params->'address'), false)
                   AND NOT (p_template AND COALESCE(v_params->>'address', '') ~ '^\{\{[^{}]+\}\}$') THEN
                    RAISE invalid_text_representation USING MESSAGE = 'invalid rule address';
                END IF;
            WHEN 'categorize' THEN v_keys := ARRAY['category'];
            WHEN 'add_header' THEN v_keys := ARRAY['value'];
            WHEN 'append_footer' THEN v_keys := ARRAY['text'];
            WHEN 'archive','mute_thread','flag','mark_read','delete','discard' THEN
                v_keys := ARRAY[]::text[];
            ELSE RAISE invalid_text_representation USING MESSAGE = 'unknown rule action type';
        END CASE;

        IF (v_kind <> 'move_to' AND NOT (v_params ?& v_keys))
           OR v_params - v_keys <> '{}'::jsonb
           OR EXISTS (SELECT 1 FROM jsonb_each(v_params) p
                      WHERE jsonb_typeof(p.value) <> 'string' OR btrim(p.value #>> '{}') = '') THEN
            RAISE invalid_text_representation USING MESSAGE = 'invalid rule action parameters';
        END IF;
    END LOOP;
END;
$$;

-- Source: sql/reducers/rule_engine_or.sql
-- Validate the stored syntax of every child. Once a group result is decided,
-- its remaining children need no message lookup, conversion or comparison.
-- The optional precomputed protection is derived by a mailbox-scoped batch.
-- Individual callers derive it lazily, only for a visited protected leaf.
CREATE OR REPLACE FUNCTION public.rule_condition_node(
  p_message RECORD, p_node JSONB, p_compare BOOLEAN, p_protected BOOLEAN
) RETURNS BOOLEAN SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  v_field TEXT := p_node->>'field';
  v_op TEXT := p_node->>'op';
  v_value TEXT := p_node->>'value';
  v_header BOOLEAN := v_field IN ('list_id', 'to_or_cc');
  v_trim CONSTANT TEXT := E' \t\r\n\f\013';
  v_operator TEXT;
  v_item JSONB;
  v_result BOOLEAN;
  v_compare_child BOOLEAN;
  v_child BOOLEAN;
BEGIN
  IF jsonb_typeof(p_node) IS DISTINCT FROM 'object' THEN
    RAISE invalid_text_representation USING MESSAGE = 'rule group child must be a condition or group';
  END IF;
  IF v_field = 'protected' THEN
    IF p_node <> '{"field":"protected","op":"is_true"}'::jsonb THEN
      RAISE invalid_text_representation USING MESSAGE = 'invalid protected condition';
    END IF;
    IF NOT p_compare THEN
      RETURN FALSE;
    END IF;
    IF p_protected IS NOT NULL THEN
      RETURN p_protected;
    END IF;
    RETURN (SELECT replied OR marked OR trusted OR rescued
              FROM public.rule_protection(p_message.mailbox_id, p_message.id, p_message.received_at,
                   p_message.thread_id, p_message.from_addr, p_message.is_flagged, p_message.pinned_at));
  END IF;
  IF p_node ? 'field' THEN
    IF p_node ? 'conditions' OR p_node ? 'operator'
       OR v_field IS NULL OR v_field NOT IN ('list_id','to_or_cc','from_addr','subject','body',
                                            'spam_score','size_bytes','has_attachments','sender_domain')
       OR v_op IS NULL OR v_op NOT IN ('equals','not_equals','contains','not_contains','starts_with',
                                      'matches_regex','in_list','gt','lt','gt_bytes','lt_bytes','is_true')
       OR (v_op <> 'is_true' AND (v_value IS NULL OR jsonb_typeof(p_node->'value') NOT IN ('string','number','boolean'))) THEN
      RAISE invalid_text_representation USING MESSAGE = 'invalid rule condition field, operator or operand';
    END IF;
    IF v_header THEN
      v_value := btrim(v_value, v_trim);
      IF v_field = 'list_id' AND v_op IN ('equals','not_equals') THEN
        v_value := btrim(normalize_list_id(v_value), v_trim);
      END IF;
      IF jsonb_typeof(p_node->'value') IS DISTINCT FROM 'string' OR NULLIF(v_value,'') IS NULL
         OR v_op NOT IN ('equals','not_equals','contains','not_contains','starts_with','matches_regex','in_list') THEN
        RAISE invalid_text_representation USING MESSAGE = 'invalid rule header comparison';
      END IF;
    END IF;
    -- These casts/compilations concern only the stored operand. The selected
    -- comparison below may separately need to convert this message's value.
    IF v_op IN ('gt','lt') THEN
      PERFORM v_value::NUMERIC;
    ELSIF v_op IN ('gt_bytes','lt_bytes') THEN
      PERFORM v_value::BIGINT;
    ELSIF v_op = 'matches_regex' THEN
      IF v_header THEN
        PERFORM '' ~* v_value;
      ELSE
        PERFORM '' ~ lower(v_value);
      END IF;
    END IF;
    IF p_compare THEN
      RETURN eval_condition(p_message, p_node);
    END IF;
    RETURN FALSE;
  END IF;

  v_operator := CASE WHEN p_node ? 'operator' THEN upper(p_node->>'operator') ELSE 'AND' END;
  IF v_operator IS NULL OR v_operator NOT IN ('AND','OR','NOT')
     OR jsonb_typeof(p_node->'conditions') IS DISTINCT FROM 'array' OR p_node ? 'op' THEN
    RAISE invalid_text_representation USING MESSAGE = 'invalid rule condition group';
  END IF;
  v_result := v_operator <> 'OR';
  FOR v_item IN SELECT * FROM jsonb_array_elements(p_node->'conditions') LOOP
    v_compare_child := p_compare AND CASE WHEN v_operator = 'OR' THEN NOT v_result ELSE v_result END;
    v_child := public.rule_condition_node(p_message, v_item, v_compare_child, p_protected);
    IF v_compare_child THEN
      v_result := CASE WHEN v_operator = 'NOT' THEN NOT v_child ELSE v_child END;
    END IF;
  END LOOP;
  RETURN v_result;
END;
$$ LANGUAGE plpgsql STABLE;

CREATE OR REPLACE FUNCTION rule_condition_node(
  p_message RECORD, p_node JSONB, p_compare BOOLEAN
) RETURNS BOOLEAN AS $$
BEGIN
  RETURN public.rule_condition_node(p_message, p_node, p_compare, NULL);
END;
$$ LANGUAGE plpgsql STABLE;

-- Adapt the persisted flat-array and grouped forms at the common execution and
-- preview boundary. Only the top level can be a flat implicit conjunction.
CREATE OR REPLACE FUNCTION public.rule_conditions_match(
  p_message RECORD, p_program JSONB, p_protected BOOLEAN
) RETURNS BOOL AS $$
BEGIN
  CASE jsonb_typeof(p_program)
    WHEN 'array' THEN RETURN public.rule_condition_node(p_message, jsonb_build_object('conditions', p_program), TRUE, p_protected);
    WHEN 'object' THEN RETURN public.rule_condition_node(p_message, p_program, TRUE, p_protected);
    ELSE RETURN FALSE;
  END CASE;
END;
$$ LANGUAGE plpgsql STABLE;

CREATE OR REPLACE FUNCTION rule_conditions_match(p_message RECORD, p_program JSONB) RETURNS BOOL AS $$
BEGIN
  RETURN public.rule_conditions_match(p_message, p_program, NULL);
END;
$$ LANGUAGE plpgsql STABLE;

REVOKE ALL ON FUNCTION public.rule_conditions_match(record,jsonb,boolean),
  public.rule_condition_node(record,jsonb,boolean,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_conditions_match(record,jsonb,boolean),
  public.rule_condition_node(record,jsonb,boolean,boolean) TO setjoin_app, setjoin_worker;

-- Earlier caller bodies evaluate one top-level leaf/group at a time.
CREATE OR REPLACE FUNCTION eval_conditions(v_msg RECORD, v_conds JSONB) RETURNS BOOL AS $$
BEGIN
  RETURN rule_conditions_match(v_msg, v_conds);
END;
$$ LANGUAGE plpgsql STABLE;

-- Historical sweeps skip the whole forwarding rule, including companion actions
-- and stop_processing. rule_apply_action suppresses other send-time actions during sweeps.
-- p_rule_id (single-rule apply): when non-NULL, only that one rule is evaluated;
--   NULL (default) = all enabled rules, the original behaviour.
CREATE OR REPLACE FUNCTION apply_rules(
  p_message_id  BIGINT,
  p_received_at TIMESTAMPTZ,
  p_mailbox_id  BIGINT,
  p_side        TEXT,
  p_organize_only BOOLEAN DEFAULT FALSE,
  p_rule_id     BIGINT DEFAULT NULL
) RETURNS VOID LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
  PERFORM public.apply_rules(p_message_id, p_received_at, p_mailbox_id,
                             p_side, p_organize_only, p_rule_id, NULL);
END;
$$;

-- A durable sweep passes its UUID across all chunks and retries. NULL is the
-- initial delivery. Standalone organize-only evaluations have no sweep handle.
CREATE OR REPLACE FUNCTION public.apply_rules(
  p_message_id  BIGINT,
  p_received_at TIMESTAMPTZ,
  p_mailbox_id  BIGINT,
  p_side        TEXT,
  p_organize_only BOOLEAN,
  p_rule_id     BIGINT,
  p_sweep_id    UUID
) RETURNS VOID LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
  PERFORM public.apply_rules(p_message_id, p_received_at, p_mailbox_id,
                             p_side, p_organize_only, p_rule_id, p_sweep_id, NULL);
END;
$$;

-- Only a worker may supply the sender membership from its bounded chunk.
-- Other protection signals are checked against the current message after
-- earlier actions run, so a higher-priority flag immediately takes effect.
CREATE OR REPLACE FUNCTION public.apply_rules(
  p_message_id  BIGINT,
  p_received_at TIMESTAMPTZ,
  p_mailbox_id  BIGINT,
  p_side        TEXT,
  p_organize_only BOOLEAN,
  p_rule_id     BIGINT,
  p_sweep_id    UUID,
  p_trusted     BOOLEAN
) RETURNS VOID SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  v_msg        RECORD;
  v_orig_msgid TEXT;
  v_orig_from  TEXT;
  v_discarded  BOOL := FALSE;
  v_rule       RECORD;
  v_action     JSONB;
  v_claim_id   BIGINT;
  v_acted      BOOLEAN;
  v_protected  BOOLEAN;
BEGIN
  IF p_trusted IS NOT NULL AND NOT public.rls_caller_is_privileged() THEN
    RAISE insufficient_privilege USING MESSAGE = 'worker required for rule sweep membership';
  END IF;

  -- Bound delivery-path latency here. Retro sweeps use their worker
  -- transaction's timeout for the entire chunk or legacy scheduled action.
  IF NOT p_organize_only THEN
    PERFORM set_config('statement_timeout', '1000ms', true);
  END IF;

  IF p_side NOT IN ('server', 'outbound') THEN
    RAISE EXCEPTION 'invalid rule evaluation side: %', p_side USING ERRCODE = 'BZ010';
  END IF;

  -- Guard: prevent runaway rule count from degrading delivery performance
  IF (SELECT COUNT(*) FROM rules r
      WHERE r.enabled = TRUE
        AND r.run_on IN ('server', 'both')
        AND (
          (r.is_transport_rule = TRUE)
          OR (p_side = 'server' AND r.is_transport_rule = FALSE AND r.mailbox_id = p_mailbox_id)
        )) > 200 THEN
    RAISE WARNING 'too_many_rules: mailbox % has >200 active rules, delivery performance may degrade', p_mailbox_id;
  END IF;

  SELECT * INTO v_msg FROM messages
  WHERE id = p_message_id AND received_at = p_received_at
    AND mailbox_id = p_mailbox_id;
  IF NOT FOUND THEN
    RETURN;
  END IF;
  -- Check current eligibility here for WorkQueue and legacy sweeps alike.
  -- Their cursors count inspected rows, so even a full chunk of drafts still
  -- advances within the same bounded budget without actions or attribution.
  IF p_organize_only AND (v_msg.is_deleted OR v_msg.received_at > now()
      OR NOT public.rule_replay_eligible(p_mailbox_id, v_msg.id, v_msg.received_at,
          v_msg.is_draft, v_msg.scheduled_at, v_msg.submission_handed_off)) THEN
    RETURN;
  END IF;
  v_orig_msgid := v_msg.message_id;
  v_orig_from  := v_msg.from_addr;

  FOR v_rule IN
    SELECT r.* FROM rules r
    WHERE r.enabled = TRUE
      AND r.run_on IN ('server', 'both')
      AND (p_rule_id IS NULL OR r.id = p_rule_id)
      AND (NOT p_organize_only OR NOT (r.actions @> '[{"type":"forward_to"}]'::JSONB))
      AND (
        (r.is_transport_rule = TRUE)
        OR
        (p_side = 'server'
         AND r.is_transport_rule = FALSE
         AND r.mailbox_id = p_mailbox_id)
      )
    ORDER BY r.is_transport_rule DESC, r.priority ASC, r.id ASC
  LOOP
    BEGIN
      v_protected := NULL;
      IF p_trusted IS NOT NULL AND v_rule.conditions @? '$.** ? (@.field == "protected")' THEN
        SELECT replied OR marked OR trusted OR rescued INTO v_protected
          FROM public.rule_protection(p_mailbox_id, v_msg.id, v_msg.received_at, v_msg.thread_id,
              v_msg.from_addr, v_msg.is_flagged, v_msg.pinned_at, p_trusted);
      END IF;
      IF public.rule_conditions_match(v_msg, v_rule.conditions, v_protected) IS NOT TRUE THEN
        CONTINUE;
      END IF;
    EXCEPTION
      WHEN invalid_text_representation OR invalid_regular_expression OR numeric_value_out_of_range THEN
        PERFORM trace(COALESCE(v_msg.message_id, v_orig_msgid), 'rule_applied', COALESCE(v_msg.from_addr, v_orig_from), '',
          NULL, jsonb_build_object('rule_id', v_rule.id, 'status', 'skipped_invalid_condition'));
        v_discarded := FALSE;
        SELECT * INTO v_msg FROM messages
        WHERE id = p_message_id AND received_at = p_received_at AND mailbox_id = p_mailbox_id;
        CONTINUE;
      WHEN OTHERS THEN
        IF p_sweep_id IS NOT NULL THEN
          RAISE;
        END IF;
        PERFORM trace(COALESCE(v_msg.message_id, v_orig_msgid), 'rule_applied', COALESCE(v_msg.from_addr, v_orig_from), '',
          NULL, jsonb_build_object('rule_id', v_rule.id, 'status', 'skipped_error', 'error', 'rule evaluation failed'));
        v_discarded := FALSE;
        SELECT * INTO v_msg FROM messages
        WHERE id = p_message_id AND received_at = p_received_at AND mailbox_id = p_mailbox_id;
        CONTINUE;
    END;

    BEGIN
      -- Reserve before the first action so even a racing retry cannot forward
      -- twice. Only a program with an admitted action keeps the reservation.
      v_claim_id := NULL;
      v_acted := FALSE;
      IF p_side = 'server' AND NOT v_rule.is_transport_rule AND public.rls_caller_is_privileged()
         AND jsonb_array_length(v_rule.actions) > 0
         AND (NOT p_organize_only OR p_sweep_id IS NOT NULL) THEN
        INSERT INTO public.rule_applications (mailbox_id, message_id, received_at, rule_id, sweep_id)
        VALUES (p_mailbox_id, p_message_id, p_received_at, v_rule.id, p_sweep_id)
        ON CONFLICT DO NOTHING RETURNING id INTO v_claim_id;
        IF NOT FOUND THEN
          EXIT WHEN v_rule.stop_processing;
          CONTINUE;
        END IF;
      END IF;

      -- Forward each copy before a local action can remove its source. Preserve
      -- the saved order within each group. The enclosing subtransaction commits
      -- or rolls back the queue entries together with all companion actions.
      FOR v_action IN
        SELECT action FROM jsonb_array_elements(v_rule.actions) WITH ORDINALITY AS a(action, position)
        ORDER BY (action->>'type' IS DISTINCT FROM 'forward_to'), position
      LOOP
        IF public.rule_apply_action(p_message_id, p_received_at, p_mailbox_id,
                                    v_action, v_rule.id, p_organize_only) THEN
          v_acted := TRUE;
        END IF;
        SELECT * INTO v_msg FROM messages
        WHERE id = p_message_id AND received_at = p_received_at
          AND mailbox_id = p_mailbox_id;
        IF NOT FOUND THEN
          v_discarded := TRUE;
          EXIT;
        END IF;
      END LOOP;

      IF v_claim_id IS NOT NULL THEN
        IF v_acted THEN
          UPDATE public.rules SET match_count = match_count + 1,
                                  last_matched_at = greatest(last_matched_at, now())
           WHERE mailbox_id = p_mailbox_id AND id = v_rule.id AND NOT is_transport_rule;
          IF NOT FOUND THEN
            RAISE no_data_found USING MESSAGE = 'acting rule no longer belongs to this mailbox';
          END IF;
          PERFORM public.rule_personal_changed(p_mailbox_id, NULL, 'rule.match', v_rule.id);
        ELSE
          DELETE FROM public.rule_applications WHERE id = v_claim_id AND mailbox_id = p_mailbox_id;
        END IF;
      END IF;

      PERFORM trace(COALESCE(v_msg.message_id, v_orig_msgid), 'rule_applied', COALESCE(v_msg.from_addr, v_orig_from), '',
        NULL, jsonb_build_object('rule_id', v_rule.id, 'rule_name', v_rule.name));

      IF v_discarded OR v_rule.stop_processing THEN
        EXIT;
      END IF;
      CONTINUE;

    EXCEPTION
      WHEN invalid_text_representation OR invalid_regular_expression OR numeric_value_out_of_range THEN
        IF p_sweep_id IS NOT NULL THEN
          RAISE;
        END IF;
        PERFORM trace(COALESCE(v_msg.message_id, v_orig_msgid), 'rule_applied', COALESCE(v_msg.from_addr, v_orig_from), '',
          NULL, jsonb_build_object('rule_id', v_rule.id, 'status', 'skipped_invalid_condition'));
      WHEN OTHERS THEN
        IF p_sweep_id IS NOT NULL THEN
          RAISE;
        END IF;
        PERFORM trace(COALESCE(v_msg.message_id, v_orig_msgid), 'rule_applied', COALESCE(v_msg.from_addr, v_orig_from), '',
          NULL, jsonb_build_object('rule_id', v_rule.id, 'status', 'skipped_error', 'error', 'rule evaluation failed'));
    END;

    -- PL/pgSQL rolls back table writes on a rule error, but retains variable values.
    -- Evaluate subsequent rules against the stored copy after rollback.
    v_discarded := FALSE;
    SELECT * INTO v_msg FROM messages
    WHERE id = p_message_id AND received_at = p_received_at AND mailbox_id = p_mailbox_id;
  END LOOP;
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION public.apply_rules(bigint,timestamptz,bigint,text,boolean,bigint,uuid,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.apply_rules(bigint,timestamptz,bigint,text,boolean,bigint,uuid,boolean)
  TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/rule_replay_match.sql
-- The caller validates the entire program first. As in delivery, an individual
-- message whose text cannot be converted to a number is a nonmatch. Do not
-- catch invalid patterns, timeouts or failures in the protection lookups.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_replay_match(
    p_message record, p_conditions jsonb, p_protected boolean
) RETURNS boolean LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    RETURN public.rule_conditions_match(p_message, p_conditions, p_protected);
EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range THEN
    RETURN false;
END;
$$;

REVOKE ALL ON FUNCTION public.rule_replay_match(record,jsonb,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_replay_match(record,jsonb,boolean) TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/admin_transport_replay.sql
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

-- Source: sql/reducers/rule_config_create.sql
-- rule_config_create.sql — mail-rule configuration create (WP3: the write
-- moved out of internal/user/rules.go's raw INSERT into the one-reducer-per-file
-- home so configuration changes carry an admin_audit_log row; rule EXECUTION
-- stays in rule_engine.sql and remains EXEMPT — per-message traffic is never
-- audited).
--
-- Containment mirrors the handler's shape: transport rules have no mailbox
-- (p_mailbox_id IS NULL); a non-transport rule must name an existing mailbox.
-- The /admin/rules route gates the admin identity; the audit row records the
-- authenticated actor.

CREATE OR REPLACE FUNCTION rule_config_create(
    p_actor         BIGINT,
    p_mailbox_id    BIGINT,
    p_name          TEXT,
    p_enabled       BOOLEAN,
    p_priority      INT,
    p_run_on        TEXT,
    p_is_transport  BOOLEAN,
    p_conditions    JSONB,
    p_actions       JSONB,
    p_stop          BOOLEAN
) RETURNS BIGINT AS $$
DECLARE
    v_id BIGINT;
BEGIN
    IF NULLIF(btrim(COALESCE(p_name, '')), '') IS NULL THEN
        RAISE EXCEPTION 'rule name required'
            USING ERRCODE='BZ162', HINT='{"type":"invalidArguments","detail":"name required"}';
    END IF;
    IF COALESCE(p_is_transport, FALSE) THEN
        PERFORM public.rule_template_require_pipeline(p_actor);
    ELSIF p_mailbox_id IS NULL THEN
        RAISE EXCEPTION 'mailbox_id required for non-transport rules'
            USING ERRCODE='BZ162', HINT='{"type":"invalidArguments"}';
    END IF;
    IF NOT COALESCE(p_is_transport, FALSE) THEN
        PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id FOR UPDATE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'mailbox not found'
                USING ERRCODE='BZ162', HINT='{"type":"invalidArguments","detail":"mailbox not found"}';
        END IF;
        IF (SELECT count(*) FROM public.rules WHERE mailbox_id = p_mailbox_id AND NOT is_transport_rule)
           >= 100 THEN
            RAISE check_violation USING MESSAGE = 'rule limit reached for this mailbox', HINT = 'personal_rule_cap';
        END IF;
    END IF;

    PERFORM public.rule_validate_conditions(p_conditions, false);
    PERFORM public.rule_validate_actions(p_actions, false);

    INSERT INTO rules (mailbox_id, name, enabled, priority, run_on, is_transport_rule,
                       conditions, actions, stop_processing)
    VALUES (p_mailbox_id, p_name, COALESCE(p_enabled, TRUE), COALESCE(p_priority, 0),
            COALESCE(NULLIF(p_run_on, ''), 'server'), COALESCE(p_is_transport, FALSE),
            p_conditions, p_actions, COALESCE(p_stop, FALSE))
    RETURNING id INTO v_id;

    -- WP3 audit coverage: rule configuration is governance authority (core).
    -- Minimal metadata only — never the full conditions/actions payloads.
    PERFORM audit_write(
        p_actor, 'rule_config_create', 'rule', v_id,
        NULL,
        jsonb_build_object('name', p_name,
                           'mailbox_id', p_mailbox_id,
                           'is_transport_rule', COALESCE(p_is_transport, FALSE),
                           'enabled', COALESCE(p_enabled, TRUE),
                           'priority', COALESCE(p_priority, 0)),
        NULL, NULL, 'core');

    IF NOT COALESCE(p_is_transport, FALSE) THEN
        PERFORM public.rule_personal_changed(p_mailbox_id, p_actor, 'rule.create', v_id);
    END IF;

    RETURN v_id;
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/rule_config_update.sql
-- rule_config_update.sql — mail-rule configuration update (WP3: the write
-- moved out of internal/user/rules.go's raw UPDATE; the actor-containment
-- predicate stays IN the mutation (R3, no check-then-mutate). Execution stays
-- in rule_engine.sql, EXEMPT.
--
-- Returns TRUE when the row was found and updated, FALSE when the actor has no
-- such rule (the handler maps FALSE to 404, preserving the API outcome).

CREATE OR REPLACE FUNCTION rule_config_update(
    p_actor         BIGINT,
    p_rule_id       BIGINT,
    p_mailbox_id    BIGINT,
    p_name          TEXT,
    p_enabled       BOOLEAN,
    p_priority      INT,
    p_run_on        TEXT,
    p_is_transport  BOOLEAN,
    p_conditions    JSONB,
    p_actions       JSONB,
    p_stop          BOOLEAN
) RETURNS BOOLEAN AS $$
DECLARE
    v_before jsonb;
    v_after jsonb;
    v_old_mailbox bigint;
    v_mailbox bigint;
    v_transport boolean;
    v_was_personal boolean;
    v_conditions jsonb;
    v_cand_mailbox bigint;
    v_cand_transport boolean;
    v_cand_target bigint;
    v_has_pipeline boolean;
    v_locked_mailboxes bigint[];
    v_mb_id bigint;
    v_attempts int := 0;
BEGIN
    -- Zero is the protocol adapter's sentinel for an explicitly cleared
    -- mailbox. SQL NULL remains "omitted" for forwarding and other callers.
    -- Lock affected mailboxes in deterministic order BEFORE locking public.rules
    -- so personal mutations and admin transfers/sync never invert lock order.
    -- Wrap each lock attempt in a subtransaction so a scope-change retry releases
    -- all FOR UPDATE locks cleanly before re-acquiring in ascending mailbox order.
    LOOP
        v_attempts := v_attempts + 1;
        IF v_attempts > 8 THEN
            RAISE EXCEPTION 'concurrent rule scope change' USING ERRCODE = '40001';
        END IF;

        BEGIN
            SELECT r.mailbox_id, r.is_transport_rule
              INTO v_cand_mailbox, v_cand_transport
              FROM public.rules r
              LEFT JOIN public.mailboxes m
                ON m.id = r.mailbox_id AND m.user_id = p_actor
             WHERE r.id = p_rule_id
               AND (
                 m.id IS NOT NULL
                 OR (r.is_transport_rule AND r.mailbox_id IS NULL AND public.rule_has_global_pipeline(p_actor))
               );
            IF NOT FOUND THEN
                RETURN false;
            END IF;

            v_cand_target := NULLIF(COALESCE(p_mailbox_id, v_cand_mailbox), 0);
            v_has_pipeline := public.rule_has_global_pipeline(p_actor);
            v_locked_mailboxes := ARRAY[]::bigint[];
            FOR v_mb_id IN
                SELECT m.id
                  FROM public.mailboxes m
                 WHERE m.id = ANY(ARRAY[v_cand_mailbox, v_cand_target])
                   AND (
                     (m.id = v_cand_mailbox AND m.user_id = p_actor)
                     OR (m.id = v_cand_target AND (m.user_id = p_actor OR v_has_pipeline))
                   )
                 ORDER BY m.id
                 FOR UPDATE
            LOOP
                v_locked_mailboxes := array_append(v_locked_mailboxes, v_mb_id);
            END LOOP;

            IF v_cand_mailbox IS NOT NULL AND NOT (v_cand_mailbox = ANY(v_locked_mailboxes)) THEN
                RAISE EXCEPTION '__rule_scope_missing__' USING ERRCODE = 'P0001';
            END IF;
            IF v_cand_target IS NOT NULL
               AND NOT COALESCE(p_is_transport, v_cand_transport)
               AND NOT (v_cand_target = ANY(v_locked_mailboxes)) THEN
                IF EXISTS (SELECT 1 FROM public.mailboxes WHERE id = v_cand_target) THEN
                    RAISE insufficient_privilege USING MESSAGE = 'not authorized for target mailbox';
                END IF;
                RAISE EXCEPTION 'mailbox not found'
                    USING ERRCODE = 'BZ162', HINT = '{"type":"invalidArguments","detail":"mailbox not found"}';
            END IF;

            WITH locked AS MATERIALIZED (
                SELECT name, mailbox_id, is_transport_rule, enabled, priority, conditions
                FROM public.rules
                WHERE id = p_rule_id
                  AND mailbox_id IS NOT DISTINCT FROM v_cand_mailbox
                  AND is_transport_rule IS NOT DISTINCT FROM v_cand_transport
                  AND (
                    mailbox_id IN (SELECT id FROM public.mailboxes WHERE user_id = p_actor)
                    OR (is_transport_rule AND mailbox_id IS NULL AND v_has_pipeline)
                  )
                FOR UPDATE
            )
            SELECT jsonb_build_object('name', name, 'mailbox_id', mailbox_id,
                       'is_transport_rule', is_transport_rule, 'enabled', enabled, 'priority', priority),
                   mailbox_id,
                   NULLIF(COALESCE(p_mailbox_id, mailbox_id), 0),
                   COALESCE(p_is_transport, is_transport_rule), NOT is_transport_rule,
                   COALESCE(p_conditions, conditions)
            INTO v_before, v_old_mailbox, v_mailbox, v_transport, v_was_personal, v_conditions FROM locked;
            IF FOUND THEN
                EXIT;
            END IF;

            PERFORM 1
              FROM public.rules r
              LEFT JOIN public.mailboxes m
                ON m.id = r.mailbox_id AND m.user_id = p_actor
             WHERE r.id = p_rule_id
               AND (
                 m.id IS NOT NULL
                 OR (r.is_transport_rule AND r.mailbox_id IS NULL AND v_has_pipeline)
               );
            IF NOT FOUND THEN
                RAISE EXCEPTION '__rule_scope_missing__' USING ERRCODE = 'P0001';
            END IF;
            RAISE EXCEPTION '__rule_scope_retry__' USING ERRCODE = 'P0001';
        EXCEPTION WHEN SQLSTATE 'P0001' THEN
            IF SQLERRM = '__rule_scope_missing__' THEN
                RETURN false;
            ELSIF SQLERRM = '__rule_scope_retry__' THEN
                NULL;
            ELSE
                RAISE;
            END IF;
        END;
    END LOOP;

    IF v_transport IS DISTINCT FROM (v_mailbox IS NULL) THEN
        RAISE invalid_text_representation USING MESSAGE = 'mailbox scope does not match rule type';
    END IF;
    IF v_transport THEN
        PERFORM public.rule_template_require_pipeline(p_actor);
    ELSIF NOT v_was_personal OR v_mailbox IS DISTINCT FROM v_old_mailbox THEN
        IF (SELECT count(*) FROM public.rules WHERE mailbox_id = v_mailbox AND NOT is_transport_rule)
           >= 100 THEN
            RAISE check_violation USING MESSAGE = 'rule limit reached for this mailbox', HINT = 'personal_rule_cap';
        END IF;
    END IF;
    -- A scope-only conversion retains the locked program. Personal protected
    -- leaves cannot be promoted into a transport rule by omitting conditions.
    IF p_conditions IS NOT NULL OR (v_transport AND v_was_personal) THEN
        PERFORM public.rule_validate_conditions(v_conditions, false);
    END IF;
    IF p_actions IS NOT NULL THEN
        PERFORM public.rule_validate_actions(p_actions, false);
    END IF;

    UPDATE public.rules r SET
        mailbox_id = v_mailbox, is_transport_rule = v_transport,
        name = COALESCE(NULLIF(p_name, ''), r.name),
        enabled = COALESCE(p_enabled, r.enabled),
        priority = COALESCE(p_priority, r.priority),
        run_on = COALESCE(NULLIF(p_run_on, ''), r.run_on),
        conditions = v_conditions,
        actions = COALESCE(p_actions, r.actions),
        stop_processing = COALESCE(p_stop, r.stop_processing),
        updated_at = now()
    WHERE r.id = p_rule_id
      AND (r.mailbox_id IS NULL AND r.is_transport_rule AND public.rule_has_global_pipeline(p_actor)
           OR r.mailbox_id IN (SELECT id FROM public.mailboxes WHERE user_id = p_actor))
      AND (
           (v_transport AND public.rule_has_global_pipeline(p_actor))
           OR (NOT v_transport AND EXISTS (
               SELECT 1 FROM public.mailboxes dst
                WHERE dst.id = v_mailbox
                  AND (dst.user_id = p_actor OR public.rule_has_global_pipeline(p_actor))
           ))
      )
    RETURNING jsonb_build_object('name', r.name, 'mailbox_id', r.mailbox_id,
        'is_transport_rule', r.is_transport_rule, 'enabled', r.enabled, 'priority', r.priority)
    INTO v_after;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    PERFORM public.audit_write(p_actor, 'rule_config_update', 'rule', p_rule_id,
        v_before, v_after, NULL, NULL, 'core');
    IF NOT v_transport THEN
        PERFORM public.rule_personal_changed(v_mailbox, p_actor, 'rule.update', p_rule_id);
    END IF;
    IF v_was_personal AND (v_transport OR v_mailbox IS DISTINCT FROM v_old_mailbox) THEN
        PERFORM public.rule_personal_changed(v_old_mailbox, p_actor, 'rule.delete', p_rule_id);
    END IF;
    RETURN true;
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/rule_config_forwarding_save.sql
-- Save the basic admin forwarding form using the existing audited configuration writers.
CREATE OR REPLACE FUNCTION rule_config_forwarding_save(
    p_actor BIGINT, p_mailbox_id BIGINT, p_rule_id BIGINT, p_observed_actions JSONB,
    p_address TEXT, p_keep_original BOOLEAN
) RETURNS TEXT LANGUAGE plpgsql AS $$
DECLARE
    v_actions JSONB;
    v_forward JSONB := jsonb_build_object('type', 'forward_to', 'params', jsonb_build_object('address', p_address));
    v_discard JSONB := '{"type":"discard"}';
    v_keep BOOLEAN;
    v_reverse BOOLEAN := FALSE;
BEGIN
    PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id AND user_id = p_actor AND is_primary FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 'missing';
    END IF;
    IF NOT rule_forwarding_address_valid(to_jsonb(p_address)) OR p_keep_original IS NULL THEN
        RETURN 'invalid';
    END IF;
    IF p_rule_id IS NOT NULL THEN
        SELECT actions INTO v_actions FROM rules
         WHERE id = p_rule_id AND mailbox_id = p_mailbox_id AND NOT is_transport_rule
         FOR UPDATE;
        IF NOT FOUND THEN
            RETURN 'missing';
        END IF;
        v_keep := rule_forwarding_keep(v_actions);
        IF v_keep IS NULL OR v_actions IS DISTINCT FROM p_observed_actions THEN
            RETURN 'conflict';
        END IF;
        IF NOT v_keep THEN
            v_reverse := v_actions->0->>'type' = 'discard';
            v_discard := v_actions->(CASE WHEN v_reverse THEN 0 ELSE 1 END);
        END IF;
    END IF;

    v_actions := CASE
        WHEN p_keep_original THEN jsonb_build_array(v_forward)
        WHEN v_reverse THEN jsonb_build_array(v_discard, v_forward)
        ELSE jsonb_build_array(v_forward, v_discard)
    END;
    IF p_rule_id IS NULL THEN
        RETURN rule_config_create(p_actor, p_mailbox_id, 'Forward incoming mail', TRUE, 0,
            'server', FALSE, '[]', v_actions, FALSE)::text;
    END IF;
    IF rule_config_update(p_actor, p_rule_id, NULL, NULL, NULL, NULL,
            NULL, NULL, NULL, v_actions, NULL) THEN
        RETURN p_rule_id::text;
    END IF;
    RETURN 'missing';
END;
$$;

-- Source: sql/reducers/rule_config_delete.sql
-- rule_config_delete.sql — mail-rule configuration delete (WP3: moved out of
-- internal/user/rules.go's raw DELETE; actor containment stays IN the mutation
-- (R3). Returns TRUE when a row was deleted, FALSE for "not found" (handler
-- maps to 404, preserving the API outcome).

CREATE OR REPLACE FUNCTION rule_config_delete(
    p_actor   BIGINT,
    p_rule_id BIGINT
) RETURNS BOOLEAN AS $$
DECLARE
    v_before jsonb;
    v_mailbox_id bigint;
    v_is_transport boolean;
    v_lock_mailbox_id bigint;
    v_lock_is_transport boolean;
    v_attempts int := 0;
BEGIN
    -- Lock owning mailbox before locking/deleting the rule so concurrent
    -- rule_personal_update / rule_personal_changed FK locks never invert order.
    -- Wrap each lock attempt in a subtransaction so a scope-change retry releases
    -- any stale mailbox FOR UPDATE lock before re-acquiring on retry.
    LOOP
        v_attempts := v_attempts + 1;
        IF v_attempts > 8 THEN
            RAISE EXCEPTION 'concurrent rule scope change' USING ERRCODE = '40001';
        END IF;

        BEGIN
            SELECT r.mailbox_id, r.is_transport_rule
              INTO v_lock_mailbox_id, v_lock_is_transport
              FROM public.rules r
              LEFT JOIN public.mailboxes m
                ON m.id = r.mailbox_id AND m.user_id = p_actor
             WHERE r.id = p_rule_id
               AND (
                 (NOT r.is_transport_rule AND m.id IS NOT NULL)
                 OR (r.is_transport_rule AND r.mailbox_id IS NULL AND public.rule_has_global_pipeline(p_actor))
               );
            IF NOT FOUND THEN
                RETURN FALSE;
            END IF;

            IF NOT COALESCE(v_lock_is_transport, FALSE) AND v_lock_mailbox_id IS NOT NULL THEN
                PERFORM 1
                  FROM public.mailboxes
                 WHERE id = v_lock_mailbox_id
                   AND user_id = p_actor
                   FOR UPDATE;
            END IF;

            DELETE FROM public.rules r
             WHERE r.id = p_rule_id
               AND r.mailbox_id IS NOT DISTINCT FROM v_lock_mailbox_id
               AND r.is_transport_rule IS NOT DISTINCT FROM v_lock_is_transport
               AND (
                 (NOT r.is_transport_rule AND r.mailbox_id IN (
                      SELECT id FROM public.mailboxes WHERE user_id = p_actor
                  ))
                 OR (r.is_transport_rule AND r.mailbox_id IS NULL AND public.rule_has_global_pipeline(p_actor))
               )
            RETURNING r.mailbox_id,
                      r.is_transport_rule,
                      jsonb_build_object('name', r.name, 'mailbox_id', r.mailbox_id,
                                         'is_transport_rule', r.is_transport_rule)
              INTO v_mailbox_id, v_is_transport, v_before;

            IF FOUND THEN
                EXIT;
            END IF;

            PERFORM 1
              FROM public.rules r
              LEFT JOIN public.mailboxes m
                ON m.id = r.mailbox_id AND m.user_id = p_actor
             WHERE r.id = p_rule_id
               AND (
                 (NOT r.is_transport_rule AND m.id IS NOT NULL)
                 OR (r.is_transport_rule AND r.mailbox_id IS NULL AND public.rule_has_global_pipeline(p_actor))
               );
            IF NOT FOUND THEN
                RAISE EXCEPTION '__rule_scope_missing__' USING ERRCODE = 'P0001';
            END IF;
            RAISE EXCEPTION '__rule_scope_retry__' USING ERRCODE = 'P0001';
        EXCEPTION WHEN SQLSTATE 'P0001' THEN
            IF SQLERRM = '__rule_scope_missing__' THEN
                RETURN FALSE;
            ELSIF SQLERRM = '__rule_scope_retry__' THEN
                NULL;
            ELSE
                RAISE;
            END IF;
        END;
    END LOOP;

    -- WP3 audit coverage: configuration deletion (core).
    PERFORM audit_write(
        p_actor, 'rule_config_delete', 'rule', p_rule_id,
        v_before, NULL, NULL, NULL, 'core');

    IF NOT COALESCE(v_is_transport, FALSE) AND v_mailbox_id IS NOT NULL THEN
        PERFORM public.rule_personal_changed(v_mailbox_id, p_actor, 'rule.delete', p_rule_id);
    END IF;

    RETURN TRUE;
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/rule_personal_replay.sql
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

-- Source: sql/reducers/deliver_internal.sql
-- deliver_group_vacation.sql: Phase 6 patches for deliver().
-- Adds distribution group expansion and vacation auto-reply.

-- audit: EXEMPT inbound mail delivery transport reducer; not an admin/governance control mutation
-- Only a held release needs member evidence. Carry the authorized group
-- and each expected member through recursion, including nested groups.
CREATE OR REPLACE FUNCTION public.deliver_internal(
  p_held_group       BIGINT,
  p_expected_member  BIGINT,
  p_raw_ref         TEXT,
  p_message_id      TEXT,
  p_from_addr       TEXT,
  p_from_name       TEXT,
  p_rcpt_addr       TEXT,
  p_to_addrs        JSONB,
  p_cc_addrs        JSONB,
  p_bcc_addrs       JSONB,
  p_subject         TEXT,
  p_in_reply_to     TEXT,
  p_references_hdr  TEXT,
  p_body_text       TEXT,
  p_body_html       TEXT,
  p_size_bytes      BIGINT,
  p_has_attachments BOOL,
  p_sent_at         TIMESTAMPTZ,
  p_spf_result      TEXT,
  p_dkim_result     TEXT,
  p_dmarc_result    TEXT,
  p_spam_score      REAL,
  p_spam_headers    JSONB,
  p_vote_response   TEXT DEFAULT NULL,
  p_crypto_type     TEXT DEFAULT NULL,
  p_is_external       BOOL DEFAULT FALSE,
  p_sender_display_name TEXT DEFAULT NULL,
  p_is_name_spoof     BOOL DEFAULT FALSE,
  p_depth           INT DEFAULT 0,
  p_list_id         TEXT DEFAULT NULL,
  p_smime_status        TEXT DEFAULT NULL,
  p_smime_signer_email  TEXT DEFAULT NULL,
  p_smime_signer_cn     TEXT DEFAULT NULL,
  p_smime_issuer_cn     TEXT DEFAULT NULL,
  p_is_encrypted        BOOLEAN DEFAULT FALSE, -- SP1: TRUE = encrypted-at-rest (raw_ref is ciphertext); null the body cols
  -- Attachment-metadata source: the sender's own message (draft id + its
  -- received_at) to copy message_attachments rows FROM, onto THIS delivered
  -- copy's own (message_id, received_at) key. NULL for callers with no such
  -- source (genuine external-inbound SMTP — no prior message_attachments rows
  -- exist to copy from; vacation auto-reply / NDR / DSN system messages).
  p_source_message_id   BIGINT DEFAULT NULL,
  p_source_received_at  TIMESTAMPTZ DEFAULT NULL
) RETURNS BIGINT AS $$
DECLARE
  v_mailbox         RECORD;
  v_folder_id       BIGINT;
  v_inbox_tag_id    BIGINT;
  v_spam_tag_id     BIGINT;
  v_message_id      BIGINT;
  v_received_at     TIMESTAMPTZ;
  v_thread_id       TEXT;
  v_imap_uid        BIGINT;
  v_spam_threshold  REAL := 5.0;
  v_member          RECORD;
  v_vacation        RECORD;
  v_domain          TEXT;
  v_is_local        BOOL;
  v_sender_is_internal BOOL;
  v_send_reply      BOOL;
  v_reply_text      TEXT;
  v_reply_html      TEXT;
  v_is_muted        BOOL := FALSE;
  v_muted_tag_id    BIGINT;
  v_is_first_time   BOOL := TRUE;
  v_group_id        BIGINT;
  v_delivered_id    BIGINT;
  v_member_copy     BIGINT;
BEGIN
  -- 1. Resolve the target mailbox (alias → mailbox, or direct mailbox email)
  SELECT mb.* INTO v_mailbox
  FROM mailboxes mb
  JOIN aliases a ON a.mailbox_id = mb.id
  WHERE lower(a.email) = lower(p_rcpt_addr)
    AND mailbox_lifecycle_delivery_mode(mb.id) <> 'rejecting';

  IF v_mailbox.id IS NULL THEN
    -- lower(email) match, index-backed by mailboxes_email_lower_idx: a mailbox
    -- stored with any uppercase (the unique index is on lower(email), so mixed
    -- case is allowed) must still be deliverable — case-sensitive '=' left such
    -- addresses silently undeliverable.
    SELECT * INTO v_mailbox FROM mailboxes
    WHERE lower(email) = lower(p_rcpt_addr)
      AND mailbox_lifecycle_delivery_mode(id) <> 'rejecting';
  END IF;

  IF v_mailbox.id IS NULL THEN
    v_domain := split_part(p_rcpt_addr, '@', 2);
    SELECT mb.* INTO v_mailbox
    FROM mailboxes mb
    JOIN domains d ON d.catch_all_mailbox_id = mb.id
    WHERE lower(d.name) = lower(v_domain)
      AND mailbox_lifecycle_delivery_mode(mb.id) <> 'rejecting';
  END IF;

  IF v_mailbox.id IS NULL THEN
    RAISE EXCEPTION 'no mailbox for %', p_rcpt_addr
      USING ERRCODE = 'BZ007', HINT = jsonb_build_object('type', 'no_mailbox', 'rcpt', p_rcpt_addr)::TEXT;
  END IF;

  -- Cycle guard: abort if recursion depth exceeds 10 (max nested groups).
  IF p_depth > 10 THEN
    RAISE EXCEPTION 'delivery_loop: distribution group nesting exceeded max depth';
  END IF;

  -- 1a. Distribution group expansion (detected via satellite table, not type enum)
  SELECT id INTO v_group_id FROM distribution_groups WHERE mailbox_id = v_mailbox.id;

  IF p_held_group IS NOT NULL AND
     ((p_expected_member IS NULL AND v_group_id IS DISTINCT FROM p_held_group)
      OR (p_expected_member IS NOT NULL AND v_mailbox.id IS DISTINCT FROM p_expected_member)) THEN
    RAISE EXCEPTION 'held group delivery target changed' USING ERRCODE = 'BZ108';
  END IF;

  IF v_group_id IS NOT NULL THEN
    FOR v_member IN
      SELECT m.mailbox_id AS id FROM expand_group(v_group_id) m ORDER BY m.mailbox_id
    LOOP
      -- Per-member subtransaction: one member's over-quota (BZ001) / no-mailbox (BZ007)
      -- must NOT roll back delivery to the whole list (a 300-10,000-user static list
      -- almost always has one over-quota or disabled member). Skip + WARN the failing
      -- member; the rest still receive. expand_group already filters disabled/receive-
      -- disabled members, so the common residual failure here is over-quota.
      BEGIN
        -- Deliver individually to each member's primary email
        v_member_copy := public.deliver_internal(
          p_held_group, v_member.id,
          p_raw_ref, p_message_id, p_from_addr, p_from_name,
          (SELECT email FROM mailboxes WHERE id = v_member.id),
          p_to_addrs, p_cc_addrs, p_bcc_addrs, p_subject,
          p_in_reply_to, p_references_hdr, p_body_text, p_body_html,
          p_size_bytes, p_has_attachments, p_sent_at,
          p_spf_result, p_dkim_result, p_dmarc_result,
          p_spam_score, p_spam_headers,
          p_vote_response, p_crypto_type,
          p_is_external, p_sender_display_name, p_is_name_spoof,
          p_depth + 1, p_list_id,
          p_smime_status, p_smime_signer_email, p_smime_signer_cn, p_smime_issuer_cn,
          -- SP1: thread encrypted-at-rest flag through to each member copy. Omitting it
          -- defaulted FALSE → members kept CLEARTEXT body cols even when the send was
          -- encrypted (raw_ref ciphertext but plaintext-at-rest body cache leak).
          p_is_encrypted => p_is_encrypted,
          -- Thread the attachment-metadata source through group fan-out too, so a
          -- distribution-group send with attachments doesn't regress the same way.
          p_source_message_id => p_source_message_id,
          p_source_received_at => p_source_received_at
        );
        IF v_member_copy IS NOT NULL THEN
          v_delivered_id := v_member_copy;
        END IF;
      EXCEPTION WHEN OTHERS THEN
        RAISE WARNING 'distribution group % fan-out: delivery to member % skipped: %',
          v_group_id, v_member.id, SQLERRM;
      END;
    END LOOP;
    -- Keep ordinary group delivery's NULL result. Only moderation consumes
    -- a surviving leaf copy as evidence, never a group mailbox ID.
    RETURN CASE WHEN p_held_group IS NOT NULL THEN v_delivered_id END;
  END IF;

  -- Canonical lock order: mailboxes FOR UPDATE before check_quota()/tags/messages/journal.
  PERFORM 1 FROM mailboxes WHERE id = v_mailbox.id FOR UPDATE;

  -- 2. Quota check (advisory early-exit; atomic enforcement at step 7b)
  IF NOT check_quota(v_mailbox.id, p_size_bytes) THEN
    RAISE EXCEPTION 'mailbox % is over quota', v_mailbox.id
      USING ERRCODE = 'BZ001', HINT = jsonb_build_object('type', 'over_quota', 'mailbox_id', v_mailbox.id)::TEXT;
  END IF;

  -- 3. Spam threshold
  SELECT (value #>> '{}')::REAL INTO v_spam_threshold
  FROM system_config WHERE key = 'spam_threshold';
  v_spam_threshold := coalesce(v_spam_threshold, 5.0);

  -- 4. Target tag (Inbox or Spam) — tag system with exclusivity
  v_inbox_tag_id := get_tag_id('Inbox', v_mailbox.id);
  v_spam_tag_id  := get_tag_id('Spam', v_mailbox.id);

  IF v_inbox_tag_id IS NULL THEN
    RAISE EXCEPTION 'mailbox % has no Inbox tag', v_mailbox.id
      USING ERRCODE = 'BZ008', HINT = jsonb_build_object('type', 'missing_inbox', 'mailbox_id', v_mailbox.id)::TEXT;
  END IF;

  IF v_mailbox.spam_folder_enabled
    AND p_spam_score IS NOT NULL
    AND p_spam_score >= v_spam_threshold THEN
    v_folder_id := COALESCE(v_spam_tag_id, v_inbox_tag_id);
  ELSE
    v_folder_id := v_inbox_tag_id;
  END IF;

  -- 5. Thread ID
  v_thread_id := compute_thread_id(p_message_id, p_in_reply_to, p_references_hdr, v_mailbox.id);

  -- 5b. First-time sender check (skip if feature toggle disabled)
  -- is_first_time defaults to TRUE; set to FALSE if a prior message from
  -- the same from_addr exists in this mailbox.
  IF current_setting('app.skip_external_sender_first_time', true) IS DISTINCT FROM 'true' THEN
    -- messages.from_addr is stored case-preserved (the gateway does not lowercase it),
    -- so compare case-insensitively. Comparing stored case vs lower(p_from_addr) made
    -- every message from a mixed-case sender (e.g. John.Doe@Example.com) look first-time,
    -- firing the external-sender banner every time and defeating its purpose.
    v_is_first_time := NOT EXISTS(
      SELECT 1 FROM messages
      WHERE mailbox_id = v_mailbox.id
        AND lower(from_addr) = lower(p_from_addr)
      LIMIT 1
    );
  END IF;

  -- 5a. Mute / Ignore Conversation (Gmail "Mute"): a muted thread carries the
  -- Muted tag on ≥1 of its messages, applied via Email/set or the mute_thread
  -- rule action in rule_engine.sql. A reply to such a thread skips the Inbox
  -- (auto-archived — step 7 tags it Muted only, no Inbox location), so the
  -- conversation stays quiet but remains in All Mail / search.
  v_muted_tag_id := get_tag_id('Muted', v_mailbox.id);
  IF v_muted_tag_id IS NOT NULL THEN
    v_is_muted := EXISTS(
      SELECT 1 FROM message_tags mt
      JOIN tags t ON t.id = mt.tag_id
      JOIN messages m ON m.id = mt.message_id AND m.received_at = mt.received_at
      WHERE m.thread_id = v_thread_id
        AND m.mailbox_id = v_mailbox.id
        AND t.name = 'Muted'
    );

    -- Breakout: an explicit To/Cc recipient overrides the mute (the reply is
    -- directed at this user, so it should reach the Inbox).
    IF v_is_muted AND EXISTS (
      SELECT 1 FROM jsonb_array_elements(COALESCE(p_to_addrs, '[]'::jsonb)) AS elem
      WHERE lower(btrim(elem->>'email')) = lower(btrim(p_rcpt_addr))
      UNION ALL
      SELECT 1 FROM jsonb_array_elements(COALESCE(p_cc_addrs, '[]'::jsonb)) AS elem
      WHERE lower(btrim(elem->>'email')) = lower(btrim(p_rcpt_addr))
    ) THEN
      v_is_muted := FALSE;
    END IF;
  END IF;

  -- 6. IMAP UID
  v_imap_uid := next_imap_uid_for_tag(v_folder_id);

  -- 7. Insert message (folder_id kept for backward compat, synced by primary tag trigger)
  INSERT INTO messages (
    mailbox_id, folder_id,
    message_id, subject, from_addr, from_name,
    to_addrs, cc_addrs, bcc_addrs,
    in_reply_to, references_hdr,
    body_text, body_html,
    size_bytes, has_attachments,
    thread_id, raw_ref, sent_at,
    spf_result, dkim_result, dmarc_result,
    spam_score, spam_headers,
    vote_response, crypto_type,
    is_external, sender_display_name, is_name_spoof, is_first_time,
    imap_uid, imap_modseq,
    held, received_at,
    list_id,
    smime_status, smime_signer_email, smime_signer_cn, smime_issuer_cn
  ) VALUES (
    v_mailbox.id, v_folder_id,
    p_message_id, p_subject, p_from_addr, p_from_name,
    p_to_addrs, p_cc_addrs, p_bcc_addrs,
    p_in_reply_to, p_references_hdr,
    -- SP1 encrypted-at-rest: store NO cleartext for the encrypted recipient copy.
    -- raw_ref carries the ciphertext; the FTS trigger blanks body_tsv from a NULL
    -- body_text. subject stays (S/MIME headers are unencrypted).
    CASE WHEN p_is_encrypted THEN NULL ELSE p_body_text END,
    CASE WHEN p_is_encrypted THEN NULL ELSE p_body_html END,
    p_size_bytes, p_has_attachments,
    v_thread_id, p_raw_ref, p_sent_at,
    p_spf_result, p_dkim_result, p_dmarc_result,
    p_spam_score, p_spam_headers,
    -- SP1: tie the at-rest crypto discriminator to the SAME flag that nulls the
    -- body cols (p_is_encrypted) so they can never diverge. Without this the
    -- encrypted recipient copy stored body=NULL but crypto_type=NULL, and the
    -- decrypt-on-read gate (mail_decrypt.go: cryptoType=='smime-encrypted') +
    -- the V029 FTS guard both silently skipped it → blank, unreadable mail.
    -- When NOT encrypted, preserve the inbound-detected p_crypto_type.
    p_vote_response, CASE WHEN p_is_encrypted THEN 'smime-encrypted' ELSE p_crypto_type END,
    p_is_external, p_sender_display_name, p_is_name_spoof, v_is_first_time,
    v_imap_uid, COALESCE(v_mailbox.jmap_email_state, 0) + 2,
    v_mailbox.litigation_hold, now(),
    normalize_list_id(p_list_id),
    p_smime_status, p_smime_signer_email, p_smime_signer_cn, p_smime_issuer_cn
  ) RETURNING id, received_at INTO v_message_id, v_received_at;

  -- 7a. Add tag (trigger enforces location exclusivity and updates counters)
  IF v_is_muted THEN
    -- No location tag → All Mail only; add Muted label for tracking
    PERFORM tag_message(v_message_id, now()::TIMESTAMPTZ, 'Muted', v_mailbox.id, 'deliver', FALSE);
  ELSE
    PERFORM tag_message(v_message_id, now()::TIMESTAMPTZ,
      CASE WHEN v_folder_id = v_spam_tag_id THEN 'Spam' ELSE 'Inbox' END,
      v_mailbox.id, 'deliver', TRUE);

    -- Focused/Other split: only for a message that actually landed in Inbox
    -- (not Spam). classify_focus (deterministic, first-match-wins) decides; a
    -- TRUE verdict adds the 'Other' tag (absence = Focused). The Other tag's
    -- counters come free from the message_tags counter trigger.
    IF v_folder_id = v_inbox_tag_id
       AND classify_focus(v_mailbox.id, p_from_addr, p_is_external, v_is_first_time, p_list_id) THEN
      PERFORM tag_message(v_message_id, now()::TIMESTAMPTZ, 'Other', v_mailbox.id, 'deliver', FALSE);
    END IF;
  END IF;

  -- 7a2. Copy attachment metadata (message_attachments rows) from the source
  -- message (the sender's own draft) onto THIS delivered copy's own (message_id,
  -- received_at) key. jmap_email_get / message_to_jmap_email project attachments
  -- and inlineImages by joining message_attachments on (message_id, received_at)
  -- per copy — without this, a locally-delivered copy (send() → deliver() for a
  -- local recipient) carried has_attachments=TRUE but zero message_attachments
  -- rows: Email/get showed attachments:[] / inlineImages:null and cid: images
  -- rendered as raw text. Mirrors the copy jmap_email_submission_set already does
  -- onto the SENT copy. p_source_message_id is NULL for callers with nothing to
  -- copy from (see the parameter's doc comment above).
  IF p_source_message_id IS NOT NULL AND p_has_attachments THEN
    INSERT INTO message_attachments
      (message_id, received_at, blob_sha256, content_type, filename, content_id, disposition, size_bytes)
    SELECT v_message_id, v_received_at, ma.blob_sha256, ma.content_type, ma.filename,
           ma.content_id, ma.disposition, ma.size_bytes
    FROM message_attachments ma
    WHERE ma.message_id = p_source_message_id AND ma.received_at = p_source_received_at;
  END IF;

  -- 7b. Atomic quota enforcement (serialized via row lock, prevents TOCTOU race)
  UPDATE mailboxes
  SET used_bytes = used_bytes + p_size_bytes
  WHERE id = v_mailbox.id
    AND used_bytes + p_size_bytes <= quota_bytes;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'mailbox % is over quota (needed % bytes, available %)',
      v_mailbox.id, p_size_bytes,
      (SELECT quota_bytes - used_bytes FROM mailboxes WHERE id = v_mailbox.id)
      USING ERRCODE = 'BZ001', HINT = jsonb_build_object('type', 'over_quota', 'mailbox_id', v_mailbox.id)::TEXT;
  END IF;

  -- 7c. Domain-level quota enforcement
  DECLARE
    v_domain_quota BIGINT;
    v_domain_used  BIGINT;
  BEGIN
    SELECT d.quota_bytes, COALESCE(SUM(mb.used_bytes), 0) + p_size_bytes
    INTO v_domain_quota, v_domain_used
    FROM domains d
    LEFT JOIN mailboxes mb ON mb.domain_id = d.id
    WHERE d.id = v_mailbox.domain_id
    GROUP BY d.id, d.quota_bytes;

    IF v_domain_quota IS NOT NULL AND v_domain_used > v_domain_quota THEN
      RAISE EXCEPTION 'domain % is over quota (needed % bytes, available %)',
        v_mailbox.domain_id, p_size_bytes,
        v_domain_quota - v_domain_used + p_size_bytes
        USING ERRCODE = 'BZ009', HINT = jsonb_build_object('type', 'domain_over_quota', 'domain_id', v_mailbox.domain_id)::TEXT;
    END IF;
  END;

  -- 8. Rules (test-isolation GUC only; feature.rules_engine retired in V311)
  IF current_setting('app.skip_rules', true) IS DISTINCT FROM 'true' THEN
    PERFORM apply_rules(v_message_id, now()::TIMESTAMPTZ, v_mailbox.id, 'server');
  END IF;

  -- 10. Retention + journal (best-effort: journal failure must not abort delivery;
  --     skip tag_retention if a delivery rule 'discard'ed the message at step 8).
  IF current_setting('app.skip_retention', true) IS DISTINCT FROM 'true'
     AND EXISTS (
       SELECT 1 FROM messages
        WHERE id = v_message_id AND received_at = v_received_at AND mailbox_id = v_mailbox.id
     ) THEN
    PERFORM tag_retention(v_message_id, v_received_at, v_mailbox.id);
  END IF;
  IF current_setting('app.skip_journaling', true) IS DISTINCT FROM 'true' THEN
    BEGIN
      PERFORM journal_if_policy_matches(
        p_message_id, p_from_addr, p_rcpt_addr, p_raw_ref,
        v_mailbox.domain_id, 'inbound'
      );
    EXCEPTION WHEN OTHERS THEN
      -- Journal enqueue failure is logged but does not block delivery.
      NULL;
    END;
  END IF;

  -- 11. Vacation auto-reply (test-isolation GUC only; feature.vacation retired in V311)
  IF current_setting('app.skip_vacation', true) IS DISTINCT FROM 'true' THEN
    SELECT * INTO v_vacation FROM vacation_settings
    WHERE mailbox_id = v_mailbox.id
      AND enabled = TRUE
      AND (start_date IS NULL OR start_date <= CURRENT_DATE)
      AND (end_date IS NULL OR end_date >= CURRENT_DATE);

    -- RFC 3834: never auto-reply to spam, mailing-list traffic, or a null/empty
    -- return-path. Auto-replying to spam (almost always a forged third party) is
    -- backscatter that gets the server blacklisted; list mail must not be answered;
    -- an empty Return-Path means a bounce/null sender. v_folder_id = v_spam_tag_id
    -- catches the spam-foldered case; the p_spam_score check also catches a high-spam
    -- message that stayed in Inbox because spam_folder_enabled is off.
    IF v_vacation.mailbox_id IS NOT NULL
       AND v_folder_id IS DISTINCT FROM v_spam_tag_id
       AND NOT (p_spam_score IS NOT NULL AND p_spam_score >= v_spam_threshold)
       AND p_list_id IS NULL
       AND p_from_addr IS NOT NULL AND p_from_addr <> '' THEN
    -- Rate limit: one reply per sender per day
    IF NOT EXISTS (
      SELECT 1 FROM vacation_replies
      WHERE sender_email = lower(p_from_addr)
        AND mailbox_id = v_mailbox.id
        AND replied_at > now() - interval '1 day'
    ) THEN
      -- Sender locality (independent of the legacy only_contacts gate): a sender is
      -- internal when their address is a local mailbox or on a local domain.
      v_domain := split_part(lower(p_from_addr), '@', 2);
      SELECT EXISTS(SELECT 1 FROM mailboxes WHERE email = lower(p_from_addr))
          OR EXISTS(SELECT 1 FROM domains WHERE lower(name) = v_domain AND is_local)
        INTO v_sender_is_internal;

      -- Decide whether to reply at all.
      v_send_reply := TRUE;

      -- Legacy only_contacts gate: when set, never reply to non-local senders.
      IF v_vacation.only_contacts AND NOT v_sender_is_internal THEN
        v_send_reply := FALSE;
      END IF;

      -- A5 external-audience gate (only applies to EXTERNAL senders):
      --   'none'     → never auto-reply to external senders
      --   'contacts' → reply only when the sender is in the OWNER's address book
      --   'all'      → reply to every external sender
      IF v_send_reply AND NOT v_sender_is_internal THEN
        IF v_vacation.external_audience = 'none' THEN
          v_send_reply := FALSE;
        ELSIF v_vacation.external_audience = 'contacts' THEN
          v_send_reply := EXISTS (
            SELECT 1
            FROM contacts c
            JOIN addressbooks ab ON ab.id = c.addressbook_id
            WHERE ab.mailbox_id = v_mailbox.id
              AND EXISTS (
                SELECT 1 FROM jsonb_array_elements(c.emails) e
                WHERE lower(e->>'address') = lower(p_from_addr)
              )
          );
        END IF;
        -- 'all' leaves v_send_reply = TRUE.
      END IF;

      IF v_send_reply THEN
        -- Body selection: external sender uses the external body when present;
        -- internal senders (and a blank external body) fall back to the internal body.
        IF v_sender_is_internal OR v_vacation.body_external IS NULL THEN
          v_reply_text := COALESCE(v_vacation.body_text, '');
          v_reply_html := COALESCE(v_vacation.body_html, v_vacation.body_text);
        ELSE
          v_reply_text := COALESCE(v_vacation.body_external, '');
          v_reply_html := COALESCE(v_vacation.body_external_html, v_vacation.body_external);
        END IF;

        PERFORM send(
          NULL, v_mailbox.id, 'internal://vacation-reply',
          '<vacation-' || v_mailbox.id || '-' || extract(epoch from now())::bigint || '@mailserver>',
          v_mailbox.email,
          jsonb_build_array(jsonb_build_object('email', lower(p_from_addr))),
          '[]'::jsonb, '[]'::jsonb,
          coalesce(v_vacation.subject, 'Out of office'),
          p_message_id, '',
          v_reply_text,
          v_reply_html,
          0, FALSE, NULL
        );

        INSERT INTO vacation_replies (sender_email, mailbox_id, vacation_start, replied_at)
        VALUES (lower(p_from_addr), v_mailbox.id, COALESCE(v_vacation.start_date, CURRENT_DATE), now())
        ON CONFLICT (sender_email, mailbox_id, vacation_start) DO UPDATE SET replied_at = now();
      END IF;
    END IF;
  END IF;
  END IF; -- app.skip_vacation

  -- 12. Trace
  PERFORM trace(p_message_id, 'received', p_from_addr, p_rcpt_addr,
    NULL, jsonb_build_object('mailbox_id', v_mailbox.id, 'spam_score', p_spam_score));

  -- 13. Notify & 14. Push intent: skip if an inbound rule 'discard'ed the message
  --     at step 8 (delete_draft_message already emitted the precise 'destroyed' delta).
  IF EXISTS (
    SELECT 1 FROM messages
     WHERE id = v_message_id
       AND received_at = v_received_at
       AND mailbox_id = v_mailbox.id
  ) THEN
    PERFORM notify_state_change(v_mailbox.id, v_folder_id, v_message_id, 'created');

    -- 14. Push intent (QoL #9): enqueue for the mail-push worker when the feature is
    -- ON, the message did not land in Spam, and the thread isn't muted. The worker
    -- (pushjobs) re-checks push_should_notify (prefs / VIP / DND) before dispatching
    -- — this is only the cheap in-txn enqueue. Idempotent per delivered row via
    -- UNIQUE (mailbox_id, message_id).
    IF v_folder_id IS DISTINCT FROM v_spam_tag_id
       AND NOT v_is_muted THEN
      INSERT INTO push_intents (mailbox_id, message_id, received_at)
      VALUES (v_mailbox.id, v_message_id, v_received_at)
      ON CONFLICT (mailbox_id, message_id) DO NOTHING;
    END IF;
  ELSIF p_held_group IS NOT NULL THEN
    RETURN NULL; -- discarded by an inbound rule
  END IF;

  RETURN v_message_id;
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/deliver_group_vacation.sql
-- deliver_group_vacation.sql: Phase 6 patches for deliver().
-- Adds distribution group expansion and vacation auto-reply.

-- Preserve the installed signature, defaults and scalar result for live delivery.
-- audit: EXEMPT delegates to the inbound transport reducer
CREATE OR REPLACE FUNCTION deliver(
  p_raw_ref         TEXT,
  p_message_id      TEXT,
  p_from_addr       TEXT,
  p_from_name       TEXT,
  p_rcpt_addr       TEXT,
  p_to_addrs        JSONB,
  p_cc_addrs        JSONB,
  p_bcc_addrs       JSONB,
  p_subject         TEXT,
  p_in_reply_to     TEXT,
  p_references_hdr  TEXT,
  p_body_text       TEXT,
  p_body_html       TEXT,
  p_size_bytes      BIGINT,
  p_has_attachments BOOL,
  p_sent_at         TIMESTAMPTZ,
  p_spf_result      TEXT,
  p_dkim_result     TEXT,
  p_dmarc_result    TEXT,
  p_spam_score      REAL,
  p_spam_headers    JSONB,
  p_vote_response   TEXT DEFAULT NULL,
  p_crypto_type     TEXT DEFAULT NULL,
  p_is_external       BOOL DEFAULT FALSE,
  p_sender_display_name TEXT DEFAULT NULL,
  p_is_name_spoof     BOOL DEFAULT FALSE,
  p_depth           INT DEFAULT 0,
  p_list_id         TEXT DEFAULT NULL,
  p_smime_status        TEXT DEFAULT NULL,
  p_smime_signer_email  TEXT DEFAULT NULL,
  p_smime_signer_cn     TEXT DEFAULT NULL,
  p_smime_issuer_cn     TEXT DEFAULT NULL,
  p_is_encrypted        BOOLEAN DEFAULT FALSE, -- SP1: TRUE = encrypted-at-rest (raw_ref is ciphertext); null the body cols
  -- Attachment-metadata source: the sender's own message (draft id + its
  -- received_at) to copy message_attachments rows FROM, onto THIS delivered
  -- copy's own (message_id, received_at) key. NULL for callers with no such
  -- source (genuine external-inbound SMTP — no prior message_attachments rows
  -- exist to copy from; vacation auto-reply / NDR / DSN system messages).
  p_source_message_id   BIGINT DEFAULT NULL,
  p_source_received_at  TIMESTAMPTZ DEFAULT NULL
) RETURNS BIGINT AS $$
BEGIN
  RETURN public.deliver_internal(NULL, NULL,
    p_raw_ref, p_message_id, p_from_addr, p_from_name,
    p_rcpt_addr, p_to_addrs, p_cc_addrs, p_bcc_addrs,
    p_subject, p_in_reply_to, p_references_hdr, p_body_text,
    p_body_html, p_size_bytes, p_has_attachments, p_sent_at,
    p_spf_result, p_dkim_result, p_dmarc_result, p_spam_score,
    p_spam_headers, p_vote_response, p_crypto_type, p_is_external,
    p_sender_display_name, p_is_name_spoof, p_depth, p_list_id,
    p_smime_status, p_smime_signer_email, p_smime_signer_cn, p_smime_issuer_cn,
    p_is_encrypted, p_source_message_id, p_source_received_at);
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/deliver_json_internal.sql
-- Shared mapping for SMTP delivery and held-message replay. The held group
-- is supplied by the decision reducer, never by the JSON envelope.
CREATE OR REPLACE FUNCTION public.deliver_json_internal(p_params JSONB, p_held_group bigint)
RETURNS BIGINT LANGUAGE sql SECURITY INVOKER AS $$
  SELECT public.deliver_internal(p_held_group, NULL,
    p_params->>'p_raw_ref',
    p_params->>'p_message_id',
    p_params->>'p_from_addr',
    p_params->>'p_from_name',
    p_params->>'p_rcpt_addr',
    p_params->'p_to_addrs',
    p_params->'p_cc_addrs',
    p_params->'p_bcc_addrs',
    p_params->>'p_subject',
    p_params->>'p_in_reply_to',
    p_params->>'p_references_hdr',
    p_params->>'p_body_text',
    p_params->>'p_body_html',
    (p_params->>'p_size_bytes')::bigint,
    (p_params->>'p_has_attachments')::boolean,
    (p_params->>'p_sent_at')::timestamptz,
    p_params->>'p_spf_result',
    p_params->>'p_dkim_result',
    p_params->>'p_dmarc_result',
    (p_params->>'p_spam_score')::real,
    p_params->'p_spam_headers',
    p_params->>'p_vote_response',
    p_params->>'p_crypto_type',
    (p_params->>'p_is_external')::boolean,
    p_params->>'p_sender_display_name',
    (p_params->>'p_is_name_spoof')::boolean,
    CASE WHEN p_held_group IS NOT NULL THEN 0 ELSE (p_params->>'p_depth')::int END,
    p_params->>'p_list_id',
    p_params->>'p_smime_status',
    p_params->>'p_smime_signer_email',
    p_params->>'p_smime_signer_cn',
    p_params->>'p_smime_issuer_cn'
  );
$$;

-- Source: sql/reducers/deliver_json.sql
-- Public inbound JSON wrapper for mail delivery.
CREATE OR REPLACE FUNCTION deliver_json(p_params JSONB) RETURNS BIGINT
LANGUAGE sql AS $$
  SELECT public.deliver_json_internal(p_params, NULL);
$$;

-- Source: sql/reducers/webhook_delivery_operation.sql
-- Dispatch identity survives body regeneration, retries and log pruning.
CREATE OR REPLACE FUNCTION public.webhook_delivery_operation(p_row public.webhook_deliveries)
RETURNS uuid LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
  SELECT substr(encode(sha256(convert_to(jsonb_build_array(
      'setjoin-webhook-dispatch', p_row.subscription_id, p_row.event_id
  )::text, 'UTF8')), 'hex'), 1, 32)::uuid
$$;

ALTER FUNCTION public.webhook_delivery_operation(public.webhook_deliveries) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.webhook_delivery_operation(public.webhook_deliveries) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.webhook_delivery_operation(public.webhook_deliveries) TO setjoin_worker;

-- Source: sql/reducers/webhook_delivery_payload.sql
-- The opaque digest binds the key to the type and normalized envelope.
-- Only mail-work recreates the top-level timestamp on an outbox retry.
CREATE OR REPLACE FUNCTION public.webhook_delivery_payload(p_row public.webhook_deliveries)
RETURNS uuid LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
  SELECT substr(encode(sha256(convert_to(jsonb_build_array(
      'setjoin-webhook-payload', p_row.subscription_id, p_row.event_id, p_row.event_type,
      CASE WHEN p_row.request_body->>'source' = 'urn:setjoin:mailwork'
           THEN p_row.request_body - 'time' ELSE p_row.request_body END
  )::text, 'UTF8')), 'hex'), 1, 32)::uuid
$$;

ALTER FUNCTION public.webhook_delivery_payload(public.webhook_deliveries) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.webhook_delivery_payload(public.webhook_deliveries) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.webhook_delivery_payload(public.webhook_deliveries) TO setjoin_worker;

-- Source: sql/reducers/webhook_delivery_guard.sql
-- All three producers (publication, durable enqueue and legacy reservation)
-- insert here. Suppress accepted retries even after deleting the delivery log.
-- Never permit a claim's identity or signed bytes to change in place.
CREATE OR REPLACE FUNCTION public.webhook_delivery_guard()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE v_digest uuid;
BEGIN
  IF TG_OP = 'UPDATE' THEN
    -- JSONB equality ignores numeric scale. The digest and signed body
    -- preserve it, so compare the stored JSON text on contested updates.
    IF (NEW.subscription_id, NEW.event_id, NEW.event_type, NEW.request_body::text)
       IS NOT DISTINCT FROM (OLD.subscription_id, OLD.event_id, OLD.event_type, OLD.request_body::text) THEN
      RETURN NEW;
    END IF;
  ELSE
    SELECT payload_digest INTO v_digest FROM public.rust_operation_receipts
     WHERE operation_id=public.webhook_delivery_operation(NEW)
       AND family='webhook' AND command='dispatch';
    IF FOUND THEN
      IF v_digest IS NOT NULL AND v_digest = public.webhook_delivery_payload(NEW) THEN
        RETURN NULL;
      END IF;
    ELSIF NOT EXISTS (SELECT FROM public.webhook_deliveries d
                       WHERE d.subscription_id=NEW.subscription_id AND d.event_id=NEW.event_id
                         AND public.webhook_delivery_payload(d) <> public.webhook_delivery_payload(NEW)) THEN
      RETURN NEW;
    END IF;
  END IF;
  RAISE EXCEPTION 'webhook event key already has a different payload'
    USING ERRCODE='BZ301', HINT='{"type":"invalidArguments"}';
END $$;

ALTER FUNCTION public.webhook_delivery_guard() OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.webhook_delivery_guard() FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.webhook_delivery_guard() TO setjoin_worker;
CREATE OR REPLACE TRIGGER webhook_delivery_guard
BEFORE INSERT OR UPDATE OF subscription_id,event_id,event_type,request_body ON public.webhook_deliveries
FOR EACH ROW EXECUTE FUNCTION public.webhook_delivery_guard();

DO $worker_schema$
BEGIN
    IF current_setting('setjoin.v338_create_grant')='yes' THEN
        REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
    END IF;
END;
$worker_schema$;

INSERT INTO public.schema_migrations(version,applied_at) VALUES (338,transaction_timestamp());
