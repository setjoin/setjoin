-- Read-only ACL-aware calendar resolution helpers for Agent Access (#721, ARCH-039).
-- Routes owner reads through jmap_calendar_event_get and non-owner reads through
-- jmap_calendar_event_get_shared / calendar_effective_acl so CONFIDENTIAL / PRIVATE
-- and freebusy redaction rules are enforced identically to JMAP sharing.

CREATE OR REPLACE FUNCTION agent_calendar_event_read(
  p_viewer_user_id BIGINT,
  p_mailbox_id     BIGINT,
  p_event_id       BIGINT
) RETURNS JSONB AS $$
DECLARE
  v_calendar_id    BIGINT;
  v_event_mbox     BIGINT;
  v_classification TEXT;
  v_owner_uid      BIGINT;
  v_owner_email    TEXT;
  v_resp           JSONB;
  v_event          JSONB;
  v_acl            TEXT;
  v_redacted       BOOLEAN;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF p_viewer_user_id IS NULL
       OR p_viewer_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint
       OR p_mailbox_id IS NULL
       OR NOT public.rls_mailbox_in_scope(p_mailbox_id) THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  IF p_event_id IS NULL THEN
    RETURN NULL;
  END IF;

  SELECT ce.calendar_id, c.mailbox_id, ce.classification
    INTO v_calendar_id, v_event_mbox, v_classification
    FROM public.calendar_events ce
    JOIN public.calendars c ON c.id = ce.calendar_id
   WHERE ce.id = p_event_id;

  IF NOT FOUND THEN
    RETURN NULL;
  END IF;

  IF v_event_mbox = p_mailbox_id THEN
    v_resp := public.jmap_calendar_event_get(p_mailbox_id, ARRAY[p_event_id]);
    v_event := v_resp->'list'->0;
    IF v_event IS NULL THEN
      RETURN NULL;
    END IF;
    RETURN jsonb_build_object(
      'event', v_event,
      'isOwner', TRUE,
      'redacted', FALSE
    );
  END IF;

  SELECT mb.user_id, u.email
    INTO v_owner_uid, v_owner_email
    FROM public.mailboxes mb
    JOIN public.users u ON u.id = mb.user_id
   WHERE mb.id = v_event_mbox
     AND u.enabled = TRUE;

  IF v_owner_email IS NULL THEN
    RETURN NULL;
  END IF;

  v_resp := public.jmap_calendar_event_get_shared(p_viewer_user_id, v_owner_email, NULL, NULL);

  SELECT elem INTO v_event
    FROM jsonb_array_elements(COALESCE(v_resp->'list', '[]'::JSONB)) elem
   WHERE (elem->>'id')::BIGINT = p_event_id
   LIMIT 1;

  IF v_event IS NULL THEN
    RETURN NULL;
  END IF;

  SELECT a.permission INTO v_acl
    FROM public.calendar_acls a
   WHERE a.calendar_id = v_calendar_id
     AND a.user_id = p_viewer_user_id;

  IF v_acl IS NULL THEN
    v_acl := public.calendar_effective_acl(p_viewer_user_id, v_owner_uid);
  END IF;

  v_redacted := (COALESCE(v_acl, 'none') = 'freebusy')
             OR (v_classification <> 'PUBLIC');

  RETURN jsonb_build_object(
    'event', v_event,
    'isOwner', FALSE,
    'redacted', v_redacted
  );
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public;

SELECT public.apply_worker_ownership('public.agent_calendar_event_read(bigint,bigint,bigint)'::regprocedure);

CREATE OR REPLACE FUNCTION agent_calendar_shared_owner(
  p_viewer_user_id BIGINT,
  p_calendar_id    BIGINT
) RETURNS TEXT AS $$
DECLARE
  v_owner_mbox  BIGINT;
  v_owner_uid   BIGINT;
  v_owner_email TEXT;
  v_default_cal BIGINT;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF p_viewer_user_id IS NULL
       OR p_viewer_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  IF p_calendar_id IS NULL THEN
    RETURN NULL;
  END IF;

  SELECT c.mailbox_id, mb.user_id, u.email
    INTO v_owner_mbox, v_owner_uid, v_owner_email
    FROM public.calendars c
    JOIN public.mailboxes mb ON mb.id = c.mailbox_id
    JOIN public.users u ON u.id = mb.user_id
   WHERE c.id = p_calendar_id
     AND u.enabled = TRUE;

  IF NOT FOUND OR v_owner_email IS NULL THEN
    RETURN NULL;
  END IF;

  IF EXISTS (
    SELECT 1 FROM public.calendar_acls a
     WHERE a.calendar_id = p_calendar_id
       AND a.user_id = p_viewer_user_id
  ) THEN
    RETURN v_owner_email;
  END IF;

  IF COALESCE((SELECT enabled FROM public.feature_toggles WHERE key = 'sharing.defaults'), FALSE) THEN
    SELECT c2.id INTO v_default_cal
      FROM public.calendars c2
     WHERE c2.mailbox_id = v_owner_mbox
     ORDER BY c2.is_default DESC, c2.id
     LIMIT 1;
    IF v_default_cal = p_calendar_id
       AND public.calendar_effective_acl(p_viewer_user_id, v_owner_uid) IN ('freebusy', 'read', 'write', 'admin') THEN
      RETURN v_owner_email;
    END IF;
  END IF;

  RETURN NULL;
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public;

SELECT public.apply_worker_ownership('public.agent_calendar_shared_owner(bigint,bigint)'::regprocedure);
