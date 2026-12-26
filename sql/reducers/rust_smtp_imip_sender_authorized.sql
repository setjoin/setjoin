-- Retire the helper that could not distinguish an instance from a series.
DROP FUNCTION IF EXISTS public.rust_smtp_imip_sender_authorized(text,text,text);
CREATE OR REPLACE FUNCTION public.rust_smtp_imip_sender_authorized(
  p_uid text, p_organizer text, p_sender text, p_occurrence_only boolean,
  p_recipient_mailbox_id bigint DEFAULT NULL
) RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_actor bigint;
  v_actor_mailbox bigint;
  v_owner bigint;
  v_calendar bigint;
BEGIN
  IF p_occurrence_only IS NULL OR coalesce(p_uid, '') = '' OR coalesce(p_sender, '') = '' OR coalesce(p_organizer, '') = '' THEN
    RETURN false;
  END IF;
  IF lower(p_sender) = lower(p_organizer) THEN RETURN true; END IF;

  SELECT ri.user_id, m.id INTO v_actor, v_actor_mailbox FROM public.resolve_identity(p_sender) ri
    JOIN public.mailboxes m ON m.id = ri.primary_mailbox AND m.user_id = ri.user_id
   WHERE m.enabled AND public.mailbox_lifecycle_access_allowed(m.id)
     AND NOT public.is_guest_account(ri.user_id)
     AND public.check_user_app_entitlement(ri.user_id, 'calendar');
  IF NOT FOUND THEN RETURN false; END IF;
  SELECT ri.primary_mailbox INTO v_owner FROM public.resolve_identity(p_organizer) ri
    JOIN public.mailboxes m ON m.id = ri.primary_mailbox AND m.user_id = ri.user_id
   WHERE m.enabled AND public.mailbox_lifecycle_access_allowed(m.id);
  IF NOT FOUND THEN RETURN false; END IF;

  -- Whole-series authority is mailbox-wide. Never take source calendar
  -- or event locks ahead of the domain sweep's ordered mailbox locks.
  IF p_occurrence_only THEN
    PERFORM 1 FROM public.mailboxes m
     WHERE m.id IN (v_actor_mailbox, v_owner, p_recipient_mailbox_id)
     ORDER BY m.id FOR SHARE;

    SELECT min(c.id) INTO v_calendar FROM public.calendars c
      JOIN public.calendar_events e ON e.calendar_id = c.id
     WHERE c.mailbox_id = v_owner AND e.uid = p_uid AND e.recurrence_override IS NULL
     HAVING count(*) = 1;
    IF NOT FOUND THEN RETURN false; END IF;

    -- Lock both sides of a forwarded instance in the same order. A first
    -- invitation can create a standalone event in the recipient's default.
    PERFORM 1 FROM public.calendars c
     WHERE (c.id = v_calendar AND c.mailbox_id = v_owner)
        OR (c.mailbox_id = p_recipient_mailbox_id AND (c.is_default OR EXISTS (
          SELECT 1 FROM public.calendar_events e WHERE e.calendar_id = c.id AND e.uid = p_uid)))
     ORDER BY c.id FOR NO KEY UPDATE;

    -- The organizer may also be the recipient. Take the final lock mode
    -- immediately rather than upgrading a shared event lock in the writer.
    PERFORM 1 FROM public.calendars c JOIN public.calendar_events e ON e.calendar_id = c.id
     WHERE c.mailbox_id = v_owner AND c.id = v_calendar AND c.resource_type = 'personal'
       AND e.uid = p_uid AND e.recurrence_override IS NULL AND e.classification = 'PUBLIC'
       AND (e.organizer_email IS NULL OR lower(e.organizer_email) = lower(p_organizer))
     FOR UPDATE OF e;
    IF NOT FOUND THEN RETURN false; END IF;
    PERFORM 1 FROM public.calendar_acls a
     WHERE a.calendar_id = v_calendar AND a.user_id = v_actor AND a.permission IN ('write','admin')
     FOR SHARE;
    IF FOUND THEN RETURN true; END IF;
  END IF;

  PERFORM 1 FROM public.mailbox_delegates d
   WHERE d.mailbox_id = v_owner AND d.user_id = v_actor AND d.permission IN ('manage_calendar','full_access')
   FOR SHARE;
  RETURN FOUND;
END;
$$;

ALTER FUNCTION public.rust_smtp_imip_sender_authorized(text,text,text,boolean,bigint) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.rust_smtp_imip_sender_authorized(text,text,text,boolean,bigint) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.rust_smtp_imip_sender_authorized(text,text,text,boolean,bigint) TO setjoin_worker;
