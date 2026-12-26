-- The worker supplies the authenticated transport address, never the body
-- alone. For SENT-BY resolve the local organizer's actual series and lock
-- its live grant through the recipient mutation. Ambiguous sources fail closed.
CREATE OR REPLACE FUNCTION public.rust_smtp_imip_sender_authorized(
  p_uid text, p_organizer text, p_sender text
) RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_actor bigint;
  v_owner bigint;
  v_calendar bigint;
BEGIN
  IF coalesce(p_uid, '') = '' OR coalesce(p_sender, '') = '' OR coalesce(p_organizer, '') = '' THEN
    RETURN false;
  END IF;
  IF lower(p_sender) = lower(p_organizer) THEN RETURN true; END IF;

  SELECT ri.user_id INTO v_actor FROM public.resolve_identity(p_sender) ri
    JOIN public.mailboxes m ON m.id = ri.primary_mailbox AND m.user_id = ri.user_id
   WHERE m.enabled AND public.mailbox_lifecycle_access_allowed(m.id)
     AND NOT public.is_guest_account(ri.user_id)
     AND public.check_user_app_entitlement(ri.user_id, 'calendar');
  IF NOT FOUND THEN RETURN false; END IF;
  SELECT ri.primary_mailbox INTO v_owner FROM public.resolve_identity(p_organizer) ri
    JOIN public.mailboxes m ON m.id = ri.primary_mailbox AND m.user_id = ri.user_id
   WHERE m.enabled AND public.mailbox_lifecycle_access_allowed(m.id);
  IF NOT FOUND THEN RETURN false; END IF;

  SELECT min(c.id) INTO v_calendar FROM public.calendars c
    JOIN public.calendar_events e ON e.calendar_id = c.id
   WHERE c.mailbox_id = v_owner AND e.uid = p_uid AND e.recurrence_override IS NULL
   HAVING count(*) = 1;
  IF NOT FOUND THEN RETURN false; END IF;
  PERFORM 1 FROM public.calendars c JOIN public.calendar_events e ON e.calendar_id = c.id
   WHERE c.mailbox_id = v_owner AND c.id = v_calendar AND c.resource_type = 'personal'
     AND e.uid = p_uid AND e.recurrence_override IS NULL AND e.classification = 'PUBLIC'
     AND (e.organizer_email IS NULL OR lower(e.organizer_email) = lower(p_organizer))
   FOR SHARE OF c, e;
  IF NOT FOUND THEN RETURN false; END IF;
  PERFORM 1 FROM public.calendar_acls a
   WHERE a.calendar_id = v_calendar AND a.user_id = v_actor AND a.permission IN ('write','admin')
   FOR SHARE;
  IF FOUND THEN RETURN true; END IF;
  PERFORM 1 FROM public.mailbox_delegates d
   WHERE d.mailbox_id = v_owner AND d.user_id = v_actor AND d.permission IN ('manage_calendar','full_access')
   FOR SHARE;
  RETURN FOUND;
END;
$$;

ALTER FUNCTION public.rust_smtp_imip_sender_authorized(text,text,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.rust_smtp_imip_sender_authorized(text,text,text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.rust_smtp_imip_sender_authorized(text,text,text) TO setjoin_worker;
