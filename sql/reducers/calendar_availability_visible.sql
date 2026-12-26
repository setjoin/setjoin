-- Invoker helper for the two scoped worker readers. An absent owner is
-- admissible only for an actual room or equipment calendar.
CREATE OR REPLACE FUNCTION public.calendar_availability_visible(
  p_viewer_id bigint, p_target_mailbox_id bigint, p_calendar_id bigint, p_gate boolean
) RETURNS boolean LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public AS $$
BEGIN
  RETURN EXISTS (
    SELECT 1 FROM public.mailboxes m
    LEFT JOIN public.users u ON u.id = m.user_id
    WHERE m.id = p_target_mailbox_id AND m.enabled
      AND public.mailbox_lifecycle_access_allowed(m.id)
      AND (EXISTS (
        SELECT 1 FROM public.calendars c
         WHERE c.mailbox_id = m.id AND c.resource_type IN ('room','equipment')
           AND (c.id = p_calendar_id OR (p_calendar_id IS NULL AND m.user_id IS NULL))
      ) OR (
        u.enabled AND m.type = 'personal' AND m.is_primary AND (p_viewer_id = u.id OR NOT m.hidden_from_gal)
        AND EXISTS (SELECT 1 FROM public.calendars c WHERE c.mailbox_id = m.id
                     AND c.resource_type = 'personal' AND (p_calendar_id IS NULL OR c.id = p_calendar_id))
        AND NOT public.is_guest_account(u.id)
        AND public.check_user_app_entitlement(u.id, 'calendar')
        AND (p_viewer_id = u.id OR CASE
          -- Defaults and the primary grant do not authorize a named secondary.
          WHEN p_calendar_id IS NULL OR p_calendar_id = (
            SELECT c.id FROM public.calendars c WHERE c.mailbox_id = m.id
             ORDER BY c.is_default DESC, c.id LIMIT 1)
          THEN NOT p_gate OR public.calendar_effective_acl(p_viewer_id, u.id) IN ('freebusy','read','write','admin')
          ELSE EXISTS (SELECT 1 FROM public.calendar_acls a
                        WHERE a.calendar_id = p_calendar_id AND a.user_id = p_viewer_id
                          AND a.permission IN ('freebusy','read','write','admin'))
        END)
      ))
  );
END;
$$;

REVOKE ALL ON FUNCTION public.calendar_availability_visible(bigint,bigint,bigint,boolean) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.calendar_availability_visible(bigint,bigint,bigint,boolean) TO setjoin_worker;
