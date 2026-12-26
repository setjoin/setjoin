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
        u.enabled AND m.type = 'personal' AND m.is_primary AND NOT m.hidden_from_gal
        AND EXISTS (SELECT 1 FROM public.calendars c WHERE c.mailbox_id = m.id
                     AND c.resource_type = 'personal' AND (p_calendar_id IS NULL OR c.id = p_calendar_id))
        AND NOT public.is_guest_account(u.id)
        AND public.check_user_app_entitlement(u.id, 'calendar')
        AND (NOT p_gate OR p_viewer_id = u.id OR (p_viewer_id IS NOT NULL AND
             public.calendar_effective_acl(p_viewer_id, u.id) IN ('freebusy','read','write','admin')))
      ))
  );
END;
$$;

REVOKE ALL ON FUNCTION public.calendar_availability_visible FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.calendar_availability_visible TO setjoin_worker;
