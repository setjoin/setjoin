-- V035 replacements for the JMAP invitation path. Install these together
-- with the create reducer so the queue sees the same delegation evidence.
-- Finalize each creation from its own stored organizer and delegate evidence.
-- The two organizer parameters remain for callers using the original signature.
CREATE OR REPLACE FUNCTION public.calendar_finalize_create_invites(
  p_mailbox_id bigint, p_created_event_ids bigint[],
  p_organizer_email text, p_organizer_name text DEFAULT ''
) RETURNS SETOF jsonb LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
  SELECT jsonb_build_object(
    'eventId', e.id::text, 'calendarId', c.id::text, 'uid', e.uid,
    'title', e.title, 'description', e.description, 'location', e.location,
    'start', to_char(e.start_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
    'end', to_char(e.end_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
    'allDay', e.all_day, 'timezone', e.timezone, 'status', e.status,
    'sequence', e.sequence, 'rrule', e.rrule, 'method', 'REQUEST',
    'organizerEmail', e.organizer_email, 'organizerName', COALESCE(e.organizer_name,''),
    'sentBy', delegation.details->>'sentBy', 'attendees', roster.attendees)
  FROM unnest(p_created_event_ids) WITH ORDINALITY AS created(id, ord)
  JOIN public.calendar_events e ON e.id = created.id
  JOIN public.calendars c ON c.id = e.calendar_id AND c.mailbox_id = p_mailbox_id
  JOIN public.mailboxes m ON m.id = c.mailbox_id AND m.enabled
  LEFT JOIN LATERAL (
    SELECT l.details FROM public.mailbox_audit_log l
     WHERE l.mailbox_id = p_mailbox_id AND l.occurred_at >= e.created_at
       AND l.action = 'calendar_delegated_create'
       AND (l.actor_user_id = NULLIF(current_setting('app.current_user_id',true),'')::bigint
            OR (public.rls_caller_is_privileged() AND NULLIF(current_setting('app.current_user_id',true),'') IS NULL))
       AND l.details @> jsonb_build_object('calendarId', c.id, 'eventId', e.id,
                                         'organizerEmail', e.organizer_email)
     ORDER BY l.occurred_at DESC, l.id DESC LIMIT 1
  ) delegation ON true
  CROSS JOIN LATERAL (
    SELECT jsonb_agg(jsonb_build_object(
      'email', a.email, 'name', a.name, 'role', a.role,
      'participationStatus', a.status, 'expectReply', a.rsvp
    ) ORDER BY a.id) AS attendees
    FROM public.event_attendees a WHERE a.event_id = e.id
    HAVING bool_or(lower(a.email) <> lower(e.organizer_email))
  ) roster
  WHERE e.is_meeting AND e.recurrence_override IS NULL
    AND (delegation.details IS NOT NULL OR (
      lower(e.organizer_email) = lower(m.email)
      AND (m.user_id = NULLIF(current_setting('app.current_user_id',true),'')::bigint
           OR public.rls_caller_is_privileged())))
  ORDER BY created.ord;
$$;

REVOKE ALL ON FUNCTION public.calendar_finalize_create_invites(bigint,bigint[],text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.calendar_finalize_create_invites(bigint,bigint[],text,text) TO setjoin_app, setjoin_worker;
