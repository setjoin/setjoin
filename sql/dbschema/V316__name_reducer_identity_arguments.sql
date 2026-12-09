-- PostgreSQL binds names as part of a routine's SQL call interface. A rename
-- requires a new routine OID. Keep RESTRICT, metadata, role grants and the
-- version stamp in one statement for both the release CLI and psql.
DO $migration$
DECLARE
  signatures CONSTANT text[] := ARRAY[
    'public.calendar_free_busy(bigint,bigint[],timestamptz,timestamptz)',
    'public.calendar_free_busy_multi(bigint,bigint[],timestamptz,timestamptz)',
    'public.record_tou_acceptance(bigint,bigint,integer,inet)'
  ];
  prior pg_catalog.pg_proc%ROWTYPE;
  routine regprocedure;
  owners name[];
  comments text[];
  expected_acls text[];
  needs_drop boolean[];
  required_roles name[];
  expected aclitem[];
  actual aclitem[];
  grant_worker_create boolean;
  i integer;
BEGIN
  -- Reload and post-migration provisioning grant the runtime roles EXECUTE.
  -- Refuse custom ACLs before any drop, including an explicit runtime denial,
  -- a delegation with grant option or a grant from a different grantor.
  FOR i IN 1..array_length(signatures,1) LOOP
    routine := to_regprocedure(signatures[i]);
    SELECT * INTO prior FROM pg_catalog.pg_proc WHERE oid = routine;
    IF i <= 2 THEN
      owners[i] := 'setjoin_worker';
      required_roles := ARRAY['setjoin_app','setjoin_owner','setjoin_worker'];
    ELSE
      owners[i] := COALESCE(pg_get_userbyid(prior.proowner), current_user);
      required_roles := ARRAY['setjoin_app'::name,'setjoin_worker'::name,owners[i]];
    END IF;
    SELECT array_agg(makeaclitem(r.oid, owners[i]::regrole, 'EXECUTE', false))
      INTO expected FROM pg_catalog.pg_roles r WHERE r.rolname = ANY(required_roles);
    expected_acls[i] := expected::text;
    IF routine IS NOT NULL THEN
      comments[i] := obj_description(routine,'pg_proc');
      IF pg_get_userbyid(prior.proowner) <> owners[i] THEN
        RAISE EXCEPTION 'V316: reconcile owner of % before migrating', signatures[i];
      END IF;
      actual := COALESCE(prior.proacl, acldefault('f', prior.proowner));
      IF NOT (actual @> expected AND expected @> actual) THEN
        RAISE EXCEPTION 'V316: reconcile EXECUTE privileges of % before migrating', signatures[i];
      END IF;
      IF prior.proargnames[1] IS DISTINCT FROM 'p_account_id'
         AND prior.proargnames[1] IS DISTINCT FROM (CASE WHEN i <= 2 THEN 'p_mailbox_id' ELSE 'p_user_id' END) THEN
        RAISE EXCEPTION 'V316: unexpected first argument of %', signatures[i];
      END IF;
      needs_drop[i] := prior.proargnames[1] = 'p_account_id';
    END IF;
  END LOOP;

  FOR i IN 1..array_length(signatures,1) LOOP
    IF needs_drop[i] THEN
      EXECUTE format('DROP FUNCTION %s RESTRICT', signatures[i]);
    END IF;
  END LOOP;

CREATE OR REPLACE FUNCTION public.calendar_free_busy(
  p_mailbox_id BIGINT,
  p_user_ids   BIGINT[],
  p_start      TIMESTAMPTZ,
  p_end        TIMESTAMPTZ
) RETURNS JSONB AS $$
DECLARE
  v_result     JSONB := '[]'::JSONB;
  v_uid        BIGINT;
  v_intervals  JSONB;
  v_gate       BOOLEAN;
  v_viewer_uid BIGINT;
  v_owner_uid  BIGINT;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF NOT public.rls_mailbox_in_scope(p_mailbox_id) THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  -- Defaults gate (computed once): ON ⇒ personal targets route through
  -- calendar_effective_acl; OFF ⇒ org-open, byte-identical to the pre-toggle path.
  v_gate := COALESCE((SELECT enabled FROM feature_toggles WHERE key = 'sharing.defaults'), FALSE);
  IF v_gate THEN
    SELECT user_id INTO v_viewer_uid FROM account_scope(p_mailbox_id);
  END IF;

  FOREACH v_uid IN ARRAY p_user_ids
  LOOP
    -- v_uid is a MAILBOX id (see header note). Gate personal owners only.
    IF v_gate THEN
      SELECT user_id INTO v_owner_uid FROM mailboxes WHERE id = v_uid;
      IF v_owner_uid IS NOT NULL
         AND (v_viewer_uid IS NULL
              OR calendar_effective_acl(v_viewer_uid, v_owner_uid) = 'none') THEN
        -- fail-closed (D10): shape preserved, intervals empty.
        v_result := v_result || jsonb_build_object(
          'userId', v_uid::TEXT, 'intervals', '[]'::JSONB);
        CONTINUE;
      END IF;
    END IF;
    -- Busy intervals for this mailbox (recurrence expansion + exception folding
    -- live in the shared calendar_busy_intervals helper).
    v_intervals := calendar_busy_intervals(v_uid, NULL, p_start, p_end);

    v_result := v_result || jsonb_build_object(
      'userId', v_uid::TEXT,
      'intervals', v_intervals
    );
  END LOOP;

  RETURN v_result;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public;

CREATE OR REPLACE FUNCTION public.calendar_free_busy_multi(
    p_mailbox_id BIGINT,
    p_cal_ids    BIGINT[],
    p_start      TIMESTAMPTZ,
    p_end        TIMESTAMPTZ
) RETURNS JSONB AS $$
DECLARE
    v_result     JSONB := '[]'::JSONB;
    v_cal_id     BIGINT;
    v_user_id    BIGINT;
    v_email      TEXT;
    v_intervals  JSONB;
    v_type       TEXT;
    v_cal        RECORD;
    v_gate       BOOLEAN;
    v_viewer_uid BIGINT;
BEGIN
    IF NOT public.rls_caller_is_privileged() THEN
        IF NOT public.rls_mailbox_in_scope(p_mailbox_id) THEN
            RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
        END IF;
    END IF;

    -- Defaults gate (computed once; see header). OFF ⇒ org-open, byte-identical.
    v_gate := COALESCE((SELECT enabled FROM feature_toggles WHERE key = 'sharing.defaults'), FALSE);
    -- Verify the caller is a real account. p_mailbox_id is the caller's primary
    -- MAILBOX id (parseAccountID — never a users.id; see ADR-003),
    -- so this is a mailbox-existence check, mirroring calendar_free_busy's siblings
    -- (calendar_check_conflict / calendar_book_resource). A `users WHERE id =
    -- p_mailbox_id` predicate would match zero rows in production (user_id !=
    -- mailbox_id) and spuriously raise — silently breaking batch free/busy.
    PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Calendar not found' USING ERRCODE = 'BZ001';
    END IF;
    IF v_gate THEN
        SELECT user_id INTO v_viewer_uid FROM account_scope(p_mailbox_id);
    END IF;

    FOREACH v_cal_id IN ARRAY p_cal_ids
    LOOP
        -- Resolve calendar: can be a user's default calendar (mailbox_id) or a resource calendar
        SELECT c.id, c.mailbox_id, c.resource_type, c.name
        INTO v_cal
        FROM calendars c
        WHERE c.id = v_cal_id;

        IF NOT FOUND THEN
            -- Skip unknown calendar IDs
            CONTINUE;
        END IF;

        -- Get email and user_id for the mailbox owner (always via v_cal.mailbox_id,
        -- never mixing calendar_id with mailbox_id; LEFT JOIN covers ownerless mailboxes)
        SELECT COALESCE(u.email, m.email), u.id INTO v_email, v_user_id
        FROM mailboxes m
        LEFT JOIN users u ON u.id = m.user_id
        WHERE m.id = v_cal.mailbox_id;

        -- Determine entity type
        IF v_cal.resource_type = 'room' OR v_cal.resource_type = 'equipment' THEN
            v_type := v_cal.resource_type;
            v_email := COALESCE(v_email, v_cal.name || '@resources');
        ELSE
            v_type := 'user';
        END IF;

        -- Defaults gate (ON only): a personal owner the viewer resolves to
        -- 'none' for yields an empty interval list, fail-closed (D10).
        IF v_gate AND v_type = 'user' AND v_user_id IS NOT NULL
           AND (v_viewer_uid IS NULL
                OR calendar_effective_acl(v_viewer_uid, v_user_id) = 'none') THEN
            v_result := v_result || jsonb_build_object(
                'entity_id', v_cal_id::TEXT,
                'email', COALESCE(v_email, ''),
                'type', v_type,
                'intervals', '[]'::JSONB
            );
            CONTINUE;
        END IF;

        -- Busy intervals for this calendar (recurrence expansion + exception
        -- folding live in the shared calendar_busy_intervals helper).
        v_intervals := calendar_busy_intervals(NULL, v_cal_id, p_start, p_end);

        -- Append to result
        v_result := v_result || jsonb_build_object(
            'entity_id', v_cal_id::TEXT,
            'email', COALESCE(v_email, ''),
            'type', v_type,
            'intervals', v_intervals
        );
    END LOOP;

    RETURN v_result;
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public;

CREATE OR REPLACE FUNCTION public.record_tou_acceptance(
  p_user_id bigint,
  p_tou_id     bigint,
  p_version    int,
  p_source_ip  inet
) RETURNS void AS $$
DECLARE
  v_current_version int;
  v_enabled         boolean;
BEGIN
  SELECT version, enabled INTO v_current_version, v_enabled
    FROM public.terms_of_use WHERE id = p_tou_id;

  IF v_current_version IS NULL THEN
    RAISE EXCEPTION 'terms_of_use % not found', p_tou_id
      USING ERRCODE = 'BZ102',
            HINT    = 'the ToU document does not exist; reload the pending-terms list';
  END IF;
  IF v_enabled IS NOT TRUE THEN
    RAISE EXCEPTION 'terms_of_use % is disabled', p_tou_id
      USING ERRCODE = 'BZ102',
            HINT    = 'a disabled ToU cannot be accepted';
  END IF;
  IF p_version <> v_current_version THEN
    RAISE EXCEPTION 'stale ToU version % (current %)', p_version, v_current_version
      USING ERRCODE = 'BZ102',
            HINT    = 're-render the current ToU text and accept the current version';
  END IF;

  -- R2: user_id always from the auth parameter, never from request body.
  -- R3: ON CONFLICT key (user_id, tou_id) scopes the implicit UPDATE to the owner.
  INSERT INTO public.terms_of_use_acceptance (user_id, tou_id, version, accepted_at, source_ip)
  VALUES (p_user_id, p_tou_id, v_current_version, now(), p_source_ip)
  ON CONFLICT (user_id, tou_id)
  DO UPDATE SET version     = EXCLUDED.version,
                accepted_at = EXCLUDED.accepted_at,
                source_ip   = EXCLUDED.source_ip;
END;
$$ LANGUAGE plpgsql VOLATILE;

  -- PG15+ requires CREATE on the containing schema for ownership transfer.
  -- The conditional grant and its revocation share this DO transaction.
  grant_worker_create := NOT has_schema_privilege('setjoin_worker', 'public', 'CREATE');
  IF grant_worker_create THEN
    GRANT CREATE ON SCHEMA public TO setjoin_worker;
  END IF;
  FOR i IN 1..array_length(signatures,1) LOOP
    routine := signatures[i]::regprocedure;
    IF i <= 2 THEN
      PERFORM public.apply_worker_ownership(routine);
    ELSE
      EXECUTE format('ALTER FUNCTION %s OWNER TO %I', signatures[i], owners[i]);
      EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', signatures[i]);
      EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO setjoin_app, setjoin_worker', signatures[i]);
    END IF;
    IF comments[i] IS NOT NULL THEN
      EXECUTE format('COMMENT ON FUNCTION %s IS %L', signatures[i], comments[i]);
    END IF;
    -- Reject unexpected creation-time default privileges as well.
    SELECT COALESCE(proacl, acldefault('f',proowner)) INTO actual
      FROM pg_catalog.pg_proc WHERE oid = routine;
    expected := expected_acls[i]::aclitem[];
    IF NOT (actual @> expected AND expected @> actual) THEN
      RAISE EXCEPTION 'V316: unexpected replacement ACL for %', signatures[i];
    END IF;
  END LOOP;
  IF grant_worker_create THEN
    REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
  END IF;
  INSERT INTO public.schema_migrations(version,applied_at) VALUES (316,now())
  ON CONFLICT (version) DO NOTHING;
END
$migration$;
