-- V023 (Drive #1528). The migration runner owns the transaction.
DO $preflight$
DECLARE
    v_owner oid := current_user::regrole;
BEGIN
    IF current_user <> session_user OR current_user IN ('setjoin_app', 'setjoin_worker') THEN
        RAISE EXCEPTION 'V023 direct migration login required';
    END IF;
    IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
       NOT BETWEEN 1 AND 5000 THEN
        PERFORM pg_catalog.set_config('lock_timeout', '5s', true);
    END IF;
    IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21840)
       OR NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21850) THEN
        RAISE EXCEPTION 'V023 operator lock unavailable';
    END IF;
    LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
    IF pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
           IS DISTINCT FROM 'setjoin.schema.v1.771'
       OR (SELECT pg_catalog.array_agg(version ORDER BY version) FROM public.schema_migrations)
           IS DISTINCT FROM ARRAY[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22]
       OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
           WHERE oid = 'public.schema_migrations'::regclass AND relkind = 'r' AND relowner = v_owner) THEN
        RAISE EXCEPTION 'V023 requires the owned standard V022 prefix';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_app'
                     AND NOT (rolsuper OR rolbypassrls OR rolcreaterole))
       OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_worker'
                        AND rolbypassrls AND NOT rolsuper)
       OR NOT pg_catalog.pg_has_role(current_user, 'setjoin_worker', 'USAGE')
       OR NOT pg_catalog.pg_has_role(current_user, 'setjoin_worker', 'SET')
       OR pg_catalog.has_schema_privilege('setjoin_worker', 'public', 'CREATE')
       OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_worker', 'MEMBER')
       OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_owner', 'MEMBER') THEN
        RAISE EXCEPTION 'V023 isolated runtime roles required';
    END IF;
    IF current_user <> 'setjoin_owner' THEN
        IF (SELECT pg_catalog.count(*) FROM pg_catalog.pg_class
            WHERE oid IN ('public.users'::regclass, 'public.mailboxes'::regclass)
              AND relkind IN ('r', 'p') AND relowner = v_owner) <> 2 THEN
            RAISE EXCEPTION 'V023 fresh owned catalog required';
        END IF;
        IF pg_catalog.row_security_active('public.users'::regclass)
           OR pg_catalog.row_security_active('public.mailboxes'::regclass) THEN
            RAISE EXCEPTION 'V023 unrestricted bootstrap visibility required';
        END IF;
        LOCK TABLE public.users, public.mailboxes IN SHARE MODE;
        IF EXISTS (SELECT 1 FROM public.users) OR EXISTS (SELECT 1 FROM public.mailboxes) THEN
            RAISE EXCEPTION 'V023 empty bootstrap required';
        END IF;
    ELSE
        IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                        WHERE oid = v_owner AND rolcanlogin
                          AND NOT (rolsuper OR rolbypassrls OR rolcreatedb)) THEN
            RAISE EXCEPTION 'V023 isolated migration owner required';
        END IF;
    END IF;
    LOCK TABLE public.drive_file_versions IN ACCESS EXCLUSIVE MODE;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
                   WHERE oid = 'public.drive_file_versions'::regclass AND relowner = v_owner
                     AND relrowsecurity AND relforcerowsecurity) THEN
        RAISE EXCEPTION 'V023 requires owned FORCE RLS Drive versions';
    END IF;
END;
$preflight$;

ALTER TABLE public.drive_file_versions
  ADD COLUMN IF NOT EXISTS delete_protected boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS delete_protected_by bigint REFERENCES public.users(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS delete_protected_at timestamptz,
  ADD CONSTRAINT drive_file_versions_delete_protection_check CHECK (
    (delete_protected AND delete_protected_at IS NOT NULL)
    OR (NOT delete_protected AND delete_protected_by IS NULL AND delete_protected_at IS NULL)
  );
CREATE INDEX drive_file_versions_delete_protected_by_idx ON public.drive_file_versions(delete_protected_by);

-- Resolve the legacy unqualified reducer names in public for this transaction.
SELECT pg_catalog.set_config('search_path', 'public', true);

-- Source: sql/reducers/drive_version_can_protect.sql
-- Exclude derived Chat and Meet managers before evaluating ordinary space
-- authority. Owners and active managers can release tags after purge.
CREATE OR REPLACE FUNCTION public.drive_version_can_protect(
  p_user_id bigint, p_space_id bigint, p_file_node_id bigint
) RETURNS boolean LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = pg_catalog, public AS $$
BEGIN
  RETURN EXISTS (
    SELECT 1 FROM public.drive_nodes n
    JOIN public.drive_spaces s ON s.id = n.space_id
    JOIN public.users u ON u.id = p_user_id AND u.enabled
     WHERE n.id = p_file_node_id AND n.space_id = p_space_id AND n.kind = 'file'
       AND (public.rls_caller_is_privileged() OR
            p_user_id = NULLIF(current_setting('app.current_user_id', true), '')::bigint)
       AND NOT public.is_guest_account(p_user_id)
       AND s.chat_channel_id IS NULL AND s.meeting_id IS NULL
       AND public.drive_user_has_space_access(p_user_id, s.id)
       AND (s.owner_user_id = p_user_id OR public.drive_member_role(s.id, p_user_id) = 'manager')
  );
END;
$$;
REVOKE ALL ON FUNCTION public.drive_version_can_protect(bigint,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_version_can_protect(bigint,bigint,bigint)
  TO setjoin_app, setjoin_worker, setjoin_owner;

-- Source: sql/reducers/drive_version_lock_holds.sql
-- Single-file and prune entry points reserve all L3 keys before L5. Batch
-- callers reuse their transaction's set. Triggers only check it, never wait.
CREATE OR REPLACE FUNCTION public.drive_version_lock_holds(
  p_space_id bigint, p_file_node_id bigint DEFAULT NULL, p_verify_only boolean DEFAULT false
) RETURNS bigint LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  v_channel bigint;
  v_plan jsonb;
  v_trigger boolean := pg_trigger_depth() > 0;
BEGIN
  IF NOT public.rls_caller_is_privileged() AND NOT v_trigger THEN
    RAISE EXCEPTION 'Drive maintenance role required' USING ERRCODE='42501';
  END IF;
  SELECT s.chat_channel_id INTO v_channel FROM public.drive_spaces s
   WHERE s.id = p_space_id AND (public.rls_caller_is_privileged() OR
      public.drive_member_role(s.id, NULLIF(current_setting('app.current_user_id',true),'')::bigint)
        IN ('manager','editor'));
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Drive cleanup scope unavailable' USING ERRCODE='42501';
  END IF;

  IF public.rls_caller_is_privileged() THEN
    v_plan := NULLIF(current_setting('app.drive_cleanup_reserved',true),'')::jsonb;
    IF NOT v_trigger AND NOT p_verify_only AND
       (v_plan->>'xid' IS DISTINCT FROM pg_current_xact_id()::text
        OR NOT COALESCE(v_plan->'spaces' @> jsonb_build_array(p_space_id),false)) THEN
      PERFORM public.drive_cleanup_lock_set(ARRAY[p_space_id], '{}', false);
      v_plan := current_setting('app.drive_cleanup_reserved')::jsonb;
    END IF;
  END IF;

  -- Re-read attachment coverage after waiting. A newly referenced channel
  -- cannot be locked now without inverting the tree/advisory order.
  IF EXISTS (
    WITH channels AS (
      SELECT v_channel AS id WHERE v_channel IS NOT NULL
      UNION
      SELECT m.channel_id FROM public.drive_nodes n
        JOIN public.chat_message_attachments a ON a.file_node_id = n.id
        JOIN public.chat_messages m ON m.id = a.message_id
       WHERE n.space_id = p_space_id AND (p_file_node_id IS NULL OR n.id = p_file_node_id)
    ), required AS (
      SELECT id, hashtext('chat_hold_chan_' || id::text)::bigint AS key FROM channels
    )
    SELECT 1 FROM required r
     WHERE v_plan->>'xid' IS DISTINCT FROM pg_current_xact_id()::text
        OR NOT COALESCE(v_plan->'spaces' @> jsonb_build_array(p_space_id),false)
        OR NOT COALESCE(v_plan->'channels' @> jsonb_build_array(r.id),false)
        OR NOT EXISTS (
          SELECT 1 FROM pg_catalog.pg_locks l
           WHERE l.pid = pg_backend_pid() AND l.locktype = 'advisory'
             AND l.granted AND l.mode = 'ExclusiveLock' AND l.objsubid = 1
             AND l.classid::bigint = ((r.key >> 32) & 4294967295)
             AND l.objid::bigint = (r.key & 4294967295))
  ) THEN
    IF v_trigger THEN
      RAISE EXCEPTION 'Chat cleanup requires prelocked holds' USING ERRCODE='BZ145',
        HINT='{"type":"immutable","detail":"Chat record requires ordered cleanup"}';
    END IF;
    RAISE EXCEPTION 'attachment channels changed during cleanup' USING ERRCODE='40001';
  END IF;
  RETURN v_channel;
END;
$$;

-- Source: sql/reducers/drive_version_protection_state.sql
-- V1 has no separate Drive Legal Hold table. Without a bound or referencing
-- Chat channel only the tag and gxp WORM apply.
CREATE OR REPLACE FUNCTION public.drive_version_protection_state(
  p_space_id bigint, p_created_at timestamptz, p_delete_protected boolean,
  p_file_node_id bigint
) RETURNS TABLE(legal_hold_active boolean, worm_active boolean, effective boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  WITH protections AS (
    SELECT (public.chat_hold_active(s.chat_channel_id) OR EXISTS (
             SELECT 1 FROM public.chat_message_attachments a
             JOIN public.chat_messages m ON m.id = a.message_id
              WHERE a.file_node_id = n.id AND public.chat_hold_active(m.channel_id)
           )) AS held,
           s.classification = 'gxp' AND
             p_created_at + make_interval(days => s.retention_days) > now() AS retained
      FROM public.drive_spaces s
      JOIN public.drive_nodes n ON n.space_id = s.id AND n.id = p_file_node_id
     WHERE s.id = p_space_id
       AND (public.rls_caller_is_privileged()
         OR public.drive_runtime_has_node_capability(
              NULLIF(current_setting('app.current_user_id', true), '')::bigint, n.id, 'read_metadata')
         OR public.drive_version_can_protect(
              NULLIF(current_setting('app.current_user_id', true), '')::bigint, s.id, n.id))
  )
  SELECT held, retained, p_delete_protected OR held OR retained FROM protections
$$;

-- Source: sql/reducers/drive_version_delete_protection_write.sql
-- The app has ordinary editor rights on versions, but no direct tag writes.
-- This narrow worker-owned operation is independently authorized even when
-- invoked directly. It also permits managers to release tags after purge.
CREATE OR REPLACE FUNCTION public.drive_version_delete_protection_write(
  p_user_id bigint, p_version_id bigint, p_protected boolean
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
SET app.drive_protection_write = 'on' AS $$
DECLARE
  v_space bigint;
  v_file bigint;
  v_bound boolean;
  v_before boolean;
  v_created_at timestamptz;
  v_state record;
  v_result jsonb;
BEGIN
  IF p_user_id IS NULL OR (NOT public.rls_caller_is_privileged() AND
     p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint) THEN
    RAISE EXCEPTION 'actor does not match authenticated context' USING ERRCODE = '42501';
  END IF;
  IF public.is_guest_account(p_user_id) THEN
    RAISE EXCEPTION 'version protection forbidden' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"space owner or manager required"}';
  END IF;
  IF p_protected IS NULL THEN
    RAISE EXCEPTION 'deleteProtected is required' USING ERRCODE = 'BZ141',
      HINT='{"type":"invalidArguments","detail":"deleteProtected is required"}';
  END IF;

  -- An organization-wide view permission is not membership, even when
  -- the caller can enumerate spaces. Do not reveal bound version IDs.
  SELECT v.space_id, v.file_node_id INTO v_space, v_file
    FROM public.drive_file_versions v
    JOIN public.drive_spaces s ON s.id = v.space_id
    JOIN public.users u ON u.id = p_user_id AND u.enabled
   WHERE v.id = p_version_id
     AND (public.drive_member_role(s.id,p_user_id) IS NOT NULL OR
          (s.chat_channel_id IS NULL AND s.meeting_id IS NULL AND s.owner_user_id = p_user_id));
  IF NOT FOUND THEN
    -- Never disclose existence across the app's visibility boundary.
    IF p_version_id IS NULL OR p_version_id <= 0 OR (public.rls_caller_is_privileged()
       AND NOT EXISTS (SELECT 1 FROM public.drive_file_versions v
                        WHERE v.id = p_version_id AND public.rls_caller_is_privileged())) THEN
      RAISE EXCEPTION 'version not found' USING ERRCODE='BZ139',
        HINT='{"type":"notFound","detail":"version not found"}';
    END IF;
    RAISE EXCEPTION 'version protection forbidden' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"space owner or manager required"}';
  END IF;
  PERFORM public.drive_tree_lock(v_space);
  SELECT s.chat_channel_id IS NOT NULL OR s.meeting_id IS NOT NULL INTO v_bound
    FROM public.drive_spaces s JOIN public.users u ON u.id = p_user_id AND u.enabled
   WHERE s.id = v_space AND (public.drive_member_role(s.id,p_user_id) IS NOT NULL OR
         (s.chat_channel_id IS NULL AND s.meeting_id IS NULL AND s.owner_user_id = p_user_id))
   FOR NO KEY UPDATE OF s;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'version protection forbidden' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"space owner or manager required"}';
  END IF;
  IF v_bound THEN
    RAISE EXCEPTION 'immutable record via Drive' USING ERRCODE='BZ175',
      HINT='{"type":"forbidden","detail":"Chat and Meet spaces manage their own records"}';
  END IF;
  IF NOT public.drive_version_can_protect(p_user_id, v_space, v_file) THEN
    RAISE EXCEPTION 'version protection forbidden' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"space owner or manager required"}';
  END IF;

  SELECT v.delete_protected INTO v_before FROM public.drive_file_versions v
   WHERE v.id = p_version_id AND v.space_id = v_space AND v.file_node_id = v_file
     AND public.drive_version_can_protect(p_user_id, v.space_id, v.file_node_id)
   FOR NO KEY UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'version protection forbidden' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"space owner or manager required"}';
  END IF;

  UPDATE public.drive_file_versions v
     SET delete_protected = p_protected,
         delete_protected_by = CASE WHEN p_protected THEN p_user_id END,
         delete_protected_at = CASE WHEN p_protected THEN now() END
   WHERE v.id = p_version_id AND v.space_id = v_space AND v.file_node_id = v_file
     AND public.drive_version_can_protect(p_user_id, v.space_id, v.file_node_id)
  RETURNING v.created_at INTO v_created_at;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'version protection forbidden' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"space owner or manager required"}';
  END IF;

  SELECT * INTO STRICT v_state FROM public.drive_version_protection_state(
    v_space, v_created_at, p_protected, v_file);
  v_result := jsonb_build_object('versionId', p_version_id, 'deleteProtected', p_protected,
    'legalHoldActive', v_state.legal_hold_active, 'wormActive', v_state.worm_active,
    'effectiveDeleteProtected', v_state.effective);
  PERFORM public.drive_access_audit(p_user_id, v_space, 'version.delete_protection.set',
    'version', p_version_id, jsonb_build_object('deleteProtected', v_before), v_result, NULL, NULL);
  PERFORM public.drive_notify_change(v_space, v_file, 'update');
  RETURN v_result;
END;
$$;

-- Source: sql/reducers/trg_chat_member_case_hold_fn.sql
CREATE OR REPLACE FUNCTION public.trg_chat_member_case_hold_fn() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public'
    AS $$
DECLARE
  v_hold RECORD;
BEGIN
  -- The BEFORE arm precedes the membership FK's channel KEY SHARE.
  -- Only AFTER a real insert may we extend coverage and write hold.set.
  IF TG_WHEN = 'BEFORE' THEN
    PERFORM pg_advisory_xact_lock(hashtext('chat_hold_user_' || NEW.user_id::text));
    PERFORM pg_advisory_xact_lock(hashtext('chat_hold_chan_' || NEW.channel_id::text));
    RETURN NEW;
  END IF;
  FOR v_hold IN
    SELECT id, case_id FROM public.chat_case_holds
     WHERE custodian_user_id = NEW.user_id AND released_at IS NULL
  LOOP
    INSERT INTO public.chat_case_hold_channels (hold_id, channel_id, source)
    VALUES (v_hold.id, NEW.channel_id, 'join')
    ON CONFLICT DO NOTHING;
    IF FOUND THEN
      PERFORM public.chat_access_audit(NULL, NEW.channel_id, 'hold.set', 'channel',
        NEW.channel_id, NULL,
        jsonb_build_object('caseId', v_hold.case_id, 'holdId', v_hold.id,
                           'scope', 'custodian', 'source', 'join'),
        NULL, NULL);
    END IF;
  END LOOP;
  RETURN NEW;
END $$;

-- Source: sql/reducers/chat_case_hold_set.sql
-- chat_case_hold_set.sql — Chat A4b Task 2: durable case/custodian hold (L3/L4).
--
-- Scope: EXACTLY ONE of p_custodian_user_id / p_channel_id (BZ197 otherwise).
-- Coverage (L4): materialized into chat_case_hold_channels at set time —
-- current memberships UNION channels the custodian AUTHORED in (covers
-- pre-hold departures/offboarding) — and grown by the V127 join trigger.
-- NEVER pruned on leave. Both-miss race: this reducer takes
-- pg_advisory_xact_lock(hashtext('chat_hold_user_' || custodian)) BEFORE the
-- snapshot; the join trigger takes the same lock before its hold lookup.
-- Channel-scoped sets serialize on their own channel key so two identical
-- concurrent sets resolve to one row + one idempotent return, not a 23505.
-- Idempotent re-set of an identical ACTIVE hold returns the existing id, no
-- new acts. One hold.set act per newly-covered channel
-- (payload {caseId, holdId, scope}).
-- Authorization is route-declared (chat.compliance_manage + admin_can_reach,
-- Task 5); p_admin_user_id is audit provenance only.
CREATE OR REPLACE FUNCTION chat_case_hold_set(
  p_admin_user_id BIGINT, p_case_id BIGINT,
  p_custodian_user_id BIGINT, p_channel_id BIGINT, p_reason TEXT
) RETURNS BIGINT
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  v_status  TEXT;
  v_hold_id BIGINT;
  v_channels bigint[];
  v_channel bigint;
BEGIN
  IF NOT COALESCE((SELECT enabled FROM feature_toggles WHERE key = 'feature.chat_compliance'), FALSE) THEN
    RAISE EXCEPTION 'chat compliance is disabled' USING ERRCODE='BZ197',
      HINT='{"type":"invalidArguments","detail":"compliance disabled"}';
  END IF;
  IF (p_custodian_user_id IS NULL) = (p_channel_id IS NULL) THEN
    RAISE EXCEPTION 'exactly one of custodian or channel scope is required'
      USING ERRCODE='BZ197',
            HINT='{"type":"invalidArguments","detail":"exactly one of custodianUserId or channelId"}';
  END IF;
  IF coalesce(btrim(p_reason), '') = '' THEN
    RAISE EXCEPTION 'hold requires a reason' USING ERRCODE='BZ197',
      HINT='{"type":"invalidArguments","detail":"reason is required"}';
  END IF;
  SELECT status INTO v_status FROM ediscovery_cases WHERE id = p_case_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'case % not found', p_case_id USING ERRCODE='BZ197',
      HINT='{"type":"invalidArguments","detail":"case not found"}';
  END IF;
  IF v_status <> 'active' THEN
    RAISE EXCEPTION 'case % is not open', p_case_id USING ERRCODE='BZ198',
      HINT='{"type":"stateMismatch","detail":"case is not open"}';
  END IF;
  IF p_channel_id IS NOT NULL
     AND NOT EXISTS (SELECT 1 FROM chat_channels WHERE id = p_channel_id) THEN
    RAISE EXCEPTION 'channel % not found', p_channel_id USING ERRCODE='BZ197',
      HINT='{"type":"invalidArguments","detail":"channel not found"}';
  END IF;

  -- Serialize the custodian snapshot with membership and release at L1.
  IF p_custodian_user_id IS NOT NULL THEN
    PERFORM pg_advisory_xact_lock(hashtext('chat_hold_user_' || p_custodian_user_id::text));
  ELSE
    PERFORM pg_advisory_xact_lock(hashtext('chat_hold_chan_' || p_channel_id::text));
  END IF;

  SELECT id INTO v_hold_id FROM chat_case_holds
   WHERE case_id = p_case_id AND released_at IS NULL
     AND custodian_user_id IS NOT DISTINCT FROM p_custodian_user_id
     AND channel_id        IS NOT DISTINCT FROM p_channel_id;
  IF FOUND THEN RETURN v_hold_id; END IF;   -- idempotent re-set: existing id, no new acts

  INSERT INTO chat_case_holds (case_id, custodian_user_id, channel_id, reason, created_by)
  VALUES (p_case_id, p_custodian_user_id, p_channel_id, p_reason, p_admin_user_id)
  RETURNING id INTO v_hold_id;

  -- Coverage snapshot: memberships UNION authored channels, or the one
  -- channel for scope B. UNION (not UNION ALL) dedups across the legs.
  -- review F3: the authored-channels leg is index-only on
  -- chat_messages_author_idx (author_id, channel_id) — V128 — so this DISTINCT
  -- scan stays cheap while running INSIDE the txn that holds the custodian's
  -- chat_hold_user_ advisory lock (a full seq scan here would serialize every
  -- concurrent hold-set/join on that custodian behind it).
  v_channels := ARRAY(
    SELECT cm.channel_id FROM chat_channel_members cm
     WHERE p_custodian_user_id IS NOT NULL AND cm.user_id = p_custodian_user_id
    UNION
    SELECT DISTINCT m.channel_id FROM chat_messages m
     WHERE p_custodian_user_id IS NOT NULL AND m.author_id = p_custodian_user_id
    UNION
    SELECT p_channel_id WHERE p_channel_id IS NOT NULL
    ORDER BY channel_id
  );
  -- Freeze the whole set at L3 before any mapping FK takes L4.
  FOREACH v_channel IN ARRAY v_channels LOOP
    PERFORM pg_advisory_xact_lock(hashtext('chat_hold_chan_' || v_channel::text));
  END LOOP;
  FOREACH v_channel IN ARRAY v_channels LOOP
    INSERT INTO chat_case_hold_channels (hold_id, channel_id, source)
    VALUES (v_hold_id, v_channel, 'snapshot')
    ON CONFLICT DO NOTHING;
    PERFORM chat_access_audit(p_admin_user_id, v_channel, 'hold.set', 'channel',
      v_channel, NULL,
      jsonb_build_object('caseId', p_case_id, 'holdId', v_hold_id,
                         'scope', CASE WHEN p_custodian_user_id IS NULL
                                       THEN 'channel' ELSE 'custodian' END),
      NULL, p_reason);
  END LOOP;

  RETURN v_hold_id;
END;
$$;

-- Source: sql/reducers/chat_case_hold_release.sql
-- chat_case_hold_release.sql — Chat A4b Task 2: case-scoped hold release.
--
-- Release is CASE-SCOPED BY CONSTRUCTION (dissolves A4a's N8 reason-string
-- workaround): a hold row belongs to one case, so releasing it can never
-- drop another case's coverage. A hold.release act is written ONLY for
-- channels losing their LAST active case-hold coverage — a channel still
-- covered by another case's hold gets no act. The A4a boolean arm is NOT
-- consulted: it has its own act stream (chat_channel_set_hold).
-- Coverage rows are KEPT as history — the predicate arm joins
-- released_at IS NULL, so a released hold's rows are inert (spec §5).
-- A second release of the same hold raises BZ197 (spec §6.1) — cleanly:
-- no state change, no duplicate act.
--
-- review F1: the "act only when losing LAST active coverage" NOT EXISTS
-- check is a READ COMMITTED write-skew hazard — two concurrent releases each
-- covering a shared channel can each see the OTHER's release as not-yet-
-- committed, so BOTH conclude "still covered by someone else" and skip the
-- act, losing it entirely. Fixed by taking
-- pg_advisory_xact_lock(hashtext('chat_hold_chan_' || channel_id)) — the
-- SAME per-channel key chat_case_hold_set's channel-scope path takes — BEFORE
-- the release update and coverage check, in channel ID order. Locks last for the releasing
-- transaction's lifetime, so the second releaser to reach a given channel
-- blocks until the first COMMITS, then re-reads with that commit visible
-- (READ COMMITTED re-snapshots per statement) — the true last releaser always
-- sees the correct picture and is the one who writes the act.
CREATE OR REPLACE FUNCTION chat_case_hold_release(
  p_admin_user_id BIGINT, p_hold_id BIGINT, p_reason TEXT
) RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  v_hold RECORD;
  v_peek_custodian bigint;
  v_channels bigint[];
  v_channel bigint;
BEGIN
  IF NOT COALESCE((SELECT enabled FROM feature_toggles WHERE key = 'feature.chat_compliance'), FALSE) THEN
    RAISE EXCEPTION 'chat compliance is disabled' USING ERRCODE='BZ197',
      HINT='{"type":"invalidArguments","detail":"compliance disabled"}';
  END IF;
  SELECT h.custodian_user_id INTO v_peek_custodian
    FROM public.chat_case_holds h WHERE h.id = p_hold_id;
  IF v_peek_custodian IS NOT NULL THEN
    PERFORM pg_advisory_xact_lock(hashtext('chat_hold_user_' || v_peek_custodian::text));
  END IF;
  SELECT * INTO v_hold FROM chat_case_holds WHERE id = p_hold_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'hold % not found', p_hold_id USING ERRCODE='BZ197',
      HINT='{"type":"invalidArguments","detail":"hold not found"}';
  END IF;
  IF v_hold.custodian_user_id IS DISTINCT FROM v_peek_custodian THEN
    RAISE EXCEPTION 'hold custodian changed during release' USING ERRCODE='40001';
  END IF;
  IF v_hold.released_at IS NOT NULL THEN
    RAISE EXCEPTION 'hold % is already released', p_hold_id USING ERRCODE='BZ197',
      HINT='{"type":"invalidArguments","detail":"hold already released"}';
  END IF;

  -- L1 excludes concurrent custodian joins. L2 stabilizes the hold, then
  -- take every L3 in order before publishing the release or auditing it.
  v_channels := ARRAY(SELECT hc.channel_id FROM public.chat_case_hold_channels hc
                       WHERE hc.hold_id = p_hold_id ORDER BY hc.channel_id);
  FOREACH v_channel IN ARRAY v_channels LOOP
    PERFORM pg_advisory_xact_lock(hashtext('chat_hold_chan_' || v_channel::text));
  END LOOP;
  UPDATE chat_case_holds
     SET released_at = now(), released_by = p_admin_user_id
   WHERE id = p_hold_id AND released_at IS NULL
     AND custodian_user_id IS NOT DISTINCT FROM v_peek_custodian;

  -- hold.release act per channel losing its LAST active case-hold coverage.
  -- (p_hold_id is already stamped released above, and the NOT EXISTS
  -- excludes it explicitly anyway — belt and braces.) F1: per-channel
  -- advisory lock, ORDER BY channel_id so every concurrent release acquires
  -- the same channels in the same order (no lock-order deadlock), taken
  -- BEFORE the coverage check so the true last releaser sees a fully
  -- committed picture.
  -- ponytail: one advisory lock per covered channel, ALL held to commit — an
  -- org-wide custodian hold spanning thousands of channels pressures the
  -- shared lock table (max_locks_per_transaction sizing). Rare admin op;
  -- batch the loop by channel ranges if a deployment ever hits it.
  FOREACH v_channel IN ARRAY v_channels LOOP
    IF NOT EXISTS (SELECT 1
                     FROM chat_case_hold_channels hc2
                     JOIN chat_case_holds h2 ON h2.id = hc2.hold_id
                                            AND h2.released_at IS NULL
                    WHERE hc2.channel_id = v_channel
                      AND hc2.hold_id <> p_hold_id) THEN
      PERFORM chat_access_audit(p_admin_user_id, v_channel, 'hold.release', 'channel',
        v_channel,
        jsonb_build_object('caseId', v_hold.case_id, 'holdId', p_hold_id),
        NULL, NULL, p_reason);
    END IF;
  END LOOP;
END;
$$;

-- Source: sql/reducers/chat_channel_set_hold.sql
-- chat_channel_set_hold.sql — Chat A4a Task 5: legal hold set/release.
--
-- SECURITY DEFINER + apply_worker_ownership: chat_channels has no UPDATE
-- policy (V119 FORCE-RLS, deny-by-default is the correct fail-closed
-- interim — Global Constraints), so an invoker-rights UPDATE would match 0
-- rows and surface as a bogus "channel missing" (the recurring
-- DEFINER-under-FORCE-RLS trap). Authorization is route-declared
-- (chat.compliance_manage, Task 11a) — this reducer takes the admin id for
-- audit provenance only.
--
-- Hold beats retention/WORM BY CONSTRUCTION: this reducer only flips the
-- legal_hold/legal_hold_reason columns chat_hold_active() (Task 1 §B) reads;
-- the actual destruction-blocking is the V126 trg_chat_message_hold_fn
-- trigger, which this reducer never touches.
--
-- The reason is LOAD-BEARING, not a label (N8): there is exactly ONE
-- legal_hold boolean + ONE legal_hold_reason column per channel, so a naive
-- release could clobber a hold placed for a different matter.
--   SET on an already-held channel with a DIFFERENT reason -> BZ195, never
--   silently overwritten. Idempotent re-set with the SAME reason is a no-op
--   (no duplicate act).
--   RELEASE is reason-scoped: p_reason is REQUIRED and must equal the
--   channel's current legal_hold_reason, or the call is a silent no-op (not
--   an exception) — an admin releasing case-42 can never drop an
--   independent case-99 hold on the same channel. A blank/NULL release
--   reason -> BZ195.
CREATE OR REPLACE FUNCTION chat_channel_set_hold(
  p_admin_user_id BIGINT, p_channel_id BIGINT, p_on BOOLEAN, p_reason TEXT
) RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  v_held   BOOLEAN;
  v_reason TEXT;
BEGIN
  IF NOT COALESCE((SELECT enabled FROM feature_toggles WHERE key = 'feature.chat_compliance'), FALSE) THEN
    RAISE EXCEPTION 'chat compliance is disabled' USING ERRCODE='BZ195',
      HINT='{"type":"invalidArguments","detail":"compliance disabled"}';
  END IF;

  PERFORM pg_advisory_xact_lock(hashtext('chat_hold_chan_' || p_channel_id::text));
  -- FOR NO KEY UPDATE (FIX 5): without the row lock, two admins first-time-holding
  -- this channel for DIFFERENT matters both read legal_hold=false, both pass
  -- the conflict guard below, and the last writer clobbers the first with no
  -- BZ195. The lock serializes them so the second sees the first's hold and
  -- is rejected.
  SELECT legal_hold, legal_hold_reason INTO v_held, v_reason
    FROM chat_channels WHERE id = p_channel_id FOR NO KEY UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'channel % not found', p_channel_id
      USING ERRCODE='BZ195', HINT='{"type":"invalidArguments","detail":"channel not found"}';
  END IF;

  IF p_on THEN
    IF v_held AND v_reason IS DISTINCT FROM p_reason THEN
      RAISE EXCEPTION 'channel % already held for a different matter', p_channel_id
        USING ERRCODE='BZ195',
              HINT='{"type":"invalidArguments","detail":"channel is already under hold for a different matter"}';
    END IF;
    IF v_held THEN RETURN; END IF;  -- idempotent re-set, same reason: no duplicate act

    UPDATE chat_channels SET legal_hold = true, legal_hold_reason = p_reason WHERE id = p_channel_id;
    PERFORM chat_access_audit(p_admin_user_id, p_channel_id, 'hold.set', 'channel', p_channel_id,
      jsonb_build_object('legalHold', v_held), jsonb_build_object('legalHold', true), NULL, p_reason);
  ELSE
    IF coalesce(btrim(p_reason), '') = '' THEN
      RAISE EXCEPTION 'release requires the matter the hold was placed under'
        USING ERRCODE='BZ195', HINT='{"type":"invalidArguments","detail":"release requires a reason"}';
    END IF;
    IF NOT v_held OR v_reason IS DISTINCT FROM p_reason THEN RETURN; END IF;  -- someone else's case, or not held: silent no-op

    UPDATE chat_channels SET legal_hold = false, legal_hold_reason = NULL WHERE id = p_channel_id;
    PERFORM chat_access_audit(p_admin_user_id, p_channel_id, 'hold.release', 'channel', p_channel_id,
      jsonb_build_object('legalHold', true), jsonb_build_object('legalHold', false), NULL, p_reason);
  END IF;
END;
$$;

-- Source: sql/reducers/chat_channel_create.sql
-- chat_channel_create.sql — channel creation (extracted verbatim from the
-- legacy chat_channel.sql bundle per WP3 one-reducer-per-file; body unchanged
-- except the WP3 audit_write call).
--
-- BZ161 (org-admin chat.channel_creation gate), BZ162 (bad name/visibility),
-- BZ215 (guest door). Meet B1 Task 3: p_system bypasses ONLY the org gate.

CREATE OR REPLACE FUNCTION chat_channel_create(
    p_user_id bigint, p_name text, p_topic text DEFAULT NULL,
    p_visibility text DEFAULT 'public', p_system boolean DEFAULT false
) RETURNS bigint AS $$
DECLARE
    v_id                      bigint;
    v_is_guest                boolean := is_guest_account(p_user_id);
    v_guest_can_post          boolean;
    v_guest_history_from_join boolean;
BEGIN
    -- Guest door (spec P2) remains closed to every user-facing call. Guest G3
    -- permits only the existing internal p_system=true call from
    -- meeting_create, after that reducer has enforced allow_meet_create. No
    -- HTTP route exposes p_system and this carve-out grants no member-add verb.
    IF v_is_guest AND NOT p_system THEN
        RAISE EXCEPTION 'not available to guest accounts'
            USING ERRCODE='BZ215', HINT='{"type":"forbidden","detail":"not available to guest accounts"}';
    END IF;
    IF v_is_guest THEN
        PERFORM pg_advisory_xact_lock(hashtext('chat_hold_user_' || p_user_id::text));
        PERFORM guest_require_grantable(p_user_id);
        SELECT s.can_post, s.history_from_join
          INTO v_guest_can_post, v_guest_history_from_join
          FROM guest_chat_policy_snapshot(p_user_id) s;
    END IF;
    IF NULLIF(btrim(COALESCE(p_name, '')), '') IS NULL THEN
        RAISE EXCEPTION 'channel name required'
            USING ERRCODE='BZ162', HINT='{"type":"invalidArguments","detail":"name required"}';
    END IF;
    IF p_visibility NOT IN ('public', 'private') THEN
        RAISE EXCEPTION 'invalid visibility'
            USING ERRCODE='BZ162', HINT='{"type":"invalidArguments","detail":"visibility must be public|private"}';
    END IF;
    -- any authenticated user may create a channel (grill Q6a) UNLESS the
    -- org has flipped chat.channel_creation OFF (A3 QoL Task 12,
    -- drive.space_creation's shape) — then only an org admin may (BZ161;
    -- ORG-admin semantics here, not channel-admin — see docs/reducer-error-
    -- codes.md's BZ161 raiser note). p_system=true skips this gate entirely
    -- (Meet B1 Task 3): a governance org that restricts channel creation
    -- must never see meeting_create fail with a cryptic chat error.
    IF NOT p_system
       AND NOT COALESCE((SELECT enabled FROM feature_toggles WHERE key = 'chat.channel_creation'), TRUE)
       AND NOT EXISTS (SELECT 1 FROM users WHERE id = p_user_id AND is_local_admin = TRUE) THEN
        RAISE EXCEPTION 'channel creation is restricted to admins'
            USING ERRCODE='BZ161', HINT='{"type":"forbidden","detail":"chat.channel_creation is disabled; org admin required"}';
    END IF;
    -- Pre-allocated id, NO RETURNING: under live FORCE-RLS (native-RLS flip)
    -- INSERT..RETURNING must also pass the SELECT policy, and chat_channels'
    -- read policy is membership-scoped — the creator's member row does not
    -- exist yet at RETURNING time, so a non-public channel create failed with
    -- an RLS violation for every non-BYPASSRLS caller (found live by the B1
    -- webmail-UI gate: meeting_create 500'd through this path). Do NOT add a
    -- created_by arm to the read policy instead — membership is the ONLY
    -- access truth (DES-008/A2), a creator who leaves must lose read.
    v_id := nextval(pg_get_serial_sequence('chat_channels', 'id'));
    INSERT INTO chat_channels (id, kind, name, topic, visibility, created_by)
      OVERRIDING SYSTEM VALUE
      VALUES (v_id, 'channel', p_name, p_topic, p_visibility, p_user_id);
    INSERT INTO chat_channel_members
        (channel_id, user_id, role, can_post, history_floor_seq)
      VALUES (
        v_id, p_user_id, 'owner',
        CASE WHEN v_is_guest THEN v_guest_can_post ELSE NULL END,
        -- A newly-created channel starts at change_seq=0; stamping the same
        -- profile snapshot as chat_member_add preserves the immutable floor.
        CASE WHEN v_is_guest AND v_guest_history_from_join THEN 0 ELSE NULL END
      );
    -- A4a Task 3: founding membership is a member.add act too — "who could
    -- see this channel at time T" is unanswerable without a baseline.
    IF COALESCE((SELECT enabled FROM feature_toggles
                 WHERE key = 'feature.chat_compliance'), FALSE) THEN
        PERFORM chat_access_audit(p_user_id, v_id, 'member.add',
          'member', p_user_id, NULL, jsonb_build_object('userId', p_user_id, 'role', 'owner'), NULL, NULL);
    END IF;

    -- WP3 audit coverage: channel creation is chat authority — a core-tier
    -- admin_audit_log row in the same transaction as the channel + founding
    -- membership.
    PERFORM audit_write(
        p_user_id, 'chat_channel_create', 'chat_channel', v_id,
        NULL,
        jsonb_build_object('name', p_name, 'visibility', p_visibility,
                           'topic', p_topic),
        NULL, NULL, 'core');

    RETURN v_id;
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/chat_dm_open.sql
-- chat_dm_open.sql — DM/group_dm open (extracted verbatim from the legacy
-- chat_channel.sql bundle per WP3 one-reducer-per-file; body unchanged except
-- the WP3 audit_write call on the freshly-created path).
--
-- SECURITY DEFINER + worker-owned (V134 / native-RLS W4 wave): a DM open
-- writes the OTHER founding members' chat_channel_members rows — cross-member
-- inserts no sane invoker-rights WITH CHECK can admit. Self-authorizing:
-- p_user_id is always folded into the member set (R2), the member set IS the
-- channel identity (member_key). Pinned search_path per ARCH-018.

CREATE OR REPLACE FUNCTION chat_dm_open(
    p_user_id bigint, p_other_ids bigint[]
) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    v_all  bigint[];
    v_kind text;
    v_key  text;
    v_id   bigint;
    v_uid  bigint;
    v_channel_change_seq bigint;
    v_guest_can_post boolean;
    v_guest_history_from_join boolean;
    v_is_guest boolean;
    v_caller_is_guest boolean;
BEGIN
    SELECT array_agg(DISTINCT u ORDER BY u) INTO v_all
      FROM unnest(array_append(COALESCE(p_other_ids, '{}'::bigint[]), p_user_id)) u;
    v_caller_is_guest := is_guest_account(p_user_id);
    -- Prelock the distinct sorted roster before any guest FOR SHARE,
    -- matching transfer's custodian-before-satellite order.
    FOREACH v_uid IN ARRAY v_all LOOP
        PERFORM pg_advisory_xact_lock(hashtext('chat_hold_user_' || v_uid::text));
    END LOOP;
    -- Serialize the guest caller itself before policy evaluation or any
    -- founding membership insert. Disable either sweeps a completed DM or
    -- wins first and refuses it; profile updates cannot leave stale policy.
    IF v_caller_is_guest THEN
        PERFORM guest_require_grantable(p_user_id);
    END IF;
    -- Guest G2: the one guest-initiation opening is deliberately narrow.
    -- One predicate binds profile authority, current guest lifecycle, one
    -- shared ordinary channel, and a live local non-guest target. Every deny
    -- is BZ215, including a nonexistent id; no target preflight can become an
    -- identity oracle.
    IF v_caller_is_guest AND NOT (
      array_length(v_all, 1) = 2
      AND guest_dm_policy_allows(p_user_id)
      AND EXISTS (
        SELECT 1
          FROM users target
          JOIN domains target_domain ON target_domain.id = target.domain_id
         WHERE target.id = (
                 SELECT x FROM unnest(v_all) x WHERE x <> p_user_id LIMIT 1)
           AND target.enabled AND target_domain.is_local
           AND NOT is_guest_account(target.id)
           AND EXISTS (
             SELECT 1
               FROM chat_channel_members caller_cm
               JOIN chat_channel_members target_cm
                 ON target_cm.channel_id = caller_cm.channel_id
                AND target_cm.user_id = target.id
               JOIN chat_channels shared_c ON shared_c.id = caller_cm.channel_id
              WHERE caller_cm.user_id = p_user_id
                AND shared_c.kind = 'channel' AND NOT shared_c.is_archived)
      )
    ) THEN
        RAISE EXCEPTION 'not available to guest accounts'
            USING ERRCODE='BZ215', HINT='{"type":"forbidden","detail":"not available to guest accounts"}';
    END IF;
    IF array_length(v_all, 1) IS NULL OR array_length(v_all, 1) < 2 THEN
        RAISE EXCEPTION 'a DM requires at least 2 distinct members'
            USING ERRCODE='BZ162', HINT='{"type":"invalidArguments"}';
    END IF;
    v_kind := CASE WHEN array_length(v_all, 1) = 2 THEN 'dm' ELSE 'group_dm' END;
    v_key  := array_to_string(v_all, ':');

    -- Anti-oracle target validation (BZ170, same code/anti-oracle shape as
    -- chat_channel_join's private-channel check): every OTHER named member
    -- must be a real, enabled user, else a caller could open a "DM" against a
    -- made-up id or a disabled/offboarded account with zero pushback — bare
    -- membership rows for an id nobody can ever answer from. A nonexistent id
    -- and a disabled id raise the IDENTICAL error so neither is distinguishable
    -- from outside (the same anti-oracle posture BZ170 already carries for
    -- channels). p_user_id itself is intentionally NOT re-checked here — by
    -- the time this reducer runs it is always an already-authenticated caller.
    --
    -- C-5: same serialization for DM targets — chat_dm_open is the second
    -- (and last) reducer that inserts membership rows for arbitrary targets.
    -- Placed BEFORE the enabled-target BZ170 check below so a disabled/
    -- expired guest target answers BZ219 (P9's honest "re-invite required")
    -- instead of the generic BZ170; behavior for disabled MEMBER targets is
    -- unchanged, they still hit BZ170 next.
    PERFORM guest_require_grantable(o.uid)
      FROM unnest(COALESCE(p_other_ids, '{}'::bigint[])) o(uid);
    IF EXISTS (
      SELECT 1 FROM unnest(COALESCE(p_other_ids, '{}'::bigint[])) o(uid)
       WHERE NOT EXISTS (SELECT 1 FROM users u WHERE u.id = o.uid AND u.enabled = TRUE)
    ) THEN
        RAISE EXCEPTION 'DM target user not found'
            USING ERRCODE='BZ170', HINT='{"type":"notFound"}';
    END IF;

    -- DB-enforced dedup (H3/F5 — closes the DM-open TOCTOU race): two
    -- concurrent opens for the same member set race on the partial unique
    -- index, not on a lookup-then-insert. The loser's INSERT is a no-op and
    -- it re-selects the winner's row. Plain INSERT..RETURNING (the
    -- chat_space_ensure/meeting_space_ensure shape) — unlike
    -- chat_channel_create above (invoker rights), this reducer is SECURITY
    -- DEFINER owned by setjoin_worker (BYPASSRLS via apply_worker_ownership),
    -- so RETURNING never has to pass the membership-scoped SELECT policy;
    -- the id-preallocation f59bc436 needed under invoker rights is moot here.
    INSERT INTO chat_channels (kind, member_key, created_by)
      VALUES (v_kind, v_key, p_user_id)
      ON CONFLICT (member_key) WHERE kind IN ('dm', 'group_dm') DO NOTHING
      RETURNING id, change_seq INTO v_id, v_channel_change_seq;
    IF v_id IS NULL THEN
        -- lost the race: another concurrent open won it first.
        SELECT id INTO v_id FROM chat_channels
         WHERE member_key = v_key AND kind IN ('dm', 'group_dm');
        RETURN v_id;
    END IF;
    FOREACH v_uid IN ARRAY v_all LOOP
        SELECT s.can_post, s.history_from_join
          INTO v_guest_can_post, v_guest_history_from_join
          FROM guest_chat_policy_snapshot(v_uid) s;
        v_is_guest := FOUND;
        INSERT INTO chat_channel_members
            (channel_id, user_id, role, can_post, history_floor_seq)
          VALUES (
            v_id, v_uid, 'member',
            CASE WHEN v_is_guest THEN v_guest_can_post ELSE NULL END,
            CASE WHEN v_is_guest AND v_guest_history_from_join
                 THEN v_channel_change_seq ELSE NULL END
          );
        -- A4a Task 3: one member.add per founding member (the DM's baseline
        -- membership) — only reached on the freshly-created path above, never
        -- the ON CONFLICT re-select of an existing DM.
        IF COALESCE((SELECT enabled FROM feature_toggles
                     WHERE key = 'feature.chat_compliance'), FALSE) THEN
            PERFORM chat_access_audit(p_user_id, v_id, 'member.add',
              'member', v_uid, NULL, jsonb_build_object('userId', v_uid, 'role', 'member'), NULL, NULL);
        END IF;
    END LOOP;

    -- WP3 audit coverage: a NEWLY-OPENED DM/group_dm is chat authority
    -- (core). The lost-race re-select arm above returned already, so an
    -- open of an existing DM emits no duplicate row (plan contract).
    PERFORM audit_write(
        p_user_id, 'chat_dm_open', 'chat_channel', v_id,
        NULL,
        jsonb_build_object('kind', v_kind, 'member_count', array_length(v_all, 1)),
        NULL, NULL, 'core');
    RETURN v_id;
END;
$$;

-- Source: sql/reducers/guest_account.sql (guest_transfer)
CREATE OR REPLACE FUNCTION guest_transfer(
    p_actor_user_id bigint, p_guest_user_id bigint, p_sponsor_user_id bigint
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    v_old_sponsor bigint;
    v_host_domain bigint;
    v_channel_id bigint;
    v_channels bigint[];
    v_channel_count integer := 0;
    v_space_count integer := 0;
BEGIN
    IF p_actor_user_id IS NULL OR p_guest_user_id IS NULL OR p_sponsor_user_id IS NULL
       OR p_guest_user_id = p_sponsor_user_id THEN
        RAISE EXCEPTION 'guest_transfer: distinct positive ids are required'
            USING ERRCODE='BZ162', HINT='{"type":"invalidArguments"}';
    END IF;

    -- Both identities can participate in concurrent membership operations.
    -- Reserve their L1 keys in ID order, then all owned channels before
    -- acquiring the guest satellite. Recheck the set under the row locks.
    IF NOT guest_admin_can_transfer_to(p_actor_user_id, p_guest_user_id, p_sponsor_user_id) THEN
        RAISE EXCEPTION 'guest or replacement sponsor not found'
            USING ERRCODE='BZ170', HINT='{"type":"notFound"}';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('chat_hold_user_' || least(p_guest_user_id,p_sponsor_user_id)::text));
    PERFORM pg_advisory_xact_lock(hashtext('chat_hold_user_' || greatest(p_guest_user_id,p_sponsor_user_id)::text));
    v_channels := ARRAY(SELECT channel_id FROM chat_channel_members
                         WHERE user_id = p_guest_user_id AND role = 'owner'
                         ORDER BY channel_id);
    FOREACH v_channel_id IN ARRAY v_channels LOOP
        PERFORM pg_advisory_xact_lock(hashtext('chat_hold_chan_' || v_channel_id::text));
    END LOOP;

    -- Global lifecycle order is guest_accounts → users. guest_set_status and
    -- guest_expire_due take the same order, so transfer-vs-disable cannot form
    -- an ABBA deadlock. User rows remain id-ordered for inverse transfers.
    SELECT g.sponsor_user_id, g.host_domain_id
      INTO v_old_sponsor, v_host_domain
      FROM guest_accounts g
     WHERE g.user_id = p_guest_user_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'guest or replacement sponsor not found'
            USING ERRCODE='BZ170', HINT='{"type":"notFound"}';
    END IF;

    PERFORM 1 FROM users
     WHERE id IN (p_guest_user_id, p_sponsor_user_id)
     ORDER BY id FOR NO KEY UPDATE;

    IF NOT EXISTS (
        SELECT 1 FROM users sponsor
         WHERE sponsor.id = p_sponsor_user_id
           AND sponsor.enabled
           AND sponsor.domain_id = v_host_domain
           AND NOT is_guest_account(sponsor.id)
           AND guest_admin_can_transfer_to(
                   p_actor_user_id, p_guest_user_id, p_sponsor_user_id)
    ) THEN
        RAISE EXCEPTION 'guest or replacement sponsor not found'
            USING ERRCODE='BZ170', HINT='{"type":"notFound"}';
    END IF;
    IF v_old_sponsor = p_sponsor_user_id THEN
        RAISE EXCEPTION 'guest_transfer: replacement sponsor is unchanged'
            USING ERRCODE='BZ162', HINT='{"type":"invalidArguments","detail":"replacement sponsor is unchanged"}';
    END IF;

    -- A personal space is a per-user identity object and should be impossible
    -- for a mailbox-less guest. Refuse rather than silently re-home one and
    -- collide with the sponsor's own personal-space unique index.
    IF EXISTS (SELECT 1 FROM drive_spaces
                WHERE owner_user_id = p_guest_user_id AND is_personal) THEN
        RAISE EXCEPTION 'guest_transfer: guest unexpectedly owns a personal Drive space'
            USING ERRCODE='BZ221', HINT='{"type":"conflict"}';
    END IF;

    FOR v_channel_id IN
        SELECT channel_id FROM chat_channel_members
         WHERE user_id = p_guest_user_id AND role = 'owner'
         ORDER BY channel_id FOR UPDATE
    LOOP
        IF NOT (v_channel_id = ANY(v_channels)) THEN
            RAISE EXCEPTION 'guest channel ownership changed' USING ERRCODE='40001';
        END IF;
        INSERT INTO chat_channel_members (channel_id, user_id, role)
        VALUES (v_channel_id, p_sponsor_user_id, 'owner')
        ON CONFLICT (channel_id, user_id) DO UPDATE SET role = 'owner';
        UPDATE chat_channel_members SET role = 'member'
         WHERE channel_id = v_channel_id AND user_id = p_guest_user_id;
        v_channel_count := v_channel_count + 1;
    END LOOP;

    PERFORM 1 FROM drive_spaces
     WHERE owner_user_id = p_guest_user_id
     ORDER BY id FOR UPDATE;
    UPDATE drive_spaces
       SET owner_user_id = p_sponsor_user_id
     WHERE owner_user_id = p_guest_user_id AND NOT is_personal;
    GET DIAGNOSTICS v_space_count = ROW_COUNT;

    UPDATE guest_accounts
       SET sponsor_user_id = p_sponsor_user_id, updated_at = now()
     WHERE user_id = p_guest_user_id;

    PERFORM audit_write(
        p_actor_user_id, 'guest.transfer', 'user', p_guest_user_id,
        jsonb_build_object('sponsorUserId', v_old_sponsor),
        jsonb_build_object('sponsorUserId', p_sponsor_user_id,
                           'channelOwnersTransferred', v_channel_count,
                           'driveSpacesTransferred', v_space_count),
        NULL, NULL, 'core');

    RETURN jsonb_build_object(
        'guestUserId', p_guest_user_id,
        'sponsorUserId', p_sponsor_user_id,
        'channelOwnersTransferred', v_channel_count,
        'driveSpacesTransferred', v_space_count);
END;
$$;

-- Source: sql/reducers/federation_apply_room.sql (federation_apply_room)
CREATE OR REPLACE FUNCTION federation_apply_room(
    p_peer_domain       text,
    p_peer_seq          bigint,
    p_stanza_id         text,
    p_payload           jsonb,
    p_spam_quarantined  boolean DEFAULT false,
    p_spam_reason       text    DEFAULT NULL,
    p_content_type      text    DEFAULT 'application/x-setjoin-room'
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  v_last            bigint;
  v_op              text;
  v_room_id         text;
  v_from_raw        text;
  v_from_addr       text;
  v_body            text;
  v_client_msg_id   text;
  v_channel_id      bigint;
  v_room_hub_domain text;
  v_ch_peer_domain  text;
  v_ch_removed_at   timestamptz;
  v_origin          text;
  v_seq             bigint;
  v_msg_id          bigint;
  v_landed_now      boolean;
  v_relay_payload   jsonb;
  -- Task 5: control-op locals.
  v_existing_hub        text;
  v_existing_channel_id bigint;
  v_contact_raw         text;
  v_contact_addr        text;
  v_contact_user_id     bigint;
  v_title               text;
  v_roster              jsonb;
  v_roster_domains      text[];
  v_domain              text;
  v_state               text;
  v_gap_from            timestamptz;
  v_gap_to              timestamptz;
BEGIN
  -- ══════════════════════════════════════════════════════════════════════
  -- Step 1: exactly-once bookkeeping FIRST, verbatim from
  -- federation_apply_chat — before any content is even parsed.
  -- ══════════════════════════════════════════════════════════════════════
  IF EXISTS (
    SELECT 1 FROM federation_inbox
     WHERE peer_domain = p_peer_domain AND peer_seq = p_peer_seq
  ) THEN
    RETURN 'dup';
  END IF;

  INSERT INTO federation_inbox_cursor (peer_domain) VALUES (p_peer_domain)
    ON CONFLICT (peer_domain) DO NOTHING;

  SELECT last_applied_seq INTO v_last FROM federation_inbox_cursor
    WHERE peer_domain = p_peer_domain FOR UPDATE;

  -- Task 8 Step 2 (the cursor-regression guard) — verbatim from
  -- federation_apply_chat.sql, see that file for the full rationale: once
  -- federation_reap deletes an old federation_inbox row, the PK-EXISTS dup
  -- check above no longer catches a replay of that reaped seq; this guard
  -- closes it so the cursor can never move backward.
  IF p_peer_seq <= v_last THEN
    RETURN 'dup';
  END IF;

  IF p_peer_seq > v_last + 1 THEN
    RAISE EXCEPTION 'federation: sequence gap for peer % — got % expected %',
      p_peer_domain, p_peer_seq, v_last + 1
      USING ERRCODE='BZ202',
            HINT='{"type":"conflict","detail":"sequence gap — replay required"}';
  END IF;

  -- envelope-only inbox row — same rationale as federation_apply_chat: the
  -- body lives in chat_messages, this is a deny-all infra archive, never a
  -- second copy of user content.
  INSERT INTO federation_inbox (peer_domain, peer_seq, stanza_id, content_type, payload)
    VALUES (p_peer_domain, p_peer_seq, p_stanza_id, p_content_type,
            jsonb_build_object('op', p_payload->>'op',
                                'roomId', p_payload->>'roomId',
                                'originDomain', p_payload->>'originDomain',
                                'clientMsgId', p_payload->>'clientMsgId'));

  UPDATE federation_inbox_cursor SET last_applied_seq = p_peer_seq, updated_at = now()
    WHERE peer_domain = p_peer_domain;

  -- (review fold, MINOR #4 — self-federation belt) a stream peer whose OWN
  -- domain is one of this org's own local domains can only mean a
  -- self-federation misconfiguration (this org allow-listed and is now
  -- receiving a stream FROM itself) — reuses the F2 predicate verbatim (the
  -- same "is this a local domain" check every other reducer uses:
  -- classify_focus.sql/deliver_group_vacation.sql/send.sql), placed once
  -- here so it protects every op (message AND every control op) rather than
  -- being duplicated per arm.
  IF EXISTS (SELECT 1 FROM domains WHERE lower(name) = lower(p_peer_domain) AND is_local) THEN
    RAISE NOTICE 'federation: poison — stream peer % is one of this org''s own local domains (self-federation misconfig)',
      p_peer_domain;
    RETURN 'poison';
  END IF;

  -- ══════════════════════════════════════════════════════════════════════
  -- Step 2: op dispatch. Task 4 implements 'message'; Task 5 implements
  -- 'invite'/'remove'/'roster'/'room_revoked' (the spoke-side control-op
  -- arms) below. Any other op is still a poison stub — the seq/cursor
  -- above already committed this call exactly once either way.
  -- ══════════════════════════════════════════════════════════════════════
  v_op := p_payload->>'op';
  IF v_op NOT IN ('message', 'invite', 'remove', 'roster', 'room_revoked') THEN
    RAISE NOTICE 'federation: poison — unknown/unimplemented room op % from peer % seq %',
      v_op, p_peer_domain, p_peer_seq;
    RETURN 'poison';
  END IF;

  -- ══════════════════════════════════════════════════════════════════════
  -- Step 3: scope, per-payload (Q12 apply-side) — poison-shaped, NEVER a
  -- raise (risk 3). Runs for 'message' and the control ops 'invite'/
  -- 'remove'/'roster'. 'room_revoked' SKIPS this — the ONE deliberate skip
  -- (contract section): this org's room scope was just withdrawn, so the
  -- dm-floor advisory that EXPLAINS the revocation must still apply —
  -- running the authorize check here would poison the very frame telling
  -- the user why they're read-only. Keyed on the op, not the content type.
  -- ══════════════════════════════════════════════════════════════════════
  IF v_op <> 'room_revoked' THEN
    BEGIN
      PERFORM federation_peer_authorize(p_peer_domain, 'room');
    EXCEPTION WHEN SQLSTATE 'BZ203' THEN
      RAISE NOTICE 'federation: poison — peer % not authorized at scope room (seq %, op %)',
        p_peer_domain, p_peer_seq, v_op;
      RETURN 'poison';
    END;
  END IF;

  IF v_op = 'message' THEN
    -- ════════════════════════════════════════════════════════════════════
    -- Step 4 (message op): resolve + trust. From here on, every failure is
    -- 'poison'.
    -- ════════════════════════════════════════════════════════════════════
    v_room_id       := NULLIF(btrim(p_payload->>'roomId'), '');
    v_from_raw      := NULLIF(btrim(p_payload->>'fromAddr'), '');
    v_body          := p_payload->>'body';
    v_client_msg_id := NULLIF(btrim(p_payload->>'clientMsgId'), '');

    IF v_room_id IS NULL OR v_from_raw IS NULL OR v_body IS NULL OR v_client_msg_id IS NULL THEN
      RAISE NOTICE 'federation: poison — malformed room message payload from peer % seq %',
        p_peer_domain, p_peer_seq;
      RETURN 'poison';
    END IF;

    -- (review fold, F1) clientMsgId feeds chat_messages_fed_stanza_uk, a
    -- PARTIAL btree index on (channel_id, federated_origin_domain,
    -- federated_stanza_id) — an attacker-controlled value with no length cap
    -- can blow past Postgres's ~2.7KB btree index-row ceiling ("index row size
    -- exceeds btree maximum", SQLSTATE 54000). That failure is NOT a
    -- poison-shaped return: it fires deep inside the INSERT in Step 5, AFTER
    -- the seq/cursor advance in Step 1 already committed, so it aborts and
    -- unwinds that advance too — a permanent stream livelock (the sender
    -- resends the identical oversized frame forever). Capped well under the
    -- ceiling; poison, never a raise.
    IF octet_length(v_client_msg_id) > 512 THEN
      RAISE NOTICE 'federation: poison — clientMsgId over 512 octets (btree index ceiling) from peer % seq %',
        p_peer_domain, p_peer_seq;
      RETURN 'poison';
    END IF;

    -- fromAddr feeds federated_sender_addr — not itself index-bound today,
    -- but an unbounded attacker-controlled address is already nonsensical
    -- wire content; cap at the RFC address ceiling, poison-shaped, same
    -- defensive posture as the clientMsgId cap above.
    IF octet_length(v_from_raw) > 320 THEN
      RAISE NOTICE 'federation: poison — fromAddr over 320 octets (RFC address ceiling) from peer % seq %',
        p_peer_domain, p_peer_seq;
      RETURN 'poison';
    END IF;

    v_from_addr := lower(v_from_raw);

    -- THE ORDERING GUARANTEE (contract section): invite always precedes the
    -- first message an org should apply, so a message for a room this org
    -- holds no live mirror of is 'poison' (not invited / kicked / hub bug) —
    -- NEVER a blind mirror-ensure.
    SELECT channel_id, hub_domain INTO v_channel_id, v_room_hub_domain
      FROM federation_rooms WHERE room_id = v_room_id;

    IF v_channel_id IS NULL THEN
      RAISE NOTICE 'federation: poison — unknown/unbound room % from peer % seq %',
        v_room_id, p_peer_domain, p_peer_seq;
      RETURN 'poison';
    END IF;

    IF octet_length(v_body) > 65536 THEN
      RAISE NOTICE 'federation: poison — room body over 64KiB from peer % seq %',
        p_peer_domain, p_peer_seq;
      RETURN 'poison';
    END IF;

    SELECT federated_peer_domain, federated_room_removed_at
      INTO v_ch_peer_domain, v_ch_removed_at
      FROM chat_channels WHERE id = v_channel_id;

    IF v_ch_peer_domain IS NULL THEN
      -- ── HUB side ──────────────────────────────────────────────────────
      -- stream peer must be a non-left roster member of this room (a
      -- REVOKED member is left — its in-flight room frames poison here,
      -- unchanged poison discipline; the Q9 advisory means its users already
      -- saw read-only before they'd send).
      IF NOT EXISTS (
        SELECT 1 FROM federation_room_members
         WHERE room_id = v_room_id AND member_domain = lower(p_peer_domain) AND left_at IS NULL
      ) THEN
        RAISE NOTICE 'federation: poison — % is not a non-left roster member of room % (hub side)',
          p_peer_domain, v_room_id;
        RETURN 'poison';
      END IF;

      -- C1 anti-spoof VERBATIM: fromAddr's domain must equal the
      -- stream-authenticated peer. originDomain is NEVER trusted from the
      -- payload on the hub side — it is DERIVED from the stream peer (Q2).
      IF split_part(v_from_addr, '@', 2) <> lower(p_peer_domain) THEN
        RAISE NOTICE 'federation: poison — spoofed fromAddr domain (got %, stream peer %)',
          split_part(v_from_addr, '@', 2), p_peer_domain;
        RETURN 'poison';
      END IF;

      v_origin := lower(p_peer_domain);
    ELSE
      -- ── SPOKE side ────────────────────────────────────────────────────
      -- the stream peer must EQUAL the mirror's bound hub — only the true
      -- hub may relay into a mirror.
      IF v_ch_peer_domain <> lower(p_peer_domain) THEN
        RAISE NOTICE 'federation: poison — room frame from non-hub stream peer % (mirror bound to %)',
          p_peer_domain, v_ch_peer_domain;
        RETURN 'poison';
      END IF;

      -- a kicked/closed mirror is archive-read-only — stragglers drop (Q3).
      IF v_ch_removed_at IS NOT NULL THEN
        RAISE NOTICE 'federation: poison — room frame for removed/closed mirror (room %)', v_room_id;
        RETURN 'poison';
      END IF;

      v_origin := NULLIF(lower(btrim(p_payload->>'originDomain')), '');
      IF v_origin IS NULL THEN
        RAISE NOTICE 'federation: poison — room message missing originDomain (room %, peer %)',
          v_room_id, p_peer_domain;
        RETURN 'poison';
      END IF;

      -- (review fold, F2) reflected-self origin: legit traffic can NEVER carry
      -- origin == this org's own local domain — federation_room_fanout's own
      -- origin-skip (member_domain <> v_origin) guarantees a spoke never
      -- receives a relay whose origin is itself. A malicious/compromised hub
      -- could otherwise plant this org's own domain in the roster mirror
      -- (which the hub authors) and assert it as originDomain here, landing
      -- author_id NULL + federated_sender_addr naming a LOCAL address —
      -- internal impersonation of a real local user. Checked before the
      -- roster-mirror trust below (the same predicate every other reducer
      -- uses to test "is this a local domain" — classify_focus.sql/
      -- deliver_group_vacation.sql/send.sql).
      IF EXISTS (SELECT 1 FROM domains WHERE lower(name) = v_origin AND is_local) THEN
        RAISE NOTICE 'federation: poison — asserted originDomain % is one of this org''s own local domains (room %, peer %)',
          v_origin, v_room_id, p_peer_domain;
        RETURN 'poison';
      END IF;

      -- the hub asserts origin for roster members (Q2, MUC posture): trust it
      -- only when it names a non-left roster member of THIS org's own
      -- hub-maintained roster mirror, or the hub itself.
      IF v_origin <> lower(v_room_hub_domain) AND NOT EXISTS (
        SELECT 1 FROM federation_room_members
         WHERE room_id = v_room_id AND member_domain = v_origin AND left_at IS NULL
      ) THEN
        RAISE NOTICE 'federation: poison — asserted originDomain % not in room %''s roster mirror (nor the hub)',
          v_origin, v_room_id;
        RETURN 'poison';
      END IF;

      -- cheap consistency re-check of what the hub already enforced at
      -- ingest: fromAddr's domain must equal the (now-trusted) origin.
      IF split_part(v_from_addr, '@', 2) <> v_origin THEN
        RAISE NOTICE 'federation: poison — fromAddr domain % does not match originDomain % (room %)',
          split_part(v_from_addr, '@', 2), v_origin, v_room_id;
        RETURN 'poison';
      END IF;
    END IF;

    -- ══════════════════════════════════════════════════════════════════════
    -- Step 5: land (both sides). Dedup pre-check on
    -- (channel_id, origin, clientMsgId) BEFORE bumping change_seq — a resend
    -- under a new peer_seq (already ruled safe above) must not burn a
    -- change_seq value for a row that will never be inserted. The
    -- ON CONFLICT arbiter below remains the hard backstop regardless.
    -- ══════════════════════════════════════════════════════════════════════
    SELECT id INTO v_msg_id FROM chat_messages
     WHERE channel_id = v_channel_id AND federated_origin_domain = v_origin
       AND federated_stanza_id = v_client_msg_id;
    v_landed_now := (v_msg_id IS NULL);

    IF v_landed_now THEN
      UPDATE chat_channels SET change_seq = change_seq + 1
        WHERE id = v_channel_id RETURNING change_seq INTO v_seq;

      INSERT INTO chat_messages (channel_id, seq, author_id, federated_sender_addr, federated_origin_domain, federated_stanza_id, body, spam_quarantined, spam_reason)
        VALUES (v_channel_id, v_seq, NULL, v_from_raw, v_origin, v_client_msg_id, v_body, COALESCE(p_spam_quarantined, false), p_spam_reason)
        ON CONFLICT (channel_id, federated_origin_domain, federated_stanza_id) WHERE federated_stanza_id IS NOT NULL DO NOTHING
        RETURNING id INTO v_msg_id;

      -- a concurrent racer may have landed the SAME row between this call's
      -- precheck and its own INSERT — the ON CONFLICT DO NOTHING then returns
      -- no row, v_msg_id stays NULL, and v_landed_now must NOT relay a second
      -- time (the concurrent winner's own call already will/did).
      v_landed_now := (v_msg_id IS NOT NULL);

      IF v_landed_now THEN
        PERFORM append_chat_change(v_channel_id, v_seq, v_msg_id, 'created');
        PERFORM notify_chat_state(v_channel_id, 'message_created', v_msg_id, v_seq);
      ELSE
        PERFORM append_chat_change(v_channel_id, v_seq, NULL, 'resync');
      END IF;
    END IF;

    -- ══════════════════════════════════════════════════════════════════════
    -- Step 6: relay (HUB side only, SAME txn, ONLY on a genuinely fresh land).
    -- A content-level dedup (clientMsgId resend under a brand-new peer_seq —
    -- already ruled safe/no-op above) must NOT relay a second time: this
    -- content already relayed the first time it landed, and federation_enqueue
    -- assigns a fresh peer_seq per call with no stanza_id-level idempotency of
    -- its own — re-running the fanout here would hand every other member a
    -- genuine SECOND outbox row for content they already received. The payload
    -- is REBUILT from validated fields — NEVER the inbound payload forwarded
    -- verbatim. The fan-out's own origin-skip (member_domain <> v_origin)
    -- prevents re-relaying to the sender; parked/left/revoke discipline is
    -- entirely federation_room_enqueue_member's job (Task 2/3), unchanged here.
    -- ══════════════════════════════════════════════════════════════════════
    IF v_ch_peer_domain IS NULL AND v_landed_now THEN
      v_relay_payload := jsonb_build_object(
        'op', 'message',
        'roomId', v_room_id,
        'fromAddr', v_from_raw,
        'body', v_body,
        'clientMsgId', v_client_msg_id);

      -- (review fold, F5) sentAt is forwarded ONLY when it's a plausible
      -- timestamp-shaped string (<=64 octets) — otherwise omitted entirely
      -- from the rebuilt payload, never a bare forward of the inbound value:
      -- an unbounded, attacker-controlled sentAt here would get copied
      -- verbatim into every OTHER room member's outbox row by the fan-out
      -- below, amplifying a single oversized string ×N members. Spokes never
      -- parse/store sentAt out of this payload (informational only), so its
      -- absence is tolerated structurally, not just by convention.
      IF p_payload->>'sentAt' IS NOT NULL AND octet_length(p_payload->>'sentAt') <= 64 THEN
        v_relay_payload := v_relay_payload || jsonb_build_object('sentAt', p_payload->>'sentAt');
      END IF;

      PERFORM federation_room_fanout(v_room_id, v_origin || '/' || v_client_msg_id,
        'application/x-setjoin-room', v_relay_payload, v_origin);
    END IF;

    RETURN 'applied';
  END IF;

  -- ══════════════════════════════════════════════════════════════════════
  -- Task 5: control-op arms — spoke-side only. A channel that resolves
  -- HUB-shaped locally means a peer is sending US control ops, which only a
  -- hub may originate — enforced per-op below (invite carries its OWN
  -- structural/hub-binding guards instead, since there may be no local row
  -- for it yet; remove/roster/room_revoked all require an EXISTING
  -- spoke-shaped local room bound to the stream peer).
  -- ══════════════════════════════════════════════════════════════════════
  v_room_id := NULLIF(btrim(p_payload->>'roomId'), '');
  IF v_room_id IS NULL THEN
    RAISE NOTICE 'federation: poison — control op % missing roomId from peer % seq %',
      v_op, p_peer_domain, p_peer_seq;
    RETURN 'poison';
  END IF;

  -- (review fold, B1 BLOCKER) roomId feeds TWO btree structures the invite
  -- arm below writes into: chat_channels.federated_room_id (a partial-UNIQUE
  -- btree index, V140) and federation_rooms.room_id (a text PRIMARY KEY,
  -- also btree) — an attacker-controlled roomId with no length cap can blow
  -- past Postgres's ~2.7KB btree index-row ceiling ("index row size exceeds
  -- btree maximum", SQLSTATE 54000), the SAME F1/54000 livelock as
  -- clientMsgId/fromAddr in the message arm above: it would fire deep inside
  -- an INSERT below, AFTER Step 1's cursor advance already committed,
  -- permanently wedging the stream. Checked once here, before dispatch to
  -- any control-op arm, since remove/roster/room_revoked also look v_room_id
  -- up against these same btree structures.
  IF octet_length(v_room_id) > 512 THEN
    RAISE NOTICE 'federation: poison — roomId over 512 octets (btree index ceiling) from peer % seq % op %',
      p_peer_domain, p_peer_seq, v_op;
    RETURN 'poison';
  END IF;

  IF v_op = 'invite' THEN
    -- ── the mirror constructor — the ONLY spoke-side mirror-creation path.
    -- Every guard below runs BEFORE ANY WRITE (the eng-review BLOCKER):
    -- without them, any allow-listed org that learned a roomId from relayed
    -- payloads could hijack another hub's mirror on a shared spoke.
    -- ────────────────────────────────────────────────────────────────────

    -- 1. Structural: only the domain that minted a roomId may introduce it
    --    (the roomId contract, contract section) — makes cross-hub roomId
    --    hijack structurally impossible.
    IF lower(split_part(v_room_id, '@', 2)) <> lower(p_peer_domain) THEN
      RAISE NOTICE 'federation: poison — invite roomId % does not belong to stream peer % (structural hijack guard)',
        v_room_id, p_peer_domain;
      RETURN 'poison';
    END IF;

    -- 2. Hub-binding belt: an existing local room row bound to a DIFFERENT
    --    hub must never be resurrected/rewritten by another peer — belt for
    --    any legacy/free-text roomId that predates the structural rule
    --    above (guard 1 already makes this practically unreachable for a
    --    roomId minted under the current scheme, kept as defense in depth).
    SELECT hub_domain, channel_id INTO v_existing_hub, v_existing_channel_id
      FROM federation_rooms WHERE room_id = v_room_id;
    IF v_existing_hub IS NOT NULL AND lower(v_existing_hub) <> lower(p_peer_domain) THEN
      RAISE NOTICE 'federation: poison — invite for room % is already bound to a DIFFERENT hub % (peer % is not it)',
        v_room_id, v_existing_hub, p_peer_domain;
      RETURN 'poison';
    END IF;

    -- 3. hubDomain (payload) must equal the stream-authenticated peer.
    IF lower(btrim(COALESCE(p_payload->>'hubDomain', ''))) <> lower(p_peer_domain) THEN
      RAISE NOTICE 'federation: poison — invite hubDomain does not match stream peer % (room %)',
        p_peer_domain, v_room_id;
      RETURN 'poison';
    END IF;

    -- resolve contactAddr to a real, enabled local user (the
    -- federation_apply_chat toAddr join, verbatim). Unresolvable is a
    -- disclosed v1 limitation — no invite-NACK back to the hub (Task 10
    -- ledger); silence is the only symptom.
    v_contact_raw := NULLIF(btrim(p_payload->>'contactAddr'), '');
    IF v_contact_raw IS NULL THEN
      RAISE NOTICE 'federation: poison — invite missing contactAddr (room %, peer %)',
        v_room_id, p_peer_domain;
      RETURN 'poison';
    END IF;
    v_contact_addr := lower(v_contact_raw);
    SELECT mb.user_id INTO v_contact_user_id
      FROM mailboxes mb JOIN users u ON u.id = mb.user_id
     WHERE lower(mb.email) = v_contact_addr
       AND mb.enabled AND mb.receive_enabled AND u.enabled
     LIMIT 1;
    IF v_contact_user_id IS NULL THEN
      RAISE NOTICE 'federation: poison — invite contactAddr % does not resolve to a real enabled local user (room %)',
        v_contact_addr, v_room_id;
      RETURN 'poison';
    END IF;

    -- validate the roster payload shape BEFORE any write — a malformed
    -- invite must leave zero side effects, same law as every other guard.
    v_roster := p_payload->'roster';
    IF v_roster IS NULL OR jsonb_typeof(v_roster) <> 'array' THEN
      RAISE NOTICE 'federation: poison — invite missing/malformed roster array (room %, peer %)',
        v_room_id, p_peer_domain;
      RETURN 'poison';
    END IF;

    -- (review fold, M1 MAJOR) cap roster cardinality BEFORE any write — an
    -- allow-listed-but-malicious hub could otherwise hand a 16MiB frame
    -- ~10^5 roster elements, each landing as a permanent never-DELETEd
    -- federation_room_members row (the roster mirror is read history, never
    -- pruned) — a multi-GB write primitive from a single frame.
    IF jsonb_array_length(v_roster) > 4096 THEN
      RAISE NOTICE 'federation: poison — invite roster exceeds 4096 elements (room %, peer %)',
        v_room_id, p_peer_domain;
      RETURN 'poison';
    END IF;

    v_title := left(p_payload->>'title', 256);
    -- (review fold, MINOR #1) truncate, don't poison — a long title is not a
    -- trust/shape violation, just cosmetic. left() counts CHARACTERS, not
    -- octets; capping at 256 characters bounds worst-case UTF-8 (4 octets/
    -- char) at 1024 octets without ever splitting a multibyte codepoint.

    -- create the mirror IDEMPOTENTLY (ON CONFLICT on the partial-UNIQUE
    -- federated_room_id index, the federation_apply_chat DM-mirror
    -- precedent) — a re-invite/re-admit reuses the SAME mirror channel,
    -- never a second row. visibility='private' is pinned deliberately:
    -- V119's default is 'public' and DES-008 makes public channels
    -- self-joinable — a public mirror would let any local user join the
    -- cross-org room before the contact owner acts.
    IF v_existing_channel_id IS NULL THEN
      INSERT INTO chat_channels (kind, name, visibility, federated_room_id, federated_peer_domain, created_by)
        VALUES ('channel', v_title, 'private', v_room_id, lower(p_peer_domain), v_contact_user_id)
        ON CONFLICT (federated_room_id) WHERE federated_room_id IS NOT NULL DO NOTHING
        RETURNING id INTO v_channel_id;
      IF v_channel_id IS NULL THEN
        SELECT id INTO v_channel_id FROM chat_channels WHERE federated_room_id = v_room_id;
      END IF;
      -- The room FK locks the channel before the contact membership insert.
      PERFORM pg_advisory_xact_lock(hashtext('chat_hold_user_' || v_contact_user_id::text));
      PERFORM pg_advisory_xact_lock(hashtext('chat_hold_chan_' || v_channel_id::text));
      INSERT INTO federation_rooms (room_id, hub_domain, channel_id)
        VALUES (v_room_id, lower(p_peer_domain), v_channel_id)
        ON CONFLICT (room_id) DO NOTHING;
    ELSE
      v_channel_id := v_existing_channel_id;
    END IF;

    -- the contact user as (at least) an owner of the mirror, idempotently —
    -- they add local colleagues via normal chat membership (Q3/Q4). A
    -- re-invite naming a new contact simply adds them alongside whoever
    -- already joined; it never demotes/removes an existing owner.
    INSERT INTO chat_channel_members (channel_id, user_id, role)
      VALUES (v_channel_id, v_contact_user_id, 'owner')
      ON CONFLICT (channel_id, user_id) DO NOTHING;

    -- resurrect a previously kicked/revoked mirror — reachable only past
    -- guards 1-3 above, so only the true hub can resurrect it; join-forward,
    -- no backfill (Q9).
    UPDATE chat_channels SET federated_room_removed_at = NULL WHERE id = v_channel_id;
  ELSE
    -- remove / roster / room_revoked: the room must ALREADY resolve
    -- spoke-shaped locally, bound to the stream peer as hub.
    SELECT fr.channel_id, c.federated_peer_domain INTO v_channel_id, v_ch_peer_domain
      FROM federation_rooms fr JOIN chat_channels c ON c.id = fr.channel_id
     WHERE fr.room_id = v_room_id;

    IF v_channel_id IS NULL THEN
      RAISE NOTICE 'federation: poison — control op % for unknown/unbound room % from peer %',
        v_op, v_room_id, p_peer_domain;
      RETURN 'poison';
    END IF;

    IF v_ch_peer_domain IS NULL THEN
      RAISE NOTICE 'federation: poison — control op % arrived for a HUB-shaped room % — only a hub may originate control ops',
        v_op, v_room_id;
      RETURN 'poison';
    END IF;

    IF v_ch_peer_domain <> lower(p_peer_domain) THEN
      RAISE NOTICE 'federation: poison — control op % from non-hub stream peer % (mirror bound to %)',
        v_op, p_peer_domain, v_ch_peer_domain;
      RETURN 'poison';
    END IF;

    IF v_op IN ('remove', 'room_revoked') THEN
      -- the kicked-mirror machinery, reused verbatim by BOTH: archive-
      -- read-only + banner (notify_chat_state's 'federation_removed' event,
      -- Task 7); sends refuse BZ213 from here on (chat_message.sql, Task
      -- 3); straggler inbound message frames poison (the message arm's
      -- v_ch_removed_at check above). No roster rewrite, no message
      -- destruction — retention/hold/purge continue to govern the LOCAL
      -- copy only (Q6). TRULY idempotent (review fold, MINOR #5): only
      -- stamps federated_room_removed_at on the FIRST transition (the WHERE
      -- guard below), and only fires the banner notify on that same first
      -- transition (IF FOUND on the guarded UPDATE) — a re-delivery must
      -- never keep pushing removed_at forward or re-notify.
      UPDATE chat_channels SET federated_room_removed_at = now()
        WHERE id = v_channel_id AND federated_room_removed_at IS NULL;
      IF FOUND THEN
        PERFORM notify_chat_state(v_channel_id, 'federation_removed');
      END IF;
      RETURN 'applied';
    END IF;

    -- v_op = 'roster': validate the payload shape before any write.
    v_roster := p_payload->'roster';
    IF v_roster IS NULL OR jsonb_typeof(v_roster) <> 'array' THEN
      RAISE NOTICE 'federation: poison — roster op missing/malformed roster array (room %, peer %)',
        v_room_id, p_peer_domain;
      RETURN 'poison';
    END IF;

    -- (review fold, M1 MAJOR) same cardinality cap as the invite arm above —
    -- op:'roster' hits the SAME shared roster-replace loop below.
    IF jsonb_array_length(v_roster) > 4096 THEN
      RAISE NOTICE 'federation: poison — roster op array exceeds 4096 elements (room %, peer %)',
        v_room_id, p_peer_domain;
      RETURN 'poison';
    END IF;
  END IF;

  -- (review fold, B2 BLOCKER) validate EVERY roster element's domain in its
  -- OWN pass, before the mutating loop below touches a single row: member_domain
  -- feeds federation_room_members's (room_id, member_domain) btree PRIMARY
  -- KEY — same 54000 btree-row-ceiling livelock as B1/F1 above — and a
  -- garbage domain mid-frame must never partially apply the rest of the
  -- roster (a mutating per-element CONTINUE/poison split here would leave
  -- the earlier elements' upserts committed with no way to unwind them
  -- short of a RAISE, which would re-livelock the exact way this whole
  -- file's header forbids). Whole-frame poison, not a silent per-element
  -- skip — a hub sending malformed domains is not a partial-trust
  -- situation. 255 octets is the DNS name ceiling; this also catches a
  -- missing/empty domain (previously a silent CONTINUE).
  IF EXISTS (
    SELECT 1 FROM jsonb_array_elements(v_roster) elem
     WHERE COALESCE(octet_length(elem->>'domain'), 0) = 0
        OR octet_length(elem->>'domain') > 255
  ) THEN
    RAISE NOTICE 'federation: poison — roster element with empty/oversized (>255 octets, DNS ceiling) domain (room %, peer %, op %)',
      v_room_id, p_peer_domain, v_op;
    RETURN 'poison';
  END IF;

  -- ══════════════════════════════════════════════════════════════════════
  -- SHARED roster-mirror replace — reached only by 'invite' (after its own
  -- setup writes above) and 'roster' (validated above); 'remove'/
  -- 'room_revoked' already returned. Upsert each {domain,state}; set
  -- left_at on local rows absent from the payload (NEVER DELETE — the
  -- roster mirror is also read history, contract section).
  -- ══════════════════════════════════════════════════════════════════════
  FOR v_domain, v_state IN
    SELECT lower(elem->>'domain'), elem->>'state' FROM jsonb_array_elements(v_roster) elem
  LOOP
    IF v_domain IS NULL OR v_domain = '' THEN
      CONTINUE;
    END IF;
    IF v_state = 'parked' THEN
      INSERT INTO federation_room_members (room_id, member_domain, parked_at, parked_reason)
        VALUES (v_room_id, v_domain, now(), 'backpressure')
        ON CONFLICT (room_id, member_domain) DO UPDATE
          SET parked_at     = COALESCE(federation_room_members.parked_at, now()),
              parked_reason = COALESCE(federation_room_members.parked_reason, 'backpressure'),
              left_at = NULL, left_reason = NULL;
    ELSE
      INSERT INTO federation_room_members (room_id, member_domain)
        VALUES (v_room_id, v_domain)
        ON CONFLICT (room_id, member_domain) DO UPDATE
          SET parked_at = NULL, parked_reason = NULL, left_at = NULL, left_reason = NULL;
    END IF;
  END LOOP;

  SELECT array_agg(lower(elem->>'domain')) INTO v_roster_domains
    FROM jsonb_array_elements(v_roster) elem WHERE elem->>'domain' IS NOT NULL;

  UPDATE federation_room_members
     SET left_at = now()
   WHERE room_id = v_room_id AND left_at IS NULL
     AND NOT (member_domain = ANY (COALESCE(v_roster_domains, ARRAY[]::text[])));

  -- the gap marker (Q9 coverage epochs, invite only): ONE local system
  -- message when the payload carries gapFrom/gapTo (the re-admit UPSERT
  -- closing an open epoch on the hub side) — a purely LOCAL record, never
  -- wire content: no federated_stanza_id/origin. A malformed/garbled
  -- gapFrom/gapTo must never raise mid-transaction (poison discipline) —
  -- caught locally and treated as absent.
  IF v_op = 'invite' THEN
    v_gap_from := NULL;
    v_gap_to   := NULL;
    IF p_payload ? 'gapFrom' AND p_payload ? 'gapTo' THEN
      BEGIN
        v_gap_from := (p_payload->>'gapFrom')::timestamptz;
        v_gap_to   := (p_payload->>'gapTo')::timestamptz;
      EXCEPTION WHEN OTHERS THEN
        v_gap_from := NULL;
        v_gap_to   := NULL;
      END;
    END IF;

    IF v_gap_from IS NOT NULL AND v_gap_to IS NOT NULL THEN
      UPDATE chat_channels SET change_seq = change_seq + 1
        WHERE id = v_channel_id RETURNING change_seq INTO v_seq;
      INSERT INTO chat_messages (channel_id, seq, author_id, msg_type, body)
        VALUES (v_channel_id, v_seq, NULL, 'system',
                jsonb_build_object('kind', 'federation_gap', 'from', v_gap_from, 'to', v_gap_to)::text)
        RETURNING id INTO v_msg_id;
      PERFORM append_chat_change(v_channel_id, v_seq, v_msg_id, 'created');
      PERFORM notify_chat_state(v_channel_id, 'message_created', v_msg_id, v_seq);
    END IF;
  END IF;

  PERFORM notify_chat_state(v_channel_id, 'federation_roster');
  RETURN 'applied';
END;
$$;

-- Source: sql/reducers/drive_acl_group_invalidation_bridge.sql
-- Deepest bridge from normalized directory-group generation events into the
-- Drive ACL journal.  User-specific membership changes stay exact; broad
-- group/source changes conservatively target all current space users.  The
-- artifact helper rechecks current authority, so widening events are no-ops.
CREATE OR REPLACE FUNCTION trg_drive_acl_group_invalidate()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE v_grant record; v_epoch bigint; v_cursor bigint; v_principal_kind text;
  v_spaces bigint[]; v_space bigint;
BEGIN
  -- Revoke-bound-artifacts can touch locks and exports. Serialize with
  -- cleanup before taking generation rows, even for multi-space groups.
  v_spaces := ARRAY(SELECT DISTINCT g.space_id FROM public.drive_acl_grants g
                     WHERE g.subject_kind='group' AND g.subject_group_id=NEW.group_id
                       AND g.state='active' ORDER BY g.space_id);
  FOREACH v_space IN ARRAY v_spaces LOOP
    PERFORM public.drive_tree_lock(v_space);
  END LOOP;
  PERFORM gen.space_id FROM public.drive_acl_generations gen
   WHERE gen.space_id = ANY(v_spaces)
   ORDER BY gen.space_id FOR UPDATE OF gen;
  FOR v_grant IN
    SELECT DISTINCT g.space_id,g.node_id
      FROM public.drive_acl_grants g
     WHERE g.subject_kind='group' AND g.subject_group_id=NEW.group_id
       AND g.state='active'
     ORDER BY g.space_id,g.node_id
  LOOP
    IF NOT (v_grant.space_id = ANY(v_spaces)) THEN
      RAISE EXCEPTION 'group grant spaces changed' USING ERRCODE='40001';
    END IF;
    UPDATE public.drive_acl_generations
       SET epoch=epoch+1,updated_at=clock_timestamp()
     WHERE space_id=v_grant.space_id RETURNING epoch INTO v_epoch;
    v_principal_kind:=CASE WHEN NEW.user_id IS NULL THEN 'all' ELSE 'user' END;
    INSERT INTO public.drive_access_invalidations(
      space_id,principal_kind,principal_id,anchor_node_id,resulting_epoch,reason
    ) VALUES(v_grant.space_id,v_principal_kind,NEW.user_id,v_grant.node_id,
             v_epoch,'group_membership') RETURNING cursor INTO v_cursor;
    PERFORM public.drive_acl_revoke_bound_artifacts(
      v_grant.space_id,v_principal_kind,NEW.user_id,NULL,v_grant.node_id,
      'group_membership:'||NEW.reason);
    PERFORM public.app_notify('drive_access',json_build_object(
      'spaceId',v_grant.space_id::text,'epoch',v_epoch::text,
      'cursor',v_cursor::text,'principalKind',v_principal_kind)::text);
  END LOOP;
  RETURN NEW;
END;
$$;

-- Source: sql/reducers/agent_pending_action_claim_and_execute.sql
-- ── 4. Atomic claim + live re-evaluation + savepoint domain execution ────────
CREATE OR REPLACE FUNCTION agent_pending_action_claim_and_execute(
  p_user_id BIGINT,
  p_action_id UUID,
  p_ip INET DEFAULT NULL
) RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
AS $$
DECLARE
  v_enabled BOOLEAN;
  v_user_enabled BOOLEAN;
  v_user_email TEXT;
  v_user_name TEXT;
  v_act public.agent_pending_actions%ROWTYPE;
  v_cur_status TEXT;
  v_cur_expired BOOLEAN;
  v_grant public.agent_grants%ROWTYPE;
  v_policy public.agent_org_policies%ROWTYPE;
  v_cancel_reason TEXT := NULL;
  v_grant_guc TEXT := NULLIF(current_setting('app.current_agent_grant_id', TRUE), '');
  v_grant_txt TEXT;
  v_primary_mb BIGINT;
  v_mb_id BIGINT;
  v_mb_row public.mailboxes%ROWTYPE;
  v_is_owner BOOLEAN := FALSE;
  v_payload JSONB;
  v_final_status TEXT := 'executed';
  v_result_summary JSONB := '{}'::JSONB;
  v_error_detail TEXT := NULL;
  v_imip_payload JSONB := NULL;
  v_operation_id UUID;
  v_err_state TEXT;
  v_err_msg TEXT;
  v_err_hint TEXT;
BEGIN
  IF p_user_id IS NULL OR p_user_id <= 0 THEN
    RAISE EXCEPTION 'agent access unavailable'
      USING ERRCODE = 'BZ330', HINT = '{"type":"agent_access_disabled"}';
  END IF;

  IF NOT public.rls_caller_is_privileged() THEN
    IF p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  SELECT COALESCE((SELECT enabled FROM public.feature_toggles WHERE key = 'feature.agent_access'), FALSE)
    INTO v_enabled;
  IF NOT v_enabled THEN
    RAISE EXCEPTION 'agent access is disabled'
      USING ERRCODE = 'BZ330', HINT = '{"type":"agent_access_disabled"}';
  END IF;

  SELECT enabled, email, display_name
    INTO v_user_enabled, v_user_email, v_user_name
    FROM public.users
   WHERE id = p_user_id;
  IF v_user_enabled IS DISTINCT FROM TRUE OR public.is_guest_account(p_user_id) THEN
    RAISE EXCEPTION 'user cannot approve agent actions'
      USING ERRCODE = 'BZ330', HINT = '{"type":"agent_access_disabled"}';
  END IF;

  -- Atomic single-use claim: concurrent calls serialize on the row lock,
  -- and at most one transitions status from 'pending' -> 'executing'.
  UPDATE public.agent_pending_actions
     SET status = 'executing',
         decided_at = now()
   WHERE id = p_action_id
     AND user_id = p_user_id
     AND status = 'pending'
     AND expires_at > now()
   RETURNING * INTO v_act;

  IF NOT FOUND THEN
    SELECT status, (expires_at <= now())
      INTO v_cur_status, v_cur_expired
      FROM public.agent_pending_actions
     WHERE id = p_action_id
       AND user_id = p_user_id;
    IF NOT FOUND THEN
      RETURN jsonb_build_object('status', 'not_found');
    END IF;
    IF v_cur_status = 'pending' AND v_cur_expired THEN
      UPDATE public.agent_pending_actions
         SET status = 'expired',
             decided_at = COALESCE(decided_at, now())
       WHERE id = p_action_id AND user_id = p_user_id AND status = 'pending';
      RETURN jsonb_build_object('status', 'expired', 'actionStatus', 'expired');
    END IF;
    RETURN jsonb_build_object('status', 'conflict', 'actionStatus', v_cur_status);
  END IF;

  v_grant_txt := COALESCE(v_grant_guc, v_act.agent_grant_id::TEXT);
  IF v_grant_guc IS NOT NULL AND v_grant_guc <> v_act.agent_grant_id::TEXT THEN
    RAISE EXCEPTION 'mismatched app.current_agent_grant_id GUC'
      USING ERRCODE = '42501';
  END IF;

  -- Live re-evaluation of AgentGrant & org policy bounds at approval time.
  SELECT * INTO STRICT v_policy FROM public.agent_org_policies WHERE id = 1;
  SELECT * INTO v_grant
    FROM public.agent_grants
   WHERE id = v_act.agent_grant_id
     AND user_id = p_user_id
   FOR SHARE;

  IF NOT FOUND THEN
    v_cancel_reason := 'grant_not_found';
  ELSIF v_grant.revoked_at IS NOT NULL THEN
    v_cancel_reason := 'grant_revoked';
  ELSIF v_grant.expires_at <= now() THEN
    v_cancel_reason := 'grant_expired';
  ELSIF v_grant.last_used_at + make_interval(secs => v_policy.grant_idle_ttl_seconds) <= now() THEN
    v_cancel_reason := 'grant_idle_expired';
  ELSIF NOT (v_act.required_scope = ANY(v_grant.scopes)) THEN
    v_cancel_reason := 'grant_scope_revoked';
  ELSIF NOT (v_act.required_scope = ANY(v_policy.max_scopes)) THEN
    v_cancel_reason := 'org_policy_scope_disallowed';
  END IF;

  IF v_cancel_reason IS NOT NULL THEN
    UPDATE public.agent_pending_actions
       SET status = 'cancelled',
           error_detail = v_cancel_reason
     WHERE id = v_act.id AND user_id = p_user_id;

    INSERT INTO public.agent_audit_log (
      user_id, agent_grant_id, client_id, surface, tool_or_action,
      target_type, target_ids, outcome, confirmation_id, metadata, client_ip
    )
    VALUES (
      p_user_id, v_act.agent_grant_id, v_act.client_id, 'http',
      'action.approve.' || v_act.tool_name, 'agent_pending_action',
      ARRAY[v_act.id::TEXT], 'denied', v_act.id,
      jsonb_build_object('reason', v_cancel_reason), p_ip
    );

    PERFORM public.app_notify(
      'agent_pending',
      jsonb_build_object('event', 'cancelled', 'user_id', p_user_id, 'action_id', v_act.id::TEXT, 'reason', v_cancel_reason)::text
    );

    RETURN jsonb_build_object(
      'status', 'cancelled',
      'actionId', v_act.id::TEXT,
      'actionStatus', 'cancelled',
      'reason', v_cancel_reason,
      'errorDetail', v_cancel_reason,
      'decidedAt', to_char(v_act.decided_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
    );
  END IF;

  SELECT id INTO v_primary_mb
    FROM public.mailboxes
   WHERE user_id = p_user_id AND is_primary = TRUE
   LIMIT 1;

  v_payload := v_act.payload;

  -- Execute domain mutation inside an implicit savepoint so any BZxxx or
  -- domain rejection transitions the row cleanly to 'failed' with error_detail
  -- instead of leaving 'executing' or rolling back to 'pending'.
  BEGIN
    IF v_act.tool_name = 'mail_send' THEN
      v_mb_id := COALESCE(
        v_act.target_mailbox_id,
        NULLIF(v_payload->>'mailboxId', '')::BIGINT,
        v_primary_mb
      );
      IF v_mb_id IS NULL THEN
        RAISE EXCEPTION 'no target mailbox' USING ERRCODE = 'BZ332';
      END IF;
      IF NOT public.rls_caller_is_privileged() AND NOT public.rls_mailbox_in_scope(v_mb_id) THEN
        RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
      END IF;

      PERFORM 1 FROM public.users WHERE id=p_user_id AND enabled FOR SHARE;
      PERFORM 1 FROM public.mailboxes WHERE id=v_mb_id OR (user_id=p_user_id AND is_primary)
        ORDER BY id FOR UPDATE;
      SELECT * INTO v_mb_row FROM public.mailboxes WHERE id = v_mb_id AND enabled = TRUE;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'mailbox unavailable' USING ERRCODE = 'BZ002';
      END IF;
      v_is_owner := (v_mb_row.user_id IS NOT DISTINCT FROM p_user_id);
      IF NOT v_is_owner AND NOT v_grant.allow_delegated_mailboxes THEN
        RAISE EXCEPTION 'delegated mailboxes disabled on grant'
          USING ERRCODE = 'BZ330', HINT = '{"type":"delegated_mailboxes_disabled"}';
      END IF;

      DECLARE
        v_draft_id BIGINT := NULLIF(btrim(COALESCE(v_payload->>'draftId', '')), '')::BIGINT;
        v_expected_snap TEXT := NULLIF(btrim(COALESCE(v_payload->>'draftSnapshotSha256', '')), '');
        v_draft_msg public.messages%ROWTYPE;
        v_live_snap JSONB;
        v_from_addr TEXT;
        v_to JSONB;
        v_cc JSONB;
        v_bcc JSONB;
        v_subject TEXT;
        v_body_text TEXT;
        v_in_reply_to TEXT;
        v_references TEXT;
        v_raw_ref TEXT;
        v_msg_id_hdr TEXT;
        v_size_bytes BIGINT;
        v_has_att BOOLEAN := FALSE;
        v_src_id BIGINT := NULL;
        v_src_rec TIMESTAMPTZ := NULL;
        v_sent_id BIGINT;
        v_shared_id BIGINT;
        v_draft_tag_id BIGINT;
        v_cur_state BIGINT;
      BEGIN
        IF v_draft_id IS NOT NULL THEN
          PERFORM 1 FROM public.mailboxes WHERE id = v_mb_id FOR UPDATE;
          SELECT * INTO v_draft_msg
            FROM public.messages
           WHERE id = v_draft_id
             AND mailbox_id = v_mb_id
             AND NOT is_deleted
           FOR UPDATE;
          IF NOT FOUND THEN
            RAISE EXCEPTION 'draft no longer exists'
              USING ERRCODE = 'BZ332', HINT = '{"type":"draft_not_found"}';
          END IF;
          IF NOT v_draft_msg.is_draft THEN
            RAISE EXCEPTION 'target message is no longer a draft'
              USING ERRCODE = 'BZ331', HINT = '{"type":"not_a_draft"}';
          END IF;
          IF EXISTS (
            SELECT 1
              FROM public.message_tags mt
              JOIN public.tags t ON t.id = mt.tag_id
             WHERE mt.message_id = v_draft_msg.id
               AND mt.received_at = v_draft_msg.received_at
               AND t.mailbox_id = v_mb_id
               AND ((t.exclusive_group = 'location' AND t.name = 'Spam')
                    OR t.exclusive_group = 'quarantine'
                    OR t.name = 'Quarantined')
          ) THEN
            RAISE EXCEPTION 'draft is in Spam or Quarantined'
              USING ERRCODE = 'BZ330', HINT = '{"type":"spam_or_quarantined_excluded"}';
          END IF;

          -- Reuse the staging digest under the draft lock. An unavailable
          -- snapshot must fail closed just like an altered one. Compare the
          -- staged wire headers too. Before V322 the digest omitted them, so
          -- clearing a reply could otherwise match an ordinary draft digest.
          v_live_snap := public.agent_pending_action_draft_snapshot(p_user_id, v_mb_id, v_draft_id);
          IF v_expected_snap IS NULL OR
             v_payload->>'inReplyTo' IS DISTINCT FROM v_draft_msg.in_reply_to OR
             v_payload->>'references' IS DISTINCT FROM v_draft_msg.references_hdr OR
             v_live_snap->>'draftSnapshotSha256' IS DISTINCT FROM v_expected_snap THEN
            RAISE EXCEPTION 'draft_modified_after_staging'
              USING ERRCODE = 'BZ331', HINT = '{"type":"draft_modified_after_staging"}';
          END IF;

          v_raw_ref := v_draft_msg.raw_ref;
          v_msg_id_hdr := v_draft_msg.message_id;
          v_from_addr := v_draft_msg.from_addr;
          v_to := v_draft_msg.to_addrs;
          v_cc := v_draft_msg.cc_addrs;
          v_bcc := v_draft_msg.bcc_addrs;
          v_subject := v_draft_msg.subject;
          v_in_reply_to := v_draft_msg.in_reply_to;
          v_references := v_draft_msg.references_hdr;
          v_body_text := COALESCE(v_draft_msg.body_text, '');
          v_size_bytes := v_draft_msg.size_bytes;
          v_has_att := (v_draft_msg.has_attachments OR jsonb_array_length(v_live_snap->'attachments') > 0);
          v_src_id := v_draft_msg.id;
          v_src_rec := v_draft_msg.received_at;
        ELSE
          v_from_addr := COALESCE(NULLIF(btrim(COALESCE(v_payload->>'fromAddr', '')), ''), v_mb_row.email);
          v_to := COALESCE(v_payload->'to', '[]'::jsonb);
          v_cc := COALESCE(v_payload->'cc', '[]'::jsonb);
          v_bcc := COALESCE(v_payload->'bcc', '[]'::jsonb);
          v_subject := COALESCE(v_payload->>'subject', '');
          v_body_text := COALESCE(v_payload->>'bodyText', '');
          v_in_reply_to := NULLIF(btrim(COALESCE(v_payload->>'inReplyTo', '')), '');
          v_references := NULLIF(btrim(COALESCE(v_payload->>'references', '')), '');
          v_msg_id_hdr := '<' || gen_random_uuid()::text || '@agent.setjoin.local>';
          v_raw_ref := 'Message-ID: ' || v_msg_id_hdr || E'\r\n'
            || 'From: ' || public.email_header_value(v_from_addr) || E'\r\n'
            || 'To: ' || public.email_header_value(COALESCE((
                 SELECT string_agg(
                   COALESCE(NULLIF(r->>'name', ''), r->>'email') || ' <' || (r->>'email') || '>', ', '
                 ) FROM jsonb_array_elements(v_to) AS r
               ), '')) || E'\r\n'
            || 'Subject: ' || public.email_header_value(v_subject) || E'\r\n'
            || 'Date: ' || to_char(now() AT TIME ZONE 'UTC', 'Dy, DD Mon YYYY HH24:MI:SS +0000') || E'\r\n'
            || 'Content-Type: text/plain; charset=utf-8' || E'\r\n\r\n' || v_body_text;
          v_size_bytes := octet_length(v_raw_ref);
        END IF;

        v_sent_id := public.send(
          p_user_id, v_mb_id, v_raw_ref, v_msg_id_hdr, v_from_addr,
          v_to, v_cc, v_bcc, v_subject,
          v_in_reply_to, v_references, v_body_text, NULL,
          v_size_bytes, v_has_att,
          NULL, FALSE, FALSE,
          v_src_id, v_src_rec
        );

        -- send() returns the canonical id. D-only evidence belongs to D.
        IF v_is_owner OR v_mb_row.delegated_sent_policy<>'delegate_only' THEN
          v_shared_id := v_sent_id;
        END IF;
        IF v_sent_id IS NULL THEN
          v_final_status := 'awaiting_org_approval';
          v_result_summary := jsonb_build_object(
            'heldForApproval', TRUE,
            'mailboxId', v_mb_id
          );
          INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
          VALUES (
            v_mb_id, p_user_id, 'email_set', v_draft_id,
            jsonb_strip_nulls(jsonb_build_object(
              'operation', 'agent_mail_send_held',
              'agent_grant_id', v_grant_txt,
              'confirmation_id', v_act.id::TEXT
            ))
          );
        ELSE
          IF v_draft_id IS NOT NULL THEN
            IF v_is_owner AND v_has_att THEN
              INSERT INTO public.message_attachments
                (message_id, received_at, blob_sha256, content_type, filename, content_id, disposition, size_bytes)
              SELECT v_sent_id, ms.received_at, ma.blob_sha256, ma.content_type, ma.filename,
                     ma.content_id, ma.disposition, ma.size_bytes
                FROM public.message_attachments ma, public.messages ms
               WHERE ma.message_id = v_draft_id AND ma.received_at = v_src_rec
                 AND ms.id=v_sent_id AND ms.mailbox_id=v_mb_id AND ms.received_at=now();
            END IF;
            SELECT mt.tag_id INTO v_draft_tag_id
              FROM public.message_tags mt
              JOIN public.tags t ON t.id = mt.tag_id
             WHERE mt.message_id = v_draft_id AND mt.received_at = v_src_rec
               AND t.mailbox_id = v_mb_id AND mt.is_primary = TRUE
             LIMIT 1;
            SELECT jmap_email_state INTO v_cur_state FROM public.mailboxes WHERE id = v_mb_id;
            PERFORM public.delete_draft_message(v_draft_id, v_src_rec, v_mb_id, v_shared_id IS NULL);
            IF v_shared_id IS NOT NULL AND v_cur_state IS NOT NULL THEN
              PERFORM public.append_email_change(
                v_mb_id, v_cur_state, v_draft_id, 'destroyed',
                COALESCE(v_draft_tag_id, v_draft_msg.folder_id), v_draft_msg.imap_uid
              );
            END IF;
          END IF;

          INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
          VALUES (
            v_mb_id, p_user_id, 'email_set', v_shared_id,
            jsonb_strip_nulls(jsonb_build_object(
              'operation', 'agent_mail_send',
              'agent_grant_id', v_grant_txt,
              'confirmation_id', v_act.id::TEXT
            ))
          );

          v_final_status := 'executed';
          v_result_summary := jsonb_build_object(
            'sentMessageId', v_shared_id::TEXT,
            'mailboxId', v_mb_id
          );
        END IF;
      END;

    ELSIF v_act.tool_name = 'mail_trash' THEN
      v_mb_id := COALESCE(
        v_act.target_mailbox_id,
        NULLIF(v_payload->>'mailboxId', '')::BIGINT,
        v_primary_mb
      );
      IF v_mb_id IS NULL THEN
        RAISE EXCEPTION 'no target mailbox' USING ERRCODE = 'BZ332';
      END IF;
      IF NOT public.rls_caller_is_privileged() AND NOT public.rls_mailbox_in_scope(v_mb_id) THEN
        RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
      END IF;

      SELECT * INTO v_mb_row FROM public.mailboxes WHERE id = v_mb_id AND enabled = TRUE;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'mailbox unavailable' USING ERRCODE = 'BZ002';
      END IF;
      v_is_owner := (v_mb_row.user_id IS NOT DISTINCT FROM p_user_id);
      IF NOT v_is_owner AND NOT v_grant.allow_delegated_mailboxes THEN
        RAISE EXCEPTION 'delegated mailboxes disabled on grant'
          USING ERRCODE = 'BZ330', HINT = '{"type":"delegated_mailboxes_disabled"}';
      END IF;
      IF NOT v_is_owner AND NOT EXISTS (
        SELECT 1 FROM public.mailbox_delegates
         WHERE mailbox_id = v_mb_id AND user_id = p_user_id AND permission = 'full_access'
      ) THEN
        RAISE EXCEPTION 'full_access required to trash delegated mail' USING ERRCODE = 'BZ002';
      END IF;

      DECLARE
        v_msg_ids BIGINT[];
        v_found_count INT;
        v_destroy_res JSONB;
        v_tid BIGINT;
      BEGIN
        SELECT COALESCE(array_agg(DISTINCT el::BIGINT ORDER BY el::BIGINT), '{}'::BIGINT[])
          INTO v_msg_ids
          FROM jsonb_array_elements_text(COALESCE(v_payload->'messageIds', '[]'::jsonb)) AS el
         WHERE el ~ '^[1-9][0-9]{0,18}$';

        IF cardinality(v_msg_ids) < 1 OR cardinality(v_msg_ids) > 25 THEN
          RAISE EXCEPTION 'messageIds must contain 1..25 valid IDs' USING ERRCODE = 'BZ331';
        END IF;

        IF EXISTS (
          SELECT 1
            FROM public.messages m
            JOIN public.message_tags mt ON mt.message_id = m.id AND mt.received_at = m.received_at
            JOIN public.tags t ON t.id = mt.tag_id
           WHERE m.mailbox_id = v_mb_id
             AND m.id = ANY(v_msg_ids)
             AND ((t.exclusive_group = 'location' AND t.name = 'Spam')
                  OR t.exclusive_group = 'quarantine'
                  OR t.name = 'Quarantined')
        ) THEN
          RAISE EXCEPTION 'Spam or Quarantined messages excluded'
            USING ERRCODE = 'BZ330', HINT = '{"type":"spam_or_quarantined_excluded"}';
        END IF;

        SELECT count(*)::int INTO v_found_count
          FROM public.messages
         WHERE mailbox_id = v_mb_id AND id = ANY(v_msg_ids) AND NOT is_deleted;
        IF v_found_count <> cardinality(v_msg_ids) THEN
          RAISE EXCEPTION 'one or more messages not found' USING ERRCODE = 'BZ332';
        END IF;

        v_destroy_res := public.jmap_email_set_destroy(v_mb_id, v_msg_ids);
        IF jsonb_array_length(COALESCE(v_destroy_res->'destroyed', '[]'::jsonb)) = 0 THEN
          RAISE EXCEPTION 'failed to trash messages' USING ERRCODE = 'BZ331';
        END IF;

        FOREACH v_tid IN ARRAY v_msg_ids LOOP
          INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
          VALUES (
            v_mb_id, p_user_id, 'email_set', v_tid,
            jsonb_strip_nulls(jsonb_build_object(
              'operation', 'agent_mail_trash',
              'agent_grant_id', v_grant_txt,
              'confirmation_id', v_act.id::TEXT
            ))
          );
        END LOOP;

        v_final_status := 'executed';
        v_result_summary := jsonb_build_object(
          'mailboxId', v_mb_id,
          'trashedIds', v_destroy_res->'destroyed',
          'state', COALESCE(v_destroy_res->>'newState', '')
        );
      END;

    ELSIF v_act.tool_name = 'calendar_propose_mutate' THEN
      v_mb_id := COALESCE(
        v_act.target_mailbox_id,
        NULLIF(v_payload->>'mailboxId', '')::BIGINT,
        v_primary_mb
      );
      IF v_mb_id IS NULL THEN
        RAISE EXCEPTION 'no target mailbox' USING ERRCODE = 'BZ332';
      END IF;

      DECLARE
        v_cal_action TEXT := lower(btrim(COALESCE(v_payload->>'action', '')));
        v_cal_id BIGINT := NULLIF(btrim(COALESCE(v_payload->>'calendarId', '')), '')::BIGINT;
        v_ev_id BIGINT := NULLIF(btrim(COALESCE(v_payload->>'eventId', '')), '')::BIGINT;
        v_delegated_from TEXT := NULLIF(btrim(COALESCE(v_payload->>'delegatedFrom', '')), '');
        v_cal_mb_id BIGINT := v_mb_id;
        v_cal_audit_mb_id BIGINT := v_mb_id;
        v_cal_owner_uid BIGINT;
        v_org_email TEXT := COALESCE(v_delegated_from, v_user_email);
        v_org_name TEXT := COALESCE(v_user_name, '');
        v_clean JSONB;
        v_res JSONB;
        v_created_id BIGINT;
        v_ev_row RECORD;
        v_att JSONB;
        v_has_non_org_att BOOLEAN := FALSE;
        v_invite_row JSONB;
      BEGIN
        IF v_cal_action NOT IN ('create', 'update', 'delete', 'cancel') THEN
          RAISE EXCEPTION 'invalid calendar action' USING ERRCODE = 'BZ331';
        END IF;

        IF v_cal_id IS NOT NULL THEN
          SELECT c.mailbox_id, m.user_id INTO v_cal_mb_id, v_cal_owner_uid
            FROM public.calendars c
            JOIN public.mailboxes m ON m.id = c.mailbox_id
           WHERE c.id = v_cal_id;
          IF NOT FOUND THEN
            RAISE EXCEPTION 'calendar not found' USING ERRCODE = 'BZ332';
          END IF;
        END IF;

        IF v_ev_id IS NOT NULL THEN
          SELECT ce.*, c.mailbox_id AS cal_mailbox_id, m.user_id AS cal_owner_uid
            INTO v_ev_row
            FROM public.calendar_events ce
            JOIN public.calendars c ON c.id = ce.calendar_id
            JOIN public.mailboxes m ON m.id = c.mailbox_id
           WHERE ce.id = v_ev_id
           FOR UPDATE OF ce;
          IF NOT FOUND THEN
            RAISE EXCEPTION 'calendar event not found' USING ERRCODE = 'BZ332';
          END IF;
          v_cal_id := v_ev_row.calendar_id;
          v_cal_mb_id := v_ev_row.cal_mailbox_id;
          v_cal_owner_uid := v_ev_row.cal_owner_uid;
        END IF;

        v_cal_audit_mb_id := CASE
          WHEN public.rls_caller_is_privileged() OR public.rls_mailbox_in_scope(v_cal_mb_id)
            THEN v_cal_mb_id
          ELSE v_mb_id
        END;

        -- Verify authorization on v_cal_mb_id / v_cal_id:
        -- either owner, delegated mailbox (with allow_delegated_mailboxes + permission),
        -- or shared calendar ACL ('write'/'admin').
        IF v_cal_mb_id <> v_primary_mb OR v_delegated_from IS NOT NULL THEN
          IF NOT v_grant.allow_delegated_mailboxes AND v_cal_id IS NULL THEN
            RAISE EXCEPTION 'delegated mailboxes disabled on grant' USING ERRCODE = 'BZ330';
          END IF;
          IF v_cal_owner_uid IS DISTINCT FROM p_user_id THEN
            IF NOT (
              (v_grant.allow_delegated_mailboxes AND EXISTS (
                SELECT 1 FROM public.mailbox_delegates
                 WHERE mailbox_id = v_cal_mb_id
                   AND user_id = p_user_id
                   AND permission IN ('full_access', 'manage_calendar', 'send_as')
              ))
              OR (v_cal_id IS NOT NULL AND (
                public.rls_calendar_acl_for_current_user(v_cal_id, ARRAY['write', 'admin'])
                OR (v_cal_owner_uid IS NOT NULL AND public.calendar_effective_acl(p_user_id, v_cal_owner_uid) IN ('write', 'admin'))
              ))
            ) THEN
              RAISE EXCEPTION 'calendar write permission denied' USING ERRCODE = 'BZ330';
            END IF;
          END IF;
        END IF;

        IF v_cal_action = 'create' THEN
          IF v_cal_id IS NULL THEN
            SELECT id INTO v_cal_id
              FROM public.calendars
             WHERE mailbox_id = v_cal_mb_id AND is_default = TRUE
             LIMIT 1;
            IF v_cal_id IS NULL THEN
              RAISE EXCEPTION 'no default calendar' USING ERRCODE = 'BZ332';
            END IF;
          END IF;

          v_clean := (v_payload - 'action' - 'mailboxId' - 'eventId')
                     || jsonb_build_object('calendarId', v_cal_id::text);
          v_res := public.jmap_calendar_event_set_create(
            v_cal_mb_id,
            p_user_id,
            v_org_email,
            jsonb_build_object('ev', v_clean)
          );
          v_created_id := NULLIF(v_res->'created'->>'ev', '')::BIGINT;
          IF v_created_id IS NULL THEN
            RAISE EXCEPTION 'calendar event creation failed: %', COALESCE((v_res->'notCreated'->'ev')::text, '{}')
              USING ERRCODE = 'BZ331';
          END IF;

          IF EXISTS (
            SELECT 1 FROM public.event_attendees ea
             WHERE ea.event_id = v_created_id
               AND lower(btrim(ea.email)) <> lower(btrim(v_org_email))
          ) THEN
            UPDATE public.calendar_events
               SET is_meeting = TRUE,
                   organizer_email = COALESCE(NULLIF(organizer_email, ''), v_org_email),
                   organizer_name = COALESCE(NULLIF(organizer_name, ''), v_org_name)
             WHERE id = v_created_id AND calendar_id = v_cal_id;

            SELECT p INTO v_imip_payload
              FROM public.calendar_finalize_create_invites(
                v_cal_mb_id, ARRAY[v_created_id], v_org_email, v_org_name
              ) AS p
             LIMIT 1;
          END IF;

          INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
          VALUES (
            v_cal_audit_mb_id, p_user_id, 'calendar_event_act', NULL,
            jsonb_strip_nulls(jsonb_build_object(
              'operation', 'agent_calendar_create',
              'event_id', v_created_id::TEXT,
              'calendar_id', v_cal_id::TEXT,
              'calendar_mailbox_id', CASE WHEN v_cal_audit_mb_id <> v_cal_mb_id THEN v_cal_mb_id ELSE NULL END,
              'agent_grant_id', v_grant_txt,
              'confirmation_id', v_act.id::TEXT
            ))
          );

          v_final_status := 'executed';
          v_result_summary := jsonb_strip_nulls(jsonb_build_object(
            'action', 'create',
            'eventId', v_created_id::TEXT,
            'calendarId', v_cal_id::TEXT,
            'state', COALESCE(v_res->>'newState', ''),
            'imipPayload', v_imip_payload
          ));

        ELSIF v_cal_action = 'update' THEN
          IF v_ev_id IS NULL THEN
            RAISE EXCEPTION 'eventId is required' USING ERRCODE = 'BZ331';
          END IF;
          v_clean := (v_payload - 'action' - 'mailboxId' - 'eventId' - 'calendarId' - 'attendees' - 'delegatedFrom');
          v_res := public.jmap_calendar_event_set_update(
            v_cal_mb_id,
            jsonb_build_object(v_ev_id::text, v_clean)
          );
          IF (v_res->'notUpdated'->(v_ev_id::text)) IS NOT NULL THEN
            RAISE EXCEPTION 'calendar event update failed' USING ERRCODE = 'BZ331';
          END IF;

          IF v_payload ? 'attendees' AND jsonb_typeof(v_payload->'attendees') = 'array' THEN
            DELETE FROM public.event_attendees WHERE event_id = v_ev_id;
            FOR v_att IN SELECT * FROM jsonb_array_elements(v_payload->'attendees') LOOP
              INSERT INTO public.event_attendees (event_id, email, name, role, status, rsvp)
              VALUES (
                v_ev_id,
                v_att->>'email',
                v_att->>'name',
                COALESCE(v_att->>'role', 'required'),
                'needs-action',
                TRUE
              );
            END LOOP;
          END IF;

          SELECT EXISTS (
            SELECT 1 FROM public.event_attendees ea
             WHERE ea.event_id = v_ev_id
               AND lower(btrim(ea.email)) <> lower(btrim(COALESCE(NULLIF(v_ev_row.organizer_email, ''), v_org_email)))
          ) INTO v_has_non_org_att;

          IF v_has_non_org_att THEN
            UPDATE public.calendar_events
               SET is_meeting = TRUE,
                   organizer_email = COALESCE(NULLIF(organizer_email, ''), v_org_email),
                   organizer_name = COALESCE(NULLIF(organizer_name, ''), v_org_name)
             WHERE id = v_ev_id AND calendar_id = v_cal_id;

            v_invite_row := public.jmap_calendar_event_send_update(v_cal_mb_id, v_ev_id);
            IF v_invite_row ? 'uid' THEN
              v_imip_payload := v_invite_row || jsonb_build_object('method', 'REQUEST');
            END IF;
          END IF;

          INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
          VALUES (
            v_cal_audit_mb_id, p_user_id, 'calendar_event_act', NULL,
            jsonb_strip_nulls(jsonb_build_object(
              'operation', 'agent_calendar_update',
              'event_id', v_ev_id::TEXT,
              'calendar_id', v_cal_id::TEXT,
              'calendar_mailbox_id', CASE WHEN v_cal_audit_mb_id <> v_cal_mb_id THEN v_cal_mb_id ELSE NULL END,
              'agent_grant_id', v_grant_txt,
              'confirmation_id', v_act.id::TEXT
            ))
          );

          v_final_status := 'executed';
          v_result_summary := jsonb_strip_nulls(jsonb_build_object(
            'action', 'update',
            'eventId', v_ev_id::TEXT,
            'calendarId', v_cal_id::TEXT,
            'state', COALESCE(v_res->>'newState', ''),
            'imipPayload', v_imip_payload
          ));

        ELSIF v_cal_action = 'cancel' THEN
          IF v_ev_id IS NULL THEN
            RAISE EXCEPTION 'eventId is required' USING ERRCODE = 'BZ331';
          END IF;
          IF v_ev_row.is_meeting THEN
            v_invite_row := public.calendar_send_invite(
              v_ev_id,
              COALESCE(NULLIF(v_ev_row.organizer_email, ''), v_org_email),
              v_cal_mb_id
            );
            IF v_invite_row ? 'uid' THEN
              v_imip_payload := v_invite_row || jsonb_build_object('method', 'CANCEL', 'status', 'cancelled');
            END IF;
          END IF;
          v_res := public.calendar_process_itip_cancel(
            v_ev_row.uid,
            v_cal_mb_id,
            COALESCE(NULLIF(v_ev_row.organizer_email, ''), v_org_email),
            NULL
          );
          INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
          VALUES (
            v_cal_audit_mb_id, p_user_id, 'calendar_event_act', NULL,
            jsonb_strip_nulls(jsonb_build_object(
              'operation', 'agent_calendar_cancel',
              'event_id', v_ev_id::TEXT,
              'calendar_id', v_cal_id::TEXT,
              'calendar_mailbox_id', CASE WHEN v_cal_audit_mb_id <> v_cal_mb_id THEN v_cal_mb_id ELSE NULL END,
              'agent_grant_id', v_grant_txt,
              'confirmation_id', v_act.id::TEXT
            ))
          );
          v_final_status := 'executed';
          v_result_summary := jsonb_strip_nulls(jsonb_build_object(
            'action', 'cancel',
            'eventId', v_ev_id::TEXT,
            'calendarId', v_cal_id::TEXT,
            'cancelled', TRUE,
            'imipPayload', v_imip_payload
          ));

        ELSIF v_cal_action = 'delete' THEN
          IF v_ev_id IS NULL THEN
            RAISE EXCEPTION 'eventId is required' USING ERRCODE = 'BZ331';
          END IF;
          IF v_ev_row.is_meeting THEN
            v_invite_row := public.calendar_send_invite(
              v_ev_id,
              COALESCE(NULLIF(v_ev_row.organizer_email, ''), v_org_email),
              v_cal_mb_id
            );
            IF v_invite_row ? 'uid' THEN
              v_imip_payload := v_invite_row || jsonb_build_object('method', 'CANCEL', 'status', 'cancelled');
            END IF;
          END IF;
          v_res := public.jmap_calendar_event_set_destroy(v_cal_mb_id, ARRAY[v_ev_id]);
          IF jsonb_array_length(COALESCE(v_res->'destroyed', '[]'::jsonb)) = 0 THEN
            RAISE EXCEPTION 'calendar event delete failed' USING ERRCODE = 'BZ332';
          END IF;
          INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
          VALUES (
            v_cal_audit_mb_id, p_user_id, 'calendar_event_act', NULL,
            jsonb_strip_nulls(jsonb_build_object(
              'operation', 'agent_calendar_delete',
              'event_id', v_ev_id::TEXT,
              'calendar_id', v_cal_id::TEXT,
              'calendar_mailbox_id', CASE WHEN v_cal_audit_mb_id <> v_cal_mb_id THEN v_cal_mb_id ELSE NULL END,
              'agent_grant_id', v_grant_txt,
              'confirmation_id', v_act.id::TEXT
            ))
          );
          v_final_status := 'executed';
          v_result_summary := jsonb_strip_nulls(jsonb_build_object(
            'action', 'delete',
            'eventId', v_ev_id::TEXT,
            'calendarId', v_cal_id::TEXT,
            'state', COALESCE(v_res->>'newState', ''),
            'imipPayload', v_imip_payload
          ));
        END IF;
      END;

    ELSIF v_act.tool_name = 'drive_share' THEN
      DECLARE
        v_space_id       BIGINT := NULLIF(btrim(COALESCE(v_payload->>'spaceId', '')), '')::BIGINT;
        v_folder_node_id BIGINT := NULLIF(btrim(COALESCE(v_payload->>'folderNodeId', '')), '')::BIGINT;
        v_grantee_id     BIGINT := NULLIF(btrim(COALESCE(v_payload->>'granteeUserId', '')), '')::BIGINT;
        v_role           TEXT := lower(btrim(COALESCE(v_payload->>'role', '')));
        v_space          public.drive_spaces%ROWTYPE;
        v_folder_space   BIGINT;
        v_folder_kind    TEXT;
        v_precheck       JSONB;
        v_res            JSONB;
      BEGIN
        IF v_space_id IS NULL OR v_grantee_id IS NULL OR v_role = '' THEN
          RAISE EXCEPTION 'invalid drive_share payload' USING ERRCODE = 'BZ331';
        END IF;

        PERFORM public.drive_tree_lock(v_space_id);
        SELECT * INTO v_space FROM public.drive_spaces WHERE id = v_space_id FOR SHARE;
        IF NOT FOUND THEN
          RAISE EXCEPTION 'drive space not found'
            USING ERRCODE = 'BZ332', HINT = '{"type":"not_found"}';
        END IF;
        IF v_space.classification <> 'regular'
           OR v_space.chat_channel_id IS NOT NULL
           OR v_space.meeting_id IS NOT NULL THEN
          RAISE EXCEPTION 'drive space is excluded from agent access'
            USING ERRCODE = 'BZ330', HINT = '{"type":"excluded_space"}';
        END IF;

        v_precheck := public.agent_drive_share_precheck(
          p_user_id, v_space_id, v_folder_node_id, NULL, v_grantee_id, v_role
        );
        IF COALESCE(v_precheck->>'status', '') <> 'ok' THEN
          IF v_precheck->>'status' = 'not_found' THEN
            RAISE EXCEPTION 'drive share target not found'
              USING ERRCODE = 'BZ332', HINT = '{"type":"not_found"}';
          ELSIF v_precheck->>'status' = 'excluded' THEN
            RAISE EXCEPTION 'drive space is excluded from agent access'
              USING ERRCODE = 'BZ330', HINT = '{"type":"excluded_space"}';
          ELSIF v_precheck->>'status' = 'forbidden' THEN
            RAISE EXCEPTION 'drive share forbidden: %', COALESCE(v_precheck->>'reason', 'forbidden')
              USING ERRCODE = 'BZ215', HINT = '{"type":"forbidden"}';
          ELSE
            RAISE EXCEPTION 'invalid drive_share arguments: %', COALESCE(v_precheck->>'detail', 'invalid')
              USING ERRCODE = 'BZ331', HINT = '{"type":"invalid"}';
          END IF;
        END IF;

        IF v_folder_node_id IS NOT NULL THEN
          SELECT space_id, kind INTO v_folder_space, v_folder_kind
            FROM public.drive_nodes
           WHERE id = v_folder_node_id AND deleted_at IS NULL AND purged_at IS NULL
           FOR SHARE;
          IF NOT FOUND OR v_folder_space <> v_space_id OR v_folder_kind <> 'folder' THEN
            RAISE EXCEPTION 'target folder not found' USING ERRCODE = 'BZ332';
          END IF;
          IF NOT public.drive_subtree_admin(p_user_id, v_folder_node_id) THEN
            RAISE EXCEPTION 'folder-admin rights required' USING ERRCODE = 'BZ140';
          END IF;
          v_res := public.drive_folder_member_grant(
            p_user_id, v_space_id, v_folder_node_id, v_grantee_id, v_role
          );
        ELSE
          IF NOT public.drive_runtime_has_space_root_capability(p_user_id, v_space_id, 'manage_acl') THEN
            RAISE EXCEPTION 'manager role required' USING ERRCODE = 'BZ140';
          END IF;
          v_res := public.drive_member_grant(
            p_user_id, v_space_id, v_grantee_id, v_role
          );
        END IF;

        IF v_res->>'status' = 'pending' THEN
          v_final_status := 'awaiting_org_approval';
          v_result_summary := jsonb_strip_nulls(jsonb_build_object(
            'heldForApproval', TRUE,
            'approvalRequestId', v_res->'requestId',
            'spaceId', v_space_id,
            'folderNodeId', CASE WHEN v_folder_node_id IS NULL THEN NULL ELSE v_folder_node_id::TEXT END,
            'granteeUserId', v_grantee_id,
            'role', v_role
          ));
        ELSE
          v_final_status := 'executed';
          v_result_summary := jsonb_strip_nulls(jsonb_build_object(
            'status', COALESCE(v_res->>'status', 'granted'),
            'spaceId', v_space_id,
            'folderNodeId', CASE WHEN v_folder_node_id IS NULL THEN NULL ELSE v_folder_node_id::TEXT END,
            'granteeUserId', v_grantee_id,
            'role', v_role
          ));
        END IF;
      END;

    ELSIF v_act.tool_name = 'drive_delete' THEN
      DECLARE
        v_node_id           BIGINT := NULLIF(btrim(COALESCE(v_payload->>'nodeId', '')), '')::BIGINT;
        v_expected_space_id BIGINT := NULLIF(btrim(COALESCE(v_payload->>'spaceId', '')), '')::BIGINT;
        v_locked_space_id   BIGINT;
        v_permanent         BOOLEAN := COALESCE((v_payload->>'permanent')::BOOLEAN, FALSE);
        v_node              public.drive_nodes%ROWTYPE;
        v_space             public.drive_spaces%ROWTYPE;
      BEGIN
        IF v_node_id IS NULL THEN
          RAISE EXCEPTION 'nodeId is required' USING ERRCODE = 'BZ331';
        END IF;

        SELECT n.space_id INTO v_locked_space_id FROM public.drive_nodes n
         WHERE n.id = v_node_id AND n.purged_at IS NULL
           AND public.drive_user_has_space_access(p_user_id,n.space_id);
        IF NOT FOUND THEN
          RAISE EXCEPTION 'drive node not found'
            USING ERRCODE = 'BZ332', HINT = '{"type":"not_found"}';
        END IF;
        PERFORM public.drive_tree_lock(v_locked_space_id);
        SELECT * INTO v_node
          FROM public.drive_nodes
         WHERE id = v_node_id AND space_id = v_locked_space_id
         FOR UPDATE;
        IF NOT FOUND OR v_node.purged_at IS NOT NULL THEN
          RAISE EXCEPTION 'drive node not found'
            USING ERRCODE = 'BZ332', HINT = '{"type":"not_found"}';
        END IF;
        IF v_expected_space_id IS NOT NULL AND v_node.space_id <> v_expected_space_id THEN
          RAISE EXCEPTION 'drive node moved after staging'
            USING ERRCODE = 'BZ331', HINT = '{"type":"node_moved_after_staging"}';
        END IF;

        SELECT * INTO v_space FROM public.drive_spaces WHERE id = v_node.space_id FOR SHARE;
        IF NOT FOUND THEN
          RAISE EXCEPTION 'drive space not found'
            USING ERRCODE = 'BZ332', HINT = '{"type":"not_found"}';
        END IF;
        IF v_space.classification <> 'regular'
           OR v_space.chat_channel_id IS NOT NULL
           OR v_space.meeting_id IS NOT NULL THEN
          RAISE EXCEPTION 'drive space is excluded from agent access'
            USING ERRCODE = 'BZ330', HINT = '{"type":"excluded_space"}';
        END IF;

        IF NOT public.drive_runtime_has_node_capability(p_user_id, v_node_id, 'delete') THEN
          RAISE EXCEPTION 'delete capability required' USING ERRCODE = 'BZ140';
        END IF;

        IF v_permanent THEN
          IF v_node.deleted_at IS NULL THEN
            RAISE EXCEPTION 'node must be trashed first' USING ERRCODE = 'BZ141';
          END IF;
          IF NOT public.drive_runtime_has_node_capability(p_user_id, v_node_id, 'manage_acl') THEN
            RAISE EXCEPTION 'manage_acl capability required' USING ERRCODE = 'BZ140';
          END IF;
          PERFORM public.drive_node_destroy(p_user_id, v_node_id);
        ELSE
          IF v_node.deleted_at IS NOT NULL THEN
            RAISE EXCEPTION 'node already deleted' USING ERRCODE = 'BZ332';
          END IF;
          PERFORM public.drive_node_trash(p_user_id, v_node_id);
        END IF;

        v_final_status := 'executed';
        v_result_summary := jsonb_build_object(
          'nodeId', v_node_id::TEXT,
          'spaceId', v_node.space_id,
          'permanent', v_permanent,
          'action', CASE WHEN v_permanent THEN 'destroyed' ELSE 'trashed' END
        );
      END;

    ELSIF v_act.tool_name = 'chat_post_message' THEN
      DECLARE
        v_chat_action   TEXT := lower(btrim(COALESCE(v_payload->>'action', 'post')));
        v_channel_id    BIGINT := NULLIF(btrim(COALESCE(v_payload->>'channelId', '')), '')::BIGINT;
        v_message_id    BIGINT := NULLIF(btrim(COALESCE(v_payload->>'messageId', '')), '')::BIGINT;
        v_parent_id     BIGINT := NULLIF(btrim(COALESCE(v_payload->>'parentMessageId', '')), '')::BIGINT;
        v_body          TEXT := v_payload->>'body';
        v_compliance_on BOOLEAN := COALESCE(
          (SELECT enabled FROM public.feature_toggles WHERE key = 'feature.chat_compliance'),
          FALSE
        );
        v_send_res      JSONB;
        v_new_msg_id    BIGINT;
        v_new_seq       BIGINT;
        v_msg_channel   BIGINT;
      BEGIN
        IF v_chat_action = 'post' THEN
          IF v_channel_id IS NULL THEN
            RAISE EXCEPTION 'channelId is required' USING ERRCODE = 'BZ331';
          END IF;
          v_send_res := public.chat_message_send(
            p_user_id, v_channel_id, v_body, v_parent_id
          );
          v_new_msg_id := (v_send_res->>'messageId')::BIGINT;
          v_new_seq := (v_send_res->>'seq')::BIGINT;
          PERFORM public.chat_access_audit(
            p_user_id, v_channel_id, 'message.send', 'message', v_new_msg_id,
            NULL, jsonb_build_object('seq', v_new_seq, 'confirmation_id', v_act.id::TEXT),
            p_ip, NULL
          );
          v_final_status := 'executed';
          v_result_summary := jsonb_build_object(
            'action', 'post',
            'channelId', v_channel_id::TEXT,
            'messageId', v_new_msg_id::TEXT,
            'seq', v_new_seq
          );
        ELSIF v_chat_action = 'edit' THEN
          IF v_message_id IS NULL THEN
            RAISE EXCEPTION 'messageId is required' USING ERRCODE = 'BZ331';
          END IF;
          SELECT channel_id INTO v_msg_channel
            FROM public.chat_messages
           WHERE id = v_message_id;
          IF v_msg_channel IS NULL OR (v_channel_id IS NOT NULL AND v_msg_channel <> v_channel_id) THEN
            RAISE EXCEPTION 'chat message not found or channel mismatch' USING ERRCODE = 'BZ167';
          END IF;
          v_new_seq := public.chat_message_edit(p_user_id, v_message_id, v_body);
          IF NOT v_compliance_on THEN
            PERFORM public.chat_access_audit(
              p_user_id, v_msg_channel, 'message.edit', 'message', v_message_id,
              NULL, jsonb_build_object('seq', v_new_seq, 'confirmation_id', v_act.id::TEXT),
              p_ip, NULL
            );
          END IF;
          v_final_status := 'executed';
          v_result_summary := jsonb_build_object(
            'action', 'edit',
            'channelId', v_msg_channel::TEXT,
            'messageId', v_message_id::TEXT,
            'seq', v_new_seq
          );
        ELSIF v_chat_action = 'delete' THEN
          IF v_message_id IS NULL THEN
            RAISE EXCEPTION 'messageId is required' USING ERRCODE = 'BZ331';
          END IF;
          SELECT channel_id INTO v_msg_channel
            FROM public.chat_messages
           WHERE id = v_message_id;
          IF v_msg_channel IS NULL OR (v_channel_id IS NOT NULL AND v_msg_channel <> v_channel_id) THEN
            RAISE EXCEPTION 'chat message not found or channel mismatch' USING ERRCODE = 'BZ167';
          END IF;
          v_new_seq := public.chat_message_delete(p_user_id, v_message_id);
          IF NOT v_compliance_on THEN
            PERFORM public.chat_access_audit(
              p_user_id, v_msg_channel, 'message.delete', 'message', v_message_id,
              NULL, jsonb_build_object('seq', v_new_seq, 'confirmation_id', v_act.id::TEXT),
              p_ip, NULL
            );
          END IF;
          v_final_status := 'executed';
          v_result_summary := jsonb_build_object(
            'action', 'delete',
            'channelId', v_msg_channel::TEXT,
            'messageId', v_message_id::TEXT,
            'seq', v_new_seq
          );
        ELSE
          RAISE EXCEPTION 'invalid chat_post_message action: %', v_chat_action
            USING ERRCODE = 'BZ331';
        END IF;
      END;

    ELSE
      RAISE EXCEPTION 'unsupported pending action tool: %', v_act.tool_name
        USING ERRCODE = 'BZ331';
    END IF;

  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS
      v_err_state = RETURNED_SQLSTATE,
      v_err_msg = MESSAGE_TEXT,
      v_err_hint = PG_EXCEPTION_HINT;
    v_final_status := 'failed';
    v_error_detail := left(
      COALESCE(NULLIF(v_err_state, ''), 'ERR') || ': ' || COALESCE(NULLIF(v_err_msg, ''), 'execution failed'),
      1024
    );
    v_result_summary := jsonb_strip_nulls(jsonb_build_object(
      'sqlstate', NULLIF(v_err_state, ''),
      'hint', NULLIF(v_err_hint, '')
    ));
  END;

  UPDATE public.agent_pending_actions
     SET status = v_final_status,
         result_summary = v_result_summary,
         error_detail = v_error_detail
   WHERE id = v_act.id
     AND user_id = p_user_id
     AND status = 'executing'
   RETURNING * INTO STRICT v_act;

  -- The winning claim holds the action lock through COMMIT. Keep this
  -- outside the domain savepoint so a missing receipt aborts the effect.
  -- Match the Rust confirm-approve envelope using PostgreSQL's canonical UUID.
  IF v_final_status IN ('executed', 'awaiting_org_approval') THEN
    INSERT INTO public.rust_operation_receipts (operation_id, family, command)
    VALUES (
      left(encode(sha256(convert_to('agent-op:confirm-approve:' || v_act.id::text, 'UTF8')), 'hex'), 32)::uuid,
      'agent', 'pending_action.execute'
    )
    RETURNING operation_id INTO STRICT v_operation_id;
  END IF;

  INSERT INTO public.agent_audit_log (
    user_id, agent_grant_id, client_id, surface, tool_or_action,
    target_type, target_ids, outcome, confirmation_id, metadata, client_ip
  )
  VALUES (
    p_user_id,
    v_act.agent_grant_id,
    v_act.client_id,
    'http',
    'action.approve.' || v_act.tool_name,
    'agent_pending_action',
    ARRAY[v_act.id::TEXT],
    CASE
      WHEN v_final_status = 'executed' THEN 'ok'
      WHEN v_final_status = 'awaiting_org_approval' THEN 'confirmation_required'
      ELSE 'error'
    END,
    v_act.id,
    jsonb_strip_nulls(jsonb_build_object(
      'final_status', v_final_status,
      'mailbox_id', v_act.target_mailbox_id,
      'error_detail', v_error_detail
    )),
    p_ip
  );

  PERFORM public.app_notify(
    'agent_pending',
    jsonb_build_object(
      'event', v_final_status,
      'user_id', p_user_id,
      'action_id', v_act.id::TEXT
    )::text
  );
  IF v_primary_mb IS NOT NULL THEN
    PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || v_primary_mb || ':0:AgentPending');
  END IF;

  RETURN jsonb_strip_nulls(jsonb_build_object(
    'status', v_final_status,
    'actionId', v_act.id::TEXT,
    'actionStatus', v_final_status,
    'decidedAt', to_char(v_act.decided_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
    'resultSummary', v_result_summary,
    'errorDetail', v_error_detail
  ));
END;
$$;

-- Source: sql/reducers/drive_file_lock.sql
-- mailserver/sql/reducers/drive_file_lock.sql
-- Acquire/heartbeat/presence (§5.4, §6.3). The lock row is ALSO the
-- open-from provenance record (§5.3): (branch_id|NULL=main, version_id).
-- Invoker-rights: INSERT/UPDATE own rows pass the V115 RLS write policies.
--
-- AUTOPLAN batch-1 #1 (lock-acquire race): a bare "check row, then INSERT
-- ... ON CONFLICT DO UPDATE ... WHERE user_id=p_user_id" leaves a window
-- where two concurrent acquires both read "free" and both think they won.
-- FIX: serialize every acquire attempt on THIS file through drive_files'
-- own row (SELECT ... FOR UPDATE) -- a concurrent call for the SAME node_id
-- blocks here until this call commits, so by the time it reads
-- drive_file_locks the state is guaranteed current. The INSERT ... ON
-- CONFLICT ... RETURNING check below is defense in depth (batch-1 #1's
-- "verify the write landed"), not the primary guard.
CREATE OR REPLACE FUNCTION drive_file_lock(
  p_user_id      bigint,
  p_node_id      bigint,
  p_mode         text    DEFAULT 'soft',
  p_branch_id    bigint  DEFAULT NULL,
  p_version_id   bigint  DEFAULT NULL,
  p_device_label text    DEFAULT NULL,
  p_ttl_minutes  int     DEFAULT 480
) RETURNS jsonb AS $$
DECLARE
  v_space_id bigint; v_ttl int; v_existing drive_file_locks%ROWTYPE;
  v_version_id bigint; v_fresh boolean := false; v_effective_mode text; v_ok boolean;
BEGIN
  IF p_mode NOT IN ('soft','hard') THEN
    RAISE EXCEPTION 'invalid lock mode' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"mode must be soft or hard"}';
  END IF;
  v_ttl := LEAST(GREATEST(COALESCE(p_ttl_minutes, 480), 5), 1440);

  SELECT n.space_id INTO v_space_id FROM drive_nodes n
   WHERE n.id = p_node_id AND n.kind = 'file' AND n.deleted_at IS NULL;
  IF v_space_id IS NULL THEN
    RAISE EXCEPTION 'not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"file not found"}';
  END IF;
  PERFORM public.drive_require_node_capability(p_user_id,p_node_id,'modify_content');
  PERFORM public.drive_tree_lock(v_space_id);
  PERFORM 1 FROM public.drive_files f JOIN public.drive_nodes n ON n.id = f.node_id
   WHERE f.node_id = p_node_id AND f.space_id = v_space_id AND n.space_id = v_space_id
     AND n.deleted_at IS NULL AND n.purged_at IS NULL
   FOR UPDATE OF f;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"file not found"}';
  END IF;
  PERFORM public.drive_require_node_mutation_capability(
    p_user_id,p_node_id,'modify_content');
  IF p_branch_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM drive_file_branches b
       WHERE b.id = p_branch_id AND b.file_node_id = p_node_id AND b.status IN ('open','review')) THEN
    RAISE EXCEPTION 'unknown branch' USING ERRCODE='BZ150',
      HINT='{"type":"branchError","detail":"branch not open on this file"}';
  END IF;

  v_version_id := COALESCE(p_version_id,
    (SELECT COALESCE(b.head_version_id, f.head_version_id)
       FROM drive_files f LEFT JOIN drive_file_branches b ON b.id = p_branch_id
      WHERE f.node_id = p_node_id));
  IF v_version_id IS NULL THEN
    RAISE EXCEPTION 'file has no version to lock' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"file has no saved version yet"}';
  END IF;

  SELECT * INTO v_existing FROM drive_file_locks WHERE node_id = p_node_id;

  IF FOUND AND v_existing.user_id <> p_user_id AND v_existing.expires_at > now() THEN
    RETURN jsonb_build_object('status','held','holderId',v_existing.user_id,
      'mode',v_existing.mode,'since',v_existing.acquired_at,'expiresAt',v_existing.expires_at,
      'branchId',v_existing.branch_id);
  END IF;

  IF FOUND AND v_existing.user_id <> p_user_id THEN          -- expired: takeover
    DELETE FROM drive_file_locks WHERE node_id = p_node_id;
    v_fresh := true;
  ELSIF NOT FOUND THEN
    v_fresh := true;
  END IF;

  -- Same-holder re-acquire (AUTOPLAN batch-3 #2, supersedes batch-1 #8's
  -- literal "renew expires_at only"): ALWAYS renew + refresh branch/version/
  -- device_label; mode may only ESCALATE. soft->hard is a fresh checkout
  -- (audited like an acquire); hard + p_mode='soft' keeps 'hard' and just
  -- renews -- never a silent downgrade. The response always carries the
  -- EFFECTIVE mode.
  IF NOT v_fresh AND v_existing.mode = 'soft' AND p_mode = 'hard' THEN
    v_fresh := true;   -- escalation: audited exactly like a fresh acquire
  END IF;
  v_effective_mode := CASE
    WHEN v_fresh THEN p_mode
    WHEN v_existing.mode = 'hard' THEN 'hard'
    ELSE p_mode
  END;

  INSERT INTO drive_file_locks (node_id, space_id, user_id, branch_id, version_id,
                                device_label, mode, acquired_at, expires_at)
  VALUES (p_node_id, v_space_id, p_user_id, p_branch_id, v_version_id,
          p_device_label, v_effective_mode,
          CASE WHEN v_fresh THEN now() ELSE v_existing.acquired_at END,
          now() + make_interval(mins => v_ttl))
  ON CONFLICT (node_id) DO UPDATE SET
      mode = v_effective_mode, branch_id = EXCLUDED.branch_id,
      version_id = EXCLUDED.version_id, device_label = EXCLUDED.device_label,
      expires_at = EXCLUDED.expires_at
    WHERE drive_file_locks.user_id = p_user_id
  RETURNING true INTO v_ok;
  IF NOT v_ok THEN
    -- Defense in depth: under the FOR UPDATE serialization above this arm is
    -- unreachable, but never silently succeed if it somehow is (batch-1 #1).
    SELECT * INTO v_existing FROM drive_file_locks WHERE node_id = p_node_id;
    RETURN jsonb_build_object('status','held','holderId',v_existing.user_id,
      'mode',v_existing.mode,'since',v_existing.acquired_at,'expiresAt',v_existing.expires_at,
      'branchId',v_existing.branch_id);
  END IF;

  IF v_fresh THEN
    PERFORM drive_access_audit(p_user_id, v_space_id, 'lock.acquire', 'node', p_node_id,
      NULL, jsonb_build_object('mode', v_effective_mode, 'branchId', p_branch_id), NULL, NULL);
    PERFORM app_notify('drive', json_build_object('spaceId', v_space_id,
      'kind', 'lock', 'nodeId', p_node_id)::text);             -- presence nudge, not journaled
  END IF;
  RETURN jsonb_build_object('status', CASE WHEN v_fresh THEN 'acquired' ELSE 'renewed' END,
    'expiresAt', now() + make_interval(mins => v_ttl), 'mode', v_effective_mode);
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/drive_version_set_delete_protection.sql
CREATE OR REPLACE FUNCTION public.drive_version_set_delete_protection(
  p_user_id bigint, p_version_id bigint, p_protected boolean
) RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public AS $$
BEGIN
  IF p_user_id IS NULL OR (NOT public.rls_caller_is_privileged() AND
     p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint) THEN
    RAISE EXCEPTION 'actor does not match authenticated context' USING ERRCODE = '42501';
  END IF;
  RETURN public.drive_version_delete_protection_write(p_user_id, p_version_id, p_protected);
END;
$$;
REVOKE ALL ON FUNCTION public.drive_version_set_delete_protection(bigint,bigint,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_version_set_delete_protection(bigint,bigint,boolean)
  TO setjoin_app, setjoin_worker, setjoin_owner;

-- Source: sql/reducers/drive_audit_actions.sql
-- Closed event catalog shared by drive_access_audit and the admin UI.
CREATE OR REPLACE FUNCTION public.drive_audit_actions() RETURNS JSONB
LANGUAGE sql STABLE AS $$
  -- The MEET Drive-History emitter (drive_meet_history_emit.sql): the three
  -- frozen lifecycle points meet contributes into Drive's §9.3 chain through
  -- THIS Drive-owned ingest — meet never appends directly.
  SELECT '[
    "space.create","classification.change","policy.change","quota.change",
    "member.grant","member.revoke","share.requested","share.approved","share.denied",
    "node.create","node.rename","node.move","node.trash","node.restore","node.destroy",
    "version.create","view","preview",
    "export.request","export.approve","export.deny","export.download","export.print",
    "branch.create","branch.rename","branch.review","branch.merge","branch.discard",
    "label.set","label.remove","lock.acquire","lock.release","lock.break",
    "folderadmin.grant","folderadmin.revoke","trash.adminRestore","alarm.fire",
    "acl.grant","acl.revoke","acl.expire","acl.inheritance.break",
    "acl.inheritance.resume","acl.emergency.grant","acl.emergency.revoke",
    "acl.request","acl.approve","acl.deny","acl.lease.consume",
    "office.launch","office.revoke","office.lock","office.unlock",
    "office.save","office.save.reject","office.cohort.finish","office.provider.policy",
    "office.local_open","office.provider.remove",
    "meet.recording.stopped","meet.annotation.committed","meet.presentation.pinned",
    "version.delete_protection.set"
  ]'::jsonb;
$$;
REVOKE ALL ON FUNCTION public.drive_audit_actions() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_audit_actions() TO setjoin_app, setjoin_worker, setjoin_owner;

-- Source: sql/reducers/trg_drive_version_worm_fn.sql
CREATE OR REPLACE FUNCTION public.trg_drive_version_worm_fn() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
  v_state record;
  v_core_same boolean;
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.delete_protected OR NEW.delete_protected_by IS NOT NULL OR NEW.delete_protected_at IS NOT NULL THEN
      RAISE EXCEPTION 'use the version protection reducer' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;

  IF TG_OP = 'DELETE' THEN
    -- Trigger mode verifies L3 coverage without acquiring new locks.
    PERFORM public.drive_version_lock_holds(OLD.space_id, OLD.file_node_id);
  END IF;
  SELECT * INTO v_state FROM public.drive_version_protection_state(
    OLD.space_id, OLD.created_at, OLD.delete_protected, OLD.file_node_id);
  IF NOT FOUND OR (TG_OP = 'DELETE' AND v_state.effective) THEN
    RAISE EXCEPTION 'version protected from deletion' USING ERRCODE='BZ145',
      HINT='{"type":"immutable","detail":"version protected from deletion"}';
  END IF;
  IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;

  -- A caller-settable GUC must never authorize a tag change. The worker
  -- reducer owns the transition. Allow the users FK to clear only attribution.
  IF (NEW.delete_protected, NEW.delete_protected_by, NEW.delete_protected_at)
       IS DISTINCT FROM (OLD.delete_protected, OLD.delete_protected_by, OLD.delete_protected_at)
     AND (current_user <> 'setjoin_worker' OR
          current_setting('app.drive_protection_write', true) IS DISTINCT FROM 'on')
     AND NOT (pg_trigger_depth() > 1 AND NEW.delete_protected_by IS NULL
              AND NEW.delete_protected = OLD.delete_protected
              AND NEW.delete_protected_at IS NOT DISTINCT FROM OLD.delete_protected_at) THEN
    RAISE EXCEPTION 'use the version protection reducer' USING ERRCODE = '42501';
  END IF;
  IF NEW.space_id <> OLD.space_id OR NEW.file_node_id <> OLD.file_node_id THEN
    RAISE EXCEPTION 'version cannot move between files' USING ERRCODE='BZ145',
      HINT='{"type":"immutable","detail":"version cannot move between files"}';
  END IF;
  IF v_state.worm_active THEN
    v_core_same := NEW.id = OLD.id AND NEW.file_node_id = OLD.file_node_id
       AND NEW.content_sha256 = OLD.content_sha256 AND NEW.size_bytes = OLD.size_bytes
       AND NEW.parent_version_id IS NOT DISTINCT FROM OLD.parent_version_id
       AND NEW.conflict_of IS NOT DISTINCT FROM OLD.conflict_of
       AND NEW.author_user_id = OLD.author_user_id AND NEW.created_at = OLD.created_at
       AND NEW.note IS NOT DISTINCT FROM OLD.note
       AND NEW.merged_from_version_id IS NOT DISTINCT FROM OLD.merged_from_version_id;
    IF v_core_same AND NEW.branch_id IS NOT DISTINCT FROM OLD.branch_id THEN
      RETURN NEW;
    END IF;
    IF v_core_same AND OLD.branch_id IS NULL AND NEW.branch_id IS NOT NULL
       AND NEW.preview_sha256 IS NOT DISTINCT FROM OLD.preview_sha256
       AND NEW.preview_status IS NOT DISTINCT FROM OLD.preview_status THEN
      RETURN NEW;
    END IF;
    RAISE EXCEPTION 'gxp version immutable inside retention'
      USING ERRCODE='BZ145', HINT='{"type":"immutable","detail":"record is under retention"}';
  END IF;
  RETURN NEW;
END;
$$;

-- Source: sql/reducers/trg_drive_protected_chunk_fn.sql
-- Keep the content manifest live even under direct chunk DML. The preview
-- worker may still replace renditions. A parent cascade has no live version.
CREATE OR REPLACE FUNCTION public.trg_drive_protected_chunk_fn() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
  v_version record;
BEGIN
  IF OLD.stream = 'content' OR NOT public.rls_caller_is_privileged() THEN
    SELECT v.space_id, v.file_node_id, v.created_at, v.delete_protected INTO v_version
      FROM public.drive_file_versions v
     WHERE v.id = OLD.version_id AND (public.rls_caller_is_privileged()
        OR public.drive_member_role(v.space_id,
             NULLIF(current_setting('app.current_user_id', true), '')::bigint) IN ('manager','editor'));
    IF FOUND THEN
      -- Only verify prior L3 admission. Never wait on the parent version.
      PERFORM public.drive_version_lock_holds(v_version.space_id, v_version.file_node_id);
      IF (SELECT effective FROM public.drive_version_protection_state(
            v_version.space_id, v_version.created_at, v_version.delete_protected, v_version.file_node_id)) IS NOT FALSE THEN
        RAISE EXCEPTION 'version content protected' USING ERRCODE='BZ145',
          HINT='{"type":"immutable","detail":"version content protected"}';
      END IF;
    END IF;
  END IF;
  IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
  RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.trg_drive_protected_chunk_fn() FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.trg_drive_protected_chunk_fn() TO setjoin_worker, setjoin_owner;

-- Source: sql/reducers/drive_file_versions_list.sql
CREATE OR REPLACE FUNCTION public.drive_file_versions_list(
  p_user_id bigint, p_file_node_id bigint
) RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_space_id bigint;
  v_can_protect boolean;
BEGIN
  IF NOT public.rls_caller_is_privileged() AND
     (p_user_id IS NULL OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint) THEN
    RAISE EXCEPTION 'actor does not match authenticated context' USING ERRCODE = '42501';
  END IF;

  SELECT n.space_id INTO v_space_id
    FROM public.drive_nodes n
    JOIN public.drive_spaces s ON s.id = n.space_id
   WHERE n.id = p_file_node_id AND n.kind = 'file' AND n.purged_at IS NULL
     AND public.drive_runtime_has_node_capability(p_user_id, p_file_node_id, 'read_metadata')
     AND (s.chat_channel_id IS NULL OR EXISTS (
       SELECT 1 FROM public.chat_message_attachments ca
         JOIN public.chat_messages msg ON msg.id = ca.message_id AND msg.channel_id = s.chat_channel_id
         JOIN public.chat_channel_members hcm ON hcm.channel_id = msg.channel_id AND hcm.user_id = p_user_id
        WHERE ca.file_node_id = n.id AND ca.channel_id = s.chat_channel_id AND msg.deleted_at IS NULL
          AND msg.seq > COALESCE(hcm.history_floor_seq, 0)
          AND (hcm.history_floor_seq IS NULL OR msg.created_at >= hcm.joined_at)));
  IF v_space_id IS NULL THEN
    RAISE EXCEPTION 'file not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"file not found"}';
  END IF;

  v_can_protect := public.drive_version_can_protect(p_user_id, v_space_id, p_file_node_id);
  RETURN (
    SELECT COALESCE(jsonb_agg(jsonb_build_object(
      'id', v.id, 'parentVersionId', v.parent_version_id, 'conflictOf', v.conflict_of,
      'sha256', v.content_sha256, 'size', v.size_bytes, 'contentType', v.content_type,
      'author', v.author_user_id,
      'authorName', public.drive_node_actor_label(p_user_id, p_file_node_id, v.author_user_id),
      'deviceLabel', v.device_label, 'note', v.note, 'previewStatus', v.preview_status,
      'createdAt', to_char(v.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
      'branchId', v.branch_id,
      'deleteProtected', v.delete_protected, 'deleteProtectedBy', v.delete_protected_by,
      'deleteProtectedAt', to_char(v.delete_protected_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
      'legalHoldActive', protection.legal_hold_active, 'wormActive', protection.worm_active,
      'effectiveDeleteProtected', protection.effective,
      'canSetDeleteProtection', v_can_protect,
      'labels', ARRAY(SELECT l.label FROM public.drive_version_labels l
                       WHERE l.version_id = v.id ORDER BY l.label)
    ) ORDER BY v.id DESC), '[]'::jsonb)
      FROM public.drive_file_versions v
      CROSS JOIN LATERAL public.drive_version_protection_state(
        v.space_id, v.created_at, v.delete_protected, v.file_node_id) protection
     WHERE v.file_node_id = p_file_node_id AND v.space_id = v_space_id
       AND public.drive_runtime_has_node_capability(p_user_id, p_file_node_id, 'read_metadata')
  );
END;
$$;

-- Source: sql/reducers/drive_version_cleanup_pinned.sql
-- Scan external FK references once per cleanup, never once per version.
-- ON DELETE SET NULL on ancestry would UPDATE a retained child's WORM core.
CREATE OR REPLACE FUNCTION public.drive_version_cleanup_pinned(p_space_id bigint, p_file_node_id bigint)
RETURNS TABLE(version_id bigint)
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = pg_catalog, public AS $$
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    RAISE EXCEPTION 'Drive maintenance role required' USING ERRCODE = '42501';
  END IF;
  RETURN QUERY
    WITH targets AS MATERIALIZED (
      SELECT v.id FROM public.drive_file_versions v
       WHERE v.space_id = p_space_id AND (p_file_node_id IS NULL OR v.file_node_id = p_file_node_id)
    ), pins AS (
      SELECT r.version_id AS id FROM public.meeting_recordings r JOIN targets t ON t.id = r.version_id
      UNION ALL
      SELECT m.drive_version_id FROM public.meeting_presentations m JOIN targets t ON t.id = m.drive_version_id
      UNION ALL
      SELECT h.drive_version_id FROM public.drive_meet_history_events h WHERE h.space_id = p_space_id
      UNION ALL
      SELECT e.base_version_id FROM public.office_editor_sessions e WHERE e.space_id = p_space_id
      UNION ALL
      SELECT unnest(ARRAY[r.expected_base_id, r.result_version_id])
        FROM public.office_save_receipts r WHERE r.space_id = p_space_id
      UNION ALL
      SELECT unnest(ARRAY[b.head_version_id, b.forked_from_version_id])
        FROM public.drive_file_branches b
        JOIN public.office_save_receipts r ON r.result_branch_id = b.id AND r.space_id = b.space_id
       WHERE b.space_id = p_space_id
      UNION ALL
      SELECT unnest(ARRAY[child.parent_version_id, child.conflict_of, child.merged_from_version_id])
        FROM public.drive_file_versions child
        JOIN public.drive_spaces s ON s.id = child.space_id AND s.classification = 'gxp'
        CROSS JOIN LATERAL public.drive_version_protection_state(
          child.space_id, child.created_at, child.delete_protected, child.file_node_id) state
       WHERE child.space_id = p_space_id AND state.worm_active
    )
    SELECT t.id FROM targets t WHERE EXISTS (SELECT 1 FROM pins p WHERE p.id = t.id);
END;
$$;
REVOKE ALL ON FUNCTION public.drive_version_cleanup_pinned(bigint,bigint) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.drive_version_cleanup_pinned(bigint,bigint) TO setjoin_worker;

-- Source: sql/reducers/drive_version_prune.sql
-- Worker-only. Rank the entire file before excluding protected versions,
-- so retaining an old version does not consume a newer version's keep slot.
CREATE OR REPLACE FUNCTION public.drive_version_prune(p_space_id bigint, p_keep int)
RETURNS int LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
  v_bytes bigint;
  v_n int;
  v_channel bigint;
  v_locked_channel bigint;
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'Drive pruning requires READ COMMITTED' USING ERRCODE='25001';
  END IF;
  IF NOT public.rls_caller_is_privileged() THEN
    RAISE EXCEPTION 'Drive maintenance role required' USING ERRCODE = '42501';
  END IF;
  SELECT s.chat_channel_id INTO v_channel FROM public.drive_spaces s
   WHERE s.id = p_space_id AND public.rls_caller_is_privileged();
  IF NOT FOUND THEN RETURN 0; END IF;
  IF public.drive_version_lock_holds(p_space_id) IS DISTINCT FROM v_channel THEN
    RAISE EXCEPTION 'Chat binding changed before prune' USING ERRCODE='40001';
  END IF;
  PERFORM public.drive_tree_lock(p_space_id);
  SELECT s.chat_channel_id INTO v_locked_channel FROM public.drive_spaces s
   WHERE s.id = p_space_id FOR NO KEY UPDATE;
  IF NOT FOUND OR v_locked_channel IS DISTINCT FROM v_channel THEN
    RAISE EXCEPTION 'Chat binding changed during prune' USING ERRCODE='40001';
  END IF;

  PERFORM public.drive_version_lock_holds(p_space_id,NULL,true);
  WITH ranked AS (
    SELECT v.id, row_number() OVER (PARTITION BY v.file_node_id ORDER BY v.id DESC) AS rn
      FROM public.drive_file_versions v WHERE v.space_id = p_space_id
  ), removed AS (
    DELETE FROM public.drive_file_versions v USING ranked r
     WHERE v.space_id = p_space_id AND v.id = r.id AND r.rn > p_keep
       AND v.branch_id IS NULL
       AND NOT (SELECT effective FROM public.drive_version_protection_state(
         v.space_id, v.created_at, v.delete_protected, v.file_node_id))
       AND NOT EXISTS (SELECT 1 FROM public.drive_version_cleanup_pinned(p_space_id, NULL) p
                        WHERE p.version_id = v.id)
       AND NOT EXISTS (SELECT 1 FROM public.drive_files f WHERE f.head_version_id = v.id)
       AND NOT EXISTS (SELECT 1 FROM public.drive_file_branches b
                        WHERE b.head_version_id = v.id OR b.forked_from_version_id = v.id)
       AND NOT EXISTS (SELECT 1 FROM public.drive_file_versions m WHERE m.merged_from_version_id = v.id)
       AND NOT EXISTS (SELECT 1 FROM public.drive_file_locks l WHERE l.version_id = v.id)
       AND NOT EXISTS (SELECT 1 FROM public.drive_export_grants g WHERE g.version_id = v.id)
       AND NOT EXISTS (SELECT 1 FROM public.chat_message_attachments a WHERE a.version_id = v.id)
    RETURNING v.size_bytes
  )
  SELECT count(*), COALESCE(sum(size_bytes), 0) INTO v_n, v_bytes FROM removed;
  IF v_n > 0 THEN PERFORM public.drive_space_quota_charge(p_space_id, -v_bytes); END IF;
  RETURN v_n;
END;
$$;
REVOKE ALL ON FUNCTION public.drive_version_prune(bigint,integer) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.drive_version_prune(bigint,integer) TO setjoin_worker;

-- Source: sql/reducers/drive_node_destroy_hard.sql
-- Tier-2 maintenance, leaf first. false means the node is still present,
-- even if this pass reclaimed some of its versions.
CREATE OR REPLACE FUNCTION public.drive_node_destroy_hard(p_node_id bigint)
RETURNS boolean LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
  v_space_id bigint;
  v_kind text;
  v_channel bigint;
  v_locked_channel bigint;
  v_bytes bigint;
  v_ids bigint[];
  v_partial boolean;
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'Drive destruction requires READ COMMITTED' USING ERRCODE='25001';
  END IF;
  IF NOT public.rls_caller_is_privileged() THEN
    RAISE EXCEPTION 'Drive maintenance role required' USING ERRCODE = '42501';
  END IF;
  SELECT n.space_id, s.chat_channel_id INTO v_space_id, v_channel
    FROM public.drive_nodes n JOIN public.drive_spaces s ON s.id = n.space_id
   WHERE n.id = p_node_id AND n.purged_at IS NOT NULL AND public.rls_caller_is_privileged();
  IF NOT FOUND THEN RETURN false; END IF;
  IF public.drive_version_lock_holds(v_space_id,p_node_id) IS DISTINCT FROM v_channel THEN
    RAISE EXCEPTION 'Chat binding changed before destruction' USING ERRCODE='40001';
  END IF;
  PERFORM public.drive_tree_lock(v_space_id);
  SELECT n.kind, s.chat_channel_id INTO v_kind, v_locked_channel
    FROM public.drive_nodes n JOIN public.drive_spaces s ON s.id = n.space_id
   WHERE n.id = p_node_id AND n.space_id = v_space_id AND n.purged_at IS NOT NULL
   FOR NO KEY UPDATE OF n, s;
  IF NOT FOUND THEN RETURN false; END IF;
  IF v_locked_channel IS DISTINCT FROM v_channel THEN
    RAISE EXCEPTION 'Chat binding changed during destruction' USING ERRCODE='40001';
  END IF;
  IF EXISTS (SELECT 1 FROM public.drive_nodes
                           WHERE space_id = v_space_id AND parent_id = p_node_id) THEN
    RETURN false;
  END IF;

  IF v_kind = 'file' THEN
    IF EXISTS (SELECT 1 FROM public.meeting_recordings
                WHERE file_node_id = p_node_id AND public.rls_caller_is_privileged()) THEN
      RETURN false;
    END IF;
    PERFORM 1 FROM public.drive_files WHERE space_id = v_space_id AND node_id = p_node_id FOR UPDATE;
    PERFORM 1 FROM public.drive_file_versions
     WHERE space_id = v_space_id AND file_node_id = p_node_id ORDER BY id FOR UPDATE;
    PERFORM public.drive_version_lock_holds(v_space_id,p_node_id,true);

    SELECT COALESCE(array_agg(id) FILTER (WHERE NOT keep), '{}'::bigint[]),
           COALESCE(bool_or(keep), false)
      INTO v_ids, v_partial
      FROM (
        SELECT v.id, state.effective OR p.version_id IS NOT NULL AS keep
          FROM public.drive_file_versions v
          LEFT JOIN public.drive_version_cleanup_pinned(v_space_id, p_node_id) p ON p.version_id = v.id
          CROSS JOIN LATERAL public.drive_version_protection_state(
            v.space_id, v.created_at, v.delete_protected, v.file_node_id) state
         WHERE v.space_id = v_space_id AND v.file_node_id = p_node_id
      ) candidates;

    IF v_partial THEN
      -- Prefer the newest protected version. A file kept solely by an
      -- external FK still needs a navigable head and matching metadata.
      UPDATE public.drive_files f
         SET head_version_id = survivor.id, size_bytes = survivor.size_bytes,
             content_type = survivor.content_type
        FROM (
          SELECT v.id, v.size_bytes, v.content_type
            FROM public.drive_file_versions v
            CROSS JOIN LATERAL public.drive_version_protection_state(
              v.space_id, v.created_at, v.delete_protected, v.file_node_id) state
           WHERE v.space_id = v_space_id AND v.file_node_id = p_node_id
             AND NOT (v.id = ANY(v_ids))
           ORDER BY state.effective DESC, v.id DESC LIMIT 1
        ) survivor
       WHERE f.space_id = v_space_id AND f.node_id = p_node_id
         AND (f.head_version_id IS NULL OR f.head_version_id = ANY(v_ids));
      IF cardinality(v_ids) = 0 THEN RETURN false; END IF;
    ELSE
      UPDATE public.drive_files SET head_version_id = NULL
       WHERE space_id = v_space_id AND node_id = p_node_id;
    END IF;

    DELETE FROM public.chat_message_attachments
     WHERE file_node_id = p_node_id AND public.rls_caller_is_privileged()
       AND (NOT v_partial OR version_id = ANY(v_ids));
    DELETE FROM public.drive_file_locks
     WHERE space_id = v_space_id AND node_id = p_node_id AND (NOT v_partial OR version_id = ANY(v_ids));
    UPDATE public.drive_file_versions SET branch_id = NULL
     WHERE space_id = v_space_id AND file_node_id = p_node_id AND id = ANY(v_ids)
       AND branch_id IS NOT NULL;

    IF v_partial THEN
      -- Both branch endpoints are NOT NULL. Retain the branch if a surviving
      -- endpoint, interior version or checkout still needs it.
      WITH survivors AS (
        SELECT b.id, min(v.id) AS first_id, max(v.id) AS last_id
          FROM public.drive_file_branches b
          JOIN public.drive_file_versions v ON v.space_id = b.space_id AND v.file_node_id = b.file_node_id
           AND (v.branch_id = b.id OR v.id IN (b.head_version_id, b.forked_from_version_id)
             OR EXISTS (SELECT 1 FROM public.drive_file_locks l
                         WHERE l.space_id = b.space_id AND l.branch_id = b.id AND l.version_id = v.id))
         WHERE b.space_id = v_space_id AND b.file_node_id = p_node_id
           AND (b.head_version_id = ANY(v_ids) OR b.forked_from_version_id = ANY(v_ids))
           AND NOT (v.id = ANY(v_ids))
         GROUP BY b.id
      )
      UPDATE public.drive_file_branches b
         SET head_version_id = CASE WHEN b.head_version_id = ANY(v_ids) THEN s.last_id ELSE b.head_version_id END,
             forked_from_version_id = CASE WHEN b.forked_from_version_id = ANY(v_ids)
                                           THEN s.first_id ELSE b.forked_from_version_id END
        FROM survivors s
       WHERE b.space_id = v_space_id AND b.file_node_id = p_node_id AND b.id = s.id;
    END IF;
    DELETE FROM public.drive_file_branches
     WHERE space_id = v_space_id AND file_node_id = p_node_id
       AND (NOT v_partial OR head_version_id = ANY(v_ids) OR forked_from_version_id = ANY(v_ids));
    UPDATE public.drive_file_versions SET merged_from_version_id = NULL
     WHERE space_id = v_space_id AND merged_from_version_id = ANY(v_ids)
       AND NOT (id = ANY(v_ids));

    DELETE FROM public.drive_export_grants WHERE space_id = v_space_id AND version_id = ANY(v_ids);
    -- The cascade releases only the deleted versions' chunk references.
    WITH removed AS (
      DELETE FROM public.drive_file_versions v
       WHERE v.space_id = v_space_id AND v.file_node_id = p_node_id AND v.id = ANY(v_ids)
         AND NOT (SELECT effective FROM public.drive_version_protection_state(
           v.space_id, v.created_at, v.delete_protected, v.file_node_id))
       RETURNING v.size_bytes
    )
    SELECT COALESCE(sum(size_bytes), 0) INTO v_bytes FROM removed;
    PERFORM public.drive_space_quota_charge(v_space_id, -v_bytes);
    IF v_partial OR EXISTS (SELECT 1 FROM public.drive_file_versions
                             WHERE space_id = v_space_id AND file_node_id = p_node_id) THEN
      RETURN false;
    END IF;
  END IF;

  DELETE FROM public.drive_nodes
   WHERE id = p_node_id AND space_id = v_space_id AND purged_at IS NOT NULL;
  RETURN FOUND;
END;
$$;
REVOKE ALL ON FUNCTION public.drive_node_destroy_hard(bigint) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.drive_node_destroy_hard(bigint) TO setjoin_worker;

-- Source: sql/reducers/drive_cleanup_lock_set.sql
-- One snapshot of the candidate spaces and bindings. Parallel arrays keep
-- NULL (ordinary space) distinct from every Chat channel. The caller must
-- pin these bindings before L6 mutations and before the ACL retention leg.
CREATE OR REPLACE FUNCTION public.drive_cleanup_lock_set(
  p_extra_spaces bigint[], p_extra_channels bigint[], p_include_trash boolean,
  OUT space_ids bigint[], OUT channel_bindings bigint[]
) LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
  v_channels bigint[];
  v_id bigint;
BEGIN
  PERFORM public.work_queue_require_worker();
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'Drive cleanup requires READ COMMITTED' USING ERRCODE='25001';
  END IF;
  -- Include all old tier-two parents, even if not leaves until a later pass.
  WITH candidates AS (
    SELECT unnest(p_extra_spaces) AS space_id
    UNION
    SELECT n.space_id FROM public.drive_nodes n
     WHERE p_include_trash AND (
       (n.deleted_at < now() - interval '30 days' AND n.purged_at IS NULL)
       OR n.purged_at < now() - interval '30 days')
  )
  SELECT COALESCE(array_agg(s.id ORDER BY s.id), '{}'::bigint[]),
         COALESCE(array_agg(s.chat_channel_id ORDER BY s.id), '{}'::bigint[])
    INTO space_ids, channel_bindings
    FROM candidates x JOIN public.drive_spaces s ON s.id = x.space_id;

  v_channels := ARRAY(
    SELECT id FROM unnest(channel_bindings || p_extra_channels) t(id) WHERE id IS NOT NULL
    UNION
    SELECT m.channel_id FROM public.drive_nodes n
      JOIN public.chat_message_attachments a ON a.file_node_id = n.id
      JOIN public.chat_messages m ON m.id = a.message_id
     WHERE n.space_id = ANY(space_ids)
    ORDER BY 1
  );
  -- L3 is shared by all hold writers. Never lock channel rows for cleanup.
  FOREACH v_id IN ARRAY v_channels LOOP
    PERFORM pg_advisory_xact_lock(hashtext('chat_hold_chan_' || v_id::text));
  END LOOP;
  FOREACH v_id IN ARRAY space_ids LOOP
    PERFORM public.drive_tree_lock(v_id);
  END LOOP;
  -- pg_locks alone also sees session-level locks. Bind this exact reservation
  -- to the current transaction and expire it automatically at transaction end.
  PERFORM set_config('app.drive_cleanup_reserved', jsonb_build_object(
    'xid', pg_current_xact_id()::text, 'spaces', space_ids,
    'bindings', channel_bindings, 'channels', v_channels)::text, true);
END;
$$;
REVOKE ALL ON FUNCTION public.drive_cleanup_lock_set(bigint[],bigint[],boolean) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.drive_cleanup_lock_set(bigint[],bigint[],boolean) TO setjoin_worker;

-- Source: sql/reducers/drive_cleanup_pin_spaces.sql
-- At L6, pin and compare the ACTUAL locked rows, including NULL transitions.
-- The nested single-node entry can now only reuse the batch's L3/L5.
CREATE OR REPLACE FUNCTION public.drive_cleanup_pin_spaces(
  p_spaces bigint[], p_bindings bigint[]
) RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
  v_row record;
  v_index integer := 0;
  v_plan jsonb := NULLIF(current_setting('app.drive_cleanup_reserved',true),'')::jsonb;
BEGIN
  PERFORM public.work_queue_require_worker();
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'Drive cleanup requires READ COMMITTED' USING ERRCODE='25001';
  END IF;
  IF v_plan->>'xid' IS DISTINCT FROM pg_current_xact_id()::text
     OR v_plan->'spaces' IS DISTINCT FROM to_jsonb(p_spaces)
     OR v_plan->'bindings' IS DISTINCT FROM to_jsonb(p_bindings) THEN
    RAISE EXCEPTION 'missing or stale cleanup reservation' USING ERRCODE='40001';
  END IF;
  -- A worker calling the array overload must supply a real reservation.
  -- Check the entire key set in one scan before accepting any L6 row lock.
  IF EXISTS (
    WITH required AS (
      SELECT hashtextextended('setjoin:drive-tree:' || s.id::text, 0) AS key
        FROM unnest(p_spaces) s(id)
      UNION ALL
      SELECT hashtext('chat_hold_chan_' || c.id)::bigint
        FROM jsonb_array_elements_text(v_plan->'channels') c(id)
    )
    SELECT 1 FROM required r WHERE NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_locks l
       WHERE l.pid = pg_backend_pid() AND l.locktype = 'advisory'
         AND l.granted AND l.mode = 'ExclusiveLock' AND l.objsubid = 1
         AND l.classid::bigint = ((r.key >> 32) & 4294967295)
         AND l.objid::bigint = (r.key & 4294967295))
  ) THEN
    RAISE EXCEPTION 'missing cleanup lock reservation' USING ERRCODE='40001';
  END IF;
  FOR v_row IN
    SELECT s.id, s.chat_channel_id FROM public.drive_spaces s
     WHERE s.id = ANY(p_spaces) ORDER BY s.id FOR SHARE OF s
  LOOP
    v_index := v_index + 1;
    IF v_row.id IS DISTINCT FROM p_spaces[v_index]
       OR v_row.chat_channel_id IS DISTINCT FROM p_bindings[v_index] THEN
      RAISE EXCEPTION 'cleanup space binding changed' USING ERRCODE='40001';
    END IF;
  END LOOP;
  IF v_index IS DISTINCT FROM cardinality(p_spaces)
     OR v_index IS DISTINCT FROM cardinality(p_bindings) THEN
    RAISE EXCEPTION 'cleanup space disappeared' USING ERRCODE='40001';
  END IF;
END;
$$;
REVOKE ALL ON FUNCTION public.drive_cleanup_pin_spaces(bigint[],bigint[]) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.drive_cleanup_pin_spaces(bigint[],bigint[]) TO setjoin_worker;

-- Source: sql/reducers/drive_sweep_age_trash.sql
-- mailserver/sql/reducers/drive_sweep_age_trash.sql
-- Standalone entry. The maintenance caller includes ACL retention spaces
-- in the same tier-one + tier-two pre-scan and passes that frozen set below.
CREATE OR REPLACE FUNCTION public.drive_sweep_age_trash(OUT p_aged INT, OUT p_destroyed INT)
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
  v_spaces bigint[];
  v_bindings bigint[];
BEGIN
  SELECT space_ids, channel_bindings INTO v_spaces, v_bindings
    FROM public.drive_cleanup_lock_set('{}', '{}', true);
  SELECT t.p_aged, t.p_destroyed INTO p_aged, p_destroyed
    FROM public.drive_sweep_age_trash(v_spaces, v_bindings) t;
END;
$$;

CREATE OR REPLACE FUNCTION public.drive_sweep_age_trash(
  p_spaces bigint[], p_bindings bigint[], OUT p_aged INT, OUT p_destroyed INT
) LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
  v_pass INT; v_row RECORD;
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'Drive sweep requires READ COMMITTED' USING ERRCODE='25001';
  END IF;
  -- Validates app.drive_cleanup_reserved, pg_locks and actual bindings.
  PERFORM public.drive_cleanup_pin_spaces(p_spaces, p_bindings);
  -- tier-1 aging: user-trash older than 30 d falls to tier 2 (purged_by NULL
  -- = aged by the system, not a manager action — AUTOPLAN batch-2 #8).
  -- ponytail: 30 d / 30 d are fixed v1 windows; promote to policy knobs if asked.
  -- ponytail (AUTOPLAN batch-2 #9): drive_node_trash stamps every row in a
  -- trashed subtree with the SAME deleted_at, so an aged subtree's rows all
  -- age out together here and each gets its own 'destroy' journal row — a
  -- deliberate divergence from drive_node_destroy's once-per-root journal
  -- (feed noise on a large aged subtree). Upgrade to a batch-roots-only
  -- notify loop if that noise is ever a real complaint.
  p_aged := 0;
  FOR v_row IN
    WITH aged AS (
      UPDATE public.drive_nodes n
         SET purged_at = now(), purged_by = NULL
        FROM unnest(p_spaces, p_bindings) AS locked(space_id, channel_id)
        JOIN public.drive_spaces s ON s.id = locked.space_id
         AND s.chat_channel_id IS NOT DISTINCT FROM locked.channel_id
       WHERE n.space_id = s.id AND n.deleted_at < now() - interval '30 days' AND n.purged_at IS NULL
       RETURNING n.space_id, n.id
    ) SELECT space_id, id FROM aged
  LOOP
    p_aged := p_aged + 1;
    PERFORM drive_notify_change(v_row.space_id, v_row.id, 'destroy');
  END LOOP;

  -- tier-2 grace expiry: hard-destroy leaf-first until no progress
  -- (gxp-in-retention rows return false and simply remain — I-16).
  p_destroyed := 0;
  LOOP
    v_pass := 0;
    FOR v_row IN
      SELECT n.space_id, n.id FROM public.drive_nodes n
       WHERE n.space_id = ANY(p_spaces) AND n.purged_at < now() - interval '30 days'
         AND NOT EXISTS (SELECT 1 FROM drive_nodes c WHERE c.parent_id = n.id)
       ORDER BY n.space_id, n.id FOR NO KEY UPDATE OF n
    LOOP
      IF drive_node_destroy_hard(v_row.id) THEN v_pass := v_pass + 1; END IF;
    END LOOP;
    p_destroyed := p_destroyed + v_pass;
    EXIT WHEN v_pass = 0;
  END LOOP;
END;
$$;
REVOKE ALL ON FUNCTION public.drive_sweep_age_trash(bigint[],bigint[]) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.drive_sweep_age_trash(bigint[],bigint[]) TO setjoin_worker;

-- Source: sql/reducers/drive_maintenance_sweep.sql
-- mailserver/sql/reducers/drive_maintenance_sweep.sql
-- pool). P5 Task 6 adds export-grant pruning: the durable e-sig record lives
-- in drive_audit_log forever (export.approve/deny/download), so pruning the
-- operational drive_export_grants row loses nothing. P6 Task 4 adds the
-- two-level trash cadence; P6 Task 5 adds audit-alarm evaluation (no new
-- worker — rides this same tick). Task 10 (C6 part 1) extracted the alarm
-- leg into its own drive_alarm_evaluate() reducer. Task 11 (C6 part 2)
-- measured the remaining legs against the deletion test (CONTEXT.md
-- §Measured duplication): journal/claims/grants are each a single DELETE
-- statement (grants' WHERE just wraps onto multiple lines) — a shallow
-- split, so they stay inline, ponytail-annotated below. The trash cadence
-- (age→destroy) is two loops + a computed retry-until-no-progress pass —
-- a real, independently testable body — so it moved to
-- drive_sweep_age_trash(). WORM retries + tmp-reap stay Go-side (Task 21).
-- Chat A2 Task 6 adds the orphan-chunk reaper leg: trg_drive_chunk_zero_ref_fn
-- (V114) only enqueues onto drive_chunk_gc_queue on an UPDATE OF ref_count,
-- so a chunk that is registered and STAYS at ref_count=0 (an
-- uploaded-but-never-sent chat attachment; a pre-existing drive bug,
-- codebase-review #4) never gets queued and leaks forever, unmetered. This
-- leg enqueues those onto the SAME gc_queue rail once the last
-- proof-of-possession claim has expired — the existing worker-side
-- gcChunks/gcDeleteOne (worker.go, untouched) does the actual DB-row +
-- storage-object delete, re-verifying ref_count=0 atomically. A
-- version-referenced chunk (ref_count>0) is never selected.
-- Wave 2.6 (#553): worker-only Drive change-journal pruner aligned onto
-- effective_journal_retention_days(COALESCE(p_max_window_days, 90)) + per-space
-- high-water cap so Drive journal retention never undercuts configured offline
-- windows or the 30-day floor while keeping the existing 90-day default intact.
CREATE OR REPLACE FUNCTION prune_drive_changes(
  p_max_window_days INT DEFAULT 90,
  p_high_water      INT DEFAULT 50000
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_deleted        BIGINT := 0;
  v_n              BIGINT;
  v_retention_days INT;
  v_high_water     INT;
  v_cutoff         TIMESTAMPTZ;
BEGIN
  PERFORM public.work_queue_require_worker();

  v_retention_days := public.effective_journal_retention_days(COALESCE(p_max_window_days, 90));
  v_high_water     := GREATEST(COALESCE(p_high_water, 50000), 0);
  v_cutoff         := now() - make_interval(days => v_retention_days);

  -- Arm 1: contiguous prefix-only age prune per space_id.
  WITH bounds AS (
    SELECT space_id,
           MIN(seq) FILTER (WHERE at >= v_cutoff) AS keep_from_seq
      FROM public.drive_changes
     GROUP BY space_id
  ),
  del AS (
    DELETE FROM public.drive_changes d
     USING bounds b
     WHERE d.space_id = b.space_id
       AND (b.keep_from_seq IS NULL OR d.seq < b.keep_from_seq)
    RETURNING 1
  )
  SELECT count(*) INTO v_n FROM del;
  v_deleted := v_deleted + v_n;

  WITH ranked AS (
    SELECT space_id, seq,
           dense_rank() OVER (PARTITION BY space_id ORDER BY seq DESC) AS rnk
      FROM public.drive_changes
  ),
  del2 AS (
    DELETE FROM public.drive_changes d
     USING ranked r
     WHERE d.space_id = r.space_id
       AND d.seq      = r.seq
       AND r.rnk > v_high_water
    RETURNING 1
  )
  SELECT count(*) INTO v_n FROM del2;
  v_deleted := v_deleted + v_n;

  RETURN v_deleted;
END;
$$;

DO $$
BEGIN
  REVOKE ALL ON FUNCTION public.prune_drive_changes(integer, integer) FROM PUBLIC;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_app') THEN
    REVOKE ALL ON FUNCTION public.prune_drive_changes(integer, integer) FROM setjoin_app;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_worker') THEN
    GRANT EXECUTE ON FUNCTION public.prune_drive_changes(integer, integer) TO setjoin_worker;
  END IF;
END $$;

CREATE OR REPLACE FUNCTION public.drive_maintenance_sweep() RETURNS JSONB
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
  v_journal INT; v_access_journal INT; v_claims INT; v_grants_pruned INT;
  v_aged INT; v_destroyed INT;
  v_fired INT; v_orphan_chunks INT;
  v_retention_days INT; v_high_water INT;
  v_spaces bigint[];
  v_bindings bigint[];
  v_acl_spaces bigint[];
BEGIN
  v_retention_days := public.effective_journal_retention_days(90);
  v_high_water     := COALESCE(
    (SELECT (value #>> '{}')::int FROM public.system_config WHERE key = 'offline_journal_high_water'),
    50000
  );
  v_journal := public.prune_drive_changes(v_retention_days, v_high_water)::int;
  -- Re-clamp after prune_drive_changes (which calls effective_journal_retention_days
  -- internally) so drive_access_invalidations retention is always >= drive_changes
  -- retention even under a concurrent offline_policies increase.
  v_retention_days := GREATEST(v_retention_days, public.effective_journal_retention_days(90));

  -- Reserve both tiers and every candidate invalidation space before L6.
  -- Reserve all L3/L5 once. After trash cleanup, lock
  -- generation rows in space order. Never trust UPDATE's physical order.
  SELECT space_ids, channel_bindings INTO v_spaces, v_bindings
    FROM public.drive_cleanup_lock_set(ARRAY(
      SELECT DISTINCT i.space_id FROM public.drive_access_invalidations i
       WHERE i.created_at < now() - make_interval(days => v_retention_days)
    ), '{}', true);
  -- ponytail: single INSERT...SELECT, inline — reuses drive_chunk_gc_queue,
  -- no new deletion path. Order vs. the claims DELETE below doesn't matter:
  -- this only cares whether a NON-expired claim exists, which that DELETE
  -- (it only removes expired ones) never changes.
  INSERT INTO public.drive_chunk_gc_queue (scope_key, sha256)
  SELECT c.scope_key, c.sha256
    FROM public.drive_chunks c
   WHERE c.ref_count = 0
     AND NOT EXISTS (
       SELECT 1 FROM public.drive_upload_claims cl
        WHERE cl.scope_key = c.scope_key AND cl.sha256 = c.sha256
          AND cl.claimed_at >= now() - interval '7 days')
  ON CONFLICT DO NOTHING;
  GET DIAGNOSTICS v_orphan_chunks = ROW_COUNT;

  -- ponytail: 1-line DELETE, inline (same reasoning).
  DELETE FROM drive_upload_claims WHERE claimed_at < now() - interval '7 days';
  GET DIAGNOSTICS v_claims = ROW_COUNT;
  -- ponytail: still a single DELETE statement (the WHERE just wraps across
  -- lines for the two-branch OR) — extracting it would be a shallow split.
  DELETE FROM drive_export_grants
   WHERE (consumed_at IS NOT NULL AND consumed_at < now() - interval '30 days')
      OR (consumed_at IS NULL AND expires_at < now() - interval '7 days');
  GET DIAGNOSTICS v_grants_pruned = ROW_COUNT;

  -- ── two-level trash cadence (P6 Task 4, spec §3.5) ──────────────────────
  -- Task 11: the age→destroy cadence itself now lives in
  -- drive_sweep_age_trash() — a real, independently testable body (two
  -- loops + a retry-until-no-progress pass), unlike the legs above.
  SELECT p_aged, p_destroyed INTO v_aged, v_destroyed
    FROM public.drive_sweep_age_trash(v_spaces, v_bindings);

  -- L5.5 comes last, after every trash mutation under L5 and L6.
  v_acl_spaces := ARRAY(
    SELECT g.space_id FROM public.drive_acl_generations g
     WHERE g.space_id = ANY(v_spaces)
     ORDER BY g.space_id FOR UPDATE OF g
  );
  WITH doomed AS MATERIALIZED (
    SELECT space_id,max(cursor) AS floor FROM public.drive_access_invalidations
     WHERE space_id = ANY(v_acl_spaces)
       AND created_at<now()-make_interval(days => v_retention_days) GROUP BY space_id
  ), floors AS (
    UPDATE public.drive_acl_generations g
       SET retained_after_cursor=GREATEST(g.retained_after_cursor,d.floor)
      FROM doomed d WHERE g.space_id=d.space_id RETURNING g.space_id, g.retained_after_cursor
  )
  DELETE FROM public.drive_access_invalidations i
   USING floors g
   WHERE i.space_id = ANY(v_acl_spaces) AND i.space_id=g.space_id AND i.cursor<g.retained_after_cursor;
  GET DIAGNOSTICS v_access_journal=ROW_COUNT;

  -- ── audit-alarm evaluation (P6 Task 5, spec §9.3) ───────────────────────
  -- Task 10: the evaluator itself now lives in drive_alarm_evaluate().
  v_fired := drive_alarm_evaluate();

  RETURN jsonb_build_object('journalPruned', v_journal,
                            'accessJournalPruned',v_access_journal,'claimsPruned', v_claims,
                            'grantsPruned', v_grants_pruned,
                            'trashAged', v_aged, 'trashDestroyed', v_destroyed,
                            'alarmsFired', v_fired, 'orphanChunksQueued', v_orphan_chunks);
END;
$$;

-- Source: sql/reducers/chat_member_add.sql
-- chat_member_add.sql — owner/admin member add (extracted verbatim from the
-- legacy chat_channel.sql bundle per WP3 one-reducer-per-file; body unchanged
-- except the WP3 audit_write call inside the actual-insert arm).

CREATE OR REPLACE FUNCTION chat_member_add(
    p_user_id bigint, p_channel_id bigint, p_add_id bigint
) RETURNS void AS $$
DECLARE
    v_role text;
    v_kind text;
    v_federated boolean;
    v_channel_change_seq bigint;
    v_guest_can_post boolean;
    v_guest_history_from_join boolean;
    v_is_guest boolean;
BEGIN
    -- (1) Guest door (spec P2): the CALLER being a guest is denied full stop
    -- — even though a guest may itself be an addABLE target (P15 asymmetry,
    -- below), it can never act as the adder. Placed before any other
    -- validation so the deny is not an oracle for anything else (e.g. the
    -- dm/group_dm BZ162 check, or the owner/admin BZ161 check).
    IF is_guest_account(p_user_id) THEN
        RAISE EXCEPTION 'not available to guest accounts'
            USING ERRCODE='BZ215', HINT='{"type":"forbidden","detail":"not available to guest accounts"}';
    END IF;
    -- Membership triggers re-enter these locks before checking case coverage.
    PERFORM pg_advisory_xact_lock(hashtext('chat_hold_user_' || p_add_id::text));
    PERFORM pg_advisory_xact_lock(hashtext('chat_hold_chan_' || p_channel_id::text));
    -- (2) P12 arm 1 (BZ199 genre): lock the channel row so a concurrent
    -- federation bind cannot race this add — the two arms are checked under
    -- the SAME row lock federation_room_create takes.
    SELECT kind, (federated_peer_domain IS NOT NULL OR federated_room_id IS NOT NULL), change_seq
      INTO v_kind, v_federated, v_channel_change_seq
      FROM chat_channels WHERE id = p_channel_id FOR NO KEY UPDATE;
    -- (3) member sets are immutable for dm/group_dm — they define the
    -- channel's identity (member_key). "Add people to a DM" is a client
    -- gesture that calls chat_dm_open with the larger member set instead
    -- (grill Q5).
    IF v_kind IN ('dm', 'group_dm') THEN
        RAISE EXCEPTION 'cannot add members to a dm/group_dm'
            USING ERRCODE='BZ162', HINT='{"type":"invalidArguments"}';
    END IF;
    -- (4) P12 arm 1 (the C2 standing obligation, BZ216): a guest account can
    -- never be added to a channel with a federation binding (dm-shaped or
    -- room-shaped) — a guest's content must never leave the tenant via a
    -- federation peer (spec §4A residency promise). Checked under the SAME
    -- FOR NO KEY UPDATE row lock taken at (2).
    IF v_federated AND is_guest_account(p_add_id) THEN
        RAISE EXCEPTION 'a guest account cannot join a federated channel'
            USING ERRCODE='BZ216', HINT='{"type":"forbidden","detail":"channel is federation-bound; guests are excluded (residency)"}';
    END IF;
    -- (5) owner/admin authority check. NOTE (Task 8, E-M3-mandated order):
    -- arm (4) above now fires BEFORE this check, so an authed non-guest caller
    -- who knows a channel id CAN distinguish "bound AND target-is-guest" (BZ216)
    -- from other outcomes without owner/admin rights — a narrow residual oracle
    -- (channel-binding + target-guest-status only, no membership/content leak),
    -- accepted as the cost of enforcing the residency refusal under the lock.
    -- The dm/group_dm (BZ162) and this owner/admin (BZ161) checks still gate
    -- everything else.
    SELECT role INTO v_role FROM chat_channel_members
     WHERE channel_id = p_channel_id AND user_id = p_user_id;
    IF v_role IS NULL OR v_role NOT IN ('owner', 'admin') THEN
        RAISE EXCEPTION 'owner/admin required'
            USING ERRCODE='BZ161', HINT='{"type":"forbidden"}';
    END IF;
    -- (6) C-5: guest-target grants serialize against guest_set_status (FOR
    -- SHARE vs its FOR UPDATE) and refuse a non-active guest (BZ219) — a
    -- grant either lands before a disable (and its clean-slate sweep deletes
    -- it) or waits and is refused. No-op/no-lock for member targets.
    -- Deliberately AFTER (2)'s channel read and (5)'s role check so lock
    -- order stays channel->satellite, and immediately before the INSERT.
    PERFORM guest_require_grantable(p_add_id);
    SELECT s.can_post, s.history_from_join
      INTO v_guest_can_post, v_guest_history_from_join
      FROM guest_chat_policy_snapshot(p_add_id) s;
    v_is_guest := FOUND;
    INSERT INTO chat_channel_members
        (channel_id, user_id, role, can_post, history_floor_seq)
      VALUES (
        p_channel_id, p_add_id, 'member',
        CASE WHEN v_is_guest THEN v_guest_can_post ELSE NULL END,
        CASE WHEN v_is_guest AND v_guest_history_from_join
             THEN v_channel_change_seq ELSE NULL END
      )
      ON CONFLICT (channel_id, user_id) DO NOTHING;
    -- F9: notify only on an actual insert — re-adding an existing member is a
    -- silent no-op, never a duplicate push.
    IF FOUND THEN
        -- A4a Task 3: member.add act, actor = p_user_id, target = p_add_id.
        IF COALESCE((SELECT enabled FROM feature_toggles
                     WHERE key = 'feature.chat_compliance'), FALSE) THEN
            PERFORM chat_access_audit(p_user_id, p_channel_id, 'member.add',
              'member', p_add_id, NULL, jsonb_build_object('userId', p_add_id, 'role', 'member'), NULL, NULL);
        END IF;

        -- WP3 audit coverage: an ACTUAL member add is a membership
        -- transition (the ON CONFLICT re-add arm is a no-op and writes no
        -- row).
        PERFORM audit_write(
            p_user_id, 'chat_member_add', 'chat_channel', p_channel_id,
            NULL,
            jsonb_build_object('userId', p_add_id, 'role', 'member'),
            NULL, NULL, 'core');
        PERFORM notify_chat_state(p_channel_id, 'member_added', NULL, NULL);
    END IF;
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/chat_org_defaults.sql
-- chat_org_defaults.sql: org-default channel management (Pillar A3 QoL
-- Task 12 — an A1 deferral pull-in: a 10k-seat org flipping feature.chat
-- must not land every user in an empty app; #general seeding is the
-- rollout-day experience).
--
-- org_default_channels (V122 §G) is an org catalog with NO RLS (admin
-- config, not per-user data — same posture as feature_toggles/
-- retention_policies) — the admin write-gate lives here, not on the table.
--
-- BZ161 here has ORG-admin, not channel-admin, semantics (docs/reducer-
-- error-codes.md's BZ161 raiser list is updated to say so): gated on
-- users.is_local_admin, the same flag ensure_admin.sql/provision_account.sql
-- already treat as "the org admin", not channel ownership/role.
--
-- Membership by policy, not by choice (grill-decided): org-default
-- membership is system-maintained and non-revocable BY THE MEMBER — see
-- chat_channel.sql's chat_member_remove for the leave-rejection guard this
-- table drives. Exits are unmark (this file) or deactivating the user
-- (out of scope here — deactivation does not currently remove chat
-- memberships at all, org-default or not).

CREATE OR REPLACE FUNCTION chat_org_default_set(
    p_admin_user_id bigint, p_channel_id bigint, p_on boolean
) RETURNS void AS $$
DECLARE
    v_new_user_id bigint;
    v_users bigint[];
    v_any_added   boolean := false;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM users WHERE id = p_admin_user_id AND is_local_admin = TRUE) THEN
        RAISE EXCEPTION 'org admin required'
            USING ERRCODE='BZ161', HINT='{"type":"forbidden","detail":"org admin required"}';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM chat_channels WHERE id = p_channel_id AND kind = 'channel') THEN
        RAISE EXCEPTION 'channel not found'
            USING ERRCODE='BZ170', HINT='{"type":"notFound"}';
    END IF;
    -- Pillar C2 Task 2 (Q14 arm 2): a channel already bound to a federated
    -- room may never become org-default — arm 1 (federation_room_create
    -- refusing an ALREADY org-default channel) lives in
    -- federation_room_create.sql; this is the reverse direction, same
    -- reasoning (an org-default channel federates every employee's
    -- messages with no individual opt-out), same code.
    IF p_on AND EXISTS (
         SELECT 1 FROM chat_channels WHERE id = p_channel_id AND federated_room_id IS NOT NULL) THEN
        RAISE EXCEPTION 'a channel bound to a federated room cannot be marked org-default'
            USING ERRCODE='BZ209', HINT='{"type":"conflict","detail":"channel is bound to a federated room"}';
    END IF;

    IF p_on THEN
        -- org_default_channels itself has a channel FK. Reserve every
        -- backfill user before that FK can take a channel KEY SHARE.
        v_users := ARRAY(SELECT u.id FROM users u WHERE u.enabled
                          AND NOT is_guest_account(u.id) ORDER BY u.id);
        FOREACH v_new_user_id IN ARRAY v_users LOOP
            PERFORM pg_advisory_xact_lock(hashtext('chat_hold_user_' || v_new_user_id::text));
        END LOOP;
        PERFORM pg_advisory_xact_lock(hashtext('chat_hold_chan_' || p_channel_id::text));
        INSERT INTO org_default_channels (channel_id) VALUES (p_channel_id)
          ON CONFLICT (channel_id) DO NOTHING;
        -- Mark → backfill-join ALL existing enabled users in one shot
        -- (idempotent: ON CONFLICT DO NOTHING per membership row). One
        -- aggregate notify for the whole backfill, not one per backfilled
        -- user (the fan-out-ceiling posture chat_channel/AGENTS.md already
        -- documents — a per-user notify here would multiply that ceiling by
        -- however many users a bulk mark backfills). Audit-chain coverage
        -- (pipeline review fix) is per-user — one member.join act per
        -- newly-backfilled member, since "who could see this channel at
        -- time T" is unanswerable without one — but the notify stays
        -- aggregate.
        FOR v_new_user_id IN
            INSERT INTO chat_channel_members (channel_id, user_id, role)
              SELECT p_channel_id, u.id, 'member' FROM users u
               WHERE u.id = ANY(v_users) AND u.enabled
                 -- Guest exclusion (spec §4.1): org-default membership is an
                 -- org-people concept; guests join only by explicit add.
                 AND NOT is_guest_account(u.id)
              ON CONFLICT (channel_id, user_id) DO NOTHING
              RETURNING user_id
        LOOP
            v_any_added := true;
            IF COALESCE((SELECT enabled FROM feature_toggles
                         WHERE key = 'feature.chat_compliance'), FALSE) THEN
                PERFORM chat_access_audit(p_admin_user_id, p_channel_id, 'member.join',
                  'member', v_new_user_id, NULL,
                  jsonb_build_object('userId', v_new_user_id, 'role', 'member'), NULL, NULL);
            END IF;
        END LOOP;
        IF v_any_added THEN
            PERFORM notify_chat_state(p_channel_id, 'member_added', NULL, NULL);
        END IF;
    ELSE
        -- Unmark → memberships persist; the channel becomes ordinary and
        -- leavable again (chat_member_remove's guard reads this table live).
        DELETE FROM org_default_channels WHERE channel_id = p_channel_id;
    END IF;
END;
$$ LANGUAGE plpgsql;

-- chat_autojoin_defaults(p_user_id): the provisioning hook. Called from
-- provision_account.sql — the ONE seam covering admin-create/CSV/AD/LDAP/
-- SCIM/JIT provisioning in one line, rather than five re-implementations.
-- Idempotent (ON CONFLICT DO NOTHING per channel), so re-provisioning the
-- same user (AD/LDAP re-sync) never duplicates a membership row. Notifies
-- only channels ACTUALLY newly joined (mirrors chat_member_add's
-- notify-only-on-FOUND posture) — a re-provision that joins nothing new
-- stays silent.
CREATE OR REPLACE FUNCTION chat_autojoin_defaults(p_user_id bigint) RETURNS void AS $$
DECLARE
    v_channel_id bigint;
    v_channels bigint[];
BEGIN
    -- Guests never autojoin org defaults (spec §4.1) — silent no-op, not a
    -- raise: this runs inside provisioning seams that must not fail.
    IF is_guest_account(p_user_id) THEN
        RETURN;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('chat_hold_user_' || p_user_id::text));
    v_channels := ARRAY(SELECT channel_id FROM org_default_channels ORDER BY channel_id);
    FOREACH v_channel_id IN ARRAY v_channels LOOP
        PERFORM pg_advisory_xact_lock(hashtext('chat_hold_chan_' || v_channel_id::text));
    END LOOP;
    FOR v_channel_id IN
        INSERT INTO chat_channel_members (channel_id, user_id, role)
          SELECT odc.channel_id, p_user_id, 'member' FROM org_default_channels odc
           WHERE odc.channel_id = ANY(v_channels) ORDER BY odc.channel_id
          ON CONFLICT (channel_id, user_id) DO NOTHING
          RETURNING channel_id
    LOOP
        -- Audit-chain coverage (pipeline review fix): a self-join by policy
        -- is still a member.join act — the same shape chat_channel_join's
        -- founding self-join writes, just triggered by provisioning instead
        -- of a user click.
        IF COALESCE((SELECT enabled FROM feature_toggles
                     WHERE key = 'feature.chat_compliance'), FALSE) THEN
            PERFORM chat_access_audit(p_user_id, v_channel_id, 'member.join',
              'member', p_user_id, NULL, jsonb_build_object('userId', p_user_id, 'role', 'member'), NULL, NULL);
        END IF;
        PERFORM notify_chat_state(v_channel_id, 'member_added', NULL, NULL);
    END LOOP;
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/meeting_join.sql
-- meeting_join.sql: Meet B1 Task 4 — the member join reducer (the grant-spec
-- composer). Org-open for ordinary members (gate-ratified, user 2026-07-12):
-- authenticated guest accounts are the G3 exception and require current
-- channel membership, ownership, or an admitted authenticated knock. The
-- reducer COMPOSES the
-- LiveKit grant spec; Go only translates it into a JWT (R2 spirit — grant
-- content never derives from request input).
--
--
-- BZ block (meet = BZ185-190, this file's slice): BZ185 meeting not found;
-- BZ186 caller is banned (kicked, awaiting host re-admit); BZ187 meeting
-- locked and caller has no existing participant row; BZ190 meeting ended.
CREATE OR REPLACE FUNCTION meeting_join(
    p_user_id bigint, p_meeting_id bigint
) RETURNS jsonb AS $$
DECLARE
    v_meeting  RECORD;
    v_identity text := 'u:' || p_user_id;
    v_role     text;
    v_name     text;
    v_ttl      int;
    v_redirect_room uuid;
    v_external boolean := is_guest_account(p_user_id);
    v_channel_change_seq bigint;
    v_guest_can_post boolean;
    v_guest_history_from_join boolean;
BEGIN
    -- Guest G3: members keep the gate-ratified org-open posture; authenticated
    -- guest accounts must be active, entitled, and scoped by current channel
    -- membership, ownership, or a host-admitted authenticated knock.
    IF v_external THEN
        -- Guest transfer takes the custodian key before the guest row.
        PERFORM pg_advisory_xact_lock(hashtext('chat_hold_user_' || p_user_id::text));
        -- Token mint must serialize with guest_set_status. After this reducer
        -- commits Go may still be signing the JWT while disable runs; the
        -- retained participant row lets G5 snapshot every possible room and
        -- retry eviction through the token horizon.
        PERFORM guest_require_grantable(p_user_id);
        PERFORM guest_require_meet_ready(p_user_id);
        IF NOT check_user_app_entitlement(p_user_id, 'meet') THEN
            RAISE EXCEPTION 'not available to guest accounts'
                USING ERRCODE='BZ215', HINT='{"type":"forbidden","detail":"not available to guest accounts"}';
        END IF;
    END IF;

    SELECT id, room_name, state, locked, scheduled_end, chat_channel_id, owner_user_id,
           chat_channel_provisioned
      INTO v_meeting
      FROM meetings WHERE id = p_meeting_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'meeting % not found', p_meeting_id
            USING ERRCODE='BZ185', HINT='{"type":"notFound"}';
    END IF;
    IF v_meeting.state = 'ended' THEN
        RAISE EXCEPTION 'meeting % has ended', p_meeting_id
            USING ERRCODE='BZ190', HINT='{"type":"conflict","detail":"meeting has ended"}';
    END IF;

    IF v_external AND NOT meeting_guest_join_allowed(p_user_id, p_meeting_id) THEN
        RAISE EXCEPTION 'not available to guest accounts'
            USING ERRCODE='BZ215', HINT='{"type":"forbidden","detail":"not available to guest accounts"}';
    END IF;

    -- Ban check BEFORE the lock check (gate-ratified): a banned member must
    -- not even knock-bypass a locked meeting via a stale existing row.
    IF EXISTS (
      SELECT 1 FROM meeting_participants
       WHERE meeting_id = p_meeting_id AND identity = v_identity AND banned_at IS NOT NULL
    ) THEN
        RAISE EXCEPTION 'participant % is banned from meeting %', v_identity, p_meeting_id
            USING ERRCODE='BZ186', HINT='{"type":"forbidden","detail":"kicked; awaiting host re-admit"}';
    END IF;

    IF v_meeting.locked AND NOT EXISTS (
      SELECT 1 FROM meeting_participants WHERE meeting_id = p_meeting_id AND identity = v_identity
    ) THEN
        RAISE EXCEPTION 'meeting % is locked', p_meeting_id
            USING ERRCODE='BZ187', HINT='{"type":"forbidden","detail":"meeting is locked; knock instead"}';
    END IF;

    -- Match meeting_admit before either writer can lock the participant.
    IF v_meeting.chat_channel_id IS NOT NULL AND v_meeting.chat_channel_provisioned THEN
        PERFORM pg_advisory_xact_lock(hashtext('chat_hold_user_' || p_user_id::text));
        PERFORM pg_advisory_xact_lock(hashtext('chat_hold_chan_' || v_meeting.chat_channel_id::text));
    END IF;

    -- Org-open upsert: role assigned once on first join (owner -> host, else
    -- member); a rejoin only clears left_at, never touching an established
    -- role (a demoted/promoted member's role survives a leave/rejoin cycle).
    -- joined_at is deliberately left untouched here — it is webhook-fed
    -- attendance (meeting_participant_event), not a reducer-stamped field.
    INSERT INTO meeting_participants (meeting_id, user_id, identity, role)
      VALUES (p_meeting_id, p_user_id, v_identity,
              CASE WHEN v_meeting.owner_user_id = p_user_id THEN 'host' ELSE 'member' END)
      ON CONFLICT (meeting_id, identity) DO UPDATE SET left_at = NULL
      RETURNING role INTO v_role;

    -- Huddle Slack semantics (V131, pipeline review fix): only auto-add to a
    -- MEETING-PROVISIONED channel. A huddle bound to a pre-existing channel/
    -- DM leaves a non-member joiner OUT of the channel — they get the
    -- meeting, never the channel's history (an already-member joiner is
    -- untouched either way, ON CONFLICT DO NOTHING). Audit-chain coverage:
    -- an actual insert on the provisioned path is a member.join act, the
    -- exact shape chat_channel_join's self-join act uses.
    IF v_meeting.chat_channel_id IS NOT NULL AND v_meeting.chat_channel_provisioned THEN
        SELECT change_seq INTO v_channel_change_seq
          FROM chat_channels WHERE id = v_meeting.chat_channel_id FOR NO KEY UPDATE;
        IF v_external THEN
            -- A guest rejoining through an admitted knock may have had the
            -- provisioned membership removed. Re-grant it with the SAME live
            -- policy snapshot/history boundary as every other guest add;
            -- NULL defaults would both disable chat and expose old history.
            PERFORM guest_require_grantable(p_user_id);
            SELECT s.can_post, s.history_from_join
              INTO v_guest_can_post, v_guest_history_from_join
              FROM guest_chat_policy_snapshot(p_user_id) s;
        END IF;
        INSERT INTO chat_channel_members
            (channel_id, user_id, can_post, history_floor_seq)
          VALUES (
            v_meeting.chat_channel_id, p_user_id,
            CASE WHEN v_external THEN v_guest_can_post ELSE NULL END,
            CASE WHEN v_external AND v_guest_history_from_join
                 THEN v_channel_change_seq ELSE NULL END
          )
          ON CONFLICT DO NOTHING;
        IF FOUND AND COALESCE((SELECT enabled FROM feature_toggles
                                WHERE key = 'feature.chat_compliance'), FALSE) THEN
            PERFORM chat_access_audit(p_user_id, v_meeting.chat_channel_id, 'member.join',
              'member', p_user_id, NULL, jsonb_build_object('userId', p_user_id, 'role', 'member'), NULL, NULL);
        END IF;
    END IF;

    SELECT display_name INTO v_name FROM users WHERE id = p_user_id;

    v_ttl := LEAST(14400, extract(epoch from (
        COALESCE(v_meeting.scheduled_end, now() + interval '4 hours')
        + interval '1 hour' - now()))::int);
    IF v_ttl < 900 THEN
        v_ttl := 900;
    END IF;

    -- D10 (B3): assigned to an OPEN breakout ⇒ the grant names the CHILD
    -- room — a member cannot mint a main-room token around an assignment.
    -- Return-to-main is the host's act (assign NULL) or close-all, never a
    -- rejoin side effect. Envelope shape otherwise unchanged.
    SELECT b.room_name INTO v_redirect_room
      FROM meeting_participants p JOIN meeting_breakouts b ON b.id = p.breakout_id
     WHERE p.meeting_id = p_meeting_id AND p.identity = v_identity AND b.state = 'open';
    v_ttl := identity_media_mint_fence(
        p_user_id,
        COALESCE(v_redirect_room,v_meeting.room_name)::text,
        v_identity,
        v_ttl
    );

    RETURN jsonb_build_object(
        'room', COALESCE(v_redirect_room, v_meeting.room_name),
        'identity', v_identity,
        'name', COALESCE(v_name, 'User'),
        'role', v_role,
        'canPublish', true,
        'canSubscribe', true,
        'canPublishData', true,
        'roomAdmin', v_role IN ('host', 'cohost'),
        'hidden', false,
        -- Guest G3: Go translates this reducer-authored fact into a signed
        -- LiveKit participant attribute; identity prefixes are not authority.
        'external', v_external,
        'ttlSeconds', v_ttl,
        -- D5 "rides EVERY admission envelope" — member join included (E-F3):
        -- Task 10's RecordingBanner seeds off this key, never local state.
        -- A breakout is never recorded (DN4): redirected into a child room,
        -- the flag is hard false regardless of the parent's live recording.
        'recordingActive', CASE WHEN v_redirect_room IS NOT NULL THEN false
                                 ELSE meeting_recording_active(p_meeting_id) END
    );
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/meeting_lobby.sql (meeting_admit)
CREATE OR REPLACE FUNCTION meeting_admit(
    p_user_id bigint, p_request_id bigint
) RETURNS jsonb AS $$
DECLARE
    v_req                     RECORD;
    v_identity                text;
    v_channel_id              bigint;
    v_peek_channel            bigint;
    v_channel_change_seq      bigint;
    v_guest_can_post          boolean;
    v_guest_history_from_join boolean;
    v_is_guest_account        boolean := false;
BEGIN
    SELECT id, meeting_id, display_name, user_id, state, expires_at
      INTO v_req FROM meeting_join_requests WHERE id = p_request_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'join request % is not decidable', p_request_id
            USING ERRCODE='BZ189', HINT='{"type":"unprocessable","detail":"join request not decidable"}';
    END IF;

    PERFORM meeting_require_authority(v_req.meeting_id, p_user_id);

    IF v_req.state <> 'pending' OR v_req.expires_at < now() THEN
        RAISE EXCEPTION 'join request % is not decidable', p_request_id
            USING ERRCODE='BZ189', HINT='{"type":"unprocessable","detail":"join request not decidable"}';
    END IF;

    -- B2 §8.2 arm 2 (D4): a GUEST admission is blocked while a recording is
    -- in flight — same row lock as meeting_recording_start's arm 1, so the
    -- two arms serialize instead of racing (an explicit FOR UPDATE, not
    -- look-then-act). Member-knock admits are NOT guests and pass.
    IF v_req.user_id IS NULL THEN
        PERFORM 1 FROM meetings WHERE id = v_req.meeting_id FOR UPDATE;
        IF meeting_recording_active(v_req.meeting_id) THEN
            RAISE EXCEPTION 'meeting % is being recorded; stop the recording to admit guests', v_req.meeting_id
                USING ERRCODE='BZ199',
                      HINT='{"type":"forbidden","detail":"stop the recording to admit guests"}';
        END IF;
    END IF;

    -- Resolve and lock the provisioned channel before taking a guest-satellite
    -- lock, matching chat_member_add's channel -> guest lock order. The lock
    -- also makes history_floor_seq an atomic boundary against a concurrent
    -- change_seq bump. A huddle bound to a pre-existing channel deliberately
    -- finds no row here and never auto-grants its chat history.
    IF v_req.user_id IS NOT NULL THEN
        SELECT m.chat_channel_id INTO v_peek_channel FROM meetings m
         WHERE m.id = v_req.meeting_id AND m.chat_channel_provisioned;
        IF v_peek_channel IS NOT NULL THEN
            PERFORM pg_advisory_xact_lock(hashtext('chat_hold_user_' || v_req.user_id::text));
            PERFORM pg_advisory_xact_lock(hashtext('chat_hold_chan_' || v_peek_channel::text));
        END IF;
        SELECT c.id, c.change_seq
          INTO v_channel_id, v_channel_change_seq
          FROM meetings m
          JOIN chat_channels c ON c.id = m.chat_channel_id
         WHERE m.id = v_req.meeting_id AND m.chat_channel_provisioned
           AND c.id = v_peek_channel
         FOR NO KEY UPDATE OF c;
        IF v_channel_id IS DISTINCT FROM v_peek_channel THEN
            RAISE EXCEPTION 'meeting channel changed during admission' USING ERRCODE='40001';
        END IF;

        v_is_guest_account := is_guest_account(v_req.user_id);
        IF v_is_guest_account THEN
            PERFORM guest_require_grantable(v_req.user_id);
            IF NOT check_user_app_entitlement(v_req.user_id, 'meet') THEN
                RAISE EXCEPTION 'not available to guest accounts'
                    USING ERRCODE='BZ215', HINT='{"type":"forbidden","detail":"not available to guest accounts"}';
            END IF;
            SELECT s.can_post, s.history_from_join
              INTO v_guest_can_post, v_guest_history_from_join
              FROM guest_chat_policy_snapshot(v_req.user_id) s;
        END IF;
    END IF;

    v_identity := CASE WHEN v_req.user_id IS NULL THEN 'g:' || v_req.id
                       ELSE 'u:' || v_req.user_id END;

    INSERT INTO meeting_participants (meeting_id, user_id, guest_display_name, identity, role)
      VALUES (v_req.meeting_id, v_req.user_id,
              CASE WHEN v_req.user_id IS NULL THEN v_req.display_name ELSE NULL END,
              v_identity,
              CASE WHEN v_req.user_id IS NULL THEN 'guest' ELSE 'member' END)
      ON CONFLICT (meeting_id, identity) DO UPDATE SET left_at = NULL, banned_at = NULL;

    -- Huddle Slack semantics (V131, pipeline review fix): mirrors
    -- meeting_join.sql's gate — a member-knock admit only auto-adds the
    -- caller to a MEETING-PROVISIONED channel, never a huddle bound to a
    -- pre-existing channel/DM. Audit-chain coverage (pipeline review fix,
    -- F2 completion): an actual insert on the provisioned path is a
    -- member.join act, meeting_join.sql's exact shape — the admitter
    -- (p_user_id) is the actor, the admitted knocker (v_req.user_id) is the
    -- target, the chat_org_default_set genre for an actor-acts-for-another
    -- membership grant.
    IF v_req.user_id IS NOT NULL AND v_channel_id IS NOT NULL THEN
        INSERT INTO chat_channel_members
            (channel_id, user_id, can_post, history_floor_seq)
          VALUES (
            v_channel_id, v_req.user_id,
            CASE WHEN v_is_guest_account THEN v_guest_can_post ELSE NULL END,
            CASE WHEN v_is_guest_account AND v_guest_history_from_join
                 THEN v_channel_change_seq ELSE NULL END
          )
          ON CONFLICT DO NOTHING;

        IF FOUND AND COALESCE((SELECT enabled FROM feature_toggles
                                WHERE key = 'feature.chat_compliance'), FALSE) THEN
            PERFORM chat_access_audit(p_user_id, v_channel_id, 'member.join',
              'member', v_req.user_id, NULL,
              jsonb_build_object('userId', v_req.user_id, 'role', 'member'), NULL, NULL);
        END IF;
    END IF;

    UPDATE meeting_join_requests SET state = 'admitted', decided_by = p_user_id, decided_at = now()
     WHERE id = p_request_id;

    -- ordering contract (eng #5): the participant row above already ran
    -- before this call, so an admitted member-knocker is a fan-out target
    -- for this very event. A denied/expired row never reaches this line —
    -- the poll is their sole completion contract.
    PERFORM notify_meet_state(v_req.meeting_id, 'join_request_decided',
                               jsonb_build_object('requestId', p_request_id, 'state', 'admitted'));

    RETURN jsonb_build_object('identity', v_identity);
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/chat_purge_expired.sql
-- chat_purge_expired.sql — Chat A4a Task 6: the ONLY true destruction path
-- for chat content, plus chat_purge_run() (drains within a time budget).
-- Task 7 extends it with attachment storage reclamation (the A2 deferral).
-- Pillar C2 Task 8 Step 4 extends it again: the federation_outbox purge
-- scrub — this stays "the ONE place chat content dies" even though a
-- federated/room-bound channel's message bodies also sit, transiently, in
-- the deny-all federation_outbox transport queue (see
-- federation_outbox_redact_purged.sql).
--
-- Order of checks: classification (gxp NEVER purged, gate 2) -> hold -> retention
-- -> attachments (Task 7) -> federation_outbox scrub (C2 Task 8) -> refcount/GC
-- (existing drive rail).
-- Spec: retired-docs:superpowers/plans/archive/2026-07-12-chat-A4a-records-lifecycle.md Task 6/7;
-- retired-docs:superpowers/plans/archive/2026-07-17-pillar-C2-rooms-presence-federation.md Task 8.
CREATE OR REPLACE FUNCTION public.chat_purge_expired(
  p_batch_size INT DEFAULT 1000,
  p_dry_run    BOOLEAN DEFAULT FALSE
) RETURNS TABLE(channel_id BIGINT, purged_count INT, id_from BIGINT, id_to BIGINT,
                retention_days INT)
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public AS $$
BEGIN
  RETURN QUERY SELECT * FROM public.chat_purge_expired(p_batch_size, p_dry_run, false);
END;
$$;

-- The cron drain and single-pass entry share one lock plan per invocation.
-- Never rediscover channels or spaces between batches of the same drain.
CREATE OR REPLACE FUNCTION public.chat_purge_expired(
  p_batch_size integer, p_dry_run boolean, p_drain boolean
) RETURNS TABLE(channel_id bigint, purged_count int, id_from bigint, id_to bigint,
                retention_days int)
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
  v_ch RECORD; v_total INT := 0; v_ret INT;
  v_candidates bigint[];
  v_spaces bigint[];
  v_bindings bigint[];
  v_deadline timestamptz := clock_timestamp() + interval '90 seconds';
  v_channels int := 0;
  v_messages int := 0;
  v_enabled boolean;
  v_n INT; v_from BIGINT; v_to BIGINT; v_seq_max BIGINT; v_resync_seq BIGINT; v_elems JSONB;
  v_nodes BIGINT[];
  -- F4 (pipeline review fix): the scheduled_actions DELETE below had no
  -- RETURNING and no digest — a failed scheduled send is an A4b export class
  -- while retained, so its destruction was an unrecorded records event.
  -- scheduled_actions.id is a uuid (no MIN/MAX aggregate in this PG
  -- version, and no meaningful ordering over random uuids anyway, unlike
  -- chat_messages' sequential bigint identity) — array_agg is the honest
  -- "which rows" signal, not a fabricated range.
  v_sched_n INT; v_sched_ids uuid[];
  -- C2 Task 8 Step 4: origin-qualified {origin,key} pairs captured from the
  -- doomed chat_messages rows BEFORE they die — the federation_outbox purge
  -- scrub's match key (see federation_outbox_redact_purged.sql).
  v_fed_origin_keys jsonb;
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'Chat purge requires READ COMMITTED' USING ERRCODE='25001';
  END IF;
  v_enabled := COALESCE((SELECT enabled FROM public.feature_toggles
                          WHERE key='feature.chat_compliance'), false);
  IF p_dry_run IS NOT TRUE AND v_enabled THEN
    PERFORM public.work_queue_require_worker();
    -- No row locks during discovery. Include scheduled-only channels.
    v_candidates := ARRAY(
      SELECT c.id FROM public.chat_channels c
       WHERE c.classification = 'regular' AND NOT public.chat_hold_active(c.id)
         AND public.chat_effective_retention(c.id) IS NOT NULL
         AND (EXISTS (
           SELECT 1 FROM public.chat_messages m WHERE m.channel_id = c.id
             AND m.created_at + make_interval(days => public.chat_effective_retention(c.id)) <= now())
           OR EXISTS (
           SELECT 1 FROM public.scheduled_actions a WHERE a.action_kind = 'chat_send'
             AND (a.payload->>'channelId')::bigint = c.id AND a.status NOT IN ('pending','enqueued')
             AND a.created_at + make_interval(days => public.chat_effective_retention(c.id)) <= now()))
       ORDER BY c.id);
    -- Include every referenced space and its own binding (which can differ
    -- from the message channel) in the sorted L3 -> L5 reservation.
    SELECT space_ids, channel_bindings INTO v_spaces, v_bindings
      FROM public.drive_cleanup_lock_set(ARRAY(
        SELECT DISTINCT n.space_id FROM public.chat_message_attachments a
          JOIN public.chat_messages m ON m.id = a.message_id
          JOIN public.drive_nodes n ON n.id = a.file_node_id
         WHERE m.channel_id = ANY(v_candidates)
           AND m.created_at + make_interval(days => public.chat_effective_retention(m.channel_id)) <= now()
         ORDER BY n.space_id
      ), v_candidates, false);
    PERFORM public.drive_cleanup_pin_spaces(v_spaces, v_bindings);
  END IF;
  -- Fresh READ COMMITTED snapshot after the lock waits. Preview bypasses
  -- all write locks and never enters the mutation path or run audit.
  WHILE v_enabled LOOP
  v_total := 0;
  FOR v_ch IN
    SELECT c.id, chat_effective_retention(c.id) AS ret
      FROM chat_channels c
     WHERE (p_dry_run OR c.id = ANY(v_candidates))
       AND c.classification = 'regular'        -- 1: gxp is never destroyed by a cron
       AND NOT chat_hold_active(c.id)          -- 2: hold, single-homed predicate
       AND chat_effective_retention(c.id) IS NOT NULL
     ORDER BY c.id
  LOOP
    v_ret := v_ch.ret;
    BEGIN
      IF p_dry_run THEN
        SELECT count(*)::int, MIN(m.id), MAX(m.id) INTO v_n, v_from, v_to
          FROM chat_messages m
         WHERE m.channel_id = v_ch.id
           AND m.created_at + make_interval(days => v_ret) <= now();
        IF v_n > 0 THEN
          channel_id := v_ch.id; purged_count := v_n; id_from := v_from;
          id_to := v_to; retention_days := v_ret; RETURN NEXT;
        END IF;
        CONTINUE;
      END IF;

      -- Attachment-node collection BEFORE the message DELETE (Task 7): the
      -- CASCADE (chat_message_attachments.message_id ON DELETE CASCADE,
      -- V120:45) clears the link rows the moment the messages die, so this
      -- must run first or there is nothing left to join against.
      SELECT array_agg(DISTINCT a.file_node_id) INTO v_nodes
        FROM chat_message_attachments a
        JOIN chat_messages m ON m.id = a.message_id
       WHERE m.channel_id = v_ch.id
         AND m.created_at + make_interval(days => v_ret) <= now();
      IF EXISTS (SELECT 1 FROM public.drive_nodes n WHERE n.id = ANY(v_nodes)
                  AND NOT (n.space_id = ANY(v_spaces))) THEN
        RAISE EXCEPTION 'purge attachment space changed' USING ERRCODE='40001';
      END IF;

      -- risk 5 (verify N5 — BLOCKER in v2): message content OUTSIDE chat_messages.
      -- THIS DELETE RUNS BEFORE THE `CONTINUE WHEN v_n = 0` BELOW, DELIBERATELY.
      -- v2 had it after, so a channel with ZERO expired MESSAGES but expired
      -- failed/done chat_send rows — a scheduled send that failed and never became
      -- a message; or a channel whose messages were all purged on an earlier run —
      -- kept its verbatim body in a no-RLS `payload` FOREVER. Nothing else in the
      -- repo reaps these rows. Do not "tidy" this back below the CONTINUE.
      -- status NOT IN ('pending', 'enqueued'): never destroy an UNFIRED scheduled
      -- message (that is silent content loss, not retention).
      --
      -- F4 (pipeline review fix): RETURNING id captures a count + id range so
      -- this destruction folds into the SAME purge.execute act below
      -- (alongside the message stats) instead of leaving it unrecorded — a
      -- failed/done scheduled-send body is A4b export content while
      -- retained. Originally scoped to when this destruction co-occurred
      -- with a message purge in the same channel/run — a channel with ONLY
      -- expired scheduled rows and zero expired messages still had its rows
      -- destroyed here, but the CONTINUE below used to short-circuit BEFORE
      -- the act, leaving that scheduled-only destruction unrecorded (the F4
      -- residual, closed by the confirmation-review fix: the CONTINUE below
      -- now only skips a channel with NOTHING destroyed on either leg — see
      -- chat_purge.pg's p_sched0 case).
      WITH sched_gone AS (
        DELETE FROM scheduled_actions
         WHERE action_kind = 'chat_send'
           AND (payload->>'channelId')::bigint = v_ch.id
           AND status NOT IN ('pending', 'enqueued')
           AND created_at + make_interval(days => v_ret) <= now()
        RETURNING id
      )
      SELECT count(*)::int, array_agg(id) INTO v_sched_n, v_sched_ids FROM sched_gone;

      -- The DELETE is BOUNDED (eng review #6). p_batch_size checked only BETWEEN
      -- channels would let ONE channel with millions of expired messages run a
      -- single unbounded DELETE + cascades in one transaction, blow the cron
      -- Timeout, roll back, and never make progress on ANY later tick. This is
      -- exactly what enforce_retention's LIMIT p_batch_size driving scan avoids
      -- (retention.sql:68). All of purgedCount/idFrom/idTo/destroyedElems derive
      -- from the `gone` CTE — never from a pre-scan, which would over-report.
      --
      -- LEAF HASH IS sha256, NEVER md5 (verify N3): this is evidentiary material
      -- in a 防篡改 feature; md5 has practical chosen-prefix collisions. Same
      -- one-liner, same cost.
      -- RETURNING builds the EXACT digest element Task 9's anchor concatenated:
      --   id ':' author_id ':' epoch(created_at) ':' sha256(original_body)
      -- author_id and created_at die with the row, so the act must record the
      -- whole element, not just the leaf — that is what lets the verifier
      -- reconcile an anchor over a purged range to a HARD boolean instead of
      -- shrugging with a purge_overlap flag (verify N1). epoch, not ::text: a
      -- timestamptz's rendering is DateStyle/TimeZone-dependent and would produce
      -- false tamper verdicts across sessions.
      WITH gone AS (
        DELETE FROM chat_messages
         WHERE id IN (SELECT id FROM chat_messages
                       -- table-qualified: chat_purge_expired's own OUT
                       -- parameter is also named channel_id, and PL/pgSQL's
                       -- default #variable_conflict=error rejects the bare
                       -- reference here as ambiguous (a real compile bug,
                       -- caught red-first, not a design point of the plan).
                       WHERE chat_messages.channel_id = v_ch.id
                         AND created_at + make_interval(days => v_ret) <= now()
                       ORDER BY id
                       LIMIT GREATEST(p_batch_size - v_total, 0))
        RETURNING id, seq, federated_origin_domain, federated_stanza_id,
                  id::text||':'||author_id::text||':'||
                  extract(epoch from created_at)::text||':'||
                  encode(sha256(convert_to(COALESCE(
                    (SELECT rv.prior_body FROM chat_message_revisions rv
                      WHERE rv.message_id = chat_messages.id
                      ORDER BY rv.id LIMIT 1), body), 'UTF8')), 'hex') AS elem
      )
      SELECT count(*)::int, MIN(id), MAX(id), MAX(seq),
             jsonb_object_agg(id::text, elem),
             jsonb_agg(jsonb_build_object('origin', federated_origin_domain,
                                           'key', COALESCE(federated_stanza_id, id::text)))
        INTO v_n, v_from, v_to, v_seq_max, v_elems, v_fed_origin_keys
        FROM gone;

      -- C2 Task 8 Step 4: scrub the transport-residue outbox copy of every
      -- doomed row's body — the ONE new call site at this choke point (see
      -- federation_outbox_redact_purged.sql for the origin-qualified match
      -- rules; a no-op on a non-federated channel or an empty batch).
      -- v_fed_origin_keys is jsonb_agg over ZERO rows (v_n = 0) -> NULL,
      -- which federation_outbox_redact_purged already treats as a no-op.
      PERFORM federation_outbox_redact_purged(v_ch.id, v_fed_origin_keys);
      -- FIX (pipeline-review confirmation, F4 residual): only skip the
      -- whole channel when NEITHER messages NOR scheduled rows were
      -- destroyed. Before this, `CONTINUE WHEN v_n = 0` also skipped the
      -- act below on a scheduled-only channel (v_sched_n > 0, v_n = 0) —
      -- leaving that destruction completely unrecorded, the exact
      -- "unrecorded destruction" gap F4 was meant to close, just on the
      -- zero-message path.
      CONTINUE WHEN v_n = 0 AND v_sched_n = 0;

      -- Stage only unreferenced nodes in pinned spaces. A chat-attached node is
      -- permanently LIVE (BZ175 blocks trashing it through Drive — the very
      -- immutability guard A2 built), so calling it on a live node destroys
      -- nothing. This is a deliberate, purge-only lift of the never-trash
      -- posture: BZ175 lives in the drive *reducers* (drive_node_trash etc.),
      -- not in a trigger on drive_nodes, so a direct UPDATE here is not
      -- blocked (spec-delta 1). The NOT EXISTS guard on both statements
      -- excludes any node still referenced by another chat_message_attachments
      -- row (e.g. a shared-chunk sibling attached to a message that survives
      -- this run) — its OWN version/chunk-link stays alive even though the
      -- underlying chunk's ref_count still drops when a to-be-destroyed
      -- sibling version releases its own drive_version_chunks row.
      IF v_nodes IS NOT NULL THEN
        WITH staged AS (
          UPDATE public.drive_nodes n
             SET deleted_at = COALESCE(n.deleted_at, now()),
                 purged_at  = COALESCE(n.purged_at, now())
           WHERE n.id = ANY(v_nodes) AND n.space_id = ANY(v_spaces)
             AND NOT EXISTS (SELECT 1 FROM public.chat_message_attachments a
                              WHERE a.file_node_id = n.id)
          RETURNING n.id
        )
        SELECT array_agg(id ORDER BY id) INTO v_nodes FROM staged;
        PERFORM public.drive_node_destroy_hard(t.id) FROM unnest(v_nodes) t(id)
         WHERE NOT EXISTS (SELECT 1 FROM public.chat_message_attachments a WHERE a.file_node_id = t.id);
        v_nodes := NULL;
      END IF;

      -- last_purged_seq only ever advances on an actual message purge
      -- (v_seq_max is NULL for a scheduled-only channel; GREATEST ignores a
      -- NULL argument so the UPDATE would be a harmless no-op regardless,
      -- but skip it outright rather than write a no-op row).
      IF v_n > 0 THEN
        UPDATE chat_channels
           SET last_purged_seq = GREATEST(last_purged_seq, v_seq_max),
               change_seq      = change_seq + 1
         WHERE id = v_ch.id
         RETURNING change_seq INTO v_resync_seq;
        PERFORM append_chat_change(v_ch.id, v_resync_seq, NULL, 'resync');
        PERFORM public.emit_wakeup_bell('sync', 'channel:' || v_ch.id || ':' || v_resync_seq);
      END IF;

      -- Proof of disposition, not just a count (gate 3, rewritten per verify N1/N2).
      -- `destroyedElems` is a PER-ID map {messageId -> the exact digest element
      -- the anchor concatenated: id:author_id:epoch(created_at):sha256(original_body)},
      -- naturally bounded by p_batch_size. It is what lets chat_chain_anchor_verify
      -- return a HARD boolean over a purged range: the verifier recomputes the
      -- anchor digest over (surviving leaves ∪ these recovered leaves) and gets an
      -- exact match or a genuine tamper verdict. There is NO `purge_overlap` excuse
      -- field anywhere in this design — v2 had one, and it made a lawful purge and a
      -- body rewrite inside a purged range produce the IDENTICAL verdict, i.e. the
      -- cron laundered tampering. Both this act and the anchor act ride the same
      -- HMAC chain, so these leaves cannot be forged.
      --
      -- A scalar "digest over the destroyed rows" (v2) is NOT retained: nobody can
      -- recompute a pre-image over rows that no longer exist, so it proved nothing.
      -- Do not re-add it.
      --
      -- FIX 4 — destroyedElems is KEPT despite the anchor-before-purge ordering.
      -- The anchor (02:40) always runs before the purge (02:50) and retention_days
      -- > 0 forbids same-day create-and-purge, so every purged row IS anchored
      -- before it dies — but that only guarantees a GOVERNING anchor exists to
      -- reconcile against; it does NOT make the destroyed elements recoverable. The
      -- anchor commits a SCALAR digest H(elem1|...|elemN), and a one-way hash cannot
      -- yield elem_k back, so H(surviving ∪ destroyed) is uncomputable after a purge
      -- without these retained elements. Dropping destroyedElems would break FIX 1's
      -- hard-boolean reconciliation, not simplify it.
      -- ponytail: ~120 B/destroyed message, permanent (chat_audit_log is never
      -- purged, A4a↔A4b contract #3): a 2M-message purge = ~240 MB of durable
      -- digest — the deliberate price of hard-boolean reconciliation. Upgrade path
      -- if it ever bites: a per-message body-hash column would let the anchor store
      -- recoverable-enough per-leaf commitments and shrink the purge act to bare ids
      -- (the §Goal-named tamper-evidence gap); not before a regulator or a disk asks.
      -- destroyedElems is COALESCEd to '{}' for a scheduled-only purge
      -- (v_n=0 -> jsonb_object_agg over zero rows is NULL, not '{}') — the
      -- anchor verifier's destroyedElems join is keyed on message id ranges
      -- (chat_chain_anchor.sql), so an empty map here reconciles nothing and
      -- is inert, never a gap.
      PERFORM chat_access_audit(NULL, v_ch.id, 'purge.execute', 'channel', v_ch.id,
        NULL, jsonb_build_object('purgedCount', v_n, 'idFrom', v_from, 'idTo', v_to,
                                 'seqMax', v_seq_max, 'retentionDays', v_ret,
                                 'source', 'retention', 'destroyedElems', COALESCE(v_elems, '{}'::jsonb),
                                 'scheduledDestroyedCount', v_sched_n,
                                 'scheduledDestroyedIds', COALESCE(to_jsonb(v_sched_ids), '[]'::jsonb)),
        NULL, NULL);

      -- The TABLE-returning summary row (purged_count/id_from/id_to) and the
      -- batch-size bookkeeping stay scoped to an ACTUAL message purge — a
      -- scheduled-only channel gets its act (above) but never a summary row
      -- of purged_count=0 (unchanged caller contract: the drain's
      -- SUM(purged_count)/batch-exit logic and chat_purge.pg's "no run row"
      -- assertions for a message-free channel both stay correct).
      IF v_n > 0 THEN
        channel_id := v_ch.id; purged_count := v_n; id_from := v_from;
        id_to := v_to; retention_days := v_ret; RETURN NEXT;
        v_channels := v_channels + 1;
        v_total := v_total + v_n;
        EXIT WHEN v_total >= p_batch_size;
      END IF;
    EXCEPTION WHEN SQLSTATE 'BZ194' THEN
      -- ONLY the legal-hold trigger is a "skip this channel" outcome (belt for a
      -- hold flipped mid-run). Everything else propagates loudly — catching WHEN
      -- OTHERS here would miscount real failures as holds (retention.sql:96
      -- lesson, verbatim).
      NULL;
    END;
  END LOOP;
  v_messages := v_messages + v_total;
  EXIT WHEN p_drain IS NOT TRUE OR p_dry_run OR v_total = 0 OR clock_timestamp() >= v_deadline;
  END LOOP;
  IF p_drain AND p_dry_run IS NOT TRUE THEN
    PERFORM public.work_queue_require_worker();
    PERFORM public.audit_write(NULL, 'chat.purge_run', 'chat', NULL, NULL,
      jsonb_build_object('channels', v_channels, 'messages', v_messages, 'source', 'cron',
                         'drained', v_total = 0), NULL, NULL, 'core');
  END IF;
END $$;

-- chat_purge_run() DRAINS — it does not nibble (verify N7, decided: drain, not
-- state-the-rate). Loops until the backlog is drained or a time budget is
-- spent, so a huge backlog degrades into "several nights", never into a
-- timeout that rolls back and makes ZERO progress forever.
-- ponytail: flat batch + wall-clock budget. If a deployment ever needs faster
-- drain, raise the batch — do not build a scheduler.
CREATE OR REPLACE FUNCTION public.chat_purge_run() RETURNS INT
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
  v_messages int;
BEGIN
  SELECT COALESCE(sum(purged_count), 0)::int INTO v_messages
    FROM public.chat_purge_expired(5000, false, true);
  RETURN v_messages;
END $$;
REVOKE ALL ON FUNCTION public.chat_purge_expired(integer,boolean,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.chat_purge_expired(integer,boolean,boolean)
  TO setjoin_app, setjoin_worker, setjoin_owner;

-- As in V016, transfer the pinned functions in this transaction only.
DO $ownership$
DECLARE
  v_had_create boolean := pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE');
BEGIN
  IF NOT v_had_create THEN
    GRANT CREATE ON SCHEMA public TO setjoin_worker;
  END IF;
  ALTER FUNCTION public.drive_version_lock_holds(bigint,bigint,boolean) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_version_protection_state(bigint,timestamptz,boolean,bigint) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_version_delete_protection_write(bigint,bigint,boolean) OWNER TO setjoin_worker;
  ALTER FUNCTION public.chat_case_hold_set(bigint,bigint,bigint,bigint,text) OWNER TO setjoin_worker;
  ALTER FUNCTION public.chat_case_hold_release(bigint,bigint,text) OWNER TO setjoin_worker;
  ALTER FUNCTION public.chat_channel_set_hold(bigint,bigint,boolean,text) OWNER TO setjoin_worker;
  ALTER FUNCTION public.chat_dm_open(bigint,bigint[]) OWNER TO setjoin_worker;
  ALTER FUNCTION public.guest_transfer(bigint,bigint,bigint) OWNER TO setjoin_worker;
  ALTER FUNCTION public.federation_apply_room(text,bigint,text,jsonb,boolean,text,text) OWNER TO setjoin_worker;
  ALTER FUNCTION public.trg_drive_acl_group_invalidate() OWNER TO setjoin_worker;
  IF NOT v_had_create THEN
    REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
  END IF;
END;
$ownership$;
REVOKE ALL ON FUNCTION public.drive_version_lock_holds(bigint,bigint,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_version_lock_holds(bigint,bigint,boolean) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_version_protection_state(bigint,timestamptz,boolean,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_version_protection_state(bigint,timestamptz,boolean,bigint) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_version_delete_protection_write(bigint,bigint,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_version_delete_protection_write(bigint,bigint,boolean) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.chat_case_hold_set(bigint,bigint,bigint,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.chat_case_hold_set(bigint,bigint,bigint,bigint,text) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.chat_case_hold_release(bigint,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.chat_case_hold_release(bigint,bigint,text) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.chat_channel_set_hold(bigint,bigint,boolean,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.chat_channel_set_hold(bigint,bigint,boolean,text) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.chat_dm_open(bigint,bigint[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.chat_dm_open(bigint,bigint[]) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.guest_transfer(bigint,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.guest_transfer(bigint,bigint,bigint) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.federation_apply_room(text,bigint,text,jsonb,boolean,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.federation_apply_room(text,bigint,text,jsonb,boolean,text,text) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.trg_drive_acl_group_invalidate() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.trg_drive_acl_group_invalidate() TO setjoin_app, setjoin_worker, setjoin_owner;

-- The baseline AFTER trigger remains responsible for successful inserts.
-- The BEFORE arm reserves custodian and channel before the membership FK.
CREATE TRIGGER trg_chat_member_hold_lock BEFORE INSERT ON public.chat_channel_members
  FOR EACH ROW EXECUTE FUNCTION public.trg_chat_member_case_hold_fn();
CREATE TRIGGER trg_drive_version_protection_insert BEFORE INSERT ON public.drive_file_versions
  FOR EACH ROW EXECUTE FUNCTION public.trg_drive_version_worm_fn();
CREATE TRIGGER trg_drive_protected_chunk BEFORE UPDATE OR DELETE ON public.drive_version_chunks
  FOR EACH ROW EXECUTE FUNCTION public.trg_drive_protected_chunk_fn();

DO $postcondition$
DECLARE
  v_proc regprocedure;
BEGIN
  IF EXISTS (
    SELECT 1 FROM (VALUES
      ('public.chat_channel_members'::regclass, 'trg_chat_member_case_hold', 5,
       'public.trg_chat_member_case_hold_fn()'::regprocedure),
      ('public.chat_channel_members'::regclass, 'trg_chat_member_hold_lock', 7,
       'public.trg_chat_member_case_hold_fn()'::regprocedure),
      ('public.drive_file_versions'::regclass, 'trg_drive_version_protection_insert', 7,
       'public.trg_drive_version_worm_fn()'::regprocedure),
      ('public.drive_version_chunks'::regclass, 'trg_drive_protected_chunk', 27,
       'public.trg_drive_protected_chunk_fn()'::regprocedure)
    ) expected(rel, name, kind, fn)
    WHERE NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_trigger t
       WHERE t.tgrelid = expected.rel AND t.tgname = expected.name
         AND t.tgtype = expected.kind AND t.tgfoid = expected.fn
         AND t.tgenabled IN ('O','A') AND NOT t.tgisinternal)
  ) THEN
    RAISE EXCEPTION 'V023 hold or protection trigger mismatch';
  END IF;
  IF pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE')
     OR (SELECT count(*) FROM pg_catalog.pg_proc
          WHERE oid IN ('public.drive_version_protection_state(bigint,timestamptz,boolean,bigint)'::regprocedure,
                        'public.drive_version_lock_holds(bigint,bigint,boolean)'::regprocedure,
                        'public.drive_version_delete_protection_write(bigint,bigint,boolean)'::regprocedure,
                        'public.trg_chat_member_case_hold_fn()'::regprocedure)
            AND prosecdef AND proowner = 'setjoin_worker'::regrole
            AND proconfig @> ARRAY['search_path=pg_catalog, public']
            AND NOT pg_catalog.has_function_privilege('public', oid, 'EXECUTE')) <> 4 THEN
    RAISE EXCEPTION 'V023 helper privileges or search path mismatch';
  END IF;
  FOREACH v_proc IN ARRAY ARRAY[
    'public.drive_cleanup_lock_set(bigint[],bigint[],boolean)'::regprocedure,
    'public.drive_cleanup_pin_spaces(bigint[],bigint[])'::regprocedure,
    'public.drive_sweep_age_trash(bigint[],bigint[])'::regprocedure,
    'public.drive_version_cleanup_pinned(bigint,bigint)'::regprocedure,
    'public.drive_version_prune(bigint,integer)'::regprocedure,
    'public.drive_node_destroy_hard(bigint)'::regprocedure
  ] LOOP
    IF pg_catalog.has_function_privilege('setjoin_app',v_proc,'EXECUTE')
       OR pg_catalog.has_function_privilege('public',v_proc,'EXECUTE')
       OR NOT pg_catalog.has_function_privilege('setjoin_worker',v_proc,'EXECUTE') THEN
      RAISE EXCEPTION 'V023 cleanup privilege mismatch for %', v_proc;
    END IF;
  END LOOP;
END;
$postcondition$;

INSERT INTO public.schema_migrations (version) VALUES (23);
