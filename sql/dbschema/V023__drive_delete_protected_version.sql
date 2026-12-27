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
  v_size bigint;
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

  SELECT v.delete_protected, v.size_bytes INTO v_before, v_size FROM public.drive_file_versions v
   WHERE v.id = p_version_id AND v.space_id = v_space AND v.file_node_id = v_file
     AND public.drive_version_can_protect(p_user_id, v.space_id, v.file_node_id)
   FOR NO KEY UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'version protection forbidden' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"space owner or manager required"}';
  END IF;

  -- If unlink won the parent lock, do not certify a now-incomplete manifest.
  -- This separate statement sees the committed unlink after the lock wait.
  IF p_protected AND v_size > 0 AND current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'content protection requires READ COMMITTED' USING ERRCODE='25001';
  END IF;
  IF p_protected AND v_size > 0 AND v_size IS DISTINCT FROM (
    SELECT sum(c.size_bytes) FROM public.drive_version_chunks vc
      JOIN public.drive_chunks c ON c.scope_key = vc.scope_key AND c.sha256 = vc.chunk_sha256
     WHERE vc.version_id = p_version_id AND vc.stream = 'content'
       AND public.drive_version_can_protect(p_user_id, v_space, v_file)
  ) THEN
    RAISE EXCEPTION 'version content is incomplete' USING ERRCODE='BZ145',
      HINT='{"type":"immutable","detail":"version content is incomplete"}';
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
  PERFORM public.drive_notify_change(v_space, v_file, 'update');
  PERFORM public.drive_access_audit(p_user_id, v_space, 'version.delete_protection.set',
    'version', p_version_id, jsonb_build_object('deleteProtected', v_before), v_result, NULL, NULL);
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
  v_events bigint[];
  v_repeat boolean;
BEGIN
  -- V001 includes this source with its original row trigger. V023 installs
  -- the statement trigger so all groups in one INSERT share a sorted union.
  IF TG_LEVEL = 'ROW' THEN
    v_events := ARRAY[NEW.cursor];
  ELSE
    v_events := ARRAY(SELECT e.cursor FROM drive_group_events e ORDER BY e.cursor);
  END IF;
  v_spaces := ARRAY(
    SELECT DISTINCT g.space_id FROM public.directory_group_invalidations e
      JOIN public.drive_acl_grants g ON g.subject_group_id=e.group_id
     WHERE e.cursor=ANY(v_events) AND g.subject_kind='group' AND g.state='active'
     ORDER BY g.space_id);
  IF cardinality(v_spaces) = 0 THEN RETURN NULL; END IF;

  -- Upstream row triggers can emit multiple INSERT statements per transaction.
  -- A later statement cannot predictably continue the first one's ordering.
  -- Never wait on another tree or generation after that first reservation.
  v_repeat := current_setting('app.drive_group_bridge_xid',true) IS NOT DISTINCT FROM pg_current_xact_id()::text;
  PERFORM set_config('app.drive_group_bridge_xid',pg_current_xact_id()::text,true);
  FOREACH v_space IN ARRAY v_spaces LOOP
    IF v_repeat THEN
      IF NOT pg_try_advisory_xact_lock(hashtextextended('setjoin:drive-tree:' || v_space::text, 0)) THEN
        RAISE EXCEPTION 'group invalidation tree busy' USING ERRCODE='40001';
      END IF;
    ELSE
      PERFORM public.drive_tree_lock(v_space);
    END IF;
  END LOOP;
  IF v_repeat THEN
    BEGIN
      PERFORM gen.space_id FROM public.drive_acl_generations gen
       WHERE gen.space_id = ANY(v_spaces) ORDER BY gen.space_id FOR UPDATE OF gen NOWAIT;
    EXCEPTION WHEN lock_not_available THEN
      RAISE EXCEPTION 'group invalidation generation busy' USING ERRCODE='40001';
    END;
  ELSE
    PERFORM gen.space_id FROM public.drive_acl_generations gen
     WHERE gen.space_id = ANY(v_spaces) ORDER BY gen.space_id FOR UPDATE OF gen;
  END IF;
  FOR v_grant IN
    SELECT DISTINCT g.space_id,g.node_id,e.cursor,e.user_id,e.reason
      FROM public.directory_group_invalidations e
      JOIN public.drive_acl_grants g ON g.subject_group_id=e.group_id
     WHERE e.cursor=ANY(v_events) AND g.subject_kind='group' AND g.state='active'
     ORDER BY g.space_id,e.cursor,g.node_id
  LOOP
    IF NOT (v_grant.space_id = ANY(v_spaces)) THEN
      RAISE EXCEPTION 'group grant spaces changed' USING ERRCODE='40001';
    END IF;
    UPDATE public.drive_acl_generations
       SET epoch=epoch+1,updated_at=clock_timestamp()
     WHERE space_id=v_grant.space_id RETURNING epoch INTO v_epoch;
    v_principal_kind:=CASE WHEN v_grant.user_id IS NULL THEN 'all' ELSE 'user' END;
    INSERT INTO public.drive_access_invalidations(
      space_id,principal_kind,principal_id,anchor_node_id,resulting_epoch,reason
    ) VALUES(v_grant.space_id,v_principal_kind,v_grant.user_id,v_grant.node_id,
             v_epoch,'group_membership') RETURNING cursor INTO v_cursor;
    PERFORM public.drive_acl_revoke_bound_artifacts(
      v_grant.space_id,v_principal_kind,v_grant.user_id,NULL,v_grant.node_id,
      'group_membership:'||v_grant.reason);
    PERFORM public.app_notify('drive_access',json_build_object(
      'spaceId',v_grant.space_id::text,'epoch',v_epoch::text,
      'cursor',v_cursor::text,'principalKind',v_principal_kind)::text);
  END LOOP;
  RETURN NULL;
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
  PERFORM public.drive_require_node_mutation_capability(
    p_user_id,p_node_id,'modify_content');
  PERFORM 1 FROM public.drive_files f JOIN public.drive_nodes n ON n.id = f.node_id
   WHERE f.node_id = p_node_id AND f.space_id = v_space_id AND n.space_id = v_space_id
     AND n.deleted_at IS NULL AND n.purged_at IS NULL
   FOR UPDATE OF f;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"file not found"}';
  END IF;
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
  IF TG_OP = 'DELETE' THEN
    -- Establish parent-before-manifest order even for direct DELETE.
    PERFORM 1 FROM public.drive_file_versions WHERE id = OLD.id FOR UPDATE;
    -- A direct unlink can own a child tuple before its trigger asks for
    -- SHARE on this parent. Never wait on that child while cascading.
    BEGIN
      PERFORM 1 FROM public.drive_version_chunks vc
       WHERE vc.version_id = OLD.id ORDER BY vc.stream, vc.ordinal
       FOR UPDATE OF vc NOWAIT;
    EXCEPTION WHEN lock_not_available THEN
      RAISE EXCEPTION 'version manifest busy during destruction' USING ERRCODE='40001';
    END;
    RETURN OLD;
  END IF;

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
             NULLIF(current_setting('app.current_user_id', true), '')::bigint) IN ('manager','editor'))
     FOR SHARE OF v;
    IF FOUND THEN
      -- The parent SHARE conflicts with the tag writer's NO KEY UPDATE.
      -- Re-read protection after the wait, without acquiring any L3 key.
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
  v_candidates bigint[];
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
  ), candidates AS (
    SELECT v.id FROM public.drive_file_versions v JOIN ranked r ON r.id = v.id
     WHERE v.space_id = p_space_id AND r.rn > p_keep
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
     ORDER BY v.id FOR UPDATE OF v
  )
  SELECT array_agg(id) INTO v_candidates FROM candidates;

  WITH removed AS (
    DELETE FROM public.drive_file_versions v
     WHERE v.space_id = p_space_id AND v.id = ANY(v_candidates)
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
-- lock generations first if needed, then pin bindings before L6 writes.
CREATE OR REPLACE FUNCTION public.drive_cleanup_lock_set(
  p_extra_spaces bigint[], p_extra_channels bigint[], p_include_trash boolean,
  p_lock_channels boolean DEFAULT false, p_after_alarm boolean DEFAULT false,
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
  -- p_after_alarm remains in the signature for existing callers. Alarm
  -- evaluation now commits separately, before cleanup starts.
  FOREACH v_id IN ARRAY v_channels LOOP
    PERFORM pg_advisory_xact_lock(hashtext('chat_hold_chan_' || v_id::text));
  END LOOP;
  -- Include bound and referencing channels, even outside the purge batch.
  IF p_lock_channels THEN
    PERFORM c.id FROM public.chat_channels c WHERE c.id = ANY(v_channels)
     ORDER BY c.id FOR NO KEY UPDATE OF c;
  END IF;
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
REVOKE ALL ON FUNCTION public.drive_cleanup_lock_set(bigint[],bigint[],boolean,boolean,boolean) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.drive_cleanup_lock_set(bigint[],bigint[],boolean,boolean,boolean) TO setjoin_worker;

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
-- The worker runs audit alarms in their own transaction. Cleanup never
-- carries an audit lock into tree, generation or entity acquisition.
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
  v_orphan_chunks INT;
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

  -- Reserve all cleanup spaces before locking generations and entities.
  SELECT space_ids, channel_bindings INTO v_spaces, v_bindings
    FROM public.drive_cleanup_lock_set(ARRAY(
      SELECT DISTINCT i.space_id FROM public.drive_access_invalidations i
       WHERE i.created_at < now() - make_interval(days => v_retention_days)
      UNION
      SELECT g.space_id FROM public.drive_export_grants g
       WHERE g.consumed_at < now() - interval '30 days'
          OR (g.consumed_at IS NULL AND g.expires_at < now() - interval '7 days')
      UNION
      SELECT s.id FROM public.drive_spaces s
       WHERE EXISTS (SELECT 1 FROM public.drive_upload_claims c
                      WHERE c.scope_key = 's' || s.id AND c.claimed_at < now() - interval '7 days')
    ), '{}', true);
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

  PERFORM public.drive_cleanup_pin_spaces(v_spaces, v_bindings);
  -- Regular ('g') claims are global per user and hash, with no space ID.
  DELETE FROM public.drive_upload_claims
   WHERE claimed_at < now() - interval '7 days'
     AND (scope_key = 'g' OR scope_key IN (SELECT 's' || id FROM unnest(v_spaces) t(id))
          OR NOT EXISTS (SELECT 1 FROM public.drive_spaces s WHERE 's' || s.id = scope_key));
  GET DIAGNOSTICS v_claims = ROW_COUNT;

  DELETE FROM public.drive_export_grants
   WHERE space_id = ANY(v_spaces)
     AND (consumed_at < now() - interval '30 days'
          OR (consumed_at IS NULL AND expires_at < now() - interval '7 days'));
  GET DIAGNOSTICS v_grants_pruned = ROW_COUNT;

  -- ── two-level trash cadence (P6 Task 4, spec §3.5) ──────────────────────
  -- Task 11: the age→destroy cadence itself now lives in
  -- drive_sweep_age_trash() — a real, independently testable body (two
  -- loops + a retry-until-no-progress pass), unlike the legs above.
  SELECT p_aged, p_destroyed INTO v_aged, v_destroyed
    FROM public.drive_sweep_age_trash(v_spaces, v_bindings);

  -- Trash destruction updates chunk refcounts. Queue orphans only afterwards.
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

  RETURN jsonb_build_object('journalPruned', v_journal,
                            'accessJournalPruned',v_access_journal,'claimsPruned', v_claims,
                            'grantsPruned', v_grants_pruned,
                            'trashAged', v_aged, 'trashDestroyed', v_destroyed,
                            'orphanChunksQueued', v_orphan_chunks);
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
  IF p_dry_run IS NOT TRUE AND current_setting('transaction_isolation') <> 'read committed' THEN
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
    -- from the message channel) in the sorted L3 -> L4 -> L5 reservation.
    SELECT space_ids, channel_bindings INTO v_spaces, v_bindings
      FROM public.drive_cleanup_lock_set(ARRAY(
        SELECT DISTINCT n.space_id FROM public.chat_message_attachments a
          JOIN public.chat_messages m ON m.id = a.message_id
          JOIN public.drive_nodes n ON n.id = a.file_node_id
         WHERE m.channel_id = ANY(v_candidates)
           AND m.created_at + make_interval(days => public.chat_effective_retention(m.channel_id)) <= now()
         ORDER BY n.space_id
      ), v_candidates, false, p_lock_channels => true);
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

-- Source: sql/reducers/agent_drive_write.sql (agent_drive_write_draft)
CREATE OR REPLACE FUNCTION agent_drive_write_draft(
  p_user_id         BIGINT,
  p_space_id        BIGINT DEFAULT NULL,
  p_parent_id       BIGINT DEFAULT NULL,
  p_node_id         BIGINT DEFAULT NULL,
  p_name            TEXT DEFAULT NULL,
  p_content_type    TEXT DEFAULT 'text/plain',
  p_content_sha256  TEXT DEFAULT NULL,
  p_size            BIGINT DEFAULT 0,
  p_base_version_id BIGINT DEFAULT NULL,
  p_note            TEXT DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_space_id        BIGINT;
  v_classification  TEXT;
  v_chat_channel_id BIGINT;
  v_meeting_id      BIGINT;
  v_acl_mode        TEXT;
  v_acl_epoch       BIGINT;
  v_node_id         BIGINT;
  v_eff_ctype       TEXT;
  v_existing_ctype  TEXT;
  v_manifest        JSONB;
  v_ver_res         JSONB;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF p_user_id IS NULL
       OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  IF public.is_guest_account(p_user_id) THEN
    RAISE EXCEPTION 'guests may not write Drive drafts' USING ERRCODE = 'BZ215',
      HINT = '{"type":"forbidden","detail":"guest account"}';
  END IF;

  IF p_content_sha256 IS NULL OR p_content_sha256 !~ '^[0-9a-f]{64}$' OR p_size IS NULL OR p_size < 0 OR p_size > 262144 THEN
    RAISE EXCEPTION 'invalid drive draft content parameters' USING ERRCODE = 'BZ141',
      HINT = '{"type":"invalidArguments","detail":"bad sha256 or size"}';
  END IF;

  IF p_node_id IS NOT NULL THEN
    SELECT n.space_id, s.classification, s.chat_channel_id, s.meeting_id, s.acl_mode, g.epoch, f.content_type
      INTO v_space_id, v_classification, v_chat_channel_id, v_meeting_id, v_acl_mode, v_acl_epoch, v_existing_ctype
      FROM public.drive_nodes n
      JOIN public.drive_spaces s ON s.id = n.space_id
      JOIN public.drive_acl_generations g ON g.space_id = s.id
      LEFT JOIN public.drive_files f ON f.node_id = n.id
     WHERE n.id = p_node_id
       AND n.deleted_at IS NULL
       AND n.purged_at IS NULL;

    IF NOT FOUND THEN
      RETURN jsonb_build_object('status', 'not_found');
    END IF;

    IF v_classification <> 'regular'
       OR v_chat_channel_id IS NOT NULL
       OR v_meeting_id IS NOT NULL THEN
      RETURN jsonb_build_object('status', 'excluded');
    END IF;

    v_node_id := p_node_id;
    v_eff_ctype := COALESCE(NULLIF(btrim(p_content_type), ''), v_existing_ctype, 'text/plain');
  ELSE
    IF p_space_id IS NULL OR NULLIF(btrim(COALESCE(p_name, '')), '') IS NULL THEN
      RETURN jsonb_build_object('status', 'invalid', 'detail', 'spaceId and name are required');
    END IF;

    SELECT s.id, s.classification, s.chat_channel_id, s.meeting_id, s.acl_mode, g.epoch
      INTO v_space_id, v_classification, v_chat_channel_id, v_meeting_id, v_acl_mode, v_acl_epoch
      FROM public.drive_spaces s
      JOIN public.drive_acl_generations g ON g.space_id = s.id
     WHERE s.id = p_space_id;

    IF NOT FOUND THEN
      RETURN jsonb_build_object('status', 'not_found');
    END IF;

    IF v_classification <> 'regular'
       OR v_chat_channel_id IS NOT NULL
       OR v_meeting_id IS NOT NULL THEN
      RETURN jsonb_build_object('status', 'excluded');
    END IF;

    v_eff_ctype := COALESCE(NULLIF(btrim(p_content_type), ''), 'text/plain');
    v_node_id := public.drive_node_create(p_user_id, v_space_id, p_parent_id, 'file', btrim(p_name), v_eff_ctype);
  END IF;

  -- Chunk registration can lock space and ACL rows before the nested save.
  PERFORM public.drive_tree_lock(v_space_id);
  IF p_size > 0 THEN
    IF v_acl_mode = 'acl' THEN
      PERFORM public.drive_chunk_register_bound(p_user_id, v_space_id, v_node_id, v_acl_epoch, p_content_sha256, p_size::int);
    ELSE
      PERFORM public.drive_chunk_register(p_user_id, v_space_id, p_content_sha256, p_size::int);
    END IF;
    v_manifest := jsonb_build_array(jsonb_build_object('sha256', p_content_sha256, 'size', p_size));
  ELSE
    v_manifest := '[]'::jsonb;
  END IF;

  v_ver_res := public.drive_file_put_version(
    p_user_id,
    v_node_id,
    p_content_sha256,
    p_size,
    v_eff_ctype,
    p_base_version_id,
    v_manifest,
    p_note,
    'agent',
    NULL
  );

  RETURN jsonb_build_object(
    'status', 'ok',
    'created', (p_node_id IS NULL),
    'nodeId', v_node_id::text,
    'spaceId', v_space_id,
    'versionId', (v_ver_res->>'versionId'),
    'headVersionId', (v_ver_res->>'headVersionId'),
    'branchId', (v_ver_res->>'branchId'),
    'conflict', COALESCE((v_ver_res->>'conflict')::boolean, FALSE),
    'sizeBytes', p_size,
    'contentType', v_eff_ctype
  );
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/drive_branch_create.sql
-- mailserver/sql/reducers/drive_branch_create.sql
-- Creates a named movable ref forked from an existing version of the same
-- file (§5.1). Case-insensitive name collision -> BZ150 (the
-- drive_file_branches_ci_name_uniq index is the race backstop).
CREATE OR REPLACE FUNCTION drive_branch_create(
  p_user_id BIGINT, p_file_node_id BIGINT, p_name TEXT, p_from_version_id BIGINT
) RETURNS BIGINT AS $$
DECLARE v_space BIGINT; v_from_file BIGINT; v_id BIGINT; v_name TEXT;
BEGIN
  SELECT n.space_id
    INTO v_space
    FROM drive_nodes n WHERE n.id = p_file_node_id AND n.kind = 'file' AND n.deleted_at IS NULL;
  IF v_space IS NULL THEN
    RAISE EXCEPTION 'file not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"file not found"}';
  END IF;
  PERFORM public.drive_tree_lock(v_space);
  IF NOT EXISTS (SELECT 1 FROM public.drive_nodes n
                  WHERE n.id = p_file_node_id AND n.space_id = v_space
                    AND n.deleted_at IS NULL AND n.purged_at IS NULL) THEN
    RAISE EXCEPTION 'file not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"file not found"}';
  END IF;
  PERFORM public.drive_require_node_capability(
    p_user_id,p_file_node_id,'modify_content');

  SELECT file_node_id INTO v_from_file FROM drive_file_versions WHERE id = p_from_version_id;
  IF v_from_file IS NULL OR v_from_file <> p_file_node_id THEN
    RAISE EXCEPTION 'from-version does not belong to this file' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"fromVersionId must belong to this file"}';
  END IF;

  v_name := btrim(COALESCE(p_name, ''));
  IF v_name = '' OR length(v_name) > 100 THEN
    RAISE EXCEPTION 'invalid branch name' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"name must be 1-100 chars"}';
  END IF;
  IF EXISTS (SELECT 1 FROM drive_file_branches b
              WHERE b.file_node_id = p_file_node_id AND lower(b.name) = lower(v_name)) THEN
    RAISE EXCEPTION 'branch name taken' USING ERRCODE='BZ150',
      HINT='{"type":"branchError","detail":"a branch with this name already exists on this file"}';
  END IF;

  BEGIN
    INSERT INTO drive_file_branches (file_node_id, space_id, name, head_version_id,
        forked_from_version_id, auto_created, created_by)
    VALUES (p_file_node_id, v_space, v_name, p_from_version_id, p_from_version_id, false, p_user_id)
    RETURNING id INTO v_id;
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'branch name taken' USING ERRCODE='BZ150',
      HINT='{"type":"branchError","detail":"a branch with this name already exists on this file"}';
  END;

  PERFORM drive_notify_change(v_space, p_file_node_id, 'update');
  PERFORM drive_access_audit(p_user_id, v_space, 'branch.create', 'branch', v_id, NULL,
    jsonb_build_object('name', v_name, 'fileNodeId', p_file_node_id,
                       'fromVersionId', p_from_version_id), NULL, NULL);
  RETURN v_id;
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/drive_branch_rename.sql
-- mailserver/sql/reducers/drive_branch_rename.sql
CREATE OR REPLACE FUNCTION drive_branch_rename(
  p_user_id BIGINT, p_branch_id BIGINT, p_new_name TEXT
) RETURNS VOID AS $$
DECLARE v_space BIGINT; v_file BIGINT; v_status TEXT; v_name TEXT;
BEGIN
  SELECT space_id, file_node_id, status INTO v_space, v_file, v_status
    FROM drive_file_branches WHERE id = p_branch_id;
  IF v_space IS NULL THEN
    RAISE EXCEPTION 'branch not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"branch not found"}';
  END IF;
  PERFORM public.drive_tree_lock(v_space);
  SELECT status INTO v_status FROM public.drive_file_branches
   WHERE id = p_branch_id AND space_id = v_space AND file_node_id = v_file;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'branch not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"branch not found"}';
  END IF;
  PERFORM public.drive_require_node_capability(
    p_user_id,v_file,'modify_content');
  IF v_status NOT IN ('open','review') THEN
    RAISE EXCEPTION 'branch is closed' USING ERRCODE='BZ150',
      HINT='{"type":"branchError","detail":"branch is no longer open"}';
  END IF;

  v_name := btrim(COALESCE(p_new_name, ''));
  IF v_name = '' OR length(v_name) > 100 THEN
    RAISE EXCEPTION 'invalid branch name' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"name must be 1-100 chars"}';
  END IF;
  IF EXISTS (SELECT 1 FROM drive_file_branches b WHERE b.file_node_id = v_file
              AND b.id <> p_branch_id AND lower(b.name) = lower(v_name)) THEN
    RAISE EXCEPTION 'branch name taken' USING ERRCODE='BZ150',
      HINT='{"type":"branchError","detail":"a branch with this name already exists on this file"}';
  END IF;

  BEGIN
    UPDATE drive_file_branches SET name = v_name WHERE id = p_branch_id AND space_id = v_space;
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'branch name taken' USING ERRCODE='BZ150',
      HINT='{"type":"branchError","detail":"a branch with this name already exists on this file"}';
  END;

  PERFORM drive_notify_change(v_space, v_file, 'update');
  PERFORM drive_access_audit(p_user_id, v_space, 'branch.rename', 'branch', p_branch_id, NULL,
    jsonb_build_object('name', v_name), NULL, NULL);
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/drive_branch_resolve.sql
-- mailserver/sql/reducers/drive_branch_resolve.sql
--       drive_access_audit, drive_notify_change
-- The four resolve verbs (§5.1/§5.2, I-13). Every verb is a pointer move +
-- parentage record — bytes are NEVER synthesized; adopt/keep_both COPY an
-- already-proven manifest (branches reference already-proven manifests,
-- §5.1 — no anti-oracle re-check needed).
CREATE OR REPLACE FUNCTION drive_branch_resolve(
  p_user_id BIGINT, p_branch_id BIGINT, p_verb TEXT, p_new_name TEXT DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_space_id BIGINT;
  v_branch drive_file_branches%ROWTYPE;
  v_main_head BIGINT;
  v_node_parent BIGINT; v_node_name TEXT; v_node_space BIGINT;
  v_is_admin BOOLEAN; v_has_fa BOOLEAN;
  v_head drive_file_versions%ROWTYPE;
  v_new_id BIGINT; v_new_node_id BIGINT; v_kept_node_id BIGINT;
  v_ext TEXT; v_base_name TEXT; v_stem TEXT; v_candidate TEXT; v_n INT;
BEGIN
  IF p_verb NOT IN ('ff','adopt','keep_both','discard') THEN
    RAISE EXCEPTION 'unknown resolve verb' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"verb must be ff|adopt|keep_both|discard"}';
  END IF;

  SELECT b.space_id INTO v_space_id FROM public.drive_file_branches b
   WHERE b.id = p_branch_id AND public.drive_user_has_space_access(p_user_id,b.space_id);
  IF NOT FOUND THEN
    RAISE EXCEPTION 'branch not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"branch not found"}';
  END IF;
  PERFORM public.drive_tree_lock(v_space_id);
  SELECT * INTO v_branch FROM public.drive_file_branches
   WHERE id = p_branch_id AND space_id = v_space_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'branch not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"branch not found"}';
  END IF;
  PERFORM public.drive_require_node_capability(
    p_user_id,v_branch.file_node_id,'modify_content');
  IF v_branch.status NOT IN ('open','review') THEN
    RAISE EXCEPTION 'branch is closed' USING ERRCODE='BZ150',
      HINT='{"type":"branchError","detail":"branch is no longer open"}';
  END IF;

  -- Authorization matrix (locked, §5.2/§5.5): manager or subtree folder-admin
  -- may always resolve; the branch creator may resolve their OWN branch only
  -- when no folder admin is set anywhere on the file's ancestor chain.
  v_is_admin := public.drive_runtime_has_node_capability(
                  p_user_id,v_branch.file_node_id,'manage_acl');
  v_has_fa   := EXISTS (
    SELECT 1
      FROM drive_node_closure c
      JOIN drive_folder_admins fa
        ON fa.space_id = c.space_id AND fa.node_id = c.ancestor_id
     WHERE c.space_id = v_branch.space_id
       AND c.descendant_id = v_branch.file_node_id)
    OR EXISTS (
      SELECT 1
        FROM public.drive_node_closure c
        JOIN public.drive_acl_grants g
          ON g.space_id=c.space_id AND g.node_id=c.ancestor_id
       WHERE c.space_id=v_branch.space_id
         AND c.descendant_id=v_branch.file_node_id
         AND g.state='active' AND 'manage_acl'=ANY(g.capabilities)
         AND (g.starts_at IS NULL OR g.starts_at<=now())
         AND (g.expires_at IS NULL OR g.expires_at>now()));
  IF NOT (v_is_admin OR (v_branch.created_by = p_user_id AND NOT v_has_fa)) THEN
    RAISE EXCEPTION 'insufficient role to resolve this branch' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"manager, subtree folder-admin, or the branch creator (when no folder admin is set) may resolve"}';
  END IF;

  SELECT f.head_version_id, n.parent_id, n.name, n.space_id
    INTO v_main_head, v_node_parent, v_node_name, v_node_space
    FROM drive_files f JOIN drive_nodes n ON n.id = f.node_id
   WHERE f.node_id = v_branch.file_node_id AND f.space_id = v_space_id FOR UPDATE OF f;
  SELECT * INTO v_head FROM drive_file_versions WHERE id = v_branch.head_version_id;

  CASE p_verb
  WHEN 'ff' THEN
    IF v_main_head IS DISTINCT FROM v_branch.forked_from_version_id THEN
      RAISE EXCEPTION 'main moved since fork' USING ERRCODE='BZ150',
        HINT='{"type":"branchError","detail":"fast-forward not possible: main has moved"}';
    END IF;
    UPDATE drive_files SET head_version_id = v_branch.head_version_id,
           size_bytes = v_head.size_bytes, content_type = v_head.content_type
     WHERE node_id = v_branch.file_node_id;

  WHEN 'adopt' THEN
    IF NOT drive_space_quota_charge(v_branch.space_id, v_head.size_bytes) THEN
      RAISE EXCEPTION 'space quota exceeded' USING ERRCODE='BZ148',
        HINT='{"type":"overQuota","detail":"space quota exceeded"}';
    END IF;
    INSERT INTO drive_file_versions (file_node_id, space_id, parent_version_id,
        merged_from_version_id, branch_id, content_sha256, size_bytes, chunk_size,
        content_type, author_user_id, device_label, note)
    VALUES (v_branch.file_node_id, v_branch.space_id, v_main_head, v_branch.head_version_id,
        NULL, v_head.content_sha256, v_head.size_bytes, v_head.chunk_size,
        v_head.content_type, p_user_id, 'resolve', 'merge: ' || v_branch.name)
    RETURNING id INTO v_new_id;
    INSERT INTO drive_version_chunks (version_id, stream, ordinal, scope_key, chunk_sha256)
    SELECT v_new_id, stream, ordinal, scope_key, chunk_sha256
      FROM drive_version_chunks WHERE version_id = v_branch.head_version_id;
    UPDATE drive_files SET head_version_id = v_new_id, size_bytes = v_head.size_bytes,
           content_type = v_head.content_type
     WHERE node_id = v_branch.file_node_id;

  WHEN 'keep_both' THEN
    -- The sibling inherits the original file's current parent. Re-read that
    -- placement under the same structural lock used by move/create so a
    -- concurrent reparent cannot leave the new node outside closure.
    SELECT n.space_id, n.parent_id, n.name
      INTO v_node_space, v_node_parent, v_node_name
      FROM drive_nodes n
     WHERE n.id = v_branch.file_node_id
     FOR UPDATE;
    IF (v_node_parent IS NULL AND NOT public.drive_runtime_has_space_root_capability(
          p_user_id,v_node_space,'create_child'))
       OR (v_node_parent IS NOT NULL AND NOT public.drive_runtime_has_node_capability(
          p_user_id,v_node_parent,'create_child')) THEN
      RAISE EXCEPTION 'keep-both destination not found' USING ERRCODE='BZ139',
        HINT='{"type":"notFound","detail":"keep-both destination not found"}';
    END IF;
    IF NOT drive_space_quota_charge(v_branch.space_id, v_head.size_bytes) THEN
      RAISE EXCEPTION 'space quota exceeded' USING ERRCODE='BZ148',
        HINT='{"type":"overQuota","detail":"space quota exceeded"}';
    END IF;
    v_ext := CASE WHEN position('.' IN v_node_name) > 0
                  THEN '.' || reverse(split_part(reverse(v_node_name), '.', 1)) ELSE '' END;
    v_base_name := CASE WHEN v_ext <> '' THEN left(v_node_name, length(v_node_name) - length(v_ext))
                        ELSE v_node_name END;
    v_stem := COALESCE(NULLIF(btrim(p_new_name), ''), v_base_name || ' — ' || v_branch.name);
    v_n := 1; v_candidate := v_stem || v_ext;
    WHILE EXISTS (SELECT 1 FROM drive_nodes n2
                   WHERE n2.space_id = v_node_space
                     AND n2.parent_id IS NOT DISTINCT FROM v_node_parent
                     AND n2.deleted_at IS NULL
                     AND lower(n2.name) = lower(v_candidate)) LOOP
      v_n := v_n + 1;
      v_candidate := v_stem || ' -' || v_n || v_ext;   -- G4, case-insensitive (LR-7), never BZ147
    END LOOP;

    INSERT INTO drive_nodes (space_id, parent_id, kind, name, created_by)
    VALUES (v_node_space, v_node_parent, 'file', v_candidate, p_user_id)
    RETURNING id INTO v_new_node_id;
    PERFORM drive_closure_insert_node(v_node_space, v_new_node_id, v_node_parent);
    INSERT INTO drive_files (node_id, space_id, size_bytes, content_type)
    VALUES (v_new_node_id, v_node_space, v_head.size_bytes, v_head.content_type);
    INSERT INTO drive_file_versions (file_node_id, space_id, parent_version_id,
        merged_from_version_id, branch_id, content_sha256, size_bytes, chunk_size,
        content_type, author_user_id, device_label, note)
    VALUES (v_new_node_id, v_node_space, NULL, v_branch.head_version_id, NULL,
        v_head.content_sha256, v_head.size_bytes, v_head.chunk_size,
        v_head.content_type, p_user_id, 'resolve', 'kept both: ' || v_branch.name)
    RETURNING id INTO v_new_id;
    INSERT INTO drive_version_chunks (version_id, stream, ordinal, scope_key, chunk_sha256)
    SELECT v_new_id, stream, ordinal, scope_key, chunk_sha256
      FROM drive_version_chunks WHERE version_id = v_branch.head_version_id;
    UPDATE drive_files SET head_version_id = v_new_id WHERE node_id = v_new_node_id;
    v_kept_node_id := v_new_node_id;
    PERFORM drive_notify_change(v_branch.space_id, v_new_node_id, 'create');

  WHEN 'discard' THEN
    NULL;   -- status flip below is everything
  END CASE;

  UPDATE drive_file_branches SET status = CASE WHEN p_verb = 'discard' THEN 'discarded' ELSE 'merged' END,
         resolved_by = p_user_id, resolved_at = now() WHERE id = p_branch_id AND space_id = v_space_id;
  PERFORM drive_notify_change(v_branch.space_id, v_branch.file_node_id, 'update');
  IF p_verb = 'keep_both' THEN
    PERFORM drive_access_audit(p_user_id, v_branch.space_id, 'node.create', 'node', v_new_node_id,
      NULL, jsonb_build_object('name', v_candidate, 'kind', 'file', 'parentId', v_node_parent),
      NULL, 'keep-both');
  END IF;
  PERFORM drive_access_audit(p_user_id, v_branch.space_id,
          CASE WHEN p_verb = 'discard' THEN 'branch.discard' ELSE 'branch.merge' END,
          'branch', p_branch_id, NULL, jsonb_build_object('verb', p_verb, 'name', v_branch.name), NULL, NULL);

  RETURN jsonb_build_object('verb', p_verb,
    'headVersionId', (SELECT head_version_id FROM drive_files WHERE node_id = v_branch.file_node_id),
    'newNodeId', v_kept_node_id);
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/drive_branch_set_status.sql
-- mailserver/sql/reducers/drive_branch_set_status.sql
-- Only the open<->review transitions live here; merged/discarded only ever
-- happen through drive_branch_resolve (else BZ150). review is the
-- CODEOWNERS-style merge-request moment (§5.5d, §5.6) -- audited; the
-- open<-review reversal is a plain status flip (no dedicated catalog action
-- for "un-review" -- audit only the forward transition, drive_watch_set's
-- "not every mutation needs an audit row" precedent).
CREATE OR REPLACE FUNCTION drive_branch_set_status(
  p_user_id BIGINT, p_branch_id BIGINT, p_status TEXT
) RETURNS VOID AS $$
DECLARE v_space BIGINT; v_file BIGINT; v_cur TEXT;
BEGIN
  SELECT space_id, file_node_id, status INTO v_space, v_file, v_cur
    FROM drive_file_branches WHERE id = p_branch_id;
  IF v_space IS NULL THEN
    RAISE EXCEPTION 'branch not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"branch not found"}';
  END IF;
  PERFORM public.drive_tree_lock(v_space);
  SELECT status INTO v_cur FROM public.drive_file_branches
   WHERE id = p_branch_id AND space_id = v_space AND file_node_id = v_file;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'branch not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"branch not found"}';
  END IF;
  PERFORM public.drive_require_node_capability(
    p_user_id,v_file,'modify_content');
  IF p_status NOT IN ('open','review') OR v_cur NOT IN ('open','review') THEN
    RAISE EXCEPTION 'invalid branch status transition' USING ERRCODE='BZ150',
      HINT='{"type":"branchError","detail":"only open/review transitions here; merge or discard via resolve"}';
  END IF;

  UPDATE drive_file_branches SET status = p_status WHERE id = p_branch_id AND space_id = v_space;
  PERFORM drive_notify_change(v_space, v_file, 'update');
  IF p_status = 'review' THEN
    PERFORM drive_access_audit(p_user_id, v_space, 'branch.review', 'branch', p_branch_id,
      jsonb_build_object('status', v_cur), jsonb_build_object('status', p_status), NULL, NULL);
    -- Fan-out (Task 8): best-effort, never unwinds the status change.
    BEGIN
      PERFORM drive_notify_event('branch.review', p_user_id, v_space, v_file, p_branch_id);
    EXCEPTION WHEN OTHERS THEN NULL;
    END;
  END IF;
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/drive_file_put_version.sql
-- mailserver/sql/reducers/drive_file_put_version.sql
-- THE core write (spec §6.2). P4 upgrade: per-ref saves (p_branch_id), same-
-- txn lock enforcement (§5.4, I-12), conflict -> auto-branch (§5.2, I-9).
-- WORM storage wiring is P5 (Locked resolution R5): retain_until bookkeeping
-- here, wormPending always false.
CREATE OR REPLACE FUNCTION public.drive_file_put_version(
  p_user_id        BIGINT,
  p_file_node_id   BIGINT,
  p_content_sha256 TEXT,
  p_size           BIGINT,
  p_content_type   TEXT,
  p_base_version_id BIGINT,
  p_manifest       JSONB,
  p_note           TEXT,
  p_device_label   TEXT,
  p_branch_id      BIGINT DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_space  BIGINT; v_class TEXT; v_ret INT; v_acl_mode TEXT; v_acl_epoch BIGINT;
  v_scope  TEXT;   v_policy JSONB;
  v_vid    BIGINT; v_conflict BOOLEAN := FALSE;
  v_n      INT;    v_sum BIGINT;
  v_branch drive_file_branches%ROWTYPE;
  v_ref_head BIGINT;
  v_lock_mode TEXT; v_holder_id BIGINT;
  v_force_branch BOOLEAN := FALSE;
  v_auto_branch_id BIGINT;
  v_bname TEXT; v_candidate TEXT; v_bn INT;
BEGIN
  -- The first lookup only identifies the tree. Re-read the file and ACL
  -- generation under that reservation before locking any ref or checkout.
  SELECT n.space_id INTO v_space FROM public.drive_nodes n
   WHERE n.id = p_file_node_id AND n.kind = 'file' AND n.deleted_at IS NULL
     AND public.drive_user_has_space_access(p_user_id,n.space_id);
  IF NOT FOUND THEN
    RAISE EXCEPTION 'file not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"file not found"}';
  END IF;
  PERFORM public.drive_tree_lock(v_space);
  SELECT n.space_id,s.classification,s.retention_days,s.acl_mode,g.epoch,
         CASE WHEN s.classification = 'regular' THEN 'g' ELSE 's' || s.id END
    INTO v_space,v_class,v_ret,v_acl_mode,v_acl_epoch,v_scope
    FROM drive_nodes n JOIN drive_spaces s ON s.id=n.space_id
    JOIN drive_acl_generations g ON g.space_id=s.id
   WHERE n.id = p_file_node_id AND n.space_id = v_space
     AND n.kind = 'file' AND n.deleted_at IS NULL;
  IF v_space IS NULL THEN
    RAISE EXCEPTION 'file not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"file not found"}';
  END IF;
  PERFORM public.drive_require_node_mutation_capability(
    p_user_id,p_file_node_id,'modify_content');
  IF v_acl_mode='acl' THEN
    SELECT epoch INTO v_acl_epoch FROM public.drive_acl_generations
     WHERE space_id=v_space;
  END IF;
  -- Chat A2 Task 5b (DES-009 D4, BZ175): a node already referenced by
  -- chat_message_attachments is an immutable point-in-time chat record — no
  -- new versions via the Drive app (checked before any manifest/quota work).
  -- Meet B2 Task 3 parity: a node referenced by meeting_recordings is an
  -- immutable point-in-time meeting record — same guard, same code.
  IF EXISTS (SELECT 1 FROM chat_message_attachments WHERE file_node_id = p_file_node_id)
     OR EXISTS (SELECT 1 FROM meeting_recordings WHERE file_node_id = p_file_node_id) THEN
    RAISE EXCEPTION 'immutable record via Drive' USING ERRCODE='BZ175',
      HINT='{"type":"forbidden","detail":"chat attachments and meeting recordings are immutable point-in-time records"}';
  END IF;
  IF p_content_sha256 !~ '^[0-9a-f]{64}$' OR p_size IS NULL OR p_size < 0 THEN
    RAISE EXCEPTION 'invalid version arguments' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"bad content_sha256 or size"}';
  END IF;

  -- (a) Serialize saves on the target ref before comparing its head.
  -- Checkouts, including soft-to-hard escalations, lock drive_files FOR UPDATE.
  IF p_branch_id IS NOT NULL THEN
    -- Match drive_branch_resolve's branch-then-file order. NO KEY UPDATE
    -- permits the checkout's foreign key check while we wait on its file.
    SELECT * INTO v_branch FROM drive_file_branches
     WHERE id = p_branch_id AND file_node_id = p_file_node_id AND space_id = v_space
     FOR NO KEY UPDATE;
    IF NOT FOUND OR v_branch.status NOT IN ('open','review') THEN
      RAISE EXCEPTION 'branch not open' USING ERRCODE='BZ150',
        HINT='{"type":"branchError","detail":"branch is not open on this file"}';
    END IF;
    v_ref_head := v_branch.head_version_id;
    -- Other branches can save concurrently. An in-flight checkout must
    -- finish before the next statement takes its snapshot of the lock.
    PERFORM 1 FROM drive_files
     WHERE node_id = p_file_node_id AND space_id = v_space FOR KEY SHARE;
  ELSE
    SELECT head_version_id INTO v_ref_head FROM drive_files
     WHERE node_id = p_file_node_id AND space_id = v_space FOR UPDATE;
  END IF;

  -- (b) The ref is locked above. Read the checkout under its SELECT policy.
  -- FOR UPDATE would restrict the read to the holder's own checkout.
  SELECT mode, user_id INTO v_lock_mode, v_holder_id FROM drive_file_locks
   WHERE space_id = v_space AND node_id = p_file_node_id
     AND user_id <> p_user_id AND expires_at > now()
     AND branch_id IS NOT DISTINCT FROM p_branch_id;
  IF FOUND THEN
    IF v_lock_mode = 'hard' THEN
      RAISE EXCEPTION 'file checked out by another user' USING ERRCODE='BZ149',
        HINT=json_build_object('type','locked','detail','file is checked out',
                               'holderId', v_holder_id)::text;
    END IF;
    v_force_branch := TRUE;   -- soft: allow-but-auto-branch, even from a current base
  END IF;

  -- Prefer an exact save to the requested ref. A conflict instead stores
  -- the version on a new branch. Its source ref and the distinction between
  -- an absent and an explicit base must survive a later source-head change.
  SELECT v.id, v.branch_id, v.conflict_of IS NOT NULL
    INTO v_vid, v_auto_branch_id, v_conflict
    FROM drive_file_versions v
   WHERE v.space_id = v_space AND v.file_node_id = p_file_node_id
     AND v.author_user_id = p_user_id AND v.content_sha256 = p_content_sha256
     AND ((v.branch_id IS NOT DISTINCT FROM p_branch_id
           AND v.parent_version_id IS NOT DISTINCT FROM p_base_version_id)
       OR (v.conflict_of IS NOT NULL AND EXISTS (
             SELECT 1 FROM drive_file_branches b
              WHERE b.id = v.branch_id AND b.auto_created
                AND b.space_id = v_space AND b.file_node_id = p_file_node_id
                AND b.created_by = p_user_id
                AND b.forked_from_version_id = v.parent_version_id
                AND b.conflict_source_branch_id IS NOT DISTINCT FROM p_branch_id
                -- Older rows have no source marker. Only the historical
                -- main-ref retry with an explicit parent can match them.
                AND CASE WHEN b.conflict_base_omitted IS TRUE
                         THEN p_base_version_id IS NULL
                         ELSE v.parent_version_id = p_base_version_id END)))
   ORDER BY (v.branch_id IS NOT DISTINCT FROM p_branch_id) DESC, v.id
   LIMIT 1;
  IF FOUND THEN
    RETURN jsonb_build_object('versionId', v_vid,
      'conflict', v_conflict,
      'branchId', v_auto_branch_id,
      'headVersionId', (SELECT head_version_id FROM drive_files
                         WHERE node_id = p_file_node_id AND space_id = v_space),
      'replayed', true, 'wormPending', false);
  END IF;

  -- Manifest shape (BZ141): array of {sha256,size}; Σsize = p_size; every chunk
  -- exactly 4 MiB except the last; 0-byte file = empty manifest.
  IF p_manifest IS NULL OR jsonb_typeof(p_manifest) <> 'array' THEN
    RAISE EXCEPTION 'manifest must be an array' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"manifest must be an array"}';
  END IF;
  v_n := jsonb_array_length(p_manifest);
  SELECT COALESCE(SUM((c->>'size')::bigint), 0) INTO v_sum FROM jsonb_array_elements(p_manifest) c;
  IF v_sum <> p_size OR (p_size = 0 AND v_n <> 0) THEN
    RAISE EXCEPTION 'manifest sizes disagree with size' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"manifest chunk sizes must sum to size"}';
  END IF;
  IF EXISTS (SELECT 1 FROM jsonb_array_elements(p_manifest) WITH ORDINALITY AS m(c, ord)
              WHERE (c->>'sha256') !~ '^[0-9a-f]{64}$'
                 OR (ord < v_n AND (c->>'size')::bigint <> 4194304)
                 OR (c->>'size')::bigint NOT BETWEEN 1 AND 4194304) THEN
    RAISE EXCEPTION 'bad manifest chunk' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"every chunk must be 4 MiB except the last"}';
  END IF;

  -- Anti-oracle proof (I-4, BZ144): claim by this user in THIS space scope, or
  -- already referenced by a version the exact download capability exposes.
  -- The non-ACL claim branch preserves legacy/bound-space compatibility;
  -- ACL mode requires the target+epoch authorization minted by chunk PUT.
  IF EXISTS (
    SELECT 1 FROM jsonb_array_elements(p_manifest) AS m(c)
    WHERE NOT EXISTS (
      SELECT 1 FROM drive_upload_claims uc
       WHERE v_acl_mode<>'acl' AND uc.scope_key=v_scope
         AND uc.sha256=m.c->>'sha256' AND uc.user_id=p_user_id
      UNION ALL
      SELECT 1 FROM drive_upload_authorizations ua
       WHERE v_acl_mode='acl' AND ua.scope_key=v_scope
         AND ua.sha256=m.c->>'sha256' AND ua.user_id=p_user_id
         AND ua.space_id=v_space AND ua.target_node_id=p_file_node_id
         AND ua.acl_epoch=v_acl_epoch AND ua.expires_at>now()
    )
      AND NOT EXISTS (SELECT 1 FROM drive_version_chunks vc
                       JOIN drive_file_versions fv ON fv.id = vc.version_id
                      WHERE vc.scope_key = v_scope AND vc.chunk_sha256 = m.c->>'sha256'
                        AND public.drive_runtime_has_node_capability(
                              p_user_id,fv.file_node_id,'download'))) THEN
    RAISE EXCEPTION 'manifest chunk not proven' USING ERRCODE='BZ144',
      HINT='{"type":"chunkNotProven","detail":"chunk not uploaded by you and not readable by you"}';
  END IF;

  -- Upload-size policy + atomic quota charge (I-14; BZ148 → HTTP 413).
  v_policy := drive_policy_resolve(v_space);
  IF (v_policy->>'upload_max_bytes') IS NOT NULL AND p_size > (v_policy->>'upload_max_bytes')::bigint THEN
    RAISE EXCEPTION 'file exceeds upload limit' USING ERRCODE='BZ148',
      HINT='{"type":"overQuota","detail":"file exceeds the space upload size limit"}';
  END IF;
  IF NOT drive_space_quota_charge(v_space, p_size) THEN
    RAISE EXCEPTION 'space quota exceeded' USING ERRCODE='BZ148',
      HINT='{"type":"overQuota","detail":"space quota exceeded"}';
  END IF;

  -- (c) Conflict decision (ref-agnostic, LR-5): the locked ref
  -- read in (a) is the truth; a soft-lock holder always forces the branch
  -- path, even from a current base (§5.4).
  v_conflict := v_force_branch OR (p_base_version_id IS DISTINCT FROM v_ref_head);

  INSERT INTO drive_file_versions (file_node_id, space_id, parent_version_id, conflict_of,
                                   branch_id, content_sha256, size_bytes, content_type,
                                   author_user_id, device_label, note)
  VALUES (p_file_node_id, v_space, COALESCE(p_base_version_id, v_ref_head),
          CASE WHEN v_conflict THEN v_ref_head END,
          CASE WHEN v_conflict THEN NULL ELSE p_branch_id END,
          p_content_sha256, p_size, p_content_type, p_user_id, p_device_label, p_note)
  RETURNING id INTO v_vid;

  -- Consume global claims before the manifest trigger locks shared chunks.
  DELETE FROM public.drive_upload_claims
   WHERE user_id = p_user_id AND scope_key = v_scope
     AND sha256 IN (SELECT c->>'sha256' FROM jsonb_array_elements(p_manifest) c);
  DELETE FROM public.drive_upload_authorizations
   WHERE user_id=p_user_id AND space_id=v_space AND target_node_id=p_file_node_id
     AND scope_key=v_scope
     AND sha256 IN (SELECT c->>'sha256' FROM jsonb_array_elements(p_manifest) c);

  INSERT INTO public.drive_version_chunks (version_id, ordinal, scope_key, chunk_sha256)
  SELECT v_vid, (m.ord - 1)::int, v_scope, m.c->>'sha256'
    FROM jsonb_array_elements(p_manifest) WITH ORDINALITY AS m(c, ord);

  IF v_conflict THEN
    -- Auto-branch (P4, §5.2/§5.4): the saver's work is NEVER lost. Forked at
    -- the caller's stated base (or the ref head if base omitted). The
    -- version->branch link is a set-once-from-NULL UPDATE (the WORM carve in
    -- V115 exempts exactly this transition — AUTOPLAN batch-1 #2/batch-3
    -- #2) because the branch row needs v_vid (just minted) as its head
    -- while the version needs the branch's id — the two rows are mutually
    -- dependent and can't be created in one INSERT.
    v_bname := COALESCE(NULLIF(btrim(p_device_label), ''), 'web') || ' ' || to_char(now(), 'YYYY-MM-DD');
    v_candidate := v_bname; v_bn := 1;
    WHILE EXISTS (SELECT 1 FROM drive_file_branches b
                  WHERE b.file_node_id = p_file_node_id AND lower(b.name) = lower(v_candidate)) LOOP
      v_bn := v_bn + 1; v_candidate := v_bname || ' -' || v_bn;      -- G4, case-insensitive (LR-7)
    END LOOP;
    INSERT INTO drive_file_branches (file_node_id, space_id, name, head_version_id,
        forked_from_version_id, auto_created, created_by,
        conflict_source_branch_id, conflict_base_omitted)
    VALUES (p_file_node_id, v_space, v_candidate, v_vid,
            COALESCE(p_base_version_id, v_ref_head), true, p_user_id,
            p_branch_id, p_base_version_id IS NULL)
    RETURNING id INTO v_auto_branch_id;
    UPDATE drive_file_versions SET branch_id = v_auto_branch_id WHERE id = v_vid;
    -- Fan-out (Task 8): best-effort, never unwinds the save.
    BEGIN
      PERFORM drive_notify_event('branch.conflict', p_user_id, v_space, p_file_node_id, v_auto_branch_id);
    EXCEPTION WHEN OTHERS THEN NULL;
    END;
  ELSIF p_branch_id IS NOT NULL THEN
    UPDATE drive_file_branches SET head_version_id = v_vid WHERE id = p_branch_id;
  ELSE
    UPDATE drive_files SET head_version_id = v_vid, size_bytes = p_size,
           content_type = COALESCE(p_content_type, content_type)
     WHERE node_id = p_file_node_id;
  END IF;

  IF v_class = 'gxp' THEN   -- retain_until bookkeeping now; Object-Lock call is P5 (R5)
    PERFORM drive_chunks_extend_retention(v_scope,
      ARRAY(SELECT c->>'sha256' FROM jsonb_array_elements(p_manifest) c),
      now() + make_interval(days => v_ret));
  END IF;

  PERFORM drive_notify_change(v_space, p_file_node_id,
    CASE WHEN p_branch_id IS NULL AND v_ref_head IS NULL THEN 'create' ELSE 'update' END);
  IF v_conflict THEN
    PERFORM drive_access_audit(p_user_id, v_space, 'branch.create', 'branch', v_auto_branch_id,
      NULL, jsonb_build_object('name', v_candidate, 'fileNodeId', p_file_node_id, 'auto', true),
      NULL, 'auto');
  END IF;
  PERFORM drive_access_audit(p_user_id, v_space, 'version.create', 'version', v_vid, NULL,
    jsonb_build_object('fileNodeId', p_file_node_id, 'sha256', p_content_sha256,
                       'size', p_size, 'conflict', v_conflict,
                       'branchId', CASE WHEN v_conflict THEN v_auto_branch_id ELSE p_branch_id END),
    NULL, NULL);

  RETURN jsonb_build_object('versionId', v_vid, 'conflict', v_conflict,
    'branchId', CASE WHEN v_conflict THEN v_auto_branch_id ELSE p_branch_id END,
    'headVersionId', (SELECT head_version_id FROM drive_files WHERE node_id = p_file_node_id),
    'replayed', false, 'wormPending', false);
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/drive_folder_admin_grant.sql
-- mailserver/sql/reducers/drive_folder_admin_grant.sql
-- Manager-only (§5.5 v1-lite: delegation itself is not delegable — only a
-- space manager appoints a folder admin). Thin invoker-rights reducer; the
-- V115 drive_folder_admins_write RLS policy (manager-only) is the backstop.
CREATE OR REPLACE FUNCTION drive_folder_admin_grant(
  p_user_id BIGINT, p_folder_node_id BIGINT, p_grantee BIGINT
) RETURNS VOID AS $$
DECLARE v_space BIGINT; v_kind TEXT; v_deleted TIMESTAMPTZ; v_role TEXT;
BEGIN
  SELECT space_id, kind, deleted_at INTO v_space, v_kind, v_deleted
    FROM drive_nodes WHERE id = p_folder_node_id;
  IF v_space IS NULL THEN
    RAISE EXCEPTION 'folder not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"folder not found"}';
  END IF;
  IF NOT public.drive_user_has_space_access(p_user_id,v_space) THEN
    RAISE EXCEPTION 'space not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"space not found"}';
  END IF;
  PERFORM public.drive_tree_lock(v_space);
  SELECT n.kind, n.deleted_at INTO v_kind, v_deleted FROM public.drive_nodes n
   WHERE n.id = p_folder_node_id AND n.space_id = v_space;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'folder not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"folder not found"}';
  END IF;
  IF NOT public.drive_runtime_has_node_capability(
       p_user_id,p_folder_node_id,'manage_acl') THEN
    RAISE EXCEPTION 'manager role required' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"manager role required"}';
  END IF;
  IF v_kind <> 'folder' OR v_deleted IS NOT NULL THEN
    RAISE EXCEPTION 'target must be a live folder' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"target must be a live (non-trashed) folder"}';
  END IF;
  IF NOT public.drive_user_has_space_access(p_grantee,v_space) THEN
    RAISE EXCEPTION 'grantee is not a space member' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"grantee must already be a space member"}';
  END IF;

  INSERT INTO drive_folder_admins (node_id, space_id, user_id, granted_by)
  VALUES (p_folder_node_id, v_space, p_grantee, p_user_id)
  ON CONFLICT (node_id, user_id) DO UPDATE SET granted_by = EXCLUDED.granted_by, granted_at = now();

  IF (SELECT acl_mode='acl' FROM public.drive_spaces WHERE id=v_space) THEN
    PERFORM public.drive_acl_bump(
      v_space,'user',p_grantee,p_folder_node_id,'grant');
  END IF;

  PERFORM drive_notify_change(v_space, p_folder_node_id, 'update');
  PERFORM drive_access_audit(p_user_id, v_space, 'folderadmin.grant', 'node', p_folder_node_id,
    NULL, jsonb_build_object('userId', p_grantee), NULL, NULL);
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/drive_folder_admin_revoke.sql
-- mailserver/sql/reducers/drive_folder_admin_revoke.sql
-- Manager-only symmetric revoke.
CREATE OR REPLACE FUNCTION drive_folder_admin_revoke(
  p_user_id BIGINT, p_folder_node_id BIGINT, p_grantee BIGINT
) RETURNS VOID AS $$
DECLARE v_space BIGINT; v_role TEXT;
BEGIN
  SELECT space_id INTO v_space FROM drive_nodes WHERE id = p_folder_node_id;
  IF v_space IS NULL THEN
    RAISE EXCEPTION 'folder not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"folder not found"}';
  END IF;
  IF NOT public.drive_user_has_space_access(p_user_id,v_space) THEN
    RAISE EXCEPTION 'space not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"space not found"}';
  END IF;
  PERFORM public.drive_tree_lock(v_space);
  IF NOT public.drive_runtime_has_node_capability(
       p_user_id,p_folder_node_id,'manage_acl') THEN
    RAISE EXCEPTION 'manager role required' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"manager role required"}';
  END IF;

  DELETE FROM drive_folder_admins
   WHERE node_id = p_folder_node_id AND space_id = v_space AND user_id = p_grantee;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'folder admin not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"folder admin not found"}';
  END IF;

  IF (SELECT acl_mode='acl' FROM public.drive_spaces WHERE id=v_space) THEN
    PERFORM public.drive_acl_bump(
      v_space,'user',p_grantee,p_folder_node_id,'revoke');
  END IF;

  PERFORM drive_notify_change(v_space, p_folder_node_id, 'update');
  PERFORM drive_access_audit(p_user_id, v_space, 'folderadmin.revoke', 'node', p_folder_node_id,
    NULL, jsonb_build_object('userId', p_grantee), NULL, NULL);
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/drive_folder_member_grant.sql
-- mailserver/sql/reducers/drive_folder_member_grant.sql
-- The delegated half of §5.5: a folder admin adds editors/viewers within
-- their OWN subtree — never manager (that stays a space-manager-only power,
-- drive_member_grant). SECURITY DEFINER (§6.3 locked): the caller re-checks
-- its own authority via drive_subtree_admin, then must cross the
-- drive_space_members_write RLS policy (manager-only ∨ self), which a
-- non-manager folder admin does not otherwise satisfy.
CREATE OR REPLACE FUNCTION drive_folder_member_grant(
  p_user_id BIGINT, p_space_id BIGINT, p_folder_node_id BIGINT,
  p_grantee BIGINT, p_role TEXT
) RETURNS JSONB
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE v_node_space BIGINT; v_kind TEXT; v_deleted TIMESTAMPTZ; v_cur_role TEXT;
BEGIN
  IF EXISTS (SELECT 1 FROM public.drive_spaces WHERE id=p_space_id AND acl_mode='acl') THEN
    IF NOT EXISTS (SELECT 1 FROM public.drive_nodes n
                    WHERE n.id=p_folder_node_id AND n.space_id=p_space_id
                      AND public.drive_runtime_has_node_capability(p_user_id,n.id,'manage_acl')) THEN
      RAISE EXCEPTION 'folder unavailable'
        USING ERRCODE='BZ253',HINT='{"type":"drive_acl_forbidden"}';
    END IF;
  ELSIF NOT public.drive_subtree_admin(p_user_id,p_folder_node_id) THEN
    RAISE EXCEPTION 'folder-admin rights required' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"folder-admin rights required on this folder or an ancestor"}';
  ELSIF NOT EXISTS (SELECT 1 FROM public.drive_nodes WHERE id=p_folder_node_id AND space_id=p_space_id) THEN
    RAISE EXCEPTION 'invalid folder' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"folder must belong to this space"}';
  END IF;
  PERFORM public.drive_tree_lock(p_space_id);
  IF EXISTS(SELECT 1 FROM public.drive_spaces s
             WHERE s.id=p_space_id AND s.acl_mode='acl') THEN
    RETURN public.drive_acl_compat_folder_member_set(
      p_user_id,p_space_id,p_folder_node_id,p_grantee,p_role);
  END IF;
  IF NOT drive_subtree_admin(p_user_id, p_folder_node_id) THEN
    RAISE EXCEPTION 'folder-admin rights required' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"folder-admin rights required on this folder or an ancestor"}';
  END IF;
  SELECT space_id, kind, deleted_at INTO v_node_space, v_kind, v_deleted
    FROM drive_nodes WHERE id = p_folder_node_id;
  IF v_node_space IS NULL OR v_node_space <> p_space_id OR v_kind <> 'folder' OR v_deleted IS NOT NULL THEN
    RAISE EXCEPTION 'invalid folder' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"folder must be a live folder in this space"}';
  END IF;
  IF p_role NOT IN ('editor','viewer') THEN
    RAISE EXCEPTION 'folder admins may only grant editor or viewer' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"folder admins may only grant editor or viewer, never manager"}';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM users WHERE id = p_grantee) THEN
    RAISE EXCEPTION 'grantee not found' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"grantee does not exist"}';
  END IF;
  -- Guest door (guest-accounts G0, codex C-3): no explicit Drive grant may
  -- name a guest. Guest Drive reach remains derived live from chat/meeting
  -- scope after G4; ad-hoc grants stay closed.
  IF is_guest_account(p_grantee) THEN
    RAISE EXCEPTION 'guest accounts cannot be granted drive space membership'
      USING ERRCODE='BZ215', HINT='{"type":"forbidden","detail":"guest accounts cannot receive direct Drive grants"}';
  END IF;
  -- A manager row is space-manager territory only — a delegated grant must
  -- never touch it, even to re-affirm the same role (no silent downgrade path).
  v_cur_role := drive_member_role(p_space_id, p_grantee);
  IF v_cur_role = 'manager' THEN
    RAISE EXCEPTION 'cannot modify a manager via folder delegation' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"a manager''s membership cannot be changed via folder delegation"}';
  END IF;

  INSERT INTO drive_space_members (space_id, user_id, role, granted_by)
  VALUES (p_space_id, p_grantee, p_role, p_user_id)
  ON CONFLICT (space_id, user_id) DO UPDATE SET role = EXCLUDED.role, granted_by = EXCLUDED.granted_by;

  PERFORM drive_notify_change(p_space_id, 0, 'member');
  PERFORM drive_access_audit(p_user_id, p_space_id, 'member.grant', 'member', p_grantee, NULL,
    jsonb_build_object('userId', p_grantee, 'role', p_role), NULL, 'folder-admin');
  RETURN jsonb_build_object('status', 'granted');
END;
$$;

-- Source: sql/reducers/drive_folder_member_revoke.sql
-- mailserver/sql/reducers/drive_folder_member_revoke.sql
-- Symmetric delegated revoke (§5.5). SECURITY DEFINER for the same reason as
-- drive_folder_member_grant. A manager row (including the owner, who is
-- always a manager — V114) is never touchable via delegation.
CREATE OR REPLACE FUNCTION drive_folder_member_revoke(
  p_user_id BIGINT, p_space_id BIGINT, p_folder_node_id BIGINT, p_grantee BIGINT
) RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE v_node_space BIGINT; v_role TEXT;
BEGIN
  IF EXISTS (SELECT 1 FROM public.drive_spaces WHERE id=p_space_id AND acl_mode='acl') THEN
    IF NOT EXISTS (SELECT 1 FROM public.drive_nodes n
                    WHERE n.id=p_folder_node_id AND n.space_id=p_space_id
                      AND public.drive_runtime_has_node_capability(p_user_id,n.id,'manage_acl')) THEN
      RAISE EXCEPTION 'folder unavailable'
        USING ERRCODE='BZ253',HINT='{"type":"drive_acl_forbidden"}';
    END IF;
  ELSIF NOT public.drive_subtree_admin(p_user_id,p_folder_node_id) THEN
    RAISE EXCEPTION 'folder-admin rights required' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"folder-admin rights required on this folder or an ancestor"}';
  ELSIF NOT EXISTS (SELECT 1 FROM public.drive_nodes WHERE id=p_folder_node_id AND space_id=p_space_id) THEN
    RAISE EXCEPTION 'invalid folder' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"folder must belong to this space"}';
  END IF;
  PERFORM public.drive_tree_lock(p_space_id);
  IF EXISTS(SELECT 1 FROM public.drive_spaces s
             WHERE s.id=p_space_id AND s.acl_mode='acl') THEN
    PERFORM public.drive_acl_compat_folder_member_revoke(
      p_user_id,p_space_id,p_folder_node_id,p_grantee);
    RETURN;
  END IF;
  IF NOT drive_subtree_admin(p_user_id, p_folder_node_id) THEN
    RAISE EXCEPTION 'folder-admin rights required' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"folder-admin rights required on this folder or an ancestor"}';
  END IF;
  SELECT space_id INTO v_node_space FROM drive_nodes WHERE id = p_folder_node_id;
  IF v_node_space IS NULL OR v_node_space <> p_space_id THEN
    RAISE EXCEPTION 'invalid folder' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"folder must belong to this space"}';
  END IF;
  v_role := drive_member_role(p_space_id, p_grantee);
  IF v_role = 'manager' THEN
    RAISE EXCEPTION 'cannot modify a manager via folder delegation' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"a manager''s membership cannot be changed via folder delegation"}';
  END IF;

  DELETE FROM drive_space_members WHERE space_id = p_space_id AND user_id = p_grantee;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'member not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"member not found"}';
  END IF;

  IF NOT public.drive_user_has_space_access(p_grantee, p_space_id) THEN
    PERFORM public.emit_scope_revoked(p_grantee, 'space', p_space_id, 'member_revoked', NULL);
  END IF;
  PERFORM drive_notify_change(p_space_id, 0, 'member');
  PERFORM drive_access_audit(p_user_id, p_space_id, 'member.revoke', 'member', p_grantee, NULL,
    jsonb_build_object('userId', p_grantee), NULL, 'folder-admin');
END;
$$;

-- Source: sql/reducers/drive_preview_attach.sql
-- mailserver/sql/reducers/drive_preview_attach.sql
-- setjoin_worker connection, so invoker rights are sufficient — unlike
-- drive_access_audit's DEFINER (needed because it may run under an
-- OWNER/app-role caller too), this function is ONLY ever called from the
-- preview worker's own BYPASSRLS pool, matching drive_maintenance_sweep's
-- plain-invoker genre. No p_user_id: the rendition is server-triggered, not
-- attributable to a caller.
--
-- Success path (p_status = 'ready', the default): registers the rendition's
-- chunks DIRECTLY (the worker generated these bytes server-side — there is no
-- client upload-claim/anti-oracle step to satisfy here, unlike
-- drive_file_put_version's manifest, which only REFERENCES chunks a client
-- already proved possession of via drive_chunk_register). Replaces any prior
-- 'preview' manifest rows (DELETE-then-INSERT, not ON CONFLICT DO UPDATE —
-- V114 only wires refcount triggers on INSERT/DELETE of drive_version_chunks,
-- not UPDATE, so a delete-then-insert is what keeps ref_count correct;
-- "last attach wins" for a benign duplicate-render race, ponytail-flagged in
-- preview.go — a per-row advisory claim is the upgrade if that race ever
-- matters in practice). Failure path (p_status IN ('failed','unsupported'))
-- only flips preview_status — no chunk I/O. The WORM trigger's rendition
-- carve-out (trg_drive_version_worm_fn, V114 §D) already allows this UPDATE on
-- a gxp version inside retention because it touches only
-- preview_sha256/preview_status; a genuine content-field UPDATE on the same
-- row still raises BZ145 — proven in drive_preview.pg, not re-implemented here.
CREATE OR REPLACE FUNCTION drive_preview_attach(
  p_version_id     BIGINT,
  p_preview_sha256 TEXT,
  p_manifest       JSONB,
  p_status         TEXT DEFAULT 'ready'
) RETURNS VOID AS $$
DECLARE
  v_space BIGINT; v_class TEXT; v_scope TEXT;
BEGIN
  PERFORM public.work_queue_require_worker();
  IF p_status NOT IN ('ready','failed','unsupported') THEN
    RAISE EXCEPTION 'invalid preview status' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"status must be ready, failed, or unsupported"}';
  END IF;

  SELECT v.space_id INTO v_space FROM public.drive_file_versions v
   WHERE v.id = p_version_id AND public.rls_caller_is_privileged();
  IF NOT FOUND THEN
    RAISE EXCEPTION 'version not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"version not found"}';
  END IF;
  PERFORM public.drive_tree_lock(v_space);
  -- Match destruction's parent-before-manifest order, even for failed renders.
  SELECT s.classification INTO v_class
    FROM drive_file_versions v JOIN drive_spaces s ON s.id = v.space_id
   WHERE v.id = p_version_id AND v.space_id = v_space FOR NO KEY UPDATE OF v;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'version not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"version not found"}';
  END IF;

  IF p_status <> 'ready' THEN
    UPDATE drive_file_versions SET preview_status = p_status WHERE id = p_version_id AND space_id = v_space;
    RETURN;
  END IF;

  -- Manifest shape (BZ141): array of {sha256,size}, every chunk 1..4 MiB
  -- (follows drive_file_put_version's validation shape; a rendition has no
  -- "last chunk may be short only" asymmetry to check since there is no
  -- separate p_size to reconcile against — the whole-rendition hash is
  -- p_preview_sha256, computed by the worker over the produced PDF bytes).
  IF p_preview_sha256 !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'invalid preview sha256' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"preview_sha256 must be 64 hex chars"}';
  END IF;
  IF p_manifest IS NULL OR jsonb_typeof(p_manifest) <> 'array' OR jsonb_array_length(p_manifest) = 0 THEN
    RAISE EXCEPTION 'preview manifest must be a non-empty array' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"manifest must be a non-empty array"}';
  END IF;
  IF EXISTS (SELECT 1 FROM jsonb_array_elements(p_manifest) c
              WHERE (c->>'sha256') !~ '^[0-9a-f]{64}$'
                 OR (c->>'size')::bigint NOT BETWEEN 1 AND 4194304) THEN
    RAISE EXCEPTION 'bad preview manifest chunk' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"every preview chunk must be 1..4194304 bytes"}';
  END IF;

  v_scope := CASE WHEN v_class = 'regular' THEN 'g' ELSE 's' || v_space END;

  -- A direct unlink may already hold a preview tuple and be waiting for
  -- its parent SHARE. Yield the whole replacement instead of waiting back.
  BEGIN
    PERFORM 1 FROM public.drive_version_chunks vc
     WHERE vc.version_id = p_version_id AND vc.stream = 'preview'
     ORDER BY vc.ordinal FOR UPDATE OF vc NOWAIT;
  EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'preview manifest busy during replacement' USING ERRCODE='40001';
  END;

  INSERT INTO drive_chunks (scope_key, sha256, size_bytes, storage_ref)
  SELECT v_scope, c->>'sha256', (c->>'size')::integer,
         'drive/' || v_scope || '/' || (c->>'sha256')
    FROM jsonb_array_elements(p_manifest) c
  ON CONFLICT (scope_key, sha256) DO NOTHING;

  DELETE FROM drive_version_chunks WHERE version_id = p_version_id AND stream = 'preview';
  INSERT INTO drive_version_chunks (version_id, stream, ordinal, scope_key, chunk_sha256)
  SELECT p_version_id, 'preview', (ord - 1)::int, v_scope, c->>'sha256'
    FROM jsonb_array_elements(p_manifest) WITH ORDINALITY AS m(c, ord);

  UPDATE drive_file_versions
     SET preview_sha256 = p_preview_sha256, preview_status = 'ready'
   WHERE id = p_version_id AND space_id = v_space;
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/drive_space_set_classification.sql
-- mailserver/sql/reducers/drive_space_set_classification.sql
CREATE OR REPLACE FUNCTION drive_space_set_classification(
  p_user_id BIGINT, p_space_id BIGINT, p_new TEXT
) RETURNS VOID AS $$
DECLARE v_authorized BOOLEAN; v_old TEXT;
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM public.drive_spaces s WHERE s.id=p_space_id
       AND (public.drive_runtime_has_space_root_capability(p_user_id,s.id,'manage_acl')
            OR public.drive_has_admin_perm(p_user_id, 'drive.manage'))
  ) THEN
    RAISE EXCEPTION 'space not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"space not found"}';
  END IF;
  PERFORM public.drive_tree_lock(p_space_id);
  v_authorized:=public.drive_runtime_has_space_root_capability(
    p_user_id,p_space_id,'manage_acl');
  IF NOT v_authorized AND NOT drive_has_admin_perm(p_user_id, 'drive.manage') THEN
    RAISE EXCEPTION 'space not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"space not found"}';
  END IF;
  IF p_new NOT IN ('regular','secure','gxp') THEN
    RAISE EXCEPTION 'invalid classification' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"classification must be regular|secure|gxp"}';
  END IF;
  SELECT classification INTO v_old FROM drive_spaces WHERE id = p_space_id;
  IF p_new = v_old THEN RETURN; END IF;
  IF p_new = 'gxp' THEN
    IF NOT COALESCE((SELECT enabled FROM feature_toggles WHERE key='feature.drive_compliance'), FALSE) THEN
      RAISE EXCEPTION 'gxp requires drive compliance' USING ERRCODE='BZ141',
        HINT='{"type":"invalidArguments","detail":"gxp requires feature.drive_compliance"}';
    END IF;
    IF (SELECT retention_days IS NULL OR worm_mode IS NULL FROM drive_spaces WHERE id = p_space_id) THEN
      RAISE EXCEPTION 'gxp knobs required first' USING ERRCODE='BZ141',
        HINT='{"type":"invalidArguments","detail":"set retention_days and worm_mode before the gxp upgrade"}';
    END IF;
  END IF;
  UPDATE drive_spaces SET classification = p_new WHERE id = p_space_id;  -- trigger backstops BZ142
  PERFORM drive_notify_change(p_space_id, 0, 'space');
  PERFORM drive_access_audit(p_user_id, p_space_id, 'classification.change', 'space', p_space_id,
    jsonb_build_object('classification', v_old), jsonb_build_object('classification', p_new), NULL, NULL);
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/drive_space_set_policy.sql
-- mailserver/sql/reducers/drive_space_set_policy.sql
-- Manager-gated (or drive.manage admin) validation + write of export_policy
-- plus the gxp knobs (retention_days/worm_mode) and the client-side vault pin
-- quota (vault_quota_mb — distinct from the server drive_spaces.quota_bytes,
-- §9.2). Closed key/value catalog; a gxp space may never store a value that
-- weakens the §9.2 hard floor (drive_policy_resolve's own floor still wins
-- even if this check had a gap — belt and suspenders).
CREATE OR REPLACE FUNCTION drive_space_set_policy(
  p_user_id        BIGINT,
  p_space_id       BIGINT,
  p_export_policy  JSONB,
  p_retention_days INT   DEFAULT NULL,
  p_worm_mode      TEXT  DEFAULT NULL,
  p_vault_quota_mb INT   DEFAULT NULL
) RETURNS VOID AS $$
DECLARE
  v_role   TEXT;
  v_key    TEXT;
  v_val    JSONB;
  v_old    JSONB;
  v_class  TEXT;
  v_policy JSONB := COALESCE(p_export_policy, '{}'::jsonb);
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM public.drive_spaces s WHERE s.id=p_space_id
       AND (public.drive_runtime_has_space_root_capability(p_user_id,s.id,'manage_acl')
            OR public.drive_has_admin_perm(p_user_id, 'drive.manage'))
  ) THEN
    RAISE EXCEPTION 'space not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"space not found"}';
  END IF;
  PERFORM public.drive_tree_lock(p_space_id);
  IF NOT public.drive_runtime_has_space_root_capability(
       p_user_id,p_space_id,'manage_acl')
     AND NOT drive_has_admin_perm(p_user_id, 'drive.manage') THEN
    RAISE EXCEPTION 'space not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"space not found"}';
  END IF;

  FOR v_key, v_val IN SELECT key, value FROM jsonb_each(v_policy) LOOP
    IF v_key NOT IN ('export','print','share','watermark','audit_reads',
                     'edit_lock','upload_max_bytes','upload_ext_deny') THEN
      RAISE EXCEPTION 'unknown policy key %', v_key USING ERRCODE='BZ141',
        HINT=jsonb_build_object('type','invalidArguments','detail','unknown policy key: '||v_key)::text;
    END IF;
    IF v_key IN ('export','print') AND (v_val#>>'{}') NOT IN ('allow','approval') THEN
      RAISE EXCEPTION 'invalid % value', v_key USING ERRCODE='BZ141',
        HINT=jsonb_build_object('type','invalidArguments','detail',v_key||' must be allow|approval')::text;
    END IF;
    IF v_key = 'share' AND (v_val#>>'{}') NOT IN ('direct','approval') THEN
      RAISE EXCEPTION 'invalid share value' USING ERRCODE='BZ141',
        HINT='{"type":"invalidArguments","detail":"share must be direct|approval"}';
    END IF;
    IF v_key = 'edit_lock' AND (v_val#>>'{}') NOT IN ('soft','required') THEN
      RAISE EXCEPTION 'invalid edit_lock value' USING ERRCODE='BZ141',
        HINT='{"type":"invalidArguments","detail":"edit_lock must be soft|required"}';
    END IF;
    IF v_key IN ('watermark','audit_reads') AND jsonb_typeof(v_val) <> 'boolean' THEN
      RAISE EXCEPTION 'invalid % value', v_key USING ERRCODE='BZ141',
        HINT=jsonb_build_object('type','invalidArguments','detail',v_key||' must be boolean')::text;
    END IF;
    IF v_key = 'upload_max_bytes'
       AND (jsonb_typeof(v_val) <> 'number' OR (v_val#>>'{}')::numeric <= 0) THEN
      RAISE EXCEPTION 'invalid upload_max_bytes' USING ERRCODE='BZ141',
        HINT='{"type":"invalidArguments","detail":"upload_max_bytes must be a positive number"}';
    END IF;
    IF v_key = 'upload_ext_deny'
       AND (jsonb_typeof(v_val) <> 'array'
            OR EXISTS (SELECT 1 FROM jsonb_array_elements(v_val) e WHERE jsonb_typeof(e) <> 'string')) THEN
      RAISE EXCEPTION 'invalid upload_ext_deny' USING ERRCODE='BZ141',
        HINT='{"type":"invalidArguments","detail":"upload_ext_deny must be an array of strings"}';
    END IF;
  END LOOP;

  SELECT classification INTO v_class FROM drive_spaces WHERE id = p_space_id;
  IF v_class = 'gxp' THEN
    IF COALESCE(v_policy->>'export', 'approval') <> 'approval'
       OR COALESCE(v_policy->>'print', 'approval') <> 'approval'
       OR COALESCE(v_policy->>'share', 'approval') <> 'approval'
       OR COALESCE((v_policy->>'audit_reads')::boolean, TRUE) = FALSE THEN
      RAISE EXCEPTION 'gxp floor cannot be weakened' USING ERRCODE='BZ141',
        HINT='{"type":"invalidArguments","detail":"gxp requires export/print/share=approval and audit_reads=true"}';
    END IF;
  END IF;

  IF p_vault_quota_mb IS NOT NULL AND p_vault_quota_mb <= 0 THEN
    RAISE EXCEPTION 'invalid vault_quota_mb' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"vault_quota_mb must be positive"}';
  END IF;

  SELECT export_policy INTO v_old FROM drive_spaces WHERE id = p_space_id;
  UPDATE drive_spaces
     SET export_policy   = v_policy,
         retention_days  = COALESCE(p_retention_days, retention_days),
         worm_mode       = COALESCE(p_worm_mode, worm_mode),
         vault_quota_mb  = COALESCE(p_vault_quota_mb, vault_quota_mb)
   WHERE id = p_space_id;  -- trigger backstops any gxp retention/worm relaxation (BZ142)
  IF NOT FOUND THEN
    RAISE EXCEPTION 'space not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"space not found"}';
  END IF;

  PERFORM drive_notify_change(p_space_id, 0, 'space');
  PERFORM drive_access_audit(p_user_id, p_space_id, 'policy.change', 'space', p_space_id,
    jsonb_build_object('exportPolicy', v_old), jsonb_build_object('exportPolicy', v_policy), NULL, NULL);
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/drive_space_set_quota.sql
-- mailserver/sql/reducers/drive_space_set_quota.sql
-- Admin knob on ALL space kinds incl. personal (§0.1-2). NULL = unlimited.
CREATE OR REPLACE FUNCTION drive_space_set_quota(
  p_user_id BIGINT, p_space_id BIGINT, p_quota_bytes BIGINT
) RETURNS VOID AS $$
DECLARE v_old BIGINT;
BEGIN
  IF NOT drive_has_admin_perm(p_user_id, 'drive.manage') THEN
    RAISE EXCEPTION 'drive.manage required' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"quota is a drive.manage admin knob"}';
  END IF;
  IF p_quota_bytes IS NOT NULL AND p_quota_bytes <= 0 THEN
    RAISE EXCEPTION 'invalid quota' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"quota_bytes must be positive or null"}';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM public.drive_spaces WHERE id=p_space_id) THEN
    RAISE EXCEPTION 'space not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"space not found"}';
  END IF;
  PERFORM public.drive_tree_lock(p_space_id);
  IF NOT drive_has_admin_perm(p_user_id, 'drive.manage') THEN
    RAISE EXCEPTION 'drive.manage required' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"quota is a drive.manage admin knob"}';
  END IF;
  SELECT quota_bytes INTO v_old FROM drive_spaces WHERE id = p_space_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'space not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"space not found"}';
  END IF;
  UPDATE drive_spaces SET quota_bytes = p_quota_bytes WHERE id = p_space_id;
  PERFORM drive_notify_change(p_space_id, 0, 'space');
  PERFORM drive_access_audit(p_user_id, p_space_id, 'quota.change', 'space', p_space_id,
    jsonb_build_object('quotaBytes', v_old), jsonb_build_object('quotaBytes', p_quota_bytes), NULL, NULL);
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/drive_version_label_remove.sql
-- mailserver/sql/reducers/drive_version_label_remove.sql
CREATE OR REPLACE FUNCTION drive_version_label_remove(
  p_user_id BIGINT, p_version_id BIGINT, p_label TEXT
) RETURNS VOID AS $$
DECLARE v_space BIGINT; v_file BIGINT;
BEGIN
  SELECT space_id, file_node_id INTO v_space, v_file FROM drive_file_versions WHERE id = p_version_id;
  IF v_space IS NULL THEN
    RAISE EXCEPTION 'version not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"version not found"}';
  END IF;
  PERFORM public.drive_tree_lock(v_space);
  IF NOT EXISTS (SELECT 1 FROM public.drive_file_versions v
                  WHERE v.id = p_version_id AND v.space_id = v_space AND v.file_node_id = v_file) THEN
    RAISE EXCEPTION 'version not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"version not found"}';
  END IF;
  PERFORM public.drive_require_node_capability(p_user_id,v_file,'modify_content');

  DELETE FROM drive_version_labels WHERE version_id = p_version_id AND label = btrim(COALESCE(p_label, ''));
  IF NOT FOUND THEN
    RAISE EXCEPTION 'label not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"label not found"}';
  END IF;

  PERFORM drive_notify_change(v_space, v_file, 'update');
  PERFORM drive_access_audit(p_user_id, v_space, 'label.remove', 'version', p_version_id,
    NULL, jsonb_build_object('label', p_label), NULL, NULL);
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/drive_version_label_set.sql
-- mailserver/sql/reducers/drive_version_label_set.sql
-- Idempotent tag-set on a version (LR-11: the space is resolved THROUGH
-- drive_file_versions since drive_version_labels has no space_id of its own).
CREATE OR REPLACE FUNCTION drive_version_label_set(
  p_user_id BIGINT, p_version_id BIGINT, p_label TEXT
) RETURNS VOID AS $$
DECLARE v_space BIGINT; v_file BIGINT; v_label TEXT; v_ins BOOLEAN;
BEGIN
  SELECT space_id, file_node_id INTO v_space, v_file FROM drive_file_versions WHERE id = p_version_id;
  IF v_space IS NULL THEN
    RAISE EXCEPTION 'version not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"version not found"}';
  END IF;
  PERFORM public.drive_tree_lock(v_space);
  IF NOT EXISTS (SELECT 1 FROM public.drive_file_versions v
                  WHERE v.id = p_version_id AND v.space_id = v_space AND v.file_node_id = v_file) THEN
    RAISE EXCEPTION 'version not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"version not found"}';
  END IF;
  PERFORM public.drive_require_node_capability(p_user_id,v_file,'modify_content');

  v_label := btrim(COALESCE(p_label, ''));
  IF v_label = '' OR length(v_label) > 60 THEN
    RAISE EXCEPTION 'invalid label' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"label must be 1-60 chars"}';
  END IF;

  INSERT INTO drive_version_labels (version_id, label, created_by)
  VALUES (p_version_id, v_label, p_user_id)
  ON CONFLICT (version_id, label) DO NOTHING
  RETURNING true INTO v_ins;

  IF v_ins THEN   -- duplicate set is a silent no-op: no second audit row (idempotent)
    PERFORM drive_notify_change(v_space, v_file, 'update');
    PERFORM drive_access_audit(p_user_id, v_space, 'label.set', 'version', p_version_id,
      NULL, jsonb_build_object('label', v_label), NULL, NULL);
  END IF;
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/office_cohort_finish.sql
CREATE OR REPLACE FUNCTION office_cohort_finish(
  p_user_id bigint,p_session_id uuid,p_outcome text
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE v_session public.office_editor_sessions%ROWTYPE; v_space bigint;
BEGIN
  IF p_outcome NOT IN ('closed','failed','expired') THEN
    RAISE EXCEPTION 'invalid Office finish outcome' USING ERRCODE='BZ322',
      HINT='{"type":"invalidArguments","detail":"invalid Office finish outcome"}';
  END IF;
  SELECT s.space_id INTO v_space FROM public.office_editor_sessions s
   WHERE s.id=p_session_id AND (EXISTS (SELECT 1 FROM public.office_editor_launches l
          WHERE l.session_id=s.id AND l.actor_user_id=p_user_id)
          OR public.drive_has_admin_perm(p_user_id,'office.manage'));
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Office session unavailable' USING ERRCODE='BZ321',
      HINT='{"type":"notFound","detail":"Office session unavailable"}';
  END IF;
  PERFORM public.drive_tree_lock(v_space);
  SELECT * INTO v_session FROM public.office_editor_sessions
   WHERE id=p_session_id AND space_id=v_space FOR UPDATE;
  IF NOT FOUND OR (NOT EXISTS (SELECT 1 FROM public.office_editor_launches
      WHERE session_id=p_session_id AND actor_user_id=p_user_id)
      AND NOT public.drive_has_admin_perm(p_user_id,'office.manage')) THEN
    RAISE EXCEPTION 'Office session unavailable' USING ERRCODE='BZ321',
      HINT='{"type":"notFound","detail":"Office session unavailable"}';
  END IF;
  IF v_session.status NOT IN ('closed','failed','expired','revoked') THEN
    UPDATE public.office_editor_sessions SET status=p_outcome,terminal_reason=p_outcome,
      fence_generation=fence_generation+1,updated_at=now() WHERE id=p_session_id;
    DELETE FROM public.office_wopi_locks WHERE session_id=p_session_id;
    PERFORM public.drive_notify_change(v_session.space_id,v_session.file_node_id,'update');
    PERFORM public.drive_access_audit(p_user_id,v_session.space_id,'office.cohort.finish','file',v_session.file_node_id,
      NULL,jsonb_build_object('sessionId',p_session_id,'outcome',p_outcome),NULL,NULL);
  END IF;
  RETURN jsonb_build_object('sessionId',p_session_id,'status',p_outcome);
END;
$$;

-- Source: sql/reducers/office_launch_begin.sql
-- Begin or join an editor cohort. Authorization and provider policy are checked
-- in the same transaction that mints the durable launch record.
CREATE OR REPLACE FUNCTION office_launch_begin(
  p_user_id bigint,
  p_file_node_id bigint,
  p_base_version_id bigint,
  p_provider_id text,
  p_device_id text,
  p_cohort_key text,
  p_token_hash text,
  p_lease_seconds integer DEFAULT 28800
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE
  v_space_id bigint;
  v_classification text;
	v_family text;
	v_editor_url text;
	v_wopi_public_base_url text;
	v_test_transport boolean:=public.office_test_transport_enabled();
  v_session public.office_editor_sessions%ROWTYPE;
  v_launch_id uuid;
BEGIN
  IF p_device_id IS NULL OR length(p_device_id) NOT BETWEEN 1 AND 200
     OR p_cohort_key IS NULL OR length(p_cohort_key) NOT BETWEEN 1 AND 200
     OR p_token_hash !~ '^[0-9a-f]{64}$'
     OR p_lease_seconds NOT BETWEEN 60 AND 28800 THEN
    RAISE EXCEPTION 'invalid Office launch' USING ERRCODE='BZ322',
      HINT='{"type":"invalidArguments","detail":"invalid Office launch arguments"}';
  END IF;
  IF NOT COALESCE((SELECT enabled FROM public.feature_toggles WHERE key='feature.drive'),false)
     OR NOT COALESCE((SELECT enabled FROM public.feature_toggles WHERE key='feature.office_editing'),false) THEN
    RAISE EXCEPTION 'Office editing is unavailable' USING ERRCODE='BZ321',
      HINT='{"type":"notFound","detail":"Office editing is unavailable"}';
  END IF;

  PERFORM public.drive_require_node_capability(p_user_id,p_file_node_id,'modify_content');
  SELECT n.space_id INTO v_space_id FROM public.drive_nodes n
   WHERE n.id=p_file_node_id AND public.drive_runtime_has_node_capability(p_user_id,n.id,'modify_content');
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Office file unavailable' USING ERRCODE='BZ321',
      HINT='{"type":"notFound","detail":"Office file unavailable"}';
  END IF;
  PERFORM public.drive_tree_lock(v_space_id);
  PERFORM public.drive_require_node_mutation_capability(p_user_id,p_file_node_id,'modify_content');
  SELECT n.space_id,s.classification,public.office_file_family(n.name)
	INTO v_space_id,v_classification,v_family
    FROM public.drive_nodes n JOIN public.drive_files f ON f.node_id=n.id
    JOIN public.drive_spaces s ON s.id=n.space_id
   WHERE n.id=p_file_node_id AND n.space_id=v_space_id
     AND n.deleted_at IS NULL AND n.purged_at IS NULL;
  IF NOT FOUND OR NOT EXISTS (
       SELECT 1 FROM public.drive_file_versions v
        WHERE v.id=p_base_version_id AND v.file_node_id=p_file_node_id) THEN
    RAISE EXCEPTION 'Office file unavailable' USING ERRCODE='BZ321',
      HINT='{"type":"notFound","detail":"Office file unavailable"}';
  END IF;
	SELECT p.config->>'editorUrl',p.config->>'wopiPublicBaseUrl'
	  INTO v_editor_url,v_wopi_public_base_url
	  FROM public.office_provider_policies p
	 WHERE p.provider_id=p_provider_id
	   AND public.office_provider_accepts_new_launch(
	         p.provider_id,'web',v_family,v_classification);
	IF NOT FOUND OR NOT (
	  (v_editor_url ~ '^https://' AND v_wopi_public_base_url ~ '^https://')
	  OR (v_test_transport
	      AND v_editor_url ~ '^http://127[.]0[.]0[.]1:[0-9]{2,5}/browser/'
	      AND v_wopi_public_base_url ~ '^http://(host[.]docker[.]internal|127[.]0[.]0[.]1):[0-9]{2,5}$')
	) THEN
    RAISE EXCEPTION 'Office provider unavailable' USING ERRCODE='BZ327',
      HINT='{"type":"conflict","detail":"Office provider unavailable"}';
	END IF;

  -- A partial unique index protects the active cohort, but it would turn two
  -- simultaneous first launches into a user-visible unique violation because
  -- SELECT FOR UPDATE cannot lock a row that does not exist. Serialize only
  -- this file/provider/cohort decision so both callers deterministically join
  -- the same session.
  PERFORM pg_advisory_xact_lock(hashtextextended(
    'office-session:'||p_file_node_id::text||':'||p_provider_id||':'||p_cohort_key,0));
  SELECT * INTO v_session FROM public.office_editor_sessions
   WHERE file_node_id=p_file_node_id AND provider_id=p_provider_id
     AND cohort_key=p_cohort_key AND status IN ('launching','active','saving','draining')
   FOR UPDATE;
  IF NOT FOUND THEN
    INSERT INTO public.office_editor_sessions(
      space_id,file_node_id,base_version_id,provider_id,cohort_key,status,lease_expires_at)
    VALUES(v_space_id,p_file_node_id,p_base_version_id,p_provider_id,p_cohort_key,
           'active',now()+make_interval(secs=>p_lease_seconds))
    RETURNING * INTO v_session;
  ELSIF v_session.lease_expires_at<=now() OR v_session.status IN ('closed','revoked','expired','failed') THEN
    RAISE EXCEPTION 'Office session expired' USING ERRCODE='BZ324',
      HINT='{"type":"stateMismatch","detail":"Office session expired; reopen the file"}';
  END IF;

  INSERT INTO public.office_editor_launches(
    session_id,space_id,file_node_id,actor_user_id,device_id,action,token_hash,
    fence_generation,expires_at)
  VALUES(v_session.id,v_space_id,p_file_node_id,p_user_id,p_device_id,'edit_online',p_token_hash,
         v_session.fence_generation,v_session.lease_expires_at)
  RETURNING id INTO v_launch_id;
  PERFORM public.drive_notify_change(v_space_id,p_file_node_id,'update');
  PERFORM public.drive_access_audit(p_user_id,v_space_id,'office.launch','file',p_file_node_id,
    NULL,jsonb_build_object('launchId',v_launch_id,'sessionId',v_session.id,
      'providerId',p_provider_id,'baseVersionId',p_base_version_id),NULL,NULL);
  RETURN jsonb_build_object('launchId',v_launch_id,'sessionId',v_session.id,
    'fenceGeneration',v_session.fence_generation,'expiresAt',v_session.lease_expires_at,
	'editorUrl',v_editor_url,'wopiPublicBaseUrl',v_wopi_public_base_url,
	'testTransport',v_test_transport AND v_editor_url ~ '^http://');
END;
$$;

-- Source: sql/reducers/office_launch_revoke.sql
CREATE OR REPLACE FUNCTION office_launch_revoke(
  p_user_id bigint,p_file_node_id bigint,p_launch_id uuid
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE v_launch public.office_editor_launches%ROWTYPE; v_space bigint;
BEGIN
  SELECT space_id INTO v_space FROM public.office_editor_launches
   WHERE id=p_launch_id AND file_node_id=p_file_node_id
     AND (actor_user_id=p_user_id OR public.drive_has_admin_perm(p_user_id,'office.manage'));
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Office launch unavailable' USING ERRCODE='BZ321',
      HINT='{"type":"notFound","detail":"Office launch unavailable"}';
  END IF;
  PERFORM public.drive_tree_lock(v_space);
  SELECT * INTO v_launch FROM public.office_editor_launches
   WHERE id=p_launch_id AND file_node_id=p_file_node_id AND space_id=v_space FOR UPDATE;
  IF NOT FOUND OR (v_launch.actor_user_id<>p_user_id
      AND NOT public.drive_has_admin_perm(p_user_id,'office.manage')) THEN
    RAISE EXCEPTION 'Office launch unavailable' USING ERRCODE='BZ321',
      HINT='{"type":"notFound","detail":"Office launch unavailable"}';
  END IF;
  IF v_launch.revoked_at IS NULL THEN
    UPDATE public.office_editor_launches
       SET revoked_at=now(),revocation_generation=revocation_generation+1
     WHERE id=p_launch_id;
    UPDATE public.office_editor_sessions
       SET fence_generation=fence_generation+1,status='revoked',terminal_reason='launch revoked',updated_at=now()
     WHERE id=v_launch.session_id;
    DELETE FROM public.office_wopi_locks WHERE session_id=v_launch.session_id;
    PERFORM public.drive_notify_change(v_launch.space_id,p_file_node_id,'update');
    PERFORM public.drive_access_audit(p_user_id,v_launch.space_id,'office.revoke','file',p_file_node_id,
      NULL,jsonb_build_object('launchId',p_launch_id,'sessionId',v_launch.session_id),NULL,NULL);
  END IF;
  RETURN jsonb_build_object('revoked',true,'launchId',p_launch_id);
END;
$$;

-- Source: sql/reducers/office_save_accept.sql
-- Accept a provider save exactly once. The existing Drive write reducer remains
-- the sole creator of versions and conflict branches.
CREATE OR REPLACE FUNCTION public.office_save_accept(
  p_launch_id uuid,p_token_hash text,p_operation_key text,p_expected_base_id bigint,
  p_content_sha256 text,p_size bigint,p_content_type text,p_manifest jsonb,
  p_lock_hash text DEFAULT NULL
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE
  v_launch public.office_editor_launches%ROWTYPE;
  v_session public.office_editor_sessions%ROWTYPE;
  v_receipt public.office_save_receipts%ROWTYPE;
  v_lock public.office_wopi_locks%ROWTYPE;
  v_prev_status text;
  v_next_status text;
  v_result jsonb;
  v_class text;
  v_space bigint;
BEGIN
  IF p_operation_key IS NULL OR length(p_operation_key) NOT BETWEEN 1 AND 200
     OR p_token_hash !~ '^[0-9a-f]{64}$' OR p_content_sha256 !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'invalid Office save' USING ERRCODE='BZ322',
      HINT='{"type":"invalidArguments","detail":"invalid Office save arguments"}';
  END IF;
  -- drive_file_put_version re-enters this tree. Acquire it before launch,
  -- session and WOPI rows, in the same order as revoke and cohort finish.
  SELECT space_id INTO v_space FROM public.office_editor_launches
   WHERE id=p_launch_id AND token_hash=p_token_hash AND revoked_at IS NULL AND expires_at>now();
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Office launch unavailable' USING ERRCODE='BZ321',
      HINT='{"type":"notFound","detail":"Office launch unavailable"}';
  END IF;
  PERFORM public.drive_tree_lock(v_space);
  SELECT * INTO v_launch FROM public.office_editor_launches
   WHERE id=p_launch_id AND space_id=v_space AND token_hash=p_token_hash AND revoked_at IS NULL AND expires_at>now()
   FOR UPDATE;
  IF NOT FOUND OR v_launch.expires_at<=clock_timestamp() THEN
    RAISE EXCEPTION 'Office launch unavailable' USING ERRCODE='BZ321',
      HINT='{"type":"notFound","detail":"Office launch unavailable"}';
  END IF;
  SELECT * INTO v_session FROM public.office_editor_sessions WHERE id=v_launch.session_id FOR UPDATE;
  -- Check live actor, node, and provider write authority before inspecting
  -- session/lease/fence state so revoked members get BZ323 with no cohort oracle.
  IF NOT EXISTS (
       SELECT 1
         FROM public.office_provider_policies p
         JOIN public.drive_nodes n ON n.id=v_session.file_node_id
        WHERE p.provider_id=v_session.provider_id
          AND n.deleted_at IS NULL AND n.purged_at IS NULL
          AND p.removed_at IS NULL
          AND p.route_state IN ('active_for_scope','draining')
          AND p.entitlement_state IN ('evaluation','valid','expiring')
          AND public.drive_runtime_has_node_capability(
                v_launch.actor_user_id,v_session.file_node_id,'modify_content')
     ) THEN
    RAISE EXCEPTION 'Office save forbidden' USING ERRCODE='BZ323',
      HINT='{"type":"forbidden","detail":"Office write authority is no longer current"}';
  END IF;
  IF v_session.status NOT IN ('active','saving','draining') OR v_session.lease_expires_at<=clock_timestamp()
     OR v_launch.fence_generation<>v_session.fence_generation THEN
    RAISE EXCEPTION 'Office session fenced' USING ERRCODE='BZ324',
      HINT='{"type":"stateMismatch","detail":"Office session is no longer current"}';
  END IF;
  IF NOT public.office_wopi_callback_allowed(p_launch_id,p_token_hash,'modify_content') THEN
    RAISE EXCEPTION 'Office save forbidden' USING ERRCODE='BZ323',
      HINT='{"type":"forbidden","detail":"Office write authority is no longer current"}';
  END IF;
  SELECT * INTO v_receipt FROM public.office_save_receipts
   WHERE provider_id=v_session.provider_id AND session_id=v_session.id AND operation_key=p_operation_key;
  IF FOUND THEN
    -- The first accepted save advances the session base. A transport retry is
    -- consequently projected against that newer base even though it carries
    -- the same provider operation key and bytes. The durable operation key is
    -- scoped to this provider session, so content identity is the replay fence;
    -- requiring the now-advanced projection base would make successful saves
    -- non-idempotent at the WOPI edge.
    IF v_receipt.content_sha256<>p_content_sha256 THEN
      RAISE EXCEPTION 'Office save replay mismatch' USING ERRCODE='BZ326',
        HINT='{"type":"stateMismatch","detail":"operation key was already used for different content"}';
    END IF;
    RETURN jsonb_build_object('versionId',v_receipt.result_version_id,
      'branchId',v_receipt.result_branch_id,'conflict',v_receipt.response_class='branched','replayed',true);
  END IF;
  SELECT * INTO v_lock FROM public.office_wopi_locks WHERE session_id=v_session.id FOR UPDATE;
  IF FOUND THEN
    IF v_lock.expires_at<=clock_timestamp()
       OR p_lock_hash IS NULL
       OR v_lock.opaque_lock_hash<>p_lock_hash
       OR v_lock.fence_generation<>v_session.fence_generation THEN
      RAISE EXCEPTION 'WOPI lock mismatch' USING ERRCODE='BZ325',
        HINT='{"type":"conflict","detail":"WOPI lock mismatch"}';
    END IF;
  ELSIF p_lock_hash IS NOT NULL THEN
    RAISE EXCEPTION 'WOPI lock mismatch' USING ERRCODE='BZ325',
      HINT='{"type":"conflict","detail":"WOPI lock mismatch"}';
  END IF;
  IF EXISTS (
    SELECT 1 FROM public.office_wopi_locks
     WHERE file_node_id=v_session.file_node_id
       AND session_id<>v_session.id
       AND expires_at>clock_timestamp()
  ) THEN
    RAISE EXCEPTION 'WOPI lock mismatch' USING ERRCODE='BZ325',
      HINT='{"type":"conflict","detail":"WOPI lock held by another active session"}';
  END IF;
  IF v_launch.expires_at<=clock_timestamp() THEN
    RAISE EXCEPTION 'Office launch unavailable' USING ERRCODE='BZ321',
      HINT='{"type":"notFound","detail":"Office launch unavailable"}';
  END IF;
  IF v_session.lease_expires_at<=clock_timestamp() THEN
    RAISE EXCEPTION 'Office session fenced' USING ERRCODE='BZ324',
      HINT='{"type":"stateMismatch","detail":"Office session is no longer current"}';
  END IF;

  v_prev_status := v_session.status;
  UPDATE public.office_editor_sessions SET status='saving',updated_at=now() WHERE id=v_session.id;
  v_result := public.drive_file_put_version(v_launch.actor_user_id,v_session.file_node_id,
    p_content_sha256,p_size,p_content_type,p_expected_base_id,p_manifest,
    'Office save via '||v_session.provider_id,'office:'||v_session.provider_id,v_session.branch_id);
  v_class := CASE WHEN COALESCE((v_result->>'conflict')::boolean,false) THEN 'branched' ELSE 'accepted' END;
  v_next_status := CASE WHEN v_prev_status='draining' THEN 'draining' ELSE 'active' END;
  INSERT INTO public.office_save_receipts(session_id,space_id,file_node_id,provider_id,
    operation_key,expected_base_id,content_sha256,result_version_id,result_branch_id,response_class)
  VALUES(v_session.id,v_session.space_id,v_session.file_node_id,v_session.provider_id,
    p_operation_key,p_expected_base_id,p_content_sha256,(v_result->>'versionId')::bigint,
    NULLIF(v_result->>'branchId','')::bigint,v_class);
  IF v_class='branched' THEN
    -- Keep the shared cohort session on main when a stale save branches; the
    -- conflict version/branch are persisted in office_save_receipts and returned.
    UPDATE public.office_editor_sessions SET status=v_next_status,updated_at=now()
     WHERE id=v_session.id;
  ELSE
    UPDATE public.office_editor_sessions SET base_version_id=(v_result->>'versionId')::bigint,
      branch_id=NULLIF(v_result->>'branchId','')::bigint,status=v_next_status,updated_at=now()
     WHERE id=v_session.id;
  END IF;
  PERFORM public.drive_access_audit(v_launch.actor_user_id,v_session.space_id,'office.save','file',v_session.file_node_id,
    NULL,jsonb_build_object('sessionId',v_session.id,'providerId',v_session.provider_id,
      'versionId',v_result->>'versionId','branchId',v_result->'branchId','responseClass',v_class),NULL,NULL);
  RETURN v_result || jsonb_build_object('replayed',false,'responseClass',v_class);
END;
$$;

-- Source: sql/reducers/chat_channel_update.sql
-- chat_channel_update.sql — owner/admin channel settings mutation (extracted
-- verbatim from the legacy chat_channel.sql bundle per WP3 one-reducer-per-file;
-- body unchanged except the before-state capture and the WP3 audit_write call).
--
-- BZ161 owner/admin; BZ162 (bad name / post_permission / broadcast_permission
-- vocabulary); BZ209 (federated-room archive fences). Pillar A3 QoL Task 8:
-- p_post_permission/p_broadcast_permission flip the announcement-channel gate
-- (BZ164, V119) and the @channel/@all broadcast gate (BZ166, V122) without a
-- raw UPDATE.

DROP FUNCTION IF EXISTS chat_channel_update(bigint, bigint, text, text, boolean);
CREATE OR REPLACE FUNCTION chat_channel_update(
    p_user_id bigint, p_channel_id bigint,
    p_name text DEFAULT NULL, p_topic text DEFAULT NULL, p_archived boolean DEFAULT NULL,
    p_post_permission text DEFAULT NULL, p_broadcast_permission text DEFAULT NULL
) RETURNS void AS $$
DECLARE
    v_role        text;
    v_room_id     text;
    v_room_peer   text;
    v_room_removed timestamptz;
    v_before      jsonb;
BEGIN
    SELECT role INTO v_role FROM chat_channel_members
     WHERE channel_id = p_channel_id AND user_id = p_user_id;
    IF v_role IS NULL OR v_role NOT IN ('owner', 'admin') THEN
        RAISE EXCEPTION 'owner/admin required'
            USING ERRCODE='BZ161', HINT='{"type":"forbidden"}';
    END IF;
    -- Pillar C2 Task 2 (Q13): archiving a room-bound channel is refused,
    -- both shapes — hub (federated_peer_domain NULL) while ANY non-left
    -- roster member remains ("remove all member orgs first, then archive"
    -- is the documented close flow); spoke mirror (federated_peer_domain
    -- set) always while live, EXCEPT once federated_room_removed_at is set
    -- (a kicked/closed mirror is a purely local artifact — archiving it is
    -- a local act). The hub roster-empty probe MUST be DEFINER
    -- (federation_room_has_active_members) — federation_room_members is
    -- FORCE-RLS deny-all, so an invoker-rights read here would silently see
    -- zero rows and allow EVERY hub archive.
    IF p_archived IS TRUE THEN
        SELECT federated_room_id, federated_peer_domain, federated_room_removed_at
          INTO v_room_id, v_room_peer, v_room_removed
          FROM chat_channels WHERE id = p_channel_id;
        IF v_room_id IS NOT NULL THEN
            IF v_room_peer IS NULL THEN
                IF federation_room_has_active_members(v_room_id) THEN
                    RAISE EXCEPTION 'remove all member orgs before archiving a federated hub room'
                        USING ERRCODE='BZ209',
                              HINT='{"type":"conflict","detail":"hub room has active member orgs"}';
                END IF;
            ELSIF v_room_removed IS NULL THEN
                RAISE EXCEPTION 'a live federated room mirror cannot be archived'
                    USING ERRCODE='BZ209',
                          HINT='{"type":"conflict","detail":"the hub org controls this room''s lifecycle"}';
            END IF;
        END IF;
    END IF;
    -- BZ162 (not a raw 23514): whitespace-only rejected same as create, so
    -- the A2 rename-sync line below never sees an empty name reach
    -- drive_spaces_name_check.
    IF p_name IS NOT NULL AND NULLIF(btrim(p_name), '') IS NULL THEN
        RAISE EXCEPTION 'channel name required'
            USING ERRCODE='BZ162', HINT='{"type":"invalidArguments","detail":"name required"}';
    END IF;
    IF p_post_permission IS NOT NULL AND p_post_permission NOT IN ('all', 'admins') THEN
        RAISE EXCEPTION 'invalid post_permission %', p_post_permission
            USING ERRCODE='BZ162', HINT='{"type":"invalidArguments","detail":"post_permission must be all|admins"}';
    END IF;
    IF p_broadcast_permission IS NOT NULL AND p_broadcast_permission NOT IN ('admins', 'all') THEN
        RAISE EXCEPTION 'invalid broadcast_permission %', p_broadcast_permission
            USING ERRCODE='BZ162', HINT='{"type":"invalidArguments","detail":"broadcast_permission must be admins|all"}';
    END IF;

    -- WP3 audit coverage: capture the pre-image for the access-policy audit
    -- below (name/topic/archive + the two permission gates).
    SELECT jsonb_build_object('name', name, 'topic', topic,
                              'is_archived', is_archived,
                              'post_permission', post_permission,
                              'broadcast_permission', broadcast_permission)
      INTO v_before
      FROM chat_channels WHERE id = p_channel_id FOR NO KEY UPDATE;

    -- no hard delete in A1 (grill Q6b); archive = read-only + hidden from
    -- browse/conversation list, purge is A4's.
    UPDATE chat_channels SET
        name = COALESCE(p_name, name),
        topic = COALESCE(p_topic, topic),
        is_archived = COALESCE(p_archived, is_archived),
        post_permission = COALESCE(p_post_permission, post_permission),
        broadcast_permission = COALESCE(p_broadcast_permission, broadcast_permission)
      WHERE id = p_channel_id;

    -- A2 rename sync: a bound Drive space's name mirrors the channel name
    -- (chat_space_ensure sets it at provision time); archive does NOT touch
    -- the space (lifecycle: archive != unbind, DES-009). No-op if unbound.
    IF p_name IS NOT NULL THEN
        PERFORM public.drive_tree_lock(s.id) FROM public.drive_spaces s
         WHERE s.chat_channel_id = p_channel_id ORDER BY s.id;
        UPDATE drive_spaces SET name = left(btrim(p_name), 200)
          WHERE chat_channel_id = p_channel_id;
    END IF;

    -- WP3 audit coverage: channel settings/role-gate changes are chat
    -- authority (core tier).
    PERFORM audit_write(
        p_user_id, 'chat_channel_update', 'chat_channel', p_channel_id,
        v_before,
        jsonb_build_object('name', COALESCE(p_name, v_before->>'name'),
                           'topic', COALESCE(p_topic, v_before->>'topic'),
                           'is_archived', COALESCE(p_archived, (v_before->>'is_archived')::boolean),
                           'post_permission', COALESCE(p_post_permission, v_before->>'post_permission'),
                           'broadcast_permission', COALESCE(p_broadcast_permission, v_before->>'broadcast_permission')),
        NULL, NULL, 'core');

    PERFORM notify_chat_state(p_channel_id, 'channel_updated', NULL, NULL);
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/chat_space_ensure.sql
-- mailserver/sql/reducers/chat_space_ensure.sql
-- Chat A2 Task 2 — lazy org-governed Drive space per chat channel.
--
-- SECURITY DEFINER + worker-owned (apply_worker_ownership): the INSERT into
-- drive_spaces must NOT trip drive_spaces_insert's `owner_user_id = current
-- GUC` WITH CHECK at the native-RLS flip — chat_space_ensure runs the INSERT
-- as setjoin_worker regardless of who called it (plan Decision Audit #6).
-- Membership-gated (BZ163) BEFORE any drive work, same shape as
-- chat_message_send/chat_read/chat_roster.
--
-- NOT via drive_space_create: that reducer's G6 space-creation gate,
-- owner-is-caller assumption, and self-seed drive_space_members INSERT are
-- all wrong here — a chat-bound space's membership is DERIVED (drive_member_
-- role v2, V120); this reducer writes ZERO drive_space_members rows
-- (DES-009 D2).
--
-- Race-safe: two concurrent first-attachments on the same channel race on
-- the V120 partial UNIQUE index (drive_spaces_chat_channel_uq), not on a
-- lookup-then-insert TOCTOU — the loser's INSERT is a no-op (bare ON
-- CONFLICT DO NOTHING) and it re-selects the winner's row.
CREATE OR REPLACE FUNCTION chat_space_ensure(
  p_user_id bigint, p_channel_id bigint
) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  v_space_id  bigint;
  v_kind      text;
  v_name      text;
  v_created_by bigint;
  v_class     text;
  v_ret       integer;
  v_worm      text;
BEGIN
  PERFORM chat_require_role(p_channel_id, p_user_id);

  -- already provisioned (the common case after the first attachment).
  SELECT id INTO v_space_id FROM drive_spaces WHERE chat_channel_id = p_channel_id;
  IF FOUND THEN
    RETURN v_space_id;
  END IF;

  -- Chat A4a Task 8: a gxp channel's Drive space is gxp FROM BIRTH (spec-delta
  -- 2/6) — no re-classification pass ever runs on it later. An EXISTING
  -- regular space bound to a channel upgraded to gxp AFTER its space already
  -- exists keeps classification='regular' (spec-delta 6); it stays protected
  -- via BZ175 (chat-referenced nodes cannot be trashed/moved/renamed/
  -- re-versioned) plus the retain_until high-water mark
  -- chat_channel_set_classification stamps on its chunks.
  SELECT kind, name, created_by, classification, retention_days, worm_mode
    INTO v_kind, v_name, v_created_by, v_class, v_ret, v_worm
    FROM chat_channels WHERE id = p_channel_id;

  -- dm/group_dm channels carry no name (V119) — derive one from the
  -- participants' display names for admin/eDiscovery legibility (DES-009
  -- D5); users never browse this space, so a comma-joined list is enough.
  IF v_kind IN ('dm', 'group_dm') THEN
    SELECT string_agg(u.display_name, ', ' ORDER BY u.display_name)
      INTO v_name
      FROM chat_channel_members m JOIN users u ON u.id = m.user_id
     WHERE m.channel_id = p_channel_id;
  END IF;
  v_name := left(btrim(COALESCE(v_name, 'DM ' || p_channel_id)), 200);
  IF v_name = '' THEN
    v_name := 'DM ' || p_channel_id;  -- the space-name CHECK is 1-200, never empty
  END IF;

  INSERT INTO drive_spaces (name, classification, owner_user_id, chat_channel_id,
                            retention_days, worm_mode, quota_bytes, export_policy)
  VALUES (v_name, v_class, v_created_by, p_channel_id,
          CASE WHEN v_class = 'gxp' THEN v_ret ELSE NULL END,
          CASE WHEN v_class = 'gxp' THEN v_worm ELSE NULL END,
          NULL,  -- unlimited server quota; per-channel admin knob is A3/A4
          -- ponytail: 100 MiB default per-upload cap so a chat-bound space is
          -- capped, not unlimited-and-invisible; an admin per-channel override
          -- UI is out of scope for A2 (plan's own scope fence).
          jsonb_build_object('upload_max_bytes', 104857600))
  ON CONFLICT (chat_channel_id) WHERE chat_channel_id IS NOT NULL DO NOTHING
  RETURNING id INTO v_space_id;

  IF v_space_id IS NULL THEN
    -- lost the race: another concurrent ensure() won it first.
    SELECT id INTO v_space_id FROM drive_spaces WHERE chat_channel_id = p_channel_id;
    RETURN v_space_id;
  END IF;

  PERFORM drive_notify_change(v_space_id, 0, 'space');  -- node_id 0 sentinel (R3), drive_space_create parity
  PERFORM drive_access_audit(p_user_id, v_space_id, 'space.create', 'space', v_space_id, NULL,
    jsonb_build_object('name', v_name, 'classification', v_class, 'chatChannelId', p_channel_id),
    NULL, NULL);
  RETURN v_space_id;
END;
$$;

-- Source: sql/reducers/drive_access_governance.sql
-- drive_access_governance.sql -- A5 consumer of the existing approval engine.

CREATE OR REPLACE FUNCTION drive_access_propagation_rank(p_value text)
RETURNS integer LANGUAGE sql IMMUTABLE PARALLEL SAFE
SET search_path=pg_catalog,public AS $$
  SELECT CASE p_value WHEN 'self' THEN 1 WHEN 'children' THEN 2
                      WHEN 'subtree' THEN 3 END
$$;

CREATE OR REPLACE FUNCTION drive_access_request_policy_set(
  p_actor_user_id bigint,p_id bigint,p_approval_policy_id bigint,
  p_space_id bigint,p_anchor_node_id bigint,p_subject_kind text,
  p_capabilities text[],p_max_propagation text,p_max_duration_minutes integer,
  p_max_uses integer,p_emergency_allowed boolean,p_enabled boolean
) RETURNS bigint LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE v_id bigint;
BEGIN
  IF NOT public.drive_has_admin_perm(p_actor_user_id,'drive.manage') THEN
    RAISE EXCEPTION 'Drive access policy management forbidden'
      USING ERRCODE='BZ253',HINT='{"type":"drive_acl_forbidden"}';
  END IF;
  IF p_subject_kind NOT IN ('user','group','any')
     OR NOT public.drive_acl_capabilities_valid(p_capabilities)
     OR public.drive_access_propagation_rank(p_max_propagation) IS NULL
     OR p_max_duration_minutes NOT BETWEEN 1 AND 525600
     OR (p_max_uses IS NOT NULL AND p_max_uses NOT BETWEEN 1 AND 1000000)
     OR NOT EXISTS(SELECT 1 FROM public.drive_spaces WHERE id=p_space_id)
     OR (p_anchor_node_id IS NOT NULL AND NOT EXISTS(
       SELECT 1 FROM public.drive_nodes WHERE id=p_anchor_node_id AND space_id=p_space_id
     )) THEN
    RAISE EXCEPTION 'invalid Drive access request policy'
      USING ERRCODE='BZ252',HINT='{"type":"drive_acl_invalid"}';
  END IF;
  IF p_id IS NULL THEN
    INSERT INTO public.drive_access_request_policies(
      approval_policy_id,space_id,anchor_node_id,subject_kind,capabilities,
      max_propagation,max_duration_minutes,max_uses,emergency_allowed,
      enabled,created_by
    ) VALUES(p_approval_policy_id,p_space_id,p_anchor_node_id,p_subject_kind,
      p_capabilities,p_max_propagation,p_max_duration_minutes,p_max_uses,
      p_emergency_allowed,p_enabled,p_actor_user_id) RETURNING id INTO v_id;
  ELSE
    UPDATE public.drive_access_request_policies SET
      approval_policy_id=p_approval_policy_id,space_id=p_space_id,
      anchor_node_id=p_anchor_node_id,subject_kind=p_subject_kind,
      capabilities=p_capabilities,max_propagation=p_max_propagation,
      max_duration_minutes=p_max_duration_minutes,max_uses=p_max_uses,
      emergency_allowed=p_emergency_allowed,enabled=p_enabled,
      updated_at=clock_timestamp()
     WHERE id=p_id RETURNING id INTO v_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Drive access request policy not found'
        USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"policyId"}';
    END IF;
  END IF;
  PERFORM public.drive_access_audit(p_actor_user_id,p_space_id,'policy.change',
    'drive_access_policy',v_id,NULL,jsonb_build_object(
      'anchorNodeId',CASE WHEN p_anchor_node_id IS NULL THEN NULL ELSE p_anchor_node_id::text END,
      'subjectKind',p_subject_kind,'maxPropagation',p_max_propagation,
      'maxDurationMinutes',p_max_duration_minutes,'emergencyAllowed',p_emergency_allowed,
      'enabled',p_enabled),NULL,NULL);
  RETURN v_id;
END;
$$;

CREATE OR REPLACE FUNCTION drive_access_request_preview(
  p_actor_user_id bigint,p_node_id bigint,p_subject_kind text,p_subject_id bigint,
  p_capabilities text[],p_propagation text,p_duration_minutes integer,
  p_max_uses integer,p_emergency boolean,p_mfa_session_id text,p_reason text
) RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE v_space drive_spaces%ROWTYPE; v_policy record; v_context jsonb;
  v_subject_user bigint; v_subject_group bigint; v_epoch bigint;
BEGIN
  IF NOT COALESCE((SELECT enabled FROM public.feature_toggles
                    WHERE key='feature.drive_access_governance'),false)
     OR NOT public.drive_acl_capabilities_valid(p_capabilities)
     OR public.drive_access_propagation_rank(p_propagation) IS NULL
     OR p_duration_minutes NOT BETWEEN 1 AND 525600
     OR (p_max_uses IS NOT NULL AND p_max_uses NOT BETWEEN 1 AND 1000000)
     OR p_reason IS NULL OR p_reason<>btrim(p_reason)
     OR octet_length(p_reason) NOT BETWEEN 8 AND 1000 THEN
    RETURN jsonb_build_object('requestable',false);
  END IF;
  SELECT s.* INTO v_space FROM public.drive_nodes n
    JOIN public.drive_spaces s ON s.id=n.space_id
   WHERE n.id=p_node_id AND n.purged_at IS NULL AND s.acl_mode='acl'
     AND s.chat_channel_id IS NULL AND s.meeting_id IS NULL;
  IF NOT FOUND OR NOT (
      public.drive_runtime_has_node_capability(p_actor_user_id,p_node_id,'traverse')
      OR public.drive_runtime_has_node_capability(p_actor_user_id,p_node_id,'read_metadata')
    ) THEN
    RETURN jsonb_build_object('requestable',false);
  END IF;
  IF p_subject_kind='user' AND p_subject_id=p_actor_user_id
     AND EXISTS(SELECT 1 FROM public.users WHERE id=p_subject_id AND enabled) THEN
    v_subject_user:=p_subject_id;
  ELSIF p_subject_kind='group'
     AND public.directory_group_effective_member(p_actor_user_id,p_subject_id) THEN
    v_subject_group:=p_subject_id;
  ELSE
    RETURN jsonb_build_object('requestable',false);
  END IF;
  IF NOT EXISTS(SELECT 1 FROM unnest(p_capabilities) c
    WHERE NOT public.drive_runtime_has_node_capability(p_actor_user_id,p_node_id,c)) THEN
    RETURN jsonb_build_object('requestable',false,'alreadyAllowed',true);
  END IF;
  IF p_emergency THEN
    IF NOT COALESCE((SELECT enabled FROM public.feature_toggles
                      WHERE key='feature.drive_emergency_access'),false)
       OR p_subject_kind<>'user' OR p_duration_minutes>60
       OR NOT (p_capabilities <@ ARRAY[
         'traverse','list_children','read_metadata','preview','download'
       ]::text[])
       OR NOT EXISTS(
         SELECT 1 FROM public.sessions s
          WHERE s.id=p_mfa_session_id AND s.user_id=p_actor_user_id
            AND s.auth_method IN ('webauthn','totp','push','certificate')
            AND s.created_at>=now()-interval '5 minutes' AND s.expires_at>now()
       ) THEN
      RETURN jsonb_build_object('requestable',false,'freshMfaRequired',true);
    END IF;
  END IF;
  v_context:=jsonb_build_object('classification',v_space.classification,
    'space_id',v_space.id,'subject_kind',p_subject_kind,
    'emergency',p_emergency,'capabilities',to_jsonb(p_capabilities));
  SELECT rp.*,ap.approver_spec,ap.conditions INTO v_policy
    FROM public.drive_access_request_policies rp
    JOIN public.approval_policies ap ON ap.id=rp.approval_policy_id
    LEFT JOIN public.drive_node_closure c
      ON c.space_id=rp.space_id AND c.ancestor_id=rp.anchor_node_id
     AND c.descendant_id=p_node_id
   WHERE rp.space_id=v_space.id AND rp.enabled AND ap.enabled
     AND ap.consumer_type='drive.access' AND ap.requires_approval
     AND (rp.anchor_node_id IS NULL OR c.descendant_id IS NOT NULL)
     AND rp.subject_kind IN ('any',p_subject_kind)
     AND p_capabilities<@rp.capabilities
     AND public.drive_access_propagation_rank(p_propagation)
         <=public.drive_access_propagation_rank(rp.max_propagation)
     AND p_duration_minutes<=rp.max_duration_minutes
     AND (rp.max_uses IS NULL OR (p_max_uses IS NOT NULL AND p_max_uses<=rp.max_uses))
     AND (NOT p_emergency OR rp.emergency_allowed)
     AND NOT EXISTS(SELECT 1 FROM jsonb_each(ap.conditions) cond
       WHERE v_context->cond.key IS DISTINCT FROM cond.value)
   ORDER BY c.depth ASC NULLS LAST,rp.id ASC LIMIT 1;
  IF NOT FOUND THEN RETURN jsonb_build_object('requestable',false); END IF;
  SELECT epoch INTO v_epoch FROM public.drive_acl_generations
   WHERE space_id=v_space.id;
  RETURN jsonb_build_object('requestable',true,'policyId',v_policy.id::text,
    'approvalPolicyId',v_policy.approval_policy_id::text,
    'spaceId',v_space.id::text,'nodeId',p_node_id::text,
    'subjectKind',p_subject_kind,
    'subjectUserId',CASE WHEN v_subject_user IS NULL THEN NULL ELSE v_subject_user::text END,
    'subjectGroupId',CASE WHEN v_subject_group IS NULL THEN NULL ELSE v_subject_group::text END,
    'capabilities',to_jsonb(p_capabilities),'propagation',p_propagation,
    'expiresAt',now()+make_interval(mins=>p_duration_minutes),
    'maxUses',p_max_uses,'emergency',p_emergency,'epoch',v_epoch::text,
    'approverSpec',v_policy.approver_spec);
END;
$$;

CREATE OR REPLACE FUNCTION drive_access_request(
  p_actor_user_id bigint,p_node_id bigint,p_subject_kind text,p_subject_id bigint,
  p_capabilities text[],p_propagation text,p_duration_minutes integer,
  p_max_uses integer,p_emergency boolean,p_mfa_session_id text,p_reason text,
  p_idempotency_key text
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE v_preview jsonb; v_resolved record; v_request_id bigint; v_digest text;
  v_existing record; v_ttl integer;
BEGIN
  IF p_idempotency_key IS NULL OR p_idempotency_key<>btrim(p_idempotency_key)
     OR octet_length(p_idempotency_key) NOT BETWEEN 8 AND 200 THEN
    RAISE EXCEPTION 'invalid Drive access request idempotency key'
      USING ERRCODE='BZ252',HINT='{"type":"drive_acl_invalid","field":"idempotencyKey"}';
  END IF;
  v_preview:=public.drive_access_request_preview(
    p_actor_user_id,p_node_id,p_subject_kind,p_subject_id,p_capabilities,
    p_propagation,p_duration_minutes,p_max_uses,p_emergency,p_mfa_session_id,p_reason);
  IF NOT COALESCE((v_preview->>'requestable')::boolean,false) THEN
    RAISE EXCEPTION 'Drive access is not requestable'
      USING ERRCODE='BZ253',HINT='{"type":"drive_acl_forbidden","requestable":false}';
  END IF;
  v_digest:=encode(digest(jsonb_build_object(
    'nodeId',p_node_id::text,'subjectKind',p_subject_kind,'subjectId',p_subject_id::text,
    'capabilities',p_capabilities,'propagation',p_propagation,
    'durationMinutes',p_duration_minutes,'maxUses',p_max_uses,
    'emergency',p_emergency,'reason',p_reason)::text,'sha256'),'hex');
  -- Reserve the tree before approval audit and the details row's node FK.
  PERFORM public.drive_tree_lock((v_preview->>'spaceId')::bigint);
  -- A decision can already hold the request and be waiting for this tree.
  BEGIN
    SELECT d.request_id,d.request_digest,r.status INTO v_existing
      FROM public.approval_requests r
      JOIN public.drive_access_request_details d ON r.id=d.request_id
     WHERE d.requester_user_id=p_actor_user_id
       AND d.idempotency_key=p_idempotency_key FOR UPDATE OF r,d NOWAIT;
  EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'Drive access request busy during replay' USING ERRCODE='40001';
  END;
  IF FOUND THEN
    IF v_existing.request_digest<>v_digest THEN
      RAISE EXCEPTION 'Drive access request idempotency conflict'
        USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"idempotencyKey"}';
    END IF;
    RETURN jsonb_build_object('requestId',v_existing.request_id::text,
      'status',v_existing.status,'replayed',true);
  END IF;
  SELECT * INTO v_resolved FROM public.approval_resolve_approver(
    p_actor_user_id,v_preview->'approverSpec');
  IF v_resolved.skip OR v_resolved.kind IS NULL OR v_resolved.ref IS NULL
     OR (v_resolved.kind='user' AND v_resolved.ref=p_actor_user_id) THEN
    RAISE EXCEPTION 'Drive access approver resolution failed closed'
      USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"approver"}';
  END IF;
  v_ttl:=CASE WHEN p_emergency THEN 15 ELSE LEAST(COALESCE(
    (SELECT (value)::int FROM public.system_config
      WHERE key='approval.request_ttl_minutes'),2880),2880) END;
  v_request_id:=public.approval_request_create('drive.access',p_actor_user_id,
    format('Drive access request %s',p_node_id),
    jsonb_build_object('detail','stored in drive_access_request_details'),
    (v_preview->>'approvalPolicyId')::bigint,v_resolved.kind,v_resolved.ref,v_ttl);
  INSERT INTO public.drive_access_request_details(
    request_id,requester_user_id,policy_id,space_id,node_id,subject_kind,
    subject_user_id,subject_group_id,requested_capabilities,
    requested_propagation,requested_expires_at,requested_max_uses,emergency,
    mfa_session_id,reason,expected_epoch,idempotency_key,request_digest
  ) VALUES(v_request_id,p_actor_user_id,(v_preview->>'policyId')::bigint,
    (v_preview->>'spaceId')::bigint,p_node_id,p_subject_kind,
    NULLIF(v_preview->>'subjectUserId','')::bigint,
    NULLIF(v_preview->>'subjectGroupId','')::bigint,p_capabilities,p_propagation,
    (v_preview->>'expiresAt')::timestamptz,p_max_uses,p_emergency,
    CASE WHEN p_emergency THEN p_mfa_session_id ELSE NULL END,p_reason,
    (v_preview->>'epoch')::bigint,p_idempotency_key,v_digest);
  PERFORM public.drive_access_audit(p_actor_user_id,(v_preview->>'spaceId')::bigint,
    'acl.request','node',p_node_id,NULL,jsonb_build_object(
      'requestId',v_request_id::text,'subjectKind',p_subject_kind,
      'subjectId',p_subject_id::text,'emergency',p_emergency),NULL,p_reason);
  PERFORM public.app_notify('drive_access_request',json_build_object(
    'requestId',v_request_id::text,'status','pending')::text);
  RETURN jsonb_build_object('requestId',v_request_id::text,'status','pending',
    'replayed',false);
END;
$$;

-- audit: EXEMPT ACL mutation on owned Drive objects; carries drive_access_audit trail
CREATE OR REPLACE FUNCTION drive_access_approval_decide(
  p_request_id bigint,p_actor_user_id bigint,p_decision text,p_comment text,
  p_applied_capabilities text[],p_applied_propagation text,
  p_applied_expires_at timestamptz,p_applied_max_uses integer,
  p_expected_epoch bigint
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE v_req approval_requests%ROWTYPE; v_detail drive_access_request_details%ROWTYPE;
  v_status text; v_caps text[]; v_prop text; v_expires timestamptz;
  v_uses integer; v_epoch bigint; v_grant_id bigint; v_group_generation bigint;
  v_bump record; v_idempotency text; v_action text;
BEGIN
  IF p_actor_user_id IS NULL OR (NOT public.rls_caller_is_privileged() AND
      p_actor_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id',true),'')::bigint) THEN
    RAISE EXCEPTION 'actor is not authorized to decide this request' USING ERRCODE='BZ107';
  END IF;
  SELECT * INTO v_req FROM public.approval_requests
   WHERE id=p_request_id AND consumer_type='drive.access'
     AND (decided_by_user_id=p_actor_user_id OR requester_user_id=p_actor_user_id
          OR (approver_kind='user' AND approver_ref=p_actor_user_id)
          OR (approver_kind='role_group' AND EXISTS (
            SELECT 1 FROM public.admin_role_assignments a
             WHERE a.user_id=p_actor_user_id AND a.role_group_id=approver_ref)))
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'actor is not authorized to decide this request' USING ERRCODE='BZ107';
  END IF;
  SELECT * INTO v_detail FROM public.drive_access_request_details
   WHERE request_id=p_request_id AND requester_user_id=v_req.requester_user_id FOR UPDATE;
  IF NOT FOUND OR v_req.consumer_type IS DISTINCT FROM 'drive.access' THEN
    RAISE EXCEPTION 'Drive access approval not found'
      USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict"}';
  END IF;
  IF v_req.status='applied' AND v_detail.grant_id IS NOT NULL
     AND v_req.decided_by_user_id=p_actor_user_id AND p_decision='approve' THEN
    RETURN jsonb_build_object('requestId',p_request_id::text,'status','applied',
      'grantId',v_detail.grant_id::text,'replayed',true);
  ELSIF v_req.status='denied' AND v_req.decided_by_user_id=p_actor_user_id
        AND p_decision='deny' THEN
    RETURN jsonb_build_object('requestId',p_request_id::text,'status','denied',
      'replayed',true);
  END IF;
  IF v_req.status='pending' AND v_req.expires_at<=clock_timestamp() THEN
    RAISE EXCEPTION 'Drive access approval expired'
      USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"approvalExpiry"}';
  END IF;
  PERFORM public.drive_tree_lock(v_detail.space_id);
  v_status:=public.approval_decide(p_request_id,p_actor_user_id,p_decision,p_comment);
  IF v_status='denied' THEN
    PERFORM public.drive_access_audit(p_actor_user_id,v_detail.space_id,'acl.deny',
      'approval_request',p_request_id,NULL,jsonb_build_object('status','denied'),
      NULL,p_comment);
    PERFORM public.app_notify('drive_access_request',json_build_object(
      'requestId',p_request_id::text,'status','denied')::text);
    RETURN jsonb_build_object('requestId',p_request_id::text,'status','denied',
      'replayed',false);
  END IF;
  v_caps:=COALESCE(p_applied_capabilities,v_detail.requested_capabilities);
  v_prop:=COALESCE(p_applied_propagation,v_detail.requested_propagation);
  v_expires:=COALESCE(p_applied_expires_at,v_detail.requested_expires_at);
  v_uses:=COALESCE(p_applied_max_uses,v_detail.requested_max_uses);
  IF NOT public.drive_acl_capabilities_valid(v_caps)
     OR NOT (v_caps<@v_detail.requested_capabilities)
     OR public.drive_access_propagation_rank(v_prop) IS NULL
     OR public.drive_access_propagation_rank(v_prop)>
        public.drive_access_propagation_rank(v_detail.requested_propagation)
     OR v_expires<=now() OR v_expires>v_detail.requested_expires_at
     OR (v_detail.requested_max_uses IS NOT NULL
         AND (v_uses IS NULL OR v_uses>v_detail.requested_max_uses)) THEN
    RAISE EXCEPTION 'Drive access approval may only narrow the request'
      USING ERRCODE='BZ252',HINT='{"type":"drive_acl_invalid","field":"appliedPayload"}';
  END IF;
  IF NOT COALESCE((SELECT enabled FROM public.feature_toggles
                    WHERE key='feature.drive_access_governance'),false)
     OR NOT EXISTS(SELECT 1 FROM public.drive_access_request_policies p
                    WHERE p.id=v_detail.policy_id AND p.enabled
                      AND v_caps<@p.capabilities
                      AND public.drive_access_propagation_rank(v_prop)
                          <=public.drive_access_propagation_rank(p.max_propagation)
                      AND (p.max_uses IS NULL OR (v_uses IS NOT NULL AND v_uses<=p.max_uses))
                      AND (NOT v_detail.emergency OR p.emergency_allowed))
     OR (v_detail.emergency AND (
       NOT COALESCE((SELECT enabled FROM public.feature_toggles
                      WHERE key='feature.drive_emergency_access'),false)
       OR NOT EXISTS(SELECT 1 FROM public.sessions s
         WHERE s.id=v_detail.mfa_session_id AND s.user_id=v_detail.requester_user_id
           AND s.auth_method IN ('webauthn','totp','push','certificate')
           AND s.created_at>=now()-interval '15 minutes' AND s.expires_at>now())
     )) THEN
    RAISE EXCEPTION 'Drive access policy or fresh MFA is no longer valid'
      USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"policy"}';
  END IF;
  SELECT epoch INTO v_epoch FROM public.drive_acl_generations
   WHERE space_id=v_detail.space_id FOR UPDATE;
  IF v_epoch<>p_expected_epoch THEN
    RAISE EXCEPTION 'Drive ACL epoch conflict'
      USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"epoch"}';
  END IF;
  IF p_expected_epoch IS NULL OR p_expected_epoch<>v_detail.expected_epoch
     OR v_epoch<>v_detail.expected_epoch THEN
    RAISE EXCEPTION 'Drive access request epoch is stale'
      USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"requestEpoch"}';
  END IF;
  IF v_detail.subject_kind='user' THEN
    IF NOT EXISTS(SELECT 1 FROM public.users WHERE id=v_detail.subject_user_id AND enabled) THEN
      RAISE EXCEPTION 'Drive access subject no longer valid'
        USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"subject"}';
    END IF;
  ELSE
    SELECT generation INTO v_group_generation FROM public.directory_groups
     WHERE id=v_detail.subject_group_id AND state='active';
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Drive access group no longer valid'
        USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"subject"}';
    END IF;
  END IF;
  v_idempotency:=format('drive-access-request:%s',p_request_id);
  INSERT INTO public.drive_acl_grants(
    space_id,node_id,subject_kind,subject_user_id,subject_group_id,
    subject_generation,preset,capabilities,propagation,source,expires_at,
    max_uses,created_by,reason,idempotency_key,request_digest,approval_request_id
  ) VALUES(v_detail.space_id,v_detail.node_id,v_detail.subject_kind,
    v_detail.subject_user_id,v_detail.subject_group_id,v_group_generation,
    'custom',v_caps,v_prop,CASE WHEN v_detail.emergency THEN 'emergency' ELSE 'approval' END,
    v_expires,v_uses,p_actor_user_id,v_detail.reason,v_idempotency,
    v_detail.request_digest,p_request_id) RETURNING id INTO v_grant_id;
  IF v_detail.subject_kind='group' THEN
    SELECT * INTO v_bump FROM public.drive_acl_bump_group(
      v_detail.space_id,v_detail.subject_group_id,v_detail.node_id,'grant');
  ELSE
    SELECT * INTO v_bump FROM public.drive_acl_bump(
      v_detail.space_id,'user',v_detail.subject_user_id,v_detail.node_id,'grant');
  END IF;
  UPDATE public.drive_access_request_details SET
    applied_capabilities=v_caps,applied_propagation=v_prop,
    applied_expires_at=v_expires,applied_max_uses=v_uses,
    grant_id=v_grant_id,applied_at=clock_timestamp()
   WHERE request_id=p_request_id AND requester_user_id=v_req.requester_user_id AND grant_id IS NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Drive access detail was not applied' USING ERRCODE = 'BZ254';
  END IF;
  UPDATE public.approval_requests ar SET status = 'applied'
   WHERE ar.id = p_request_id AND ar.consumer_type = 'drive.access'
     AND ar.status = 'approved' AND ar.decided_by_user_id = p_actor_user_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'approval was not applied' USING ERRCODE = 'BZ108';
  END IF;
  v_action:=CASE WHEN v_detail.emergency THEN 'acl.emergency.grant' ELSE 'acl.approve' END;
  PERFORM public.drive_access_audit(p_actor_user_id,v_detail.space_id,v_action,
    'acl_grant',v_grant_id,NULL,jsonb_build_object('requestId',p_request_id::text,
      'nodeId',v_detail.node_id::text,'subjectKind',v_detail.subject_kind,
      'emergency',v_detail.emergency,'expiresAt',v_expires),NULL,p_comment);
  PERFORM public.app_notify('drive_access_request',json_build_object(
    'requestId',p_request_id::text,'status','applied','epoch',v_bump.epoch::text)::text);
  RETURN jsonb_build_object('requestId',p_request_id::text,'status','applied',
    'grantId',v_grant_id::text,'epoch',v_bump.epoch::text,'replayed',false);
END;
$$;

CREATE OR REPLACE FUNCTION drive_access_use_lease_reserve(
  p_user_id bigint,p_grant_id bigint,p_capability text,p_idempotency_key text
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE v_grant drive_acl_grants%ROWTYPE; v_existing drive_access_use_leases%ROWTYPE;
  v_space_id bigint; v_digest text; v_lease_id uuid; v_created timestamptz;
BEGIN
  IF p_capability NOT IN ('preview','download','create_child','modify_content','delete')
     OR p_idempotency_key IS NULL OR p_idempotency_key<>btrim(p_idempotency_key)
     OR octet_length(p_idempotency_key) NOT BETWEEN 8 AND 200 THEN
    RAISE EXCEPTION 'invalid Drive access lease request'
      USING ERRCODE='BZ252',HINT='{"type":"drive_acl_invalid"}';
  END IF;
  v_digest:=encode(digest(jsonb_build_object('grantId',p_grant_id::text,
    'userId',p_user_id::text,'capability',p_capability)::text,'sha256'),'hex');
  SELECT g.space_id INTO v_space_id FROM public.drive_acl_grants g
   WHERE g.id=p_grant_id AND public.drive_acl_grant_subject_applies(p_user_id,g.id);
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Drive access lease is unavailable'
      USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"grant"}';
  END IF;
  PERFORM public.drive_tree_lock(v_space_id);
  SELECT * INTO v_grant FROM public.drive_acl_grants
   WHERE id=p_grant_id AND space_id=v_space_id FOR UPDATE;
  IF NOT FOUND OR v_grant.state<>'active' OR v_grant.max_uses IS NULL
     OR v_grant.expires_at<=now() OR NOT (p_capability=ANY(v_grant.capabilities))
     OR NOT public.drive_acl_grant_subject_applies(p_user_id,p_grant_id)
     OR NOT public.drive_runtime_has_node_capability(
       p_user_id,v_grant.node_id,p_capability) THEN
    RAISE EXCEPTION 'Drive access lease is unavailable'
      USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"grant"}';
  END IF;
  SELECT * INTO v_existing FROM public.drive_access_use_leases
   WHERE grant_id=p_grant_id AND user_id=p_user_id
     AND idempotency_key=p_idempotency_key FOR UPDATE;
  IF FOUND THEN
    IF v_existing.request_digest<>v_digest THEN
      RAISE EXCEPTION 'Drive lease idempotency conflict'
        USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"idempotencyKey"}';
    END IF;
    RETURN jsonb_build_object('leaseId',v_existing.id::text,'state',v_existing.state,
      'expiresAt',v_existing.expires_at,'replayed',true);
  END IF;
  IF v_grant.used_count+(SELECT count(*) FROM public.drive_access_use_leases
      WHERE grant_id=p_grant_id AND state='reserved' AND expires_at>now())
     >=v_grant.max_uses THEN
    RAISE EXCEPTION 'Drive access uses are exhausted'
      USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"maxUses"}';
  END IF;
  v_created:=clock_timestamp();
  INSERT INTO public.drive_access_use_leases(
    grant_id,user_id,capability,idempotency_key,request_digest,created_at,expires_at
  ) VALUES(p_grant_id,p_user_id,p_capability,p_idempotency_key,v_digest,
    v_created,v_created+interval '5 minutes') RETURNING id INTO v_lease_id;
  RETURN jsonb_build_object('leaseId',v_lease_id::text,'state','reserved',
    'expiresAt',v_created+interval '5 minutes','replayed',false);
END;
$$;

CREATE OR REPLACE FUNCTION drive_access_use_lease_consume(
  p_user_id bigint,p_lease_id uuid
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE v_lease drive_access_use_leases%ROWTYPE; v_grant drive_acl_grants%ROWTYPE;
  v_bump record; v_space_id bigint; v_grant_id bigint;
BEGIN
  -- Discover the binding without a lease lock. Revalidate after the tree
  -- wait, in the same grant-before-lease order as reserve and revoke.
  SELECT g.space_id,l.grant_id INTO v_space_id,v_grant_id
    FROM public.drive_access_use_leases l JOIN public.drive_acl_grants g ON g.id=l.grant_id
   WHERE l.id=p_lease_id AND l.user_id=p_user_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Drive access lease unavailable'
      USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"lease"}';
  END IF;
  PERFORM public.drive_tree_lock(v_space_id);
  SELECT * INTO v_grant FROM public.drive_acl_grants
   WHERE id=v_grant_id AND space_id=v_space_id FOR UPDATE;
  IF v_grant.used_count+1>=v_grant.max_uses THEN
    PERFORM 1 FROM public.drive_acl_generations WHERE space_id=v_space_id FOR UPDATE;
  END IF;
  SELECT * INTO v_lease FROM public.drive_access_use_leases
   WHERE id=p_lease_id AND user_id=p_user_id AND grant_id=v_grant.id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Drive access lease unavailable'
      USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"lease"}';
  END IF;
  IF v_lease.state='consumed' THEN
    RETURN jsonb_build_object('leaseId',p_lease_id::text,'state','consumed','replayed',true);
  END IF;
  IF v_lease.state<>'reserved' OR v_lease.expires_at<=now()
     OR v_grant.state<>'active' OR v_grant.expires_at<=now()
     OR v_grant.used_count>=v_grant.max_uses
     OR NOT public.drive_acl_grant_subject_applies(p_user_id,v_grant.id)
     OR NOT public.drive_runtime_has_node_capability(
       p_user_id,v_grant.node_id,v_lease.capability) THEN
    UPDATE public.drive_access_use_leases SET state='abandoned'
     WHERE id=p_lease_id AND user_id=p_user_id AND grant_id=v_grant.id AND state='reserved';
    RAISE EXCEPTION 'Drive access lease expired or authorization changed'
      USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"lease"}';
  END IF;
  UPDATE public.drive_acl_grants SET used_count=used_count+1
   WHERE id=v_grant.id AND space_id=v_space_id;
  UPDATE public.drive_access_use_leases SET state='consumed',consumed_at=clock_timestamp()
   WHERE id=p_lease_id AND user_id=p_user_id AND grant_id=v_grant.id;
  IF v_grant.used_count+1>=v_grant.max_uses THEN
    IF v_grant.subject_kind='group' THEN
      SELECT * INTO v_bump FROM public.drive_acl_bump_group(
        v_grant.space_id,v_grant.subject_group_id,v_grant.node_id,'expire');
    ELSE
      SELECT * INTO v_bump FROM public.drive_acl_bump(
        v_grant.space_id,'user',v_grant.subject_user_id,v_grant.node_id,'expire');
    END IF;
  END IF;
  PERFORM public.drive_access_audit(p_user_id,v_grant.space_id,'acl.lease.consume',
    'acl_grant',v_grant.id,NULL,jsonb_build_object('leaseId',p_lease_id::text,
      'capability',v_lease.capability),NULL,NULL);
  RETURN jsonb_build_object('leaseId',p_lease_id::text,'state','consumed',
    'remainingUses',(v_grant.max_uses-v_grant.used_count-1)::text,'replayed',false);
END;
$$;

CREATE OR REPLACE FUNCTION drive_access_use_lease_abandon_due(
  p_limit integer DEFAULT 1000
) RETURNS integer LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE v_count integer; v_ids uuid[]; v_space_id bigint;
BEGIN
  IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 10000 THEN
    RAISE EXCEPTION 'invalid Drive lease sweep limit' USING ERRCODE='BZ252',
      HINT='{"type":"drive_acl_invalid","field":"limit"}';
  END IF;
  v_ids := ARRAY(
    SELECT id FROM public.drive_access_use_leases
     WHERE state='reserved' AND expires_at<=now()
     ORDER BY expires_at,id LIMIT p_limit
  );
  FOR v_space_id IN
    SELECT DISTINCT g.space_id FROM public.drive_acl_grants g
      JOIN public.drive_access_use_leases l ON l.grant_id=g.id
     WHERE l.id=ANY(v_ids) ORDER BY g.space_id
  LOOP
    PERFORM public.drive_tree_lock(v_space_id);
  END LOOP;
  PERFORM g.id FROM public.drive_acl_grants g
   WHERE g.id IN (SELECT grant_id FROM public.drive_access_use_leases WHERE id=ANY(v_ids))
   ORDER BY g.space_id,g.id FOR UPDATE;
  WITH due AS (
    SELECT id FROM public.drive_access_use_leases
     WHERE id=ANY(v_ids) AND state='reserved' AND expires_at<=now()
     ORDER BY expires_at,id FOR UPDATE SKIP LOCKED
  ), changed AS (
    UPDATE public.drive_access_use_leases l SET state='abandoned'
      FROM due WHERE l.id=due.id RETURNING 1
  ) SELECT count(*)::integer INTO v_count FROM changed;
  RETURN v_count;
END;
$$;

-- Source: sql/reducers/drive_acl_bump.sql
-- The epoch and targeted invalidation cursor are distinct currencies. This is
-- the single mutation seam that commits both and emits the push in one txn.
CREATE OR REPLACE FUNCTION drive_acl_bump(
  p_space_id BIGINT,
  p_principal_kind TEXT,
  p_principal_id BIGINT,
  p_anchor_node_id BIGINT,
  p_reason TEXT
) RETURNS TABLE(epoch BIGINT, invalidation_cursor BIGINT)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  v_epoch BIGINT;
  v_cursor BIGINT;
BEGIN
  IF p_principal_kind NOT IN ('user', 'all')
     OR ((p_principal_kind = 'user') <> (p_principal_id IS NOT NULL)) THEN
    RAISE EXCEPTION 'invalid invalidation principal' USING ERRCODE='BZ252',
      HINT='{"type":"driveAclInvalid","field":"principal"}';
  END IF;

  PERFORM public.drive_tree_lock(p_space_id);
  INSERT INTO public.drive_acl_generations (space_id, epoch, updated_at)
  VALUES (p_space_id, 1, now())
  ON CONFLICT (space_id) DO UPDATE
    SET epoch = public.drive_acl_generations.epoch + 1,
        updated_at = now()
  RETURNING public.drive_acl_generations.epoch INTO v_epoch;

  INSERT INTO public.drive_access_invalidations
    (space_id, principal_kind, principal_id, anchor_node_id,
     resulting_epoch, reason)
  VALUES (p_space_id, p_principal_kind, p_principal_id, p_anchor_node_id,
          v_epoch, p_reason)
  RETURNING cursor INTO v_cursor;

  PERFORM public.drive_acl_revoke_bound_artifacts(
    p_space_id,p_principal_kind,p_principal_id,NULL,p_anchor_node_id,p_reason);

  PERFORM public.app_notify('drive_access', json_build_object(
    'spaceId', p_space_id::text,
    'epoch', v_epoch::text,
    'cursor', v_cursor::text,
    'principalKind', p_principal_kind
  )::text);

  RETURN QUERY SELECT v_epoch, v_cursor;
END;
$$;

CREATE OR REPLACE FUNCTION drive_acl_bump_group(
  p_space_id BIGINT,
  p_group_id BIGINT,
  p_anchor_node_id BIGINT,
  p_reason TEXT
) RETURNS TABLE(epoch BIGINT, invalidation_cursor BIGINT)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE v_epoch BIGINT; v_cursor BIGINT;
BEGIN
  IF p_group_id IS NULL OR NOT EXISTS(
    SELECT 1 FROM public.directory_groups WHERE id=p_group_id
  ) THEN
    RAISE EXCEPTION 'invalid invalidation group' USING ERRCODE='BZ252',
      HINT='{"type":"drive_acl_invalid","field":"groupId"}';
  END IF;
  PERFORM public.drive_tree_lock(p_space_id);
  UPDATE public.drive_acl_generations AS g
     SET epoch=g.epoch+1,updated_at=clock_timestamp()
   WHERE g.space_id=p_space_id RETURNING g.epoch INTO v_epoch;
  IF v_epoch IS NULL THEN
    RAISE EXCEPTION 'Drive ACL generation not found' USING ERRCODE='BZ254',
      HINT='{"type":"drive_acl_conflict","field":"spaceId"}';
  END IF;
  INSERT INTO public.drive_access_invalidations(
    space_id,principal_kind,principal_group_id,anchor_node_id,resulting_epoch,reason
  ) VALUES(p_space_id,'group',p_group_id,p_anchor_node_id,v_epoch,p_reason)
  RETURNING cursor INTO v_cursor;
  PERFORM public.drive_acl_revoke_bound_artifacts(
    p_space_id,'group',NULL,p_group_id,p_anchor_node_id,p_reason);
  PERFORM public.app_notify('drive_access',json_build_object(
    'spaceId',p_space_id::text,'epoch',v_epoch::text,'cursor',v_cursor::text,
    'principalKind','group'
  )::text);
  RETURN QUERY SELECT v_epoch,v_cursor;
END;
$$;

-- Source: sql/reducers/drive_acl_generation_init.sql
-- Keeps the expand-only epoch row complete even for a direct, policy-admitted
-- drive_spaces insert. Normal application creation still uses
-- drive_space_create; this trigger is the invariant backstop.
CREATE OR REPLACE FUNCTION trg_drive_acl_generation_init()
RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
  PERFORM public.drive_tree_lock(NEW.id);
  INSERT INTO public.drive_acl_generations (space_id)
  VALUES (NEW.id)
  ON CONFLICT (space_id) DO NOTHING;
  RETURN NEW;
END;
$$;

-- Source: sql/reducers/drive_acl_mutation.sql
-- drive_acl_mutation.sql -- A4's only interactive ACL mutation module.
-- Validation, authority, epoch fencing, audit, invalidation, and notification
-- stay in the committing transaction; Go handlers remain wire translators.

-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION drive_acl_grant_preview(
  p_actor_user_id bigint,p_node_id bigint,p_subject_kind text,p_subject_id bigint,
  p_preset text,p_capabilities text[],p_propagation text,
  p_starts_at timestamptz,p_expires_at timestamptz,p_max_uses integer,
  p_reason text
) RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE
  v_space drive_spaces%ROWTYPE; v_owner_domain bigint; v_caps text[];
  v_subject_user bigint; v_subject_group bigint; v_subject_generation bigint;
  v_is_guest boolean;
BEGIN
  SELECT s.* INTO v_space FROM public.drive_nodes n
    JOIN public.drive_spaces s ON s.id=n.space_id
   WHERE n.id=p_node_id AND n.purged_at IS NULL;
  IF NOT FOUND OR v_space.acl_mode<>'acl'
     OR NOT public.drive_runtime_has_node_capability(
       p_actor_user_id,p_node_id,'manage_acl') THEN
    RAISE EXCEPTION 'Drive ACL target is unavailable or forbidden'
      USING ERRCODE='BZ253',HINT='{"type":"drive_acl_forbidden"}';
  END IF;
  IF v_space.chat_channel_id IS NOT NULL OR v_space.meeting_id IS NOT NULL THEN
    RAISE EXCEPTION 'bound Drive spaces reject ad-hoc ACL grants'
      USING ERRCODE='BZ256',HINT='{"type":"drive_acl_bound_space"}';
  END IF;
  IF p_preset NOT IN ('viewer','contributor','editor','folder_manager','custom')
     OR p_propagation NOT IN ('self','children','subtree') THEN
    RAISE EXCEPTION 'invalid Drive ACL preset or propagation'
      USING ERRCODE='BZ252',HINT='{"type":"drive_acl_invalid"}';
  END IF;
  v_caps:=CASE WHEN p_preset='custom' THEN p_capabilities
               ELSE public.drive_acl_preset_capabilities(p_preset) END;
  IF NOT public.drive_acl_capabilities_valid(v_caps)
     OR (p_preset<>'custom' AND p_capabilities IS NOT NULL
         AND p_capabilities<>v_caps)
     OR NOT (v_caps <@ public.drive_effective_capabilities(
       p_actor_user_id,p_node_id)) THEN
    RAISE EXCEPTION 'Drive ACL delegation exceeds actor authority'
      USING ERRCODE='BZ253',HINT='{"type":"drive_acl_forbidden","field":"capabilities"}';
  END IF;
  SELECT u.domain_id INTO v_owner_domain FROM public.users u
   WHERE u.id=v_space.owner_user_id;
  IF p_subject_kind='user' THEN
    SELECT u.id,public.is_guest_account(u.id)
      INTO v_subject_user,v_is_guest FROM public.users u
     WHERE u.id=p_subject_id AND u.enabled AND u.domain_id=v_owner_domain;
    IF NOT FOUND OR p_subject_id=p_actor_user_id THEN
      RAISE EXCEPTION 'invalid or self Drive ACL subject'
        USING ERRCODE='BZ252',HINT='{"type":"drive_acl_invalid","field":"subjectId"}';
    END IF;
    IF v_is_guest AND (
      NOT (v_caps <@ ARRAY[
        'traverse','list_children','read_metadata','preview','download'
      ]::text[])
      OR ('download'=ANY(v_caps)
          AND NOT public.guest_profile_flag(v_subject_user,'allow_download'))
    ) THEN
      RAISE EXCEPTION 'Guest Drive ACL exceeds profile caps'
        USING ERRCODE='BZ253',HINT='{"type":"drive_acl_forbidden","field":"guestCapabilities"}';
    END IF;
  ELSIF p_subject_kind='group' THEN
    IF NOT COALESCE((SELECT enabled FROM public.feature_toggles
                      WHERE key='feature.directory_group_authority'),false) THEN
      RAISE EXCEPTION 'directory-group ACL authority is disabled'
        USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"groupFeature"}';
    END IF;
    SELECT g.id,g.generation INTO v_subject_group,v_subject_generation
      FROM public.directory_groups g
     WHERE g.id=p_subject_id AND g.domain_id=v_owner_domain AND g.state='active';
    IF NOT FOUND THEN
      RAISE EXCEPTION 'invalid Drive ACL group subject'
        USING ERRCODE='BZ252',HINT='{"type":"drive_acl_invalid","field":"subjectId"}';
    END IF;
  ELSE
    RAISE EXCEPTION 'invalid Drive ACL subject kind'
      USING ERRCODE='BZ252',HINT='{"type":"drive_acl_invalid","field":"subjectKind"}';
  END IF;
  IF (p_starts_at IS NOT NULL AND p_starts_at<now()-interval '5 minutes')
     OR (p_expires_at IS NOT NULL AND p_expires_at<=COALESCE(p_starts_at,now()))
     OR (p_expires_at IS NOT NULL AND p_expires_at>now()+interval '365 days')
     OR (p_max_uses IS NOT NULL AND p_max_uses NOT BETWEEN 1 AND 1000000)
     OR (p_reason IS NOT NULL AND (p_reason<>btrim(p_reason)
         OR octet_length(p_reason) NOT BETWEEN 1 AND 1000)) THEN
    RAISE EXCEPTION 'invalid Drive ACL validity bounds'
      USING ERRCODE='BZ252',HINT='{"type":"drive_acl_invalid","field":"validity"}';
  END IF;
  RETURN jsonb_build_object(
    'spaceId',v_space.id::text,'nodeId',p_node_id::text,
    'subjectKind',p_subject_kind,
    'subjectUserId',CASE WHEN v_subject_user IS NULL THEN NULL ELSE v_subject_user::text END,
    'subjectGroupId',CASE WHEN v_subject_group IS NULL THEN NULL ELSE v_subject_group::text END,
    'subjectGeneration',CASE WHEN v_subject_generation IS NULL THEN NULL ELSE v_subject_generation::text END,
    'preset',p_preset,'capabilities',to_jsonb(v_caps),'propagation',p_propagation,
    'startsAt',p_starts_at,'expiresAt',p_expires_at,'maxUses',p_max_uses
  );
END;
$$;

-- audit: EXEMPT Drive ACL mutation outside WP3 MUST classes; records drive_access_audit trail
CREATE OR REPLACE FUNCTION drive_acl_grant(
  p_actor_user_id bigint,p_node_id bigint,p_subject_kind text,p_subject_id bigint,
  p_preset text,p_capabilities text[],p_propagation text,
  p_starts_at timestamptz,p_expires_at timestamptz,p_max_uses integer,
  p_reason text,p_expected_epoch bigint,p_idempotency_key text
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE
  v_preview jsonb; v_space_id bigint; v_epoch bigint; v_grant_id bigint;
  v_caps text[]; v_digest text; v_existing drive_acl_grants%ROWTYPE;
  v_user_id bigint; v_group_id bigint; v_group_generation bigint; v_source text;
  v_bump record;
BEGIN
  v_preview:=public.drive_acl_grant_preview(
    p_actor_user_id,p_node_id,p_subject_kind,p_subject_id,p_preset,p_capabilities,
    p_propagation,p_starts_at,p_expires_at,p_max_uses,p_reason);
  v_space_id:=(v_preview->>'spaceId')::bigint;
  SELECT array_agg(capability ORDER BY array_position(
           public.drive_acl_capability_catalog(),capability)) INTO v_caps
    FROM jsonb_array_elements_text(v_preview->'capabilities') x(capability);
  v_user_id:=NULLIF(v_preview->>'subjectUserId','')::bigint;
  v_group_id:=NULLIF(v_preview->>'subjectGroupId','')::bigint;
  v_group_generation:=NULLIF(v_preview->>'subjectGeneration','')::bigint;
  v_source:=CASE WHEN p_subject_kind='group' THEN 'group' ELSE 'direct' END;
  IF p_idempotency_key IS NULL OR p_idempotency_key<>btrim(p_idempotency_key)
     OR octet_length(p_idempotency_key) NOT BETWEEN 8 AND 200 THEN
    RAISE EXCEPTION 'invalid Drive ACL idempotency key'
      USING ERRCODE='BZ252',HINT='{"type":"drive_acl_invalid","field":"idempotencyKey"}';
  END IF;
  v_digest:=encode(digest(jsonb_build_object(
    'nodeId',p_node_id::text,'subjectKind',p_subject_kind,
    'subjectId',p_subject_id::text,'preset',p_preset,'capabilities',v_caps,
    'propagation',p_propagation,'startsAt',p_starts_at,'expiresAt',p_expires_at,
    'maxUses',p_max_uses,'reason',p_reason)::text,'sha256'),'hex');

  PERFORM public.drive_tree_lock(v_space_id);
  SELECT * INTO v_existing FROM public.drive_acl_grants
   WHERE space_id=v_space_id AND idempotency_key=p_idempotency_key
   FOR UPDATE;
  IF FOUND THEN
    IF v_existing.created_by<>p_actor_user_id THEN
      RAISE EXCEPTION 'Drive ACL idempotency key belongs to another actor'
        USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"idempotencyKey"}';
    END IF;
    IF v_existing.request_digest<>v_digest THEN
      RAISE EXCEPTION 'Drive ACL idempotency conflict'
        USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"idempotencyKey"}';
    END IF;
    RETURN jsonb_build_object('grantId',v_existing.id::text,
      'spaceId',v_existing.space_id::text,'nodeId',v_existing.node_id::text,
      'epoch',public.drive_acl_epoch(v_existing.space_id)::text,'replayed',true);
  END IF;
  SELECT epoch INTO v_epoch FROM public.drive_acl_generations
   WHERE space_id=v_space_id FOR UPDATE;
  IF v_epoch IS NULL OR v_epoch<>p_expected_epoch THEN
    RAISE EXCEPTION 'Drive ACL epoch conflict'
      USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"epoch"}';
  END IF;
  INSERT INTO public.drive_acl_grants(
    space_id,node_id,subject_kind,subject_user_id,subject_group_id,
    subject_generation,preset,capabilities,propagation,source,starts_at,
    expires_at,max_uses,created_by,reason,idempotency_key,request_digest
  ) VALUES(
    v_space_id,p_node_id,p_subject_kind,v_user_id,v_group_id,v_group_generation,
    p_preset,v_caps,p_propagation,v_source,p_starts_at,p_expires_at,p_max_uses,
    p_actor_user_id,p_reason,p_idempotency_key,v_digest
  ) RETURNING id INTO v_grant_id;
  IF p_subject_kind='group' THEN
    SELECT * INTO v_bump FROM public.drive_acl_bump_group(
      v_space_id,v_group_id,p_node_id,'grant');
  ELSE
    SELECT * INTO v_bump FROM public.drive_acl_bump(
      v_space_id,'user',v_user_id,p_node_id,'grant');
  END IF;
  PERFORM public.drive_access_audit(
    p_actor_user_id,v_space_id,'acl.grant','acl_grant',v_grant_id,NULL,
    jsonb_build_object('nodeId',p_node_id::text,'subjectKind',p_subject_kind,
      'subjectId',p_subject_id::text,'preset',p_preset,
      'propagation',p_propagation,'expiresAt',p_expires_at),NULL,p_reason);
  RETURN jsonb_build_object('grantId',v_grant_id::text,'spaceId',v_space_id::text,
    'nodeId',p_node_id::text,'epoch',v_bump.epoch::text,
    'invalidationCursor',v_bump.invalidation_cursor::text,'replayed',false);
END;
$$;

-- audit: EXEMPT Drive ACL mutation outside WP3 MUST classes; records drive_access_audit trail
CREATE OR REPLACE FUNCTION drive_acl_revoke(
  p_actor_user_id bigint,p_grant_id bigint,p_expected_epoch bigint,p_reason text
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE v_grant drive_acl_grants%ROWTYPE; v_epoch bigint; v_bump record; v_action text;
BEGIN
  SELECT * INTO v_grant FROM public.drive_acl_grants WHERE id=p_grant_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Drive ACL grant is unavailable or forbidden'
      USING ERRCODE='BZ253',HINT='{"type":"drive_acl_forbidden"}';
  END IF;
  IF p_reason IS NULL OR p_reason<>btrim(p_reason)
     OR octet_length(p_reason) NOT BETWEEN 1 AND 1000 THEN
    RAISE EXCEPTION 'Drive ACL revoke reason is required'
      USING ERRCODE='BZ252',HINT='{"type":"drive_acl_invalid","field":"reason"}';
  END IF;
  PERFORM public.drive_tree_lock(v_grant.space_id);
  SELECT * INTO v_grant FROM public.drive_acl_grants
   WHERE id=p_grant_id FOR UPDATE;
  IF NOT FOUND OR NOT public.drive_runtime_has_node_capability(
       p_actor_user_id,v_grant.node_id,'manage_acl') THEN
    RAISE EXCEPTION 'Drive ACL grant is unavailable or forbidden'
      USING ERRCODE='BZ253',HINT='{"type":"drive_acl_forbidden"}';
  END IF;
  SELECT epoch INTO v_epoch FROM public.drive_acl_generations
   WHERE space_id=v_grant.space_id FOR UPDATE;
  IF v_grant.state='revoked' AND v_grant.revoked_by=p_actor_user_id THEN
    RETURN jsonb_build_object('grantId',p_grant_id::text,'state','revoked',
      'epoch',v_epoch::text,'replayed',true);
  END IF;
  IF v_grant.state<>'active' THEN
    RAISE EXCEPTION 'Drive ACL grant changed concurrently'
      USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"grant"}';
  END IF;
  IF v_epoch<>p_expected_epoch THEN
    RAISE EXCEPTION 'Drive ACL epoch conflict'
      USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"epoch"}';
  END IF;
  UPDATE public.drive_acl_grants SET state='revoked',revoked_by=p_actor_user_id,
    revoked_at=clock_timestamp(),reason=p_reason WHERE id=p_grant_id AND state='active';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Drive ACL grant changed concurrently'
      USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"grant"}';
  END IF;
  IF v_grant.subject_kind='group' THEN
    SELECT * INTO v_bump FROM public.drive_acl_bump_group(
      v_grant.space_id,v_grant.subject_group_id,v_grant.node_id,'revoke');
  ELSE
    SELECT * INTO v_bump FROM public.drive_acl_bump(
      v_grant.space_id,'user',v_grant.subject_user_id,v_grant.node_id,'revoke');
  END IF;
  v_action:=CASE WHEN v_grant.source='emergency'
                 THEN 'acl.emergency.revoke' ELSE 'acl.revoke' END;
  PERFORM public.drive_access_audit(p_actor_user_id,v_grant.space_id,v_action,
    'acl_grant',p_grant_id,jsonb_build_object('state','active'),
    jsonb_build_object('state','revoked'),NULL,p_reason);
  RETURN jsonb_build_object('grantId',p_grant_id::text,'state','revoked',
    'epoch',v_bump.epoch::text,'invalidationCursor',v_bump.invalidation_cursor::text,
    'replayed',false);
END;
$$;

-- audit: EXEMPT Drive ACL mutation outside WP3 MUST classes; records drive_access_audit trail
CREATE OR REPLACE FUNCTION drive_acl_inheritance_set(
  p_actor_user_id bigint,p_node_id bigint,p_break boolean,p_expected_epoch bigint
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE v_space_id bigint; v_epoch bigint; v_bump record; v_rows integer:=0;
BEGIN
  SELECT n.space_id INTO v_space_id FROM public.drive_nodes n
   JOIN public.drive_spaces s ON s.id=n.space_id
   WHERE n.id=p_node_id AND n.purged_at IS NULL AND s.acl_mode='acl'
     AND s.chat_channel_id IS NULL AND s.meeting_id IS NULL;
  IF NOT FOUND
     OR NOT (
       public.drive_runtime_has_node_capability(p_actor_user_id,p_node_id,'manage_acl')
       OR (NOT p_break AND public.drive_runtime_has_space_root_capability(
             p_actor_user_id,v_space_id,'manage_acl'))
     ) THEN
    RAISE EXCEPTION 'Drive ACL inheritance target is unavailable or forbidden'
      USING ERRCODE='BZ253',HINT='{"type":"drive_acl_forbidden"}';
  END IF;
  PERFORM public.drive_tree_lock(v_space_id);
  SELECT epoch INTO v_epoch FROM public.drive_acl_generations
   WHERE space_id=v_space_id FOR UPDATE;
  IF v_epoch<>p_expected_epoch THEN
    RAISE EXCEPTION 'Drive ACL epoch conflict'
      USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"epoch"}';
  END IF;
  IF p_break THEN
    INSERT INTO public.drive_acl_breaks(space_id,node_id,created_by,expected_epoch)
    VALUES(v_space_id,p_node_id,p_actor_user_id,v_epoch) ON CONFLICT DO NOTHING;
    GET DIAGNOSTICS v_rows=ROW_COUNT;
  ELSE
    DELETE FROM public.drive_acl_breaks WHERE space_id=v_space_id AND node_id=p_node_id;
    GET DIAGNOSTICS v_rows=ROW_COUNT;
  END IF;
  IF v_rows=0 THEN
    RETURN jsonb_build_object('nodeId',p_node_id::text,'break',p_break,
      'epoch',v_epoch::text,'changed',false);
  END IF;
  SELECT * INTO v_bump FROM public.drive_acl_bump(
    v_space_id,'all',NULL,p_node_id,
    CASE WHEN p_break THEN 'inheritance_break' ELSE 'inheritance_resume' END);
  PERFORM public.drive_access_audit(p_actor_user_id,v_space_id,
    CASE WHEN p_break THEN 'acl.inheritance.break' ELSE 'acl.inheritance.resume' END,
    'node',p_node_id,NULL,jsonb_build_object('break',p_break),NULL,NULL);
  RETURN jsonb_build_object('nodeId',p_node_id::text,'break',p_break,
    'epoch',v_bump.epoch::text,'invalidationCursor',v_bump.invalidation_cursor::text,
    'changed',true);
END;
$$;

-- audit: EXEMPT Drive ACL mutation outside WP3 MUST classes; records drive_access_audit trail
CREATE OR REPLACE FUNCTION drive_acl_expire_due(
  p_space_id bigint,p_limit integer DEFAULT 500
) RETURNS integer LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE v_grant drive_acl_grants%ROWTYPE; v_count integer:=0; v_bump record;
  v_due public.drive_acl_grants[];
BEGIN
  IF p_limit NOT BETWEEN 1 AND 5000 THEN
    RAISE EXCEPTION 'invalid Drive ACL expiry limit' USING ERRCODE='BZ252',
      HINT='{"type":"drive_acl_invalid","field":"limit"}';
  END IF;
  PERFORM public.drive_tree_lock(p_space_id);
  PERFORM 1 FROM public.drive_acl_generations WHERE space_id=p_space_id FOR UPDATE;
  -- Lock the bounded grant batch before invalidating any bound artifacts.
  v_due := ARRAY(
    SELECT g FROM public.drive_acl_grants g
     WHERE space_id=p_space_id AND state='active' AND expires_at<=now()
     ORDER BY expires_at,id FOR UPDATE SKIP LOCKED LIMIT p_limit
  );
  FOREACH v_grant IN ARRAY v_due LOOP
    UPDATE public.drive_acl_grants SET state='expired' WHERE id=v_grant.id;
    IF v_grant.subject_kind='group' THEN
      SELECT * INTO v_bump FROM public.drive_acl_bump_group(
        p_space_id,v_grant.subject_group_id,v_grant.node_id,'expire');
    ELSE
      SELECT * INTO v_bump FROM public.drive_acl_bump(
        p_space_id,'user',v_grant.subject_user_id,v_grant.node_id,'expire');
    END IF;
    v_count:=v_count+1;
  END LOOP;
  FOREACH v_grant IN ARRAY v_due LOOP
    PERFORM public.drive_access_audit(v_grant.created_by,p_space_id,'acl.expire',
      'acl_grant',v_grant.id,jsonb_build_object('state','active'),
      jsonb_build_object('state','expired'),NULL,'automatic bounded expiry');
  END LOOP;
  RETURN v_count;
END;
$$;

-- audit: EXEMPT Drive ACL mutation outside WP3 MUST classes; records drive_access_audit trail
CREATE OR REPLACE FUNCTION drive_acl_migrate_folder_admins(
  p_actor_user_id bigint,p_space_id bigint,p_expected_epoch bigint
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE v_row public.drive_folder_admins%ROWTYPE; v_epoch bigint; v_migrated int:=0; v_dropped int:=0; v_bump record;
  v_key text; v_digest text;
  v_rows public.drive_folder_admins[] := '{}';
  v_stale boolean[] := '{}';
  v_index integer := 0;
BEGIN
  IF NOT public.drive_runtime_has_space_root_capability(
       p_actor_user_id,p_space_id,'manage_acl')
     OR NOT EXISTS(SELECT 1 FROM public.drive_spaces WHERE id=p_space_id
                    AND acl_mode='acl' AND chat_channel_id IS NULL AND meeting_id IS NULL) THEN
    RAISE EXCEPTION 'folder-admin migration forbidden'
      USING ERRCODE='BZ253',HINT='{"type":"drive_acl_forbidden"}';
  END IF;
  PERFORM public.drive_tree_lock(p_space_id);
  SELECT epoch INTO v_epoch FROM public.drive_acl_generations
   WHERE space_id=p_space_id FOR UPDATE;
  IF v_epoch<>p_expected_epoch THEN
    RAISE EXCEPTION 'Drive ACL epoch conflict'
      USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"epoch"}';
  END IF;
  FOR v_row IN SELECT fa.* FROM public.drive_folder_admins fa
    WHERE fa.space_id=p_space_id ORDER BY fa.node_id,fa.user_id FOR UPDATE
  LOOP
    v_rows := array_append(v_rows,v_row);
    v_stale := array_append(v_stale,NOT public.drive_user_has_space_access(v_row.user_id,p_space_id));
    IF v_stale[cardinality(v_stale)] THEN
      DELETE FROM public.drive_folder_admins
       WHERE node_id=v_row.node_id AND user_id=v_row.user_id;
      v_dropped:=v_dropped+1;
      CONTINUE;
    END IF;
    v_key:=format('folderadmin-migrate:%s:%s',v_row.node_id,v_row.user_id);
    v_digest:=encode(digest(v_key,'sha256'),'hex');
    INSERT INTO public.drive_acl_grants(
      space_id,node_id,subject_kind,subject_user_id,preset,capabilities,
      propagation,source,created_by,reason,idempotency_key,request_digest
    ) VALUES(p_space_id,v_row.node_id,'user',v_row.user_id,'folder_manager',
      public.drive_acl_preset_capabilities('folder_manager'),'subtree',
      'legacy_folder_admin',p_actor_user_id,'migrated legacy folder admin',v_key,v_digest)
    ON CONFLICT(space_id,idempotency_key) WHERE idempotency_key IS NOT NULL DO NOTHING;
    DELETE FROM public.drive_folder_admins
     WHERE node_id=v_row.node_id AND user_id=v_row.user_id;
    v_migrated:=v_migrated+1;
  END LOOP;
  IF v_migrated+v_dropped>0 THEN
    SELECT * INTO v_bump FROM public.drive_acl_bump(
      p_space_id,'all',NULL,NULL,'full_reconcile');
    v_epoch:=v_bump.epoch;
  END IF;
  -- Preserve audit order and payloads, after the final epoch bump.
  FOREACH v_row IN ARRAY v_rows LOOP
    v_index := v_index+1;
    IF v_stale[v_index] THEN
      PERFORM public.drive_access_audit(p_actor_user_id,p_space_id,'folderadmin.revoke',
        'node',v_row.node_id,jsonb_build_object('userId',v_row.user_id::text),NULL,
        NULL,'stale folder-admin dropped during ACL migration');
    ELSE
      PERFORM public.drive_access_audit(p_actor_user_id,p_space_id,'folderadmin.grant',
        'node',v_row.node_id,NULL,jsonb_build_object('userId',v_row.user_id::text,
        'source','legacy_folder_admin'),NULL,'migrated to scoped ACL grant');
    END IF;
  END LOOP;
  RETURN jsonb_build_object('spaceId',p_space_id::text,'migrated',v_migrated,
    'droppedStale',v_dropped,'epoch',v_epoch::text);
END;
$$;

-- Compatibility adapter for the historical ?folder= member endpoint.  In an
-- ACL-mode space its editor/viewer vocabulary becomes one scoped subtree
-- grant.  Replacement and revocation bump the same epoch/invalidation stream
-- as the native ACL API, so old clients cannot create untracked authority.
-- audit: EXEMPT Drive ACL mutation outside WP3 MUST classes; records drive_access_audit trail
CREATE OR REPLACE FUNCTION drive_acl_compat_folder_member_set(
  p_actor_user_id bigint,p_space_id bigint,p_folder_node_id bigint,
  p_grantee bigint,p_role text
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE
  v_preset text; v_preview jsonb; v_caps text[]; v_epoch bigint; v_old record;
  v_grant_id bigint; v_bump record; v_key text; v_digest text;
BEGIN
  IF p_role NOT IN ('viewer','editor') THEN
    RAISE EXCEPTION 'folder grants support viewer or editor'
      USING ERRCODE='BZ252',HINT='{"type":"drive_acl_invalid","field":"role"}';
  END IF;
  IF NOT EXISTS(SELECT 1 FROM public.drive_nodes n
                 WHERE n.id=p_folder_node_id AND n.space_id=p_space_id
                   AND n.kind='folder' AND n.deleted_at IS NULL) THEN
    RAISE EXCEPTION 'folder unavailable'
      USING ERRCODE='BZ253',HINT='{"type":"drive_acl_forbidden"}';
  END IF;
  v_preset:=p_role;
  v_preview:=public.drive_acl_grant_preview(
    p_actor_user_id,p_folder_node_id,'user',p_grantee,v_preset,NULL,
    'subtree',NULL,NULL,NULL,'legacy folder member compatibility');
  SELECT array_agg(capability ORDER BY array_position(
           public.drive_acl_capability_catalog(),capability)) INTO v_caps
    FROM jsonb_array_elements_text(v_preview->'capabilities') x(capability);

  PERFORM public.drive_tree_lock(p_space_id);
  SELECT epoch INTO v_epoch FROM public.drive_acl_generations
   WHERE space_id=p_space_id FOR UPDATE;
  -- The preview is UX evidence only.  Re-evaluate authority after the same
  -- tree/generation locks used by revoke so a stale manager cannot write.
  v_preview:=public.drive_acl_grant_preview(
    p_actor_user_id,p_folder_node_id,'user',p_grantee,v_preset,NULL,
    'subtree',NULL,NULL,NULL,'legacy folder member compatibility');
  SELECT * INTO v_old FROM public.drive_acl_grants
   WHERE node_id=p_folder_node_id AND subject_user_id=p_grantee
     AND source='compat_folder_member' AND state='active' FOR UPDATE;
  IF FOUND AND v_old.preset=v_preset AND v_old.capabilities=v_caps THEN
    RETURN jsonb_build_object('status','granted','grantId',v_old.id::text,
      'epoch',v_epoch::text,'replayed',true);
  END IF;
  IF FOUND THEN
    UPDATE public.drive_acl_grants SET state='revoked',revoked_by=p_actor_user_id,
      revoked_at=clock_timestamp(),reason='replaced by compatibility endpoint'
     WHERE id=v_old.id;
  END IF;
  v_key:=format('compat-folder:%s:%s:%s',p_folder_node_id,p_grantee,v_epoch+1);
  v_digest:=encode(digest(jsonb_build_object('nodeId',p_folder_node_id::text,
    'subjectId',p_grantee::text,'preset',v_preset,'epoch',v_epoch::text)::text,
    'sha256'),'hex');
  INSERT INTO public.drive_acl_grants(
    space_id,node_id,subject_kind,subject_user_id,preset,capabilities,
    propagation,source,created_by,reason,idempotency_key,request_digest
  ) VALUES(p_space_id,p_folder_node_id,'user',p_grantee,v_preset,v_caps,
    'subtree','compat_folder_member',p_actor_user_id,
    'legacy folder member compatibility',v_key,v_digest)
  RETURNING id INTO v_grant_id;
  SELECT * INTO v_bump FROM public.drive_acl_bump(
    p_space_id,'user',p_grantee,p_folder_node_id,'grant');
  PERFORM public.drive_access_audit(p_actor_user_id,p_space_id,'acl.grant',
    'acl_grant',v_grant_id,NULL,jsonb_build_object('nodeId',p_folder_node_id::text,
      'subjectId',p_grantee::text,'preset',v_preset,
      'source','compat_folder_member'),NULL,'compatibility endpoint');
  RETURN jsonb_build_object('status','granted','grantId',v_grant_id::text,
    'epoch',v_bump.epoch::text,'replayed',false);
END;
$$;

-- audit: EXEMPT Drive ACL mutation outside WP3 MUST classes; records drive_access_audit trail
CREATE OR REPLACE FUNCTION drive_acl_compat_folder_member_revoke(
  p_actor_user_id bigint,p_space_id bigint,p_folder_node_id bigint,p_grantee bigint
) RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE v_grant drive_acl_grants%ROWTYPE; v_bump record;
BEGIN
  IF NOT public.drive_runtime_has_node_capability(
       p_actor_user_id,p_folder_node_id,'manage_acl') THEN
    RAISE EXCEPTION 'folder grant unavailable'
      USING ERRCODE='BZ253',HINT='{"type":"drive_acl_forbidden"}';
  END IF;
  PERFORM public.drive_tree_lock(p_space_id);
  PERFORM 1 FROM public.drive_acl_generations
   WHERE space_id=p_space_id FOR UPDATE;
  IF NOT public.drive_runtime_has_node_capability(
       p_actor_user_id,p_folder_node_id,'manage_acl') THEN
    RAISE EXCEPTION 'folder grant unavailable'
      USING ERRCODE='BZ253',HINT='{"type":"drive_acl_forbidden"}';
  END IF;
  SELECT * INTO v_grant FROM public.drive_acl_grants
   WHERE space_id=p_space_id AND node_id=p_folder_node_id
     AND subject_user_id=p_grantee AND source='compat_folder_member'
     AND state='active' FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'folder grant not found'
      USING ERRCODE='BZ253',HINT='{"type":"drive_acl_forbidden"}';
  END IF;
  UPDATE public.drive_acl_grants SET state='revoked',revoked_by=p_actor_user_id,
    revoked_at=clock_timestamp(),reason='revoked by compatibility endpoint'
   WHERE id=v_grant.id;
  SELECT * INTO v_bump FROM public.drive_acl_bump(
    p_space_id,'user',p_grantee,p_folder_node_id,'revoke');
  PERFORM public.drive_access_audit(p_actor_user_id,p_space_id,'acl.revoke',
    'acl_grant',v_grant.id,jsonb_build_object('state','active'),
    jsonb_build_object('state','revoked'),NULL,'compatibility endpoint');
END;
$$;

-- Source: sql/reducers/drive_acl_mutation_guard.sql
-- Serialize an ACL-mode mutation's terminal authorization check against any
-- generation-changing revoke/downgrade.  The shared generation row is locked
-- before capabilities are evaluated: a revoke that committed first is seen by
-- the check, while a revoke that starts later waits for this transaction.
CREATE OR REPLACE FUNCTION drive_require_node_mutation_capability(
  p_user_id bigint,p_node_id bigint,p_capability text
) RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE v_space_id bigint; v_acl_mode text;
BEGIN
  SELECT n.space_id,s.acl_mode INTO v_space_id,v_acl_mode
    FROM public.drive_nodes n
    JOIN public.drive_spaces s ON s.id=n.space_id
   WHERE n.id=p_node_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Drive node not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"node not found"}';
  END IF;
  IF v_acl_mode='acl' THEN
    PERFORM public.drive_tree_lock(v_space_id);
    PERFORM 1 FROM public.drive_acl_generations
     WHERE space_id=v_space_id FOR SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Drive ACL generation not found'
        USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"spaceId"}';
    END IF;
  END IF;
  PERFORM public.drive_require_node_capability(
    p_user_id,p_node_id,p_capability);
END;
$$;

CREATE OR REPLACE FUNCTION drive_require_space_root_mutation_capability(
  p_user_id bigint,p_space_id bigint,p_capability text
) RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE v_acl_mode text;
BEGIN
  SELECT acl_mode INTO v_acl_mode FROM public.drive_spaces
   WHERE id=p_space_id;
  IF NOT FOUND THEN
    PERFORM public.drive_require_space_root_capability(
      p_user_id,p_space_id,p_capability);
    RETURN;
  END IF;
  IF v_acl_mode='acl' THEN
    PERFORM public.drive_tree_lock(p_space_id);
    PERFORM 1 FROM public.drive_acl_generations
     WHERE space_id=p_space_id FOR SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Drive ACL generation not found'
        USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"spaceId"}';
    END IF;
  END IF;
  PERFORM public.drive_require_space_root_capability(
    p_user_id,p_space_id,p_capability);
END;
$$;

-- Source: sql/reducers/drive_acl_revoke_bound_artifacts.sql
-- Revoke derived, user-bound artifacts after an ACL fact changes.  Candidate
-- rows are narrowed by principal and subtree, then CURRENT effective access
-- is rechecked so a widening mutation or a still-effective alternate grant
-- never destroys a valid watch/token/lease/upload authorization.
CREATE OR REPLACE FUNCTION drive_acl_revoke_bound_artifacts(
  p_space_id bigint,
  p_principal_kind text,
  p_principal_id bigint DEFAULT NULL,
  p_principal_group_id bigint DEFAULT NULL,
  p_anchor_node_id bigint DEFAULT NULL,
  p_reason text DEFAULT 'access_changed'
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE v_watches int:=0; v_locks int:=0; v_exports int:=0;
  v_leases int:=0; v_uploads int:=0;
BEGIN
  IF p_principal_kind NOT IN ('user','group','all') THEN
    RAISE EXCEPTION 'invalid invalidation principal' USING ERRCODE='BZ252',
      HINT='{"type":"drive_acl_invalid","field":"principal"}';
  END IF;

  PERFORM public.drive_tree_lock(p_space_id);
  WITH affected_nodes AS MATERIALIZED (
    SELECT n.id FROM public.drive_nodes n
     WHERE n.space_id=p_space_id AND (
       p_anchor_node_id IS NULL OR n.id IN (
         SELECT c.descendant_id FROM public.drive_node_closure c
          WHERE c.space_id=p_space_id AND c.ancestor_id=p_anchor_node_id))
  ), candidate_users AS MATERIALIZED (
    SELECT p_principal_id AS user_id WHERE p_principal_kind='user'
    UNION ALL
    SELECT m.user_id FROM public.directory_group_members m
     WHERE p_principal_kind='group' AND m.group_id=p_principal_group_id
  )
  DELETE FROM public.drive_watches w
   USING affected_nodes n
   WHERE w.node_id=n.id
     AND (p_principal_kind='all' OR w.user_id IN (SELECT user_id FROM candidate_users))
     AND NOT public.drive_runtime_has_node_capability(w.user_id,w.node_id,'read_metadata');
  GET DIAGNOSTICS v_watches=ROW_COUNT;

  WITH affected_nodes AS MATERIALIZED (
    SELECT n.id FROM public.drive_nodes n
     WHERE n.space_id=p_space_id AND (
       p_anchor_node_id IS NULL OR n.id IN (
         SELECT c.descendant_id FROM public.drive_node_closure c
          WHERE c.space_id=p_space_id AND c.ancestor_id=p_anchor_node_id))
  ), candidate_users AS MATERIALIZED (
    SELECT p_principal_id AS user_id WHERE p_principal_kind='user'
    UNION ALL SELECT m.user_id FROM public.directory_group_members m
     WHERE p_principal_kind='group' AND m.group_id=p_principal_group_id
  )
  DELETE FROM public.drive_file_locks l
   USING affected_nodes n
   WHERE l.node_id=n.id
     AND (p_principal_kind='all' OR l.user_id IN (SELECT user_id FROM candidate_users))
     AND NOT public.drive_runtime_has_node_capability(
       l.user_id,l.node_id,'modify_content');
  GET DIAGNOSTICS v_locks=ROW_COUNT;

  WITH affected_nodes AS MATERIALIZED (
    SELECT n.id FROM public.drive_nodes n
     WHERE n.space_id=p_space_id AND (
       p_anchor_node_id IS NULL OR n.id IN (
         SELECT c.descendant_id FROM public.drive_node_closure c
          WHERE c.space_id=p_space_id AND c.ancestor_id=p_anchor_node_id))
  ), candidate_users AS MATERIALIZED (
    SELECT p_principal_id AS user_id WHERE p_principal_kind='user'
    UNION ALL SELECT m.user_id FROM public.directory_group_members m
     WHERE p_principal_kind='group' AND m.group_id=p_principal_group_id
  )
  UPDATE public.drive_export_grants g SET
    revoked_at=clock_timestamp(),revoked_reason=left(COALESCE(p_reason,'access_changed'),200)
   FROM public.drive_file_versions v,affected_nodes n
   WHERE g.version_id=v.id AND v.file_node_id=n.id
     AND g.consumed_at IS NULL AND g.revoked_at IS NULL
     AND (p_principal_kind='all' OR g.grantee IN (SELECT user_id FROM candidate_users))
     AND NOT public.drive_runtime_has_node_capability(g.grantee,n.id,'download');
  GET DIAGNOSTICS v_exports=ROW_COUNT;

  WITH affected_nodes AS MATERIALIZED (
    SELECT n.id FROM public.drive_nodes n
     WHERE n.space_id=p_space_id AND (
       p_anchor_node_id IS NULL OR n.id IN (
         SELECT c.descendant_id FROM public.drive_node_closure c
          WHERE c.space_id=p_space_id AND c.ancestor_id=p_anchor_node_id))
  ), candidate_users AS MATERIALIZED (
    SELECT p_principal_id AS user_id WHERE p_principal_kind='user'
    UNION ALL SELECT m.user_id FROM public.directory_group_members m
     WHERE p_principal_kind='group' AND m.group_id=p_principal_group_id
  )
  UPDATE public.drive_access_use_leases l SET state='abandoned'
   FROM public.drive_acl_grants g,affected_nodes n
   WHERE l.grant_id=g.id AND g.node_id=n.id AND l.state='reserved'
     AND (p_principal_kind='all' OR l.user_id IN (SELECT user_id FROM candidate_users))
     AND NOT public.drive_runtime_has_node_capability(l.user_id,n.id,l.capability);
  GET DIAGNOSTICS v_leases=ROW_COUNT;

  WITH affected_nodes AS MATERIALIZED (
    SELECT n.id,n.kind FROM public.drive_nodes n
     WHERE n.space_id=p_space_id AND (
       p_anchor_node_id IS NULL OR n.id IN (
         SELECT c.descendant_id FROM public.drive_node_closure c
          WHERE c.space_id=p_space_id AND c.ancestor_id=p_anchor_node_id))
  ), candidate_users AS MATERIALIZED (
    SELECT p_principal_id AS user_id WHERE p_principal_kind='user'
    UNION ALL SELECT m.user_id FROM public.directory_group_members m
     WHERE p_principal_kind='group' AND m.group_id=p_principal_group_id
  )
  DELETE FROM public.drive_upload_authorizations a
   USING affected_nodes n
   WHERE a.target_node_id=n.id
     AND (p_principal_kind='all' OR a.user_id IN (SELECT user_id FROM candidate_users))
     AND NOT public.drive_runtime_has_node_capability(
       a.user_id,n.id,CASE WHEN n.kind='folder' THEN 'create_child' ELSE 'modify_content' END);
  GET DIAGNOSTICS v_uploads=ROW_COUNT;

  RETURN jsonb_build_object('watches',v_watches,'locks',v_locks,'exports',v_exports,
    'leases',v_leases,'uploads',v_uploads);
END;
$$;

-- Source: sql/reducers/drive_alarm_evaluate.sql
-- mailserver/sql/reducers/drive_alarm_evaluate.sql
-- Standalone worker transaction. Resolve global rules to the most-hit
-- space before ordering audit keys. Prefix matching treats only a trailing
-- star as special, never SQL wildcard characters.
CREATE OR REPLACE FUNCTION drive_alarm_action_matches(p_action TEXT, p_pattern TEXT) RETURNS boolean
LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN right(p_pattern, 1) = '*'
              THEN left(p_action, length(p_pattern) - 1) = left(p_pattern, length(p_pattern) - 1)
              ELSE p_action = p_pattern END;
$$;

CREATE OR REPLACE FUNCTION drive_alarm_evaluate() RETURNS INT AS $$
DECLARE
  v_fired INT := 0;
  v_rule RECORD;
BEGIN
  PERFORM public.work_queue_require_worker();
  FOR v_rule IN
    SELECT r.id, r.action_pattern, r.window_minutes, hit.space_id, hit.hits
      FROM drive_audit_alarms r
      CROSS JOIN LATERAL (
        SELECT a.space_id, sum(count(*)) OVER ()::bigint AS hits
          FROM drive_audit_log a
         WHERE (r.space_id IS NULL OR a.space_id = r.space_id)
           AND a.occurred_at > now() - make_interval(mins => r.window_minutes)
           AND a.action <> 'alarm.fire'
           AND drive_alarm_action_matches(a.action, r.action_pattern)
         GROUP BY a.space_id
         ORDER BY count(*) DESC, a.space_id LIMIT 1
      ) hit
     WHERE r.enabled AND hit.hits >= r.threshold
     ORDER BY hit.space_id, r.id
  LOOP
    -- Serialize the dedupe check with other evaluators. A global rule's
    -- locus may change, so check its receipt across all spaces.
    PERFORM pg_advisory_xact_lock(hashtext('drive_audit_' || v_rule.space_id::text));
    IF NOT EXISTS (
      SELECT 1 FROM drive_audit_log
       WHERE action = 'alarm.fire' AND target_type = 'alarm' AND target_id = v_rule.id
         AND occurred_at > now() - make_interval(mins => v_rule.window_minutes)
    ) THEN
      PERFORM drive_access_audit(NULL, v_rule.space_id, 'alarm.fire', 'alarm', v_rule.id,
                                 NULL, jsonb_build_object('pattern', v_rule.action_pattern,
                                                          'hits', v_rule.hits,
                                                          'windowMinutes', v_rule.window_minutes),
                                 NULL, 'threshold crossed');
      PERFORM app_notify('drive-alarm', json_build_object(
        'ruleId', v_rule.id, 'spaceId', v_rule.space_id, 'pattern', v_rule.action_pattern,
        'hits', v_rule.hits)::text);
      v_fired := v_fired + 1;
    END IF;
  END LOOP;
  RETURN v_fired;
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/drive_chunk_register.sql
-- mailserver/sql/reducers/drive_chunk_register.sql
-- Called by the chunk PUT handler AFTER the tmp→verify→promote (§3.3). Content
-- plane only: NOT a notify/journal/audit site. ref_count is untouched (G7
-- triggers own it); the claim is this user's proof-of-possession (I-4).
--
-- SECURITY DEFINER + worker-owned (apply_worker_ownership): this reducer FULLY
-- authorizes on its own through drive_chunk_upload_require, which is also the
-- HTTP handler's pre-storage authorization choke. It gates BZ139 (no
-- membership) / BZ140 (guest account or not manager/editor) before any write. It
-- must run as setjoin_worker so its drive_chunks INSERT does not trip
-- drive_chunks_insert's WITH CHECK under FORCE-RLS. The 2026-07-16 fresh-VM
-- gate found chat/drive attachment upload 500ing here for DERIVED members
-- (chat/meeting-bound spaces carry no drive_space_members row, and the
-- policy's own drive_spaces enumeration is RLS-filtered): the two call sites
-- had DIVERGED — the meet recording ingest (worker_recordings.go) already
-- runs this on the BYPASSRLS worker pool and worked, while the putChunk
-- handler ran it as the constrained setjoin_app and hit the wall. DEFINER
-- unifies them (the chat_space_ensure pattern, plan Decision Audit #6). The
-- drive_chunks RLS INSERT policy remains as pure defense-in-depth.
CREATE OR REPLACE FUNCTION drive_chunk_upload_require(
  p_user_id BIGINT, p_space_id BIGINT
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE v_role TEXT; v_classification TEXT; v_acl_mode TEXT;
BEGIN
  IF public.drive_member_role(p_space_id,p_user_id) IS NULL THEN
    RAISE EXCEPTION 'space not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"space not found"}';
  END IF;
  PERFORM public.drive_tree_lock(p_space_id);
  SELECT s.classification,s.acl_mode,public.drive_member_role(s.id,p_user_id)
    INTO v_classification,v_acl_mode,v_role
    FROM public.drive_spaces s
   WHERE s.id = p_space_id
     FOR SHARE;
  IF NOT FOUND OR v_role IS NULL THEN
    RAISE EXCEPTION 'space not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"space not found"}';
  END IF;
  IF v_acl_mode='acl' THEN
    RAISE EXCEPTION 'ACL-mode upload requires target and epoch binding'
      USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"uploadBinding"}';
  END IF;
  -- Guestgate must allow the chunk PUT shape because attachment reads use the
  -- same content-addressed rail, but Guest G4 grants no mutation authority.
  -- Keep this independent of the derived role: a guest meeting host retains
  -- the locked host→manager read/governance mapping without gaining a route to
  -- manufacture upload claims or orphan canonical objects.
  IF public.is_guest_account(p_user_id) OR v_role NOT IN ('manager','editor') THEN
    RAISE EXCEPTION 'editor role required' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"editor role required"}';
  END IF;
  RETURN CASE WHEN v_classification = 'regular' THEN 'g' ELSE 's' || p_space_id END;
END;
$$;

CREATE OR REPLACE FUNCTION drive_chunk_register(
  p_user_id BIGINT, p_space_id BIGINT, p_sha256 TEXT, p_size INT
) RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE v_scope TEXT;
BEGIN
  v_scope := public.drive_chunk_upload_require(p_user_id, p_space_id);
  IF p_sha256 !~ '^[0-9a-f]{64}$' OR p_size IS NULL OR p_size < 1 OR p_size > 4194304 THEN
    RAISE EXCEPTION 'invalid chunk' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"sha256 must be 64 hex chars, size 1..4194304"}';
  END IF;
  -- Re-entrant when CommitStagedChunk already holds it; load-bearing for any
  -- direct reducer caller so GC cannot consume a stale queue verdict while a
  -- new claim is being written.
  PERFORM pg_advisory_xact_lock(hashtextextended(
    'drive-chunk:' || v_scope || ':' || p_sha256, 0));
  INSERT INTO drive_chunks (scope_key, sha256, size_bytes, ref_count, storage_ref)
  VALUES (v_scope, p_sha256, p_size, 0, 'drive/' || v_scope || '/' || p_sha256)
  ON CONFLICT (scope_key, sha256) DO NOTHING;
  INSERT INTO drive_upload_claims (scope_key, sha256, user_id)
  VALUES (v_scope, p_sha256, p_user_id)
  ON CONFLICT (scope_key, sha256, user_id) DO UPDATE SET claimed_at = now();
  -- A prior version deletion may already have queued this zero-ref row. A
  -- fresh claim makes that queued verdict stale; the maintenance sweep will
  -- enqueue it again after the seven-day claim window if no version consumes
  -- the upload. This delete runs under the same per-chunk advisory lock as the
  -- canonical promote in Go, so GC cannot erase a just-accepted retry.
  DELETE FROM drive_chunk_gc_queue
   WHERE scope_key = v_scope AND sha256 = p_sha256;
END;
$$;

CREATE OR REPLACE FUNCTION drive_chunk_register_bound(
  p_user_id bigint,p_space_id bigint,p_target_node_id bigint,
  p_expected_epoch bigint,p_sha256 text,p_size integer
) RETURNS text LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE v_scope text; v_kind text; v_classification text; v_epoch bigint;
  v_created timestamptz;
BEGIN
  IF public.is_guest_account(p_user_id) OR NOT EXISTS (
    SELECT 1 FROM public.drive_nodes n
     WHERE n.id=p_target_node_id AND n.space_id=p_space_id
       AND n.deleted_at IS NULL AND n.purged_at IS NULL
       AND public.drive_runtime_has_node_capability(p_user_id,n.id,
         CASE WHEN n.kind='folder' THEN 'create_child' ELSE 'modify_content' END)
  ) THEN
    RAISE EXCEPTION 'ACL upload binding is stale or forbidden'
      USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"uploadBinding"}';
  END IF;
  PERFORM public.drive_tree_lock(p_space_id);
  SELECT g.epoch INTO v_epoch FROM public.drive_acl_generations g
   WHERE g.space_id=p_space_id FOR SHARE;
  SELECT n.kind,s.classification
    INTO v_kind,v_classification
    FROM public.drive_nodes n
    JOIN public.drive_spaces s ON s.id=n.space_id
   WHERE n.id=p_target_node_id AND n.space_id=p_space_id
     AND n.deleted_at IS NULL AND n.purged_at IS NULL AND s.acl_mode='acl'
   FOR SHARE OF n,s;
  IF NOT FOUND OR v_epoch IS NULL OR v_epoch IS DISTINCT FROM p_expected_epoch
     OR public.is_guest_account(p_user_id)
     OR NOT public.drive_runtime_has_node_capability(
       p_user_id,p_target_node_id,
       CASE WHEN v_kind='folder' THEN 'create_child' ELSE 'modify_content' END) THEN
    RAISE EXCEPTION 'ACL upload binding is stale or forbidden'
      USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"uploadBinding"}';
  END IF;
  IF p_sha256!~'^[0-9a-f]{64}$' OR p_size NOT BETWEEN 1 AND 4194304 THEN
    RAISE EXCEPTION 'invalid chunk' USING ERRCODE='BZ252',
      HINT='{"type":"drive_acl_invalid","field":"chunk"}';
  END IF;
  v_scope:=CASE WHEN v_classification='regular' THEN 'g' ELSE 's'||p_space_id END;
  PERFORM pg_advisory_xact_lock(hashtextextended(
    'drive-chunk:'||v_scope||':'||p_sha256,0));
  INSERT INTO public.drive_chunks(scope_key,sha256,size_bytes,ref_count,storage_ref)
  VALUES(v_scope,p_sha256,p_size,0,'drive/'||v_scope||'/'||p_sha256)
  ON CONFLICT(scope_key,sha256) DO NOTHING;
  INSERT INTO public.drive_upload_claims(scope_key,sha256,user_id)
  VALUES(v_scope,p_sha256,p_user_id)
  ON CONFLICT(scope_key,sha256,user_id) DO UPDATE SET claimed_at=now();
  v_created:=clock_timestamp();
  INSERT INTO public.drive_upload_authorizations(
    scope_key,sha256,user_id,space_id,target_node_id,acl_epoch,created_at,expires_at
  ) VALUES(v_scope,p_sha256,p_user_id,p_space_id,p_target_node_id,v_epoch,
    v_created,v_created+interval '24 hours')
  ON CONFLICT(scope_key,sha256,user_id,target_node_id) DO UPDATE SET
    acl_epoch=EXCLUDED.acl_epoch,created_at=EXCLUDED.created_at,
    expires_at=EXCLUDED.expires_at;
  DELETE FROM public.drive_chunk_gc_queue
   WHERE scope_key=v_scope AND sha256=p_sha256;
  RETURN v_scope;
END;
$$;

-- Source: sql/reducers/drive_export_approval_decide.sql
-- mailserver/sql/reducers/drive_export_approval_decide.sql
-- drive.export applies the reviewed export under the same elevated authority
-- as drive_folder_member_grant.
-- SECURITY DEFINER, owned by setjoin_worker (BYPASSRLS) via the V115-genre DO
-- block footer below. The approver is virtually never a space member, so an
-- INVOKER-rights run would fail: drive_export_grants' INSERT is fine (minted_by
-- = the approver = current user), but nothing here relies on approver
-- membership to be correct — the footer exists because setjoin_owner (the
-- migration-loading role) is NOBYPASSRLS and FORCE binds owners too (P1 Locked
-- resolution R1), so a DEFINER function left un-ALTER'd runs under whatever
-- role loaded it, not a BYPASSRLS identity. Authorization is entirely
-- approval_decide's SoD/approver-auth (BZ106/107/108); every statement below
-- is scoped by the request row's OWN payload — nothing here reads a
-- caller-supplied id beyond p_request_id/p_actor, both bound by approval_decide.
-- G2: expires_at = now() (DECIDE time) + payload ttl_minutes — a request aged
-- past its original TTL still yields a live grant on approval.
-- audit: EXEMPT ACL mutation on owned Drive objects; carries drive_access_audit trail
CREATE OR REPLACE FUNCTION drive_export_approval_decide(
  p_request_id bigint,
  p_actor      bigint,
  p_decision   text,
  p_comment    text
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  v_status text;
  v_space_id bigint;
  v_req    record;
BEGIN
  -- approval_decide takes the global audit lock. Reserve the reviewed
  -- space first, then verify that the locked decision still names it.
  SELECT (r.payload->>'space_id')::bigint INTO v_space_id
    FROM public.approval_requests r
   WHERE r.id=p_request_id AND r.consumer_type='drive.export' AND r.status='pending'
     AND ((r.approver_kind='user' AND r.approver_ref=p_actor)
       OR (r.approver_kind='role_group' AND EXISTS (
         SELECT 1 FROM public.admin_role_assignments a
          WHERE a.user_id=p_actor AND a.role_group_id=r.approver_ref)));
  IF FOUND THEN PERFORM public.drive_tree_lock(v_space_id); END IF;
  v_status := approval_decide(p_request_id, p_actor, p_decision, p_comment);

  SELECT requester_user_id, payload INTO v_req
    FROM public.approval_requests
   WHERE id = p_request_id AND consumer_type = 'drive.export'
     AND (payload->>'space_id')::bigint = v_space_id
     AND status = v_status AND decided_by_user_id = p_actor;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'approval request does not match drive.export' USING ERRCODE = 'BZ108';
  END IF;

  IF v_status = 'approved' THEN
    INSERT INTO drive_export_grants
      (version_id, space_id, grantee, action, token_hash, approval_id, minted_by, expires_at)
    VALUES ((v_req.payload->>'version_id')::bigint,
            (v_req.payload->>'space_id')::bigint,
            v_req.requester_user_id,
            v_req.payload->>'action',
            v_req.payload->>'token_hash',
            p_request_id,
            p_actor,
            now() + ((v_req.payload->>'ttl_minutes')::int || ' minutes')::interval);  -- G2

    UPDATE public.approval_requests ar SET status = 'applied'
     WHERE ar.id = p_request_id AND ar.consumer_type = 'drive.export'
       AND ar.status = 'approved' AND ar.decided_by_user_id = p_actor;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'approval was not applied' USING ERRCODE = 'BZ108';
    END IF;
    PERFORM drive_access_audit(p_actor, (v_req.payload->>'space_id')::bigint, 'export.approve',
                               'version', (v_req.payload->>'version_id')::bigint,
                               NULL, jsonb_build_object('request_id', p_request_id,
                                                        'action', v_req.payload->>'action'),
                               NULL, p_comment);
    RETURN 'applied';
  END IF;

  PERFORM drive_access_audit(p_actor, (v_req.payload->>'space_id')::bigint, 'export.deny',
                             'version', (v_req.payload->>'version_id')::bigint,
                             NULL, jsonb_build_object('request_id', p_request_id), NULL, p_comment);
  RETURN v_status;
END;
$$;

-- Source: sql/reducers/drive_export_consume.sql
-- mailserver/sql/reducers/drive_export_consume.sql
-- Single-use consume: one UPDATE matches grantee+unconsumed+unexpired (+ not
-- WORM-pending on gxp) and flips consumed_at atomically (no TOCTOU). SECURITY
-- INVOKER: the grantee consumes their OWN grant row under RLS
-- (drive_export_grants_consume: grantee = current user) — no escalation
-- needed, unlike the decide wrapper. ALL failure modes are the opaque BZ146
-- (unknown/expired/consumed/wrong-grantee — deliberately indistinguishable),
-- EXCEPT the transient WORM-pending case, distinguished as retryable BZ145
-- (G1 belt-and-braces: a grant approved BEFORE a WORM apply failure surfaced
-- still may not release bytes while the version's lock is pending — the
-- grant stays unconsumed and the caller retries after the worker clears it).
CREATE OR REPLACE FUNCTION drive_export_consume(
  p_user_id    bigint,
  p_token_hash text
) RETURNS jsonb AS $$
DECLARE
  v_grant record;
  v_space_id bigint;
BEGIN
  IF p_token_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'export grant invalid' USING ERRCODE = 'BZ146',
      HINT = '{"type":"invalidGrant","detail":"token malformed"}';
  END IF;

  SELECT g.space_id INTO v_space_id FROM public.drive_export_grants g
   WHERE g.token_hash = p_token_hash AND g.grantee = p_user_id
     AND g.consumed_at IS NULL AND g.revoked_at IS NULL AND g.expires_at > now();
  IF NOT FOUND THEN
    RAISE EXCEPTION 'export grant invalid' USING ERRCODE = 'BZ146',
      HINT = '{"type":"invalidGrant","detail":"grant unknown, expired, consumed, or not yours"}';
  END IF;
  PERFORM public.drive_tree_lock(v_space_id);

  SELECT g.id, g.version_id, g.space_id, g.action INTO v_grant
    FROM drive_export_grants g
    JOIN drive_spaces s ON s.id = g.space_id AND s.id = v_space_id
    JOIN drive_file_versions v ON v.id=g.version_id
   WHERE g.token_hash = p_token_hash AND g.grantee = p_user_id
     AND g.consumed_at IS NULL AND g.revoked_at IS NULL AND g.expires_at > now()
     AND public.drive_runtime_has_node_capability(
           p_user_id,v.file_node_id,'download')
     AND (s.classification <> 'gxp' OR NOT EXISTS (
            SELECT 1 FROM drive_version_chunks vc
              JOIN drive_chunks c ON (c.scope_key, c.sha256) = (vc.scope_key, vc.chunk_sha256)
             WHERE vc.version_id = g.version_id AND vc.stream = 'content'
               AND c.worm_pending))
     FOR UPDATE OF g;
  IF NOT FOUND THEN
    -- Distinguish ONLY the transient worm-pending case (retryable 409),
    -- opaquely BZ146 otherwise. Re-probe without the pending clause:
    IF EXISTS (SELECT 1 FROM drive_export_grants g
                JOIN drive_file_versions v ON v.id=g.version_id
                WHERE g.token_hash = p_token_hash AND g.grantee = p_user_id
                  AND g.consumed_at IS NULL AND g.revoked_at IS NULL AND g.expires_at > now()
                  AND public.drive_runtime_has_node_capability(
                    p_user_id,v.file_node_id,'download')) THEN
      RAISE EXCEPTION 'version WORM lock pending' USING ERRCODE = 'BZ145',
        HINT = '{"type":"immutable","detail":"export blocked until the retention lock is applied"}';
    END IF;
    RAISE EXCEPTION 'export grant invalid' USING ERRCODE = 'BZ146',
      HINT = '{"type":"invalidGrant","detail":"grant unknown, expired, consumed, or not yours"}';
  END IF;

  UPDATE drive_export_grants SET consumed_at = now() WHERE id = v_grant.id AND grantee = p_user_id AND space_id = v_space_id;

  PERFORM drive_access_audit(p_user_id, v_grant.space_id,
                             CASE v_grant.action WHEN 'print' THEN 'export.print' ELSE 'export.download' END,
                             'version', v_grant.version_id, NULL,
                             jsonb_build_object('grant_id', v_grant.id), NULL, NULL);
  RETURN jsonb_build_object('versionId', v_grant.version_id, 'action', v_grant.action,
                            'spaceId', v_grant.space_id);
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY INVOKER;

-- Source: sql/reducers/drive_export_request.sql
-- mailserver/sql/reducers/drive_export_request.sql
-- drive_export_request: request a download/print of a version (spec §6.4, §9.2).
-- Policy 'allow' → mint a single-use grant NOW (expires_at = now()+ttl).
-- Policy 'approval' (ALWAYS on gxp — hard floor, skip policies ignored) → route
-- through the engine seam; the grant is minted by drive_export_approval_decide
-- at DECIDE time (G2). WORM-pending version → BZ145 (G1: export blocked while
-- pending). All failure modes for bad version/membership are BZ139 (no oracle).
--
-- GxP export and print always require approval. If no mandatory policy
-- matches, resolve the requester's manager or configured default approver
-- and create a pending request.
CREATE OR REPLACE FUNCTION drive_export_request(
  p_user_id     bigint,
  p_version_id  bigint,
  p_action      text,
  p_token_hash  text,
  p_ttl_minutes int DEFAULT 60
) RETURNS jsonb AS $$
DECLARE
  v_space_id  bigint;
  v_space     drive_spaces%ROWTYPE;
  v_policy    jsonb;
  v_mode      text;
  v_match     record;
  v_resolved  record;
  v_grant_id  bigint;
  v_req_id    bigint;
BEGIN
  IF p_action NOT IN ('download','print') THEN
    RAISE EXCEPTION 'invalid export action' USING ERRCODE = 'BZ141',
      HINT = '{"type":"invalidArguments","detail":"action must be download or print"}';
  END IF;
  IF p_token_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'invalid token hash' USING ERRCODE = 'BZ141',
      HINT = '{"type":"invalidArguments","detail":"token_hash must be a sha256 hex digest"}';
  END IF;
  IF p_ttl_minutes IS NULL OR p_ttl_minutes NOT BETWEEN 1 AND 10080 THEN
    RAISE EXCEPTION 'invalid ttl' USING ERRCODE = 'BZ141',
      HINT = '{"type":"invalidArguments","detail":"ttl_minutes must be 1..10080"}';
  END IF;

  SELECT v.space_id INTO v_space_id FROM public.drive_file_versions v
   WHERE v.id = p_version_id
     AND public.drive_runtime_has_node_capability(p_user_id,v.file_node_id,'download');
  IF NOT FOUND THEN
    RAISE EXCEPTION 'not found' USING ERRCODE = 'BZ139',
      HINT = '{"type":"notFound","detail":"version not found"}';
  END IF;
  PERFORM public.drive_tree_lock(v_space_id);

  -- R1: version + space resolved THROUGH the caller's membership in one statement.
  SELECT s.* INTO v_space
    FROM drive_file_versions v
    JOIN drive_spaces s ON s.id = v.space_id AND s.id = v_space_id
   WHERE v.id = p_version_id
     AND public.drive_runtime_has_node_capability(
       p_user_id,v.file_node_id,'download');
  IF NOT FOUND THEN
    RAISE EXCEPTION 'not found' USING ERRCODE = 'BZ139',
      HINT = '{"type":"notFound","detail":"version not found"}';
  END IF;

  -- G1: export blocked while any of THIS version's chunks awaits its object lock.
  IF v_space.classification = 'gxp' AND EXISTS (
       SELECT 1 FROM drive_version_chunks vc
         JOIN drive_chunks c ON (c.scope_key, c.sha256) = (vc.scope_key, vc.chunk_sha256)
        WHERE vc.version_id = p_version_id AND vc.stream = 'content'
          AND c.worm_pending) THEN
    RAISE EXCEPTION 'version WORM lock pending' USING ERRCODE = 'BZ145',
      HINT = '{"type":"immutable","detail":"export blocked until the retention lock is applied"}';
  END IF;

  v_policy := drive_policy_resolve(v_space.id);
  v_mode := CASE p_action WHEN 'download' THEN v_policy->>'export' ELSE v_policy->>'print' END;

  IF v_mode = 'allow' AND v_space.classification <> 'gxp' THEN
    INSERT INTO drive_export_grants (version_id, space_id, grantee, action, token_hash, minted_by, expires_at)
    VALUES (p_version_id, v_space.id, p_user_id, p_action, p_token_hash, p_user_id,
            now() + (p_ttl_minutes || ' minutes')::interval)
    RETURNING id INTO v_grant_id;
    PERFORM drive_access_audit(p_user_id, v_space.id, 'export.request', 'version', p_version_id,
                               NULL, jsonb_build_object('action', p_action, 'granted', true), NULL, NULL);
    RETURN jsonb_build_object('status', 'granted', 'grantId', v_grant_id);
  END IF;

  -- Approval path (gxp always lands here — §9.2 hard-codes export/print 'approval').
  SELECT * INTO v_match FROM approval_match_policies('drive.export',
    jsonb_build_object('classification', v_space.classification,
                       'action', p_action, 'space_id', v_space.id));
  IF v_match.required THEN
    SELECT * INTO v_resolved FROM approval_resolve_approver(p_user_id, v_match.approver_spec);
  ELSE
    -- Fail-closed: no policy (or only skip policies) may NEVER open a gxp export.
    -- Resolve the requester's manager chain / default approver instead (I-7).
    SELECT * INTO v_resolved FROM approval_resolve_approver(p_user_id, '{"kind":"manager"}'::jsonb);
  END IF;
  -- approval_resolve_approver is fail-closed (never raises; falls back to
  -- approval.default_approver_user_id). A 'skip' terminal is ignored on gxp by
  -- the same fail-closed manager re-resolution:
  IF v_resolved.skip THEN
    SELECT * INTO v_resolved FROM approval_resolve_approver(p_user_id, '{"kind":"manager"}'::jsonb);
  END IF;

  v_req_id := approval_request_create(
    'drive.export', p_user_id,
    format('Drive export: version %s (%s)', p_version_id, p_action),
    jsonb_build_object('version_id', p_version_id, 'action', p_action,
                       'space_id', v_space.id, 'token_hash', p_token_hash,
                       'ttl_minutes', p_ttl_minutes),
    v_match.winner_policy_id, v_resolved.kind, v_resolved.ref,
    coalesce((SELECT (value)::int FROM system_config WHERE key = 'approval.request_ttl_minutes'), 2880));

  PERFORM drive_access_audit(p_user_id, v_space.id, 'export.request', 'version', p_version_id,
                             NULL, jsonb_build_object('action', p_action, 'granted', false,
                                                      'request_id', v_req_id), NULL, NULL);
  RETURN jsonb_build_object('status', 'pending', 'requestId', v_req_id);
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY INVOKER;

-- Source: sql/reducers/drive_file_unlock.sql
-- mailserver/sql/reducers/drive_file_unlock.sql
-- Holder releases their own lock, or an authorized break (LR-4: space
-- manager OR subtree folder-admin OR a drive.manage admin -- always audited
-- lock.break + the holder notified). SECURITY DEFINER (LR-12): the RLS
-- DELETE policy on drive_file_locks is own-row OR manager OR expired+member
-- -- folder-admin/drive.manage break must cross that, so this reducer
-- re-checks its own authority rather than relying on the policy.
CREATE OR REPLACE FUNCTION drive_file_unlock(
  p_user_id bigint, p_node_id bigint, p_break boolean DEFAULT false
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE v_lock drive_file_locks%ROWTYPE; v_space bigint; v_authorized boolean;
BEGIN
  SELECT * INTO v_lock FROM public.drive_file_locks WHERE node_id = p_node_id;
  IF NOT FOUND THEN RETURN; END IF;
  IF v_lock.user_id IS DISTINCT FROM p_user_id AND NOT (
       p_break IS TRUE AND (public.drive_runtime_has_node_capability(p_user_id,p_node_id,'manage_acl')
         OR public.drive_has_admin_perm(p_user_id,'drive.manage')) IS TRUE) THEN
    RAISE EXCEPTION 'lock held by another user' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"lock is held by another user"}';
  END IF;
  v_space := v_lock.space_id;
  PERFORM public.drive_tree_lock(v_space);
  SELECT * INTO v_lock FROM public.drive_file_locks
   WHERE node_id = p_node_id AND space_id = v_space FOR UPDATE;
  IF NOT FOUND THEN
    RETURN;   -- idempotent: unlock on an already-unlocked file is a no-op (viewer-close race)
  END IF;

  IF v_lock.user_id = p_user_id THEN
    DELETE FROM drive_file_locks WHERE node_id = p_node_id AND space_id = v_space AND user_id = v_lock.user_id;
    PERFORM drive_access_audit(p_user_id, v_space, 'lock.release', 'node', p_node_id,
      NULL, jsonb_build_object('mode', v_lock.mode), NULL, NULL);
  ELSIF p_break THEN
    v_authorized := public.drive_runtime_has_node_capability(
                      p_user_id,p_node_id,'manage_acl')
                 OR drive_has_admin_perm(p_user_id, 'drive.manage');
    IF v_authorized IS NOT TRUE THEN
      RAISE EXCEPTION 'insufficient role to break lock' USING ERRCODE='BZ140',
        HINT='{"type":"forbidden","detail":"manager, subtree folder-admin, or drive.manage required to break a lock"}';
    END IF;
    DELETE FROM drive_file_locks WHERE node_id = p_node_id AND space_id = v_space AND user_id = v_lock.user_id;
    PERFORM drive_access_audit(p_user_id, v_space, 'lock.break', 'node', p_node_id,
      NULL, jsonb_build_object('mode', v_lock.mode, 'holderId', v_lock.user_id), NULL, NULL);
    -- Fan-out (Task 8): best-effort, never unwinds the break.
    BEGIN
      PERFORM drive_notify_event('lock.break', p_user_id, v_space, p_node_id, NULL, v_lock.user_id);
    EXCEPTION WHEN OTHERS THEN NULL;
    END;
  ELSE
    RAISE EXCEPTION 'lock held by another user' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"lock is held by another user"}';
  END IF;

  PERFORM app_notify('drive', json_build_object('spaceId', v_space,
    'kind', 'lock', 'nodeId', p_node_id)::text);
END;
$$;

-- Source: sql/reducers/drive_meet_history_emit.sql
-- mailserver/sql/reducers/drive_meet_history_emit.sql
-- The MEET Drive-History emitter's owning Drive authority (the named M4/M1
-- follow-up: "Drive History events" — mailserver/internal/meet/DOX.md's
-- linkage note and retired-docs:verification/2026-09-19-old5-wave4.md).
--
-- WHY A DRIVE REDUCER: the only Drive-side history surfaces are
-- drive_audit_log (V114 §9.3 — the per-space TAMPER-EVIDENT CHAIN, checksum
-- in after_state, "maintained exclusively by Drive's own reducers") and the
-- drive_changes feed. A meet-side writer appending into Drive's chain is the
-- second-coordinator move the MEET plan forbids. So the ingest lives HERE,
-- in Drive's reducer lane, and appends THROUGH drive_access_audit — the
-- owning chain writer — while meet (internal/meet/drive_history_emitter.go's
-- worker leg) only CALLS it at the three frozen lifecycle points. Meet
-- contributes ordered human events; Drive History stays the sole timeline
-- owner.
--
-- CLOSED CONTRACT (restraint): exactly three lifecycle points emit, one
-- chain entry per meet fact, never rewritten:
--   · 'recording.stopped'      → action 'meet.recording.stopped'
--     (rec_state='stopped'; attaches to the package's ready export
--     node/version — a package that never exported has NO Drive home and is
--     truthfully receipted 'absent', never synthesized into a chain).
--   · 'annotation.committed'   → action 'meet.annotation.committed'
--     (a V267 ledger row; attaches to the session's pinned node/version).
--   · 'presentation.pinned'    → action 'meet.presentation.pinned'
--     (the V265 session's pinned source identity; attaches to it).
-- No bulk backfill, no second coordinator, no changes to M0–M4 behavior:
-- the emitter is observational (nothing in meet reads these receipts).
--
-- IDEMPOTENCE: a per-fact advisory xact lock serializes concurrent emits
-- (the hashtext genre of drive_access_audit's per-space lock); the V269
-- receipt ledger's UNIQUE (source_kind, source_id) is the durable belt. A
-- replay returns the committed receipt verbatim (replayed:true) — a retried
-- emit can never mint a second chain entry. The chain append and the
-- receipt land in ONE transaction: a crash between them rolls both back,
-- so the worker's next tick re-emits cleanly.
--
-- The SECURITY DEFINER runs as setjoin_worker so drive_access_audit sees
-- the whole chain under FORCE RLS. EXECUTE is revoked from PUBLIC. Refusals: BZ276 = unknown source
-- kind (closed catalog); BZ272 = unknown meet fact (the indistinguishable
-- not-found — the annotation-read convention for foreign/absent ids).
CREATE OR REPLACE FUNCTION drive_meet_history_emit(
  p_source_kind text,
  p_source_id   bigint
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  v_action    text;
  v_meeting   bigint;
  v_recording bigint;
  v_actor     bigint;
  v_node      bigint;
  v_version   bigint;
  v_space     bigint;
  v_seq       bigint;
  v_ref       text;
  v_sha       text;
  v_bytes     integer;
  v_status    text;
  v_after     jsonb;
  v_notes     text;
  v_audit_id  bigint;
  v_existing  drive_meet_history_events%ROWTYPE;
BEGIN
  -- The closed source-kind catalog → its audit action. Anything else is
  -- BZ276 (the argument-guard code the meet lane maps to
  -- presentation-invalid-arguments; the Go caller only logs this).
  v_action := CASE p_source_kind
                WHEN 'recording.stopped'    THEN 'meet.recording.stopped'
                WHEN 'annotation.committed' THEN 'meet.annotation.committed'
                WHEN 'presentation.pinned'  THEN 'meet.presentation.pinned'
              END;
  IF v_action IS NULL THEN
    RAISE EXCEPTION 'unknown meet history source kind %', p_source_kind
      USING ERRCODE='BZ276',
            HINT='{"type":"unprocessable","detail":"sourceKind"}';
  END IF;
  IF p_source_id IS NULL OR p_source_id < 1 THEN
    RAISE EXCEPTION 'meet history source id must be a positive fact id'
      USING ERRCODE='BZ276',
            HINT='{"type":"unprocessable","detail":"sourceId"}';
  END IF;

  -- One emit per fact at a time; the receipt check below is race-free under
  -- it, so a double emit can never double-append (the chain stays one
  -- entry per fact even under concurrent worker ticks).
  PERFORM pg_advisory_xact_lock(
    hashtext('drive_meet_history_emit:' || p_source_kind || ':' || p_source_id::text));

  SELECT * INTO v_existing
    FROM drive_meet_history_events
   WHERE source_kind = p_source_kind AND source_id = p_source_id;
  IF FOUND THEN
    RETURN jsonb_build_object(
      'status', v_existing.state,
      'replayed', TRUE,
      'spaceId', v_existing.space_id,
      'driveNodeId', v_existing.drive_node_id,
      'driveVersionId', v_existing.drive_version_id,
      'auditId', v_existing.audit_id,
      'action', v_existing.audit_action);
  END IF;

  -- Resolve the fact + its Drive attachment from COMMITTED meet state
  -- (never request-owned identity — the R2 posture). Every arm below reads
  -- the surfaces the meet reducers own; this function writes nothing on the
  -- meet side.
  IF p_source_kind = 'recording.stopped' THEN
    SELECT r.meeting_id, r.started_by, r.id
      INTO v_meeting, v_actor, v_recording
      FROM meeting_semantic_recordings r
     WHERE r.id = p_source_id AND r.rec_state = 'stopped';
    IF NOT FOUND THEN
      RAISE EXCEPTION 'meet recording % is not a stopped package', p_source_id
        USING ERRCODE='BZ272', HINT='{"type":"notFound"}';
    END IF;
    -- The attachment: the package's ready export — the rendition bound into
    -- Drive. No ready export (or its node row is gone) ⇒ no Drive home ⇒
    -- truthful 'absent' receipt (never a synthesized chain entry, never a
    -- retry-forever).
    SELECT e.drive_node_id, e.drive_version_id
      INTO v_node, v_version
      FROM meeting_semantic_exports e
     WHERE e.recording_id = p_source_id AND e.state = 'ready'
     ORDER BY e.generation DESC
     LIMIT 1;
    IF v_node IS NULL OR NOT EXISTS (
         SELECT 1 FROM drive_nodes n WHERE n.id = v_node) THEN
      INSERT INTO drive_meet_history_events
           (source_kind, source_id, state, meeting_id, recording_id, actor_user_id)
      VALUES (p_source_kind, p_source_id, 'absent', v_meeting, v_recording, v_actor);
      RETURN jsonb_build_object('status', 'absent', 'replayed', FALSE,
                                'meetingId', v_meeting, 'recordingId', v_recording);
    END IF;
    v_after := jsonb_build_object(
      'sourceKind', p_source_kind, 'meetingId', v_meeting,
      'recordingId', v_recording, 'driveVersionId', v_version);
    v_notes := 'meet: recording #' || v_recording::text
             || ' stopped — meeting #' || v_meeting::text;
  ELSIF p_source_kind = 'annotation.committed' THEN
    SELECT a.meeting_id, a.actor_user_id,
           p.drive_node_id, p.drive_version_id,
           a.checkpoint_seq, a.snapshot_path,
           a.content_sha256, a.byte_size
      INTO v_meeting, v_actor,
           v_node, v_version,
           v_seq, v_ref, v_sha, v_bytes
      FROM meeting_presentation_annotations a
      JOIN meeting_presentations p ON p.id = a.presentation_id
     WHERE a.id = p_source_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'meet annotation % not found', p_source_id
        USING ERRCODE='BZ272', HINT='{"type":"notFound"}';
    END IF;
    -- The content identity triple is DERIVED from the ledger row (V267
    -- CHECKs re-derive it from the stored bytes in-database — never
    -- request-trusted), carried as the bounded reference, never snapshot
    -- bytes.
    v_after := jsonb_build_object(
      'sourceKind', p_source_kind, 'meetingId', v_meeting,
      'presentationId', p_source_id, 'checkpointSeq', v_seq,
      'snapshotRef', v_ref, 'sha256', v_sha, 'byteSize', v_bytes);
    v_notes := 'meet: annotation committed on presentation #' || p_source_id::text
             || ' (checkpoint ' || v_seq::text || ')';
  ELSE -- 'presentation.pinned'
    SELECT p.meeting_id, p.initiated_by,
           p.drive_node_id, p.drive_version_id, p.status
      INTO v_meeting, v_actor, v_node, v_version, v_status
      FROM meeting_presentations p
     WHERE p.id = p_source_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'meet presentation % not found', p_source_id
        USING ERRCODE='BZ272', HINT='{"type":"notFound"}';
    END IF;
    v_after := jsonb_build_object(
      'sourceKind', p_source_kind, 'meetingId', v_meeting,
      'presentationId', p_source_id, 'driveVersionId', v_version,
      'sessionStatus', v_status);
    v_notes := 'meet: presentation #' || p_source_id::text
             || ' pinned to this version — meeting #' || v_meeting::text;
  END IF;

  -- The attachment node's OWN space owns the chain entry (the chain is
  -- per-space; the emitter never picks a space by caller identity).
  SELECT n.space_id INTO v_space FROM drive_nodes n WHERE n.id = v_node;

  -- The receipt needs all three FK references after the audit ID exists.
  -- Pin them first so that insertion cannot wait on a destroyer at audit.
  PERFORM public.drive_tree_lock(v_space);
  PERFORM 1 FROM public.drive_spaces WHERE id=v_space FOR KEY SHARE;
  PERFORM 1 FROM public.drive_nodes WHERE id=v_node AND space_id=v_space FOR KEY SHARE;
  PERFORM 1 FROM public.drive_file_versions WHERE id=v_version AND space_id=v_space FOR KEY SHARE;

  -- Append through the OWNING chain writer (V114 §9.3 discipline: the
  -- checksum, the per-space advisory lock and MAX(id)+1 are
  -- drive_access_audit's, never duplicated here). target_type='node' makes
  -- the entry surface in drive_file_history_query's audit source for the
  -- attached file.
  v_audit_id := drive_access_audit(v_actor, v_space, v_action, 'node', v_node,
                                   NULL, v_after, NULL, v_notes);

  INSERT INTO drive_meet_history_events
       (source_kind, source_id, state, space_id, drive_node_id,
        drive_version_id, audit_id, audit_action, meeting_id,
        recording_id, actor_user_id)
  VALUES (p_source_kind, p_source_id, 'emitted', v_space, v_node,
          v_version, v_audit_id, v_action, v_meeting,
          v_recording, v_actor);

  RETURN jsonb_build_object(
    'status', 'emitted', 'replayed', FALSE,
    'spaceId', v_space, 'driveNodeId', v_node,
    'driveVersionId', v_version, 'auditId', v_audit_id, 'action', v_action);
END;
$$;

-- Source: sql/reducers/drive_member_grant.sql
-- mailserver/sql/reducers/drive_member_grant.sql
--       approval_match_policies, approval_resolve_approver, approval_request_create
-- Manager-only (no drive.manage admin bypass — matches the V114 §C
-- drive_space_members_write policy, which has no admin arm either).
-- Upserts the roster row (re-grant = role change in place) on the direct
-- path. When the resolved policy routes share through approval (always on
-- gxp — §9.2 hard floor; optionally on secure via export_policy.share), P5
-- routes through the engine seam exactly like drive_export_request: no
-- policy (or only skip policies) fails CLOSED to the requester's manager,
-- never a direct grant. The actual member row is applied by
-- drive_share_approval_decide at decide time.
CREATE OR REPLACE FUNCTION drive_member_grant(
  p_user_id BIGINT, p_space_id BIGINT, p_grantee BIGINT, p_role TEXT
) RETURNS JSONB AS $$
DECLARE
  v_role     TEXT;
  v_space    drive_spaces%ROWTYPE;
  v_match    record;
  v_resolved record;
  v_req_id   bigint;
  v_bump     record;
BEGIN
  IF NOT public.rls_caller_is_privileged()
     AND p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
    RAISE EXCEPTION 'space not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"space not found"}';
  END IF;
  IF NOT public.drive_user_has_space_access(p_user_id,p_space_id) THEN
    RAISE EXCEPTION 'space not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"space not found"}';
  END IF;
  IF NOT public.drive_runtime_has_space_root_capability(
       p_user_id,p_space_id,'manage_acl') THEN
    RAISE EXCEPTION 'manager role required' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"manager role required"}';
  END IF;
  IF p_role NOT IN ('manager','editor','viewer') THEN
    RAISE EXCEPTION 'invalid role' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"role must be manager|editor|viewer"}';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM public.users WHERE id = p_grantee) THEN
    RAISE EXCEPTION 'grantee not found' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"grantee does not exist"}';
  END IF;

  -- Guest door (guest-accounts G0, codex C-3): no explicit Drive grant may
  -- name a guest. Guest Drive reach is derived live from chat/meeting scope;
  -- G4 added preview/download tiers without opening ad-hoc grants. Fires before the
  -- approval routing; drive_share_approval_decide therefore never sees a
  -- guest grantee (and BZ221 forbids member->guest conversion in flight, so
  -- a pending request cannot MUTATE into one — the decide-time belt is
  -- deliberately omitted).
  IF public.is_guest_account(p_grantee) THEN
    RAISE EXCEPTION 'guest accounts cannot be granted drive space membership'
      USING ERRCODE='BZ215', HINT='{"type":"forbidden","detail":"guest accounts cannot receive direct Drive grants"}';
  END IF;

  PERFORM public.drive_tree_lock(p_space_id);
  PERFORM public.drive_require_space_root_mutation_capability(
    p_user_id,p_space_id,'manage_acl');
  SELECT * INTO v_space FROM public.drive_spaces WHERE id = p_space_id;

  -- BZ175 belt (DES-009 D2, meeting-space parity Meet B2): chat-bound and
  -- meeting-bound spaces derive membership from chat_channel_members /
  -- meeting_participants; ad-hoc drive_space_members grants are blocked at
  -- RLS (drive_space_members_write WITH CHECK, V120/V129) — this
  -- reducer-level check is defense in depth for any caller on a connection
  -- RLS doesn't constrain (e.g. a BYPASSRLS worker-pool connection).
  IF v_space.chat_channel_id IS NOT NULL OR v_space.meeting_id IS NOT NULL THEN
    RAISE EXCEPTION 'bound space rejects ad-hoc member grants' USING ERRCODE='BZ175',
      HINT='{"type":"forbidden","detail":"space membership is derived (chat channel / meeting attendance)"}';
  END IF;

  -- G1: share blocked while the space has WORM locks pending.
  IF v_space.classification = 'gxp' AND EXISTS (
       SELECT 1 FROM public.drive_chunks c
        WHERE c.scope_key = 's' || v_space.id
          AND c.worm_pending) THEN
    RAISE EXCEPTION 'space WORM locks pending' USING ERRCODE='BZ145',
      HINT='{"type":"immutable","detail":"share blocked until the retention lock is applied"}';
  END IF;

  IF public.drive_policy_resolve(p_space_id)->>'share' = 'approval' THEN
    SELECT * INTO v_match FROM public.approval_match_policies('drive.share',
      jsonb_build_object('classification', v_space.classification, 'space_id', v_space.id));
    IF v_match.required THEN
      SELECT * INTO v_resolved FROM public.approval_resolve_approver(p_user_id, v_match.approver_spec);
    ELSE
      -- Fail-closed: no policy (or only skip policies) may NEVER share directly.
      SELECT * INTO v_resolved FROM public.approval_resolve_approver(p_user_id, '{"kind":"manager"}'::jsonb);
    END IF;
    IF v_resolved.skip THEN
      SELECT * INTO v_resolved FROM public.approval_resolve_approver(p_user_id, '{"kind":"manager"}'::jsonb);
    END IF;

    v_req_id := public.approval_request_create(
      'drive.share', p_user_id,
      format('Drive share: space %s -> user %s (%s)', p_space_id, p_grantee, p_role),
      jsonb_build_object('space_id', p_space_id, 'grantee', p_grantee, 'role', p_role),
      v_match.winner_policy_id, v_resolved.kind, v_resolved.ref,
      coalesce((SELECT (value)::int FROM public.system_config WHERE key = 'approval.request_ttl_minutes'), 2880));

  ELSE
    INSERT INTO public.drive_space_members (space_id, user_id, role, granted_by)
    VALUES (p_space_id, p_grantee, p_role, p_user_id)
    ON CONFLICT (space_id, user_id) DO UPDATE SET role = EXCLUDED.role, granted_by = EXCLUDED.granted_by;

    IF v_space.acl_mode='acl' THEN
      SELECT * INTO v_bump FROM public.drive_acl_bump(
        p_space_id,'user',p_grantee,NULL,'member_grant');
    END IF;
    PERFORM public.drive_notify_change(p_space_id, 0, 'member');
    PERFORM public.drive_access_audit(p_user_id, p_space_id, 'member.grant', 'member', p_grantee, NULL,
      jsonb_build_object('userId', p_grantee, 'role', p_role), NULL, NULL);
    RETURN jsonb_build_object('status', 'granted');
  END IF;

  PERFORM public.drive_access_audit(p_user_id, p_space_id, 'share.requested', 'member', p_grantee, NULL,
    jsonb_build_object('userId', p_grantee, 'role', p_role, 'requestId', v_req_id), NULL, NULL);
  RETURN jsonb_build_object('status', 'pending', 'requestId', v_req_id);
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public;

-- Source: sql/reducers/drive_member_revoke.sql
-- mailserver/sql/reducers/drive_member_revoke.sql
-- Manager may remove anyone but the owner row; a member may remove
-- themselves (leave) at any role.
CREATE OR REPLACE FUNCTION drive_member_revoke(
  p_user_id BIGINT, p_space_id BIGINT, p_grantee BIGINT
) RETURNS VOID AS $$
DECLARE v_role TEXT; v_acl_mode text; v_bump record;
BEGIN
  IF NOT public.drive_user_has_space_access(p_user_id,p_space_id) THEN
    RAISE EXCEPTION 'space not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"space not found"}';
  END IF;
  IF NOT public.drive_runtime_has_space_root_capability(
       p_user_id,p_space_id,'manage_acl') AND p_grantee <> p_user_id THEN
    RAISE EXCEPTION 'manager role required' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"manager role required to remove another member"}';
  END IF;
  IF p_grantee = drive_space_owner(p_space_id) THEN
    RAISE EXCEPTION 'the owner row cannot be revoked' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"the owner row cannot be revoked"}';
  END IF;
  PERFORM public.drive_tree_lock(p_space_id);
  SELECT acl_mode INTO v_acl_mode FROM public.drive_spaces WHERE id=p_space_id;
  IF NOT public.drive_user_has_space_access(p_user_id,p_space_id) THEN
    RAISE EXCEPTION 'space not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"space not found"}';
  END IF;
  IF p_grantee<>p_user_id THEN
    PERFORM public.drive_require_space_root_mutation_capability(
      p_user_id,p_space_id,'manage_acl');
  ELSIF v_acl_mode='acl' THEN
    PERFORM 1 FROM public.drive_acl_generations
     WHERE space_id=p_space_id FOR SHARE;
  END IF;
  DELETE FROM drive_space_members WHERE space_id = p_space_id AND user_id = p_grantee;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'member not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"member not found"}';
  END IF;
  IF v_acl_mode='acl' THEN
    SELECT * INTO v_bump FROM public.drive_acl_bump(
      p_space_id,'user',p_grantee,NULL,'member_revoke');
  END IF;
  IF NOT public.drive_user_has_space_access(p_grantee, p_space_id) THEN
    PERFORM public.emit_scope_revoked(p_grantee, 'space', p_space_id, 'member_revoked', NULL);
  END IF;
  PERFORM drive_notify_change(p_space_id, 0, 'member');
  PERFORM drive_access_audit(p_user_id, p_space_id, 'member.revoke', 'member', p_grantee, NULL,
    jsonb_build_object('userId', p_grantee), NULL, NULL);
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/drive_node_create.sql
-- mailserver/sql/reducers/drive_node_create.sql
-- Creates a folder or file node. Shared preamble genre (spelled out per file,
-- exact parent/root capability checks preserve the 404/403 oracle boundary.
CREATE OR REPLACE FUNCTION drive_node_create(
  p_user_id      BIGINT,
  p_space_id     BIGINT,
  p_parent_id    BIGINT,
  p_kind         TEXT,
  p_name         TEXT,
  p_content_type TEXT DEFAULT NULL
) RETURNS BIGINT AS $$
DECLARE
  v_parent_kind  TEXT;
  v_parent_space BIGINT;
  v_deny         JSONB;
  v_ext          TEXT;
  v_id           BIGINT;
BEGIN
  IF p_parent_id IS NULL THEN
    PERFORM public.drive_require_space_root_capability(
      p_user_id,p_space_id,'create_child');
  ELSE
    PERFORM public.drive_require_node_capability(
      p_user_id,p_parent_id,'create_child');
  END IF;
  -- Meet B2 (spec §4 §D (1)): node creation in a meeting-bound space is
  -- worker-context-only — user writes have no legitimate purpose there.
  -- Plane detection: every user drive route runs under dbscope.RunUserScoped
  -- (GUC set); the ingest worker runs on the GUC-less workerPool.
  IF NULLIF(current_setting('app.current_user_id', true), '') IS NOT NULL
     AND EXISTS (SELECT 1 FROM drive_spaces WHERE id = p_space_id AND meeting_id IS NOT NULL) THEN
    RAISE EXCEPTION 'meeting recording space is server-managed' USING ERRCODE='BZ175',
      HINT='{"type":"forbidden","detail":"recordings are ingested by the server; user writes are not accepted"}';
  END IF;
  IF p_kind NOT IN ('folder','file') THEN
    RAISE EXCEPTION 'invalid kind' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"kind must be folder|file"}';
  END IF;

  -- Serialize the parent snapshot and closure write with every move in this
  -- space. The helper is transaction-scoped, so rollback releases it.
  PERFORM drive_tree_lock(p_space_id);

  IF p_parent_id IS NOT NULL THEN
    SELECT kind, space_id INTO v_parent_kind, v_parent_space
      FROM drive_nodes WHERE id = p_parent_id AND deleted_at IS NULL;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'parent not found' USING ERRCODE='BZ139',
        HINT='{"type":"notFound","detail":"parent not found"}';
    END IF;
    IF v_parent_kind <> 'folder' OR v_parent_space <> p_space_id THEN
      RAISE EXCEPTION 'parent must be a folder in this space' USING ERRCODE='BZ141',
        HINT='{"type":"invalidArguments","detail":"parent must be a folder in this space"}';
    END IF;
  END IF;

  IF p_kind = 'file' THEN
    v_ext  := lower(substring(p_name from '\.([^.]+)$'));
    v_deny := drive_policy_resolve(p_space_id)->'upload_ext_deny';
    IF v_ext IS NOT NULL AND v_deny IS NOT NULL AND v_deny ? v_ext THEN
      RAISE EXCEPTION 'file type not allowed' USING ERRCODE='BZ148',
        HINT='{"type":"overQuota","detail":"file type not allowed in this space"}';
    END IF;
  END IF;

  BEGIN
    INSERT INTO drive_nodes (space_id, parent_id, kind, name, created_by)
    VALUES (p_space_id, p_parent_id, p_kind, p_name, p_user_id)
    RETURNING id INTO v_id;
  EXCEPTION
    WHEN unique_violation THEN
      RAISE EXCEPTION 'name unavailable' USING ERRCODE='BZ260',
        HINT='{"type":"nameUnavailable","detail":"name unavailable"}';
    WHEN check_violation THEN
      RAISE EXCEPTION 'invalid name' USING ERRCODE='BZ141',
        HINT='{"type":"invalidArguments","detail":"invalid node name"}';
  END;

  PERFORM drive_closure_insert_node(p_space_id, v_id, p_parent_id);

  IF p_kind = 'file' THEN
    INSERT INTO drive_files (node_id, space_id, content_type) VALUES (v_id, p_space_id, p_content_type);
  END IF;

  PERFORM drive_notify_change(p_space_id, v_id, 'create');
  PERFORM drive_access_audit(p_user_id, p_space_id, 'node.create', 'node', v_id, NULL,
    jsonb_build_object('name', p_name, 'kind', p_kind, 'parentId', p_parent_id), NULL, NULL);
  RETURN v_id;
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/drive_node_destroy.sql
-- mailserver/sql/reducers/drive_node_destroy.sql
-- P6 (V117) flip: destroy = tier-2 purge, NOT physical delete (spec §3.5,
-- AUTOPLAN contradiction #7 — was P1-P5 hard delete). Manager-only; node
-- must already be trashed (BZ141 — not BZ139, since the node itself is
-- found, just not eligible yet).
--
-- Bytes/versions/branches/locks/labels all SURVIVE — they stay exactly as
-- trashed for the 30-day admin grace window (drive_node_purge_restore /
-- drive_trash_admin_list, drive_node_destroy_hard.sql). used_bytes is NOT
-- decremented here: tier-2 bytes are still physically stored, so they still
-- count against quota until the grace expires — deliberate, surfaced in the
-- admin UI (I-14 delta, see drive_quota.pg).
--
-- The old P1/P4 hard-delete body (FK unwind: locks, branch_id,
-- drive_file_branches, merged_from_version_id, head_version_id,
-- drive_file_versions, drive_export_grants, drive_spaces.used_bytes)
-- relocates verbatim-adapted to drive_node_destroy_hard.sql (worker-only,
-- no p_user_id) — the sweep's grace-expiry verb (P6 Task 4).
--
-- drive_node_purge_mark: SECURITY DEFINER choke point (Locked-resolution-R2
-- shape, same genre as drive_notify_change/drive_space_quota_charge),
-- REQUIRED because of a real PostgreSQL RLS UPDATE mechanic (verified
-- empirically via EXPLAIN + isolated ALTER POLICY probes, PG 17): for an
-- UPDATE under FORCE RLS, the NEW row must satisfy the table's applicable
-- SELECT policy TOO, in addition to the UPDATE policy's own WITH CHECK —
-- this is enforced regardless of what the UPDATE policy's WITH CHECK says.
-- Purging sets purged_at, which V117's drive_nodes_read USING clause
-- (purged_at IS NULL) deliberately excludes, so the plain invoker-rights
-- UPDATE that used to live here 42501s once the native-RLS DSN flip binds
-- setjoin_app. drive_node_destroy still performs its OWN full authorization
-- (BZ139/BZ140/BZ141) below before calling this — R1 holds; this is a
-- mechanical RLS-transition workaround, not an authorization bypass.
CREATE OR REPLACE FUNCTION drive_node_purge_mark(p_node_id BIGINT, p_user_id BIGINT)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
  UPDATE drive_nodes n
     SET purged_at = now(), purged_by = p_user_id
   WHERE n.id IN (
     SELECT node_id FROM public.drive_closure_subtree(
       (SELECT space_id FROM public.drive_nodes WHERE id = p_node_id), p_node_id
     )
   ) AND n.purged_at IS NULL;
END;
$$;

CREATE OR REPLACE FUNCTION drive_node_destroy(
  p_user_id BIGINT, p_node_id BIGINT
) RETURNS VOID AS $$
DECLARE
  v_space    BIGINT;
  v_deleted  TIMESTAMPTZ;
BEGIN
  SELECT space_id, deleted_at INTO v_space, v_deleted FROM drive_nodes WHERE id = p_node_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'node not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"node not found"}';
  END IF;
  IF NOT drive_has_admin_perm(p_user_id, 'drive.manage') THEN
    PERFORM public.drive_require_node_capability(p_user_id,p_node_id,'delete');
    PERFORM public.drive_require_node_capability(p_user_id,p_node_id,'manage_acl');
  END IF;
  IF v_deleted IS NULL THEN
    RAISE EXCEPTION 'node must be trashed first' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"node must be trashed before it can be destroyed"}';
  END IF;
  PERFORM drive_tree_lock(v_space);

  -- One journal row per ROOT (unchanged P1 shape) — AUTOPLAN batch-2 #9:
  -- Task 4's tier-1 aging sweep journals per aged row instead (a deliberate
  -- divergence noted there, not here).
  PERFORM drive_node_purge_mark(p_node_id, p_user_id);

  PERFORM drive_notify_change(v_space, p_node_id, 'destroy');
  PERFORM drive_access_audit(p_user_id, v_space, 'node.destroy', 'node', p_node_id,
    NULL, NULL, NULL, NULL);
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/drive_node_move.sql
-- mailserver/sql/reducers/drive_node_move.sql
-- I-3: cross-space move rejected (BZ143). V184 replaces the recursive walk
-- with the closure authority and serializes structural changes per space.
-- Chat A2 Task 5b (DES-009 D4, BZ175): a node referenced by
-- chat_message_attachments is an immutable point-in-time chat record —
-- moving it is done only via chat message-delete, never the Drive app.
-- Meet B2 Task 3 parity: a node referenced by meeting_recordings is an
-- immutable point-in-time meeting record — same guard, same code.
CREATE OR REPLACE FUNCTION drive_node_move(
  p_user_id BIGINT, p_node_id BIGINT, p_new_parent_id BIGINT
) RETURNS VOID AS $$
DECLARE
  v_space        BIGINT;
  v_old_parent   BIGINT;
  v_parent_space BIGINT;
  v_parent_kind  TEXT;
  v_locked       INTEGER;
BEGIN
  SELECT space_id, parent_id INTO v_space, v_old_parent
    FROM drive_nodes WHERE id = p_node_id AND deleted_at IS NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'node not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"node not found"}';
  END IF;
  PERFORM drive_tree_lock(v_space);
  PERFORM public.drive_require_node_mutation_capability(
    p_user_id,p_node_id,'move');
  -- A move bumps the generation even in legacy spaces.
  PERFORM 1 FROM public.drive_acl_generations WHERE space_id=v_space FOR SHARE;
  -- Re-read under the structural lock before validating the destination.
  SELECT space_id, parent_id INTO v_space, v_old_parent
    FROM drive_nodes WHERE id = p_node_id AND space_id = v_space AND deleted_at IS NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'node not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"node not found"}';
  END IF;
  IF EXISTS (SELECT 1 FROM chat_message_attachments WHERE file_node_id = p_node_id)
     OR EXISTS (SELECT 1 FROM meeting_recordings WHERE file_node_id = p_node_id) THEN
    RAISE EXCEPTION 'immutable record via Drive' USING ERRCODE='BZ175',
      HINT='{"type":"forbidden","detail":"chat attachments and meeting recordings are immutable point-in-time records"}';
  END IF;

  IF p_new_parent_id = p_node_id THEN
    RAISE EXCEPTION 'cannot move a node under itself' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"cannot move a node under itself"}';
  END IF;

  IF p_new_parent_id IS NOT NULL THEN
    SELECT space_id, kind INTO v_parent_space, v_parent_kind
      FROM drive_nodes WHERE id = p_new_parent_id AND deleted_at IS NULL;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'new parent not found' USING ERRCODE='BZ139',
        HINT='{"type":"notFound","detail":"new parent not found"}';
    END IF;
    IF v_parent_kind <> 'folder' THEN
      RAISE EXCEPTION 'move target must be a folder' USING ERRCODE='BZ141',
        HINT='{"type":"invalidArguments","detail":"move target must be a folder"}';
    END IF;
    IF v_parent_space <> v_space THEN
      RAISE EXCEPTION 'move must stay within the space' USING ERRCODE='BZ143',
        HINT='{"type":"crossSpace","detail":"move must stay within the space"}';
    END IF;
    PERFORM public.drive_require_node_mutation_capability(
      p_user_id,p_new_parent_id,'create_child');
    IF EXISTS (
      SELECT 1 FROM drive_node_closure
       WHERE space_id = v_space AND ancestor_id = p_node_id
         AND descendant_id = p_new_parent_id
    ) THEN
      RAISE EXCEPTION 'move target is a descendant of the node' USING ERRCODE='BZ141',
        HINT='{"type":"invalidArguments","detail":"move target is a descendant of the node"}';
    END IF;
  ELSE
    PERFORM public.drive_require_space_root_mutation_capability(
      p_user_id,v_space,'create_child');
  END IF;

  -- Lock both live rows after authorization, never a foreign tree.
  PERFORM n.id FROM public.drive_nodes n
   WHERE n.space_id=v_space AND n.id IN (p_node_id,p_new_parent_id)
     AND n.deleted_at IS NULL ORDER BY n.id FOR UPDATE;
  GET DIAGNOSTICS v_locked = ROW_COUNT;
  IF v_locked <> (CASE WHEN p_new_parent_id IS NULL THEN 1 ELSE 2 END) THEN
    RAISE EXCEPTION 'node not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"node not found"}';
  END IF;
  BEGIN
    PERFORM drive_closure_move_subtree(v_space, p_node_id, p_new_parent_id);
  EXCEPTION
    WHEN unique_violation THEN
      RAISE EXCEPTION 'name unavailable' USING ERRCODE='BZ260',
        HINT='{"type":"nameUnavailable","detail":"name unavailable"}';
  END;

  PERFORM drive_acl_bump(v_space, 'all', NULL, p_node_id, 'tree_move');
  PERFORM drive_notify_change(v_space, p_node_id, 'move');
  PERFORM drive_access_audit(p_user_id, v_space, 'node.move', 'node', p_node_id,
    jsonb_build_object('parentId', v_old_parent), jsonb_build_object('parentId', p_new_parent_id), NULL, NULL);
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/drive_node_purge_restore.sql
-- mailserver/sql/reducers/drive_node_purge_restore.sql
-- Admin tier-2 restore + the admin-bin read (P6 two-level trash, V117).
-- SECURITY DEFINER pair (colocated write+read, the V037 drive_access_audit
-- precedent): members never see tier-2 rows (V117 drive_nodes_read/write
-- exclude purged_at IS NOT NULL rows), so both functions verify drive.manage
-- THEMSELVES and read/write with owner rights.
-- AUTOPLAN batch-2 BLOCKER #3: needs the P1 ownership-transfer footer or
-- this returns/finds nothing once FORCE binds post-flip — setjoin_owner is
-- NOBYPASSRLS, so an owner-owned DEFINER function does NOT bypass FORCE RLS.
-- R1: every statement is scoped by the verified caller's authority, never
-- req-supplied trust.
CREATE OR REPLACE FUNCTION drive_node_purge_restore(p_user_id bigint, p_node_id bigint)
RETURNS void
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_space_id  bigint;
  v_parent_id bigint;
  v_name      text;
  v_ext       text;
  v_base      text;
  v_n         int := 1;
  v_candidate text;
BEGIN
  IF NOT public.drive_has_admin_perm(p_user_id, 'drive.manage') THEN
    RAISE EXCEPTION 'drive.manage required' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"drive.manage required"}';
  END IF;

  SELECT space_id, parent_id, name INTO v_space_id, v_parent_id, v_name
    FROM drive_nodes WHERE id = p_node_id AND purged_at IS NOT NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'node not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"node not found or not purged"}';
  END IF;
  PERFORM drive_tree_lock(v_space_id);

  -- G4 collision suffix (drive_branch_resolve.sql / drive_file_put_version.sql
  -- convention): ' -2', ' -3', ... before the extension. Auto-suffix rather
  -- than BZ147 -- unlike tier-1 drive_node_restore, there is no interactive
  -- user at the console to retry a collision (spec §6.2, self-review notes).
  v_ext  := CASE WHEN position('.' IN v_name) > 0
                 THEN '.' || reverse(split_part(reverse(v_name), '.', 1)) ELSE '' END;
  v_base := CASE WHEN v_ext <> '' THEN left(v_name, length(v_name) - length(v_ext)) ELSE v_name END;
  v_candidate := v_name;
  WHILE EXISTS (
    SELECT 1 FROM drive_nodes n2
     WHERE n2.space_id = v_space_id AND n2.parent_id IS NOT DISTINCT FROM v_parent_id
       AND n2.deleted_at IS NULL AND n2.id <> p_node_id
       AND lower(n2.name) = lower(v_candidate)
  ) LOOP
    v_n := v_n + 1;
    v_candidate := v_base || ' -' || v_n || v_ext;
  END LOOP;

  UPDATE drive_nodes n
     SET purged_at = NULL, purged_by = NULL, deleted_at = NULL,
         name = CASE WHEN n.id = p_node_id THEN v_candidate ELSE n.name END
   WHERE n.id IN (
     SELECT node_id FROM drive_closure_subtree(v_space_id, p_node_id)
   );

  PERFORM drive_notify_change(v_space_id, p_node_id, 'restore');
  PERFORM drive_access_audit(p_user_id, v_space_id, 'trash.adminRestore', 'node', p_node_id,
    NULL, jsonb_build_object('name', v_candidate), NULL, NULL);
END;
$$ LANGUAGE plpgsql;

-- Companion read: tier-2 ROOTS per space (rows whose parent isn't itself
-- purged -- the console restores subtrees from their root). drive.manage
-- only.
CREATE OR REPLACE FUNCTION drive_trash_admin_list(p_user_id bigint, p_space_id bigint)
RETURNS jsonb
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_out jsonb;
BEGIN
  IF NOT public.drive_has_admin_perm(p_user_id, 'drive.manage') THEN
    RAISE EXCEPTION 'drive.manage required' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"drive.manage required"}';
  END IF;

  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'id', n.id, 'name', n.name, 'kind', n.kind,
           'purgedAt', n.purged_at, 'purgedBy', u.email,   -- NULL email = 30-day aged out
           'deletedAt', n.deleted_at,
           'sizeBytes', (SELECT COALESCE(SUM(v.size_bytes), 0)
                           FROM drive_file_versions v WHERE v.file_node_id = n.id)
         ) ORDER BY n.purged_at DESC), '[]'::jsonb)
    INTO v_out
    FROM drive_nodes n
    LEFT JOIN users u ON u.id = n.purged_by
   WHERE n.space_id = p_space_id AND n.purged_at IS NOT NULL
     AND NOT EXISTS (SELECT 1 FROM drive_nodes p
                      WHERE p.id = n.parent_id AND p.purged_at IS NOT NULL);
  RETURN v_out;
END;
$$ LANGUAGE plpgsql STABLE;

-- Source: sql/reducers/drive_node_rename.sql
-- mailserver/sql/reducers/drive_node_rename.sql
-- Chat A2 Task 5b (DES-009 D4, BZ175): a node referenced by
-- chat_message_attachments is an immutable point-in-time chat record —
-- renaming it is done only via chat message-delete, never the Drive app.
-- Meet B2 Task 3 parity: a node referenced by meeting_recordings is an
-- immutable point-in-time meeting record — same guard, same code.
CREATE OR REPLACE FUNCTION drive_node_rename(
  p_user_id BIGINT, p_node_id BIGINT, p_new_name TEXT
) RETURNS VOID AS $$
DECLARE
  v_space    BIGINT;
  v_kind     TEXT;
  v_old_name TEXT;
  v_role     TEXT;
  v_deny     JSONB;
  v_ext      TEXT;
BEGIN
  SELECT space_id, kind, name INTO v_space, v_kind, v_old_name
    FROM drive_nodes WHERE id = p_node_id AND deleted_at IS NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'node not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"node not found"}';
  END IF;
  PERFORM public.drive_tree_lock(v_space);
  PERFORM public.drive_require_node_mutation_capability(
    p_user_id,p_node_id,'rename');
  SELECT space_id,kind,name INTO v_space,v_kind,v_old_name
    FROM public.drive_nodes WHERE id=p_node_id AND deleted_at IS NULL FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'node not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"node not found"}';
  END IF;
  IF EXISTS (SELECT 1 FROM chat_message_attachments WHERE file_node_id = p_node_id)
     OR EXISTS (SELECT 1 FROM meeting_recordings WHERE file_node_id = p_node_id) THEN
    RAISE EXCEPTION 'immutable record via Drive' USING ERRCODE='BZ175',
      HINT='{"type":"forbidden","detail":"chat attachments and meeting recordings are immutable point-in-time records"}';
  END IF;

  IF v_kind = 'file' THEN
    v_ext  := lower(substring(p_new_name from '\.([^.]+)$'));
    v_deny := drive_policy_resolve(v_space)->'upload_ext_deny';
    IF v_ext IS NOT NULL AND v_deny IS NOT NULL AND v_deny ? v_ext THEN
      RAISE EXCEPTION 'file type not allowed' USING ERRCODE='BZ148',
        HINT='{"type":"overQuota","detail":"file type not allowed in this space"}';
    END IF;
  END IF;

  BEGIN
    UPDATE drive_nodes SET name = p_new_name WHERE id = p_node_id;
  EXCEPTION
    WHEN unique_violation THEN
      RAISE EXCEPTION 'name unavailable' USING ERRCODE='BZ260',
        HINT='{"type":"nameUnavailable","detail":"name unavailable"}';
    WHEN check_violation THEN
      RAISE EXCEPTION 'invalid name' USING ERRCODE='BZ141',
        HINT='{"type":"invalidArguments","detail":"invalid node name"}';
  END;

  PERFORM drive_notify_change(v_space, p_node_id, 'rename');
  PERFORM drive_access_audit(p_user_id, v_space, 'node.rename', 'node', p_node_id,
    jsonb_build_object('name', v_old_name), jsonb_build_object('name', p_new_name), NULL, NULL);
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/drive_node_restore.sql
-- mailserver/sql/reducers/drive_node_restore.sql
-- Un-trashes the subtree. Colliding with a live re-created name → the opaque
-- BZ260 nameUnavailable response; the
-- client may retry with a G4-suffixed name (spec §6.2).
CREATE OR REPLACE FUNCTION drive_node_restore(
  p_user_id BIGINT, p_node_id BIGINT
) RETURNS VOID AS $$
DECLARE v_space BIGINT; v_parent BIGINT;
BEGIN
  SELECT space_id,parent_id INTO v_space,v_parent FROM drive_nodes
   WHERE id=p_node_id AND deleted_at IS NOT NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'node not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"node not found or not trashed"}';
  END IF;
  PERFORM public.drive_tree_lock(v_space);
  PERFORM public.drive_require_node_mutation_capability(
    p_user_id,p_node_id,'delete');
  SELECT space_id,parent_id INTO v_space,v_parent FROM public.drive_nodes
   WHERE id=p_node_id AND deleted_at IS NOT NULL FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'node not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"node not found or not trashed"}';
  END IF;
  IF v_parent IS NULL THEN
    PERFORM public.drive_require_space_root_mutation_capability(
      p_user_id,v_space,'create_child');
  ELSE
    PERFORM public.drive_require_node_mutation_capability(
      p_user_id,v_parent,'create_child');
  END IF;

  BEGIN
    UPDATE drive_nodes SET deleted_at = NULL
     WHERE id IN (SELECT node_id FROM drive_closure_subtree(v_space, p_node_id))
       AND deleted_at IS NOT NULL;
  EXCEPTION
    WHEN unique_violation THEN
      RAISE EXCEPTION 'name unavailable' USING ERRCODE='BZ260',
        HINT='{"type":"nameUnavailable","detail":"name unavailable"}';
  END;

  PERFORM drive_notify_change(v_space, p_node_id, 'restore');
  PERFORM drive_access_audit(p_user_id, v_space, 'node.restore', 'node', p_node_id, NULL, NULL, NULL, NULL);
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/drive_node_trash.sql
-- mailserver/sql/reducers/drive_node_trash.sql
-- Soft-delete: USER trash tier only (ADMIN purge tier is V117 — §2.4).
-- Recurses over the live subtree (folders and files alike).
-- Chat A2 Task 5b (DES-009 D4, BZ175): a node referenced by
-- chat_message_attachments is an immutable point-in-time chat record —
-- trashing it is done only via chat message-delete, never the Drive app.
-- Meet B2 Task 3 parity: a node referenced by meeting_recordings is an
-- immutable point-in-time meeting record — same guard, same code.
CREATE OR REPLACE FUNCTION drive_node_trash(
  p_user_id BIGINT, p_node_id BIGINT
) RETURNS VOID AS $$
DECLARE v_space BIGINT;
BEGIN
  SELECT space_id INTO v_space FROM drive_nodes WHERE id = p_node_id AND deleted_at IS NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'node not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"node not found"}';
  END IF;
  PERFORM public.drive_require_node_capability(p_user_id,p_node_id,'delete');
  PERFORM drive_tree_lock(v_space);
  IF EXISTS (SELECT 1 FROM chat_message_attachments WHERE file_node_id = p_node_id)
     OR EXISTS (SELECT 1 FROM meeting_recordings WHERE file_node_id = p_node_id) THEN
    RAISE EXCEPTION 'immutable record via Drive' USING ERRCODE='BZ175',
      HINT='{"type":"forbidden","detail":"chat attachments and meeting recordings are immutable point-in-time records"}';
  END IF;

  UPDATE drive_nodes SET deleted_at = now()
   WHERE id IN (SELECT node_id FROM drive_closure_subtree(v_space, p_node_id))
     AND deleted_at IS NULL;

  PERFORM drive_notify_change(v_space, p_node_id, 'trash');
  PERFORM drive_access_audit(p_user_id, v_space, 'node.trash', 'node', p_node_id, NULL, NULL, NULL, NULL);
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/drive_share_approval_decide.sql
-- mailserver/sql/reducers/drive_share_approval_decide.sql
-- drive.share consumer decide wrapper. SECURITY DEFINER, owned by
-- setjoin_worker (BYPASSRLS) via the V115-genre DO block footer (AUTOPLAN
-- batch-2 #1, BLOCKER — the exact drive_folder_member_grant posture): the
-- approver is usually not a member of the space being shared, so the member
-- INSERT below fails drive_space_members_write's WITH CHECK (manager-of-THIS-
-- space OR self) under an un-escalated run. Authorization is entirely
-- approval_decide's SoD/approver-auth (BZ106/107/108); every statement is
-- scoped by the request row's own payload.
-- Apply = upsert the member row from the payload {space_id, grantee, role}.
-- audit: EXEMPT ACL mutation on owned Drive objects; carries drive_access_audit trail
CREATE OR REPLACE FUNCTION drive_share_approval_decide(
  p_request_id bigint,
  p_actor      bigint,
  p_decision   text,
  p_comment    text
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  v_status text;
  v_req    record;
  v_space_id bigint;
  v_grantee bigint;
  v_acl_mode text;
  v_bump record;
BEGIN
  -- approval_decide takes the global audit lock. Reserve the reviewed
  -- space first, then verify that the locked decision still names it.
  SELECT (r.payload->>'space_id')::bigint INTO v_space_id
    FROM public.approval_requests r
   WHERE r.id=p_request_id AND r.consumer_type='drive.share' AND r.status='pending'
     AND ((r.approver_kind='user' AND r.approver_ref=p_actor)
       OR (r.approver_kind='role_group' AND EXISTS (
         SELECT 1 FROM public.admin_role_assignments a
          WHERE a.user_id=p_actor AND a.role_group_id=r.approver_ref)));
  IF FOUND THEN PERFORM public.drive_tree_lock(v_space_id); END IF;
  v_status := approval_decide(p_request_id, p_actor, p_decision, p_comment);

  SELECT requester_user_id, payload INTO v_req
    FROM public.approval_requests
   WHERE id = p_request_id AND consumer_type = 'drive.share'
     AND (payload->>'space_id')::bigint = v_space_id
     AND status = v_status AND decided_by_user_id = p_actor;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'approval request does not match drive.share' USING ERRCODE = 'BZ108';
  END IF;

  IF v_status = 'approved' THEN
    IF (v_req.payload->>'role') NOT IN ('manager','editor','viewer') THEN
      RAISE EXCEPTION 'invalid role in payload' USING ERRCODE = 'BZ141',
        HINT = '{"type":"invalidArguments","detail":"role must be manager|editor|viewer"}';
    END IF;
    v_grantee:=(v_req.payload->>'grantee')::bigint;
    SELECT acl_mode INTO v_acl_mode FROM public.drive_spaces WHERE id=v_space_id;
    INSERT INTO drive_space_members (space_id, user_id, role, granted_by)
    VALUES (v_space_id, v_grantee,
            v_req.payload->>'role', v_req.requester_user_id)
    ON CONFLICT (space_id, user_id) DO UPDATE SET role = EXCLUDED.role;

    IF v_acl_mode='acl' THEN
      SELECT * INTO v_bump FROM public.drive_acl_bump(
        v_space_id,'user',v_grantee,NULL,'member_grant');
    END IF;

    UPDATE public.approval_requests ar SET status = 'applied'
     WHERE ar.id = p_request_id AND ar.consumer_type = 'drive.share'
       AND ar.status = 'approved' AND ar.decided_by_user_id = p_actor;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'approval was not applied' USING ERRCODE = 'BZ108';
    END IF;
    PERFORM drive_notify_change(v_space_id, 0, 'member');
    PERFORM drive_access_audit(p_actor, v_space_id, 'share.approved',
                               'user', v_grantee,
                               NULL, jsonb_build_object('role', v_req.payload->>'role',
                                                        'request_id', p_request_id),
                               NULL, p_comment);
    RETURN 'applied';
  END IF;

  PERFORM drive_access_audit(p_actor, (v_req.payload->>'space_id')::bigint, 'share.denied',
                             'user', (v_req.payload->>'grantee')::bigint,
                             NULL, jsonb_build_object('request_id', p_request_id), NULL, p_comment);
  RETURN v_status;
END;
$$;

-- Source: sql/reducers/drive_space_create.sql
-- mailserver/sql/reducers/drive_space_create.sql
CREATE OR REPLACE FUNCTION drive_space_create(
  p_user_id        BIGINT,
  p_name           TEXT,
  p_classification TEXT,
  p_is_personal    BOOLEAN DEFAULT FALSE,
  p_retention_days INT     DEFAULT NULL,
  p_worm_mode      TEXT    DEFAULT NULL,
  p_export_policy  JSONB   DEFAULT '{}'
) RETURNS BIGINT AS $$
DECLARE v_id BIGINT;
BEGIN
  -- Guest door (guest-accounts G0, codex C-3 belt): the route is already
  -- allowlist-denied; this survives a G4 route re-add and keeps this file
  -- honest under Task 16's §1 guard (it INSERTs the owner's own
  -- drive_space_members row).
  IF is_guest_account(p_user_id) THEN
    RAISE EXCEPTION 'not available to guest accounts'
      USING ERRCODE='BZ215', HINT='{"type":"forbidden","detail":"not available to guest accounts"}';
  END IF;
  IF NULLIF(btrim(COALESCE(p_name,'')), '') IS NULL OR length(p_name) > 200 THEN
    RAISE EXCEPTION 'invalid space name' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"name must be 1-200 chars"}';
  END IF;
  IF p_classification NOT IN ('regular','secure','gxp') THEN
    RAISE EXCEPTION 'invalid classification' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"classification must be regular|secure|gxp"}';
  END IF;
  IF p_classification = 'gxp' THEN
    IF NOT COALESCE((SELECT enabled FROM feature_toggles WHERE key='feature.drive_compliance'), FALSE) THEN
      RAISE EXCEPTION 'gxp requires drive compliance' USING ERRCODE='BZ141',
        HINT='{"type":"invalidArguments","detail":"gxp requires feature.drive_compliance"}';
    END IF;
    IF p_retention_days IS NULL OR p_worm_mode IS NULL THEN
      RAISE EXCEPTION 'gxp knobs required' USING ERRCODE='BZ141',
        HINT='{"type":"invalidArguments","detail":"gxp requires retention_days and worm_mode"}';
    END IF;
  END IF;
  IF p_is_personal THEN
    -- idempotent per the partial unique index (§2.1.3): return the existing space.
    SELECT id INTO v_id FROM drive_spaces WHERE owner_user_id = p_user_id AND is_personal;
    IF FOUND THEN RETURN v_id; END IF;
  ELSIF NOT COALESCE((SELECT enabled FROM feature_toggles WHERE key='drive.space_creation'), TRUE)
        AND NOT drive_has_admin_perm(p_user_id, 'drive.manage') THEN
    RAISE EXCEPTION 'space creation disabled' USING ERRCODE='BZ140',   -- G6
      HINT='{"type":"forbidden","detail":"space creation is restricted to drive admins"}';
  END IF;

  INSERT INTO drive_spaces (name, is_personal, classification, owner_user_id,
                            retention_days, worm_mode, export_policy)
  VALUES (p_name, p_is_personal, p_classification, p_user_id,
          p_retention_days, p_worm_mode, COALESCE(p_export_policy, '{}'::jsonb))
  RETURNING id INTO v_id;
  INSERT INTO drive_space_members (space_id, user_id, role, granted_by)
  VALUES (v_id, p_user_id, 'manager', p_user_id);

  PERFORM drive_notify_change(v_id, 0, 'space');   -- node_id 0 sentinel (R3)
  PERFORM drive_access_audit(p_user_id, v_id, 'space.create', 'space', v_id, NULL,
    jsonb_build_object('name', p_name, 'classification', p_classification, 'isPersonal', p_is_personal),
    NULL, NULL);
  RETURN v_id;
EXCEPTION WHEN unique_violation THEN
  -- personal-create race under the partial unique index: converge on the winner.
  SELECT id INTO v_id FROM drive_spaces WHERE owner_user_id = p_user_id AND is_personal;
  RETURN v_id;
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/meeting_space_ensure.sql
-- mailserver/sql/reducers/meeting_space_ensure.sql
--
-- Meet B2 — lazy org-governed Drive space per meeting (the chat_space_ensure
-- clone, spec §5).
--
-- Worker-owned SECURITY DEFINER: called ONLY by the ingest worker leg (no
-- user route reaches it), and the drive_spaces INSERT must not trip the
-- owner-GUC WITH CHECK at the native-RLS flip. No membership gate: the
-- caller is the worker, and membership of the RESULT is derived (arm 3),
-- never mirrored — this reducer writes ZERO drive_space_members rows
-- (DES-009 D2).
--
-- Deliberately NOT cloned from chat_space_ensure.sql:81: the 100 MiB
-- export_policy upload_max_bytes cap — BZ148 at drive_file_put_version.sql
-- would fail every real recording (spec §5, verbatim). quota_bytes NULL:
-- server-governed content, not user quota.
--
-- D6 seam (org retention knob): stamp classification/retention here from an
-- org setting when a customer demands it — exactly how gxp chat channels
-- stamp theirs; one INSERT-values change.
CREATE OR REPLACE FUNCTION meeting_space_ensure(p_meeting_id bigint)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  v_space_id bigint;
  v_title    text;
  v_owner    bigint;
BEGIN
  SELECT id INTO v_space_id FROM drive_spaces WHERE meeting_id = p_meeting_id;
  IF FOUND THEN
    RETURN v_space_id;
  END IF;

  SELECT title, owner_user_id INTO v_title, v_owner
    FROM meetings WHERE id = p_meeting_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'meeting % not found', p_meeting_id
      USING ERRCODE='BZ185', HINT='{"type":"notFound"}';
  END IF;

  INSERT INTO drive_spaces (name, classification, owner_user_id, meeting_id, quota_bytes)
  VALUES (left(btrim('Meeting — ' || COALESCE(v_title, p_meeting_id::text)), 200),
          'regular', v_owner, p_meeting_id, NULL)
  ON CONFLICT (meeting_id) WHERE meeting_id IS NOT NULL DO NOTHING
  RETURNING id INTO v_space_id;

  IF v_space_id IS NULL THEN
    -- lost the provisioning race (drive_spaces_meeting_uq): re-read the winner.
    SELECT id INTO v_space_id FROM drive_spaces WHERE meeting_id = p_meeting_id;
    RETURN v_space_id;
  END IF;

  PERFORM drive_notify_change(v_space_id, 0, 'space');
  PERFORM drive_access_audit(v_owner, v_space_id, 'space.create', 'space', v_space_id, NULL,
    jsonb_build_object('name', 'Meeting — ' || COALESCE(v_title, p_meeting_id::text),
                       'classification', 'regular', 'meetingId', p_meeting_id),
    NULL, NULL);
  RETURN v_space_id;
END;
$$;

-- Source: sql/reducers/office_local_open_accept.sql
CREATE OR REPLACE FUNCTION office_local_open_accept(
  p_user_id bigint,p_file_node_id bigint,p_app_id text,p_device_id text
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE v_space_id bigint; v_version_id bigint;
BEGIN
  IF p_app_id NOT IN ('microsoft-office','wps-office','libreoffice','collabora-office')
     OR p_device_id IS NULL OR length(p_device_id) NOT BETWEEN 1 AND 200 THEN
    RAISE EXCEPTION 'invalid local Office open' USING ERRCODE='BZ322',
      HINT='{"type":"invalidArguments","detail":"invalid local Office application or device"}';
  END IF;
  IF NOT COALESCE((SELECT enabled FROM public.feature_toggles WHERE key='feature.drive'),false)
     OR NOT COALESCE((SELECT enabled FROM public.feature_toggles WHERE key='feature.office_local_open'),false) THEN
    RAISE EXCEPTION 'local Office open unavailable' USING ERRCODE='BZ321',
      HINT='{"type":"notFound","detail":"local Office open unavailable"}';
  END IF;
  PERFORM public.drive_require_node_capability(p_user_id,p_file_node_id,'modify_content');
  SELECT n.space_id INTO v_space_id FROM public.drive_nodes n
   WHERE n.id=p_file_node_id AND n.deleted_at IS NULL AND n.purged_at IS NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Office file unavailable' USING ERRCODE='BZ321',
      HINT='{"type":"notFound","detail":"Office file unavailable"}';
  END IF;
  PERFORM public.drive_tree_lock(v_space_id);
  PERFORM public.drive_require_node_mutation_capability(p_user_id,p_file_node_id,'modify_content');
  SELECT f.head_version_id INTO v_version_id
    FROM public.drive_nodes n JOIN public.drive_files f ON f.node_id=n.id
   WHERE n.id=p_file_node_id AND n.space_id=v_space_id AND n.deleted_at IS NULL AND n.purged_at IS NULL
     AND lower(n.name) ~ '\.(doc|docx|odt|rtf|xls|xlsx|ods|csv|ppt|pptx|odp)$';
  IF NOT FOUND OR v_version_id IS NULL THEN
    RAISE EXCEPTION 'Office file unavailable' USING ERRCODE='BZ321',
      HINT='{"type":"notFound","detail":"Office file unavailable"}';
  END IF;
  PERFORM public.drive_access_audit(p_user_id,v_space_id,'office.local_open','file',p_file_node_id,
    NULL,jsonb_build_object('appId',p_app_id,'deviceId',p_device_id,'baseVersionId',v_version_id),NULL,NULL);
  RETURN jsonb_build_object('accepted',true,'baseVersionId',v_version_id);
END;
$$;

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
  ALTER FUNCTION public.drive_folder_member_grant(bigint,bigint,bigint,bigint,text) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_folder_member_revoke(bigint,bigint,bigint,bigint) OWNER TO setjoin_worker;
  ALTER FUNCTION public.office_cohort_finish(bigint,uuid,text) OWNER TO setjoin_worker;
  ALTER FUNCTION public.office_launch_begin(bigint,bigint,bigint,text,text,text,text,integer) OWNER TO setjoin_worker;
  ALTER FUNCTION public.office_launch_revoke(bigint,bigint,uuid) OWNER TO setjoin_worker;
  ALTER FUNCTION public.office_save_accept(uuid,text,text,bigint,text,bigint,text,jsonb,text) OWNER TO setjoin_worker;
  ALTER FUNCTION public.chat_space_ensure(bigint,bigint) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_access_propagation_rank(text) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_access_request_policy_set(bigint,bigint,bigint,bigint,bigint,text,text[],text,integer,integer,boolean,boolean) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_access_request_preview(bigint,bigint,text,bigint,text[],text,integer,integer,boolean,text,text) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_access_request(bigint,bigint,text,bigint,text[],text,integer,integer,boolean,text,text,text) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_access_approval_decide(bigint,bigint,text,text,text[],text,timestamptz,integer,bigint) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_access_use_lease_reserve(bigint,bigint,text,text) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_access_use_lease_consume(bigint,uuid) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_access_use_lease_abandon_due(integer) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_acl_bump(bigint,text,bigint,bigint,text) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_acl_bump_group(bigint,bigint,bigint,text) OWNER TO setjoin_worker;
  ALTER FUNCTION public.trg_drive_acl_generation_init() OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_acl_grant_preview(bigint,bigint,text,bigint,text,text[],text,timestamptz,timestamptz,integer,text) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_acl_grant(bigint,bigint,text,bigint,text,text[],text,timestamptz,timestamptz,integer,text,bigint,text) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_acl_revoke(bigint,bigint,bigint,text) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_acl_inheritance_set(bigint,bigint,boolean,bigint) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_acl_expire_due(bigint,integer) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_acl_migrate_folder_admins(bigint,bigint,bigint) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_acl_compat_folder_member_set(bigint,bigint,bigint,bigint,text) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_acl_compat_folder_member_revoke(bigint,bigint,bigint,bigint) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_require_node_mutation_capability(bigint,bigint,text) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_require_space_root_mutation_capability(bigint,bigint,text) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_acl_revoke_bound_artifacts(bigint,text,bigint,bigint,bigint,text) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_chunk_upload_require(bigint,bigint) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_chunk_register(bigint,bigint,text,integer) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_chunk_register_bound(bigint,bigint,bigint,bigint,text,integer) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_export_approval_decide(bigint,bigint,text,text) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_file_unlock(bigint,bigint,boolean) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_meet_history_emit(text,bigint) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_member_grant(bigint,bigint,bigint,text) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_node_purge_mark(bigint,bigint) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_node_purge_restore(bigint,bigint) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_trash_admin_list(bigint,bigint) OWNER TO setjoin_worker;
  ALTER FUNCTION public.drive_share_approval_decide(bigint,bigint,text,text) OWNER TO setjoin_worker;
  ALTER FUNCTION public.meeting_space_ensure(bigint) OWNER TO setjoin_worker;
  ALTER FUNCTION public.office_local_open_accept(bigint,bigint,text,text) OWNER TO setjoin_worker;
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
REVOKE ALL ON FUNCTION public.drive_folder_member_grant(bigint,bigint,bigint,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_folder_member_grant(bigint,bigint,bigint,bigint,text) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_folder_member_revoke(bigint,bigint,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_folder_member_revoke(bigint,bigint,bigint,bigint) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.office_cohort_finish(bigint,uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.office_cohort_finish(bigint,uuid,text) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.office_launch_begin(bigint,bigint,bigint,text,text,text,text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.office_launch_begin(bigint,bigint,bigint,text,text,text,text,integer) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.office_launch_revoke(bigint,bigint,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.office_launch_revoke(bigint,bigint,uuid) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.office_save_accept(uuid,text,text,bigint,text,bigint,text,jsonb,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.office_save_accept(uuid,text,text,bigint,text,bigint,text,jsonb,text) TO setjoin_app, setjoin_worker, setjoin_owner;

REVOKE ALL ON FUNCTION public.chat_space_ensure(bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.chat_space_ensure(bigint,bigint) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_access_propagation_rank(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_access_propagation_rank(text) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_access_request_policy_set(bigint,bigint,bigint,bigint,bigint,text,text[],text,integer,integer,boolean,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_access_request_policy_set(bigint,bigint,bigint,bigint,bigint,text,text[],text,integer,integer,boolean,boolean) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_access_request_preview(bigint,bigint,text,bigint,text[],text,integer,integer,boolean,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_access_request_preview(bigint,bigint,text,bigint,text[],text,integer,integer,boolean,text,text) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_access_request(bigint,bigint,text,bigint,text[],text,integer,integer,boolean,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_access_request(bigint,bigint,text,bigint,text[],text,integer,integer,boolean,text,text,text) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_access_approval_decide(bigint,bigint,text,text,text[],text,timestamptz,integer,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_access_approval_decide(bigint,bigint,text,text,text[],text,timestamptz,integer,bigint) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_access_use_lease_reserve(bigint,bigint,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_access_use_lease_reserve(bigint,bigint,text,text) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_access_use_lease_consume(bigint,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_access_use_lease_consume(bigint,uuid) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_access_use_lease_abandon_due(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_access_use_lease_abandon_due(integer) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_acl_bump(bigint,text,bigint,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_acl_bump(bigint,text,bigint,bigint,text) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_acl_bump_group(bigint,bigint,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_acl_bump_group(bigint,bigint,bigint,text) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.trg_drive_acl_generation_init() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.trg_drive_acl_generation_init() TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_acl_grant_preview(bigint,bigint,text,bigint,text,text[],text,timestamptz,timestamptz,integer,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_acl_grant_preview(bigint,bigint,text,bigint,text,text[],text,timestamptz,timestamptz,integer,text) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_acl_grant(bigint,bigint,text,bigint,text,text[],text,timestamptz,timestamptz,integer,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_acl_grant(bigint,bigint,text,bigint,text,text[],text,timestamptz,timestamptz,integer,text,bigint,text) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_acl_revoke(bigint,bigint,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_acl_revoke(bigint,bigint,bigint,text) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_acl_inheritance_set(bigint,bigint,boolean,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_acl_inheritance_set(bigint,bigint,boolean,bigint) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_acl_expire_due(bigint,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_acl_expire_due(bigint,integer) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_acl_migrate_folder_admins(bigint,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_acl_migrate_folder_admins(bigint,bigint,bigint) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_acl_compat_folder_member_set(bigint,bigint,bigint,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_acl_compat_folder_member_set(bigint,bigint,bigint,bigint,text) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_acl_compat_folder_member_revoke(bigint,bigint,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_acl_compat_folder_member_revoke(bigint,bigint,bigint,bigint) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_require_node_mutation_capability(bigint,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_require_node_mutation_capability(bigint,bigint,text) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_require_space_root_mutation_capability(bigint,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_require_space_root_mutation_capability(bigint,bigint,text) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_acl_revoke_bound_artifacts(bigint,text,bigint,bigint,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_acl_revoke_bound_artifacts(bigint,text,bigint,bigint,bigint,text) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_chunk_upload_require(bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_chunk_upload_require(bigint,bigint) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_chunk_register(bigint,bigint,text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_chunk_register(bigint,bigint,text,integer) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_chunk_register_bound(bigint,bigint,bigint,bigint,text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_chunk_register_bound(bigint,bigint,bigint,bigint,text,integer) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_export_approval_decide(bigint,bigint,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_export_approval_decide(bigint,bigint,text,text) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_file_unlock(bigint,bigint,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_file_unlock(bigint,bigint,boolean) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_meet_history_emit(text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_meet_history_emit(text,bigint) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_member_grant(bigint,bigint,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_member_grant(bigint,bigint,bigint,text) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_node_purge_mark(bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_node_purge_mark(bigint,bigint) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_node_purge_restore(bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_node_purge_restore(bigint,bigint) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_trash_admin_list(bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_trash_admin_list(bigint,bigint) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.drive_share_approval_decide(bigint,bigint,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_share_approval_decide(bigint,bigint,text,text) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.meeting_space_ensure(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.meeting_space_ensure(bigint) TO setjoin_app, setjoin_worker, setjoin_owner;
REVOKE ALL ON FUNCTION public.office_local_open_accept(bigint,bigint,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.office_local_open_accept(bigint,bigint,text,text) TO setjoin_app, setjoin_worker, setjoin_owner;

-- Aggregate all groups in a single event INSERT before any tree lock.
DROP TRIGGER drive_acl_group_invalidate ON public.directory_group_invalidations;
CREATE TRIGGER drive_acl_group_invalidate AFTER INSERT ON public.directory_group_invalidations
  REFERENCING NEW TABLE AS drive_group_events
  FOR EACH STATEMENT EXECUTE FUNCTION public.trg_drive_acl_group_invalidate();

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
      ('public.drive_file_versions'::regclass, 'trg_drive_version_worm', 27,
       'public.trg_drive_version_worm_fn()'::regprocedure),
      ('public.directory_group_invalidations'::regclass, 'drive_acl_group_invalidate', 4,
       'public.trg_drive_acl_group_invalidate()'::regprocedure),
      ('public.drive_version_chunks'::regclass, 'trg_drive_protected_chunk', 27,
       'public.trg_drive_protected_chunk_fn()'::regprocedure)
    ) expected(rel, name, kind, fn)
    WHERE NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_trigger t
       WHERE t.tgrelid = expected.rel AND t.tgname = expected.name
         AND t.tgtype = expected.kind AND t.tgfoid = expected.fn
         AND (expected.name <> 'drive_acl_group_invalidate' OR t.tgnewtable = 'drive_group_events')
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
  -- Worker ownership inventory follows the transfer list above.
  FOREACH v_proc IN ARRAY ARRAY[
    'public.drive_version_lock_holds(bigint,bigint,boolean)'::regprocedure,
    'public.drive_version_protection_state(bigint,timestamptz,boolean,bigint)'::regprocedure,
    'public.drive_version_delete_protection_write(bigint,bigint,boolean)'::regprocedure,
    'public.chat_case_hold_set(bigint,bigint,bigint,bigint,text)'::regprocedure,
    'public.chat_case_hold_release(bigint,bigint,text)'::regprocedure,
    'public.chat_channel_set_hold(bigint,bigint,boolean,text)'::regprocedure,
    'public.chat_dm_open(bigint,bigint[])'::regprocedure,
    'public.guest_transfer(bigint,bigint,bigint)'::regprocedure,
    'public.federation_apply_room(text,bigint,text,jsonb,boolean,text,text)'::regprocedure,
    'public.trg_drive_acl_group_invalidate()'::regprocedure,
    'public.drive_folder_member_grant(bigint,bigint,bigint,bigint,text)'::regprocedure,
    'public.drive_folder_member_revoke(bigint,bigint,bigint,bigint)'::regprocedure,
    'public.office_cohort_finish(bigint,uuid,text)'::regprocedure,
    'public.office_launch_begin(bigint,bigint,bigint,text,text,text,text,integer)'::regprocedure,
    'public.office_launch_revoke(bigint,bigint,uuid)'::regprocedure,
    'public.office_save_accept(uuid,text,text,bigint,text,bigint,text,jsonb,text)'::regprocedure,
    'public.chat_space_ensure(bigint,bigint)'::regprocedure,
    'public.drive_access_request_policy_set(bigint,bigint,bigint,bigint,bigint,text,text[],text,integer,integer,boolean,boolean)'::regprocedure,
    'public.drive_access_request_preview(bigint,bigint,text,bigint,text[],text,integer,integer,boolean,text,text)'::regprocedure,
    'public.drive_access_request(bigint,bigint,text,bigint,text[],text,integer,integer,boolean,text,text,text)'::regprocedure,
    'public.drive_access_approval_decide(bigint,bigint,text,text,text[],text,timestamptz,integer,bigint)'::regprocedure,
    'public.drive_access_use_lease_reserve(bigint,bigint,text,text)'::regprocedure,
    'public.drive_access_use_lease_consume(bigint,uuid)'::regprocedure,
    'public.drive_access_use_lease_abandon_due(integer)'::regprocedure,
    'public.drive_acl_bump(bigint,text,bigint,bigint,text)'::regprocedure,
    'public.drive_acl_bump_group(bigint,bigint,bigint,text)'::regprocedure,
    'public.trg_drive_acl_generation_init()'::regprocedure,
    'public.drive_acl_grant_preview(bigint,bigint,text,bigint,text,text[],text,timestamptz,timestamptz,integer,text)'::regprocedure,
    'public.drive_acl_grant(bigint,bigint,text,bigint,text,text[],text,timestamptz,timestamptz,integer,text,bigint,text)'::regprocedure,
    'public.drive_acl_revoke(bigint,bigint,bigint,text)'::regprocedure,
    'public.drive_acl_inheritance_set(bigint,bigint,boolean,bigint)'::regprocedure,
    'public.drive_acl_expire_due(bigint,integer)'::regprocedure,
    'public.drive_acl_migrate_folder_admins(bigint,bigint,bigint)'::regprocedure,
    'public.drive_acl_compat_folder_member_set(bigint,bigint,bigint,bigint,text)'::regprocedure,
    'public.drive_acl_compat_folder_member_revoke(bigint,bigint,bigint,bigint)'::regprocedure,
    'public.drive_require_node_mutation_capability(bigint,bigint,text)'::regprocedure,
    'public.drive_require_space_root_mutation_capability(bigint,bigint,text)'::regprocedure,
    'public.drive_acl_revoke_bound_artifacts(bigint,text,bigint,bigint,bigint,text)'::regprocedure,
    'public.drive_chunk_upload_require(bigint,bigint)'::regprocedure,
    'public.drive_chunk_register(bigint,bigint,text,integer)'::regprocedure,
    'public.drive_chunk_register_bound(bigint,bigint,bigint,bigint,text,integer)'::regprocedure,
    'public.drive_export_approval_decide(bigint,bigint,text,text)'::regprocedure,
    'public.drive_file_unlock(bigint,bigint,boolean)'::regprocedure,
    'public.drive_meet_history_emit(text,bigint)'::regprocedure,
    'public.drive_member_grant(bigint,bigint,bigint,text)'::regprocedure,
    'public.drive_node_purge_mark(bigint,bigint)'::regprocedure,
    'public.drive_node_purge_restore(bigint,bigint)'::regprocedure,
    'public.drive_trash_admin_list(bigint,bigint)'::regprocedure,
    'public.drive_share_approval_decide(bigint,bigint,text,text)'::regprocedure,
    'public.meeting_space_ensure(bigint)'::regprocedure,
    'public.office_local_open_accept(bigint,bigint,text,text)'::regprocedure
  ] LOOP
    IF NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_proc p
       WHERE p.oid = v_proc AND p.proowner = 'setjoin_worker'::regrole
         AND p.prosecdef AND p.proconfig @> ARRAY['search_path=pg_catalog, public']
         AND NOT pg_catalog.has_function_privilege('public',p.oid,'EXECUTE')
    ) THEN
      RAISE EXCEPTION 'V023 owner or definer posture mismatch for %', v_proc;
    END IF;
  END LOOP;
  -- The propagation rank helper runs with invoker privileges.
  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_proc p
     WHERE p.oid = 'public.drive_access_propagation_rank(text)'::regprocedure
       AND p.proowner = 'setjoin_worker'::regrole
       AND p.proconfig @> ARRAY['search_path=pg_catalog, public']
       AND NOT pg_catalog.has_function_privilege('public',p.oid,'EXECUTE')
  ) THEN
    RAISE EXCEPTION 'V023 propagation rank owner, search path or privileges mismatch';
  END IF;
  -- End ownership inventory
  FOREACH v_proc IN ARRAY ARRAY[
    'public.drive_cleanup_lock_set(bigint[],bigint[],boolean,boolean,boolean)'::regprocedure,
    'public.trg_drive_protected_chunk_fn()'::regprocedure,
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
