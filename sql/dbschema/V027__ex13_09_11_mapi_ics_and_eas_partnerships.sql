-- EX13-09 (#1557) and EX13-11 (#1559). The migration runner owns the transaction.
DO $preflight$
BEGIN
  IF current_user <> session_user OR current_user IN ('setjoin_app','setjoin_worker')
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
                    WHERE oid = 'public.schema_migrations'::regclass AND relowner = current_user::regrole)
     OR pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
          IS DISTINCT FROM 'setjoin.schema.v1.771' THEN
    RAISE EXCEPTION 'V027 requires the direct migration owner';
  END IF;
  IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
     NOT BETWEEN 1 AND 5000 THEN
    PERFORM pg_catalog.set_config('lock_timeout','5s',true);
  END IF;
  IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21840)
     OR NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21844) THEN
    RAISE EXCEPTION 'V027 operator lock unavailable';
  END IF;
  LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
  IF (SELECT array_agg(version ORDER BY version) FROM public.schema_migrations)
      IS DISTINCT FROM ARRAY[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26] THEN
    RAISE EXCEPTION 'V027 requires the V026 prefix';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_app'
                 AND NOT (rolsuper OR rolbypassrls OR rolcreaterole))
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_worker'
                    AND rolbypassrls AND NOT rolsuper)
     OR NOT pg_catalog.pg_has_role(current_user,'setjoin_worker','USAGE')
     OR NOT pg_catalog.pg_has_role(current_user,'setjoin_worker','SET')
     OR pg_catalog.pg_has_role('setjoin_worker','setjoin_owner','MEMBER')
     OR pg_catalog.pg_has_role('setjoin_app','setjoin_worker','MEMBER')
     OR pg_catalog.pg_has_role('setjoin_app','setjoin_owner','MEMBER')
     OR pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE')
     OR pg_catalog.has_schema_privilege('setjoin_app','public','CREATE') THEN
    RAISE EXCEPTION 'V027 requires isolated application and worker roles';
  END IF;
END;
$preflight$;

DO $acl_guard$
BEGIN
  -- A fresh catalog can precede reducer replay. Do not widen an installed ACL.
  IF EXISTS (
    SELECT 1 FROM (VALUES
      (pg_catalog.to_regprocedure('public.mapi_ics_advance(bigint,text,uuid,bigint,bigint,bigint,bigint,integer,boolean,bytea)')),
      (pg_catalog.to_regprocedure('public.mapi_ics_record_conflict(bigint,uuid,bigint,text,text,bytea,bytea,bytea)')),
      (pg_catalog.to_regprocedure('public.eas_partnership_apply(bigint,bigint,text,bigint,bigint)')),
      (pg_catalog.to_regprocedure('public.mailbox_lifecycle_access_allowed(bigint)'))
    ) AS existing(fn)
    WHERE fn IS NOT NULL AND NOT pg_catalog.has_function_privilege('setjoin_app',fn,'EXECUTE')
  ) THEN
    RAISE EXCEPTION 'V027 requires application EXECUTE on existing application reducers';
  END IF;
END;
$acl_guard$;

LOCK TABLE public.users, public.mailboxes, public.devices IN ACCESS EXCLUSIVE MODE;
SELECT pg_catalog.set_config('search_path', 'public', true);

-- Bind the canonical devices.id to its user, including on privileged imports.
ALTER TABLE public.users ADD CONSTRAINT users_id_domain_unique UNIQUE (id, domain_id);
ALTER TABLE public.devices ADD CONSTRAINT devices_id_user_unique UNIQUE (id, user_id);

CREATE TABLE public.mapi_ics_watermarks (
  tenant_id bigint NOT NULL CHECK (tenant_id > 0),
  mailbox_id bigint NOT NULL CHECK (mailbox_id > 0),
  folder_key text COLLATE "C" NOT NULL CHECK (
    octet_length(folder_key) BETWEEN 1 AND 256 AND folder_key ~ '[^[:space:]]'),
  stream_id uuid NOT NULL DEFAULT gen_random_uuid() CHECK (stream_id <> '00000000-0000-0000-0000-000000000000'),
  cn_set_watermark bigint NOT NULL DEFAULT 0 CHECK (cn_set_watermark >= 0),
  id_set_watermark bigint NOT NULL DEFAULT 0 CHECK (id_set_watermark >= 0),
  read_state_watermark bigint NOT NULL DEFAULT 0 CHECK (read_state_watermark >= 0),
  checkpoint bytea CHECK (octet_length(checkpoint) BETWEEN 38 AND 32768),
  notification_count integer NOT NULL DEFAULT 0 CHECK (notification_count BETWEEN 0 AND 256),
  overflow_pending boolean NOT NULL DEFAULT false CHECK (NOT overflow_pending OR notification_count = 256),
  generation bigint NOT NULL DEFAULT 1 CHECK (generation > 0),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, mailbox_id, folder_key),
  UNIQUE (tenant_id, mailbox_id, stream_id),
  CONSTRAINT ics_mailbox_tenant FOREIGN KEY (mailbox_id, tenant_id)
    REFERENCES public.mailboxes(id, domain_id) ON DELETE CASCADE
);

CREATE TABLE public.mapi_ics_conflicts (
  tenant_id bigint NOT NULL CHECK (tenant_id > 0),
  mailbox_id bigint NOT NULL CHECK (mailbox_id > 0),
  stream_id uuid NOT NULL,
  item_key text COLLATE "C" NOT NULL CHECK (
    octet_length(item_key) BETWEEN 1 AND 256 AND item_key ~ '[^[:space:]]'),
  conflict_kind text NOT NULL CHECK (conflict_kind IN
    ('duplicate_message_id','edit_vs_delete','concurrent_edit','stale_change_key')),
  base_key bytea NOT NULL CHECK (octet_length(base_key) BETWEEN 17 AND 24),
  floor_key bytea NOT NULL CHECK (octet_length(floor_key) BETWEEN 17 AND 24),
  current_key bytea CHECK (octet_length(current_key) BETWEEN 17 AND 24),
  winner text NOT NULL DEFAULT 'server' CHECK (winner = 'server'),
  resolution text NOT NULL DEFAULT 'retain_offline_copy' CHECK (resolution = 'retain_offline_copy'),
  generation bigint NOT NULL CHECK (generation > 0),
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, mailbox_id, stream_id, item_key),
  CONSTRAINT ics_conflict_stream FOREIGN KEY (tenant_id, mailbox_id, stream_id)
    REFERENCES public.mapi_ics_watermarks(tenant_id, mailbox_id, stream_id) ON DELETE CASCADE
);
CREATE INDEX mapi_ics_conflicts_recent_idx
  ON public.mapi_ics_conflicts (tenant_id, mailbox_id, stream_id, generation DESC, item_key);

-- The primary key includes tombstones. A repeated registration cannot resurrect
-- access by allocating a second active row or recycling the same PolicyKey.
CREATE TABLE public.eas_device_partnerships (
  tenant_id bigint NOT NULL CHECK (tenant_id > 0),
  mailbox_id bigint NOT NULL CHECK (mailbox_id > 0),
  user_id bigint NOT NULL CHECK (user_id > 0),
  device_id bigint NOT NULL CHECK (device_id > 0),
  policy_key bigint NOT NULL DEFAULT 1 CHECK (policy_key BETWEEN 1 AND 4294967295),
  policy_key_generation bigint NOT NULL DEFAULT 1 CHECK (policy_key_generation = policy_key),
  policy_status text NOT NULL DEFAULT 'offered' CHECK (policy_status IN ('offered','active','revoked')),
  wipe_state text NOT NULL DEFAULT 'none' CHECK (wipe_state IN ('none','pending','acknowledged','executed')),
  wipe_requested_at timestamptz,
  wipe_requested_by bigint CHECK (wipe_requested_by > 0),
  wipe_acked_at timestamptz,
  wipe_executed_at timestamptz,
  last_sync_at timestamptz,
  revoked_at timestamptz,
  grant_generation bigint NOT NULL DEFAULT 1 CHECK (grant_generation >= policy_key_generation),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, user_id, device_id),
  CONSTRAINT eas_mailbox_owner FOREIGN KEY (mailbox_id, tenant_id)
    REFERENCES public.mailboxes(id, domain_id) ON DELETE CASCADE,
  CONSTRAINT eas_user_tenant FOREIGN KEY (user_id, tenant_id)
    REFERENCES public.users(id, domain_id) ON DELETE CASCADE,
  CONSTRAINT eas_device_owner FOREIGN KEY (device_id, user_id)
    REFERENCES public.devices(id, user_id),
  CONSTRAINT eas_requester_tenant FOREIGN KEY (wipe_requested_by, tenant_id)
    REFERENCES public.users(id, domain_id),
  CONSTRAINT eas_policy_phase CHECK (
    (policy_status = 'revoked') = (revoked_at IS NOT NULL)
    AND (policy_status <> 'offered' OR (policy_key % 2 = 1 AND policy_key < 4294967295))
    AND (policy_status <> 'active' OR policy_key % 2 = 0)),
  CONSTRAINT eas_wipe_evidence CHECK (
    (wipe_state <> 'none') = (wipe_requested_at IS NOT NULL)
    AND (wipe_state <> 'none') = (wipe_requested_by IS NOT NULL)
    AND (wipe_state IN ('acknowledged','executed')) = (wipe_acked_at IS NOT NULL)
    AND (wipe_state = 'executed') = (wipe_executed_at IS NOT NULL)
    AND (wipe_state = 'none' OR (policy_status = 'revoked' AND revoked_at <= wipe_requested_at))
    AND (wipe_acked_at IS NULL OR wipe_acked_at >= wipe_requested_at)
    AND (wipe_executed_at IS NULL OR wipe_executed_at >= wipe_acked_at))
);
CREATE INDEX eas_device_mailbox_idx ON public.eas_device_partnerships (mailbox_id, tenant_id);
CREATE INDEX eas_device_requester_idx ON public.eas_device_partnerships (wipe_requested_by, tenant_id);
CREATE INDEX eas_device_owner_idx ON public.eas_device_partnerships (device_id, user_id);

ALTER TABLE public.mapi_ics_watermarks ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.mapi_ics_watermarks FORCE ROW LEVEL SECURITY;
CREATE POLICY mapi_ics_watermarks_select ON public.mapi_ics_watermarks
  FOR SELECT TO setjoin_app USING (
    tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
    AND mailbox_id = (SELECT nullif(current_setting('app.current_mailbox_id',true),'')::bigint)
    AND EXISTS (
      SELECT 1 FROM public.mailboxes m JOIN public.users u
        ON u.id = m.user_id AND u.enabled AND u.domain_id = m.domain_id
      WHERE m.id = mapi_ics_watermarks.mailbox_id AND m.domain_id = mapi_ics_watermarks.tenant_id
        AND m.enabled AND public.mailbox_lifecycle_access_allowed(m.id)
        AND u.id = (SELECT nullif(current_setting('app.current_user_id',true),'')::bigint)
    )
  );

ALTER TABLE public.mapi_ics_conflicts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.mapi_ics_conflicts FORCE ROW LEVEL SECURITY;
CREATE POLICY mapi_ics_conflicts_select ON public.mapi_ics_conflicts
  FOR SELECT TO setjoin_app USING (
    tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
    AND mailbox_id = (SELECT nullif(current_setting('app.current_mailbox_id',true),'')::bigint)
    AND EXISTS (
      SELECT 1 FROM public.mailboxes m JOIN public.users u
        ON u.id = m.user_id AND u.enabled AND u.domain_id = m.domain_id
      WHERE m.id = mapi_ics_conflicts.mailbox_id AND m.domain_id = mapi_ics_conflicts.tenant_id
        AND m.enabled AND public.mailbox_lifecycle_access_allowed(m.id)
        AND u.id = (SELECT nullif(current_setting('app.current_user_id',true),'')::bigint)
    )
  );

ALTER TABLE public.eas_device_partnerships ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.eas_device_partnerships FORCE ROW LEVEL SECURITY;
CREATE POLICY eas_device_partnerships_select ON public.eas_device_partnerships
  FOR SELECT TO setjoin_app USING (
    tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
    AND mailbox_id = (SELECT nullif(current_setting('app.current_mailbox_id',true),'')::bigint)
    AND EXISTS (
      SELECT 1 FROM public.mailboxes m JOIN public.users u
        ON u.id = m.user_id AND u.enabled AND u.domain_id = m.domain_id
      WHERE m.id = eas_device_partnerships.mailbox_id AND m.domain_id = eas_device_partnerships.tenant_id
        AND m.enabled AND public.mailbox_lifecycle_access_allowed(m.id)
        AND u.id = (SELECT nullif(current_setting('app.current_user_id',true),'')::bigint)
        AND u.id = eas_device_partnerships.user_id
    )
  );

REVOKE ALL ON TABLE public.mapi_ics_watermarks, public.mapi_ics_conflicts, public.eas_device_partnerships
  FROM PUBLIC, setjoin_app, setjoin_worker;
GRANT SELECT ON TABLE public.mapi_ics_watermarks, public.mapi_ics_conflicts, public.eas_device_partnerships
  TO setjoin_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
  public.mapi_ics_watermarks, public.mapi_ics_conflicts, public.eas_device_partnerships TO setjoin_worker;

GRANT CREATE ON SCHEMA public TO setjoin_worker;

-- Source: sql/reducers/ex13_09_11_ics_eas.sql
-- EX13-09 / EX13-11. Serialize new bindings with detach and reconnect.
-- Existing partnerships retain their original owner as historical evidence.
CREATE OR REPLACE FUNCTION public.eas_mailbox_owner_guard()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM public.mailboxes m
    WHERE m.id = NEW.mailbox_id AND m.domain_id = NEW.tenant_id AND m.user_id = NEW.user_id
    FOR SHARE
  ) THEN
    RAISE EXCEPTION 'EAS mailbox owner mismatch' USING ERRCODE='23503';
  END IF;
  RETURN NEW;
END;
$$;

-- Always lock the original binding, then check it again after any waits.
CREATE OR REPLACE FUNCTION public.ex13_lock_mailbox(
  p_mailbox_id bigint, p_device_id bigint, p_admin boolean, p_ack_wipe boolean DEFAULT false
) RETURNS bigint LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_actor bigint := nullif(current_setting('app.current_user_id',true),'')::bigint;
  v_tenant bigint := nullif(current_setting('app.current_tenant_id',true),'')::bigint;
  v_selected bigint := nullif(current_setting('app.current_mailbox_id',true),'')::bigint;
  v_owner bigint;
  v_assignments bigint[];
  v_restricted boolean;
  v_authorized boolean;
BEGIN
  IF v_actor IS NULL OR v_tenant IS NULL OR v_selected IS NULL OR p_admin IS NULL
     OR p_ack_wipe IS NULL OR (p_ack_wipe AND (p_admin OR p_device_id IS NULL))
     OR p_mailbox_id IS DISTINCT FROM v_selected THEN
    RAISE EXCEPTION 'Exchange access denied' USING ERRCODE='42501';
  END IF;
  SELECT s.user_id INTO v_owner FROM public.account_scope(p_mailbox_id) s
    WHERE s.mailbox_id = v_selected AND s.domain_id = v_tenant;
  IF v_owner IS NULL OR (NOT p_admin AND v_actor <> v_owner) THEN
    RAISE EXCEPTION 'Exchange access denied' USING ERRCODE='42501';
  END IF;

  -- Match remote_wipe_ledger::Admin. Even an owner needs an unrestricted
  -- mam.write grant. Restrict the target and the actor to the bound tenant.
  IF p_admin THEN
    -- Row locks alone cannot prevent insertion of a new domain restriction.
    PERFORM public.admin_authority_fence();
    SELECT array_agg(locked.id) FILTER (WHERE locked.can_wipe), bool_or(locked.restricted)
      INTO v_assignments, v_restricted FROM (
      SELECT a.id, 'mam.write' = ANY(g.permissions) AND a.scope_type IS NULL AS can_wipe,
             coalesce(a.domain_override, g.domain_scope) IS NOT NULL AS restricted
        FROM public.admin_role_groups g
        JOIN public.admin_role_assignments a ON a.role_group_id = g.id
        WHERE a.user_id = v_actor
          AND (a.expires_at IS NULL OR a.expires_at > clock_timestamp())
          AND public.admin_assignment_active(a.eligible,
            CASE WHEN a.activated_until > clock_timestamp() THEN a.activated_until END)
        ORDER BY g.id, a.id FOR SHARE OF g, a
    ) locked;
    IF v_assignments IS NULL OR v_restricted THEN
      RAISE EXCEPTION 'Wipe authority required' USING ERRCODE='42501';
    END IF;
  ELSIF p_device_id IS NOT NULL AND p_device_id IS DISTINCT FROM
        nullif(current_setting('app.current_device_id',true),'')::bigint THEN
    RAISE EXCEPTION 'Device access denied' USING ERRCODE='42501';
  END IF;

  PERFORM 1 FROM public.users u WHERE u.id IN (v_actor, v_owner)
    ORDER BY u.id FOR NO KEY UPDATE;
  PERFORM 1 FROM public.mailboxes m
    JOIN public.users u ON u.id = m.user_id AND (p_admin OR u.enabled) AND u.domain_id = m.domain_id
    JOIN public.users actor ON actor.id = v_actor AND actor.enabled AND actor.domain_id = m.domain_id
    WHERE m.id = p_mailbox_id AND (p_admin OR m.enabled) AND m.user_id = v_owner AND m.domain_id = v_tenant
    FOR UPDATE OF m;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Exchange access denied' USING ERRCODE='42501';
  END IF;
  -- Suspension preserves the owner binding needed for an administrative wipe.
  PERFORM 1 FROM public.mailbox_lifecycle l WHERE l.mailbox_id = p_mailbox_id
    AND (NOT p_admin OR (l.binding_state = 'bound' AND l.bound_user_id = v_owner)) FOR SHARE;
  IF (p_admin AND NOT FOUND)
     OR (NOT p_admin AND public.mailbox_lifecycle_access_allowed(p_mailbox_id) IS DISTINCT FROM true) THEN
    RAISE EXCEPTION 'Exchange access denied' USING ERRCODE='42501';
  END IF;
  IF p_device_id IS NOT NULL THEN
    PERFORM 1 FROM public.devices d WHERE d.id = p_device_id AND d.user_id = v_owner
      AND (p_admin OR p_ack_wipe OR (d.revoked_at IS NULL AND d.enroll_state IN ('enrolled','approved')
                                     AND NOT d.wipe_requested))
      FOR SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Device access denied' USING ERRCODE='42501';
    END IF;
    PERFORM 1 FROM public.eas_device_partnerships e
      WHERE e.tenant_id = v_tenant AND e.user_id = v_owner AND e.mailbox_id = p_mailbox_id
        AND e.device_id = p_device_id FOR UPDATE;
  END IF;
  IF p_admin THEN
    -- A locked grant can expire while waiting. Check the entire active set
    -- again so a newly active restriction also vetoes the original grant.
    SELECT bool_or(a.id = ANY(v_assignments)), bool_or(coalesce(a.domain_override, g.domain_scope) IS NOT NULL)
      INTO v_authorized, v_restricted
      FROM public.admin_role_assignments a JOIN public.admin_role_groups g ON g.id = a.role_group_id
      WHERE a.user_id = v_actor
        AND (a.expires_at IS NULL OR a.expires_at > clock_timestamp())
        AND public.admin_assignment_active(a.eligible,
          CASE WHEN a.activated_until > clock_timestamp() THEN a.activated_until END);
    IF v_authorized IS DISTINCT FROM true OR v_restricted THEN
      RAISE EXCEPTION 'Wipe authority required' USING ERRCODE='42501';
    END IF;
  END IF;
  RETURN v_owner;
END;
$$;

-- Commit only a delivered successor. These counters are monotonic revisions,
-- independent of membership removals in the adapter's sparse ICS2 checkpoint.
CREATE OR REPLACE FUNCTION public.mapi_ics_advance(
  p_mailbox_id bigint, p_folder_key text, p_stream_id uuid, p_generation bigint,
  p_cn bigint, p_ids bigint, p_read bigint, p_notifications integer DEFAULT 0,
  p_reset boolean DEFAULT false, p_checkpoint bytea DEFAULT NULL
) RETURNS public.mapi_ics_watermarks LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_actor bigint := public.ex13_lock_mailbox(p_mailbox_id,NULL,false);
  v_tenant bigint := current_setting('app.current_tenant_id')::bigint;
  v_row public.mapi_ics_watermarks%ROWTYPE;
BEGIN
  IF p_notifications IS NULL OR p_notifications < 0 OR p_reset IS NULL
     OR (p_reset AND p_notifications <> 0) THEN
    RAISE EXCEPTION 'Invalid notification count' USING ERRCODE='BZ040', HINT='{"type":"invalidArguments"}';
  END IF;
  IF p_generation = 0 AND p_stream_id IS NULL AND NOT p_reset THEN
    INSERT INTO public.mapi_ics_watermarks
      (tenant_id, mailbox_id, folder_key, cn_set_watermark, id_set_watermark,
       read_state_watermark, notification_count, overflow_pending, checkpoint)
      VALUES (v_tenant, p_mailbox_id, p_folder_key, p_cn, p_ids, p_read,
              least(256,p_notifications), p_notifications > 256, p_checkpoint)
      ON CONFLICT (tenant_id, mailbox_id, folder_key) DO NOTHING
      RETURNING * INTO v_row;
  ELSE
    UPDATE public.mapi_ics_watermarks w SET
      cn_set_watermark = p_cn, id_set_watermark = p_ids, read_state_watermark = p_read,
      checkpoint = coalesce(p_checkpoint,w.checkpoint),
      notification_count = CASE WHEN p_reset THEN 0
        ELSE least(256,w.notification_count + p_notifications::bigint) END,
      overflow_pending = NOT p_reset AND
        (w.overflow_pending OR w.notification_count + p_notifications::bigint > 256),
      generation = w.generation + 1, updated_at = clock_timestamp()
      WHERE w.tenant_id = v_tenant AND w.mailbox_id = p_mailbox_id
        AND w.folder_key = p_folder_key AND w.stream_id = p_stream_id AND w.generation = p_generation
        AND w.cn_set_watermark <= p_cn AND w.id_set_watermark <= p_ids AND w.read_state_watermark <= p_read
        AND (w.checkpoint IS NULL OR p_checkpoint IS NOT NULL OR
             (w.cn_set_watermark,w.id_set_watermark,w.read_state_watermark) = (p_cn,p_ids,p_read))
      RETURNING w.* INTO v_row;
  END IF;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Stale ICS checkpoint' USING ERRCODE='BZ011', HINT='{"type":"cannotCalculateChanges"}';
  END IF;
  INSERT INTO public.mailbox_audit_log(mailbox_id, actor_user_id, action, details)
    VALUES (p_mailbox_id, v_actor, 'mapi_ics_advance',
      jsonb_build_object('stream',v_row.stream_id,'generation',v_row.generation,
                         'overflow',v_row.overflow_pending,'reset',p_reset));
  PERFORM public.app_notify('ics:' || p_mailbox_id, '{"event":"checkpoint_changed"}');
  RETURN v_row;
END;
$$;

-- A conflict never consumes the failed successor. Keep the authoritative
-- version (including a tombstone) and retain the offline copy for recovery.
-- ChangeKeys are opaque and must never be ordered to choose the winner.
CREATE OR REPLACE FUNCTION public.mapi_ics_record_conflict(
  p_mailbox_id bigint, p_stream_id uuid, p_generation bigint, p_item_key text,
  p_kind text, p_base_key bytea, p_floor_key bytea, p_current_key bytea
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_actor bigint := public.ex13_lock_mailbox(p_mailbox_id,NULL,false);
  v_tenant bigint := current_setting('app.current_tenant_id')::bigint;
  v_generation bigint;
BEGIN
  UPDATE public.mapi_ics_watermarks w SET generation = w.generation + 1, updated_at = clock_timestamp()
    WHERE w.mailbox_id = p_mailbox_id AND w.tenant_id = v_tenant
      AND w.stream_id = p_stream_id AND w.generation = p_generation
    RETURNING w.generation INTO v_generation;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Stale ICS checkpoint' USING ERRCODE='BZ011', HINT='{"type":"cannotCalculateChanges"}';
  END IF;
  INSERT INTO public.mapi_ics_conflicts AS c
    (tenant_id, mailbox_id, stream_id, item_key, conflict_kind,
     base_key, floor_key, current_key, generation)
    VALUES (v_tenant,p_mailbox_id,p_stream_id,p_item_key,p_kind,
            p_base_key,p_floor_key,p_current_key,v_generation)
    ON CONFLICT (tenant_id,mailbox_id,stream_id,item_key) DO UPDATE SET
      conflict_kind = excluded.conflict_kind, base_key = excluded.base_key,
      floor_key = excluded.floor_key, current_key = excluded.current_key,
      generation = excluded.generation, recorded_at = clock_timestamp()
    WHERE c.tenant_id = v_tenant AND c.mailbox_id = p_mailbox_id AND c.stream_id = p_stream_id;

  -- The host retains payloads separately. Bound only the diagnostic history.
  DELETE FROM public.mapi_ics_conflicts c
    WHERE c.tenant_id = v_tenant AND c.mailbox_id = p_mailbox_id AND c.stream_id = p_stream_id
      AND c.item_key IN (
        SELECT old.item_key FROM public.mapi_ics_conflicts old
          WHERE old.tenant_id = v_tenant AND old.mailbox_id = p_mailbox_id AND old.stream_id = p_stream_id
          ORDER BY old.generation DESC, old.item_key OFFSET 512
      );
  INSERT INTO public.mailbox_audit_log(mailbox_id, actor_user_id, action, details)
    VALUES (p_mailbox_id, v_actor, 'mapi_ics_conflict',
      jsonb_build_object('stream',p_stream_id,'generation',v_generation,'kind',p_kind));
  PERFORM public.app_notify('ics:' || p_mailbox_id, '{"event":"conflict_recorded"}');
  RETURN v_generation;
END;
$$;

-- The host passes the authenticated device and observed grant generation.
-- Wipe transitions are independent of PolicyKey, so even an unprovisioned
-- device can acknowledge a pending wipe. Never recycle a revoked binding.
CREATE OR REPLACE FUNCTION public.eas_partnership_apply(
  p_mailbox_id bigint, p_device_id bigint, p_operation text,
  p_grant_generation bigint, p_policy_key bigint DEFAULT NULL
) RETURNS public.eas_device_partnerships LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_actor bigint := nullif(current_setting('app.current_user_id',true),'')::bigint;
  v_tenant bigint := nullif(current_setting('app.current_tenant_id',true),'')::bigint;
  v_owner bigint;
  v_row public.eas_device_partnerships%ROWTYPE;
  v_now timestamptz;
BEGIN
  IF p_device_id IS NULL OR p_operation IS NULL OR p_operation NOT IN
     ('offer','ack_policy','sync','request_wipe','ack_wipe','execute_wipe') THEN
    RAISE EXCEPTION 'Invalid EAS operation' USING ERRCODE='BZ040', HINT='{"type":"invalidArguments"}';
  END IF;
  v_owner := public.ex13_lock_mailbox(p_mailbox_id,p_device_id,
                                      p_operation IN ('request_wipe','execute_wipe'),
                                      p_operation = 'ack_wipe');
  SELECT e.* INTO v_row FROM public.eas_device_partnerships e
    WHERE e.tenant_id = v_tenant AND e.mailbox_id = p_mailbox_id
      AND e.user_id = v_owner AND e.device_id = p_device_id FOR UPDATE;
  v_now := clock_timestamp();
  IF v_row.device_id IS NULL THEN
    IF p_operation <> 'offer' OR p_grant_generation IS DISTINCT FROM 0
       OR p_policy_key IS DISTINCT FROM 0 THEN
      RAISE EXCEPTION 'Invalid initial EAS grant' USING ERRCODE='42501';
    END IF;
    INSERT INTO public.eas_device_partnerships (tenant_id,mailbox_id,user_id,device_id)
      VALUES (v_tenant,p_mailbox_id,v_owner,p_device_id) RETURNING * INTO v_row;
  ELSE
    IF v_row.grant_generation IS DISTINCT FROM p_grant_generation THEN
      RAISE EXCEPTION 'Stale EAS grant' USING ERRCODE='42501';
    END IF;
    IF p_operation IN ('offer','ack_policy','sync') THEN
      IF v_row.wipe_state <> 'none' OR v_row.revoked_at IS NOT NULL THEN
        RAISE EXCEPTION 'Device blocked' USING ERRCODE='42501';
      END IF;
      IF v_row.policy_key IS DISTINCT FROM p_policy_key THEN
        RAISE EXCEPTION 'Invalid PolicyKey' USING ERRCODE='42501';
      END IF;
      IF p_operation = 'sync' AND v_row.policy_status = 'active' THEN
        v_row.last_sync_at := v_now;
      ELSIF p_operation = 'offer' AND v_row.policy_status = 'offered' THEN
        RETURN v_row;
      ELSIF (p_operation = 'offer' AND v_row.policy_key <= 4294967293)
         OR (p_operation = 'ack_policy' AND v_row.policy_status = 'offered'
             AND v_row.policy_key < 4294967295) THEN
        v_row.policy_key := v_row.policy_key + 1;
        v_row.policy_key_generation := v_row.policy_key_generation + 1;
        v_row.policy_status := CASE WHEN p_operation = 'offer' THEN 'offered' ELSE 'active' END;
      ELSE
        RAISE EXCEPTION 'Invalid policy transition' USING ERRCODE='42501';
      END IF;
    ELSIF p_policy_key IS NOT NULL THEN
      RAISE EXCEPTION 'Unexpected PolicyKey' USING ERRCODE='42501';
    ELSIF p_operation = 'request_wipe' AND v_row.wipe_state = 'none' THEN
      v_row.wipe_state := 'pending';
      v_row.policy_status := 'revoked';
      v_row.revoked_at := coalesce(v_row.revoked_at, v_now);
      v_row.wipe_requested_at := greatest(v_now, v_row.revoked_at);
      v_row.wipe_requested_by := v_actor;
    ELSIF p_operation = 'ack_wipe' AND v_row.wipe_state = 'pending' THEN
      v_row.wipe_state := 'acknowledged';
      v_row.wipe_acked_at := greatest(v_now, v_row.wipe_requested_at);
    ELSIF p_operation = 'execute_wipe' AND v_row.wipe_state = 'acknowledged' THEN
      v_row.wipe_state := 'executed';
      v_row.wipe_executed_at := greatest(v_now, v_row.wipe_acked_at);
    ELSE
      RAISE EXCEPTION 'Invalid wipe transition' USING ERRCODE='42501';
    END IF;

    UPDATE public.eas_device_partnerships e SET
      policy_key = v_row.policy_key, policy_key_generation = v_row.policy_key_generation,
      policy_status = v_row.policy_status, wipe_state = v_row.wipe_state,
      wipe_requested_at = v_row.wipe_requested_at, wipe_requested_by = v_row.wipe_requested_by,
      wipe_acked_at = v_row.wipe_acked_at, wipe_executed_at = v_row.wipe_executed_at,
      revoked_at = v_row.revoked_at, last_sync_at = v_row.last_sync_at, updated_at = v_now,
      grant_generation = e.grant_generation + CASE WHEN p_operation = 'sync' THEN 0 ELSE 1 END
      WHERE e.tenant_id = v_tenant AND e.mailbox_id = p_mailbox_id
        AND e.user_id = v_owner AND e.device_id = p_device_id AND e.grant_generation = p_grant_generation
      RETURNING e.* INTO STRICT v_row;
  END IF;
  INSERT INTO public.mailbox_audit_log(mailbox_id, actor_user_id, action, details)
    VALUES (p_mailbox_id, v_actor, 'eas_' || p_operation,
      jsonb_build_object('device',p_device_id,'generation',v_row.grant_generation,'wipe',v_row.wipe_state));
  PERFORM public.app_notify('eas:' || p_mailbox_id, '{"event":"partnership_changed"}');
  RETURN v_row;
END;
$$;

ALTER FUNCTION public.eas_mailbox_owner_guard() OWNER TO setjoin_worker;
ALTER FUNCTION public.ex13_lock_mailbox(bigint,bigint,boolean,boolean) OWNER TO setjoin_worker;
ALTER FUNCTION public.mapi_ics_advance(bigint,text,uuid,bigint,bigint,bigint,bigint,integer,boolean,bytea) OWNER TO setjoin_worker;
ALTER FUNCTION public.mapi_ics_record_conflict(bigint,uuid,bigint,text,text,bytea,bytea,bytea) OWNER TO setjoin_worker;
ALTER FUNCTION public.eas_partnership_apply(bigint,bigint,text,bigint,bigint) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.eas_mailbox_owner_guard() FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.ex13_lock_mailbox(bigint,bigint,boolean,boolean) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.mapi_ics_advance(bigint,text,uuid,bigint,bigint,bigint,bigint,integer,boolean,bytea),
  public.mapi_ics_record_conflict(bigint,uuid,bigint,text,text,bytea,bytea,bytea),
  public.eas_partnership_apply(bigint,bigint,text,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.mapi_ics_advance(bigint,text,uuid,bigint,bigint,bigint,bigint,integer,boolean,bytea),
  public.mapi_ics_record_conflict(bigint,uuid,bigint,text,text,bytea,bytea,bytea),
  public.eas_partnership_apply(bigint,bigint,text,bigint,bigint) TO setjoin_app;

REVOKE CREATE ON SCHEMA public FROM setjoin_worker;

CREATE TRIGGER trg_eas_mailbox_owner_guard
  BEFORE INSERT OR UPDATE OF mailbox_id, tenant_id, user_id ON public.eas_device_partnerships
  FOR EACH ROW EXECUTE FUNCTION public.eas_mailbox_owner_guard();

DO $postcondition$
DECLARE
  v_table regclass;
  v_fn record;
BEGIN
  IF pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE')
     OR pg_catalog.has_schema_privilege('setjoin_app','public','CREATE') THEN
    RAISE EXCEPTION 'V027 leaked schema CREATE';
  END IF;
  FOREACH v_table IN ARRAY ARRAY['public.mapi_ics_watermarks'::regclass,
      'public.mapi_ics_conflicts'::regclass,'public.eas_device_partnerships'::regclass] LOOP
    IF NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_class c WHERE c.oid = v_table AND c.relkind = 'r'
        AND c.relowner = current_user::regrole AND c.relrowsecurity AND c.relforcerowsecurity
        AND NOT pg_catalog.pg_has_role('setjoin_app',c.relowner,'MEMBER')
    ) OR (SELECT count(*) FROM pg_catalog.pg_policy WHERE polrelid = v_table) <> 1
      OR NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_policy WHERE polrelid = v_table
          AND polcmd = 'r' AND polpermissive AND polroles = ARRAY['setjoin_app'::regrole::oid]
          AND pg_catalog.pg_get_expr(polqual,polrelid) LIKE '%app.current_mailbox_id%'
          AND pg_catalog.pg_get_expr(polqual,polrelid) LIKE '%app.current_user_id%'
          AND pg_catalog.pg_get_expr(polqual,polrelid) LIKE '%app.current_tenant_id%'
      ) THEN
      RAISE EXCEPTION 'V027 requires isolated FORCE RLS with owner SELECT only on %', v_table;
    END IF;
    IF pg_catalog.has_table_privilege('public',v_table,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
       OR NOT pg_catalog.has_table_privilege('setjoin_app',v_table,'SELECT')
       OR pg_catalog.has_table_privilege('setjoin_app',v_table,'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
       OR pg_catalog.has_any_column_privilege('setjoin_app',v_table,'INSERT,UPDATE,REFERENCES')
       OR pg_catalog.has_table_privilege('setjoin_worker',v_table,'TRUNCATE,REFERENCES,TRIGGER')
       OR EXISTS (SELECT 1 FROM unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE']) priv
                  WHERE NOT pg_catalog.has_table_privilege('setjoin_worker',v_table,priv)) THEN
      RAISE EXCEPTION 'V027 unexpected privileges on %', v_table;
    END IF;
  END LOOP;

  IF EXISTS (
    SELECT 1 FROM (VALUES
      ('public.mapi_ics_watermarks'::regclass,'ics_mailbox_tenant','public.mailboxes'::regclass,'2 1','1 3'),
      ('public.mapi_ics_conflicts'::regclass,'ics_conflict_stream','public.mapi_ics_watermarks'::regclass,'1 2 3','1 2 4'),
      ('public.eas_device_partnerships'::regclass,'eas_mailbox_owner','public.mailboxes'::regclass,'2 1','1 3'),
      ('public.eas_device_partnerships'::regclass,'eas_user_tenant','public.users'::regclass,'3 1','1 3'),
      ('public.eas_device_partnerships'::regclass,'eas_device_owner','public.devices'::regclass,'4 3','1 2'),
      ('public.eas_device_partnerships'::regclass,'eas_requester_tenant','public.users'::regclass,'10 1','1 3')
    ) AS expected(rel,con,parent,cols,refs)
    WHERE NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_constraint c WHERE c.conrelid = expected.rel
        AND c.conname = expected.con AND c.contype = 'f' AND c.convalidated
        AND c.confrelid = expected.parent AND c.conkey = string_to_array(expected.cols,' ')::smallint[]
        AND c.confkey = string_to_array(expected.refs,' ')::smallint[]
        AND (expected.con <> 'eas_mailbox_owner' OR c.confdeltype = 'c')
    )
  ) THEN
    RAISE EXCEPTION 'V027 invalid composite references';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_trigger t
    WHERE t.tgrelid = 'public.eas_device_partnerships'::regclass
      AND t.tgname = 'trg_eas_mailbox_owner_guard' AND t.tgenabled = 'O' AND NOT t.tgisinternal
      AND t.tgfoid = 'public.eas_mailbox_owner_guard()'::regprocedure
      AND t.tgtype = 23 AND t.tgattr::text = '2 1 3' AND t.tgqual IS NULL
  ) THEN
    RAISE EXCEPTION 'V027 requires EAS owner checks before insert and binding updates';
  END IF;
  IF EXISTS (
    SELECT 1 FROM (VALUES
      ('public.eas_device_mailbox_idx'::regclass,'2 1'),
      ('public.eas_device_requester_idx'::regclass,'10 1')
    ) AS expected(idx,cols)
    WHERE NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_index i
      JOIN pg_catalog.pg_class c ON c.oid = i.indexrelid
      JOIN pg_catalog.pg_am am ON am.oid = c.relam
      WHERE i.indrelid = 'public.eas_device_partnerships'::regclass AND i.indexrelid = expected.idx
        AND i.indisvalid AND i.indisready AND i.indpred IS NULL AND am.amname = 'btree'
        AND i.indnkeyatts = 2 AND i.indkey::text = expected.cols
    )
  ) THEN
    RAISE EXCEPTION 'V027 requires full EAS mailbox and requester indexes';
  END IF;
  FOR v_fn IN SELECT * FROM (VALUES
    ('public.eas_mailbox_owner_guard()'::regprocedure, false, true),
    ('public.ex13_lock_mailbox(bigint,bigint,boolean,boolean)'::regprocedure, false, false),
    ('public.mapi_ics_advance(bigint,text,uuid,bigint,bigint,bigint,bigint,integer,boolean,bytea)'::regprocedure, true, true),
    ('public.mapi_ics_record_conflict(bigint,uuid,bigint,text,text,bytea,bytea,bytea)'::regprocedure, true, true),
    ('public.eas_partnership_apply(bigint,bigint,text,bigint,bigint)'::regprocedure, true, true)
  ) AS expected(fn,app_entry,security_definer) LOOP
    IF NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_proc p
      WHERE p.oid = v_fn.fn AND p.prosecdef = v_fn.security_definer AND p.proowner = 'setjoin_worker'::regrole
        AND cardinality(p.proconfig) = CASE WHEN v_fn.app_entry THEN 2 ELSE 1 END
        AND 'search_path=pg_catalog, public, pg_temp' = ANY(p.proconfig)
        AND (NOT v_fn.app_entry OR EXISTS (SELECT 1 FROM unnest(p.proconfig) cfg WHERE lower(cfg)='timezone=utc'))
        AND NOT pg_catalog.has_function_privilege('public',p.oid,'EXECUTE')
        AND pg_catalog.has_function_privilege('setjoin_app',p.oid,'EXECUTE') = v_fn.app_entry
        AND pg_catalog.has_function_privilege('setjoin_worker',p.oid,'EXECUTE')
    ) THEN
      RAISE EXCEPTION 'V027 unexpected owner, settings or privileges for %', v_fn.fn;
    END IF;
  END LOOP;
END;
$postcondition$;

INSERT INTO public.schema_migrations (version) VALUES (27);
