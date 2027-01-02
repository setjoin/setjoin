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
    SELECT bool_or(a.id = ANY(v_assignments) AND 'mam.write' = ANY(g.permissions) AND a.scope_type IS NULL),
           bool_or(coalesce(a.domain_override, g.domain_scope) IS NOT NULL)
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

-- V035 installs the scope columns and live configuration index before replay.
-- Resolve the same effective grant for reads and writes. The original host
-- mints Generation(1). New hosts bind the verified generation transactionally.
-- Neither an agent grant nor an impersonator has a verifiable ICS binding.
CREATE OR REPLACE FUNCTION public.ex13_ics_authority(p_mailbox_id bigint)
RETURNS TABLE (tenant_id bigint, actor_user_id bigint, owner_user_id bigint,
               binding_generation bigint, authority_generation numeric,
               grant_instance uuid, can_upload boolean)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
  WITH session_scope AS (
    SELECT nullif(current_setting('app.current_user_id',true),'')::bigint AS actor,
           nullif(current_setting('app.current_tenant_id',true),'')::bigint AS tenant,
           nullif(current_setting('app.current_mailbox_id',true),'')::bigint AS mailbox,
           coalesce(nullif(current_setting('app.current_authority_generation',true),'')::numeric,1) AS authority
    WHERE nullif(current_setting('app.current_impersonator_id',true),'') IS NULL
      AND nullif(current_setting('app.current_agent_grant_id',true),'') IS NULL
  )
  SELECT s.tenant, s.actor, m.user_id, l.generation, s.authority, d.grant_instance,
         (s.actor = m.user_id OR d.permission = 'full_access') IS TRUE
    FROM session_scope s
    JOIN public.mailboxes m ON m.id = s.mailbox AND m.domain_id = s.tenant AND m.enabled
    JOIN public.users a ON a.id = s.actor AND a.domain_id = s.tenant AND a.enabled
    JOIN public.mailbox_lifecycle l ON l.mailbox_id = m.id AND l.access_state = 'active'
    LEFT JOIN public.users u ON u.id = m.user_id AND u.domain_id = s.tenant AND u.enabled
    LEFT JOIN LATERAL (
      SELECT g.grant_instance, g.permission FROM public.mailbox_delegates g
        WHERE g.mailbox_id = m.id AND g.user_id = s.actor
          AND g.permission IN ('read','full_access')
        ORDER BY (g.permission = 'full_access') DESC LIMIT 1
    ) d ON s.actor IS DISTINCT FROM m.user_id
    WHERE m.id = p_mailbox_id AND s.actor > 0 AND s.tenant > 0 AND s.mailbox > 0
      AND s.authority BETWEEN 1 AND 18446744073709551615 AND s.authority = trunc(s.authority)
      AND public.mailbox_lifecycle_access_allowed(m.id)
      AND ((l.binding_state = 'bound' AND l.bound_user_id = u.id)
        OR (l.binding_state = 'shared' AND l.bound_user_id IS NULL AND m.user_id IS NULL))
      AND (s.actor = m.user_id OR d.grant_instance IS NOT NULL)
$$;

-- Pin the originally observed binding and grant across waits, in the same
-- user/mailbox/lifecycle order as detach and delegation changes.
CREATE OR REPLACE FUNCTION public.ex13_lock_ics_mailbox(p_mailbox_id bigint, p_upload boolean)
RETURNS TABLE (tenant_id bigint, actor_user_id bigint, binding_generation bigint,
               authority_generation numeric, grant_instance uuid)
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_scope record;
BEGIN
  IF current_user <> 'setjoin_worker' THEN
    RAISE EXCEPTION 'Exchange access denied' USING ERRCODE='42501';
  END IF;
  SELECT a.* INTO v_scope FROM public.ex13_ics_authority(p_mailbox_id) a
    WHERE p_upload IS NOT NULL AND (NOT p_upload OR a.can_upload);
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Exchange access denied' USING ERRCODE='42501';
  END IF;
  PERFORM 1 FROM public.users u
    WHERE u.id IN (v_scope.actor_user_id,v_scope.owner_user_id)
    ORDER BY u.id FOR NO KEY UPDATE;
  PERFORM 1 FROM public.mailboxes m
    WHERE m.id = p_mailbox_id AND m.domain_id = v_scope.tenant_id
      AND m.user_id IS NOT DISTINCT FROM v_scope.owner_user_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Exchange access denied' USING ERRCODE='42501';
  END IF;
  PERFORM 1 FROM public.mailbox_lifecycle l
    WHERE l.mailbox_id = p_mailbox_id AND l.generation = v_scope.binding_generation FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Exchange access denied' USING ERRCODE='42501';
  END IF;
  IF v_scope.grant_instance IS NOT NULL THEN
    PERFORM 1 FROM public.mailbox_delegates d
      WHERE d.mailbox_id = p_mailbox_id AND d.user_id = v_scope.actor_user_id
        AND d.grant_instance = v_scope.grant_instance FOR SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Exchange access denied' USING ERRCODE='42501';
    END IF;
  END IF;
  RETURN QUERY
    SELECT a.tenant_id, a.actor_user_id, a.binding_generation, a.authority_generation, a.grant_instance
      FROM public.ex13_ics_authority(p_mailbox_id) a
      WHERE a.tenant_id = v_scope.tenant_id AND a.actor_user_id = v_scope.actor_user_id
        AND a.owner_user_id IS NOT DISTINCT FROM v_scope.owner_user_id
        AND a.binding_generation = v_scope.binding_generation
        AND a.authority_generation = v_scope.authority_generation
        AND a.grant_instance IS NOT DISTINCT FROM v_scope.grant_instance
        AND (NOT p_upload OR a.can_upload);
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Exchange access denied' USING ERRCODE='42501';
  END IF;
END;
$$;

-- Never promote an unbound historical checkpoint or transfer a stream.
CREATE OR REPLACE FUNCTION public.mapi_ics_scope_guard()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.actor_user_id IS NULL OR NEW.configuration_id IS NULL
       OR NEW.binding_generation IS NULL OR NEW.authority_generation IS NULL
       OR NEW.impersonator_id IS NOT NULL
       OR (NEW.configuration_id = 1 AND NEW.grant_instance IS NOT NULL) THEN
      RAISE EXCEPTION 'Invalid ICS binding' USING ERRCODE='23514';
    END IF;
  ELSIF (NEW.tenant_id, NEW.mailbox_id, NEW.stream_id, NEW.folder_key, NEW.actor_user_id,
         NEW.configuration_id, NEW.binding_generation, NEW.authority_generation,
         NEW.grant_instance, NEW.impersonator_id) IS DISTINCT FROM
        (OLD.tenant_id, OLD.mailbox_id, OLD.stream_id, OLD.folder_key, OLD.actor_user_id,
         OLD.configuration_id, OLD.binding_generation, OLD.authority_generation,
         OLD.grant_instance, OLD.impersonator_id) THEN
    RAISE EXCEPTION 'Immutable ICS binding' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END;
$$;

-- Commit only a delivered successor. These counters are monotonic revisions,
-- independent of membership removals in the adapter's sparse ICS2 checkpoint.
CREATE OR REPLACE FUNCTION public.mapi_ics_advance_v2(
  p_mailbox_id bigint, p_folder_key text, p_configuration_id numeric, p_stream_id uuid, p_generation bigint,
  p_cn bigint, p_ids bigint, p_read bigint, p_notifications integer DEFAULT 0,
  p_reset boolean DEFAULT false, p_checkpoint bytea DEFAULT NULL
) RETURNS public.mapi_ics_watermarks LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_scope record;
  v_row public.mapi_ics_watermarks%ROWTYPE;
BEGIN
  SELECT * INTO STRICT v_scope FROM public.ex13_lock_ics_mailbox(p_mailbox_id,false);
  IF p_configuration_id IS NULL OR p_configuration_id NOT BETWEEN 1 AND 18446744073709551615
     OR p_configuration_id <> trunc(p_configuration_id) THEN
    RAISE EXCEPTION 'Invalid ICS configuration' USING ERRCODE='BZ040', HINT='{"type":"invalidArguments"}';
  END IF;
  IF p_configuration_id = 1 AND v_scope.grant_instance IS NOT NULL THEN
    RAISE EXCEPTION 'Owner configuration required' USING ERRCODE='42501';
  END IF;
  IF p_notifications IS NULL OR p_notifications < 0 OR p_reset IS NULL
     OR (p_reset AND p_notifications <> 0) THEN
    RAISE EXCEPTION 'Invalid notification count' USING ERRCODE='BZ040', HINT='{"type":"invalidArguments"}';
  END IF;
  IF p_generation = 0 AND p_stream_id IS NULL AND NOT p_reset THEN
    INSERT INTO public.mapi_ics_watermarks
      (tenant_id, mailbox_id, actor_user_id, folder_key, configuration_id,
       binding_generation, authority_generation, grant_instance, impersonator_id,
       cn_set_watermark, id_set_watermark,
       read_state_watermark, notification_count, overflow_pending, checkpoint)
      VALUES (v_scope.tenant_id, p_mailbox_id, v_scope.actor_user_id, p_folder_key, p_configuration_id,
              v_scope.binding_generation, v_scope.authority_generation, v_scope.grant_instance, NULL,
              p_cn, p_ids, p_read,
              least(256,p_notifications), p_notifications > 256, p_checkpoint)
      ON CONFLICT (tenant_id, mailbox_id, actor_user_id, folder_key, configuration_id,
                   binding_generation, authority_generation, grant_instance, impersonator_id)
        WHERE actor_user_id IS NOT NULL DO NOTHING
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
      WHERE w.tenant_id = v_scope.tenant_id AND w.mailbox_id = p_mailbox_id
        AND w.actor_user_id = v_scope.actor_user_id AND w.configuration_id = p_configuration_id
        AND w.binding_generation = v_scope.binding_generation
        AND w.authority_generation = v_scope.authority_generation
        AND w.grant_instance IS NOT DISTINCT FROM v_scope.grant_instance AND w.impersonator_id IS NULL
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
    VALUES (p_mailbox_id, v_scope.actor_user_id, 'mapi_ics_advance',
      jsonb_build_object('stream',v_row.stream_id,'generation',v_row.generation,
                         'overflow',v_row.overflow_pending,'reset',p_reset));
  PERFORM public.app_notify('ics:' || p_mailbox_id, '{"event":"checkpoint_changed"}');
  RETURN v_row;
END;
$$;

-- Configuration 1 is owner-only, including when reached through v2 directly.
CREATE OR REPLACE FUNCTION public.mapi_ics_advance(
  p_mailbox_id bigint, p_folder_key text, p_stream_id uuid, p_generation bigint,
  p_cn bigint, p_ids bigint, p_read bigint, p_notifications integer DEFAULT 0,
  p_reset boolean DEFAULT false, p_checkpoint bytea DEFAULT NULL
) RETURNS public.mapi_ics_watermarks LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
BEGIN
  RETURN public.mapi_ics_advance_v2(p_mailbox_id,p_folder_key,1::numeric,p_stream_id,p_generation,
                                   p_cn,p_ids,p_read,p_notifications,p_reset,p_checkpoint);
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
  v_scope record;
  v_tenant bigint;
  v_generation bigint;
BEGIN
  SELECT * INTO STRICT v_scope FROM public.ex13_lock_ics_mailbox(p_mailbox_id,true);
  v_tenant := v_scope.tenant_id;
  UPDATE public.mapi_ics_watermarks w SET generation = w.generation + 1, updated_at = clock_timestamp()
    WHERE w.mailbox_id = p_mailbox_id AND w.tenant_id = v_tenant
      AND w.actor_user_id = v_scope.actor_user_id AND w.binding_generation = v_scope.binding_generation
      AND w.authority_generation = v_scope.authority_generation
      AND w.grant_instance IS NOT DISTINCT FROM v_scope.grant_instance AND w.impersonator_id IS NULL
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
    VALUES (p_mailbox_id, v_scope.actor_user_id, 'mapi_ics_conflict',
      jsonb_build_object('stream',p_stream_id,'generation',v_generation,'kind',p_kind));
  PERFORM public.app_notify('ics:' || p_mailbox_id, '{"event":"conflict_recorded"}');
  RETURN v_generation;
END;
$$;

-- A row CHECK cannot distinguish a prior transmission from evidence supplied
-- alongside an ACK. Preserve legacy receipts verbatim, including NULL delivery.
CREATE OR REPLACE FUNCTION public.eas_wipe_transition_guard()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.wipe_state IN ('acknowledged','executed') OR NEW.wipe_delivered_at IS NOT NULL THEN
      RAISE EXCEPTION 'Wipe requires prior transition' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
  END IF;
  -- A policy-only update must pass these checks even when no wipe field
  -- changes. In particular, a V035 row has no recoverable wire binding.
  IF (NEW.tenant_id,NEW.mailbox_id,NEW.user_id,NEW.device_id,NEW.company_id,
      NEW.wire_device_id,NEW.enrollment_generation,NEW.revocation_generation) IS DISTINCT FROM
     (OLD.tenant_id,OLD.mailbox_id,OLD.user_id,OLD.device_id,OLD.company_id,
      OLD.wire_device_id,OLD.enrollment_generation,OLD.revocation_generation) THEN
    RAISE EXCEPTION 'Immutable EAS binding' USING ERRCODE='23514';
  END IF;
  IF NEW.grant_generation < OLD.grant_generation OR NEW.policy_key < OLD.policy_key
     OR (OLD.has_been_active AND NOT NEW.has_been_active)
     OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at) THEN
    RAISE EXCEPTION 'Stale EAS grant' USING ERRCODE='23514';
  END IF;
  IF NEW.policy_version IS DISTINCT FROM OLD.policy_version THEN
    IF OLD.policy_version IS NULL OR NEW.policy_version IS NULL OR NEW.policy_version <= OLD.policy_version
       OR NEW.policy_status <> 'unprovisioned' OR OLD.revoked_at IS NOT NULL
       OR NEW.policy_key <> OLD.policy_key OR NEW.has_been_active <> OLD.has_been_active
       OR NEW.grant_generation - OLD.grant_generation <> 1 THEN
      RAISE EXCEPTION 'Invalid EAS policy replacement' USING ERRCODE='23514';
    END IF;
    -- Recheck the administrative fence and the original owner after all
    -- waits. Ordinary wipe authority deliberately allows disabled targets.
    IF nullif(current_setting('app.current_device_id',true),'') IS NOT NULL
       OR nullif(current_setting('app.current_impersonator_id',true),'') IS NOT NULL
       OR nullif(current_setting('app.current_agent_grant_id',true),'') IS NOT NULL
       OR public.ex13_lock_mailbox(OLD.mailbox_id,OLD.device_id,true) IS DISTINCT FROM OLD.user_id
       OR NOT EXISTS (
         SELECT 1 FROM public.mailboxes m
         JOIN public.users u ON u.id=m.user_id AND u.domain_id=m.domain_id AND u.enabled
         JOIN public.mailbox_lifecycle l ON l.mailbox_id=m.id AND l.binding_state='bound'
           AND l.bound_user_id=u.id AND l.access_state='active'
         JOIN public.devices d ON d.user_id=u.id AND d.id=OLD.device_id
         WHERE m.id=OLD.mailbox_id AND m.domain_id=OLD.tenant_id AND m.user_id=OLD.user_id
           AND m.enabled AND d.revoked_at IS NULL AND NOT d.wipe_requested
           AND d.enroll_state IN ('approved','enrolled')
       ) THEN
      RAISE EXCEPTION 'Policy replacement denied' USING ERRCODE='42501';
    END IF;
  ELSIF NEW.policy_status IS DISTINCT FROM OLD.policy_status AND NEW.policy_status <> 'revoked' THEN
    IF OLD.revoked_at IS NOT NULL OR NEW.grant_generation - OLD.grant_generation <> 1
       OR NOT (
         (OLD.policy_status = 'offered' AND NEW.policy_status = 'blocked'
           AND NEW.policy_key = OLD.policy_key AND NEW.has_been_active = OLD.has_been_active)
         OR (OLD.policy_status = 'offered' AND NEW.policy_status = 'active'
           AND NEW.policy_key = OLD.policy_key + 1 AND NEW.has_been_active)
         OR (OLD.policy_status IN ('active','unprovisioned') AND NEW.policy_status = 'offered'
           AND NEW.policy_key = OLD.policy_key + 1 + OLD.policy_key % 2
           AND NEW.has_been_active = OLD.has_been_active)
       ) THEN
      RAISE EXCEPTION 'Invalid EAS policy transition' USING ERRCODE='23514';
    END IF;
  ELSIF NEW.policy_key <> OLD.policy_key OR NEW.has_been_active <> OLD.has_been_active THEN
    RAISE EXCEPTION 'Immutable EAS issuance history' USING ERRCODE='23514';
  END IF;
  IF (NEW.wipe_state,NEW.wipe_requested_by,NEW.wipe_requested_at,NEW.wipe_delivered_at,
      NEW.wipe_delivery_generation,NEW.wipe_acked_at,NEW.wipe_executed_at) IS NOT DISTINCT FROM
     (OLD.wipe_state,OLD.wipe_requested_by,OLD.wipe_requested_at,OLD.wipe_delivered_at,
      OLD.wipe_delivery_generation,OLD.wipe_acked_at,OLD.wipe_executed_at) THEN
    RETURN NEW;
  END IF;
  IF NEW.grant_generation - OLD.grant_generation IS DISTINCT FROM 1 THEN
    RAISE EXCEPTION 'Invalid wipe generation' USING ERRCODE='23514';
  END IF;
  IF OLD.wipe_state = 'none' AND NEW.wipe_state = 'pending' AND NEW.wipe_delivered_at IS NULL THEN
    RETURN NEW;
  END IF;
  IF (NEW.wipe_requested_by,NEW.wipe_requested_at) IS DISTINCT FROM
     (OLD.wipe_requested_by,OLD.wipe_requested_at) THEN
    RAISE EXCEPTION 'Immutable wipe request' USING ERRCODE='23514';
  END IF;
  IF OLD.wipe_state = 'pending' THEN
    IF OLD.tenant_id IS DISTINCT FROM nullif(current_setting('app.current_tenant_id',true),'')::bigint
       OR OLD.mailbox_id IS DISTINCT FROM nullif(current_setting('app.current_mailbox_id',true),'')::bigint
       OR OLD.user_id IS DISTINCT FROM nullif(current_setting('app.current_user_id',true),'')::bigint
       OR OLD.device_id IS DISTINCT FROM nullif(current_setting('app.current_device_id',true),'')::bigint THEN
      RAISE EXCEPTION 'Device access denied' USING ERRCODE='42501';
    END IF;
    IF NEW.wipe_state = 'pending' AND NEW.wipe_delivery_generation = NEW.grant_generation
       AND NEW.wipe_delivered_at >= greatest(OLD.wipe_requested_at,OLD.wipe_delivered_at) THEN
      RETURN NEW;
    END IF;
  END IF;
  IF (NEW.wipe_delivered_at,NEW.wipe_delivery_generation) IS DISTINCT FROM
     (OLD.wipe_delivered_at,OLD.wipe_delivery_generation) THEN
    RAISE EXCEPTION 'Invalid wipe delivery' USING ERRCODE='23514';
  END IF;
  IF OLD.wipe_state = 'pending' AND NEW.wipe_state = 'acknowledged'
     AND OLD.wipe_delivered_at IS NOT NULL AND OLD.wipe_delivery_generation = OLD.grant_generation THEN
    -- A visible prior version is committed unless this transaction wrote it.
    -- Include subtransaction XIDs, whose locks survive savepoint release.
    IF OLD.xmin IS NULL OR EXISTS (
      SELECT 1 FROM pg_catalog.pg_locks
        WHERE locktype = 'transactionid' AND transactionid = OLD.xmin
          AND pid = pg_backend_pid() AND mode = 'ExclusiveLock' AND granted
    ) THEN
      RAISE EXCEPTION 'Wipe delivery must be committed' USING ERRCODE='42501';
    END IF;
    RETURN NEW;
  END IF;
  IF OLD.wipe_state = 'acknowledged' AND NEW.wipe_state = 'executed'
     AND NEW.wipe_acked_at = OLD.wipe_acked_at THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'Invalid wipe transition' USING ERRCODE='23514';
END;
$$;

-- The host records each transmission with deliver_wipe and retains the returned
-- generation independently of the wire request. Only a positive correlated ACK
-- maps to ack_wipe. On failure leave pending or redeliver at a fresh generation.
-- Wipe transitions are independent of PolicyKey, even for revoked enrollments.
CREATE OR REPLACE FUNCTION public.eas_partnership_transition(
  p_mailbox_id bigint, p_device_id bigint, p_operation text, p_grant_generation bigint,
  p_policy_key bigint, p_company_id bigint, p_wire_device_id text,
  p_enrollment_generation numeric, p_revocation_generation numeric, p_policy_version numeric
) RETURNS public.eas_device_partnerships LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_actor bigint := nullif(current_setting('app.current_user_id',true),'')::bigint;
  v_tenant bigint := nullif(current_setting('app.current_tenant_id',true),'')::bigint;
  v_owner bigint;
  v_row public.eas_device_partnerships%ROWTYPE;
  v_bound boolean := p_company_id IS NOT NULL;
  v_now timestamptz;
BEGIN
  IF p_device_id IS NULL OR p_operation IS NULL OR p_operation NOT IN
     ('offer','ack_policy','sync','block_policy','replace_policy',
      'request_wipe','deliver_wipe','ack_wipe','execute_wipe') THEN
    RAISE EXCEPTION 'Invalid EAS operation' USING ERRCODE='BZ040', HINT='{"type":"invalidArguments"}';
  END IF;
  IF nullif(current_setting('app.current_impersonator_id',true),'') IS NOT NULL
     OR nullif(current_setting('app.current_agent_grant_id',true),'') IS NOT NULL
     OR (p_operation IN ('block_policy','replace_policy') AND NOT v_bound)
     OR (p_operation = 'replace_policy' AND nullif(current_setting('app.current_device_id',true),'') IS NOT NULL) THEN
    RAISE EXCEPTION 'Exchange access denied' USING ERRCODE='42501';
  END IF;
  v_owner := public.ex13_lock_mailbox(p_mailbox_id,p_device_id,
                                      p_operation IN ('request_wipe','execute_wipe','replace_policy'),
                                      p_operation IN ('deliver_wipe','ack_wipe'));
  SELECT e.* INTO v_row FROM public.eas_device_partnerships e
    WHERE e.tenant_id = v_tenant AND e.mailbox_id = p_mailbox_id
      AND e.user_id = v_owner AND e.device_id = p_device_id FOR UPDATE;
  v_now := clock_timestamp();
  IF v_row.device_id IS NULL THEN
    IF p_operation <> 'offer' OR p_grant_generation IS DISTINCT FROM 0
       OR p_policy_key IS DISTINCT FROM 0 THEN
      RAISE EXCEPTION 'Invalid initial EAS grant' USING ERRCODE='42501';
    END IF;
    INSERT INTO public.eas_device_partnerships (tenant_id,mailbox_id,user_id,device_id,
      company_id,wire_device_id,enrollment_generation,revocation_generation,policy_version)
      VALUES (v_tenant,p_mailbox_id,v_owner,p_device_id,
        p_company_id,p_wire_device_id,p_enrollment_generation,p_revocation_generation,p_policy_version)
      RETURNING * INTO v_row;
  ELSE
    IF v_row.grant_generation IS DISTINCT FROM p_grant_generation THEN
      RAISE EXCEPTION 'Stale EAS grant' USING ERRCODE='42501';
    END IF;
    -- Privileged wipe request and confirmation may still use the V035
    -- entry point. A device cannot drop or reconstruct a missing binding.
    IF (v_bound OR p_operation NOT IN ('request_wipe','execute_wipe')) AND (
       (v_row.company_id,v_row.wire_device_id,v_row.enrollment_generation,v_row.revocation_generation)
         IS DISTINCT FROM (p_company_id,p_wire_device_id COLLATE "C",p_enrollment_generation,p_revocation_generation)
       OR (p_operation <> 'replace_policy' AND v_row.policy_version IS DISTINCT FROM p_policy_version)
    ) THEN
      RAISE EXCEPTION 'Stale EAS binding' USING ERRCODE='42501';
    END IF;
    IF p_operation <> 'sync' AND v_row.grant_generation = 9223372036854775807 THEN
      RAISE EXCEPTION 'EAS grant exhausted' USING ERRCODE='42501';
    END IF;
    IF p_operation IN ('offer','ack_policy','sync','block_policy','replace_policy') THEN
      IF v_row.wipe_state <> 'none' OR v_row.revoked_at IS NOT NULL
         OR (v_row.policy_status = 'blocked' AND p_operation <> 'replace_policy') THEN
        RAISE EXCEPTION 'Device blocked' USING ERRCODE='42501';
      END IF;
      IF v_row.policy_key IS DISTINCT FROM p_policy_key THEN
        RAISE EXCEPTION 'Invalid PolicyKey' USING ERRCODE='42501';
      END IF;
      IF p_operation = 'sync' AND v_row.policy_status = 'active' THEN
        v_row.last_sync_at := v_now;
      ELSIF p_operation = 'offer' AND v_row.policy_status = 'offered' THEN
        RETURN v_row;
      ELSIF p_operation = 'replace_policy' AND p_policy_version > v_row.policy_version THEN
        v_row.policy_version := p_policy_version;
        v_row.policy_status := 'unprovisioned';
      ELSIF p_operation = 'block_policy' AND v_row.policy_status = 'offered' THEN
        v_row.policy_status := 'blocked';
      ELSIF p_operation = 'offer' AND v_row.policy_status IN ('active','unprovisioned')
            AND v_row.grant_generation <= 9223372036854775805
            AND v_row.policy_key + v_row.policy_key % 2 <= 4294967293 THEN
        -- Never reuse the unused even partner of a superseded odd offer.
        -- Admit a new offer only when both it and its final key will fit.
        v_row.policy_key := v_row.policy_key + 1 + v_row.policy_key % 2;
        v_row.policy_status := 'offered';
      ELSIF p_operation = 'ack_policy' AND v_row.policy_status = 'offered'
            AND v_row.policy_key < 4294967295 THEN
        v_row.policy_key := v_row.policy_key + 1;
        v_row.policy_status := 'active';
        v_row.has_been_active := true;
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
    ELSIF p_operation = 'deliver_wipe' AND v_row.wipe_state = 'pending' THEN
      v_row.wipe_delivered_at := greatest(v_now, v_row.wipe_requested_at, v_row.wipe_delivered_at);
      v_row.wipe_delivery_generation := v_row.grant_generation + 1;
    ELSIF p_operation = 'ack_wipe' AND v_row.wipe_state = 'pending'
          AND v_row.wipe_delivered_at IS NOT NULL AND v_row.wipe_delivery_generation = p_grant_generation THEN
      v_row.wipe_state := 'acknowledged';
      v_row.wipe_acked_at := greatest(v_now, v_row.wipe_delivered_at);
    ELSIF p_operation = 'execute_wipe' AND v_row.wipe_state = 'acknowledged' THEN
      v_row.wipe_state := 'executed';
      v_row.wipe_executed_at := greatest(v_now, v_row.wipe_acked_at);
    ELSE
      RAISE EXCEPTION 'Invalid wipe transition' USING ERRCODE='42501';
    END IF;

    UPDATE public.eas_device_partnerships e SET
      policy_key = v_row.policy_key, policy_key_generation = v_row.policy_key,
      policy_status = v_row.policy_status, policy_version = v_row.policy_version,
      has_been_active = v_row.has_been_active, wipe_state = v_row.wipe_state,
      wipe_requested_at = v_row.wipe_requested_at, wipe_requested_by = v_row.wipe_requested_by,
      wipe_delivered_at = v_row.wipe_delivered_at, wipe_delivery_generation = v_row.wipe_delivery_generation,
      wipe_acked_at = v_row.wipe_acked_at, wipe_executed_at = v_row.wipe_executed_at,
      revoked_at = v_row.revoked_at, last_sync_at = v_row.last_sync_at, updated_at = v_now,
      grant_generation = e.grant_generation + CASE WHEN p_operation = 'sync' THEN 0 ELSE 1 END
      WHERE e.tenant_id = v_tenant AND e.mailbox_id = p_mailbox_id
        AND e.user_id = v_owner AND e.device_id = p_device_id AND e.grant_generation = p_grant_generation
      RETURNING e.* INTO STRICT v_row;
  END IF;
  INSERT INTO public.mailbox_audit_log(mailbox_id, actor_user_id, action, details)
    VALUES (p_mailbox_id, v_actor, 'eas_' || p_operation,
      jsonb_build_object('device',p_device_id,'generation',v_row.grant_generation,'wipe',v_row.wipe_state,
                         'policyStatus',v_row.policy_status,'policyVersion',v_row.policy_version));
  PERFORM public.app_notify('eas:' || p_mailbox_id, '{"event":"partnership_changed"}');
  RETURN v_row;
END;
$$;

-- Keep the V035 signature, including the optional key for wipe commands.
CREATE OR REPLACE FUNCTION public.eas_partnership_apply(
  p_mailbox_id bigint, p_device_id bigint, p_operation text,
  p_grant_generation bigint, p_policy_key bigint DEFAULT NULL
) RETURNS public.eas_device_partnerships LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
BEGIN
  RETURN public.eas_partnership_transition(p_mailbox_id,p_device_id,p_operation,
    p_grant_generation,p_policy_key,NULL,NULL,NULL,NULL,NULL);
END;
$$;

-- The host supplies trusted enrollment evidence independently of wire input.
-- Replacement uses the current key floor and a strictly newer policy version.
CREATE OR REPLACE FUNCTION public.eas_partnership_apply_bound(
  p_mailbox_id bigint, p_device_id bigint, p_operation text, p_grant_generation bigint,
  p_policy_key bigint, p_company_id bigint, p_wire_device_id text,
  p_enrollment_generation numeric, p_revocation_generation numeric, p_policy_version numeric
) RETURNS public.eas_device_partnerships LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
BEGIN
  IF (p_company_id > 0 AND octet_length(p_wire_device_id) BETWEEN 1 AND 32
      AND p_wire_device_id COLLATE "C" ~ '^[A-Za-z0-9]+$'
      AND p_enrollment_generation BETWEEN 1 AND 18446744073709551615
      AND p_enrollment_generation = trunc(p_enrollment_generation)
      AND p_revocation_generation BETWEEN 1 AND 18446744073709551615
      AND p_revocation_generation = trunc(p_revocation_generation)
      AND p_policy_version BETWEEN 1 AND 18446744073709551615
      AND p_policy_version = trunc(p_policy_version)) IS NOT TRUE THEN
    RAISE EXCEPTION 'Invalid EAS binding' USING ERRCODE='42501';
  END IF;
  RETURN public.eas_partnership_transition(p_mailbox_id,p_device_id,p_operation,
    p_grant_generation,p_policy_key,p_company_id,p_wire_device_id,
    trunc(p_enrollment_generation),trunc(p_revocation_generation),trunc(p_policy_version));
END;
$$;

ALTER FUNCTION public.eas_mailbox_owner_guard() OWNER TO setjoin_worker;
ALTER FUNCTION public.ex13_lock_mailbox(bigint,bigint,boolean,boolean) OWNER TO setjoin_worker;
ALTER FUNCTION public.ex13_ics_authority(bigint) OWNER TO setjoin_worker;
ALTER FUNCTION public.ex13_lock_ics_mailbox(bigint,boolean) OWNER TO setjoin_worker;
ALTER FUNCTION public.mapi_ics_scope_guard() OWNER TO setjoin_worker;
ALTER FUNCTION public.eas_wipe_transition_guard() OWNER TO setjoin_worker;
ALTER FUNCTION public.mapi_ics_advance_v2(bigint,text,numeric,uuid,bigint,bigint,bigint,bigint,integer,boolean,bytea) OWNER TO setjoin_worker;
ALTER FUNCTION public.mapi_ics_advance(bigint,text,uuid,bigint,bigint,bigint,bigint,integer,boolean,bytea) OWNER TO setjoin_worker;
ALTER FUNCTION public.mapi_ics_record_conflict(bigint,uuid,bigint,text,text,bytea,bytea,bytea) OWNER TO setjoin_worker;
ALTER FUNCTION public.eas_partnership_apply(bigint,bigint,text,bigint,bigint) OWNER TO setjoin_worker;
ALTER FUNCTION public.eas_partnership_apply_bound(bigint,bigint,text,bigint,bigint,bigint,text,numeric,numeric,numeric) OWNER TO setjoin_worker;
ALTER FUNCTION public.eas_partnership_transition(bigint,bigint,text,bigint,bigint,bigint,text,numeric,numeric,numeric) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.eas_partnership_transition(bigint,bigint,text,bigint,bigint,bigint,text,numeric,numeric,numeric) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.eas_partnership_apply_bound(bigint,bigint,text,bigint,bigint,bigint,text,numeric,numeric,numeric) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.eas_partnership_apply_bound(bigint,bigint,text,bigint,bigint,bigint,text,numeric,numeric,numeric) TO setjoin_app;
REVOKE ALL ON FUNCTION public.eas_mailbox_owner_guard() FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.ex13_lock_mailbox(bigint,bigint,boolean,boolean) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.ex13_lock_ics_mailbox(bigint,boolean),
  public.mapi_ics_scope_guard(), public.eas_wipe_transition_guard() FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.ex13_ics_authority(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.ex13_ics_authority(bigint) TO setjoin_app, setjoin_owner, setjoin_worker;
REVOKE ALL ON FUNCTION public.mapi_ics_advance(bigint,text,uuid,bigint,bigint,bigint,bigint,integer,boolean,bytea),
  public.mapi_ics_advance_v2(bigint,text,numeric,uuid,bigint,bigint,bigint,bigint,integer,boolean,bytea),
  public.mapi_ics_record_conflict(bigint,uuid,bigint,text,text,bytea,bytea,bytea),
  public.eas_partnership_apply(bigint,bigint,text,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.mapi_ics_advance(bigint,text,uuid,bigint,bigint,bigint,bigint,integer,boolean,bytea),
  public.mapi_ics_advance_v2(bigint,text,numeric,uuid,bigint,bigint,bigint,bigint,integer,boolean,bytea),
  public.mapi_ics_record_conflict(bigint,uuid,bigint,text,text,bytea,bytea,bytea),
  public.eas_partnership_apply(bigint,bigint,text,bigint,bigint) TO setjoin_app;
