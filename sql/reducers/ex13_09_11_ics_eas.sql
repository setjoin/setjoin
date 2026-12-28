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
