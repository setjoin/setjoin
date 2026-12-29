-- WorkerTx calls reserve before restoring EWS runs. The SMTP wrappers also
-- enter through reserve, including when called directly by a SQL worker.
-- Keep envelope ordinals separate from the sorted, unique lock targets.
CREATE OR REPLACE FUNCTION public.smtp_submission_plan(
  p_user_id bigint, p_mailbox_id bigint, p_selector text, p_mode text, p_envelope jsonb
) RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_identity jsonb;
  v_policy text;
  v_recipients jsonb;
  v_sender_mailbox bigint;
  v_alias jsonb;
  v_auto_bcc text;
  v_auto_route jsonb;
  v_routes jsonb;
  v_targets jsonb;
  v_bad boolean;
  v_vacation boolean := current_setting('app.skip_vacation',true) IS DISTINCT FROM 'true';
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    RAISE insufficient_privilege USING MESSAGE='SMTP worker required';
  END IF;
  IF jsonb_typeof(p_envelope) IS DISTINCT FROM 'array' OR p_envelope='[]' THEN
    RAISE EXCEPTION 'Invalid envelope' USING ERRCODE='BZ301', HINT='{"type":"invalidArguments"}';
  END IF;
  IF octet_length(p_selector)>4096 OR jsonb_array_length(p_envelope)>1000 OR EXISTS (
    SELECT 1 FROM jsonb_array_elements(p_envelope) r(addr)
    WHERE jsonb_typeof(addr)<>'string' OR octet_length(addr #>> '{}')>4096
       OR btrim(addr #>> '{}') !~ '^[^@[:space:][:cntrl:]]+@[^@[:space:][:cntrl:]]+$'
  ) THEN
    RAISE EXCEPTION 'Invalid recipients' USING ERRCODE='BZ301', HINT='{"type":"invalidArguments"}';
  END IF;
  v_identity := public.mail_submit_identity(p_user_id,p_mailbox_id,p_selector,p_mode,false);
  SELECT public.mail_sent_policy(m,v_identity->>'mode') INTO STRICT v_policy
    FROM public.mailboxes m WHERE m.id=p_mailbox_id;

  -- RFC 5321 section 2.4. Only a local domain authorizes treating its
  -- mailbox names as case-insensitive. Both wrappers use these same keys
  -- for matching visible headers. Keep every original ordinal separately.
  WITH addresses AS (
    SELECT btrim(value) AS addr,n FROM jsonb_array_elements_text(p_envelope) WITH ORDINALITY r(value,n)
  ), recipients AS (
    SELECT CASE WHEN d.is_local THEN lower(addr)
                ELSE split_part(addr,'@',1)||'@'||lower(split_part(addr,'@',2)) END AS email,
           d.is_local IS TRUE AS is_local,min(n) AS ord
      FROM addresses LEFT JOIN public.domains d ON d.is_local AND lower(d.name)=lower(split_part(addr,'@',2))
     GROUP BY 1,2
  )
  SELECT jsonb_agg(to_jsonb(r) ORDER BY ord) INTO v_recipients FROM recipients r;

  -- The shared From on behalf of a delegate is not the selected identity.
  -- Resolve the selector only on the mailbox authorized for this mode.
  -- A missing alias and an alias without a copy policy are distinct facts.
  v_sender_mailbox := CASE WHEN v_identity->>'mode'='send_on_behalf'
    THEN (v_identity->>'personal_mailbox_id')::bigint ELSE p_mailbox_id END;
  IF v_identity->>'mode'<>'owner' THEN
    SELECT jsonb_build_object('mailbox_id',v_sender_mailbox,'selector',v_identity->>'authorized_from',
             'id',a.id,'email',a.email,'domain_id',a.domain_id),NULLIF(a.bcc_send,'')
      INTO v_alias,v_auto_bcc
      FROM (VALUES (v_sender_mailbox)) s(id)
      LEFT JOIN public.aliases a ON a.mailbox_id=s.id AND lower(a.email)=v_identity->>'authorized_from';
    IF v_auto_bcc IS NOT NULL THEN
      IF public.rule_forwarding_address_valid(to_jsonb(v_auto_bcc)) IS NOT TRUE THEN
        RAISE EXCEPTION 'Invalid sender copy recipient' USING ERRCODE='BZ005';
      END IF;
      IF EXISTS (SELECT FROM public.domains d WHERE d.is_local AND lower(d.name)=lower(split_part(v_auto_bcc,'@',-1))) THEN
        v_auto_bcc := lower(v_auto_bcc);
      ELSE
        v_auto_bcc := left(v_auto_bcc,-length(split_part(v_auto_bcc,'@',-1)))||lower(split_part(v_auto_bcc,'@',-1));
      END IF;
    END IF;
  END IF;

  -- Validate configured destinations using the same predicate as the
  -- transport evaluator. A forward_to creates a queue entry only.
  IF current_setting('app.skip_rules',true) IS DISTINCT FROM 'true' THEN
    IF (SELECT COALESCE(sum(n),0) FROM (
      SELECT greatest(1,jsonb_array_length(r.actions)) AS n FROM public.rules r
       WHERE r.enabled AND r.is_transport_rule AND r.run_on IN ('server','both')
       LIMIT 4097
    ) active)>4096 THEN
      RAISE serialization_failure USING MESSAGE='Unsupported SMTP routing expansion';
    END IF;
    IF EXISTS (
      SELECT FROM public.rules r CROSS JOIN LATERAL jsonb_array_elements(r.actions) a
       WHERE r.enabled AND r.is_transport_rule AND r.run_on IN ('server','both')
         AND a->>'type' IN ('bcc','redirect','forward_to')
         AND public.rule_forwarding_address_valid(a#>'{params,address}') IS NOT TRUE
    ) THEN
      RAISE EXCEPTION 'Invalid transport recipient' USING ERRCODE='BZ005';
    END IF;
  END IF;

  -- Conditions depend on MIME and previous actions. Reserve every possible
  -- transport destination, leaving actual condition evaluation to send().
  -- forward_to only queues a copy. Group members are delivered by primary
  -- address even when their domain would not pass the send-side local test.
  WITH RECURSIVE transport AS MATERIALIZED (
    SELECT DISTINCT lower(btrim(a#>>'{params,address}')) AS addr
      FROM public.rules r CROSS JOIN LATERAL jsonb_array_elements(r.actions) a
     WHERE current_setting('app.skip_rules',true) IS DISTINCT FROM 'true'
       AND r.enabled AND r.is_transport_rule AND r.run_on IN ('server','both')
       AND a->>'type' IN ('bcc','redirect')
  ), walk(mailbox_id,addr,sender,member,depth,vacation,domain_id,is_local,alias_id,via_group) AS (
    -- The seed represents submission, not delivery to the sending mailbox.
    SELECT p_mailbox_id, NULL::text, lower(v_identity->>'wire_from'), NULL::bigint,
           -1, false, NULL::bigint, NULL::boolean, NULL::bigint, NULL::bigint
    UNION ALL
    SELECT CASE WHEN e.member IS NOT NULL OR d.is_local THEN
             COALESCE(a.mailbox_id,b.id,CASE WHEN public.mailbox_lifecycle_delivery_mode(
               d.catch_all_mailbox_id)<>'rejecting' THEN d.catch_all_mailbox_id END) END,
           e.addr,e.sender,e.member,e.depth,e.vacation,d.id,d.is_local,a.id,e.via_group
      FROM walk w JOIN public.mailboxes m ON m.id=w.mailbox_id
      LEFT JOIN public.distribution_groups g ON g.mailbox_id=m.id AND w.depth>=0
      CROSS JOIN LATERAL (
        SELECT child.email AS addr,w.sender,child.id AS member,w.depth+1 AS depth,
               w.vacation,g.id AS via_group
          FROM public.expand_group(g.id) x JOIN public.mailboxes child ON child.id=x.mailbox_id
         WHERE g.id IS NOT NULL AND w.depth<=10
        UNION ALL
        SELECT dest.addr,CASE WHEN w.depth=-1 THEN w.sender ELSE lower(m.email) END,
               NULL::bigint,0,w.depth>=0,NULL::bigint
          FROM LATERAL (
            SELECT value->>'email' AS addr FROM jsonb_array_elements(v_recipients) WHERE w.depth=-1
            UNION SELECT v_auto_bcc WHERE w.depth=-1 AND v_auto_bcc IS NOT NULL
            -- A delegated From can name a shared mailbox. The reply goes
            -- to the authorized envelope, including a personal alias.
            UNION SELECT lower(v_identity->>'envelope_from') WHERE w.depth>=0
            UNION SELECT CASE WHEN public.rule_forwarding_address_valid(to_jsonb(al.bcc_send))
                              THEN lower(al.bcc_send) END
              FROM public.aliases al WHERE al.mailbox_id=m.id
              AND (w.depth>=0 OR v_identity->>'mode'='owner')
              AND lower(al.email)=lower(CASE WHEN w.depth=-1 THEN p_selector ELSE m.email END)
              AND NULLIF(al.bcc_send,'') IS NOT NULL
            UNION SELECT t.addr FROM transport t
          ) dest
         WHERE w.depth=-1 OR (g.id IS NULL AND v_vacation AND NOT w.vacation
           AND EXISTS (SELECT 1 FROM public.vacation_settings v WHERE v.mailbox_id=m.id
             AND v.enabled AND (v.start_date IS NULL OR v.start_date<=CURRENT_DATE)
             AND (v.end_date IS NULL OR v.end_date>=CURRENT_DATE)))
      ) e
      LEFT JOIN public.domains d ON lower(d.name)=lower(split_part(e.addr,'@',-1))
      LEFT JOIN public.aliases a ON lower(a.email)=lower(e.addr)
        AND public.mailbox_lifecycle_delivery_mode(a.mailbox_id)<>'rejecting'
      LEFT JOIN public.mailboxes b ON lower(b.email)=lower(e.addr)
        AND public.mailbox_lifecycle_delivery_mode(b.id)<>'rejecting'
  ), bounded AS (
    -- Bound paths as well as unique destinations (overlapping groups).
    SELECT * FROM walk WHERE depth>=0 LIMIT 4097
  )
  SELECT COALESCE(jsonb_agg(route ORDER BY route),'[]'::jsonb),count(*)>4096 OR bool_or(invalid)
    INTO v_routes,v_bad
    FROM (SELECT jsonb_build_object('addr',addr,'sender',sender,'mailbox_id',mailbox_id,
                   'domain_id',domain_id,'is_local',is_local,'alias_id',alias_id,'group_id',via_group,
                   'member',member,'vacation',vacation) AS route,
                 depth>10 OR addr IS NULL OR
                 (member IS NOT NULL AND mailbox_id IS NOT NULL AND member<>mailbox_id) AS invalid
            FROM bounded) paths;
  IF v_bad IS DISTINCT FROM false THEN
    RAISE serialization_failure USING MESSAGE='Unsupported SMTP routing expansion';
  END IF;

  IF v_alias IS NOT NULL THEN
    -- A local archive alias may itself be reassigned between hold and
    -- release. Bind its resolved destination as well as its spelling.
    IF v_auto_bcc IS NOT NULL THEN
      SELECT r INTO v_auto_route FROM jsonb_array_elements(v_routes) r
        WHERE r->>'addr'=v_auto_bcc AND r->>'member' IS NULL AND r->>'vacation'='false';
      -- A disabled archive must not silently turn into delivery to the
      -- domain's catch-all. Ordinary RCPT routing remains unchanged.
      IF v_auto_route IS NULL OR (v_auto_route->>'is_local'='true' AND (
          v_auto_route->>'mailbox_id' IS NULL
          OR EXISTS (SELECT FROM public.mailboxes m WHERE lower(m.email)=v_auto_bcc
             AND public.mailbox_lifecycle_delivery_mode(m.id)='rejecting')
          OR EXISTS (SELECT FROM public.aliases a WHERE lower(a.email)=v_auto_bcc
             AND public.mailbox_lifecycle_delivery_mode(a.mailbox_id)='rejecting'))) THEN
        RAISE EXCEPTION 'Sender copy recipient unavailable' USING ERRCODE='BZ007';
      END IF;
    END IF;
    v_alias := v_alias || jsonb_build_object('target',v_auto_bcc,'route',v_auto_route);
  END IF;

  WITH ids AS (
    SELECT p_mailbox_id AS id
    UNION SELECT id FROM public.mailboxes WHERE user_id=p_user_id AND is_primary
    UNION SELECT (r->>'mailbox_id')::bigint FROM jsonb_array_elements(v_routes) r
    UNION SELECT (r->>'member')::bigint FROM jsonb_array_elements(v_routes) r
  )
  SELECT jsonb_agg(jsonb_build_object('mailbox_id',m.id,'tenant_id',m.domain_id,
           'user_id',m.user_id,'email',m.email,'group_id',g.id,
           'auto_bcc',(SELECT COALESCE(jsonb_agg(jsonb_build_array(a.id,a.bcc_send) ORDER BY a.id),'[]'::jsonb)
             FROM public.aliases a WHERE a.mailbox_id=m.id AND NULLIF(a.bcc_send,'') IS NOT NULL
               AND (lower(a.email)=lower(m.email) OR (m.id=v_sender_mailbox AND lower(a.email)=lower(p_selector)))),
           'delivery',public.mailbox_lifecycle_delivery_mode(m.id)) ORDER BY m.id),
         bool_or(m.id<=0 OR m.domain_id<=0 OR m.user_id<=0)
    INTO v_targets,v_bad
    FROM ids JOIN public.mailboxes m ON m.id=ids.id
    LEFT JOIN public.distribution_groups g ON g.mailbox_id=m.id;
  IF v_bad OR v_targets IS NULL OR p_user_id<=0 THEN
    RAISE serialization_failure USING MESSAGE='Invalid SMTP mailbox binding';
  END IF;
  RETURN jsonb_build_object('authority',v_identity,'sent_policy',v_policy,
    'policy',public.mail_policy_fingerprint(p_mailbox_id),'envelope',p_envelope,
    'recipients',v_recipients,'sender_alias',v_alias,'targets',v_targets,'routes',v_routes);
END;
$$;

CREATE OR REPLACE FUNCTION public.smtp_submission_assert_target(p_tenant_id bigint,p_mailbox_id bigint)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_key bigint := hashtextextended('ews-cutover:'||p_tenant_id||':'||p_mailbox_id,0);
  v_plan jsonb := NULLIF(current_setting('app.smtp_submission_reservation',true),'')::jsonb;
BEGIN
  -- A custom setting is not a capability. Require both the live binding and
  -- the backend's exclusive single-bigint lock, as in ews_target_write_append.
  IF NOT public.rls_caller_is_privileged() OR v_plan IS NULL OR pg_current_xact_id_if_assigned() IS NULL
     OR current_setting('app.smtp_submission_xid',true) IS DISTINCT FROM pg_current_xact_id_if_assigned()::text
     OR NOT EXISTS (
       SELECT 1 FROM public.mailboxes m LEFT JOIN public.distribution_groups g ON g.mailbox_id=m.id
        WHERE m.id=p_mailbox_id AND m.domain_id=p_tenant_id
          AND v_plan->'targets' @> jsonb_build_array(jsonb_build_object(
            'mailbox_id',m.id,'tenant_id',m.domain_id,'user_id',m.user_id,'email',m.email,'group_id',g.id))
     ) OR NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_locks l
        WHERE l.pid=pg_backend_pid() AND l.locktype='advisory' AND l.granted
          AND l.mode='ExclusiveLock' AND l.objsubid=1
          AND l.classid::bigint=((v_key >> 32) & 4294967295)
          AND l.objid::bigint=(v_key & 4294967295)
     ) THEN
    RAISE serialization_failure USING MESSAGE='Unreserved SMTP submission target';
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION public.smtp_submission_reserve(
  p_user_id bigint, p_mailbox_id bigint, p_selector text, p_mode text, p_envelope jsonb, p_raw_ref text
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_phase text := NULLIF(current_setting('app.smtp_submission_phase',true),'');
  v_prior jsonb := NULLIF(current_setting('app.smtp_submission_reservation',true),'')::jsonb;
  v_plan jsonb;
  v_ids bigint[];
  v_users bigint[];
  v_key bigint;
  v_held_keys bigint[];
  v_count bigint;
  v_runs bigint[];
  v_sources bigint[];
  v_heads bigint[];
  v_versions jsonb;
  v_lock_ms integer;
  v_verified text := NULLIF(current_setting('app.smtp_submission_verified',true),'');
  v_staged text := NULLIF(current_setting('app.smtp_submission_transfer',true),'');
  v_transfer jsonb;
  v_try boolean := v_phase IS NOT DISTINCT FROM 'replay' OR v_prior IS NOT NULL OR
    COALESCE(current_setting('app.smtp_submission_xid',true)=pg_current_xact_id_if_assigned()::text,false);
BEGIN
  IF NULLIF(p_raw_ref,'') IS NULL OR octet_length(p_raw_ref)>157286400 THEN
    RAISE EXCEPTION 'Missing submission reference' USING ERRCODE='BZ301', HINT='{"type":"invalidArguments"}';
  END IF;
  BEGIN
    v_plan := public.smtp_submission_plan(p_user_id,p_mailbox_id,p_selector,p_mode,p_envelope);
  EXCEPTION WHEN SQLSTATE 'BZ002' OR SQLSTATE 'BZ003' THEN
    IF v_prior IS NULL THEN RAISE; END IF;
    RAISE serialization_failure USING MESSAGE='SMTP submission authority changed';
  END;
  IF v_prior IS NOT NULL AND (v_plan IS DISTINCT FROM v_prior OR pg_current_xact_id_if_assigned() IS NULL OR
       current_setting('app.smtp_submission_xid',true) IS DISTINCT FROM pg_current_xact_id_if_assigned()::text OR
       current_setting('app.smtp_submission_raw_key',true) IS DISTINCT FROM public.blob_gc_lock_key(p_raw_ref)::text) THEN
    RAISE serialization_failure USING MESSAGE='SMTP submission reservation changed';
  END IF;
  -- Only a second entry through a worker wrapper can consume a staged
  -- transfer. Bind the exact post-rewrite object as well as the lock key.
  -- The wrapper checks the Message-ID before either send overload runs.
  IF v_staged IS NOT NULL THEN
    IF v_prior IS NULL OR v_phase IS DISTINCT FROM 'dispatch'
       OR NOT pg_input_is_valid(v_staged,'jsonb') THEN
      RAISE serialization_failure USING MESSAGE='Unexpected SMTP transfer metadata';
    END IF;
    v_transfer := v_staged::jsonb;
    IF jsonb_typeof(v_transfer->'requires_binarymime') IS DISTINCT FROM 'boolean'
       OR NULLIF(v_transfer->>'message_id','') IS NULL
       OR v_transfer IS DISTINCT FROM jsonb_build_object(
         'xid',pg_current_xact_id()::text,'authority',v_plan->'authority','envelope',p_envelope,
         'raw_ref',p_raw_ref,'message_id',v_transfer->>'message_id',
         'requires_binarymime',v_transfer->'requires_binarymime') THEN
      RAISE serialization_failure USING MESSAGE='SMTP transfer metadata changed';
    END IF;
  END IF;
  SELECT array_agg((t->>'mailbox_id')::bigint ORDER BY (t->>'mailbox_id')::bigint)
    INTO v_ids FROM jsonb_array_elements(v_plan->'targets') t;
  SELECT array_agg(id ORDER BY id) INTO v_users FROM (
    SELECT p_user_id AS id
    UNION SELECT (t->>'user_id')::bigint FROM jsonb_array_elements(v_plan->'targets') t
  ) u WHERE id IS NOT NULL;

  -- Direct workers can have lock_timeout disabled. Bound their first
  -- admission without widening a stricter WorkerTx deadline.
  IF NOT v_try THEN
    SELECT setting::integer INTO STRICT v_lock_ms FROM pg_catalog.pg_settings WHERE name='lock_timeout';
    IF v_lock_ms=0 OR v_lock_ms>3000 THEN
      PERFORM set_config('lock_timeout','3s',true);
    END IF;
  END IF;
  IF current_setting('synchronous_commit')='off' THEN
    PERFORM set_config('synchronous_commit','on',true);
  END IF;

  -- Ranks 2 and 3. Sort signed keys, not their input strings. Re-entry
  -- and replay (already holding an approval row) must never block.
  IF v_prior IS NOT NULL THEN
    SELECT ARRAY(SELECT (l.classid::bigint << 32) | l.objid::bigint
      FROM pg_catalog.pg_locks l WHERE l.pid=pg_backend_pid() AND l.locktype='advisory'
        AND l.granted AND l.mode='ExclusiveLock' AND l.objsubid=1) INTO v_held_keys;
  END IF;
  -- A vacation response is inline MIME and has no object-store key.
  v_key := public.blob_gc_lock_key(p_raw_ref);
  IF NOT v_try THEN
    PERFORM pg_advisory_xact_lock_shared(v_key);
  ELSIF NOT pg_try_advisory_xact_lock_shared(v_key) THEN
    RAISE lock_not_available USING MESSAGE='SMTP publication busy';
  END IF;
  FOR v_key IN
    SELECT DISTINCT hashtextextended('ews-cutover:'||(t->>'tenant_id')||':'||(t->>'mailbox_id'),0) AS k
      FROM jsonb_array_elements(v_plan->'targets') t ORDER BY k
  LOOP
    IF v_prior IS NOT NULL AND NOT (v_key=ANY(v_held_keys)) THEN
      RAISE serialization_failure USING MESSAGE='Lost SMTP cutover reservation';
    END IF;
    IF NOT v_try THEN
      PERFORM pg_advisory_xact_lock(v_key);
    ELSIF NOT pg_try_advisory_xact_lock(v_key) THEN
      RAISE lock_not_available USING MESSAGE='SMTP cutover reservation busy';
    END IF;
  END LOOP;

  -- Ranks 4 through 6. Do not take a weaker sender lock and upgrade
  -- after fan-out. A conflicting lifecycle or routing writer defers us.
  IF v_try THEN
    PERFORM 1 FROM public.users u WHERE u.id=ANY(v_users) ORDER BY u.id FOR UPDATE NOWAIT;
  ELSE
    PERFORM 1 FROM public.users u WHERE u.id=ANY(v_users) ORDER BY u.id FOR UPDATE;
  END IF;
  GET DIAGNOSTICS v_count = ROW_COUNT;
  IF v_count<>cardinality(v_users) THEN
    RAISE serialization_failure USING MESSAGE='SMTP submission holder disappeared';
  END IF;
  IF v_try THEN
    PERFORM 1 FROM public.mailboxes m WHERE m.id=ANY(v_ids) ORDER BY m.id FOR UPDATE NOWAIT;
  ELSE
    PERFORM 1 FROM public.mailboxes m WHERE m.id=ANY(v_ids) ORDER BY m.id FOR UPDATE;
  END IF;
  GET DIAGNOSTICS v_count = ROW_COUNT;
  IF v_count<>cardinality(v_ids) THEN
    RAISE serialization_failure USING MESSAGE='SMTP submission mailbox disappeared';
  END IF;
  IF v_try THEN
    PERFORM 1 FROM public.mailbox_lifecycle WHERE mailbox_id=ANY(v_ids)
      ORDER BY mailbox_id FOR SHARE NOWAIT;
    PERFORM 1 FROM public.mailbox_delegates WHERE mailbox_id=p_mailbox_id AND user_id=p_user_id
      ORDER BY mailbox_id,user_id,permission FOR SHARE NOWAIT;
    PERFORM 1 FROM public.aliases WHERE mailbox_id=ANY(v_ids) ORDER BY id FOR SHARE NOWAIT;
    PERFORM 1 FROM public.domains WHERE catch_all_mailbox_id=ANY(v_ids)
      OR id IN (SELECT (r->>'domain_id')::bigint FROM jsonb_array_elements(v_plan->'routes') r)
      ORDER BY id FOR SHARE NOWAIT;
    PERFORM 1 FROM public.distribution_groups WHERE mailbox_id=ANY(v_ids) ORDER BY id FOR UPDATE NOWAIT;
    PERFORM 1 FROM public.distribution_group_members gm JOIN public.distribution_groups g ON g.id=gm.group_id
      WHERE g.mailbox_id=ANY(v_ids) ORDER BY gm.group_id,gm.mailbox_id FOR SHARE OF gm NOWAIT;
    PERFORM 1 FROM public.vacation_settings WHERE mailbox_id=ANY(v_ids) ORDER BY mailbox_id FOR SHARE NOWAIT;
    PERFORM 1 FROM public.rules WHERE enabled AND is_transport_rule AND run_on IN ('server','both')
      ORDER BY id FOR SHARE NOWAIT;
  ELSE
    PERFORM 1 FROM public.mailbox_lifecycle WHERE mailbox_id=ANY(v_ids)
      ORDER BY mailbox_id FOR SHARE;
    PERFORM 1 FROM public.mailbox_delegates WHERE mailbox_id=p_mailbox_id AND user_id=p_user_id
      ORDER BY mailbox_id,user_id,permission FOR SHARE;
    PERFORM 1 FROM public.aliases WHERE mailbox_id=ANY(v_ids) ORDER BY id FOR SHARE;
    PERFORM 1 FROM public.domains WHERE catch_all_mailbox_id=ANY(v_ids)
      OR id IN (SELECT (r->>'domain_id')::bigint FROM jsonb_array_elements(v_plan->'routes') r)
      ORDER BY id FOR SHARE;
    PERFORM 1 FROM public.distribution_groups WHERE mailbox_id=ANY(v_ids) ORDER BY id FOR UPDATE;
    PERFORM 1 FROM public.distribution_group_members gm JOIN public.distribution_groups g ON g.id=gm.group_id
      WHERE g.mailbox_id=ANY(v_ids) ORDER BY gm.group_id,gm.mailbox_id FOR SHARE OF gm;
    PERFORM 1 FROM public.vacation_settings WHERE mailbox_id=ANY(v_ids) ORDER BY mailbox_id FOR SHARE;
    PERFORM 1 FROM public.rules WHERE enabled AND is_transport_rule AND run_on IN ('server','both')
      ORDER BY id FOR SHARE;
  END IF;
  BEGIN
    IF public.smtp_submission_plan(p_user_id,p_mailbox_id,p_selector,p_mode,p_envelope)
       IS DISTINCT FROM v_plan THEN
      RAISE serialization_failure USING MESSAGE='SMTP submission routing changed';
    END IF;
  EXCEPTION WHEN SQLSTATE 'BZ002' OR SQLSTATE 'BZ003' THEN
    RAISE serialization_failure USING MESSAGE='SMTP submission authority changed';
  END;

  -- The first call returns to Rust for signature, history and window
  -- verification. On wrapper entry check both histories under ranks 7/8.
  -- The worker echoes {run_id: lowercase version hex} for each latest
  -- restored head in app.smtp_submission_verified. Consume it exactly once.
  IF v_verified IS NOT NULL AND (v_prior IS NULL OR v_phase IS DISTINCT FROM 'dispatch') THEN
    RAISE serialization_failure USING MESSAGE='Unexpected SMTP submission verification';
  END IF;
  IF v_phase IS NOT NULL THEN
    IF v_try THEN
      SELECT ARRAY(SELECT j.id FROM public.migration_jobs j
        WHERE j.target_mailbox_id=ANY(v_ids) AND j.progress ? 'ewsFenceV2'
        ORDER BY j.id FOR UPDATE NOWAIT) INTO v_runs;
      SELECT ARRAY(SELECT i.job_id FROM public.migration_source_instances i
        WHERE i.job_id=ANY(v_runs) AND i.source_type='ews'
        ORDER BY i.job_id,i.id FOR UPDATE NOWAIT) INTO v_sources;
      SELECT ARRAY(SELECT h.run_id FROM public.ews_cutover_heads h
        WHERE h.mailbox_id=ANY(v_ids) ORDER BY h.run_id FOR UPDATE NOWAIT) INTO v_heads;
    ELSE
      SELECT ARRAY(SELECT j.id FROM public.migration_jobs j
        WHERE j.target_mailbox_id=ANY(v_ids) AND j.progress ? 'ewsFenceV2'
        ORDER BY j.id FOR UPDATE) INTO v_runs;
      SELECT ARRAY(SELECT i.job_id FROM public.migration_source_instances i
        WHERE i.job_id=ANY(v_runs) AND i.source_type='ews'
        ORDER BY i.job_id,i.id FOR UPDATE) INTO v_sources;
      SELECT ARRAY(SELECT h.run_id FROM public.ews_cutover_heads h
        WHERE h.mailbox_id=ANY(v_ids) ORDER BY h.run_id FOR UPDATE) INTO v_heads;
    END IF;
    IF v_runs<>v_heads OR v_runs<>v_sources OR
       (cardinality(v_heads)>0 AND (v_prior IS NULL OR v_phase<>'dispatch')) THEN
      RAISE serialization_failure USING MESSAGE='SMTP submission requires EWS verification';
    END IF;
    IF cardinality(v_heads)=0 AND v_verified IS NOT NULL THEN
      RAISE serialization_failure USING MESSAGE='Unexpected SMTP submission verification';
    END IF;
    IF cardinality(v_heads)>0 THEN
      IF v_verified IS NULL OR NOT pg_input_is_valid(v_verified,'jsonb') THEN
        RAISE serialization_failure USING MESSAGE='Unverified SMTP submission fence';
      END IF;
      -- Sequence zero is the signed cutover anchor, with a real digest.
      -- The next Create must still fit the unsigned 32-bit journal.
      SELECT jsonb_object_agg(h.run_id,encode(h.version_sha256,'hex')) INTO v_versions
        FROM (SELECT DISTINCT ON (mailbox_id) * FROM public.ews_cutover_heads
              WHERE run_id=ANY(v_heads) ORDER BY mailbox_id,run_id DESC) h
        JOIN public.migration_jobs j ON j.id=h.run_id
        JOIN public.mailboxes m ON m.id=h.mailbox_id AND m.domain_id=h.tenant_id AND m.user_id=h.holder_id
       WHERE j.target_mailbox_id=m.id AND j.user_id=m.user_id AND j.source_type='ews' AND j.status='completed'
         AND octet_length(h.signed_evidence)>0 AND h.journal_sequence BETWEEN 0 AND 4294967294
         AND h.journal_sha256 IS NOT NULL
         AND j.progress#>'{ewsFenceV2,checkpoint,head,sequence}'=to_jsonb(h.journal_sequence)
         AND public.ews_fence_bytes(j.progress#>'{ewsFenceV2,checkpoint,head,sha256}',32)=h.journal_sha256
         AND j.progress#>>'{ewsFenceV2,checkpoint,cutover_at_unix}' IS NOT NULL
         AND j.progress#>>'{ewsFenceV2,checkpoint,frozen_at_unix}' IS NULL
         AND j.progress#>>'{ewsFenceV2,checkpoint,rolled_back_at_unix}' IS NULL
         AND public.ews_fence_bytes(j.progress#>'{ewsFenceV2,version,sha256}',32)=h.version_sha256;
      IF v_versions IS NULL OR v_versions IS DISTINCT FROM v_verified::jsonb OR
         EXISTS (SELECT 1 FROM public.ews_cutover_heads h WHERE h.run_id=ANY(v_heads)
                 GROUP BY h.mailbox_id HAVING NOT (v_versions ? max(h.run_id)::text)) THEN
        RAISE serialization_failure USING MESSAGE='Unverified SMTP submission fence';
      END IF;
    END IF;
  END IF;
  IF v_lock_ms=0 OR v_lock_ms>3000 THEN
    PERFORM set_config('lock_timeout',v_lock_ms::text,true);
  END IF;
  IF v_transfer IS NOT NULL THEN
    -- An active transfer lacks the two reservation fields and can never
    -- serve as the staged input to another dispatch, even in the same XID.
    PERFORM set_config('app.smtp_submission_transfer',
      (v_transfer - 'authority' - 'envelope')::text,true);
  END IF;
  PERFORM set_config('app.smtp_submission_verified','',true);
  PERFORM set_config('app.smtp_submission_xid',pg_current_xact_id()::text,true);
  PERFORM set_config('app.smtp_submission_raw_key',public.blob_gc_lock_key(p_raw_ref)::text,true);
  PERFORM set_config('app.smtp_submission_reservation',v_plan::text,true);
  PERFORM set_config('app.smtp_submission_creates','[]',true);
  RETURN v_plan;
END;
$$;

ALTER FUNCTION public.smtp_submission_plan(bigint,bigint,text,text,jsonb) OWNER TO setjoin_worker;
ALTER FUNCTION public.smtp_submission_reserve(bigint,bigint,text,text,jsonb,text) OWNER TO setjoin_worker;
ALTER FUNCTION public.smtp_submission_assert_target(bigint,bigint) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.smtp_submission_plan(bigint,bigint,text,text,jsonb),
  public.smtp_submission_reserve(bigint,bigint,text,text,jsonb,text),
  public.smtp_submission_assert_target(bigint,bigint) FROM PUBLIC, setjoin_app, setjoin_owner;
GRANT EXECUTE ON FUNCTION public.smtp_submission_plan(bigint,bigint,text,text,jsonb),
  public.smtp_submission_reserve(bigint,bigint,text,text,jsonb,text),
  public.smtp_submission_assert_target(bigint,bigint) TO setjoin_worker;
