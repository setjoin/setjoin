-- EX13-20 (#1568), EX13-21 (#1569). Runner owns the transaction.
-- Shared migration gate and the V019 operator gate, in the same order.
DO $preflight$
BEGIN
  IF current_user <> session_user OR current_user IN ('setjoin_app','setjoin_worker')
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
                    WHERE oid = 'public.schema_migrations'::regclass AND relowner = current_user::regrole)
     OR pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
          IS DISTINCT FROM 'setjoin.schema.v1.771' THEN
    RAISE EXCEPTION 'V029 requires the direct migration owner';
  END IF;
  IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
     NOT BETWEEN 1 AND 5000 THEN
    PERFORM pg_catalog.set_config('lock_timeout','5s',true);
  END IF;
  IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21840)
     OR NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21848) THEN
    RAISE EXCEPTION 'V029 operator lock unavailable';
  END IF;
  LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
  IF (SELECT array_agg(version ORDER BY version) FROM public.schema_migrations)
      IS DISTINCT FROM ARRAY[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28] THEN
    RAISE EXCEPTION 'V029 requires the V028 prefix';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_app'
                 AND NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb))
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_worker'
                    AND rolbypassrls AND NOT rolsuper)
     OR NOT pg_catalog.pg_has_role(current_user,'setjoin_worker','USAGE')
     OR NOT pg_catalog.pg_has_role(current_user,'setjoin_worker','SET')
     OR pg_catalog.pg_has_role('setjoin_worker','setjoin_owner','MEMBER')
     OR pg_catalog.pg_has_role('setjoin_app','setjoin_worker','MEMBER')
     OR pg_catalog.pg_has_role('setjoin_app','setjoin_owner','MEMBER')
     OR pg_catalog.has_database_privilege('setjoin_app',current_database(),'CREATE')
     OR pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE')
     OR pg_catalog.has_schema_privilege('setjoin_app','public','CREATE') THEN
    RAISE EXCEPTION 'V029 requires isolated application and worker roles';
  END IF;
END;
$preflight$;

SELECT pg_catalog.set_config('search_path','public',true);

-- Historical identity is deliberately independent of the mutable mailbox binding.
-- The composite message locator is evidence, never an FK into a monthly partition.
CREATE TABLE public.recoverable_item_versions (
  version_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id bigint NOT NULL CHECK (tenant_id > 0),
  mailbox_id bigint NOT NULL CHECK (mailbox_id > 0),
  user_id bigint CHECK (user_id > 0),
  message_id bigint NOT NULL,
  received_at timestamptz NOT NULL,
  captured_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  folder text NOT NULL CHECK (folder IN ('Versions','Deletions')),
  snapshot jsonb NOT NULL,
  raw_ref text NOT NULL,
  attachment_blobs jsonb NOT NULL CHECK (jsonb_typeof(attachment_blobs) = 'array'),
  FOREIGN KEY (mailbox_id, tenant_id) REFERENCES public.mailboxes(id, domain_id)
);
CREATE INDEX recoverable_history_idx ON public.recoverable_item_versions
  (mailbox_id, tenant_id, message_id, received_at, version_id);
CREATE INDEX recoverable_raw_idx ON public.recoverable_item_versions (raw_ref)
  WHERE length(raw_ref) = 64 AND raw_ref ~ '^[0-9a-f]{64}$';
CREATE INDEX recoverable_attachments_idx ON public.recoverable_item_versions USING gin (attachment_blobs jsonb_path_ops);

CREATE TABLE public.message_tracking_events (
  tenant_id bigint NOT NULL CHECK (tenant_id > 0),
  mailbox_id bigint NOT NULL CHECK (mailbox_id > 0),
  user_id bigint NOT NULL CHECK (user_id > 0),
  transport_id uuid NOT NULL,
  recipient text COLLATE "C" NOT NULL CHECK (octet_length(recipient) BETWEEN 3 AND 320
    AND recipient ~ '^[^@[:space:][:cntrl:]]+@[^@[:space:][:cntrl:]]+$'),
  event_no integer NOT NULL CHECK (event_no > 0),
  outcome text NOT NULL CHECK (outcome IN ('receive','submit','expand','redirect','retry','deliver','fail')),
  detail text NOT NULL CHECK (octet_length(detail) <= 1024 AND detail !~ '[[:cntrl:]]'),
  occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (mailbox_id, tenant_id, user_id, transport_id, recipient, event_no),
  FOREIGN KEY (mailbox_id, tenant_id) REFERENCES public.mailboxes(id, domain_id)
);

CREATE TABLE public.tenant_quota_defaults (
  tenant_id bigint PRIMARY KEY REFERENCES public.domains(id) CHECK (tenant_id > 0),
  issue_warning bigint NOT NULL,
  prohibit_send bigint NOT NULL,
  prohibit_send_receive bigint NOT NULL,
  CHECK (0 < issue_warning AND issue_warning < prohibit_send AND prohibit_send < prohibit_send_receive)
);

CREATE TABLE public.mailbox_quota_overrides (
  tenant_id bigint NOT NULL CHECK (tenant_id > 0),
  mailbox_id bigint NOT NULL CHECK (mailbox_id > 0),
  user_id bigint NOT NULL CHECK (user_id > 0),
  issue_warning bigint,
  prohibit_send bigint,
  prohibit_send_receive bigint,
  PRIMARY KEY (mailbox_id, tenant_id, user_id),
  FOREIGN KEY (mailbox_id, tenant_id) REFERENCES public.mailboxes(id, domain_id) ON DELETE CASCADE,
  CHECK (num_nonnulls(issue_warning,prohibit_send,prohibit_send_receive) IN (0,3)
         AND (issue_warning IS NULL OR (0 < issue_warning AND issue_warning < prohibit_send
              AND prohibit_send < prohibit_send_receive)))
);

-- A batch is its immutable manifest. Source replay returns the original UUID.
CREATE TABLE public.pst_import_batches (
  tenant_id bigint NOT NULL CHECK (tenant_id > 0),
  mailbox_id bigint NOT NULL CHECK (mailbox_id > 0),
  user_id bigint NOT NULL CHECK (user_id > 0),
  batch_id uuid NOT NULL DEFAULT gen_random_uuid(),
  source_sha256 bytea NOT NULL CHECK (octet_length(source_sha256) = 32),
  manifest_sha256 bytea NOT NULL CHECK (octet_length(manifest_sha256) = 32),
  item_sha256 bytea[] NOT NULL CHECK (array_ndims(item_sha256) = 1
    AND array_lower(item_sha256,1) = 1 AND cardinality(item_sha256) BETWEEN 1 AND 100000),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (mailbox_id, tenant_id, user_id, batch_id),
  UNIQUE (mailbox_id, tenant_id, user_id, source_sha256),
  FOREIGN KEY (mailbox_id, tenant_id) REFERENCES public.mailboxes(id, domain_id)
);

-- Checkpoints are the contiguous prefix of committed receipts. No separate
-- cursor or success counter can move ahead of the actual destination effect.
CREATE TABLE public.pst_import_items (
  tenant_id bigint NOT NULL CHECK (tenant_id > 0),
  mailbox_id bigint NOT NULL CHECK (mailbox_id > 0),
  user_id bigint NOT NULL CHECK (user_id > 0),
  batch_id uuid NOT NULL,
  ordinal integer NOT NULL CHECK (ordinal > 0),
  actual_sha256 bytea NOT NULL CHECK (octet_length(actual_sha256) = 32),
  message_id bigint,
  received_at timestamptz,
  quarantine_reason text CHECK (quarantine_reason IN ('digest_mismatch','invalid_item')),
  quarantined_item bytea,
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (mailbox_id, tenant_id, user_id, batch_id, ordinal),
  FOREIGN KEY (mailbox_id, tenant_id, user_id, batch_id)
    REFERENCES public.pst_import_batches(mailbox_id, tenant_id, user_id, batch_id),
  CHECK ((message_id IS NULL) = (received_at IS NULL)
    AND (message_id IS NULL) = (quarantine_reason IS NOT NULL)
    AND (message_id IS NULL) = (quarantined_item IS NOT NULL)
    AND (quarantined_item IS NULL OR actual_sha256 = sha256(quarantined_item)))
);

ALTER TABLE public.recoverable_item_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.recoverable_item_versions FORCE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_quota_defaults ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_quota_defaults FORCE ROW LEVEL SECURITY;
ALTER TABLE public.mailbox_quota_overrides ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.mailbox_quota_overrides FORCE ROW LEVEL SECURITY;
CREATE POLICY mailbox_quota_overrides_owner ON public.mailbox_quota_overrides FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND mailbox_id = (SELECT nullif(current_setting('app.current_mailbox_id',true),'')::bigint)
  AND user_id = (SELECT nullif(current_setting('app.current_user_id',true),'')::bigint)
  AND EXISTS (
    SELECT 1 FROM public.mailboxes m JOIN public.users u
      ON u.id=m.user_id AND u.domain_id=m.domain_id AND u.enabled
    WHERE m.id=mailbox_quota_overrides.mailbox_id AND m.domain_id=mailbox_quota_overrides.tenant_id
      AND m.user_id=mailbox_quota_overrides.user_id AND m.enabled
      AND public.mailbox_lifecycle_access_allowed(m.id)
  )
);
ALTER TABLE public.message_tracking_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.message_tracking_events FORCE ROW LEVEL SECURITY;
CREATE POLICY message_tracking_events_owner ON public.message_tracking_events FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND mailbox_id = (SELECT nullif(current_setting('app.current_mailbox_id',true),'')::bigint)
  AND user_id = (SELECT nullif(current_setting('app.current_user_id',true),'')::bigint)
  AND EXISTS (
    SELECT 1 FROM public.mailboxes m JOIN public.users u
      ON u.id=m.user_id AND u.domain_id=m.domain_id AND u.enabled
    WHERE m.id=message_tracking_events.mailbox_id AND m.domain_id=message_tracking_events.tenant_id
      AND m.user_id=message_tracking_events.user_id AND m.enabled
      AND public.mailbox_lifecycle_access_allowed(m.id)
  )
);
ALTER TABLE public.pst_import_batches ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.pst_import_batches FORCE ROW LEVEL SECURITY;
CREATE POLICY pst_import_batches_owner ON public.pst_import_batches FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND mailbox_id = (SELECT nullif(current_setting('app.current_mailbox_id',true),'')::bigint)
  AND user_id = (SELECT nullif(current_setting('app.current_user_id',true),'')::bigint)
  AND EXISTS (
    SELECT 1 FROM public.mailboxes m JOIN public.users u
      ON u.id=m.user_id AND u.domain_id=m.domain_id AND u.enabled
    WHERE m.id=pst_import_batches.mailbox_id AND m.domain_id=pst_import_batches.tenant_id
      AND m.user_id=pst_import_batches.user_id AND m.enabled
      AND public.mailbox_lifecycle_access_allowed(m.id)
  )
);
ALTER TABLE public.pst_import_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.pst_import_items FORCE ROW LEVEL SECURITY;
CREATE POLICY pst_import_items_owner ON public.pst_import_items FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND mailbox_id = (SELECT nullif(current_setting('app.current_mailbox_id',true),'')::bigint)
  AND user_id = (SELECT nullif(current_setting('app.current_user_id',true),'')::bigint)
  AND EXISTS (
    SELECT 1 FROM public.mailboxes m JOIN public.users u
      ON u.id=m.user_id AND u.domain_id=m.domain_id AND u.enabled
    WHERE m.id=pst_import_items.mailbox_id AND m.domain_id=pst_import_items.tenant_id
      AND m.user_id=pst_import_items.user_id AND m.enabled
      AND public.mailbox_lifecycle_access_allowed(m.id)
  )
);

REVOKE ALL ON TABLE public.recoverable_item_versions, public.tenant_quota_defaults,
  public.mailbox_quota_overrides, public.message_tracking_events, public.pst_import_batches,
  public.pst_import_items FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON SEQUENCE public.recoverable_item_versions_version_id_seq FROM PUBLIC, setjoin_app;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.message_retention_tags, public.retention_policies FROM PUBLIC, setjoin_app;
GRANT SELECT ON TABLE public.mailbox_quota_overrides, public.message_tracking_events,
  public.pst_import_batches, public.pst_import_items TO setjoin_app;
GRANT SELECT, INSERT ON TABLE public.recoverable_item_versions, public.message_tracking_events,
  public.pst_import_batches, public.pst_import_items TO setjoin_worker;
GRANT SELECT, INSERT, UPDATE ON TABLE public.tenant_quota_defaults, public.mailbox_quota_overrides TO setjoin_worker;

GRANT CREATE ON SCHEMA public TO setjoin_worker;

-- EX13-20/21. The request or trusted worker binds all three transaction
-- settings. Only a fenced administrator may select a different owner.
CREATE OR REPLACE FUNCTION public.ex13_bound_owner(p_mailbox_id bigint, p_permission text DEFAULT NULL)
RETURNS bigint LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_actor bigint := nullif(current_setting('app.current_user_id',true),'')::bigint;
  v_tenant bigint := nullif(current_setting('app.current_tenant_id',true),'')::bigint;
  v_owner bigint;
BEGIN
  IF NOT coalesce(v_actor > 0 AND v_tenant > 0 AND p_mailbox_id > 0,false)
     OR p_mailbox_id IS DISTINCT FROM nullif(current_setting('app.current_mailbox_id',true),'')::bigint THEN
    RAISE EXCEPTION 'Missing Exchange scope' USING ERRCODE='42501';
  END IF;
  IF p_permission IS NOT NULL THEN
    PERFORM public.admin_authority_fence();
    PERFORM public.ex13_policy_admin(p_permission);
  END IF;
  SELECT s.user_id INTO v_owner FROM public.account_scope(p_mailbox_id) s
    WHERE s.domain_id = v_tenant AND s.user_id > 0 AND (p_permission IS NOT NULL OR s.user_id = v_actor);
  PERFORM 1 FROM public.users u
    WHERE u.id = v_owner AND u.domain_id = v_tenant AND u.enabled FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Exchange owner unavailable' USING ERRCODE='42501';
  END IF;
  PERFORM 1 FROM public.mailboxes m WHERE m.id = p_mailbox_id
    AND m.domain_id = v_tenant AND m.user_id = v_owner AND m.enabled FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Exchange mailbox unavailable' USING ERRCODE='42501';
  END IF;
  PERFORM 1 FROM public.mailbox_lifecycle l WHERE l.mailbox_id = p_mailbox_id
    AND l.binding_state = 'bound' AND l.bound_user_id = v_owner AND l.access_state = 'active' FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Exchange binding unavailable' USING ERRCODE='42501';
  END IF;
  RETURN v_owner;
END;
$$;

-- The app can edit messages and mailbox preferences. A compliance hold
-- change must still go through the trusted compliance role.
CREATE OR REPLACE FUNCTION public.ex13_hold_authority()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
BEGIN
  IF current_user = 'setjoin_app' THEN
    RAISE EXCEPTION 'Compliance authority required' USING ERRCODE='42501';
  END IF;
  RETURN NEW;
END;
$$;

-- Validate the historical owner on creation only. Detach and reconnect
-- never rewrite evidence or confer it on the next owner.
CREATE OR REPLACE FUNCTION public.ex13_evidence_owner()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
BEGIN
  IF NEW.user_id IS DISTINCT FROM public.ex13_bound_owner(NEW.mailbox_id,
       CASE WHEN TG_TABLE_NAME='mailbox_quota_overrides' THEN 'users.create' END)
     OR NEW.tenant_id IS DISTINCT FROM current_setting('app.current_tenant_id')::bigint THEN
    RAISE EXCEPTION 'Exchange evidence owner mismatch' USING ERRCODE='42501';
  END IF;
  IF TG_TABLE_NAME='pst_import_batches' THEN
    IF EXISTS (SELECT 1 FROM unnest(NEW.item_sha256) d WHERE octet_length(d) IS DISTINCT FROM 32) THEN
      RAISE EXCEPTION 'Invalid PST item digest' USING ERRCODE='22023';
    END IF;
    -- Every component is exactly 32 bytes, so concatenation is unambiguous.
    -- Hash the binary values in ordinal order, independent of bytea_output.
    NEW.manifest_sha256 := (
      SELECT sha256(NEW.source_sha256 || string_agg(d.digest,''::bytea ORDER BY d.ordinal))
      FROM unnest(NEW.item_sha256) WITH ORDINALITY AS d(digest,ordinal)
    );
  END IF;
  RETURN NEW;
END;
$$;

-- Called from both message and attachment changes. Preserve the original
-- envelope, inline body, bare object key and attachment metadata together.
-- Trigger authority comes from OLD, including for background retention jobs.
CREATE OR REPLACE FUNCTION public.recoverable_item_capture()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_message public.messages%ROWTYPE;
  v_box public.mailboxes%ROWTYPE;
  v_folder text := 'Versions';
  v_version bigint;
BEGIN
  IF TG_TABLE_NAME = 'message_attachments' THEN
    SELECT m.* INTO v_message FROM public.messages m
      WHERE m.id = OLD.message_id AND m.received_at = OLD.received_at;
    IF NOT FOUND THEN RETURN OLD; END IF; -- cascade after an allowed purge
  ELSE
    v_message := OLD;
    IF TG_OP = 'UPDATE' AND NEW.is_deleted AND NOT OLD.is_deleted THEN
      v_folder := 'Deletions';
    END IF;
  END IF;
  SELECT m.* INTO v_box FROM public.mailboxes m WHERE m.id = v_message.mailbox_id FOR SHARE;
  IF NOT (v_message.held OR coalesce(v_box.litigation_hold,false) OR EXISTS (
    SELECT 1 FROM public.message_retention_tags t
    LEFT JOIN public.retention_policies p ON p.id = t.policy_id
    WHERE t.message_id = v_message.id AND t.received_at = v_message.received_at
      AND (p.id IS NULL OR p.action = 'hold' OR t.expires_at IS NULL OR t.expires_at > clock_timestamp())
  )) THEN
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
  END IF;
  IF TG_TABLE_NAME <> 'message_attachments' AND TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'Held mail cannot be purged' USING ERRCODE='BZ015', HINT='{"type":"litigation_hold"}';
  END IF;
  INSERT INTO public.recoverable_item_versions
    (tenant_id,mailbox_id,user_id,message_id,received_at,folder,snapshot,raw_ref,attachment_blobs)
  SELECT v_box.domain_id,v_box.id,v_box.user_id,v_message.id,v_message.received_at,v_folder,
    to_jsonb(v_message) - ARRAY['body_tsv','subject_tsv','from_tsv','raw_ref'],v_message.raw_ref,
    coalesce(jsonb_agg((to_jsonb(a) - 'blob_sha256') || jsonb_build_object('sha256',a.blob_sha256)
                       ORDER BY a.id),'[]'::jsonb)
  FROM public.message_attachments a
  WHERE a.message_id = v_message.id AND a.received_at = v_message.received_at
  RETURNING version_id INTO v_version;
  PERFORM public.audit_write(NULL,'exchange.recoverable.capture','mailbox',v_box.id,NULL,
    jsonb_build_object('version',v_version,'folder',v_folder),NULL,NULL,'core');
  PERFORM public.app_notify('exchange:' || v_box.domain_id,'{"event":"recoverable.capture"}');
  IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
  RETURN NEW;
END;
$$;

-- Each envelope recipient has its own ordered stream. Exact retries return
-- the first receipt, including its timestamp. Conflicting retries fail.
CREATE OR REPLACE FUNCTION public.message_tracking_append(
  p_mailbox_id bigint, p_transport_id uuid, p_recipient text, p_event_no integer,
  p_outcome text, p_detail text DEFAULT ''
) RETURNS public.message_tracking_events LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_owner bigint := public.ex13_bound_owner(p_mailbox_id);
  v_tenant bigint := current_setting('app.current_tenant_id')::bigint;
  v_event public.message_tracking_events%ROWTYPE;
BEGIN
  IF p_event_no > 1 AND NOT EXISTS (
    SELECT 1 FROM public.message_tracking_events e WHERE e.mailbox_id=p_mailbox_id
      AND e.tenant_id=v_tenant AND e.user_id=v_owner AND e.transport_id=p_transport_id
      AND e.recipient=p_recipient AND e.event_no=p_event_no-1 AND e.outcome NOT IN ('deliver','fail')
  ) THEN
    RAISE EXCEPTION 'Missing or terminal recipient event' USING ERRCODE='22023';
  END IF;
  INSERT INTO public.message_tracking_events
    (tenant_id,mailbox_id,user_id,transport_id,recipient,event_no,outcome,detail)
    VALUES (v_tenant,p_mailbox_id,v_owner,p_transport_id,p_recipient,p_event_no,p_outcome,p_detail)
    ON CONFLICT DO NOTHING RETURNING * INTO v_event;
  IF NOT FOUND THEN
    SELECT * INTO v_event FROM public.message_tracking_events e WHERE e.mailbox_id=p_mailbox_id
      AND e.tenant_id=v_tenant AND e.user_id=v_owner AND e.transport_id=p_transport_id
      AND e.recipient=p_recipient AND e.event_no=p_event_no;
    IF NOT FOUND OR (v_event.outcome,v_event.detail) IS DISTINCT FROM (p_outcome,p_detail) THEN
      RAISE EXCEPTION 'Tracking event conflict' USING ERRCODE='23505';
    END IF;
  ELSE
    PERFORM public.audit_write(NULL,'exchange.tracking.append','mailbox',p_mailbox_id,NULL,
      jsonb_build_object('transport',p_transport_id,'event',p_event_no,'outcome',p_outcome),NULL,NULL,'core');
    PERFORM public.app_notify('exchange:' || v_tenant,'{"event":"tracking.append"}');
  END IF;
  RETURN v_event;
END;
$$;

-- Tenant defaults require a complete triple. All NULL explicitly resets a
-- mailbox to live inheritance. No defaults means legacy quota_bytes only.
CREATE OR REPLACE FUNCTION public.mailbox_quota_apply(
  p_mailbox_id bigint, p_scope text, p_warning bigint, p_send bigint, p_receive bigint
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_tenant bigint;
  v_owner bigint;
BEGIN
  PERFORM public.admin_authority_fence();
  v_owner := public.ex13_bound_owner(p_mailbox_id,
    CASE WHEN p_scope='tenant' THEN 'domains.write' ELSE 'users.create' END);
  v_tenant := current_setting('app.current_tenant_id')::bigint;
  IF p_scope='tenant' THEN
    INSERT INTO public.tenant_quota_defaults AS d VALUES (v_tenant,p_warning,p_send,p_receive)
    ON CONFLICT (tenant_id) DO UPDATE SET issue_warning=p_warning,
      prohibit_send=p_send,prohibit_send_receive=p_receive WHERE d.tenant_id=v_tenant;
  ELSIF p_scope='mailbox' THEN
    INSERT INTO public.mailbox_quota_overrides AS q
      VALUES (v_tenant,p_mailbox_id,v_owner,p_warning,p_send,p_receive)
    ON CONFLICT (mailbox_id,tenant_id,user_id) DO UPDATE SET issue_warning=p_warning,
      prohibit_send=p_send,prohibit_send_receive=p_receive
      WHERE q.mailbox_id=p_mailbox_id AND q.tenant_id=v_tenant AND q.user_id=v_owner;
  ELSE
    RAISE EXCEPTION 'Unknown quota scope' USING ERRCODE='22023';
  END IF;
  -- AFTER triggers repeat the live permission check and audit the transition.
END;
$$;

CREATE OR REPLACE FUNCTION public.ex13_quota_limits(p_box public.mailboxes)
RETURNS TABLE (source text, issue_warning bigint, prohibit_send bigint, prohibit_send_receive bigint)
LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
  SELECT CASE WHEN q.issue_warning IS NOT NULL THEN 'mailbox'
              WHEN d.tenant_id IS NOT NULL THEN 'tenant' ELSE 'legacy' END,
         coalesce(q.issue_warning,d.issue_warning),coalesce(q.prohibit_send,d.prohibit_send),
         coalesce(q.prohibit_send_receive,d.prohibit_send_receive)
  FROM (VALUES (1)) seed(n)
  LEFT JOIN public.tenant_quota_defaults d ON d.tenant_id=p_box.domain_id
  LEFT JOIN public.mailbox_quota_overrides q ON q.tenant_id=p_box.domain_id
    AND q.mailbox_id=p_box.id AND q.user_id=p_box.user_id
$$;

CREATE OR REPLACE FUNCTION public.mailbox_quota_status(p_mailbox_id bigint)
RETURNS TABLE (source text, issue_warning bigint, prohibit_send bigint, prohibit_send_receive bigint,
               used_bytes bigint, status text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_owner bigint := public.ex13_bound_owner(p_mailbox_id);
BEGIN
  RETURN QUERY SELECT q.*,m.used_bytes,
    CASE WHEN m.used_bytes >= q.prohibit_send_receive THEN 'ProhibitSendReceive'
         WHEN m.used_bytes >= q.prohibit_send THEN 'ProhibitSend'
         WHEN m.used_bytes >= q.issue_warning THEN 'IssueWarning' ELSE 'Normal' END
  FROM public.mailboxes m CROSS JOIN LATERAL public.ex13_quota_limits(m) q
  WHERE m.id=p_mailbox_id AND m.user_id=v_owner AND m.domain_id=current_setting('app.current_tenant_id')::bigint;
END;
$$;

-- Existing submit and delivery reducers charge these counters atomically.
-- Lowering a policy below usage must not prevent cleanup or daily resets.
CREATE OR REPLACE FUNCTION public.ex13_quota_charge()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_limits record;
BEGIN
  SELECT * INTO v_limits FROM public.ex13_quota_limits(OLD::public.mailboxes);
  IF NEW.used_bytes > OLD.used_bytes AND NEW.used_bytes >= v_limits.prohibit_send_receive THEN
    RAISE EXCEPTION 'ProhibitSendReceive' USING ERRCODE='BZ001', HINT='{"type":"over_quota"}';
  END IF;
  IF (NEW.sending_sent_today > OLD.sending_sent_today
      OR (NEW.sending_quota_reset_at > OLD.sending_quota_reset_at AND NEW.sending_sent_today > 0))
     AND NEW.used_bytes >= v_limits.prohibit_send THEN
    RAISE EXCEPTION 'ProhibitSend' USING ERRCODE='BZ001', HINT='{"type":"over_quota"}';
  END IF;
  IF OLD.used_bytes < v_limits.issue_warning AND NEW.used_bytes >= v_limits.issue_warning THEN
    PERFORM public.app_notify('tag:' || OLD.id,'{"event":"IssueWarning"}');
  END IF;
  RETURN NEW;
END;
$$;

-- EX13-21. Only the importer supplies the SHA-256 of the original PST and
-- the ordered SHA-256 list of extracted records. Identity is never parsed
-- from the source. A different manifest cannot resume the same source.
CREATE OR REPLACE FUNCTION public.pst_import_begin(
  p_mailbox_id bigint, p_source_sha256 bytea, p_item_sha256 bytea[]
) RETURNS uuid LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_owner bigint;
  v_tenant bigint;
  v_batch uuid;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('pst-import:' || p_mailbox_id,0));
  v_owner := public.ex13_bound_owner(p_mailbox_id);
  v_tenant := current_setting('app.current_tenant_id')::bigint;
  INSERT INTO public.pst_import_batches (tenant_id,mailbox_id,user_id,source_sha256,item_sha256)
    VALUES (v_tenant,p_mailbox_id,v_owner,p_source_sha256,p_item_sha256)
    ON CONFLICT (mailbox_id,tenant_id,user_id,source_sha256) DO NOTHING RETURNING batch_id INTO v_batch;
  IF NOT FOUND THEN
    SELECT b.batch_id INTO v_batch FROM public.pst_import_batches b WHERE b.mailbox_id=p_mailbox_id
      AND b.user_id=v_owner AND b.tenant_id=v_tenant AND b.source_sha256=p_source_sha256
      AND b.item_sha256=p_item_sha256;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'PST manifest conflict' USING ERRCODE='23505';
    END IF;
  ELSE
    PERFORM public.audit_write(NULL,'exchange.pst.begin','mailbox',p_mailbox_id,NULL,
      jsonb_build_object('batch',v_batch,'total',cardinality(p_item_sha256)),NULL,NULL,'core');
    PERFORM public.app_notify('exchange:' || v_tenant,'{"event":"pst.begin"}');
  END IF;
  RETURN v_batch;
END;
$$;

CREATE OR REPLACE FUNCTION public.pst_import_checkpoint(p_mailbox_id bigint, p_batch_id uuid)
RETURNS TABLE (total integer, checkpoint integer, imported integer, quarantined integer, pending integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_owner bigint := public.ex13_bound_owner(p_mailbox_id);
  v_tenant bigint := current_setting('app.current_tenant_id')::bigint;
BEGIN
  SELECT cardinality(b.item_sha256) INTO STRICT total FROM public.pst_import_batches b
    WHERE b.mailbox_id=p_mailbox_id AND b.user_id=v_owner AND b.tenant_id=v_tenant AND b.batch_id=p_batch_id;
  SELECT coalesce(max(i.ordinal),0),count(i.message_id),count(i.quarantine_reason)
    INTO checkpoint,imported,quarantined FROM public.pst_import_items i
    WHERE i.mailbox_id=p_mailbox_id AND i.user_id=v_owner AND i.tenant_id=v_tenant AND i.batch_id=p_batch_id;
  IF checkpoint <> imported + quarantined OR checkpoint > total THEN
    RAISE EXCEPTION 'Invalid PST checkpoint' USING ERRCODE='23514';
  END IF;
  pending := total - checkpoint;
  RETURN NEXT;
END;
$$;

CREATE OR REPLACE FUNCTION public.pst_import_item(
  p_mailbox_id bigint, p_batch_id uuid, p_ordinal integer, p_item bytea
) RETURNS public.pst_import_items LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_owner bigint;
  v_tenant bigint;
  v_expected bytea;
  v_actual bytea := sha256(p_item);
  v_result public.pst_import_items%ROWTYPE;
  v_payload jsonb;
  v_reason text;
  v_id bigint;
  v_date timestamptz;
  v_bytes bigint;
BEGIN
  -- Serialize before taking shared binding locks. The valid-item path will
  -- charge the mailbox and must never race another import lock upgrade.
  PERFORM pg_advisory_xact_lock(hashtextextended('pst-import:' || p_mailbox_id,0));
  v_owner := public.ex13_bound_owner(p_mailbox_id);
  v_tenant := current_setting('app.current_tenant_id')::bigint;
  SELECT b.item_sha256[p_ordinal] INTO v_expected FROM public.pst_import_batches b
    WHERE b.mailbox_id=p_mailbox_id AND b.user_id=v_owner AND b.tenant_id=v_tenant AND b.batch_id=p_batch_id;
  IF v_expected IS NULL OR p_item IS NULL THEN
    RAISE EXCEPTION 'Missing PST item or batch' USING ERRCODE='22023';
  END IF;
  SELECT * INTO v_result FROM public.pst_import_items i WHERE i.mailbox_id=p_mailbox_id
    AND i.user_id=v_owner AND i.tenant_id=v_tenant AND i.batch_id=p_batch_id AND i.ordinal=p_ordinal;
  IF FOUND THEN
    IF v_result.actual_sha256 <> v_actual THEN
      RAISE EXCEPTION 'PST replay differs' USING ERRCODE='23505';
    END IF;
    RETURN v_result;
  END IF;
  IF p_ordinal > 1 AND NOT EXISTS (
    SELECT 1 FROM public.pst_import_items i WHERE i.mailbox_id=p_mailbox_id
      AND i.user_id=v_owner AND i.tenant_id=v_tenant AND i.batch_id=p_batch_id AND i.ordinal=p_ordinal-1
  ) THEN
    RAISE EXCEPTION 'PST checkpoint gap' USING ERRCODE='22023';
  END IF;

  IF v_actual <> v_expected THEN
    v_reason := 'digest_mismatch';
  ELSE
    -- Only parse failures count as corruption. A storage, quota, authorization
    -- or database error must roll back and leave this ordinal retryable.
    BEGIN
      v_payload := convert_from(p_item,'UTF8')::jsonb;
      IF NOT coalesce(jsonb_typeof(v_payload)='object'
          AND jsonb_typeof(v_payload->'raw')='string' AND (v_payload->>'raw') ~ E'\n'
          AND jsonb_typeof(v_payload->'from')='string' AND (v_payload->>'from') ~ '^[^@[:space:]]+@[^@[:space:]]+$'
          AND jsonb_typeof(v_payload->'message_id')='string' AND btrim(v_payload->>'message_id') <> ''
          AND (v_payload->>'message_id') !~ '[[:cntrl:]]'
          AND (NOT v_payload ? 'to' OR jsonb_typeof(v_payload->'to')='array')
          AND (NOT v_payload ? 'subject' OR jsonb_typeof(v_payload->'subject')='string')
          AND (NOT v_payload ? 'body' OR jsonb_typeof(v_payload->'body')='string'),false) THEN
        v_reason := 'invalid_item';
      END IF;
    EXCEPTION WHEN data_exception THEN
      v_reason := 'invalid_item';
    END;
  END IF;
  IF v_reason IS NULL THEN
    v_date := clock_timestamp();
    v_bytes := octet_length(v_payload->>'raw');
    v_id := public.import_message(p_mailbox_id,NULL,v_payload->>'message_id',v_payload->>'subject',
      v_payload->>'from',NULL,v_payload->'to',NULL,NULL,NULL,NULL,v_payload->>'body',NULL,
      v_bytes,false,false,v_payload->>'raw',v_date);
    UPDATE public.mailboxes SET used_bytes=used_bytes+v_bytes
      WHERE id=p_mailbox_id AND domain_id=v_tenant AND user_id=v_owner AND used_bytes+v_bytes <= quota_bytes;
    IF NOT FOUND OR v_id IS NULL THEN
      RAISE EXCEPTION 'PST admission failed' USING ERRCODE='BZ001', HINT='{"type":"over_quota"}';
    END IF;
    PERFORM public.append_email_change(p_mailbox_id,public.bump_email_state(p_mailbox_id),v_id,'created');
    PERFORM public.emit_wakeup_bell('sync','mailbox:' || p_mailbox_id || ':0:Email');
  END IF;
  INSERT INTO public.pst_import_items
    (tenant_id,mailbox_id,user_id,batch_id,ordinal,actual_sha256,message_id,received_at,quarantine_reason,quarantined_item)
    VALUES (v_tenant,p_mailbox_id,v_owner,p_batch_id,p_ordinal,v_actual,v_id,v_date,v_reason,
            CASE WHEN v_reason IS NOT NULL THEN p_item END) RETURNING * INTO v_result;
  PERFORM public.audit_write(NULL,'exchange.pst.item','mailbox',p_mailbox_id,NULL,
    jsonb_build_object('batch',p_batch_id,'ordinal',p_ordinal,'message',v_id,'quarantine',v_reason),NULL,NULL,'core');
  PERFORM public.app_notify('exchange:' || v_tenant,'{"event":"pst.item"}');
  RETURN v_result;
END;
$$;

ALTER FUNCTION public.ex13_bound_owner(bigint,text) OWNER TO setjoin_worker;
ALTER FUNCTION public.recoverable_item_capture() OWNER TO setjoin_worker;
ALTER FUNCTION public.message_tracking_append(bigint,uuid,text,integer,text,text) OWNER TO setjoin_worker;
ALTER FUNCTION public.mailbox_quota_apply(bigint,text,bigint,bigint,bigint) OWNER TO setjoin_worker;
ALTER FUNCTION public.ex13_quota_limits(public.mailboxes) OWNER TO setjoin_worker;
ALTER FUNCTION public.mailbox_quota_status(bigint) OWNER TO setjoin_worker;
ALTER FUNCTION public.ex13_quota_charge() OWNER TO setjoin_worker;
ALTER FUNCTION public.pst_import_begin(bigint,bytea,bytea[]) OWNER TO setjoin_worker;
ALTER FUNCTION public.pst_import_checkpoint(bigint,uuid) OWNER TO setjoin_worker;
ALTER FUNCTION public.pst_import_item(bigint,uuid,integer,bytea) OWNER TO setjoin_worker;
ALTER FUNCTION public.ex13_hold_authority() OWNER TO setjoin_worker;
ALTER FUNCTION public.ex13_evidence_owner() OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.ex13_bound_owner(bigint,text) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.recoverable_item_capture() FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.message_tracking_append(bigint,uuid,text,integer,text,text) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.mailbox_quota_apply(bigint,text,bigint,bigint,bigint) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.ex13_quota_limits(public.mailboxes) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.mailbox_quota_status(bigint) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.ex13_quota_charge() FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.pst_import_begin(bigint,bytea,bytea[]) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.pst_import_checkpoint(bigint,uuid) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.pst_import_item(bigint,uuid,integer,bytea) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.ex13_hold_authority() FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.ex13_evidence_owner() FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mailbox_quota_apply(bigint,text,bigint,bigint,bigint) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.mailbox_quota_status(bigint) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.pst_import_checkpoint(bigint,uuid) TO setjoin_app;

REVOKE CREATE ON SCHEMA public FROM setjoin_worker;

CREATE OR REPLACE FUNCTION blob_has_live_reference(p_sha256 text)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname = current_user
           AND (rolbypassrls OR rolsuper)
    ) THEN
        RAISE EXCEPTION 'blob_has_live_reference: caller role % lacks BYPASSRLS privilege', current_user
            USING ERRCODE = 'BZ003',
                  HINT = '{"type":"forbidden","reason":"bypassrls_required"}'::text;
    END IF;

    IF p_sha256 IS NULL OR p_sha256 !~ '^[0-9a-f]{64}$' THEN
        RETURN false;
    END IF;

    RETURN EXISTS (
        SELECT 1 FROM public.recoverable_item_versions rv
         WHERE rv.raw_ref = p_sha256 AND length(rv.raw_ref) = 64 AND rv.raw_ref ~ '^[0-9a-f]{64}$'
    ) OR EXISTS (
        SELECT 1 FROM public.recoverable_item_versions rv
          CROSS JOIN LATERAL jsonb_array_elements(rv.attachment_blobs) elem
         WHERE rv.attachment_blobs @> jsonb_build_array(jsonb_build_object('sha256',p_sha256))
           AND elem->>'sha256' = p_sha256
    ) OR EXISTS (
        SELECT 1 FROM public.notes_page_attachments npa
         WHERE npa.blob_sha256 = p_sha256
    ) OR EXISTS (
        SELECT 1 FROM public.message_attachments ma
         WHERE ma.blob_sha256 = p_sha256
    ) OR EXISTS (
        SELECT 1 FROM public.retired_approval_records ar
         WHERE ar.blob_sha256 = p_sha256
    ) OR EXISTS (
        SELECT 1 FROM public.chat_link_previews clp
         WHERE clp.image_blob_sha256 = p_sha256
    ) OR EXISTS (
        SELECT 1 FROM public.users u
         WHERE u.avatar_sha256 = p_sha256
    ) OR EXISTS (
        SELECT 1 FROM public.contacts c
         WHERE c.avatar_sha256 = p_sha256
    ) OR EXISTS (
        SELECT 1 FROM public.messages m
         WHERE m.raw_ref = p_sha256
           AND length(m.raw_ref) = 64
           AND m.raw_ref ~ '^[0-9a-f]{64}$'
    ) OR EXISTS (
        SELECT 1 FROM public.outbound_queue oq
         WHERE oq.raw_ref = p_sha256
           AND length(oq.raw_ref) = 64
           AND oq.raw_ref ~ '^[0-9a-f]{64}$'
    ) OR EXISTS (
        SELECT 1 FROM public.outbound_queue_hot oqh
         WHERE oqh.raw_ref = p_sha256
           AND length(oqh.raw_ref) = 64
           AND oqh.raw_ref ~ '^[0-9a-f]{64}$'
    ) OR EXISTS (
        SELECT 1 FROM public.journal_queue jq
         WHERE jq.raw_ref = p_sha256
           AND length(jq.raw_ref) = 64
           AND jq.raw_ref ~ '^[0-9a-f]{64}$'
    ) OR EXISTS (
        SELECT 1 FROM public.held_inbound_messages him
         WHERE him.raw_ref = p_sha256
           AND length(him.raw_ref) = 64
           AND him.raw_ref ~ '^[0-9a-f]{64}$'
    ) OR EXISTS (
        SELECT 1 FROM public.scheduled_actions sa
         WHERE sa.action_kind='send' AND sa.status IN ('pending','enqueued','processing')
           AND sa.payload->>'prepared_raw_ref' = p_sha256
    ) OR EXISTS (
        SELECT 1 FROM public.approval_requests ar
         WHERE ar.consumer_type='mail.external_send' AND ar.status IN ('pending','approved') AND ar.payload ? 'evidence'
           AND ar.payload->>'p_raw_ref' = p_sha256
    ) OR EXISTS (
        SELECT 1 FROM public.ediscovery_searches es
         WHERE es.export_ref IS NOT NULL
           AND es.export_ref = p_sha256
           AND length(es.export_ref) = 64
           AND es.export_ref ~ '^[0-9a-f]{64}$'
    );
END;
$$;

CREATE OR REPLACE FUNCTION blob_live_catalog()
RETURNS TABLE (
    sha256     text,
    minio_ref  text,
    size_bytes bigint
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
    WITH live_shas(sha256) AS (
        SELECT rv.raw_ref FROM public.recoverable_item_versions rv
         WHERE length(rv.raw_ref) = 64 AND rv.raw_ref ~ '^[0-9a-f]{64}$'
        UNION
        SELECT elem->>'sha256' FROM public.recoverable_item_versions rv
          CROSS JOIN LATERAL jsonb_array_elements(rv.attachment_blobs) elem
        UNION
        SELECT npa.blob_sha256 FROM public.notes_page_attachments npa
        UNION
        SELECT ma.blob_sha256 FROM public.message_attachments ma
        UNION
        SELECT ar.blob_sha256 FROM public.retired_approval_records ar
         WHERE ar.blob_sha256 IS NOT NULL
        UNION
        SELECT clp.image_blob_sha256 FROM public.chat_link_previews clp
         WHERE clp.image_blob_sha256 IS NOT NULL
        UNION
        SELECT u.avatar_sha256 FROM public.users u
         WHERE u.avatar_sha256 IS NOT NULL
        UNION
        SELECT c.avatar_sha256 FROM public.contacts c
         WHERE c.avatar_sha256 IS NOT NULL
        UNION
        SELECT m.raw_ref FROM public.messages m
         WHERE length(m.raw_ref) = 64 AND m.raw_ref ~ '^[0-9a-f]{64}$'
        UNION
        SELECT oq.raw_ref FROM public.outbound_queue oq
         WHERE length(oq.raw_ref) = 64 AND oq.raw_ref ~ '^[0-9a-f]{64}$'
        UNION
        SELECT oqh.raw_ref FROM public.outbound_queue_hot oqh
         WHERE length(oqh.raw_ref) = 64 AND oqh.raw_ref ~ '^[0-9a-f]{64}$'
        UNION
        SELECT jq.raw_ref FROM public.journal_queue jq
         WHERE length(jq.raw_ref) = 64 AND jq.raw_ref ~ '^[0-9a-f]{64}$'
        UNION
        SELECT him.raw_ref FROM public.held_inbound_messages him
         WHERE length(him.raw_ref) = 64 AND him.raw_ref ~ '^[0-9a-f]{64}$'
        UNION
        SELECT sa.payload->>'prepared_raw_ref' FROM public.scheduled_actions sa
         WHERE sa.action_kind='send' AND sa.status IN ('pending','enqueued','processing')
           AND sa.payload->>'prepared_raw_ref' ~ '^[0-9a-f]{64}$'
        UNION
        SELECT ar.payload->>'p_raw_ref' FROM public.approval_requests ar
         WHERE ar.consumer_type='mail.external_send' AND ar.status IN ('pending','approved') AND ar.payload ? 'evidence'
           AND ar.payload->>'p_raw_ref' ~ '^[0-9a-f]{64}$'
        UNION
        SELECT es.export_ref FROM public.ediscovery_searches es
         WHERE es.export_ref IS NOT NULL
           AND length(es.export_ref) = 64
           AND es.export_ref ~ '^[0-9a-f]{64}$'
    )
    SELECT b.sha256, b.minio_ref, b.size_bytes
      FROM live_shas l
      JOIN public.blobs b ON b.sha256 = l.sha256
      LEFT JOIN public.blob_gc_state s ON s.blob_sha256 = b.sha256
     WHERE COALESCE(s.gc_state, 'active') <> 'purging'
     ORDER BY b.sha256;
$$;

CREATE OR REPLACE FUNCTION blob_gc_live_sources(p_sha256 text)
RETURNS text[]
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_sources text[] := ARRAY[]::text[];
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname = current_user
           AND (rolbypassrls OR rolsuper)
    ) THEN
        RAISE EXCEPTION 'blob_gc_live_sources: caller role % lacks BYPASSRLS privilege', current_user
            USING ERRCODE = 'BZ003',
                  HINT = '{"type":"forbidden","reason":"bypassrls_required"}'::text;
    END IF;

    IF p_sha256 IS NULL OR p_sha256 !~ '^[0-9a-f]{64}$' THEN
        RETURN v_sources;
    END IF;

    IF EXISTS (
        SELECT 1 FROM public.recoverable_item_versions rv
         WHERE rv.raw_ref = p_sha256 AND length(rv.raw_ref) = 64 AND rv.raw_ref ~ '^[0-9a-f]{64}$'
    ) THEN
        v_sources := array_append(v_sources, 'recoverable_item_versions.raw_ref');
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.recoverable_item_versions rv
          CROSS JOIN LATERAL jsonb_array_elements(rv.attachment_blobs) elem
         WHERE rv.attachment_blobs @> jsonb_build_array(jsonb_build_object('sha256',p_sha256))
           AND elem->>'sha256' = p_sha256
    ) THEN
        v_sources := array_append(v_sources, 'recoverable_item_versions.attachment_blobs');
    END IF;
    IF EXISTS (SELECT 1 FROM public.notes_page_attachments npa WHERE npa.blob_sha256 = p_sha256) THEN
        v_sources := array_append(v_sources, 'notes_page_attachments.blob_sha256');
    END IF;
    IF EXISTS (SELECT 1 FROM public.message_attachments ma WHERE ma.blob_sha256 = p_sha256) THEN
        v_sources := array_append(v_sources, 'message_attachments.blob_sha256');
    END IF;
    IF EXISTS (SELECT 1 FROM public.retired_approval_records ar WHERE ar.blob_sha256 = p_sha256) THEN
        v_sources := array_append(v_sources, 'retired_approval_records.blob_sha256');
    END IF;
    IF EXISTS (SELECT 1 FROM public.chat_link_previews clp WHERE clp.image_blob_sha256 = p_sha256) THEN
        v_sources := array_append(v_sources, 'chat_link_previews.image_blob_sha256');
    END IF;
    IF EXISTS (SELECT 1 FROM public.users u WHERE u.avatar_sha256 = p_sha256) THEN
        v_sources := array_append(v_sources, 'users.avatar_sha256');
    END IF;
    IF EXISTS (SELECT 1 FROM public.contacts c WHERE c.avatar_sha256 = p_sha256) THEN
        v_sources := array_append(v_sources, 'contacts.avatar_sha256');
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.messages m
         WHERE m.raw_ref = p_sha256 AND length(m.raw_ref) = 64 AND m.raw_ref ~ '^[0-9a-f]{64}$'
    ) THEN
        v_sources := array_append(v_sources, 'messages.raw_ref');
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.outbound_queue oq
         WHERE oq.raw_ref = p_sha256 AND length(oq.raw_ref) = 64 AND oq.raw_ref ~ '^[0-9a-f]{64}$'
    ) THEN
        v_sources := array_append(v_sources, 'outbound_queue.raw_ref');
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.outbound_queue_hot oqh
         WHERE oqh.raw_ref = p_sha256 AND length(oqh.raw_ref) = 64 AND oqh.raw_ref ~ '^[0-9a-f]{64}$'
    ) THEN
        v_sources := array_append(v_sources, 'outbound_queue_hot.raw_ref');
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.journal_queue jq
         WHERE jq.raw_ref = p_sha256 AND length(jq.raw_ref) = 64 AND jq.raw_ref ~ '^[0-9a-f]{64}$'
    ) THEN
        v_sources := array_append(v_sources, 'journal_queue.raw_ref');
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.held_inbound_messages him
         WHERE him.raw_ref = p_sha256 AND length(him.raw_ref) = 64 AND him.raw_ref ~ '^[0-9a-f]{64}$'
    ) THEN
        v_sources := array_append(v_sources, 'held_inbound_messages.raw_ref');
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.scheduled_actions sa
         WHERE sa.action_kind='send' AND sa.status IN ('pending','enqueued','processing') AND sa.payload->>'prepared_raw_ref' = p_sha256
    ) THEN
        v_sources := array_append(v_sources, 'scheduled_actions.payload');
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.approval_requests ar
         WHERE ar.consumer_type='mail.external_send' AND ar.status IN ('pending','approved') AND ar.payload ? 'evidence' AND ar.payload->>'p_raw_ref' = p_sha256
    ) THEN
        v_sources := array_append(v_sources, 'approval_requests.payload');
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.ediscovery_searches es
         WHERE es.export_ref IS NOT NULL
           AND es.export_ref = p_sha256
           AND length(es.export_ref) = 64
           AND es.export_ref ~ '^[0-9a-f]{64}$'
    ) THEN
        v_sources := array_append(v_sources, 'ediscovery_searches.export_ref');
    END IF;

    RETURN v_sources;
END;
$$;

CREATE TRIGGER trg_ex13_quota_charge BEFORE UPDATE OF used_bytes, sending_sent_today, sending_quota_reset_at ON public.mailboxes
  FOR EACH ROW WHEN (NEW.used_bytes > OLD.used_bytes OR NEW.sending_sent_today > OLD.sending_sent_today
    OR (NEW.sending_quota_reset_at > OLD.sending_quota_reset_at AND NEW.sending_sent_today > 0))
  EXECUTE FUNCTION public.ex13_quota_charge();
CREATE TRIGGER trg_tenant_quota_audit AFTER INSERT OR UPDATE ON public.tenant_quota_defaults
  FOR EACH ROW EXECUTE FUNCTION public.ex13_policy_audit('domains.write');
CREATE TRIGGER trg_mailbox_quota_audit AFTER INSERT OR UPDATE ON public.mailbox_quota_overrides
  FOR EACH ROW EXECUTE FUNCTION public.ex13_policy_audit('users.create');

-- Partition triggers are cloned by PostgreSQL. No trigger targets an individual leaf.
CREATE TRIGGER trg_recoverable_message BEFORE UPDATE OF
  message_id,subject,from_addr,from_name,to_addrs,cc_addrs,bcc_addrs,reply_to,in_reply_to,references_hdr,
  body_text,body_html,raw_ref,has_attachments,is_deleted,priority,sensitivity,sent_at,categories
  OR DELETE ON public.messages FOR EACH ROW EXECUTE FUNCTION public.recoverable_item_capture();
CREATE TRIGGER trg_recoverable_attachment BEFORE UPDATE OR DELETE ON public.message_attachments
  FOR EACH ROW EXECUTE FUNCTION public.recoverable_item_capture();
CREATE TRIGGER trg_recoverable_item_versions_immutable BEFORE UPDATE OR DELETE ON public.recoverable_item_versions
  FOR EACH ROW EXECUTE FUNCTION public.trg_audit_append_only();
CREATE TRIGGER trg_message_tracking_events_immutable BEFORE UPDATE OR DELETE ON public.message_tracking_events
  FOR EACH ROW EXECUTE FUNCTION public.trg_audit_append_only();
CREATE TRIGGER trg_pst_import_batches_immutable BEFORE UPDATE OR DELETE ON public.pst_import_batches
  FOR EACH ROW EXECUTE FUNCTION public.trg_audit_append_only();
CREATE TRIGGER trg_pst_import_items_immutable BEFORE UPDATE OR DELETE ON public.pst_import_items
  FOR EACH ROW EXECUTE FUNCTION public.trg_audit_append_only();

CREATE TRIGGER trg_ex13_message_hold BEFORE UPDATE OF held ON public.messages
  FOR EACH ROW WHEN (OLD.held IS DISTINCT FROM NEW.held) EXECUTE FUNCTION public.ex13_hold_authority();
CREATE TRIGGER trg_ex13_mailbox_hold BEFORE UPDATE OF litigation_hold ON public.mailboxes
  FOR EACH ROW WHEN (OLD.litigation_hold IS DISTINCT FROM NEW.litigation_hold) EXECUTE FUNCTION public.ex13_hold_authority();
CREATE TRIGGER trg_mailbox_quota_overrides_owner BEFORE INSERT OR UPDATE ON public.mailbox_quota_overrides
  FOR EACH ROW EXECUTE FUNCTION public.ex13_evidence_owner();
CREATE TRIGGER trg_message_tracking_events_owner BEFORE INSERT ON public.message_tracking_events
  FOR EACH ROW EXECUTE FUNCTION public.ex13_evidence_owner();
CREATE TRIGGER trg_pst_import_batches_owner BEFORE INSERT ON public.pst_import_batches
  FOR EACH ROW EXECUTE FUNCTION public.ex13_evidence_owner();
CREATE TRIGGER trg_pst_import_items_owner BEFORE INSERT ON public.pst_import_items
  FOR EACH ROW EXECUTE FUNCTION public.ex13_evidence_owner();

DO $postcondition$
DECLARE
  v_table regclass;
  v_visible boolean;
  v_fn record;
  v_tables regclass[] := ARRAY[
    'public.recoverable_item_versions'::regclass,
    'public.tenant_quota_defaults'::regclass,
    'public.mailbox_quota_overrides'::regclass,
    'public.message_tracking_events'::regclass,
    'public.pst_import_batches'::regclass,
    'public.pst_import_items'::regclass];
BEGIN
  IF pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE')
     OR pg_catalog.has_schema_privilege('setjoin_app','public','CREATE') THEN
    RAISE EXCEPTION 'V029 leaked schema CREATE';
  END IF;
  FOREACH v_table IN ARRAY v_tables LOOP
    v_visible := v_table NOT IN ('public.recoverable_item_versions'::regclass,'public.tenant_quota_defaults'::regclass);
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class WHERE oid=v_table AND relrowsecurity AND relforcerowsecurity
        AND relowner=current_user::regrole AND NOT pg_catalog.pg_has_role('setjoin_app',relowner,'MEMBER'))
       OR (SELECT count(*) FROM pg_catalog.pg_policy WHERE polrelid=v_table) <> v_visible::integer
       OR (v_visible AND NOT EXISTS (
         SELECT 1 FROM pg_catalog.pg_policy WHERE polrelid=v_table AND polcmd='r'
           AND polroles=ARRAY['setjoin_app'::regrole::oid]
           AND pg_catalog.pg_get_expr(polqual,polrelid) LIKE '%app.current_mailbox_id%'
           AND pg_catalog.pg_get_expr(polqual,polrelid) LIKE '%app.current_user_id%'
           AND pg_catalog.pg_get_expr(polqual,polrelid) LIKE '%app.current_tenant_id%'
       ))
       OR pg_catalog.has_table_privilege('public',v_table,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
       OR pg_catalog.has_table_privilege('setjoin_app',v_table,'SELECT') <> v_visible
       OR pg_catalog.has_any_column_privilege('setjoin_app',v_table,'INSERT,UPDATE,REFERENCES')
       OR pg_catalog.has_table_privilege('setjoin_app',v_table,'DELETE,TRUNCATE,TRIGGER')
       OR pg_catalog.has_table_privilege('setjoin_worker',v_table,'DELETE,TRUNCATE,TRIGGER')
       OR pg_catalog.has_any_column_privilege('setjoin_worker',v_table,'UPDATE') <>
          (v_table IN ('public.tenant_quota_defaults'::regclass,'public.mailbox_quota_overrides'::regclass)) THEN
      RAISE EXCEPTION 'V029 privilege drift on %', v_table;
    END IF;
  END LOOP;
  -- indkey is zero-based. Only leading key columns count, never INCLUDE.
  IF (SELECT count(*) FROM pg_catalog.pg_constraint c
      WHERE c.conrelid = ANY(v_tables) AND c.contype = 'f' AND c.conparentid = 0) <> 6
     OR EXISTS (
       SELECT 1 FROM pg_catalog.pg_constraint c
       WHERE c.conrelid = ANY(v_tables) AND c.contype = 'f' AND c.conparentid = 0
         AND (NOT c.convalidated OR NOT EXISTS (
           SELECT 1 FROM pg_catalog.pg_index i
           JOIN pg_catalog.pg_class ic ON ic.oid = i.indexrelid
           JOIN pg_catalog.pg_am am ON am.oid = ic.relam
           WHERE i.indrelid = c.conrelid AND i.indisvalid AND i.indisready
             AND i.indpred IS NULL AND am.amname = 'btree'
             AND i.indnkeyatts >= cardinality(c.conkey)
             AND ARRAY(SELECT k.attnum FROM unnest(i.indkey) WITH ORDINALITY AS k(attnum,ord)
                       WHERE k.ord <= cardinality(c.conkey) ORDER BY k.ord) = c.conkey
         ))
     ) THEN
    RAISE EXCEPTION 'V029 requires validated foreign keys and full leading B-tree indexes';
  END IF;
  FOR v_fn IN SELECT * FROM (VALUES
    ('public.ex13_bound_owner(bigint,text)'::regprocedure,false,false),
    ('public.recoverable_item_capture()'::regprocedure,false,true),
    ('public.message_tracking_append(bigint,uuid,text,integer,text,text)'::regprocedure,false,false),
    ('public.mailbox_quota_apply(bigint,text,bigint,bigint,bigint)'::regprocedure,true,true),
    ('public.ex13_quota_limits(public.mailboxes)'::regprocedure,false,false),
    ('public.mailbox_quota_status(bigint)'::regprocedure,true,true),
    ('public.ex13_quota_charge()'::regprocedure,false,true),
    ('public.pst_import_begin(bigint,bytea,bytea[])'::regprocedure,false,false),
    ('public.pst_import_checkpoint(bigint,uuid)'::regprocedure,true,true),
    ('public.pst_import_item(bigint,uuid,integer,bytea)'::regprocedure,false,false),
    ('public.ex13_hold_authority()'::regprocedure,false,false),
    ('public.ex13_evidence_owner()'::regprocedure,false,false)
  ) AS expected(fn,app_entry,security_definer) LOOP
    IF NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_proc p WHERE p.oid = v_fn.fn
        AND p.prosecdef = v_fn.security_definer AND p.proowner = 'setjoin_worker'::regrole
        AND 'search_path=pg_catalog, public, pg_temp' = ANY(p.proconfig)
        AND (NOT v_fn.app_entry OR EXISTS (SELECT 1 FROM unnest(p.proconfig) cfg WHERE lower(cfg)='timezone=utc'))
        AND NOT pg_catalog.has_function_privilege('public',p.oid,'EXECUTE')
        AND pg_catalog.has_function_privilege('setjoin_app',p.oid,'EXECUTE') = v_fn.app_entry
        AND pg_catalog.has_function_privilege('setjoin_worker',p.oid,'EXECUTE')
    ) THEN
      RAISE EXCEPTION 'V029 unexpected owner, settings or privileges for %', v_fn.fn;
    END IF;
  END LOOP;
END;
$postcondition$;

INSERT INTO public.schema_migrations (version) VALUES (29);
