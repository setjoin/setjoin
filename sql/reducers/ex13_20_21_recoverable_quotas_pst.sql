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
