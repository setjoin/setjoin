-- Structured companions to the installed scalar helpers. Keep SMTP's input
-- allowlist aligned with deliver_json_internal. No request field can supply
-- held-release authority, recursion depth, source credentials or evidence.
CREATE OR REPLACE FUNCTION public.deliver_internal_v3(
  p_params jsonb, p_rcpt_addr text, p_held_group bigint, p_reverse_path text
)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
BEGIN
  IF nullif(p_rcpt_addr,'') IS NULL OR p_params->>'p_rcpt_addr' IS DISTINCT FROM p_rcpt_addr THEN
    RAISE EXCEPTION 'SMTP recipient mismatch' USING ERRCODE='BZ301';
  END IF;
  RETURN public.mail_deliver_attributed_v3(p_held_group, NULL,
    p_params->>'p_raw_ref',
    p_params->>'p_message_id',
    p_params->>'p_from_addr',
    p_params->>'p_from_name',
    p_rcpt_addr,
    p_params->'p_to_addrs',
    p_params->'p_cc_addrs',
    p_params->'p_bcc_addrs',
    p_params->>'p_subject',
    p_params->>'p_in_reply_to',
    p_params->>'p_references_hdr',
    p_params->>'p_body_text',
    p_params->>'p_body_html',
    (p_params->>'p_size_bytes')::bigint,
    (p_params->>'p_has_attachments')::boolean,
    (p_params->>'p_sent_at')::timestamptz,
    p_params->>'p_spf_result',
    p_params->>'p_dkim_result',
    p_params->>'p_dmarc_result',
    (p_params->>'p_spam_score')::real,
    p_params->'p_spam_headers',
    p_params->>'p_vote_response',
    p_params->>'p_crypto_type',
    (p_params->>'p_is_external')::boolean,
    p_params->>'p_sender_display_name',
    (p_params->>'p_is_name_spoof')::boolean,
    0,
    p_params->>'p_list_id',
    p_params->>'p_smime_status',
    p_params->>'p_smime_signer_email',
    p_params->>'p_smime_signer_cn',
    p_params->>'p_smime_issuer_cn',
    FALSE, NULL, NULL, NULL, NULL,
    -- Only a checked manual submission may answer. Legacy holds without
    -- the verdict can still be delivered, with automatic replies suppressed.
    CASE WHEN p_params->'p_suppress_vacation'='false'::jsonb THEN p_reverse_path END);
END $$;
ALTER FUNCTION public.deliver_internal_v3(jsonb,text,bigint,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.deliver_internal_v3(jsonb,text,bigint,text) FROM PUBLIC, setjoin_app, setjoin_owner;
GRANT EXECUTE ON FUNCTION public.deliver_internal_v3(jsonb,text,bigint,text) TO setjoin_worker;

CREATE OR REPLACE FUNCTION public.deliver_internal_v2(p_params jsonb, p_rcpt_addr text)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
BEGIN
  RETURN public.deliver_internal_v3(p_params,p_rcpt_addr,NULL,NULL);
END $$;
ALTER FUNCTION public.deliver_internal_v2(jsonb,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.deliver_internal_v2(jsonb,text) FROM PUBLIC, setjoin_app, setjoin_owner;
GRANT EXECUTE ON FUNCTION public.deliver_internal_v2(jsonb,text) TO setjoin_worker;

-- Every envelope has a flat leaves array in expansion order. A direct
-- envelope has exactly one leaf. No publication is implied by a group leaf.
CREATE OR REPLACE FUNCTION public.deliver_json_internal_v2(p_params jsonb, p_envelope_to text)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_result jsonb;
BEGIN
  IF nullif(p_envelope_to,'') IS NULL OR p_params->>'p_rcpt_addr' IS DISTINCT FROM p_envelope_to THEN
    RAISE EXCEPTION 'SMTP recipient mismatch' USING ERRCODE='BZ301';
  END IF;
  v_result := public.deliver_internal_v2(p_params,p_envelope_to);
  CASE v_result->>'outcome'
    WHEN 'expanded' THEN RETURN v_result;
    WHEN 'delivered', 'discarded' THEN
      RETURN jsonb_build_object('outcome',v_result->>'outcome', 'envelope_to',p_envelope_to,
                                'leaves',jsonb_build_array(v_result));
    ELSE RAISE EXCEPTION 'Missing SMTP delivery outcome' USING ERRCODE='BZ301';
  END CASE;
END $$;
ALTER FUNCTION public.deliver_json_internal_v2(jsonb,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.deliver_json_internal_v2(jsonb,text) FROM PUBLIC, setjoin_app, setjoin_owner;
GRANT EXECUTE ON FUNCTION public.deliver_json_internal_v2(jsonb,text) TO setjoin_worker;

-- audit: EXEMPT inbound SMTP delivery fact enrollment inside mail delivery transaction
CREATE OR REPLACE FUNCTION public.smtp_inbound_deliver_v2(
  p_params jsonb, p_envelope_from text, p_envelope_to text
) RETURNS TABLE(
  message_id bigint, subject_user_id bigint, subject_mailbox_id bigint,
  publication_enrolled boolean, outcome text, received_at timestamptz, delivery_evidence jsonb
) LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_leaf jsonb;
  v_publication record;
  v_survivor record;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    RAISE insufficient_privilege USING MESSAGE='SMTP worker required';
  END IF;
  -- The reverse path is the separate SMTP argument. Ignore any claimed
  -- sender, reverse path or precomputed evidence in the metadata object.
  delivery_evidence := public.deliver_internal_v3(p_params,p_envelope_to,NULL,p_envelope_from);
  outcome := delivery_evidence->>'outcome';
  publication_enrolled := false;
  IF outcome = 'expanded' THEN
    RETURN NEXT;
    RETURN;
  END IF;
  IF outcome IS NULL OR outcome NOT IN ('delivered','discarded') THEN
    RAISE EXCEPTION 'Missing SMTP delivery outcome' USING ERRCODE='BZ301';
  END IF;
  v_leaf := delivery_evidence;
  delivery_evidence := jsonb_build_object('outcome',outcome,'envelope_to',p_envelope_to,
                                          'leaves',jsonb_build_array(v_leaf));
  subject_user_id := (v_leaf->>'subject_user_id')::bigint;
  subject_mailbox_id := (v_leaf->>'subject_mailbox_id')::bigint;
  IF outcome = 'discarded' THEN
    -- Only the authenticated rule result carries the destroyed locator.
    -- The surviving locator stays NULL, even for a user-owned proxy target.
    IF v_leaf#>>'{discard,rule_id}' IS NULL OR v_leaf#>>'{discard,message_id}' IS NULL
       OR v_leaf#>>'{discard,received_at}' IS NULL OR subject_mailbox_id IS NULL THEN
      RAISE EXCEPTION 'Missing SMTP discard evidence' USING ERRCODE='BZ301';
    END IF;
    RETURN NEXT;
    RETURN;
  END IF;

  message_id := (v_leaf->>'message_id')::bigint;
  received_at := (v_leaf->>'received_at')::timestamptz;
  -- The existing webhook helper looks up a message by ID. A duplicate
  -- across partitions in the same mailbox would make its result ambiguous.
  SELECT m.received_at, m.size_bytes INTO STRICT v_survivor
    FROM public.messages m
   WHERE m.id=smtp_inbound_deliver_v2.message_id
     AND m.mailbox_id=smtp_inbound_deliver_v2.subject_mailbox_id;
  IF v_survivor.received_at IS DISTINCT FROM received_at THEN
    RAISE EXCEPTION 'SMTP delivery locator mismatch' USING ERRCODE='BZ301';
  END IF;
  IF COALESCE(current_setting('app.skip_audit', true), '') <> 'true' THEN
    INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
    VALUES (subject_mailbox_id, NULL, 'message_delivered', message_id,
            jsonb_build_object('from',p_envelope_from,'rcpt',p_envelope_to,'size_bytes',v_survivor.size_bytes));
  END IF;

  SELECT * INTO STRICT v_publication FROM public.webhook_mail_committed_publish(
    message_id,'mail.received','smtp_inbound',p_envelope_from,p_envelope_to,1);
  -- Ownerless mailboxes deliberately have no webhook subject. For a user,
  -- verify even ON CONFLICT returned the correct publication and payload.
  IF v_publication.subject_mailbox_id IS DISTINCT FROM subject_mailbox_id
     OR v_publication.subject_user_id IS DISTINCT FROM subject_user_id
     OR v_publication.publication_enrolled IS DISTINCT FROM (subject_user_id IS NOT NULL)
     OR (subject_user_id IS NOT NULL AND NOT EXISTS (
       SELECT 1 FROM public.webhook_publications w
        WHERE w.event_id='mail-received-' || smtp_inbound_deliver_v2.message_id::text
          AND w.subject_user_id=smtp_inbound_deliver_v2.subject_user_id
          AND w.subject_mailbox_id=smtp_inbound_deliver_v2.subject_mailbox_id
          AND w.audience='mailbox' AND w.event_type='mail.received'
          AND w.payload=jsonb_build_object('from',p_envelope_from,'to',p_envelope_to)
     )) THEN
    RAISE EXCEPTION 'SMTP publication mismatch' USING ERRCODE='BZ301';
  END IF;
  publication_enrolled := v_publication.publication_enrolled;
  RETURN NEXT;
END $$;
ALTER FUNCTION public.smtp_inbound_deliver_v2(jsonb,text,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.smtp_inbound_deliver_v2(jsonb,text,text) FROM PUBLIC, setjoin_app, setjoin_owner;
GRANT EXECUTE ON FUNCTION public.smtp_inbound_deliver_v2(jsonb,text,text) TO setjoin_worker;

-- Four-column compatibility callers cannot represent a discarded subject.
-- A NULL locator prevents post-commit callbacks for discarded mail.
CREATE OR REPLACE FUNCTION public.smtp_inbound_deliver(
  p_params jsonb, p_envelope_from text, p_envelope_to text
) RETURNS TABLE(
  message_id bigint, subject_user_id bigint, subject_mailbox_id bigint,
  publication_enrolled boolean
) LANGUAGE sql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
  SELECT d.message_id, CASE WHEN d.outcome='delivered' THEN d.subject_user_id END,
         CASE WHEN d.outcome='delivered' THEN d.subject_mailbox_id END, d.publication_enrolled
    FROM public.smtp_inbound_deliver_v2(p_params,p_envelope_from,p_envelope_to) d;
$$;

ALTER FUNCTION smtp_inbound_deliver(jsonb,text,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION smtp_inbound_deliver(jsonb,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION smtp_inbound_deliver(jsonb,text,text) FROM setjoin_app;
GRANT EXECUTE ON FUNCTION smtp_inbound_deliver(jsonb,text,text) TO setjoin_worker;

-- V035 supplies the worker-private authority and immutable journal tables.
-- Rust serializes [u8; N] as arrays of JSON integers. Reject non-canonical
-- encodings, truncation and zero IDs/digests. Never hash JSON in SQL.
CREATE OR REPLACE FUNCTION public.ews_fence_bytes(p_value jsonb, p_width integer)
RETURNS bytea LANGUAGE plpgsql IMMUTABLE STRICT SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_bytes bytea;
BEGIN
  IF p_width NOT IN (16,32) OR jsonb_typeof(p_value)<>'array' OR jsonb_array_length(p_value)<>p_width THEN
    RAISE EXCEPTION 'Invalid EWS byte array' USING ERRCODE='BZ301';
  END IF;
  SELECT decode(string_agg(lpad(to_hex(b.value::integer),2,'0'),'' ORDER BY b.ord),'hex')
    INTO v_bytes FROM jsonb_array_elements(p_value) WITH ORDINALITY AS b(value,ord)
   WHERE jsonb_typeof(b.value)='number' AND b.value::text ~ '^[0-9]{1,3}$'
     AND b.value::numeric BETWEEN 0 AND 255;
  IF octet_length(v_bytes) IS DISTINCT FROM p_width OR v_bytes=decode(repeat('00',p_width),'hex') THEN
    RAISE EXCEPTION 'Invalid EWS identifier or digest' USING ERRCODE='BZ301';
  END IF;
  RETURN v_bytes;
END $$;
ALTER FUNCTION public.ews_fence_bytes(jsonb,integer) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.ews_fence_bytes(jsonb,integer) FROM PUBLIC, setjoin_app, setjoin_owner;
GRANT EXECUTE ON FUNCTION public.ews_fence_bytes(jsonb,integer) TO setjoin_worker;

-- Cover direct DML and progress patches alike. Only a worker can install a
-- checkpoint, and the independent head must already attest its version.
-- Retain prior runs even after rollback. Unrelated job updates stay legal.
CREATE OR REPLACE FUNCTION public.ews_fence_progress_guard()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_fence jsonb;
BEGIN
  IF TG_OP <> 'INSERT' AND OLD.progress ? 'ewsFenceV2' THEN
    IF TG_OP='DELETE' OR NOT (NEW.progress ? 'ewsFenceV2')
       OR (OLD.id,OLD.user_id,OLD.target_mailbox_id,OLD.source_type,OLD.status)
          IS DISTINCT FROM (NEW.id,NEW.user_id,NEW.target_mailbox_id,NEW.source_type,NEW.status) THEN
      RAISE insufficient_privilege USING MESSAGE='Protected EWS run cannot be removed or rebound';
    END IF;
    IF (OLD.progress->'ewsFenceV2')::text IS NOT DISTINCT FROM (NEW.progress->'ewsFenceV2')::text THEN
      RETURN NEW;
    END IF;
  END IF;
  IF TG_OP='DELETE' THEN RETURN OLD; END IF;
  IF NEW.progress ? 'ewsFenceV2' THEN
    IF NOT public.rls_caller_is_privileged() THEN
      RAISE insufficient_privilege USING MESSAGE='EWS worker required';
    END IF;
    v_fence := NEW.progress->'ewsFenceV2';
    IF NEW.status <> 'completed' OR NEW.source_type <> 'ews' OR NOT EXISTS (
      SELECT 1 FROM public.ews_cutover_heads h
       WHERE h.run_id=NEW.id AND h.mailbox_id=NEW.target_mailbox_id AND h.holder_id=NEW.user_id
         AND v_fence#>'{version,scope}'=jsonb_build_object(
           'run_id',h.run_id,'tenant_id',h.tenant_id,'mailbox_id',h.mailbox_id,'holder_id',h.holder_id)
         AND v_fence#>'{checkpoint,scope}'=v_fence#>'{version,scope}'
         AND v_fence#>'{version,fence_epoch}'=to_jsonb(h.fence_epoch)
         AND v_fence#>'{checkpoint,fence_epoch}'=to_jsonb(h.fence_epoch)
         AND v_fence#>'{checkpoint,authority_epoch}'=to_jsonb(h.authority_epoch)
         AND h.version_sha256=public.ews_fence_bytes(v_fence#>'{version,sha256}',32)
         AND ((v_fence#>'{checkpoint,head}'='null'::jsonb AND h.journal_sequence=0
               AND h.journal_sha256 IS NULL AND h.signed_evidence IS NULL)
           OR (v_fence#>'{checkpoint,head,sequence}'=to_jsonb(h.journal_sequence)
               AND h.journal_sha256=public.ews_fence_bytes(v_fence#>'{checkpoint,head,sha256}',32)
               AND octet_length(h.signed_evidence)>0))
    ) THEN
      RAISE serialization_failure USING MESSAGE='Missing or inconsistent protected EWS head';
    END IF;
  END IF;
  RETURN NEW;
END $$;
ALTER FUNCTION public.ews_fence_progress_guard() OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.ews_fence_progress_guard() FROM PUBLIC, setjoin_app, setjoin_owner;
GRANT EXECUTE ON FUNCTION public.ews_fence_progress_guard() TO setjoin_worker;

-- Caller contract: one bounded WorkerTx, all targets prelocked in order,
-- MailboxFence::restore (trusted signatures and complete ordered records)
-- and MailboxFence::append already successful. Do not acquire a new target
-- lock here. p_record is Rust JournalRecord {head,write} extended with the
-- exact message_id and received_at (RFC3339). p_next_fence is StoredFence.
-- This entry admits only SMTP Create. Any error aborts the DATA transaction.
CREATE OR REPLACE FUNCTION public.ews_target_write_append(
  p_run_id bigint, p_tenant_id bigint, p_mailbox_id bigint, p_holder_id bigint,
  p_expected_version bytea, p_record jsonb, p_next_fence jsonb
) RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_key bigint;
  v_prior jsonb;
  v_checkpoint jsonb;
  v_scope jsonb;
  v_write jsonb := p_record->'write';
  v_sequence bigint;
  v_epoch numeric;
  v_authority numeric;
  v_source_time numeric;
  v_cutover_time numeric;
  v_operation uuid;
  v_object uuid;
  v_after bytea;
  v_head bytea;
  v_previous_head bytea;
  v_version bytea;
  v_message_id bigint;
  v_received_at timestamptz;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    RAISE insufficient_privilege USING MESSAGE='EWS worker required';
  END IF;
  v_key := pg_catalog.hashtextextended(
    'ews-cutover:' || p_tenant_id::text || ':' || p_mailbox_id::text, 0);
  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_locks l
     WHERE l.pid=pg_backend_pid() AND l.locktype='advisory' AND l.granted
       AND l.mode='ExclusiveLock' AND l.objsubid=1
       AND l.classid::bigint=((v_key >> 32) & 4294967295)
       AND l.objid::bigint=(v_key & 4294967295)
  ) THEN
    RAISE serialization_failure USING MESSAGE='Missing EWS mailbox reservation';
  END IF;

  -- No filtering by checkpoint validity when deciding which run is latest.
  -- Either a newer protected head or an unreconciled run blocks this write.
  SELECT j.progress->'ewsFenceV2' INTO v_prior
    FROM public.migration_jobs j
    JOIN public.mailboxes m ON m.id=j.target_mailbox_id AND m.user_id=j.user_id
    JOIN public.users u ON u.id=m.user_id AND u.domain_id=m.domain_id
    JOIN public.migration_source_instances i ON i.job_id=j.id AND i.source_type='ews'
   WHERE j.id=p_run_id AND j.user_id=p_holder_id AND j.target_mailbox_id=p_mailbox_id
     AND j.status='completed' AND j.source_type='ews' AND m.domain_id=p_tenant_id
     AND m.enabled AND u.enabled AND public.mailbox_lifecycle_access_allowed(m.id)
     AND NOT EXISTS (SELECT 1 FROM public.migration_jobs n WHERE n.target_mailbox_id=p_mailbox_id
                      AND n.id>p_run_id AND n.progress ? 'ewsFenceV2')
     AND NOT EXISTS (SELECT 1 FROM public.ews_cutover_heads n WHERE n.mailbox_id=p_mailbox_id
                      AND n.run_id>p_run_id)
   FOR UPDATE OF j;
  IF NOT FOUND OR jsonb_typeof(v_prior) IS DISTINCT FROM 'object' THEN
    RAISE serialization_failure USING MESSAGE='Stale or missing EWS run';
  END IF;

  v_scope := jsonb_build_object('run_id',p_run_id,'tenant_id',p_tenant_id,
                                'mailbox_id',p_mailbox_id,'holder_id',p_holder_id);
  v_checkpoint := v_prior->'checkpoint';
  v_epoch := (v_checkpoint->>'fence_epoch')::numeric;
  v_authority := (v_checkpoint->>'authority_epoch')::numeric;
  v_source_time := (v_checkpoint->>'source_frozen_at_unix')::numeric;
  v_cutover_time := (v_checkpoint->>'cutover_at_unix')::numeric;
  v_sequence := (p_record#>>'{head,sequence}')::bigint;
  v_previous_head := public.ews_fence_bytes(v_checkpoint#>'{head,sha256}',32);
  v_head := public.ews_fence_bytes(p_record#>'{head,sha256}',32);
  v_version := public.ews_fence_bytes(p_next_fence#>'{version,sha256}',32);
  -- Append changes exactly the head and the version digest. Compare JSONB
  -- text as well as typed values so a numeric scale change cannot pass CAS.
  IF (v_epoch BETWEEN 1 AND 18446744073709551615 AND scale(v_epoch)=0
      AND v_authority BETWEEN 1 AND 18446744073709551615 AND scale(v_authority)=0
      AND v_sequence BETWEEN 1 AND 4294967295
      AND v_source_time BETWEEN 1 AND 18446744073709551615 AND scale(v_source_time)=0
      AND v_cutover_time BETWEEN v_source_time AND 18446744073709551615 AND scale(v_cutover_time)=0
      AND v_prior::text=jsonb_build_object(
        'checkpoint',jsonb_build_object(
          'scope',v_scope,'fence_epoch',v_epoch,'authority_epoch',v_authority,
          'source_frozen_at_unix',v_source_time,'cutover_at_unix',v_cutover_time,
          'frozen_at_unix',NULL,'rolled_back_at_unix',NULL,
          'head',jsonb_build_object('sequence',v_sequence-1,'sha256',v_checkpoint#>'{head,sha256}')),
        'version',jsonb_build_object('scope',v_scope,'fence_epoch',v_epoch,'sha256',v_prior#>'{version,sha256}'),
        'properties',v_prior->'properties')::text
      AND public.ews_fence_bytes(v_prior#>'{version,sha256}',32)=p_expected_version
      AND public.ews_fence_bytes(v_prior->'properties',32) IS NOT NULL
      AND v_version<>p_expected_version AND v_head<>v_previous_head
      AND p_next_fence::text=jsonb_set(jsonb_set(v_prior,'{checkpoint,head}',p_record->'head',false),
                                      '{version,sha256}',p_next_fence#>'{version,sha256}',false)::text
     ) IS NOT TRUE THEN
    RAISE serialization_failure USING MESSAGE='Invalid EWS fence transition';
  END IF;

  v_operation := encode(public.ews_fence_bytes(v_write->'operationId',16),'hex')::uuid;
  v_object := encode(public.ews_fence_bytes(v_write->'objectId',16),'hex')::uuid;
  v_after := public.ews_fence_bytes(v_write->'after',32);
  v_message_id := (p_record->>'message_id')::bigint;
  v_received_at := (p_record->>'received_at')::timestamptz;
  IF (v_operation IS NOT NULL AND v_object IS NOT NULL AND v_after IS NOT NULL
      AND v_message_id>0 AND isfinite(v_received_at)
      AND jsonb_typeof(p_record->'received_at')='string'
      AND p_record->>'received_at' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,6})?(Z|[+-][0-9]{2}:[0-9]{2})$'
      AND p_record::text=jsonb_build_object(
        'head',jsonb_build_object('sequence',v_sequence,'sha256',p_record#>'{head,sha256}'),
        'write',jsonb_build_object('protocol','smtp','authorityEpoch',v_authority,
          'mailboxId',p_mailbox_id,'operationId',v_write->'operationId','objectId',v_write->'objectId',
          'before',NULL,'after',v_write->'after'),
        'message_id',v_message_id,'received_at',p_record->'received_at')::text
     ) IS NOT TRUE OR NOT EXISTS (
       SELECT 1 FROM public.messages m WHERE m.mailbox_id=p_mailbox_id
         AND m.id=v_message_id AND m.received_at=v_received_at
     ) THEN
    RAISE EXCEPTION 'Invalid EWS SMTP create record' USING ERRCODE='BZ301';
  END IF;

  -- Rust checked the whole chain under the same locks. Compare the durable
  -- tail again, including the zero-sequence signed anchor on the first CAS.
  UPDATE public.ews_cutover_heads h
     SET journal_sequence=v_sequence, journal_sha256=v_head,
         version_sha256=v_version, updated_at=clock_timestamp()
   WHERE h.run_id=p_run_id AND h.tenant_id=p_tenant_id AND h.mailbox_id=p_mailbox_id
     AND h.holder_id=p_holder_id AND h.authority_epoch=v_authority AND h.fence_epoch=v_epoch
     AND h.version_sha256=p_expected_version AND octet_length(h.signed_evidence)>0
     AND h.journal_sequence=v_sequence-1 AND h.journal_sha256=v_previous_head
     AND NOT EXISTS (
       SELECT 1 FROM public.ews_target_write_journal r
        WHERE r.run_id=p_run_id AND r.mailbox_id=p_mailbox_id AND r.sequence>=v_sequence
     )
     AND (v_sequence=1 OR EXISTS (
       SELECT 1 FROM public.ews_target_write_journal r
        WHERE r.run_id=p_run_id AND r.tenant_id=p_tenant_id AND r.mailbox_id=p_mailbox_id
          AND r.holder_id=p_holder_id AND r.authority_epoch=v_authority
          AND r.sequence=v_sequence-1 AND r.head_sha256=v_previous_head
     ));
  IF NOT FOUND THEN
    RAISE serialization_failure USING MESSAGE='EWS protected head conflict';
  END IF;

  INSERT INTO public.ews_target_write_journal(
    run_id,tenant_id,mailbox_id,holder_id,authority_epoch,sequence,operation_id,object_id,
    protocol,before_sha256,after_sha256,head_sha256,message_id,received_at)
  VALUES (p_run_id,p_tenant_id,p_mailbox_id,p_holder_id,v_authority,v_sequence,v_operation,v_object,
          'smtp',NULL,v_after,v_head,v_message_id,v_received_at);
  IF NOT FOUND THEN
    RAISE serialization_failure USING MESSAGE='EWS journal insert failed';
  END IF;

  -- v_prior pins the complete validated scope, epochs, prior sequence and
  -- digest. Preserve all unrelated progress fields, even across many RCPTs.
  UPDATE public.migration_jobs j
     SET progress=jsonb_set(j.progress,'{ewsFenceV2}',p_next_fence,false)
   WHERE j.id=p_run_id AND j.target_mailbox_id=p_mailbox_id AND j.user_id=p_holder_id
     AND j.source_type='ews' AND j.status='completed'
     AND (j.progress->'ewsFenceV2')::text=v_prior::text;
  IF NOT FOUND THEN
    RAISE serialization_failure USING MESSAGE='EWS job checkpoint conflict';
  END IF;
END $$;
ALTER FUNCTION public.ews_target_write_append(bigint,bigint,bigint,bigint,bytea,jsonb,jsonb) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.ews_target_write_append(bigint,bigint,bigint,bigint,bytea,jsonb,jsonb) FROM PUBLIC, setjoin_app, setjoin_owner;
GRANT EXECUTE ON FUNCTION public.ews_target_write_append(bigint,bigint,bigint,bigint,bytea,jsonb,jsonb) TO setjoin_worker;
