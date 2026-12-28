-- V035 consolidates Exchange, calendar, delivery and migration reducers.
-- The runner owns the transaction. Take both operator gates in V034 order.
DO $preflight$
BEGIN
  IF current_user <> session_user OR (current_user <> 'setjoin_owner' AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=current_user AND rolsuper))
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
                    WHERE oid = 'public.schema_migrations'::regclass AND relowner = current_user::regrole)
     OR pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
          IS DISTINCT FROM 'setjoin.schema.v1.771' THEN
    RAISE EXCEPTION 'V035 requires the direct migration owner';
  END IF;
  IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
     NOT BETWEEN 1 AND 5000 THEN
    PERFORM pg_catalog.set_config('lock_timeout','5s',true);
  END IF;
  IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21840)
     OR NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21848) THEN
    RAISE EXCEPTION 'V035 operator lock unavailable';
  END IF;
  LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
  IF (SELECT array_agg(version ORDER BY version) FROM public.schema_migrations)
      IS DISTINCT FROM ARRAY[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34] THEN
    RAISE EXCEPTION 'V035 requires the V034 prefix';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_owner'
                 AND NOT (rolsuper OR rolbypassrls))
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_app'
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
    RAISE EXCEPTION 'V035 requires isolated application and worker roles';
  END IF;
END;
$preflight$;

SELECT pg_catalog.set_config('search_path','public, pg_temp',true);

-- The actor column and FK are added together with a NULL default. Every
-- pre-upgrade row satisfies MATCH SIMPLE without reading or inferring an owner.
DO $scope$
BEGIN
  IF current_user = 'setjoin_owner' AND (
    NOT pg_catalog.row_security_active('public.users'::regclass)
    OR NOT pg_catalog.row_security_active('public.mapi_ics_watermarks'::regclass)
  ) THEN
    RAISE EXCEPTION 'V035 requires forced owner isolation on ICS bindings';
  END IF;
END;
$scope$;

ALTER TABLE public.mapi_ics_watermarks
  ADD COLUMN actor_user_id bigint,
  ADD COLUMN configuration_id numeric(20,0),
  ADD COLUMN binding_generation bigint,
  ADD COLUMN authority_generation numeric(20,0),
  ADD COLUMN grant_instance uuid,
  ADD COLUMN impersonator_id bigint,
  ADD CONSTRAINT ics_actor_tenant_fk
    FOREIGN KEY (actor_user_id, tenant_id)
    REFERENCES public.users(id, domain_id),
  ADD CONSTRAINT ics_scope_shape CHECK (
    (
      actor_user_id IS NULL
      AND configuration_id IS NULL
      AND binding_generation IS NULL
      AND authority_generation IS NULL
      AND grant_instance IS NULL
      AND impersonator_id IS NULL
    ) OR (
      actor_user_id IS NOT NULL AND actor_user_id > 0
      AND configuration_id IS NOT NULL
      AND configuration_id BETWEEN 1 AND 18446744073709551615
      AND binding_generation IS NOT NULL AND binding_generation > 0
      AND authority_generation IS NOT NULL
      AND authority_generation BETWEEN 1 AND 18446744073709551615
      AND (impersonator_id IS NULL OR impersonator_id > 0)
    )
  );

CREATE INDEX mapi_ics_watermarks_actor_tenant_idx
  ON public.mapi_ics_watermarks (actor_user_id, tenant_id);

-- Keep the V027 stream UNIQUE constraint referenced by ics_conflict_stream.
ALTER TABLE public.mapi_ics_watermarks
  DROP CONSTRAINT mapi_ics_watermarks_pkey;

ALTER TABLE public.mapi_ics_watermarks
  ADD CONSTRAINT mapi_ics_watermarks_pkey
  PRIMARY KEY (tenant_id, mailbox_id, stream_id);

CREATE UNIQUE INDEX mapi_ics_live_configuration_uq
  ON public.mapi_ics_watermarks
    (tenant_id, mailbox_id, actor_user_id, folder_key,
     configuration_id, binding_generation, authority_generation,
     grant_instance, impersonator_id)
  NULLS NOT DISTINCT
  WHERE actor_user_id IS NOT NULL;

ALTER TABLE public.eas_device_partnerships
  ADD COLUMN wipe_delivered_at timestamptz,
  ADD COLUMN wipe_delivery_generation bigint,
  ADD CONSTRAINT eas_delivery_evidence CHECK (
    (wipe_delivered_at IS NULL) =
      (wipe_delivery_generation IS NULL)
    AND (
      wipe_delivered_at IS NULL OR (
        wipe_state <> 'none'
        AND wipe_requested_at IS NOT NULL
        AND wipe_delivered_at >= wipe_requested_at
        AND wipe_delivery_generation > 0
        AND wipe_delivery_generation <= grant_generation
        AND (wipe_acked_at IS NULL OR
             wipe_acked_at >= wipe_delivered_at)
      )
    )
  );

-- Preserve both choices on every existing mailbox.
ALTER TABLE public.mailboxes
  ALTER COLUMN message_copy_for_sent_as_enabled
    SET DEFAULT false,
  ALTER COLUMN message_copy_for_send_on_behalf_enabled
    SET DEFAULT false;

CREATE TABLE public.pst_import_deliveries (
  tenant_id bigint NOT NULL CHECK (tenant_id > 0),
  mailbox_id bigint NOT NULL CHECK (mailbox_id > 0),
  user_id bigint NOT NULL CHECK (user_id > 0),
  content_sha256 bytea NOT NULL
    CHECK (octet_length(content_sha256) = 32),
  message_id bigint NOT NULL CHECK (message_id > 0),
  received_at timestamptz NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, mailbox_id, content_sha256),
  FOREIGN KEY (mailbox_id, tenant_id)
    REFERENCES public.mailboxes(id, domain_id)
);

CREATE INDEX pst_import_deliveries_mailbox_tenant_idx
  ON public.pst_import_deliveries (mailbox_id, tenant_id);

ALTER TABLE public.pst_import_items
  ADD COLUMN content_sha256 bytea
    CHECK (octet_length(content_sha256) = 32),
  ADD COLUMN is_duplicate boolean NOT NULL DEFAULT false,
  ADD CONSTRAINT pst_duplicate_evidence CHECK (
    NOT is_duplicate OR
    (message_id IS NOT NULL AND content_sha256 IS NOT NULL)
  );

CREATE INDEX pst_import_items_content_lookup_idx
  ON public.pst_import_items (mailbox_id, tenant_id, content_sha256, message_id, received_at);

CREATE TABLE public.pst_import_job_bindings (
  tenant_id bigint NOT NULL CHECK (tenant_id > 0),
  mailbox_id bigint NOT NULL CHECK (mailbox_id > 0),
  job_id bigint NOT NULL CHECK (job_id > 0),
  user_id bigint NOT NULL CHECK (user_id > 0),
  batch_id uuid NOT NULL,
  source_manifest_sha256 bytea NOT NULL
    CHECK (octet_length(source_manifest_sha256) = 32),
  checkpoint_sha256 bytea NOT NULL
    CHECK (octet_length(checkpoint_sha256) = 32),
  checkpoint bytea NOT NULL
    CHECK (octet_length(checkpoint) BETWEEN 1 AND 16777216),
  settled bigint NOT NULL DEFAULT 0 CHECK (settled >= 0),
  bad_item_limit bigint NOT NULL DEFAULT 0
    CHECK (bad_item_limit BETWEEN 0 AND 4294967295),
  generation bigint NOT NULL DEFAULT 1 CHECK (generation > 0),
  PRIMARY KEY (tenant_id, mailbox_id, job_id),
  CONSTRAINT pst_import_job_bindings_batch_uq UNIQUE (mailbox_id, tenant_id, user_id, batch_id),
  FOREIGN KEY (mailbox_id, tenant_id, user_id, batch_id)
    REFERENCES public.pst_import_batches
      (mailbox_id, tenant_id, user_id, batch_id),
  CHECK (checkpoint_sha256 = sha256(checkpoint))
);

CREATE TABLE public.ews_cutover_heads (
  run_id bigint PRIMARY KEY CHECK (run_id > 0)
    REFERENCES public.migration_jobs(id) ON DELETE RESTRICT,
  tenant_id bigint NOT NULL CHECK (tenant_id > 0),
  mailbox_id bigint NOT NULL CHECK (mailbox_id > 0),
  holder_id bigint NOT NULL CHECK (holder_id > 0),
  fence_epoch numeric(20,0) NOT NULL
    CHECK (fence_epoch BETWEEN 1 AND 18446744073709551615),
  authority_epoch numeric(20,0) NOT NULL
    CHECK (authority_epoch BETWEEN 1 AND 18446744073709551615),
  version_sha256 bytea NOT NULL
    CHECK (octet_length(version_sha256) = 32),
  signed_evidence bytea,
  journal_sequence bigint NOT NULL DEFAULT 0
    CHECK (journal_sequence BETWEEN 0 AND 4294967295),
  journal_sha256 bytea
    CHECK (octet_length(journal_sha256) = 32),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  UNIQUE (run_id, tenant_id, mailbox_id, holder_id),
  FOREIGN KEY (mailbox_id, tenant_id)
    REFERENCES public.mailboxes(id, domain_id),
  FOREIGN KEY (holder_id, tenant_id)
    REFERENCES public.users(id, domain_id)
);

CREATE INDEX ews_cutover_heads_mailbox_tenant_idx
  ON public.ews_cutover_heads (mailbox_id, tenant_id);
CREATE INDEX ews_cutover_heads_holder_tenant_idx
  ON public.ews_cutover_heads (holder_id, tenant_id);
CREATE INDEX ews_cutover_heads_mailbox_idx
  ON public.ews_cutover_heads
    (tenant_id, mailbox_id, run_id DESC);

CREATE TABLE public.ews_target_write_journal (
  run_id bigint NOT NULL,
  tenant_id bigint NOT NULL,
  mailbox_id bigint NOT NULL,
  holder_id bigint NOT NULL,
  authority_epoch numeric(20,0) NOT NULL
    CHECK (authority_epoch BETWEEN 1 AND 18446744073709551615),
  sequence bigint NOT NULL
    CHECK (sequence BETWEEN 1 AND 4294967295),
  operation_id uuid NOT NULL CHECK (
    operation_id <> '00000000-0000-0000-0000-000000000000'),
  object_id uuid NOT NULL CHECK (
    object_id <> '00000000-0000-0000-0000-000000000000'),
  protocol text NOT NULL CHECK (
    protocol IN ('smtp','jmap','imap','dav','ecf')),
  before_sha256 bytea CHECK (octet_length(before_sha256) = 32),
  after_sha256 bytea CHECK (octet_length(after_sha256) = 32),
  head_sha256 bytea NOT NULL CHECK (octet_length(head_sha256) = 32),
  message_id bigint,
  received_at timestamptz,
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (run_id, sequence),
  UNIQUE (run_id, operation_id),
  FOREIGN KEY (run_id, tenant_id, mailbox_id, holder_id)
    REFERENCES public.ews_cutover_heads
      (run_id, tenant_id, mailbox_id, holder_id),
  CHECK (before_sha256 IS DISTINCT FROM after_sha256),
  CHECK ((message_id IS NULL) = (received_at IS NULL)),
  CHECK (protocol <> 'smtp' OR (
    message_id IS NOT NULL AND message_id > 0
    AND before_sha256 IS NULL AND after_sha256 IS NOT NULL
  ))
);

CREATE INDEX ews_target_write_journal_scope_idx
  ON public.ews_target_write_journal (run_id, tenant_id, mailbox_id, holder_id);
CREATE INDEX ews_target_write_object_idx
  ON public.ews_target_write_journal
    (run_id, mailbox_id, object_id, sequence DESC);

CREATE TRIGGER trg_ews_target_write_immutable
  BEFORE UPDATE OR DELETE ON public.ews_target_write_journal
  FOR EACH ROW EXECUTE FUNCTION public.trg_audit_append_only();

CREATE INDEX migration_jobs_ews_fence_idx
  ON public.migration_jobs(target_mailbox_id, id DESC)
  WHERE progress ? 'ewsFenceV2';

ALTER TABLE public.pst_import_deliveries OWNER TO setjoin_owner;
ALTER TABLE public.pst_import_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.pst_import_deliveries FORCE ROW LEVEL SECURITY;

ALTER TABLE public.pst_import_job_bindings OWNER TO setjoin_owner;
ALTER TABLE public.pst_import_job_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.pst_import_job_bindings FORCE ROW LEVEL SECURITY;

ALTER TABLE public.ews_cutover_heads OWNER TO setjoin_owner;
ALTER TABLE public.ews_cutover_heads ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ews_cutover_heads FORCE ROW LEVEL SECURITY;

ALTER TABLE public.ews_target_write_journal OWNER TO setjoin_owner;
ALTER TABLE public.ews_target_write_journal ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ews_target_write_journal FORCE ROW LEVEL SECURITY;

GRANT CREATE ON SCHEMA public TO setjoin_worker;

-- Source: sql/reducers/guest_account.sql (lookup only)
CREATE OR REPLACE FUNCTION guest_account_status(p_user_id bigint)
RETURNS TABLE(status text, expires_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT g.status, g.expires_at FROM guest_accounts g WHERE g.user_id = p_user_id;
$$;
ALTER FUNCTION public.guest_account_status(bigint) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.guest_account_status(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.guest_account_status(bigint) TO setjoin_app, setjoin_owner, setjoin_worker;

-- Source: sql/reducers/chat_changes.sql (lookup only)
CREATE OR REPLACE FUNCTION sync_tombstone_floor_at()
RETURNS TIMESTAMPTZ
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT COALESCE(
        (SELECT pruned_before_at FROM public.sync_tombstone_floor WHERE id = 1),
        '-infinity'::timestamptz
    );
$$;
ALTER FUNCTION public.sync_tombstone_floor_at() OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.sync_tombstone_floor_at() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sync_tombstone_floor_at() TO setjoin_app, setjoin_owner, setjoin_worker;

-- Source: sql/reducers/jmap_entity_changes.sql
-- jmap_entity_changes: real per-(mailbox,datatype) JMAP /changes delta from the
-- shared journal. Byte-for-byte the jmap_email_changes algorithm (collapse per
-- entity, created+destroyed→noop, soft cap at state_seq group boundaries, resync/
-- pruned/future → BZ011), generalized by datatype with entity_state() as the token
-- source. Every satellite *_changes reducer delegates here with its datatype string.
CREATE OR REPLACE FUNCTION jmap_entity_changes(
  p_mailbox_id  BIGINT,
  p_datatype    TEXT,
  p_since_state TEXT,
  p_max_changes INT DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_current   BIGINT := entity_state(p_mailbox_id, p_datatype);  -- R1: auth-derived mailbox
  v_since     BIGINT := p_since_state::BIGINT;
  v_oldest    BIGINT;
  v_new_state BIGINT;
  v_count     INT    := 0;
  v_prev_seq  BIGINT;
  v_created   BIGINT[] := '{}';
  v_updated   BIGINT[] := '{}';
  v_destroyed BIGINT[] := '{}';
  v_has_more        BOOLEAN  := FALSE;
  v_tombstone_floor TIMESTAMPTZ;
  v_cursor_at       TIMESTAMPTZ;
  r RECORD;
BEGIN
  IF v_since > v_current THEN
    RAISE EXCEPTION 'Cannot calculate changes'
      USING ERRCODE = 'BZ011', HINT = '{"type":"cannotCalculateChanges"}';
  END IF;

  -- Pruned: sinceState predates the oldest retained journal row for this datatype.
  -- Guard v_since>0: sinceState=0 always means "full history from start", never pruned.
  SELECT MIN(state_seq) INTO v_oldest
    FROM jmap_changes_journal
   WHERE mailbox_id = p_mailbox_id AND datatype = p_datatype;  -- R1
  IF v_since > 0 AND (v_oldest IS NULL OR v_since < v_oldest - 1) THEN
    RAISE EXCEPTION 'Cannot calculate changes'
      USING ERRCODE = 'BZ011', HINT = '{"type":"cannotCalculateChanges"}';
  END IF;

  -- Resync sentinel anywhere in (sinceState, currentState] → coarse path → BZ011.
  IF EXISTS (
    SELECT 1 FROM jmap_changes_journal
     WHERE mailbox_id = p_mailbox_id AND datatype = p_datatype
       AND state_seq > v_since AND op = 'resync'  -- R1
  ) THEN
    RAISE EXCEPTION 'Cannot calculate changes'
      USING ERRCODE = 'BZ011', HINT = '{"type":"cannotCalculateChanges"}';
  END IF;

  -- Wave 2.6 (#553): if revocation tombstones have been pruned past this cursor
  -- (or no journal entry <= v_since remains to bound cursor age — fail-closed),
  -- force a mandatory full scope-membership reconcile via BZ011.
  v_tombstone_floor := public.sync_tombstone_floor_at();
  IF v_since > 0 AND v_tombstone_floor > '-infinity'::timestamptz THEN
    SELECT MAX(created_at)
      INTO v_cursor_at
      FROM jmap_changes_journal
     WHERE mailbox_id = p_mailbox_id
       AND datatype = p_datatype
       AND state_seq <= v_since;  -- R1
    IF v_cursor_at IS NULL OR v_cursor_at < v_tombstone_floor THEN
      RAISE EXCEPTION 'Cannot calculate changes'
        USING ERRCODE = 'BZ011',
              HINT = '{"type":"cannotCalculateChanges","reason":"tombstoneFloorExceeded"}';
    END IF;
  END IF;

  v_new_state := v_current;

  -- Collapse per entity_id (latest op; created+destroyed cancels). Walk in state_seq
  -- order; apply the soft cap at state_seq GROUP boundaries only (never split a group).
  FOR r IN
    WITH per_id AS (
      SELECT entity_id,
             (array_agg(op ORDER BY state_seq DESC))[1] AS latest_op,
             bool_or(op = 'created')   AS had_created,
             MAX(state_seq)            AS max_seq
        FROM jmap_changes_journal
       WHERE mailbox_id = p_mailbox_id AND datatype = p_datatype
         AND state_seq > v_since AND op <> 'resync'  -- R1
       GROUP BY entity_id
    )
    SELECT entity_id, latest_op, had_created, max_seq
      FROM per_id
     ORDER BY max_seq, entity_id
  LOOP
    -- RFC 8620 §5.2: created+destroyed since oldState → noop (omit from all lists).
    IF r.had_created AND r.latest_op = 'destroyed' THEN
      CONTINUE;
    END IF;

    -- Soft cap: only trigger at a state_seq GROUP boundary, never mid-group.
    IF p_max_changes IS NOT NULL
       AND v_count >= p_max_changes
       AND v_prev_seq IS NOT NULL
       AND r.max_seq > v_prev_seq
    THEN
      v_has_more  := TRUE;
      v_new_state := v_prev_seq;
      EXIT;
    END IF;

    IF r.latest_op = 'destroyed' THEN
      v_destroyed := v_destroyed || r.entity_id;
    ELSIF r.had_created THEN
      v_created   := v_created   || r.entity_id;
    ELSE
      v_updated   := v_updated   || r.entity_id;
    END IF;
    v_count    := v_count + 1;
    v_prev_seq := r.max_seq;
  END LOOP;

  RETURN jsonb_build_object(
    'accountId',     p_mailbox_id::TEXT,
    'oldState',      p_since_state,
    'newState',      v_new_state::TEXT,
    'hasMoreChanges', v_has_more,
    'created',   COALESCE(to_jsonb(v_created),   '[]'::JSONB),
    'updated',   COALESCE(to_jsonb(v_updated),   '[]'::JSONB),
    'destroyed', COALESCE(to_jsonb(v_destroyed), '[]'::JSONB)
  );
END;
$$ LANGUAGE plpgsql STABLE;

-- Source: sql/reducers/journal_op.sql
-- journal_op / journal_resync: the single deep write entry point the A4 datatype
-- triggers delegate to. Before this, all 7 per-datatype journal triggers (task,
-- addressbook, contact, calendar, calendar_event — across V095-V098) re-implemented
-- the SAME inner block verbatim: the TG_OP→op mapping, the bump_entity_state +
-- append_change pairing, the parent-join NULL-guard, and the load-bearing best-effort
-- `EXCEPTION WHEN insufficient_privilege` catch (the F5 RLS-flip fix — a cross-mailbox
-- or no-mailbox-GUC write on the FORCE'd app pool raises 42501, which must SKIP the
-- delta rather than break the mutation; SECURITY DEFINER can't help because
-- setjoin_owner is NOBYPASSRLS). Concentrating it here gives that behavior ONE home
-- (and one testable seam — see journal_op.pg, which drives it under setjoin_app) instead
-- of a canonical copy + three "see the note in V097" comment pointers that rot apart.
-- Each trigger now keeps only its genuinely-unique part: pick NEW/OLD, resolve the
-- mailbox (direct column vs parent-table join), and call journal_op.

-- journal_op: journal one created/updated/destroyed row for an entity mutation.
-- p_tg_op is the trigger's TG_OP ('INSERT'/'UPDATE'/'DELETE'). p_collection_id /
-- p_resource_uid carry the CalDAV/CardDAV per-collection delta (calendar_id+uid /
-- addressbook_id+vcard_uid) for the two collection datatypes; NULL for the rest.
-- A NULL p_mailbox_id (a parent-join that found nothing under a cascade) is a no-op.
CREATE OR REPLACE FUNCTION journal_op(
  p_mailbox_id    BIGINT,
  p_datatype      TEXT,
  p_entity_id     BIGINT,
  p_tg_op         TEXT,
  p_collection_id BIGINT DEFAULT NULL,
  p_resource_uid  TEXT   DEFAULT NULL
) RETURNS VOID AS $$
DECLARE
  v_op TEXT := CASE p_tg_op
                 WHEN 'DELETE' THEN 'destroyed'
                 WHEN 'INSERT' THEN 'created'
                 ELSE 'updated'
               END;
BEGIN
  -- Bind the #481 guard to public even when pg_temp is implicitly searched first.
  IF p_mailbox_id IS NULL OR (
    WITH mailboxes AS (SELECT id FROM public.mailboxes)
    SELECT NOT EXISTS (SELECT 1 FROM mailboxes WHERE id = p_mailbox_id)
  ) THEN
    RETURN;  -- parent-table join found nothing or mailbox deleted (cascade) — nothing to journal
  END IF;
  PERFORM public.append_change(p_mailbox_id, p_datatype,
                        public.bump_entity_state(p_mailbox_id, p_datatype),
                        p_entity_id, v_op, p_collection_id, p_resource_uid);
EXCEPTION WHEN insufficient_privilege THEN
  -- best-effort under FORCE RLS (F5): cross-mailbox / no-GUC write on the app pool
  -- can't write the mailbox-scoped journal — skip the delta, don't break the mutation.
  NULL;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

-- journal_resync: append the coarse/bulk resync sentinel (entity_id=0) for a datatype,
-- best-effort. Used by the calendar-delete trigger (its cascaded events can't be named)
-- and the coarse-path reducers (ICS import overwrite, subscription-refresh full replace)
-- so a client syncing across them degrades to BZ011 (full resync) instead of dropping
-- changes. Same best-effort catch as journal_op.
CREATE OR REPLACE FUNCTION journal_resync(
  p_mailbox_id BIGINT,
  p_datatype   TEXT
) RETURNS VOID AS $$
BEGIN
  IF p_mailbox_id IS NULL OR NOT EXISTS (SELECT 1 FROM mailboxes WHERE id = p_mailbox_id) THEN
    RETURN;
  END IF;
  PERFORM append_change(p_mailbox_id, p_datatype,
                        bump_entity_state(p_mailbox_id, p_datatype), NULL, 'resync');
EXCEPTION WHEN insufficient_privilege THEN
  NULL;
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/calendar_freebusy.sql
-- Free/busy queries, conflict detection, and resource booking.

-- Validate an RFC 5545 RRULE string at input boundaries.
-- Returns NULL when p_rrule is NULL/empty or uses only supported date-level parts;
-- returns a human-readable error message when FREQ is missing/duplicate/unsupported
-- or when unsupported sub-day / Easter parts (BYHOUR, BYMINUTE, BYSECOND, BYEASTER) appear.
CREATE OR REPLACE FUNCTION validate_rrule(
    p_rrule TEXT
) RETURNS TEXT AS $$
DECLARE
    v_trimmed   TEXT;
    v_parts     TEXT[];
    v_part      TEXT;
    v_eq_pos    INT;
    v_key       TEXT;
    v_val       TEXT;
    v_freq      TEXT;
    v_seen_freq BOOLEAN := FALSE;
BEGIN
    IF p_rrule IS NULL THEN
        RETURN NULL;
    END IF;
    v_trimmed := btrim(p_rrule, E' \t\r\n');
    IF v_trimmed = '' THEN
        RETURN NULL;
    END IF;

    -- Strip optional leading case-insensitive "RRULE:" prefix. A bare "RRULE:"
    -- (nothing left after stripping) falls through to missing-FREQ rejection.
    IF upper(left(v_trimmed, 6)) = 'RRULE:' THEN
        v_trimmed := btrim(substring(v_trimmed FROM 7), E' \t\r\n');
    END IF;

    v_parts := string_to_array(v_trimmed, ';');
    FOREACH v_part IN ARRAY v_parts
    LOOP
        v_part := btrim(v_part, E' \t\r\n');
        IF v_part = '' THEN
            CONTINUE;
        END IF;
        v_eq_pos := position('=' IN v_part);
        IF v_eq_pos > 0 THEN
            v_key := upper(btrim(substring(v_part FROM 1 FOR v_eq_pos - 1), E' \t\r\n'));
            v_val := upper(btrim(substring(v_part FROM v_eq_pos + 1), E' \t\r\n'));
        ELSE
            v_key := upper(v_part);
            v_val := '';
        END IF;

        IF v_key = 'FREQ' THEN
            IF v_seen_freq THEN
                RETURN 'Duplicate FREQ part in RRULE';
            END IF;
            v_seen_freq := TRUE;
            v_freq := v_val;
        ELSIF v_key IN ('BYHOUR', 'BYMINUTE', 'BYSECOND', 'BYEASTER') THEN
            RETURN 'Unsupported RRULE part: ' || v_key ||
                   ' (only DAILY, WEEKLY, MONTHLY, YEARLY date-level rules are supported)';
        END IF;
    END LOOP;

    IF v_freq IS NULL OR v_freq = '' THEN
        RETURN 'RRULE missing required FREQ part';
    END IF;

    IF v_freq NOT IN ('DAILY', 'WEEKLY', 'MONTHLY', 'YEARLY') THEN
        RETURN 'Unsupported RRULE frequency: ' || v_freq ||
               ' (supported: DAILY, WEEKLY, MONTHLY, YEARLY)';
    END IF;

    RETURN NULL;
END;
$$ LANGUAGE plpgsql IMMUTABLE;

-- Expand a recurring event's occurrences within a date range.
-- Handles FREQ (DAILY/WEEKLY/MONTHLY/YEARLY), INTERVAL, UNTIL (DATE and DATE-TIME,
-- inclusive per RFC 5545), COUNT, and BY* rule parts: BYDAY, BYMONTHDAY, BYYEARDAY,
-- BYMONTH, BYWEEKNO (positive and negative), WKST.
-- Also handles RDATE (additional dates) and EXDATE (exact-instant excluded dates).
-- BYSETPOS filtering is handled by the expand_recurrence_bysetpos wrapper.
-- RECURRENCE-ID exceptions are handled at the caller level (calendar_free_busy).
CREATE OR REPLACE FUNCTION expand_recurrence(
    p_start_at    TIMESTAMPTZ,
    p_end_at      TIMESTAMPTZ,
    p_rrule       TEXT,
    p_range_start TIMESTAMPTZ,
    p_range_end   TIMESTAMPTZ,
    p_rdate       TIMESTAMPTZ[] DEFAULT NULL,
    p_exdate      TIMESTAMPTZ[] DEFAULT NULL,
    p_max_count   INT DEFAULT 366
) RETURNS TABLE(occ_start TIMESTAMPTZ, occ_end TIMESTAMPTZ) AS $$
DECLARE
    v_rrule          TEXT;
    v_freq           TEXT;
    v_interval       INT := 1;
    v_until_raw      TEXT;
    v_until          TIMESTAMPTZ;
    v_count          INT;
    v_duration       INTERVAL := p_end_at - p_start_at;
    v_start_utc      TIMESTAMP := p_start_at AT TIME ZONE 'UTC';
    v_start_date     DATE := date_trunc('day', v_start_utc)::DATE;
    v_start_year     INT := EXTRACT(YEAR FROM v_start_utc)::INT;
    v_start_month    INT := EXTRACT(MONTH FROM v_start_utc)::INT;
    v_start_day      INT := EXTRACT(DAY FROM v_start_utc)::INT;
    v_start_dow      INT := EXTRACT(DOW FROM v_start_utc)::INT;
    v_time_part      INTERVAL := v_start_utc - date_trunc('day', v_start_utc);
    v_i              INT := 0;
    v_step_idx       INT := 0;
    v_emitted        INT := 0;   -- RFC 5545 COUNT: number of generated occurrences, not steps
    v_empty_steps    INT := 0;
    v_done           BOOLEAN := FALSE;
    v_byday          TEXT;
    v_bymonthday     TEXT;
    v_byyearday      TEXT;
    v_bymonth        TEXT;
    v_byweekno       TEXT;
    v_wkst           TEXT := 'MO';
    v_wkst_dow       INT;
    v_bymonth_arr    INT[];
    v_bymonthday_arr INT[];
    v_byyearday_arr  INT[];
    v_byday_arr      TEXT[];
    v_base_week      DATE;
    v_week_start     DATE;
    v_period_start   TIMESTAMPTZ;
    v_year           INT;
    v_month          INT;
    v_total_months   INT;
    v_year_start     DATE;
    v_year_days      INT;
    v_jan1_dow       INT;
    v_dec31_dow      INT;
    v_months         INT[];
    v_m              INT;
    v_m_first        DATE;
    v_m_days         INT;
    v_m_first_dow    INT;
    v_m_ref          TIMESTAMPTZ;
    v_d              INT;
    v_day            INT;
    v_cand_date      DATE;
    v_cand_year      INT;
    v_cand_month     INT;
    v_cand_day       INT;
    v_cand_doy       INT;
    v_cand_mdays     INT;
    v_cand_ydays     INT;
    v_candidate      TIMESTAMPTZ;
    v_candidates     TIMESTAMPTZ[];
    v_tok            TEXT;
    v_pos            INT;
    v_target_dow     INT;
    v_offset         INT;
    v_nth_day        TIMESTAMPTZ;
    v_period_had_hit BOOLEAN;
    v_max_mdays      CONSTANT INT[] := ARRAY[31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    v_possible       BOOLEAN;
    v_next_month     DATE;
BEGIN
    IF p_rrule IS NULL THEN RETURN; END IF;

    v_rrule := upper(btrim(p_rrule, E' \t\r\n'));
    IF left(v_rrule, 6) = 'RRULE:' THEN
        v_rrule := btrim(substring(v_rrule FROM 7), E' \t\r\n');
    END IF;

    -- Parse core RRULE parts (case-insensitive via v_rrule).
    v_freq := substring(v_rrule FROM 'FREQ=(\w+)');
    v_interval := COALESCE(substring(v_rrule FROM 'INTERVAL=(\d+)')::INT, 1);
    IF v_interval < 1 THEN v_interval := 1; END IF;

    -- Parse UNTIL in either DATE (YYYYMMDD) or DATE-TIME (YYYYMMDDTHHMMSS[Z]) form
    -- in UTC regardless of session timezone (anchored to segment boundaries so
    -- malformed values like UNTIL=19970905T0900 are not partially matched).
    v_until_raw := substring(v_rrule FROM '(?:^|;)UNTIL=(\d{8}(?:T\d{6}Z?)?)(?:;|$)');
    IF v_until_raw IS NOT NULL THEN
        IF length(v_until_raw) = 8 THEN
            v_until_raw := v_until_raw || 'T000000Z';
        ELSIF right(v_until_raw, 1) != 'Z' THEN
            v_until_raw := v_until_raw || 'Z';
        END IF;
        v_until := v_until_raw::TIMESTAMPTZ;
    END IF;

    v_count := substring(v_rrule FROM 'COUNT=(\d+)')::INT;
    v_byday := substring(v_rrule FROM 'BYDAY=([^;]+)');
    v_bymonthday := substring(v_rrule FROM 'BYMONTHDAY=([^;]+)');
    v_byyearday := substring(v_rrule FROM 'BYYEARDAY=([^;]+)');
    v_bymonth := substring(v_rrule FROM 'BYMONTH=([^;]+)');
    v_byweekno := substring(v_rrule FROM 'BYWEEKNO=([^;]+)');
    v_wkst := COALESCE(substring(v_rrule FROM 'WKST=([A-Z]{2})'), 'MO');
    v_wkst_dow := day_of_week_num(v_wkst);

    IF v_count IS NULL THEN v_count := p_max_count; END IF;

    IF v_freq NOT IN ('DAILY', 'WEEKLY', 'MONTHLY', 'YEARLY') THEN
        RETURN;
    END IF;

    -- Pre-parse BY* lists into typed arrays.
    IF v_bymonth IS NOT NULL AND v_bymonth != '' THEN
        SELECT array_agg(btrim(x)::INT) INTO v_bymonth_arr
        FROM unnest(string_to_array(v_bymonth, ',')) AS x
        WHERE btrim(x) ~ '^[+-]?\d+$';
    END IF;
    IF v_bymonthday IS NOT NULL AND v_bymonthday != '' THEN
        SELECT array_agg(btrim(x)::INT) INTO v_bymonthday_arr
        FROM unnest(string_to_array(v_bymonthday, ',')) AS x
        WHERE btrim(x) ~ '^[+-]?\d+$';
    END IF;
    IF v_byyearday IS NOT NULL AND v_byyearday != '' THEN
        SELECT array_agg(btrim(x)::INT) INTO v_byyearday_arr
        FROM unnest(string_to_array(v_byyearday, ',')) AS x
        WHERE btrim(x) ~ '^[+-]?\d+$';
    END IF;
    IF v_byday IS NOT NULL AND v_byday != '' THEN
        SELECT array_agg(btrim(x)) INTO v_byday_arr
        FROM unnest(string_to_array(v_byday, ',')) AS x
        WHERE btrim(x) != '';
    END IF;

    -- RDATE: emit explicit recurrence dates (inclusive UNTIL, half-open range_end).
    IF p_rdate IS NOT NULL AND array_length(p_rdate, 1) > 0 THEN
        FOR v_i IN 1..array_length(p_rdate, 1)
        LOOP
            v_candidate := p_rdate[v_i];
            IF (v_candidate >= p_range_start OR v_candidate + v_duration > p_range_start)
               AND v_candidate < p_range_end
               AND (v_until IS NULL OR v_candidate <= v_until)
               AND NOT is_excluded(v_candidate, p_exdate)
               AND is_byweekno_match(v_candidate, v_byweekno)
            THEN
                occ_start := v_candidate;
                occ_end := v_candidate + v_duration;
                RETURN NEXT;
            END IF;
        END LOOP;
    END IF;

    -- Short-circuit statically impossible BYMONTH / BYMONTHDAY / BYYEARDAY combinations
    -- (e.g. BYMONTH=2;BYMONTHDAY=31) so unbounded DAILY/WEEKLY/MONTHLY/YEARLY rules
    -- cannot spin when p_range_end = 'infinity'.
    IF v_bymonth_arr IS NOT NULL THEN
        v_possible := FALSE;
        FOREACH v_m IN ARRAY v_bymonth_arr LOOP
            IF v_m >= 1 AND v_m <= 12 THEN
                IF v_bymonthday_arr IS NULL THEN
                    v_possible := TRUE;
                    EXIT;
                END IF;
                FOREACH v_d IN ARRAY v_bymonthday_arr LOOP
                    IF v_d != 0 AND abs(v_d) <= v_max_mdays[v_m] THEN
                        v_possible := TRUE;
                        EXIT;
                    END IF;
                END LOOP;
                EXIT WHEN v_possible;
            END IF;
        END LOOP;
        IF NOT v_possible THEN RETURN; END IF;
    ELSIF v_bymonthday_arr IS NOT NULL THEN
        v_possible := FALSE;
        FOREACH v_d IN ARRAY v_bymonthday_arr LOOP
            IF v_d != 0 AND abs(v_d) <= 31 THEN
                v_possible := TRUE;
                EXIT;
            END IF;
        END LOOP;
        IF NOT v_possible THEN RETURN; END IF;
    END IF;

    IF v_byyearday_arr IS NOT NULL THEN
        v_possible := FALSE;
        FOREACH v_d IN ARRAY v_byyearday_arr LOOP
            IF v_d != 0 AND abs(v_d) <= 366 THEN
                v_possible := TRUE;
                EXIT;
            END IF;
        END LOOP;
        IF NOT v_possible THEN RETURN; END IF;
    END IF;

    -- Anchor WEEKLY expansion to the WKST day of DTSTART's week.
    v_base_week := v_start_date - ((v_start_dow - v_wkst_dow + 7) % 7);

    -- Expand period by period. Every period collects valid UTC candidates,
    -- deduplicates and sorts chronologically, then applies >= p_start_at,
    -- <= v_until, COUNT (v_emitted), window overlap, and EXDATE.
    WHILE v_emitted < v_count AND NOT v_done
    LOOP
        v_candidates := ARRAY[]::TIMESTAMPTZ[];

        IF v_freq = 'YEARLY' THEN
            v_year := v_start_year + v_step_idx * v_interval;
            EXIT WHEN v_year > 9999;
            v_period_start := make_timestamp(v_year, 1, 1, 0, 0, 0) AT TIME ZONE 'UTC';
            EXIT WHEN v_period_start > COALESCE(v_until, 'infinity'::TIMESTAMPTZ);
            EXIT WHEN v_period_start >= p_range_end;

            v_year_start := make_date(v_year, 1, 1);
            v_year_days := (make_date(v_year + 1, 1, 1) - v_year_start);

            IF v_byyearday_arr IS NOT NULL THEN
                FOREACH v_d IN ARRAY v_byyearday_arr LOOP
                    IF v_d > 0 AND v_d <= v_year_days THEN
                        v_cand_date := v_year_start + (v_d - 1);
                    ELSIF v_d < 0 AND -v_d <= v_year_days THEN
                        v_cand_date := v_year_start + (v_year_days + v_d);
                    ELSE
                        CONTINUE;
                    END IF;
                    v_cand_month := EXTRACT(MONTH FROM v_cand_date)::INT;
                    IF v_bymonth_arr IS NOT NULL AND NOT (v_cand_month = ANY(v_bymonth_arr)) THEN
                        CONTINUE;
                    END IF;
                    IF v_bymonthday_arr IS NOT NULL THEN
                        v_cand_day := EXTRACT(DAY FROM v_cand_date)::INT;
                        v_cand_mdays := EXTRACT(DAY FROM (make_date(v_year, v_cand_month, 1) + INTERVAL '1 month' - INTERVAL '1 day'))::INT;
                        IF NOT (v_cand_day = ANY(v_bymonthday_arr) OR (v_cand_day - v_cand_mdays - 1) = ANY(v_bymonthday_arr)) THEN
                            CONTINUE;
                        END IF;
                    END IF;
                    v_candidate := (v_cand_date::TIMESTAMP + v_time_part) AT TIME ZONE 'UTC';
                    IF (v_byday_arr IS NULL OR day_in_byday(v_candidate, v_byday, v_wkst))
                       AND is_byweekno_match(v_candidate, v_byweekno)
                    THEN
                        v_candidates := array_append(v_candidates, v_candidate);
                    END IF;
                END LOOP;
            ELSIF v_bymonth_arr IS NOT NULL OR v_bymonthday_arr IS NOT NULL THEN
                v_months := COALESCE(v_bymonth_arr, ARRAY[v_start_month]);
                FOREACH v_m IN ARRAY v_months LOOP
                    IF v_m < 1 OR v_m > 12 THEN CONTINUE; END IF;
                    v_m_first := make_date(v_year, v_m, 1);
                    v_m_days := EXTRACT(DAY FROM (v_m_first + INTERVAL '1 month' - INTERVAL '1 day'))::INT;
                    v_m_ref := (make_timestamp(v_year, v_m, 1, 0, 0, 0) + v_time_part) AT TIME ZONE 'UTC';

                    IF v_bymonthday_arr IS NOT NULL THEN
                        FOREACH v_d IN ARRAY v_bymonthday_arr LOOP
                            v_candidate := nth_month_day(v_m_ref, v_d);
                            IF v_candidate IS NULL THEN CONTINUE; END IF;
                            IF (v_byday_arr IS NULL OR day_in_byday(v_candidate, v_byday, v_wkst))
                               AND is_byweekno_match(v_candidate, v_byweekno)
                            THEN
                                v_candidates := array_append(v_candidates, v_candidate);
                            END IF;
                        END LOOP;
                    ELSIF v_byday_arr IS NOT NULL THEN
                        v_m_first_dow := EXTRACT(DOW FROM v_m_first)::INT;
                        FOREACH v_tok IN ARRAY v_byday_arr LOOP
                            v_pos := positional_week(v_tok);
                            v_target_dow := day_of_week_num(v_tok, v_wkst);
                            IF v_pos = 0 THEN
                                v_day := 1 + ((v_target_dow - v_m_first_dow + 7) % 7);
                                WHILE v_day <= v_m_days LOOP
                                    v_candidate := (make_timestamp(v_year, v_m, v_day, 0, 0, 0) + v_time_part) AT TIME ZONE 'UTC';
                                    IF is_byweekno_match(v_candidate, v_byweekno) THEN
                                        v_candidates := array_append(v_candidates, v_candidate);
                                    END IF;
                                    v_day := v_day + 7;
                                END LOOP;
                            ELSE
                                v_nth_day := nth_day_of_week_in_month(v_m_ref, v_pos, v_target_dow);
                                IF v_nth_day IS NOT NULL AND is_byweekno_match(v_nth_day, v_byweekno) THEN
                                    v_candidates := array_append(v_candidates, v_nth_day);
                                END IF;
                            END IF;
                        END LOOP;
                    ELSE
                        IF v_start_day <= v_m_days THEN
                            v_candidate := (make_timestamp(v_year, v_m, v_start_day, 0, 0, 0) + v_time_part) AT TIME ZONE 'UTC';
                            IF is_byweekno_match(v_candidate, v_byweekno) THEN
                                v_candidates := array_append(v_candidates, v_candidate);
                            END IF;
                        END IF;
                    END IF;
                END LOOP;
            ELSIF v_byday_arr IS NOT NULL THEN
                v_jan1_dow := EXTRACT(DOW FROM v_year_start)::INT;
                v_dec31_dow := EXTRACT(DOW FROM make_date(v_year, 12, 31))::INT;
                FOREACH v_tok IN ARRAY v_byday_arr LOOP
                    v_pos := positional_week(v_tok);
                    v_target_dow := day_of_week_num(v_tok, v_wkst);
                    IF v_pos = 0 THEN
                        v_offset := (v_target_dow - v_jan1_dow + 7) % 7;
                        WHILE v_offset < v_year_days LOOP
                            v_cand_date := v_year_start + v_offset;
                            v_candidate := (v_cand_date::TIMESTAMP + v_time_part) AT TIME ZONE 'UTC';
                            IF is_byweekno_match(v_candidate, v_byweekno) THEN
                                v_candidates := array_append(v_candidates, v_candidate);
                            END IF;
                            v_offset := v_offset + 7;
                        END LOOP;
                    ELSIF v_pos > 0 THEN
                        v_offset := ((v_target_dow - v_jan1_dow + 7) % 7) + (v_pos - 1) * 7;
                        IF v_offset >= 0 AND v_offset < v_year_days THEN
                            v_candidate := ((v_year_start + v_offset)::TIMESTAMP + v_time_part) AT TIME ZONE 'UTC';
                            IF is_byweekno_match(v_candidate, v_byweekno) THEN
                                v_candidates := array_append(v_candidates, v_candidate);
                            END IF;
                        END IF;
                    ELSE
                        v_offset := (v_year_days - 1) - ((v_dec31_dow - v_target_dow + 7) % 7) + (v_pos + 1) * 7;
                        IF v_offset >= 0 AND v_offset < v_year_days THEN
                            v_candidate := ((v_year_start + v_offset)::TIMESTAMP + v_time_part) AT TIME ZONE 'UTC';
                            IF is_byweekno_match(v_candidate, v_byweekno) THEN
                                v_candidates := array_append(v_candidates, v_candidate);
                            END IF;
                        END IF;
                    END IF;
                END LOOP;
            ELSIF v_byweekno IS NOT NULL AND v_byweekno != '' THEN
                v_jan1_dow := EXTRACT(DOW FROM v_year_start)::INT;
                v_offset := (v_start_dow - v_jan1_dow + 7) % 7;
                WHILE v_offset < v_year_days LOOP
                    v_candidate := ((v_year_start + v_offset)::TIMESTAMP + v_time_part) AT TIME ZONE 'UTC';
                    IF is_byweekno_match(v_candidate, v_byweekno) THEN
                        v_candidates := array_append(v_candidates, v_candidate);
                    END IF;
                    v_offset := v_offset + 7;
                END LOOP;
            ELSE
                v_m_days := EXTRACT(DAY FROM (make_date(v_year, v_start_month, 1) + INTERVAL '1 month' - INTERVAL '1 day'))::INT;
                IF v_start_day <= v_m_days THEN
                    v_candidate := (make_timestamp(v_year, v_start_month, v_start_day, 0, 0, 0) + v_time_part) AT TIME ZONE 'UTC';
                    v_candidates := array_append(v_candidates, v_candidate);
                END IF;
            END IF;

        ELSIF v_freq = 'MONTHLY' THEN
            -- Derive (year, month) from step index so day-31 anchors never drift (Jan 31 -> Mar 31).
            v_total_months := (v_start_year * 12 + (v_start_month - 1)) + v_step_idx * v_interval;
            v_year := v_total_months / 12;
            v_month := (v_total_months % 12) + 1;
            EXIT WHEN v_year > 9999;
            v_period_start := make_timestamp(v_year, v_month, 1, 0, 0, 0) AT TIME ZONE 'UTC';
            EXIT WHEN v_period_start > COALESCE(v_until, 'infinity'::TIMESTAMPTZ);
            EXIT WHEN v_period_start >= p_range_end;

            IF v_bymonth_arr IS NULL OR (v_month = ANY(v_bymonth_arr)) THEN
                v_m_first := make_date(v_year, v_month, 1);
                v_m_days := EXTRACT(DAY FROM (v_m_first + INTERVAL '1 month' - INTERVAL '1 day'))::INT;
                v_m_ref := (make_timestamp(v_year, v_month, 1, 0, 0, 0) + v_time_part) AT TIME ZONE 'UTC';

                IF v_bymonthday_arr IS NOT NULL THEN
                    FOREACH v_d IN ARRAY v_bymonthday_arr LOOP
                        v_candidate := nth_month_day(v_m_ref, v_d);
                        IF v_candidate IS NULL THEN CONTINUE; END IF;
                        IF v_byday_arr IS NOT NULL AND NOT day_in_byday(v_candidate, v_byday, v_wkst) THEN
                            CONTINUE;
                        END IF;
                        IF v_byyearday_arr IS NOT NULL THEN
                            v_cand_date := (v_candidate AT TIME ZONE 'UTC')::DATE;
                            v_cand_doy := EXTRACT(DOY FROM v_cand_date)::INT;
                            v_cand_ydays := (make_date(v_year + 1, 1, 1) - make_date(v_year, 1, 1));
                            IF NOT (v_cand_doy = ANY(v_byyearday_arr) OR (v_cand_doy - v_cand_ydays - 1) = ANY(v_byyearday_arr)) THEN
                                CONTINUE;
                            END IF;
                        END IF;
                        IF is_byweekno_match(v_candidate, v_byweekno) THEN
                            v_candidates := array_append(v_candidates, v_candidate);
                        END IF;
                    END LOOP;
                ELSIF v_byday_arr IS NOT NULL THEN
                    v_m_first_dow := EXTRACT(DOW FROM v_m_first)::INT;
                    FOREACH v_tok IN ARRAY v_byday_arr LOOP
                        v_pos := positional_week(v_tok);
                        v_target_dow := day_of_week_num(v_tok, v_wkst);
                        IF v_pos = 0 THEN
                            -- Unqualified weekday (e.g. BYDAY=TU,TH): emit all matching days in month.
                            v_day := 1 + ((v_target_dow - v_m_first_dow + 7) % 7);
                            WHILE v_day <= v_m_days LOOP
                                v_candidate := (make_timestamp(v_year, v_month, v_day, 0, 0, 0) + v_time_part) AT TIME ZONE 'UTC';
                                IF is_byweekno_match(v_candidate, v_byweekno) THEN
                                    IF v_byyearday_arr IS NULL THEN
                                        v_candidates := array_append(v_candidates, v_candidate);
                                    ELSE
                                        v_cand_date := make_date(v_year, v_month, v_day);
                                        v_cand_doy := EXTRACT(DOY FROM v_cand_date)::INT;
                                        v_cand_ydays := (make_date(v_year + 1, 1, 1) - make_date(v_year, 1, 1));
                                        IF v_cand_doy = ANY(v_byyearday_arr) OR (v_cand_doy - v_cand_ydays - 1) = ANY(v_byyearday_arr) THEN
                                            v_candidates := array_append(v_candidates, v_candidate);
                                        END IF;
                                    END IF;
                                END IF;
                                v_day := v_day + 7;
                            END LOOP;
                        ELSE
                            v_nth_day := nth_day_of_week_in_month(v_m_ref, v_pos, v_target_dow);
                            IF v_nth_day IS NOT NULL AND is_byweekno_match(v_nth_day, v_byweekno) THEN
                                IF v_byyearday_arr IS NULL THEN
                                    v_candidates := array_append(v_candidates, v_nth_day);
                                ELSE
                                    v_cand_date := (v_nth_day AT TIME ZONE 'UTC')::DATE;
                                    v_cand_doy := EXTRACT(DOY FROM v_cand_date)::INT;
                                    v_cand_ydays := (make_date(v_year + 1, 1, 1) - make_date(v_year, 1, 1));
                                    IF v_cand_doy = ANY(v_byyearday_arr) OR (v_cand_doy - v_cand_ydays - 1) = ANY(v_byyearday_arr) THEN
                                        v_candidates := array_append(v_candidates, v_nth_day);
                                    END IF;
                                END IF;
                            END IF;
                        END IF;
                    END LOOP;
                ELSE
                    IF v_start_day <= v_m_days THEN
                        v_candidate := (make_timestamp(v_year, v_month, v_start_day, 0, 0, 0) + v_time_part) AT TIME ZONE 'UTC';
                        IF is_byweekno_match(v_candidate, v_byweekno) THEN
                            IF v_byyearday_arr IS NULL THEN
                                v_candidates := array_append(v_candidates, v_candidate);
                            ELSE
                                v_cand_date := make_date(v_year, v_month, v_start_day);
                                v_cand_doy := EXTRACT(DOY FROM v_cand_date)::INT;
                                v_cand_ydays := (make_date(v_year + 1, 1, 1) - make_date(v_year, 1, 1));
                                IF v_cand_doy = ANY(v_byyearday_arr) OR (v_cand_doy - v_cand_ydays - 1) = ANY(v_byyearday_arr) THEN
                                    v_candidates := array_append(v_candidates, v_candidate);
                                END IF;
                            END IF;
                        END IF;
                    END IF;
                END IF;
            END IF;

        ELSIF v_freq = 'WEEKLY' THEN
            v_week_start := v_base_week + (v_step_idx * 7 * v_interval);
            v_year := EXTRACT(YEAR FROM v_week_start)::INT;
            EXIT WHEN v_year > 9999;
            v_period_start := (v_week_start::TIMESTAMP) AT TIME ZONE 'UTC';
            EXIT WHEN v_period_start > COALESCE(v_until, 'infinity'::TIMESTAMPTZ);
            EXIT WHEN v_period_start >= p_range_end;

            IF v_byday_arr IS NOT NULL THEN
                FOREACH v_tok IN ARRAY v_byday_arr LOOP
                    v_target_dow := day_of_week_num(v_tok, v_wkst);
                    v_cand_date := v_week_start + ((v_target_dow - v_wkst_dow + 7) % 7);
                    v_cand_year := EXTRACT(YEAR FROM v_cand_date)::INT;
                    IF v_cand_year > 9999 THEN CONTINUE; END IF;
                    v_cand_month := EXTRACT(MONTH FROM v_cand_date)::INT;
                    IF v_bymonth_arr IS NOT NULL AND NOT (v_cand_month = ANY(v_bymonth_arr)) THEN
                        CONTINUE;
                    END IF;
                    IF v_bymonthday_arr IS NOT NULL THEN
                        v_cand_day := EXTRACT(DAY FROM v_cand_date)::INT;
                        v_cand_mdays := EXTRACT(DAY FROM (make_date(v_cand_year, v_cand_month, 1) + INTERVAL '1 month' - INTERVAL '1 day'))::INT;
                        IF NOT (v_cand_day = ANY(v_bymonthday_arr) OR (v_cand_day - v_cand_mdays - 1) = ANY(v_bymonthday_arr)) THEN
                            CONTINUE;
                        END IF;
                    END IF;
                    IF v_byyearday_arr IS NOT NULL THEN
                        v_cand_doy := EXTRACT(DOY FROM v_cand_date)::INT;
                        v_cand_ydays := (make_date(v_cand_year + 1, 1, 1) - make_date(v_cand_year, 1, 1));
                        IF NOT (v_cand_doy = ANY(v_byyearday_arr) OR (v_cand_doy - v_cand_ydays - 1) = ANY(v_byyearday_arr)) THEN
                            CONTINUE;
                        END IF;
                    END IF;
                    v_candidate := (v_cand_date::TIMESTAMP + v_time_part) AT TIME ZONE 'UTC';
                    IF is_byweekno_match(v_candidate, v_byweekno) THEN
                        v_candidates := array_append(v_candidates, v_candidate);
                    END IF;
                END LOOP;
            ELSE
                v_cand_date := v_start_date + (v_step_idx * 7 * v_interval);
                v_cand_year := EXTRACT(YEAR FROM v_cand_date)::INT;
                EXIT WHEN v_cand_year > 9999;
                v_cand_month := EXTRACT(MONTH FROM v_cand_date)::INT;
                v_candidate := (v_cand_date::TIMESTAMP + v_time_part) AT TIME ZONE 'UTC';
                IF (v_bymonth_arr IS NULL OR v_cand_month = ANY(v_bymonth_arr))
                   AND is_byweekno_match(v_candidate, v_byweekno)
                THEN
                    v_possible := TRUE;
                    IF v_bymonthday_arr IS NOT NULL THEN
                        v_cand_day := EXTRACT(DAY FROM v_cand_date)::INT;
                        v_cand_mdays := EXTRACT(DAY FROM (make_date(v_cand_year, v_cand_month, 1) + INTERVAL '1 month' - INTERVAL '1 day'))::INT;
                        IF NOT (v_cand_day = ANY(v_bymonthday_arr) OR (v_cand_day - v_cand_mdays - 1) = ANY(v_bymonthday_arr)) THEN
                            v_possible := FALSE;
                        END IF;
                    END IF;
                    IF v_possible AND v_byyearday_arr IS NOT NULL THEN
                        v_cand_doy := EXTRACT(DOY FROM v_cand_date)::INT;
                        v_cand_ydays := (make_date(v_cand_year + 1, 1, 1) - make_date(v_cand_year, 1, 1));
                        IF NOT (v_cand_doy = ANY(v_byyearday_arr) OR (v_cand_doy - v_cand_ydays - 1) = ANY(v_byyearday_arr)) THEN
                            v_possible := FALSE;
                        END IF;
                    END IF;
                    IF v_possible THEN
                        v_candidates := array_append(v_candidates, v_candidate);
                    END IF;
                END IF;
            END IF;

        ELSE
            -- DAILY: apply ALL BY* filters BEFORE incrementing v_emitted.
            v_cand_date := v_start_date + (v_step_idx * v_interval);
            v_cand_year := EXTRACT(YEAR FROM v_cand_date)::INT;
            EXIT WHEN v_cand_year > 9999;
            v_period_start := (v_cand_date::TIMESTAMP + v_time_part) AT TIME ZONE 'UTC';
            EXIT WHEN v_period_start > COALESCE(v_until, 'infinity'::TIMESTAMPTZ);
            EXIT WHEN v_period_start >= p_range_end;

            v_cand_month := EXTRACT(MONTH FROM v_cand_date)::INT;
            IF v_bymonth_arr IS NOT NULL AND NOT (v_cand_month = ANY(v_bymonth_arr)) THEN
                IF v_interval = 1 THEN
                    v_next_month := (make_date(v_cand_year, v_cand_month, 1) + INTERVAL '1 month')::DATE;
                    v_empty_steps := v_empty_steps + (v_next_month - v_cand_date);
                    v_step_idx := v_next_month - v_start_date;
                    EXIT WHEN v_empty_steps > 146100;
                    CONTINUE;
                END IF;
                v_empty_steps := v_empty_steps + 1;
                v_step_idx := v_step_idx + 1;
                EXIT WHEN v_empty_steps > 146100;
                CONTINUE;
            END IF;

            v_possible := TRUE;
            IF v_bymonthday_arr IS NOT NULL THEN
                v_cand_day := EXTRACT(DAY FROM v_cand_date)::INT;
                v_cand_mdays := EXTRACT(DAY FROM (make_date(v_cand_year, v_cand_month, 1) + INTERVAL '1 month' - INTERVAL '1 day'))::INT;
                IF NOT (v_cand_day = ANY(v_bymonthday_arr) OR (v_cand_day - v_cand_mdays - 1) = ANY(v_bymonthday_arr)) THEN
                    v_possible := FALSE;
                END IF;
            END IF;
            IF v_possible AND v_byyearday_arr IS NOT NULL THEN
                v_cand_doy := EXTRACT(DOY FROM v_cand_date)::INT;
                v_cand_ydays := (make_date(v_cand_year + 1, 1, 1) - make_date(v_cand_year, 1, 1));
                IF NOT (v_cand_doy = ANY(v_byyearday_arr) OR (v_cand_doy - v_cand_ydays - 1) = ANY(v_byyearday_arr)) THEN
                    v_possible := FALSE;
                END IF;
            END IF;
            IF v_possible AND v_byday_arr IS NOT NULL AND NOT day_in_byday(v_period_start, v_byday, v_wkst) THEN
                v_possible := FALSE;
            END IF;
            IF v_possible AND NOT is_byweekno_match(v_period_start, v_byweekno) THEN
                v_possible := FALSE;
            END IF;
            IF v_possible THEN
                v_candidates := ARRAY[v_period_start];
            END IF;
        END IF;

        -- Deduplicate and sort period candidates chronologically, then filter & emit.
        v_period_had_hit := FALSE;
        IF array_length(v_candidates, 1) IS NOT NULL AND array_length(v_candidates, 1) > 0 THEN
            IF array_length(v_candidates, 1) > 1 THEN
                SELECT array_agg(DISTINCT ts ORDER BY ts) INTO v_candidates
                FROM unnest(v_candidates) AS ts
                WHERE ts IS NOT NULL;
            END IF;

            IF v_candidates IS NOT NULL AND array_length(v_candidates, 1) > 0 THEN
                FOREACH v_candidate IN ARRAY v_candidates LOOP
                    IF v_candidate IS NULL THEN CONTINUE; END IF;
                    IF v_candidate < p_start_at THEN CONTINUE; END IF;
                    IF v_until IS NOT NULL AND v_candidate > v_until THEN
                        v_done := TRUE;
                        EXIT;
                    END IF;
                    IF v_candidate >= p_range_end THEN
                        v_done := TRUE;
                        EXIT;
                    END IF;

                    v_period_had_hit := TRUE;
                    v_emitted := v_emitted + 1;

                    IF v_candidate >= p_range_start OR v_candidate + v_duration > p_range_start THEN
                        IF NOT is_excluded(v_candidate, p_exdate) THEN
                            occ_start := v_candidate;
                            occ_end := v_candidate + v_duration;
                            RETURN NEXT;
                        END IF;
                    END IF;

                    EXIT WHEN v_emitted >= v_count;
                END LOOP;
            END IF;
        END IF;

        IF v_period_had_hit THEN
            v_empty_steps := 0;
        ELSE
            v_empty_steps := v_empty_steps + 1;
            EXIT WHEN v_freq = 'DAILY' AND v_empty_steps > 146100;
        END IF;

        v_step_idx := v_step_idx + 1;
    END LOOP;
END;
$$ LANGUAGE plpgsql IMMUTABLE;

-- Phase 40: expand_recurrence_bysetpos — wrapper that applies BYSETPOS filtering.
-- Collects all occurrences from expand_recurrence, sorts by date, then selects
-- the BYSETPOS positions. Supports positive (1=first, 2=second) and negative
-- (-1=last, -2=second-to-last) values.
CREATE OR REPLACE FUNCTION expand_recurrence_bysetpos(
    p_start_at    TIMESTAMPTZ,
    p_end_at      TIMESTAMPTZ,
    p_rrule       TEXT,
    p_range_start TIMESTAMPTZ,
    p_range_end   TIMESTAMPTZ,
    p_rdate       TIMESTAMPTZ[] DEFAULT NULL,
    p_exdate      TIMESTAMPTZ[] DEFAULT NULL,
    p_max_count   INT DEFAULT 366
) RETURNS TABLE(occ_start TIMESTAMPTZ, occ_end TIMESTAMPTZ) AS $$
DECLARE
    v_bysetpos TEXT;
    v_pos_val  TEXT;
    v_pos_int  INT;
    v_starts   TIMESTAMPTZ[];
    v_ends     TIMESTAMPTZ[];
    v_rec      RECORD;
    v_idx      INT;
    v_total    INT := 0;
BEGIN
    v_bysetpos := substring(upper(p_rrule) FROM 'BYSETPOS=([^;]+)');
    IF v_bysetpos IS NULL OR v_bysetpos = '' THEN
        -- No BYSETPOS: passthrough to base expander
        RETURN QUERY SELECT * FROM expand_recurrence(p_start_at, p_end_at, p_rrule,
            p_range_start, p_range_end, p_rdate, p_exdate, p_max_count);
        RETURN;
    END IF;

    -- Collect all occurrences into typed arrays (RECORD[] is not valid in PL/pgSQL).
    FOR v_rec IN SELECT * FROM expand_recurrence(p_start_at, p_end_at, p_rrule,
        p_range_start, p_range_end, p_rdate, p_exdate, p_max_count)
    LOOP
        v_starts := array_append(v_starts, v_rec.occ_start);
        v_ends := array_append(v_ends, v_rec.occ_end);
        v_total := v_total + 1;
    END LOOP;

    IF v_total = 0 THEN RETURN; END IF;

    -- Apply BYSETPOS: select only the nth occurrences
    FOR v_pos_val IN SELECT unnest(string_to_array(v_bysetpos, ','))
    LOOP
        v_pos_int := v_pos_val::INT;
        IF v_pos_int > 0 AND v_pos_int <= v_total THEN
            v_idx := v_pos_int;
        ELSIF v_pos_int < 0 AND v_total + v_pos_int + 1 >= 1 THEN
            v_idx := v_total + v_pos_int + 1;
        ELSE
            CONTINUE;
        END IF;
        occ_start := v_starts[v_idx];
        occ_end := v_ends[v_idx];
        RETURN NEXT;
    END LOOP;
END;
$$ LANGUAGE plpgsql IMMUTABLE;

-- Helper: convert BYDAY code to day-of-week number (0=Sun, 1=Mon, ..., 6=Sat).
-- Handles codes like "MO", "-1SU", "2TU" by stripping the positional prefix.
CREATE OR REPLACE FUNCTION day_of_week_num(p_byday TEXT, p_wkst TEXT DEFAULT 'MO') RETURNS INT AS $$
DECLARE
    v_code TEXT;
BEGIN
    v_code := upper(regexp_replace(p_byday, '^[+-]?\d+', ''));
    CASE v_code
        WHEN 'SU' THEN RETURN 0; WHEN 'MO' THEN RETURN 1;
        WHEN 'TU' THEN RETURN 2; WHEN 'WE' THEN RETURN 3;
        WHEN 'TH' THEN RETURN 4; WHEN 'FR' THEN RETURN 5;
        WHEN 'SA' THEN RETURN 6;
        ELSE RETURN 0;
    END CASE;
END;
$$ LANGUAGE plpgsql IMMUTABLE;

-- Helper: extract positional week number from BYDAY code (-1 = last, 1 = first, 2 = second, etc.)
CREATE OR REPLACE FUNCTION positional_week(p_byday TEXT) RETURNS INT AS $$
DECLARE
    v_match TEXT;
BEGIN
    v_match := substring(p_byday FROM '^[+-]?\d+');
    IF v_match IS NULL THEN RETURN 0; END IF;
    RETURN v_match::INT;
END;
$$ LANGUAGE plpgsql IMMUTABLE;

-- Helper: find the Nth occurrence of a day-of-week within a month (UTC).
-- p_pos: -1 = last, 1 = first, 2 = second, etc.; 0 or out-of-range returns NULL.
CREATE OR REPLACE FUNCTION nth_day_of_week_in_month(
    p_ref    TIMESTAMPTZ,
    p_pos    INT,
    p_dow    INT
) RETURNS TIMESTAMPTZ AS $$
DECLARE
    v_utc           TIMESTAMP := p_ref AT TIME ZONE 'UTC';
    v_year          INT := EXTRACT(YEAR FROM v_utc)::INT;
    v_month         INT := EXTRACT(MONTH FROM v_utc)::INT;
    v_time_part     INTERVAL := v_utc - date_trunc('day', v_utc);
    v_first_day     DATE := make_date(v_year, v_month, 1);
    v_last_day      DATE := (v_first_day + INTERVAL '1 month' - INTERVAL '1 day')::DATE;
    v_days_in_month INT := EXTRACT(DAY FROM v_last_day)::INT;
    v_first_dow     INT := EXTRACT(DOW FROM v_first_day)::INT;
    v_last_dow      INT := EXTRACT(DOW FROM v_last_day)::INT;
    v_day           INT;
BEGIN
    IF p_pos IS NULL OR p_pos = 0 THEN
        RETURN NULL;
    END IF;

    IF p_pos > 0 THEN
        v_day := 1 + ((p_dow - v_first_dow + 7) % 7) + (p_pos - 1) * 7;
    ELSE
        v_day := v_days_in_month - ((v_last_dow - p_dow + 7) % 7) + (p_pos + 1) * 7;
    END IF;

    IF v_day < 1 OR v_day > v_days_in_month THEN
        RETURN NULL;
    END IF;

    RETURN (make_timestamp(v_year, v_month, v_day, 0, 0, 0) + v_time_part) AT TIME ZONE 'UTC';
END;
$$ LANGUAGE plpgsql IMMUTABLE;

-- Helper: check if a date falls on a day in a BYDAY list.
CREATE OR REPLACE FUNCTION day_in_byday(
    p_ts    TIMESTAMPTZ,
    p_byday TEXT,
    p_wkst  TEXT
) RETURNS BOOL AS $$
DECLARE
    v_dow INT;
    v_days TEXT[];
    v_day TEXT;
BEGIN
    v_dow := EXTRACT(DOW FROM p_ts AT TIME ZONE 'UTC')::INT;
    v_days := string_to_array(upper(p_byday), ',');
    FOREACH v_day IN ARRAY v_days
    LOOP
        IF day_of_week_num(v_day, p_wkst) = v_dow THEN
            RETURN TRUE;
        END IF;
    END LOOP;
    RETURN FALSE;
END;
$$ LANGUAGE plpgsql IMMUTABLE;

-- Helper: compute the Nth day of a month in UTC (negative counts from end of month).
-- Returns NULL when p_day_num = 0 or |p_day_num| exceeds the month's day count (no rollover).
CREATE OR REPLACE FUNCTION nth_month_day(
    p_ref     TIMESTAMPTZ,
    p_day_num INT
) RETURNS TIMESTAMPTZ AS $$
DECLARE
    v_utc           TIMESTAMP := p_ref AT TIME ZONE 'UTC';
    v_year          INT := EXTRACT(YEAR FROM v_utc)::INT;
    v_month         INT := EXTRACT(MONTH FROM v_utc)::INT;
    v_time_part     INTERVAL := v_utc - date_trunc('day', v_utc);
    v_days_in_month INT := EXTRACT(DAY FROM (make_date(v_year, v_month, 1) + INTERVAL '1 month' - INTERVAL '1 day'))::INT;
    v_day           INT;
BEGIN
    IF p_day_num IS NULL OR p_day_num = 0 THEN
        RETURN NULL;
    END IF;

    IF p_day_num > 0 THEN
        v_day := p_day_num;
    ELSE
        v_day := v_days_in_month + p_day_num + 1;
    END IF;

    IF v_day < 1 OR v_day > v_days_in_month THEN
        RETURN NULL;
    END IF;

    RETURN (make_timestamp(v_year, v_month, v_day, 0, 0, 0) + v_time_part) AT TIME ZONE 'UTC';
END;
$$ LANGUAGE plpgsql IMMUTABLE;

-- Helper: check if an exact instant is in the EXDATE exclusion list.
CREATE OR REPLACE FUNCTION is_excluded(
    p_ts     TIMESTAMPTZ,
    p_exdate TIMESTAMPTZ[]
) RETURNS BOOL AS $$
DECLARE
    v_i INT;
BEGIN
    IF p_exdate IS NULL OR array_length(p_exdate, 1) IS NULL THEN
        RETURN FALSE;
    END IF;
    FOR v_i IN 1..array_length(p_exdate, 1)
    LOOP
        IF p_exdate[v_i] = p_ts THEN
            RETURN TRUE;
        END IF;
    END LOOP;
    RETURN FALSE;
END;
$$ LANGUAGE plpgsql IMMUTABLE;

-- Helper: check if a date's ISO week number is in a BYWEEKNO list (supports negative values).
CREATE OR REPLACE FUNCTION is_byweekno_match(
    p_ts       TIMESTAMPTZ,
    p_byweekno TEXT
) RETURNS BOOL AS $$
DECLARE
    v_utc           TIMESTAMP := p_ts AT TIME ZONE 'UTC';
    v_week          INT;
    v_isoyear       INT;
    v_weeks_in_year INT;
    v_weeks         TEXT[];
    v_w             TEXT;
    v_target        INT;
BEGIN
    IF p_byweekno IS NULL OR p_byweekno = '' THEN
        RETURN TRUE;
    END IF;
    v_week := EXTRACT(WEEK FROM v_utc)::INT;
    v_isoyear := EXTRACT(ISOYEAR FROM v_utc)::INT;
    -- Dec 28 always falls in the last ISO week (52 or 53) of its ISO week-year.
    v_weeks_in_year := EXTRACT(WEEK FROM make_date(v_isoyear, 12, 28))::INT;
    v_weeks := string_to_array(p_byweekno, ',');
    FOREACH v_w IN ARRAY v_weeks LOOP
        v_w := btrim(v_w);
        IF v_w !~ '^[+-]?\d+$' THEN
            CONTINUE;
        END IF;
        v_target := v_w::INT;
        IF v_target < 0 THEN
            v_target := v_weeks_in_year + v_target + 1;
        END IF;
        IF v_target = v_week THEN
            RETURN TRUE;
        END IF;
    END LOOP;
    RETURN FALSE;
END;
$$ LANGUAGE plpgsql IMMUTABLE;

-- The scoped caller supplies a mailbox, a calendar or both. Detached
-- occurrences use their own times. Only busy and tentative spans block.
CREATE OR REPLACE FUNCTION calendar_busy_intervals(
  p_mailbox_id  BIGINT,
  p_calendar_id BIGINT,
  p_start       TIMESTAMPTZ,
  p_end         TIMESTAMPTZ
) RETURNS JSONB AS $$
  SELECT coalesce(jsonb_agg(jsonb_build_object(
    'start', o.occ_start, 'end', o.occ_end,
    'status', CASE WHEN ce.status = 'tentative' THEN 'tentative' ELSE 'busy' END
  ) ORDER BY o.occ_start, ce.id), '[]'::jsonb)
  FROM public.calendars c
  CROSS JOIN LATERAL public.calendar_event_occurrences(c.id, p_start, p_end) o
  JOIN public.calendar_events ce ON ce.calendar_id = c.id AND ce.id = o.event_id
  WHERE (c.mailbox_id = p_mailbox_id OR (p_mailbox_id IS NULL AND c.id = p_calendar_id))
    AND (p_calendar_id IS NULL OR c.id = p_calendar_id)
    AND (p_calendar_id IS NOT NULL OR c.resource_type IN ('room','equipment')
         OR EXISTS (SELECT 1 FROM public.mailboxes m WHERE m.id = c.mailbox_id AND m.user_id IS NOT NULL))
    AND (ce.transp IS DISTINCT FROM 'TRANSPARENT' OR ce.status = 'tentative');
$$ LANGUAGE sql STABLE SET search_path = pg_catalog, public;

REVOKE ALL ON FUNCTION calendar_busy_intervals(bigint,bigint,timestamptz,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION calendar_busy_intervals(bigint,bigint,timestamptz,timestamptz) TO setjoin_app, setjoin_worker;

-- p_user_ids contains mailbox ids. Preserve input order including denied rows.
CREATE OR REPLACE FUNCTION calendar_free_busy(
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
BEGIN
  v_viewer_uid := public.calendar_availability_caller(p_mailbox_id);
  v_gate := coalesce((SELECT enabled FROM public.feature_toggles WHERE key = 'sharing.defaults'), false);

  FOREACH v_uid IN ARRAY p_user_ids LOOP
    v_intervals := NULL;
    IF calendar_availability_visible(v_viewer_uid, v_uid, NULL, v_gate) THEN
      BEGIN
        v_intervals := calendar_busy_intervals(v_uid, NULL, p_start, p_end);
      EXCEPTION WHEN data_exception THEN
        v_intervals := NULL;
      END;
    END IF;
    IF v_intervals IS NULL THEN
      v_result := v_result || jsonb_build_object('state', 'unknown', 'intervals', NULL);
    ELSE
      v_result := v_result || jsonb_build_object(
        'userId', v_uid::text, 'state', 'known', 'intervals', v_intervals);
    END IF;
  END LOOP;

  RETURN v_result;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;

ALTER FUNCTION public.calendar_free_busy(bigint,bigint[],timestamptz,timestamptz) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.calendar_free_busy(bigint,bigint[],timestamptz,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.calendar_free_busy(bigint,bigint[],timestamptz,timestamptz) TO setjoin_app, setjoin_owner, setjoin_worker;

-- calendar_check_conflict: return event IDs that overlap a proposed time range.
CREATE OR REPLACE FUNCTION calendar_check_conflict(
  p_mailbox_id        BIGINT,
  p_calendar_id      BIGINT,
  p_start            TIMESTAMPTZ,
  p_end              TIMESTAMPTZ,
  p_exclude_event_id BIGINT DEFAULT NULL,
  p_owner_mailbox_id BIGINT DEFAULT NULL
) RETURNS BIGINT[] AS $$
DECLARE
  v_conflicts BIGINT[];
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF NOT public.rls_mailbox_in_scope(p_mailbox_id) THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  -- Foreign personal calendar IDs cannot be probed through the room API.
  PERFORM 1 FROM public.calendars c WHERE c.id = p_calendar_id
    AND (c.mailbox_id = p_mailbox_id OR c.resource_type IN ('room','equipment'))
    AND (p_owner_mailbox_id IS NULL OR c.mailbox_id = p_owner_mailbox_id);
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Calendar not found' USING ERRCODE = 'BZ001';
  END IF;
  PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Calendar not found' USING ERRCODE = 'BZ001';
  END IF;

  SELECT array_agg(DISTINCT o.event_id ORDER BY o.event_id) INTO v_conflicts
  FROM public.calendar_event_occurrences(p_calendar_id, p_start, p_end) o
  WHERE o.event_id IS DISTINCT FROM p_exclude_event_id;

  RETURN COALESCE(v_conflicts, '{}'::BIGINT[]);
EXCEPTION WHEN invalid_parameter_value OR invalid_datetime_format OR datetime_field_overflow THEN
  -- Unknown availability must not authorize a reservation.
  RETURN NULL;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;

ALTER FUNCTION public.calendar_check_conflict(bigint,bigint,timestamptz,timestamptz,bigint,bigint) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.calendar_check_conflict(bigint,bigint,timestamptz,timestamptz,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.calendar_check_conflict(bigint,bigint,timestamptz,timestamptz,bigint,bigint) TO setjoin_app, setjoin_owner, setjoin_worker;

-- calendar_find_free_slots: rank free times ahead of conflicts for the
-- requested mailboxes. The full-day pair preserves a client-clipped window.
CREATE OR REPLACE FUNCTION public.calendar_find_free_slots(
  p_mailbox_id        BIGINT,
  p_user_ids          BIGINT[],
  p_start             TIMESTAMPTZ,
  p_end               TIMESTAMPTZ,
  p_duration_minutes  INT DEFAULT 30,
  p_slot_interval_min INT DEFAULT 15,
  p_working_start     TIME DEFAULT '09:00',
  p_working_end       TIME DEFAULT '17:00',
  p_max_slots         INT DEFAULT 20
) RETURNS JSONB AS $$
DECLARE
  v_free_busy      JSONB;
  v_slot_candidate TIMESTAMPTZ;
  v_slot_end       TIMESTAMPTZ;
  v_free           BOOLEAN;
  v_busy           RECORD;
  v_user_busy      JSONB;
  v_interval       JSONB;
  v_slots          JSONB := '[]'::JSONB;
  v_slot_count     INT := 0;
  v_score          FLOAT;
  v_now            TIMESTAMPTZ := NOW();
  v_full_day       CONSTANT BOOLEAN := p_working_start = TIME '00:00' AND p_working_end = TIME '24:00';
  v_day_start      TIMESTAMPTZ;
  v_day_end        TIMESTAMPTZ;
  v_day            DATE;
  v_block_start    TIMESTAMPTZ;
  v_block_end      TIMESTAMPTZ;
  v_block_min      INT;
  v_free_count     INT := 0;
  v_conflict_count INT;
  v_user_conflict  BOOLEAN;
BEGIN
  IF array_length(p_user_ids, 1) IS NULL OR array_length(p_user_ids, 1) = 0 THEN
    RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'At least one userId required');
  END IF;
  IF p_duration_minutes < 5 THEN
    RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'Duration must be at least 5 minutes');
  END IF;
  IF p_start >= p_end THEN
    RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'start must be before end');
  END IF;

  v_free_busy := public.calendar_free_busy(p_mailbox_id, p_user_ids, p_start, p_end);

  IF EXISTS (SELECT 1 FROM jsonb_array_elements(v_free_busy) AS b
             WHERE b->>'state' IS DISTINCT FROM 'known') THEN
    RETURN '[]'::jsonb;
  END IF;

  -- ponytail: v_free_count (not total appended) drives early-exit, so the scan
  -- still stops as soon as p_max_slots FULLY-FREE slots are found — identical
  -- perf/behavior to pre-conflict-ranking code when the org isn't double-booked.
  -- v_slot_count is also capped (10x) as a safety valve against a genuinely
  -- double-booked org forcing a full-range scan of every candidate; raise if a
  -- real deployment needs more than 10x p_max_slots conflict candidates ranked.
  v_slot_candidate := p_start;
  WHILE v_slot_candidate + (p_duration_minutes || ' minutes')::INTERVAL <= p_end
        AND v_free_count < p_max_slots
        AND v_slot_count < p_max_slots * 10 LOOP
    v_slot_end := v_slot_candidate + (p_duration_minutes || ' minutes')::INTERVAL;

    -- #923: a workday clipped in the caller's zone can cross database
    -- midnight. Use the same bounds for admission and the free block.
    IF v_full_day THEN
      v_day_start := p_start;
      v_day_end := p_end;
    ELSE
      v_day := v_slot_candidate::DATE;
      v_day_start := (v_day + p_working_start)::TIMESTAMPTZ;
      v_day_end := (v_day + p_working_end)::TIMESTAMPTZ;
    END IF;

    IF v_slot_candidate >= v_day_start AND v_slot_end <= v_day_end THEN
      v_conflict_count := 0;

      -- Check against every user's busy intervals: count each attendee whose
      -- intervals overlap the candidate (not just EXIT on the first conflict),
      -- so partial-conflict candidates can still be ranked/surfaced.
      FOR v_user_busy IN SELECT * FROM jsonb_array_elements(v_free_busy) LOOP
        v_user_conflict := FALSE;
        FOR v_interval IN SELECT * FROM jsonb_array_elements(v_user_busy->'intervals') LOOP
          IF (v_interval->>'status' != 'free' AND v_interval->>'status' IS NOT NULL) THEN
            IF (v_slot_candidate, v_slot_end) OVERLAPS
               ((v_interval->>'start')::TIMESTAMPTZ, (v_interval->>'end')::TIMESTAMPTZ) THEN
              v_user_conflict := TRUE;
              EXIT;
            END IF;
          END IF;
        END LOOP;
        IF v_user_conflict THEN v_conflict_count := v_conflict_count + 1; END IF;
      END LOOP;
      v_free := (v_conflict_count = 0);

      -- Compute contiguous free block duration around this slot regardless of
      -- free status — same score formula applies to conflict candidates too.
      BEGIN
        -- Contiguous free block around this slot. Alias the unnested interval as
        -- `ivl` (NOT v_interval — a column alias matching the PL/pgSQL variable is
        -- ambiguous). The filtered MIN/MAX reduce across all intervals; LEAST/
        -- GREATEST (scalar) cap to the working day. No OUTER aggregate — nesting
        -- aggregate calls (MIN(LEAST(...MIN...))) is a hard Postgres error.
        SELECT LEAST(
          v_day_end,
          COALESCE(
            MIN((ivl->>'start')::TIMESTAMPTZ) FILTER (
              WHERE (ivl->>'status') != 'free'
                AND (ivl->>'start')::TIMESTAMPTZ > v_slot_candidate
            ),
            v_day_end
          )
        ) INTO v_block_end
        FROM jsonb_array_elements(v_free_busy) AS ub,
             jsonb_array_elements(ub->'intervals') AS vi(ivl);

        SELECT GREATEST(
          v_day_start,
          COALESCE(
            MAX((ivl->>'end')::TIMESTAMPTZ) FILTER (
              WHERE (ivl->>'status') != 'free'
                AND ((ivl->>'end')::TIMESTAMPTZ < v_slot_candidate
                     OR (v_full_day AND (ivl->>'end')::TIMESTAMPTZ = v_slot_candidate))
            ),
            v_day_start
          )
        ) INTO v_block_start
        FROM jsonb_array_elements(v_free_busy) AS ub,
             jsonb_array_elements(ub->'intervals') AS vi(ivl);

        IF v_full_day THEN
          -- A continuous window can span decades. Convert to whole minutes
          -- before narrowing to the legacy integer field.
          v_block_min := LEAST(2147483647, TRUNC(
            (EXTRACT(EPOCH FROM v_block_end) - EXTRACT(EPOCH FROM v_block_start)) / 60
          ))::INT;
        ELSE
          v_block_min := EXTRACT(EPOCH FROM (COALESCE(v_block_end, v_day_end) -
                                             COALESCE(v_block_start, v_day_start)))::INT / 60;
        END IF;

        -- Score: prefer mid-morning (9–11 = highest), proximity to now, contiguous block size
        v_score := 0.0;

        -- Time-of-day preference (peak 10:00 = score 1.0, linear falloff toward edges)
        v_score := v_score +
          (1.0 - ABS(EXTRACT(HOUR FROM v_slot_candidate::TIME + (p_duration_minutes/2 || ' minutes')::INTERVAL) - 10) / 6.0) * 50;

        -- Proximity to now (closer = higher, max 50 points)
        IF v_slot_candidate > v_now THEN
          v_score := v_score + GREATEST(0, 50 - EXTRACT(EPOCH FROM (v_slot_candidate - v_now))::FLOAT / 3600 * 2);
        END IF;

        -- Contiguous block bonus (up to 20 points)
        v_score := v_score + LEAST(v_block_min::FLOAT / p_duration_minutes, 1.0) * 20;

        -- Skip weekend penalty
        IF EXTRACT(DOW FROM v_slot_candidate) IN (0, 6) THEN
          v_score := v_score * 0.7;
        END IF;

        -- Conflict penalty: keeps fully-free slots (conflictCount=0) sorting
        -- ahead of partial-conflict ones on score alone, but the final
        -- ORDER BY (below) sorts by conflictCount first regardless.
        v_score := v_score - v_conflict_count * 25;

        v_slots := v_slots || jsonb_build_object(
          'start', v_slot_candidate,
          'end', v_slot_end,
          'score', ROUND(v_score::NUMERIC, 1),
          'contiguousFreeMinutes', v_block_min,
          'conflictCount', v_conflict_count
        );
        v_slot_count := v_slot_count + 1;
        IF v_free THEN v_free_count := v_free_count + 1; END IF;
      END;
    END IF;

    v_slot_candidate := v_slot_candidate + (p_slot_interval_min || ' minutes')::INTERVAL;
  END LOOP;

  -- Sort by fewest conflicts first, then score descending; return top slots.
  -- Backward-compatible: when ≥p_max_slots fully-free slots exist, every
  -- returned slot has conflictCount=0 and this is byte-identical to the old
  -- score-only ordering. LIMIT is applied BEFORE the aggregate (v_slots can
  -- now hold up to 10x p_max_slots conflict candidates — see the WHILE guard
  -- above — so limiting after jsonb_agg, as the pre-existing code did, would
  -- no longer be a no-op and would silently return an oversized array).
  RETURN (
    SELECT COALESCE(jsonb_agg(sub.v), '[]'::JSONB)
    FROM (
      SELECT v FROM jsonb_array_elements(v_slots) AS v
      ORDER BY (v->>'conflictCount')::INT ASC, (v->>'score')::FLOAT DESC
      LIMIT p_max_slots
    ) sub
  );
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION public.calendar_find_free_slots(bigint,bigint[],timestamptz,timestamptz,integer,integer,time,time,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.calendar_find_free_slots(bigint,bigint[],timestamptz,timestamptz,integer,integer,time,time,integer) TO setjoin_app, setjoin_worker;

-- calendar_book_resource: book a room/equipment calendar for an event.
CREATE OR REPLACE FUNCTION calendar_book_resource(
  p_mailbox_id            BIGINT,
  p_resource_calendar_id BIGINT,
  p_event_id             BIGINT,
  p_booked_by            BIGINT,
  p_owner_mailbox_id     BIGINT DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_cal          RECORD;
  v_event        RECORD;
  v_event_cal_id BIGINT;
  v_event_mbox   BIGINT;
  v_booking_id   BIGINT;
  v_conflicts    BIGINT[];
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF NOT public.rls_mailbox_in_scope(p_mailbox_id)
       OR (
         p_booked_by IS NOT NULL
         AND p_booked_by IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint
       ) THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  SELECT * INTO v_cal FROM public.calendars WHERE id = p_resource_calendar_id
    AND (p_owner_mailbox_id IS NULL OR mailbox_id = p_owner_mailbox_id);
  IF NOT FOUND THEN
    RETURN jsonb_build_object('type', 'notFound', 'description', 'Resource calendar not found');
  END IF;

  -- The resource calendar is org-shared (never owned by the booker), so authorization is
  -- governed by booking_policy (below), not per-calendar ownership. Here we only validate
  -- the caller is a real mailbox: p_mailbox_id is the booker's primary mailbox id from
  -- parseAccountID — NOT a users.id; an `m.user_id = p_mailbox_id` predicate would be a
  -- type-confusion bug that rejected EVERY real room booking (room mailbox user_id IS NULL).
  PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Calendar not found' USING ERRCODE = 'BZ001';
  END IF;

  IF v_cal.resource_type NOT IN ('room','equipment') THEN
    RETURN jsonb_build_object('type', 'forbidden', 'description', 'Cannot book a personal calendar as a resource');
  END IF;

  SELECT ce.calendar_id, c.mailbox_id INTO v_event_cal_id, v_event_mbox
  FROM public.calendar_events ce
  JOIN public.calendars c ON c.id = ce.calendar_id
  WHERE ce.id = p_event_id
    AND c.mailbox_id = p_mailbox_id
    AND (p_owner_mailbox_id IS NULL OR c.mailbox_id = p_owner_mailbox_id);

  IF NOT FOUND THEN
    RETURN jsonb_build_object('type', 'notFound', 'description', 'Event not found');
  END IF;

  -- Canonical lock order: all distinct mailboxes (sorted) -> both calendars (sorted) -> event.
  PERFORM 1 FROM mailboxes
  WHERE id IN (p_mailbox_id, v_cal.mailbox_id, v_event_mbox)
  ORDER BY id FOR KEY SHARE;

  PERFORM 1 FROM public.calendars
  WHERE id IN (p_resource_calendar_id, v_event_cal_id)
  ORDER BY id FOR NO KEY UPDATE;

  -- Re-check resource calendar, caller mailbox, and event under lock (TOCTOU safe).
  SELECT * INTO v_cal FROM public.calendars WHERE id = p_resource_calendar_id
    AND (p_owner_mailbox_id IS NULL OR mailbox_id = p_owner_mailbox_id);
  IF NOT FOUND THEN
    RETURN jsonb_build_object('type', 'notFound', 'description', 'Resource calendar not found');
  END IF;

  IF NOT EXISTS (SELECT 1 FROM public.mailboxes WHERE id = p_mailbox_id) THEN
    RAISE EXCEPTION 'Calendar not found' USING ERRCODE = 'BZ001';
  END IF;

  IF v_cal.resource_type NOT IN ('room','equipment') THEN
    RETURN jsonb_build_object('type', 'forbidden', 'description', 'Cannot book a personal calendar as a resource');
  END IF;

  SELECT ce.* INTO v_event
  FROM public.calendar_events ce
  JOIN public.calendars c ON c.id = ce.calendar_id AND c.mailbox_id = p_mailbox_id
  WHERE ce.id = p_event_id AND ce.calendar_id = v_event_cal_id
  FOR SHARE OF ce;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('type', 'notFound', 'description', 'Event not found');
  END IF;

  IF NOT public.calendar_valid_timezone(v_event.timezone) THEN
    RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'Invalid event time zone');
  END IF;
  v_conflicts := calendar_check_conflict(
    p_mailbox_id, p_resource_calendar_id, v_event.start_at, v_event.end_at, NULL
  );

  IF v_conflicts IS NULL THEN
    RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'Resource availability is unknown');
  END IF;
  IF v_cal.booking_policy = 'decline-conflict' AND array_length(v_conflicts, 1) > 0 THEN
    RETURN jsonb_build_object(
      'type', 'conflict',
      'description', 'Resource has conflicting bookings',
      'conflictingEventIds', v_conflicts
    );
  END IF;

  INSERT INTO public.calendar_events (
    calendar_id, uid, title, description, location,
    start_at, end_at, all_day, timezone, status,
    is_meeting, organizer_email, organizer_name,
    etag, jmap_state
  ) VALUES (
    p_resource_calendar_id,
    v_event.uid || coalesce('-' || to_char(v_event.recurrence_override AT TIME ZONE 'UTC',
      'YYYYMMDD"T"HH24MISS"Z"'), '') || '-resource-' || p_resource_calendar_id,
    v_event.title,
    'Booked by user ' || p_booked_by,
    v_event.location,
    v_event.start_at,
    v_event.end_at,
    v_event.all_day,
    COALESCE(nullif(v_event.timezone, ''), 'UTC'),
    CASE WHEN v_cal.booking_policy = 'manual' THEN 'tentative' ELSE 'confirmed' END,
    TRUE,
    (SELECT email FROM public.users WHERE id = p_booked_by),
    (SELECT display_name FROM public.users WHERE id = p_booked_by),
    generate_etag(),
    1
  ) RETURNING id INTO v_booking_id;

  INSERT INTO public.event_attendees (event_id, email, name, role, status, rsvp)
  VALUES (
    p_event_id,
    'calendar-' || p_resource_calendar_id || '@resources',
    v_cal.name,
    'resource',
    CASE WHEN v_cal.booking_policy = 'manual' THEN 'tentative' ELSE 'accepted' END,
    FALSE
  );

  PERFORM app_notify(
    'calendar:' || v_cal.mailbox_id,
    json_build_object(
      'event', 'resource_booked',
      'calendar_id', p_resource_calendar_id,
      'event_id', v_booking_id,
      'status', CASE WHEN v_cal.booking_policy = 'manual' THEN 'tentative' ELSE 'confirmed' END
    )::text
  );

  RETURN jsonb_build_object(
    'bookingId', v_booking_id::TEXT,
    'status', CASE WHEN v_cal.booking_policy = 'manual' THEN 'tentative' ELSE 'confirmed' END,
    'conflicts', COALESCE(to_jsonb(v_conflicts), '[]'::JSONB)
  );
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;

ALTER FUNCTION public.calendar_book_resource(bigint,bigint,bigint,bigint,bigint) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.calendar_book_resource(bigint,bigint,bigint,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.calendar_book_resource(bigint,bigint,bigint,bigint,bigint) TO setjoin_app, setjoin_owner, setjoin_worker;

-- jmap_calendar_resource_list: bookable room/equipment calendars for the RoomFinder UI.
-- Returns calendars whose resource_type is 'room' or 'equipment' (personal calendars are
-- excluded), projecting id, name, resourceType, capacity, bookingPolicy. Org-wide
-- discovery is intentional — rooms are shared resources anyone may invite — so the list
-- is not narrowed to a single mailbox, but it never exposes a personal calendar's events.
CREATE OR REPLACE FUNCTION jmap_calendar_resource_list(
  p_mailbox_id BIGINT
) RETURNS JSONB AS $$
DECLARE
  v_result JSONB := '[]'::JSONB;
  v_row    RECORD;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF NOT public.rls_mailbox_in_scope(p_mailbox_id) THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  -- p_mailbox_id is required for R1 auth-context propagation (the caller must be a real
  -- account); rooms themselves are org-shared, so the projection lists all of them.
  PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('accountId', p_mailbox_id::TEXT, 'list', '[]'::JSONB);
  END IF;

  FOR v_row IN
    SELECT c.id, c.name, c.resource_type, c.capacity, c.booking_policy, mb.email
    FROM public.calendars c
    JOIN public.mailboxes mb ON mb.id = c.mailbox_id
    WHERE c.resource_type IN ('room', 'equipment')
    ORDER BY c.name
  LOOP
    v_result := v_result || jsonb_build_object(
      'id', v_row.id::TEXT,
      'name', v_row.name,
      'email', v_row.email,
      'resourceType', v_row.resource_type,
      'capacity', v_row.capacity,
      'bookingPolicy', v_row.booking_policy
    );
  END LOOP;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'list', v_result
  );
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;

ALTER FUNCTION public.jmap_calendar_resource_list(bigint) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.jmap_calendar_resource_list(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jmap_calendar_resource_list(bigint) TO setjoin_app, setjoin_owner, setjoin_worker;

-- Source: sql/reducers/jmap_calendar.sql
-- JMAP Calendar/* reducers (JMAP Calendars draft)

-- jmap_calendar_get: return Calendar objects.
CREATE OR REPLACE FUNCTION jmap_calendar_get(
  p_mailbox_id BIGINT,
  p_ids        BIGINT[] DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_result    JSONB := '[]'::JSONB;
  v_row       RECORD;
  v_state     BIGINT;
  v_found     TEXT[] := ARRAY[]::TEXT[];
BEGIN
  v_state := entity_state(p_mailbox_id, 'Calendar');

  FOR v_row IN
    SELECT c.*, (SELECT COUNT(*) FROM calendar_events WHERE calendar_id = c.id) AS event_count
    FROM calendars c
    WHERE c.mailbox_id = p_mailbox_id
      AND (p_ids IS NULL OR c.id = ANY(p_ids))
    ORDER BY c.name
  LOOP
    v_result := v_result || jsonb_build_object(
      'id', v_row.id::TEXT,
      'name', v_row.name,
      'description', v_row.description,
      'color', v_row.color,
      'timeZone', v_row.timezone,
      'isDefault', v_row.is_default,
      'isShared', v_row.is_shared,
      'myRights', jsonb_build_object(
        'mayReadItems', true,
        'mayAddItems', true,
        'mayRemoveItems', true,
        'mayUpdatePrivate', true,
        'mayRSVP', true,
        'mayDelete', NOT v_row.is_default
      )
    );
    v_found := v_found || v_row.id::TEXT;
  END LOOP;

  RETURN build_jmap_get_response(
    p_mailbox_id, v_state, v_result, v_found,
    CASE WHEN p_ids IS NOT NULL
      THEN ARRAY(SELECT x::TEXT FROM unnest(p_ids) AS x) END
  );
END;
$$ LANGUAGE plpgsql;

-- The app can read its grants, but cannot row-lock another owner's grants
-- under RLS. Resolve the whole batch first, including aliases of one owner.
-- Only identities with a sending grant can add a foreign mailbox to the set.
CREATE OR REPLACE FUNCTION public.calendar_lock_delegate_grants(
  p_mailbox_id bigint, p_actor_user_id bigint, p_organizers text[]
) RETURNS TABLE (actor_mailbox_id bigint, grant_instances uuid[])
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_owners bigint[];
  v_locked bigint[];
BEGIN
  IF p_actor_user_id IS NULL OR (NOT public.rls_caller_is_privileged() AND
     p_actor_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id',true),'')::bigint) THEN
    RAISE EXCEPTION 'Invalid calendar actor' USING ERRCODE = '42501';
  END IF;
  SELECT m.id INTO actor_mailbox_id FROM public.mailboxes m
   WHERE m.user_id = p_actor_user_id AND m.is_primary AND m.enabled;
  IF NOT public.rls_caller_is_privileged() AND p_mailbox_id IS DISTINCT FROM actor_mailbox_id
     AND public.rls_mailbox_in_scope(p_mailbox_id) IS NOT TRUE THEN
    RAISE EXCEPTION 'Invalid calendar mailbox' USING ERRCODE = '42501';
  END IF;

  v_owners := ARRAY(
    SELECT DISTINCT ri.primary_mailbox
      FROM unnest(p_organizers) AS o(email)
      CROSS JOIN LATERAL public.resolve_identity(o.email) ri
     WHERE ri.user_id <> p_actor_user_id
       AND p_mailbox_id IN (actor_mailbox_id, ri.primary_mailbox)
       AND EXISTS (SELECT 1 FROM public.mailbox_delegates d
                    WHERE d.mailbox_id = ri.primary_mailbox AND d.user_id = p_actor_user_id
                      AND d.permission IN ('send_as','send_on_behalf'))
  );

  v_locked := ARRAY(
    SELECT m.id FROM public.mailboxes m
     WHERE m.id IN (p_mailbox_id, actor_mailbox_id) OR m.id = ANY(v_owners)
     ORDER BY m.id FOR SHARE
  );
  IF (p_mailbox_id = ANY(v_locked)) IS NOT TRUE THEN
    RAISE EXCEPTION 'Calendar mailbox unavailable' USING ERRCODE = 'BZ002', HINT = '{"type":"forbidden"}';
  END IF;
  IF (actor_mailbox_id = ANY(v_locked)) IS NOT TRUE THEN
    actor_mailbox_id := NULL;
  END IF;
  grant_instances := ARRAY(
    SELECT d.grant_instance FROM public.mailbox_delegates d
     WHERE d.mailbox_id = ANY(v_owners) AND d.mailbox_id = ANY(v_locked)
       AND d.user_id = p_actor_user_id
       AND d.permission IN ('manage_calendar','full_access','send_as','send_on_behalf')
     ORDER BY d.mailbox_id, d.permission FOR SHARE
  );
  RETURN NEXT;
END;
$$;

ALTER FUNCTION public.calendar_lock_delegate_grants(bigint,bigint,text[]) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.calendar_lock_delegate_grants(bigint,bigint,text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.calendar_lock_delegate_grants(bigint,bigint,text[]) TO setjoin_app, setjoin_worker;

-- Called after locking the calendars but before locking any events. Only
-- grant instances from the earlier lock pass may authorize this invitation.
CREATE OR REPLACE FUNCTION public.calendar_delegate_invitation(
  p_mailbox_id bigint, p_calendar_id bigint, p_actor_user_id bigint,
  p_organizer text, p_mode text, p_actor_mailbox_id bigint, p_grants uuid[]
) RETURNS TABLE (organizer_name text, sent_by text, permission text, grant_instance uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_actor public.mailboxes%ROWTYPE;
  v_owner bigint;
  v_name text;
BEGIN
  IF p_actor_user_id IS NULL OR (NOT public.rls_caller_is_privileged() AND
     p_actor_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id',true),'')::bigint) THEN
    RETURN;
  END IF;
  SELECT m.* INTO v_actor FROM public.mailboxes m
   WHERE m.id = p_actor_mailbox_id AND m.user_id = p_actor_user_id AND m.is_primary AND m.enabled
     AND public.mailbox_lifecycle_access_allowed(m.id)
     AND EXISTS (SELECT 1 FROM public.resolve_identity(m.email) ri
                  WHERE ri.user_id = p_actor_user_id AND ri.primary_mailbox = m.id);
  IF NOT FOUND THEN RETURN; END IF;

  SELECT m.id, COALESCE(u.display_name, m.display_name) INTO v_owner, v_name
    FROM public.resolve_identity(p_organizer) ri
    JOIN public.mailboxes m ON m.id = ri.primary_mailbox AND m.user_id = ri.user_id
    JOIN public.users u ON u.id = ri.user_id AND u.enabled
   WHERE ri.user_id <> p_actor_user_id AND m.enabled AND m.is_primary
     AND public.mailbox_lifecycle_access_allowed(m.id)
     AND p_mailbox_id IN (m.id, v_actor.id)
     AND EXISTS (SELECT 1 FROM public.calendars c
                  WHERE c.id = p_calendar_id AND c.mailbox_id = p_mailbox_id);
  IF NOT FOUND THEN RETURN; END IF;

  -- A calendar-specific grant applies only to that organizer's calendar.
  -- A delegate keeping the event on their own calendar needs mailbox-wide
  -- calendar authority on the organizer as well as a sending grant.
  PERFORM 1 FROM public.calendar_acls a
   WHERE p_mailbox_id = v_owner AND a.calendar_id = p_calendar_id
     AND a.user_id = p_actor_user_id AND a.permission IN ('write','admin')
   FOR SHARE;
  IF NOT FOUND AND NOT EXISTS (
    SELECT 1 FROM public.mailbox_delegates d
     WHERE d.mailbox_id = v_owner AND d.user_id = p_actor_user_id
       AND d.permission IN ('manage_calendar','full_access')
       AND d.grant_instance = ANY(p_grants)
  ) THEN
    RETURN;
  END IF;

  RETURN QUERY
    SELECT v_name, CASE WHEN d.permission = 'send_on_behalf' THEN v_actor.email END,
           d.permission, d.grant_instance
      FROM public.mailbox_delegates d
     WHERE d.mailbox_id = v_owner AND d.user_id = p_actor_user_id
       AND d.permission IN ('send_as','send_on_behalf')
       AND (p_mode IS NULL OR d.permission = p_mode)
       AND d.grant_instance = ANY(p_grants)
     ORDER BY CASE d.permission WHEN 'send_as' THEN 0 ELSE 1 END
     LIMIT 1;
END;
$$;

ALTER FUNCTION public.calendar_delegate_invitation(bigint,bigint,bigint,text,text,bigint,uuid[]) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.calendar_delegate_invitation(bigint,bigint,bigint,text,text,bigint,uuid[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.calendar_delegate_invitation(bigint,bigint,bigint,text,text,bigint,uuid[]) TO setjoin_app, setjoin_worker;

-- Preserve the standalone five-argument entry point on reducer reload.
-- Batch callers already own the locks and use the overload above.
CREATE OR REPLACE FUNCTION public.calendar_delegate_invitation(
  p_mailbox_id bigint, p_calendar_id bigint, p_actor_user_id bigint,
  p_organizer text, p_mode text
) RETURNS TABLE (organizer_name text, sent_by text, permission text, grant_instance uuid)
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_actor_mbox bigint;
  v_grants uuid[];
BEGIN
  SELECT g.actor_mailbox_id, g.grant_instances INTO STRICT v_actor_mbox, v_grants
    FROM public.calendar_lock_delegate_grants(p_mailbox_id, p_actor_user_id, ARRAY[p_organizer]) g;
  PERFORM 1 FROM public.calendars c
   WHERE c.id = p_calendar_id AND c.mailbox_id = p_mailbox_id ORDER BY c.id FOR SHARE;
  IF NOT FOUND THEN RETURN; END IF;
  RETURN QUERY SELECT d.* FROM public.calendar_delegate_invitation(
    p_mailbox_id, p_calendar_id, p_actor_user_id, p_organizer, p_mode, v_actor_mbox, v_grants) d;
END;
$$;

ALTER FUNCTION public.calendar_delegate_invitation(bigint,bigint,bigint,text,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.calendar_delegate_invitation(bigint,bigint,bigint,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.calendar_delegate_invitation(bigint,bigint,bigint,text,text) TO setjoin_app, setjoin_worker;

-- jmap_calendar_event_set_create_with_replace: shared invoker core for event
-- creation with an optional server-generated replacement plan (no defaults).
-- When p_replace_map is NULL or '{}', ordinary create and worker callers retain
-- their existing behavior. When populated, actor/mailbox GUCs, personal mailbox
-- ownership, map structure, and target calendar ownership are validated before
-- entering the per-item subtransaction loop, and each matched UID group is
-- deleted inside the same item savepoint as its replacement INSERT.
CREATE OR REPLACE FUNCTION public.jmap_calendar_event_set_create_with_replace(
  p_mailbox_id  BIGINT,
  p_actor_id    BIGINT,
  p_actor_email TEXT,
  p_creates     JSONB,
  p_replace_map JSONB
) RETURNS JSONB
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
  v_key             TEXT;
  v_obj             JSONB;
  v_calendar_id     BIGINT;
  v_event_id        BIGINT;
  v_uid             TEXT;
  v_created         JSONB := '{}'::JSONB;
  v_notCreated      JSONB := '{}'::JSONB;
  v_old_state       BIGINT;
  v_new_state       BIGINT;
  v_attendee        JSONB;
  v_delegated_from  TEXT;
  v_target          public.mailboxes%ROWTYPE;
  v_invited         BOOLEAN;
  v_organizer       TEXT;
  v_organizer_name  TEXT;
  v_organizers      TEXT[];
  v_actor_mbox      BIGINT;
  v_grants          UUID[];
  v_calendar_ids    BIGINT[];
  v_default_id      BIGINT;
  v_delegates       JSONB;
  v_delegate        JSONB;
  v_rrule_err       TEXT;
  v_has_replace_map BOOLEAN := FALSE;
  v_replace_cal_id  BIGINT;
  v_replace_by_uid  JSONB := '{}'::JSONB;
  v_consumed_uids   JSONB := '{}'::JSONB;
  v_guc_actor_txt   TEXT;
  v_guc_mailbox_txt TEXT;
  v_map_uid         TEXT;
  v_map_ids         JSONB;
  v_orig_ids        BIGINT[];
  v_in_delete_phase BOOLEAN;
  v_did_replace     BOOLEAN;
BEGIN
  IF p_replace_map IS NOT NULL AND p_replace_map <> '{}'::JSONB THEN
    IF jsonb_typeof(p_replace_map) <> 'object' THEN
      RAISE EXCEPTION 'Invalid replacement plan'
        USING ERRCODE = 'BZ113', HINT = '{"type":"invalidArguments"}';
    END IF;

    v_guc_actor_txt := NULLIF(current_setting('app.current_user_id', TRUE), '');
    v_guc_mailbox_txt := NULLIF(current_setting('app.current_mailbox_id', TRUE), '');
    IF v_guc_actor_txt IS NULL
       OR v_guc_mailbox_txt IS NULL
       OR v_guc_actor_txt !~ '^[0-9]{1,18}$'
       OR v_guc_mailbox_txt !~ '^[0-9]{1,18}$'
       OR p_actor_id IS DISTINCT FROM v_guc_actor_txt::BIGINT
       OR p_mailbox_id IS DISTINCT FROM v_guc_mailbox_txt::BIGINT THEN
      RAISE EXCEPTION 'Replacement requires matching authenticated actor and mailbox scope'
        USING ERRCODE = 'BZ113', HINT = '{"type":"forbidden"}';
    END IF;

    PERFORM 1 FROM public.mailboxes
    WHERE id = p_mailbox_id
      AND user_id = p_actor_id
      AND type = 'personal';
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Replacement requires verified personal mailbox ownership'
        USING ERRCODE = 'BZ113', HINT = '{"type":"forbidden"}';
    END IF;

    IF (SELECT count(*) FROM jsonb_object_keys(p_replace_map)) <> 2
       OR NOT (p_replace_map ? 'calendarId')
       OR NOT (p_replace_map ? 'byUid')
       OR jsonb_typeof(p_replace_map->'calendarId') NOT IN ('number', 'string')
       OR (p_replace_map->>'calendarId') !~ '^[0-9]{1,18}$'
       OR (p_replace_map->>'calendarId')::BIGINT <= 0
       OR jsonb_typeof(p_replace_map->'byUid') <> 'object' THEN
      RAISE EXCEPTION 'Invalid replacement plan structure'
        USING ERRCODE = 'BZ113', HINT = '{"type":"invalidArguments"}';
    END IF;

    v_replace_cal_id := (p_replace_map->>'calendarId')::BIGINT;
    v_replace_by_uid := p_replace_map->'byUid';

    PERFORM 1 FROM public.calendars
    WHERE id = v_replace_cal_id
      AND mailbox_id = p_mailbox_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Calendar not found or not owned'
        USING ERRCODE = 'BZ113',
              HINT = jsonb_build_object('type', 'notFound', 'calendar_id', v_replace_cal_id)::TEXT;
    END IF;

    FOR v_map_uid, v_map_ids IN SELECT * FROM jsonb_each(v_replace_by_uid)
    LOOP
      IF v_map_uid = ''
         OR jsonb_typeof(v_map_ids) <> 'array'
         OR jsonb_array_length(v_map_ids) = 0
         OR EXISTS (
           SELECT 1 FROM jsonb_array_elements(v_map_ids) AS e(val)
           WHERE jsonb_typeof(e.val) NOT IN ('number', 'string')
              OR (e.val #>> '{}') !~ '^[0-9]{1,18}$'
              OR (e.val #>> '{}')::BIGINT <= 0
         ) THEN
        RAISE EXCEPTION 'Invalid replacement ID group'
          USING ERRCODE = 'BZ113', HINT = '{"type":"invalidArguments"}';
      END IF;
    END LOOP;

    v_has_replace_map := TRUE;
  END IF;

  IF NOT public.rls_caller_is_privileged() AND
     (p_actor_id IS NULL OR p_actor_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id',true),'')::bigint
      OR public.rls_mailbox_in_scope(p_mailbox_id) IS NOT TRUE) THEN
    RAISE EXCEPTION 'Invalid calendar actor' USING ERRCODE = '42501';
  END IF;
  SELECT array_agg(DISTINCT e.obj->>'delegatedFrom') INTO v_organizers
    FROM jsonb_each(p_creates) e(k, obj)
   WHERE NULLIF(e.obj->>'delegatedFrom', '') IS NOT NULL;
  IF v_organizers IS NOT NULL AND p_actor_id IS NOT NULL THEN
    SELECT g.actor_mailbox_id, g.grant_instances INTO STRICT v_actor_mbox, v_grants
      FROM public.calendar_lock_delegate_grants(p_mailbox_id, p_actor_id, v_organizers) g;
    SELECT m.* INTO v_target FROM public.mailboxes m
     WHERE m.id = p_mailbox_id AND m.enabled AND public.mailbox_lifecycle_access_allowed(m.id);
  ELSE
    SELECT m.* INTO v_target FROM public.mailboxes m
     WHERE m.id = p_mailbox_id AND m.enabled AND public.mailbox_lifecycle_access_allowed(m.id)
     FOR KEY SHARE;
  END IF;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Calendar mailbox unavailable' USING ERRCODE = 'BZ002', HINT = '{"type":"forbidden"}';
  END IF;
  -- Freeze the default and the complete set of owned calendars. A newly
  -- visible calendar must not introduce another lock inside the item loop.
  SELECT array_agg(id), min(id) FILTER (WHERE is_default)
    INTO v_calendar_ids, v_default_id
    FROM (
      SELECT c.id, c.is_default FROM public.calendars c
       WHERE c.mailbox_id = p_mailbox_id AND (
         c.id = v_replace_cal_id OR c.id IN (
           SELECT CASE WHEN (e.obj->>'calendarId') ~ '^[0-9]{1,18}$'
             THEN (e.obj->>'calendarId')::BIGINT END
           FROM jsonb_each(p_creates) e(k, obj)
         ) OR (c.is_default AND EXISTS (
           SELECT 1 FROM jsonb_each(p_creates) e(k, obj)
           WHERE NULLIF(e.obj->>'calendarId', '') IS NULL
         )))
       ORDER BY c.id FOR NO KEY UPDATE
    ) locked;

  -- Finish all ACL locks before the first replacement DELETE or event INSERT.
  IF cardinality(v_grants) > 0 THEN
    SELECT jsonb_object_agg(e.k, to_jsonb(d)) INTO v_delegates
      FROM (
        SELECT k, obj, CASE WHEN obj->>'calendarId' IS NULL THEN v_default_id
                            WHEN obj->>'calendarId' ~ '^[0-9]{1,18}$' THEN (obj->>'calendarId')::bigint
                       END AS calendar_id
          FROM jsonb_each(p_creates) items(k, obj)
         WHERE NULLIF(obj->>'delegatedFrom', '') IS NOT NULL
         ORDER BY calendar_id
      ) e
      CROSS JOIN LATERAL public.calendar_delegate_invitation(
        p_mailbox_id, e.calendar_id, p_actor_id, e.obj->>'delegatedFrom',
        e.obj->>'delegateMode', v_actor_mbox, v_grants) d
     WHERE e.calendar_id = ANY(v_calendar_ids);
  END IF;
  v_old_state := public.entity_state(p_mailbox_id, 'CalendarEvent');

  FOR v_key, v_obj IN SELECT * FROM jsonb_each(p_creates)
  LOOP
    v_in_delete_phase := FALSE;
    v_did_replace := FALSE;
    BEGIN
      v_calendar_id := COALESCE((v_obj->>'calendarId')::BIGINT, v_default_id);

      IF v_calendar_id IS NULL THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidArguments', 'description', 'No default calendar'));
        CONTINUE;
      END IF;

      IF (v_calendar_id = ANY(v_calendar_ids)) IS NOT TRUE THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidArguments', 'description', 'Calendar not found'));
        CONTINUE;
      END IF;

      -- Resolve the organizer independently for each invitation in a batch.
      v_invited := CASE WHEN jsonb_typeof(v_obj->'attendees') = 'array'
        THEN jsonb_array_length(v_obj->'attendees') > 0 ELSE false END;
      v_delegated_from := NULLIF(v_obj->>'delegatedFrom', '');
      v_organizer := NULLIF(v_obj#>>'{organizer,email}', '');
      v_organizer_name := NULLIF(v_obj#>>'{organizer,name}', '');
      IF v_delegated_from IS NOT NULL THEN
        v_delegate := v_delegates->v_key;
        IF v_delegate IS NULL OR v_obj->>'privacy' IN ('private','secret') THEN
          v_notCreated := v_notCreated || jsonb_build_object(v_key,
            jsonb_build_object('type', 'forbidden', 'description', 'Calendar delegation unavailable'));
          CONTINUE;
        END IF;
        v_organizer := v_delegated_from;
        v_organizer_name := v_delegate->>'organizer_name';
      ELSIF v_target.user_id IS DISTINCT FROM p_actor_id OR v_obj->>'delegateMode' IS NOT NULL THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key, jsonb_build_object('type','forbidden'));
        CONTINUE;
      ELSIF v_invited THEN
        SELECT m.email, COALESCE(u.display_name,m.display_name) INTO v_organizer, v_organizer_name
          FROM public.mailboxes m JOIN public.users u ON u.id = m.user_id AND u.enabled
         WHERE m.id = p_mailbox_id AND m.user_id = p_actor_id AND m.enabled
           AND EXISTS (SELECT 1 FROM public.resolve_identity(m.email) ri
                        WHERE ri.user_id = p_actor_id AND ri.primary_mailbox = m.id);
        IF NOT FOUND THEN
          v_notCreated := v_notCreated || jsonb_build_object(v_key, jsonb_build_object('type','forbidden'));
          CONTINUE;
        END IF;
      END IF;

      -- Reject unsupported RRULE frequencies / sub-day / Easter parts at create time.
      v_rrule_err := public.validate_rrule(v_obj->>'recurrenceRule');
      IF v_rrule_err IS NOT NULL THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidArguments', 'description', v_rrule_err));
        CONTINUE;
      END IF;

      IF NOT public.calendar_valid_timezone(v_obj->>'timeZone') THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidArguments', 'description', 'Invalid calendar time zone'));
        CONTINUE;
      END IF;

      v_uid := COALESCE(v_obj->>'uid', gen_random_uuid()::TEXT);

      IF v_has_replace_map
         AND v_calendar_id = v_replace_cal_id
         AND (v_replace_by_uid ? v_uid)
         AND NOT (v_consumed_uids ? v_uid) THEN
        v_orig_ids := ARRAY(
          SELECT (e.val #>> '{}')::BIGINT
          FROM jsonb_array_elements(v_replace_by_uid->v_uid) AS e(val)
        );
        v_in_delete_phase := TRUE;
        DELETE FROM public.calendar_events ce
        USING public.calendars c
        WHERE ce.calendar_id = c.id
          AND c.id = v_replace_cal_id
          AND c.mailbox_id = p_mailbox_id
          AND ce.uid = v_uid
          AND ce.id = ANY(v_orig_ids);
        v_in_delete_phase := FALSE;
        v_did_replace := TRUE;
      END IF;

      INSERT INTO public.calendar_events (
        calendar_id, uid, title, description, location, color,
        start_at, end_at, all_day, timezone, status, transp, classification,
        valarm, rrule, is_meeting, organizer_email, organizer_name, sequence, etag, jmap_state
      ) VALUES (
        v_calendar_id,
        v_uid,
        COALESCE(v_obj->>'title', 'Untitled'),
        v_obj->>'description',
        v_obj->>'location',
        v_obj->>'color',
        COALESCE((v_obj->>'start')::TIMESTAMPTZ, now()),
        COALESCE((v_obj->>'end')::TIMESTAMPTZ, now() + interval '1 hour'),
        COALESCE((v_obj->>'isAllDay')::BOOL, FALSE),
        COALESCE(NULLIF(v_obj->>'timeZone', ''), 'UTC'),
        COALESCE(v_obj->>'status', 'confirmed'),
        -- freeBusyStatus: 'free' → TRANSPARENT; anything else (incl. absent) → OPAQUE/busy.
        CASE WHEN v_obj->>'freeBusyStatus' = 'free' THEN 'TRANSPARENT' ELSE 'OPAQUE' END,
        -- privacy (RFC 8984) → iCal CLASS: private→PRIVATE, secret→CONFIDENTIAL, else PUBLIC.
        CASE v_obj->>'privacy' WHEN 'private' THEN 'PRIVATE' WHEN 'secret' THEN 'CONFIDENTIAL' ELSE 'PUBLIC' END,
        -- valarm (RFC 8984 alerts): the client sends an array of {trigger:<ISO>, action}
        -- with ABSOLUTE trigger instants; scan_due_reminders() enqueues each element whose
        -- trigger has passed. Stored verbatim as jsonb (NULL when absent).
        v_obj->'valarm',
        v_obj->>'recurrenceRule',
        v_invited, v_organizer, v_organizer_name,
        COALESCE((v_obj->>'sequence')::INT, 0),
        public.generate_etag(),
        -- Per-row jmap_state must be monotonic within the mailbox: a literal 1 does
        -- not advance MAX(calendar_events.jmap_state) once the mailbox holds events
        -- past state 1 (event_query/itip read that MAX), so a state-polling reader
        -- would miss the create. Stamp MAX+1 (mirrors the jmap_task create fix).
        (SELECT COALESCE(MAX(ce2.jmap_state), 0) + 1
           FROM public.calendar_events ce2
           JOIN public.calendars c2 ON c2.id = ce2.calendar_id
          WHERE c2.mailbox_id = p_mailbox_id)
      )
      RETURNING id INTO v_event_id;

      IF v_delegated_from IS NOT NULL THEN
        INSERT INTO public.mailbox_audit_log(mailbox_id, actor_user_id, action, details)
        VALUES (p_mailbox_id, p_actor_id, 'calendar_delegated_create', jsonb_build_object(
          'calendarId', v_calendar_id, 'eventId', v_event_id, 'organizerEmail', v_organizer,
          'mode', v_delegate->>'permission', 'grantInstance', v_delegate->>'grant_instance',
          'sentBy', v_delegate->>'sent_by'));
      END IF;

      -- Insert attendees if provided
      IF jsonb_typeof(v_obj->'attendees') = 'array' THEN
        FOR v_attendee IN SELECT * FROM jsonb_array_elements(v_obj->'attendees')
        LOOP
          INSERT INTO public.event_attendees (event_id, email, name, role, status, rsvp)
          VALUES (
            v_event_id,
            v_attendee->>'email',
            v_attendee->>'name',
            COALESCE(v_attendee->>'role', 'required'),
            COALESCE(v_attendee->>'participationStatus', 'needs-action'),
            COALESCE((v_attendee->>'expectReply')::BOOL, TRUE)
          );
        END LOOP;
      END IF;

      -- Bump calendars.jmap_state + push on 'calendar:{mailbox_id}' through the
      -- calendar seam (the JMAP path owns the calendar, so p_mailbox_id is the
      -- owner mailbox here).
      PERFORM public.notify_calendar_state(p_mailbox_id, v_event_id, v_calendar_id, 'event_created');

      IF v_did_replace THEN
        v_consumed_uids := v_consumed_uids || jsonb_build_object(v_uid, TRUE);
      END IF;

      v_created := v_created || jsonb_build_object(v_key, v_event_id::TEXT);
    EXCEPTION
      WHEN deadlock_detected OR query_canceled OR transaction_rollback THEN
        RAISE;
      WHEN OTHERS THEN
        IF v_in_delete_phase THEN
          RAISE;
        END IF;
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidArguments', 'description', 'creation failed'));
    END;
  END LOOP;

  v_new_state := public.entity_state(p_mailbox_id, 'CalendarEvent');

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', v_old_state::TEXT,
    'newState', v_new_state::TEXT,
    'created', v_created,
    'notCreated', v_notCreated
  );
END;
$$;

REVOKE ALL ON FUNCTION public.jmap_calendar_event_set_create_with_replace(bigint, bigint, text, jsonb, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jmap_calendar_event_set_create_with_replace(bigint, bigint, text, jsonb, jsonb) TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/calendar_finalize_create_invites.sql
-- V035 replacements for the JMAP invitation path. Install these together
-- with the create reducer so the queue sees the same delegation evidence.
-- Finalize each creation from its own stored organizer and delegate evidence.
-- The two organizer parameters remain for callers using the original signature.
CREATE OR REPLACE FUNCTION public.calendar_finalize_create_invites(
  p_mailbox_id bigint, p_created_event_ids bigint[],
  p_organizer_email text, p_organizer_name text DEFAULT ''
) RETURNS SETOF jsonb LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
  SELECT jsonb_build_object(
    'eventId', e.id::text, 'calendarId', c.id::text, 'uid', e.uid,
    'title', e.title, 'description', e.description, 'location', e.location,
    'start', to_char(e.start_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
    'end', to_char(e.end_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
    'allDay', e.all_day, 'timezone', e.timezone, 'status', e.status,
    'sequence', e.sequence, 'rrule', e.rrule, 'method', 'REQUEST',
    'organizerEmail', e.organizer_email, 'organizerName', COALESCE(e.organizer_name,''),
    'sentBy', delegation.details->>'sentBy', 'attendees', roster.attendees)
  FROM unnest(p_created_event_ids) WITH ORDINALITY AS created(id, ord)
  JOIN public.calendar_events e ON e.id = created.id
  JOIN public.calendars c ON c.id = e.calendar_id AND c.mailbox_id = p_mailbox_id
  JOIN public.mailboxes m ON m.id = c.mailbox_id AND m.enabled
  LEFT JOIN LATERAL (
    SELECT l.details FROM public.mailbox_audit_log l
     WHERE l.mailbox_id = p_mailbox_id AND l.occurred_at >= e.created_at
       AND l.action = 'calendar_delegated_create'
       AND (l.actor_user_id = NULLIF(current_setting('app.current_user_id',true),'')::bigint
            OR (public.rls_caller_is_privileged() AND NULLIF(current_setting('app.current_user_id',true),'') IS NULL))
       AND l.details @> jsonb_build_object('calendarId', c.id, 'eventId', e.id,
                                         'organizerEmail', e.organizer_email)
     ORDER BY l.occurred_at DESC, l.id DESC LIMIT 1
  ) delegation ON true
  CROSS JOIN LATERAL (
    SELECT jsonb_agg(jsonb_build_object(
      'email', a.email, 'name', a.name, 'role', a.role,
      'participationStatus', a.status, 'expectReply', a.rsvp
    ) ORDER BY a.id) AS attendees
    FROM public.event_attendees a WHERE a.event_id = e.id
    HAVING bool_or(lower(a.email) <> lower(e.organizer_email))
  ) roster
  WHERE e.is_meeting AND e.recurrence_override IS NULL
    AND (delegation.details IS NOT NULL OR (
      lower(e.organizer_email) = lower(m.email)
      AND (m.user_id = NULLIF(current_setting('app.current_user_id',true),'')::bigint
           OR public.rls_caller_is_privileged())))
  ORDER BY created.ord;
$$;

REVOKE ALL ON FUNCTION public.calendar_finalize_create_invites(bigint,bigint[],text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.calendar_finalize_create_invites(bigint,bigint[],text,text) TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/calendar_enqueue_imip.sql
-- JMAP only. The request actor is bound again in the detached transaction.
-- Lock the live grant until the queue insert commits. A booking page never
-- calls this function and retains its own message and queue identity.
CREATE OR REPLACE FUNCTION public.calendar_enqueue_imip(
  p_actor_user_id bigint, p_uid text, p_from text, p_recipients text[],
  p_raw_ref text, p_context jsonb
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_calendar_id bigint := (p_context->>'calendarId')::bigint;
  v_event_id bigint := (p_context->>'eventId')::bigint;
  v_method text := p_context->>'method';
  v_sequence integer := coalesce((p_context->>'sequence')::integer, 0);
  v_recurrence timestamptz := (p_context->>'recurrenceId')::timestamptz;
  v_dedup_key text;
  v_actor_mbox bigint;
  v_grants uuid[];
  v_organizer text := p_context->>'organizerEmail';
  v_organizer_mbox bigint;
  v_calendar_mbox bigint;
  v_sender bigint;
  v_mode text;
  v_delegate record;
BEGIN
  IF p_actor_user_id IS NULL OR p_actor_user_id IS DISTINCT FROM
       nullif(current_setting('app.current_user_id', true), '')::bigint
     OR v_method IS NULL OR v_method NOT IN ('REQUEST','CANCEL','COUNTER')
     OR coalesce(cardinality(p_recipients), 0) = 0
     OR p_raw_ref IS NULL OR p_raw_ref !~ '^imip/[0-9a-f]{64}[.]eml$' THEN
    RAISE EXCEPTION 'Invalid invitation scope' USING ERRCODE = '42501';
  END IF;
  SELECT ri.user_id INTO v_sender FROM public.resolve_identity(p_from) ri;
  IF v_sender IS NULL OR (v_method = 'COUNTER' AND
      (v_sender <> p_actor_user_id OR p_context->>'sentBy' IS NOT NULL)) THEN
    RAISE EXCEPTION 'Sender no longer authorized' USING ERRCODE = '42501';
  END IF;
  IF p_context->>'sentBy' IS NOT NULL THEN
    v_mode := 'send_on_behalf';
  ELSIF v_sender <> p_actor_user_id THEN
    v_mode := 'send_as';
  ELSIF v_method <> 'COUNTER' AND lower(v_organizer) <> lower(p_from) THEN
    RAISE EXCEPTION 'Organizer does not match sender' USING ERRCODE = '42501';
  END IF;

  IF v_mode IS NOT NULL THEN
    SELECT ri.primary_mailbox INTO v_organizer_mbox FROM public.resolve_identity(v_organizer) ri
     WHERE ri.user_id <> p_actor_user_id
       AND EXISTS (SELECT 1 FROM public.mailbox_delegates d
                    WHERE d.mailbox_id = ri.primary_mailbox AND d.user_id = p_actor_user_id
                      AND d.permission = v_mode);
    IF NOT FOUND OR v_calendar_id IS NULL OR v_event_id IS NULL
       OR (v_mode = 'send_as' AND lower(p_from) IS DISTINCT FROM lower(v_organizer))
       OR (v_mode = 'send_on_behalf' AND (v_sender <> p_actor_user_id
           OR lower(p_from) IS DISTINCT FROM lower(p_context->>'sentBy'))) THEN
      RAISE EXCEPTION 'Invalid delegated invitation' USING ERRCODE = '42501';
    END IF;
  END IF;

  SELECT m.id INTO v_actor_mbox FROM public.mailboxes m
   WHERE m.user_id = p_actor_user_id AND m.is_primary AND m.enabled;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Sender no longer authorized' USING ERRCODE = '42501';
  END IF;
  IF v_mode IS NOT NULL THEN
    SELECT g.grant_instances INTO v_grants
      FROM public.calendar_lock_delegate_grants(v_actor_mbox, p_actor_user_id, ARRAY[v_organizer]) g
     WHERE g.actor_mailbox_id = v_actor_mbox;
    IF NOT EXISTS (SELECT 1 FROM public.mailbox_delegates d
                    WHERE d.mailbox_id = v_organizer_mbox AND d.user_id = p_actor_user_id
                      AND d.permission = v_mode AND d.grant_instance = ANY(v_grants)) THEN
      RAISE EXCEPTION 'Calendar grant changed' USING ERRCODE = '42501';
    END IF;
  ELSE
    PERFORM 1 FROM public.mailboxes m WHERE m.id = v_actor_mbox FOR SHARE;
  END IF;
  PERFORM 1 FROM public.mailboxes m
   WHERE m.id = v_actor_mbox AND m.user_id = p_actor_user_id AND m.is_primary AND m.enabled
     AND public.mailbox_lifecycle_access_allowed(m.id);
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Sender no longer authorized' USING ERRCODE = '42501';
  END IF;

  IF v_mode IS NOT NULL THEN
    SELECT c.mailbox_id INTO v_calendar_mbox FROM public.calendars c
     WHERE c.id = v_calendar_id AND c.mailbox_id IN (v_actor_mbox, v_organizer_mbox)
     ORDER BY c.id FOR SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Calendar unavailable' USING ERRCODE = '42501';
    END IF;
    -- A shared occurrence still requires its original calendar-specific
    -- write grant even if a broader mailbox grant has since been added.
    IF v_recurrence IS NOT NULL THEN
      PERFORM 1 FROM public.calendar_acls a
       WHERE v_calendar_mbox = v_organizer_mbox AND a.calendar_id = v_calendar_id
         AND a.user_id = p_actor_user_id AND a.permission IN ('write','admin')
       FOR SHARE;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'Calendar grant changed' USING ERRCODE = '42501';
      END IF;
    END IF;
    SELECT * INTO v_delegate FROM public.calendar_delegate_invitation(
      v_calendar_mbox, v_calendar_id, p_actor_user_id, v_organizer, v_mode, v_actor_mbox, v_grants);
    IF NOT FOUND OR lower(v_delegate.sent_by) IS DISTINCT FROM lower(p_context->>'sentBy') THEN
      RAISE EXCEPTION 'Calendar delegation unavailable' USING ERRCODE = '42501';
    END IF;

    -- Recheck the exact master or detached revision and its recipients.
    -- A deleted occurrence is represented by the master's cancellation log.
    PERFORM 1 FROM public.calendar_events e
      JOIN public.calendars c ON c.id = e.calendar_id AND c.mailbox_id = v_calendar_mbox
      JOIN public.mailboxes m ON m.id = c.mailbox_id
     WHERE c.id = v_calendar_id AND e.id = v_event_id AND e.uid = p_uid
       AND e.classification = 'PUBLIC'
       AND lower(coalesce(e.organizer_email, m.email)) = lower(v_organizer)
       AND ((v_method = 'REQUEST' AND e.sequence = v_sequence
             AND e.recurrence_override IS NOT DISTINCT FROM v_recurrence
             AND (v_recurrence IS NOT NULL OR (e.is_meeting AND EXISTS (
               SELECT 1 FROM public.mailbox_audit_log l
                WHERE l.mailbox_id = v_calendar_mbox AND l.actor_user_id = p_actor_user_id
                  AND l.occurred_at >= e.created_at AND l.action = 'calendar_delegated_create'
                  AND l.details @> jsonb_build_object('calendarId', c.id, 'eventId', e.id,
                    'organizerEmail', e.organizer_email, 'mode', v_mode,
                    'grantInstance', v_delegate.grant_instance)))))
         OR (v_method = 'CANCEL' AND e.recurrence_override IS NULL
             AND v_sequence = (
               SELECT max((log.details->>'sequence')::integer) FROM public.mailbox_audit_log log
                WHERE log.mailbox_id = m.id AND log.action = 'calendar_occurrence_cancelled'
                  AND log.details @> jsonb_build_object('calendarId', c.id, 'masterId', e.id,
                                                        'originalEpoch', extract(epoch FROM v_recurrence)))
             AND v_recurrence = ANY(e.exdate) AND NOT EXISTS (
               SELECT 1 FROM public.calendar_events o WHERE o.calendar_id = c.id
                 AND o.uid = e.uid AND o.recurrence_override = v_recurrence)))
       AND NOT EXISTS (
         SELECT 1 FROM unnest(p_recipients) r(email) WHERE NOT EXISTS (
           SELECT 1 FROM public.event_attendees ea WHERE ea.event_id = e.id
             AND lower(ea.email) = lower(r.email) AND (v_recurrence IS NULL OR ea.role <> 'resource')))
     FOR SHARE OF e;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Calendar grant or occurrence changed' USING ERRCODE = '42501';
    END IF;
  END IF;

  -- One revision per event, method and original instant. COUNTER proposals
  -- may change times without advancing the organizer's sequence.
  v_dedup_key := 'imip:' || encode(sha256(convert_to(jsonb_build_array(
    lower(p_from), p_uid, v_calendar_id, v_event_id, v_method, v_sequence,
    extract(epoch FROM v_recurrence), p_context->'proposal'
  )::text, 'UTF8')), 'hex');
  -- Bound the unindexed dedup_key probe by outbound_queue_mailbox_idx.
  -- Queue attribution comes from the authenticated actor, including SENT-BY.
  PERFORM pg_advisory_xact_lock(hashtextextended(v_dedup_key, 0));
  IF NOT EXISTS (SELECT 1 FROM public.outbound_queue
                  WHERE mailbox_id = v_actor_mbox AND dedup_key = v_dedup_key) THEN
    INSERT INTO public.outbound_queue(mailbox_id, message_id, from_addr, rcpt_addrs, raw_ref, status, dedup_key)
    VALUES (v_actor_mbox, p_uid, p_from, p_recipients, p_raw_ref, 'pending', v_dedup_key);
    RETURN true;
  END IF;
  RETURN false;
END;
$$;

ALTER FUNCTION public.calendar_enqueue_imip(bigint,text,text,text[],text,jsonb) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.calendar_enqueue_imip(bigint,text,text,text[],text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.calendar_enqueue_imip(bigint,text,text,text[],text,jsonb) TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/jmap_calendar.sql
-- jmap_calendar_event_set_create: insert new events (thin wrapper with no replacement plan).
CREATE OR REPLACE FUNCTION public.jmap_calendar_event_set_create(
  p_mailbox_id  BIGINT,
  p_actor_id    BIGINT,
  p_actor_email TEXT,
  p_creates     JSONB
) RETURNS JSONB
LANGUAGE sql
SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
  SELECT public.jmap_calendar_event_set_create_with_replace(
    p_mailbox_id, p_actor_id, p_actor_email, p_creates, '{}'::JSONB
  );
$$;


-- jmap_calendar_event_set_destroy: delete events.
CREATE OR REPLACE FUNCTION jmap_calendar_event_set_destroy(
  p_mailbox_id BIGINT,
  p_ids        BIGINT[]
) RETURNS JSONB AS $$
DECLARE
  v_id          BIGINT;
  v_destroyed    JSONB := '[]'::JSONB;
  v_notDestroyed JSONB := '{}'::JSONB;
  v_old_state    BIGINT;
  v_new_state    BIGINT;
  v_cal_id       BIGINT;
BEGIN
  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;
  PERFORM 1 FROM calendars
  WHERE mailbox_id = p_mailbox_id
    AND id IN (
      SELECT DISTINCT ce.calendar_id
      FROM calendar_events ce
      WHERE ce.id = ANY(COALESCE(p_ids, ARRAY[]::BIGINT[]))
    )
  ORDER BY id FOR NO KEY UPDATE;
  v_old_state := entity_state(p_mailbox_id, 'CalendarEvent');

  FOREACH v_id IN ARRAY p_ids
  LOOP
    BEGIN
      SELECT ce.calendar_id INTO v_cal_id
      FROM calendar_events ce
      JOIN calendars c ON c.id = ce.calendar_id
      WHERE ce.id = v_id AND c.mailbox_id = p_mailbox_id;

      IF v_cal_id IS NULL THEN
        v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'notFound'));
        CONTINUE;
      END IF;

      PERFORM 1 FROM calendars WHERE id = v_cal_id AND mailbox_id = p_mailbox_id FOR NO KEY UPDATE;
      IF NOT FOUND THEN
        v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'notFound'));
        CONTINUE;
      END IF;

      PERFORM 1 FROM calendar_events
      WHERE calendar_id = v_cal_id
        AND (id = v_id OR uid = (SELECT uid FROM calendar_events WHERE id = v_id AND calendar_id = v_cal_id))
      ORDER BY id FOR UPDATE;

      IF NOT EXISTS (SELECT 1 FROM calendar_events WHERE id = v_id AND calendar_id = v_cal_id) THEN
        v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'notFound'));
        CONTINUE;
      END IF;

      -- Ownership was already enforced when v_cal_id was resolved above
      -- (c.mailbox_id = p_mailbox_id); scope the delete to that validated calendar.
      -- The previous `mailboxes.user_id = p_mailbox_id` subquery was a type-confusion
      -- bug: p_mailbox_id is a mailbox id, so it matched zero rows and the row persisted
      -- while the client was told it was destroyed.
      --
      -- A recurring master owns its detached occurrences (override rows sharing its
      -- uid); destroying the master without them left orphans that could never be
      -- reached again (no master to enumerate them from). Delete siblings first,
      -- scoped to v_cal_id (already ownership-proven) — only when v_id IS a master
      -- (rrule set, recurrence_override NULL); an override row or non-recurring
      -- event has no siblings to clean up.
      DELETE FROM calendar_events ce
      USING calendar_events master
      WHERE master.id = v_id AND master.calendar_id = v_cal_id
        AND master.rrule IS NOT NULL AND master.recurrence_override IS NULL
        AND ce.calendar_id = v_cal_id AND ce.uid = master.uid
        AND ce.recurrence_override IS NOT NULL;

      DELETE FROM calendar_events WHERE id = v_id AND calendar_id = v_cal_id;

      -- Bump calendars.jmap_state + push on 'calendar:{mailbox_id}' through the
      -- calendar seam (p_mailbox_id owns v_cal_id — verified above).
      PERFORM notify_calendar_state(p_mailbox_id, v_id, v_cal_id, 'event_destroyed');

      v_destroyed := v_destroyed || to_jsonb(v_id);
    EXCEPTION WHEN OTHERS THEN
      v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
        jsonb_build_object('type', 'invalidArguments', 'description', 'destroy failed'));
    END;
  END LOOP;

  v_new_state := entity_state(p_mailbox_id, 'CalendarEvent');

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', v_old_state::TEXT,
    'newState', v_new_state::TEXT,
    'destroyed', v_destroyed,
    'notDestroyed', v_notDestroyed
  );
END;
$$ LANGUAGE plpgsql;

-- jmap_calendar_changes: real Calendar/changes deltas (A4). trg_journal_calendar
-- (V097) records created/updated/destroyed into jmap_changes_journal at each bump
-- of the 'Calendar' entity_state counter; this delegates to the shared reader.
CREATE OR REPLACE FUNCTION jmap_calendar_changes(
  p_mailbox_id   BIGINT,
  p_since_state  TEXT
) RETURNS JSONB AS $$
  SELECT jmap_entity_changes(p_mailbox_id, 'Calendar', p_since_state, NULL);
$$ LANGUAGE sql;

-- caldav_create_calendar: create a calendar owned by p_mailbox_id atomically
-- with state bump + push (MKCALENDAR, #302).
CREATE OR REPLACE FUNCTION caldav_create_calendar(
  p_mailbox_id  BIGINT,
  p_name        TEXT,
  p_color       TEXT DEFAULT '#3b82f6',
  p_description TEXT DEFAULT NULL,
  p_timezone    TEXT DEFAULT 'UTC'
) RETURNS BIGINT AS $$
DECLARE
  v_id BIGINT;
BEGIN
  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Mailbox % not found', p_mailbox_id
      USING ERRCODE = 'BZ001';
  END IF;

  INSERT INTO calendars (mailbox_id, name, color, description, timezone)
  VALUES (
    p_mailbox_id,
    COALESCE(NULLIF(TRIM(p_name), ''), 'New Calendar'),
    COALESCE(NULLIF(TRIM(p_color), ''), '#3b82f6'),
    NULLIF(p_description, ''),
    COALESCE(NULLIF(TRIM(p_timezone), ''), 'UTC')
  )
  RETURNING id INTO v_id;

  PERFORM notify_calendar_state(p_mailbox_id, NULL, v_id, 'calendar_created');

  RETURN v_id;
END;
$$ LANGUAGE plpgsql;

-- jmap_calendar_set_update: update calendar properties.
CREATE OR REPLACE FUNCTION jmap_calendar_set_update(
  p_mailbox_id BIGINT,
  p_updates    JSONB
) RETURNS JSONB AS $$
DECLARE
  v_id          BIGINT;
  v_patch       JSONB;
  v_updated     JSONB := '[]'::JSONB;
  v_notUpdated  JSONB := '{}'::JSONB;
  v_new_state   BIGINT;
BEGIN
  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;

  FOR v_id, v_patch IN SELECT k::BIGINT, v FROM jsonb_each(p_updates) AS t(k, v) ORDER BY k::BIGINT
  LOOP
    BEGIN
      UPDATE calendars SET
        name = COALESCE(v_patch->>'name', name),
        description = COALESCE(v_patch->>'description', description),
        color = COALESCE(v_patch->>'color', color),
        timezone = COALESCE(v_patch->>'timeZone', timezone),
        updated_at = now()
      WHERE id = v_id AND mailbox_id = p_mailbox_id;

      IF FOUND THEN
        -- Route the calendar-object bump+push through the calendar seam (no event):
        -- bumps calendars.jmap_state for v_id (scoped to the owner mailbox) and
        -- pushes {event:'calendar_updated', calendar_id} on calendar:{mailbox_id}.
        PERFORM notify_calendar_state(p_mailbox_id, NULL, v_id, 'calendar_updated');
      END IF;

      v_updated := v_updated || to_jsonb(v_id);
    EXCEPTION WHEN OTHERS THEN
      v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
        jsonb_build_object('type', 'invalidArguments', 'description', 'update failed'));
    END;
  END LOOP;

  v_new_state := entity_state(p_mailbox_id, 'Calendar');

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', (v_new_state - 1)::TEXT,
    'newState', v_new_state::TEXT,
    'updated', v_updated,
    'notUpdated', v_notUpdated
  );
END;
$$ LANGUAGE plpgsql;

-- jmap_calendar_event_get: return CalendarEvent objects.
CREATE OR REPLACE FUNCTION jmap_calendar_event_get(
  p_mailbox_id BIGINT,
  p_ids        BIGINT[]
) RETURNS JSONB AS $$
DECLARE
  v_result    JSONB := '[]'::JSONB;
  v_row       RECORD;
  v_attendees JSONB;
  v_state     BIGINT;
  v_found     TEXT[] := ARRAY[]::TEXT[];
BEGIN
  v_state := entity_state(p_mailbox_id, 'CalendarEvent');

  FOR v_row IN
    SELECT ce.*, c.mailbox_id
    FROM calendar_events ce
    JOIN calendars c ON c.id = ce.calendar_id
    WHERE c.mailbox_id = p_mailbox_id
      AND ce.id = ANY(p_ids)
    ORDER BY ce.start_at
  LOOP
    SELECT jsonb_agg(jsonb_build_object(
      'name', ea.name,
      'email', ea.email,
      'role', ea.role,
      'participationStatus', ea.status,
      'expectReply', ea.rsvp
    )) INTO v_attendees
    FROM event_attendees ea
    WHERE ea.event_id = v_row.id;

    v_result := v_result || jsonb_build_object(
      'id', v_row.id::TEXT,
      'calendarId', v_row.calendar_id::TEXT,
      'uid', v_row.uid,
      'title', v_row.title,
      'description', v_row.description,
      'location', v_row.location,
      'color', v_row.color,
      'start', v_row.start_at,
      'end', v_row.end_at,
      'isAllDay', v_row.all_day,
      'timeZone', v_row.timezone,
      'status', v_row.status,
      -- freeBusyStatus (RFC 8984): free ↔ TRANSPARENT, busy ↔ OPAQUE. A
      -- tentative-status event reports 'tentative' regardless of transp
      -- (mirrors calendar_freebusy's status→tentative mapping).
      'freeBusyStatus', CASE
        WHEN v_row.status = 'tentative' THEN 'tentative'
        WHEN v_row.transp = 'TRANSPARENT' THEN 'free'
        ELSE 'busy'
      END,
      -- privacy (RFC 8984 JSCalendar) ← iCal CLASS: PRIVATE→private, CONFIDENTIAL→secret, else public.
      'privacy', CASE v_row.classification
        WHEN 'PRIVATE' THEN 'private' WHEN 'CONFIDENTIAL' THEN 'secret' ELSE 'public' END,
      'recurrenceRule', v_row.rrule,
      -- valarm (alerts): the stored absolute-trigger reminder array; the client reads it
      -- back to prefill the "Remind me" control when editing.
      'valarm', v_row.valarm,
      -- recurrenceId (RFC 8984): this row IS a detached occurrence of another series —
      -- carried on the OVERRIDE row, not the master.
      'recurrenceId', CASE WHEN v_row.recurrence_override IS NOT NULL
        THEN to_char(v_row.recurrence_override AT TIME ZONE COALESCE(v_row.timezone, 'UTC'),
                     'YYYY-MM-DD"T"HH24:MI:SS') END,
      -- recurrenceOverrides (RFC 8984): carried on the MASTER only — one entry per
      -- detached occurrence (the override row's patch vs. the master, keyed by the
      -- occurrence's LocalDateTime) plus one {"excluded":true} entry per pure EXDATE
      -- that has no backing override row (deleted, not edited).
      'recurrenceOverrides', CASE
        WHEN v_row.rrule IS NOT NULL AND v_row.recurrence_override IS NULL THEN
          COALESCE((
            SELECT jsonb_object_agg(
              to_char(o.recurrence_override AT TIME ZONE COALESCE(v_row.timezone, 'UTC'),
                      'YYYY-MM-DD"T"HH24:MI:SS'),
              jsonb_strip_nulls(jsonb_build_object(
                'title',       NULLIF(o.title, v_row.title),
                'start',       o.start_at,
                'end',         o.end_at,
                'location',    NULLIF(o.location, v_row.location),
                'description', NULLIF(o.description, v_row.description),
                'status',      NULLIF(o.status, v_row.status))))
            FROM calendar_events o
            WHERE o.calendar_id = v_row.calendar_id AND o.uid = v_row.uid   -- R1: same owner-scoped calendar
              AND o.recurrence_override IS NOT NULL
          ), '{}'::jsonb)
          ||
          COALESCE((
            SELECT jsonb_object_agg(
              to_char(x AT TIME ZONE COALESCE(v_row.timezone, 'UTC'), 'YYYY-MM-DD"T"HH24:MI:SS'),
              '{"excluded": true}'::jsonb)
            FROM unnest(v_row.exdate) x
            WHERE NOT EXISTS (SELECT 1 FROM calendar_events o2
              WHERE o2.calendar_id = v_row.calendar_id AND o2.uid = v_row.uid
                AND o2.recurrence_override = x)   -- exdate backing an override != excluded
          ), '{}'::jsonb)
        END,
      'attendees', COALESCE(v_attendees, '[]'::JSONB),
      'organizer', CASE WHEN v_row.organizer_email IS NOT NULL
        THEN jsonb_build_object('name', v_row.organizer_name, 'email', v_row.organizer_email) END,
      -- Meet B1 Task 16 calendar hook (spec §3.2): meeting_create.sql
      -- stamps both columns on the event's row when a setjoin Meet is
      -- attached; jmap_calendar_event_set_update's isMeeting:false patch
      -- (below) is the only client-reachable way to clear them (no delete
      -- route on the meeting itself — the meeting row survives).
      'isMeeting', v_row.is_meeting,
      'meetingUrl', v_row.meeting_url
    );
    v_found := v_found || v_row.id::TEXT;
  END LOOP;

  RETURN build_jmap_get_response(
    p_mailbox_id, v_state, v_result, v_found,
    CASE WHEN p_ids IS NOT NULL
      THEN ARRAY(SELECT x::TEXT FROM unnest(p_ids) AS x) END
  );
END;
$$ LANGUAGE plpgsql;

-- jmap_calendar_event_query: search events by time range and calendar.
CREATE OR REPLACE FUNCTION public.jmap_calendar_event_query(
  p_mailbox_id  BIGINT,
  p_filter      JSONB DEFAULT NULL,
  p_sort        JSONB DEFAULT NULL,
  p_position    INT   DEFAULT 0,
  p_limit       INT   DEFAULT 50
) RETURNS JSONB SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_state       BIGINT;
  v_ids         TEXT[];  -- JMAP Id[] is strings; numeric ids 400 in CalendarEvent/get ([]string)
  v_total       INT;
  v_where       TEXT := 'c.mailbox_id = $1';
  v_order       TEXT := 'ce.start_at DESC';
BEGIN
  v_state := public.entity_state(p_mailbox_id, 'CalendarEvent');

  -- Parse sort (simplified: only property + isAscending)
  IF p_sort IS NOT NULL AND jsonb_array_length(p_sort) > 0 THEN
    v_order := CASE p_sort->0->>'property'
      WHEN 'startAt'  THEN 'ce.start_at ' || CASE WHEN COALESCE((p_sort->0->>'isAscending')::BOOL, true) THEN 'ASC' ELSE 'DESC' END
      WHEN 'endAt'    THEN 'ce.end_at '   || CASE WHEN COALESCE((p_sort->0->>'isAscending')::BOOL, true) THEN 'ASC' ELSE 'DESC' END
      WHEN 'title'    THEN 'ce.title '    || CASE WHEN COALESCE((p_sort->0->>'isAscending')::BOOL, true) THEN 'ASC' ELSE 'DESC' END
      WHEN 'created'  THEN 'ce.created_at ' || CASE WHEN COALESCE((p_sort->0->>'isAscending')::BOOL, true) THEN 'ASC' ELSE 'DESC' END
      ELSE 'ce.start_at DESC'
    END;
  END IF;

  IF p_filter IS NOT NULL THEN
    IF p_filter ? 'inCalendar' THEN
      v_where := v_where || format(' AND ce.calendar_id = %s', (p_filter->>'inCalendar')::BIGINT);
    END IF;
    IF p_filter ? 'before' THEN
      v_where := v_where || format(' AND ce.start_at < %L', p_filter->>'before');
    END IF;
    IF p_filter ? 'after' THEN
      v_where := v_where || format(' AND ce.end_at > %L', p_filter->>'after');
    END IF;
    IF p_filter ? 'text' THEN
      v_where := v_where || format(' AND (ce.title ILIKE %L OR ce.description ILIKE %L)',
        '%' || p_filter->>'text' || '%', '%' || p_filter->>'text' || '%');
    END IF;
  END IF;

  EXECUTE format('SELECT COUNT(*) FROM public.calendar_events ce JOIN public.calendars c ON c.id = ce.calendar_id WHERE %s', v_where)
    INTO v_total USING p_mailbox_id;

  EXECUTE format(
    'SELECT array_agg(id::TEXT) FROM (
      SELECT ce.id FROM public.calendar_events ce JOIN public.calendars c ON c.id = ce.calendar_id WHERE %s ORDER BY %s LIMIT %s OFFSET %s
    ) sub',
    v_where, v_order, p_limit, p_position
  ) INTO v_ids USING p_mailbox_id;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'state', v_state::TEXT,
    'canCalculateChanges', false,
    'position', p_position,
    'total', v_total,
    'ids', COALESCE(to_jsonb(v_ids), '[]'::JSONB)
  );
END;
$$ LANGUAGE plpgsql;

-- jmap_calendar_event_changes: real CalendarEvent/changes deltas (A4).
-- trg_journal_calendar_event (V097) records created/updated/destroyed at each bump
-- of the 'CalendarEvent' entity_state counter (incl. RSVP/iTIP-cancel UPDATEs and
-- resource bookings, attributed to the event's OWNER mailbox); this delegates to
-- the shared reader. Coarse bulk paths (ICS import, subscription refresh, calendar
-- delete) emit a resync sentinel → BZ011 for a client spanning them.
CREATE OR REPLACE FUNCTION jmap_calendar_event_changes(
  p_mailbox_id   BIGINT,
  p_since_state  TEXT
) RETURNS JSONB AS $$
  SELECT jmap_entity_changes(p_mailbox_id, 'CalendarEvent', p_since_state, NULL);
$$ LANGUAGE sql;

-- jmap_calendar_event_set_update: update events.
CREATE OR REPLACE FUNCTION public.jmap_calendar_event_set_update(
  p_mailbox_id BIGINT,
  p_updates    JSONB
) RETURNS JSONB
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  v_id          BIGINT;
  v_patch       JSONB;
  v_updated     JSONB := '[]'::JSONB;
  v_notUpdated  JSONB := '{}'::JSONB;
  v_old_state   BIGINT;
  v_new_state   BIGINT;
  v_event_cal_id BIGINT;
  v_calendar_ids BIGINT[];
  v_recurrence_override TIMESTAMPTZ;
  v_rrule       TEXT;
  v_rrule_err   TEXT;
BEGIN
  PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;
  v_calendar_ids := ARRAY(
    SELECT c.id FROM public.calendars c
     WHERE c.mailbox_id = p_mailbox_id AND EXISTS (
       SELECT 1 FROM public.calendar_events ce
        WHERE ce.calendar_id = c.id AND ce.id IN (
          SELECT k::BIGINT FROM jsonb_object_keys(p_updates) AS k
        )
     )
     ORDER BY c.id FOR NO KEY UPDATE
  );
  v_old_state := public.entity_state(p_mailbox_id, 'CalendarEvent');

  FOR v_id, v_patch IN SELECT k::BIGINT, v FROM jsonb_each(p_updates) AS t(k, v) ORDER BY k::BIGINT
  LOOP
    BEGIN
      v_rrule := NULLIF(btrim(v_patch->>'recurrenceRule', E' \t\r\n'), '');
      IF v_patch ? 'recurrenceRule' THEN
        v_rrule_err := public.validate_rrule(v_rrule);
        IF v_rrule_err IS NOT NULL THEN
          v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
            jsonb_build_object('type', 'invalidArguments', 'description', v_rrule_err));
          CONTINUE;
        END IF;
      END IF;

      IF v_patch ? 'timeZone' AND NOT public.calendar_valid_timezone(v_patch->>'timeZone') THEN
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'invalidArguments', 'description', 'Invalid calendar time zone'));
        CONTINUE;
      END IF;

      SELECT ce.calendar_id, ce.recurrence_override INTO v_event_cal_id, v_recurrence_override
      FROM public.calendar_events ce
      JOIN public.calendars c ON c.id = ce.calendar_id
      WHERE ce.id = v_id AND c.mailbox_id = p_mailbox_id AND c.id = ANY(v_calendar_ids)
      FOR NO KEY UPDATE OF ce;

      IF NOT FOUND THEN
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'notFound'));
        CONTINUE;
      END IF;

      IF v_recurrence_override IS NOT NULL AND v_rrule IS NOT NULL THEN
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'invalidArguments', 'description', 'Detached occurrences cannot have a recurrence rule'));
        CONTINUE;
      END IF;

      UPDATE public.calendar_events ce SET
        title = COALESCE(v_patch->>'title', ce.title),
        description = COALESCE(v_patch->>'description', ce.description),
        location = COALESCE(v_patch->>'location', ce.location),
        color = COALESCE(v_patch->>'color', ce.color),
        start_at = COALESCE((v_patch->>'start')::TIMESTAMPTZ, ce.start_at),
        end_at = COALESCE((v_patch->>'end')::TIMESTAMPTZ, ce.end_at),
        all_day = COALESCE((v_patch->>'isAllDay')::BOOL, ce.all_day),
        timezone = CASE WHEN v_patch->>'timeZone' = '' THEN 'UTC'
                        ELSE COALESCE(v_patch->>'timeZone', ce.timezone) END,
        status = COALESCE(v_patch->>'status', ce.status),
        -- Omission keeps the rule. Null and blank strings clear it.
        rrule = CASE WHEN v_patch ? 'recurrenceRule' THEN v_rrule ELSE ce.rrule END,
        -- freeBusyStatus patch-present guard: only touch transp when the key is
        -- present (an unrelated update keeps the existing value). 'tentative' is
        -- driven by status, not transp, so it maps to OPAQUE here.
        transp = CASE WHEN v_patch ? 'freeBusyStatus'
          THEN (CASE WHEN v_patch->>'freeBusyStatus' = 'free' THEN 'TRANSPARENT' ELSE 'OPAQUE' END)
          ELSE ce.transp END,
        -- privacy patch-present guard: only touch classification when the key is present.
        classification = CASE WHEN v_patch ? 'privacy'
          THEN (CASE v_patch->>'privacy' WHEN 'private' THEN 'PRIVATE' WHEN 'secret' THEN 'CONFIDENTIAL' ELSE 'PUBLIC' END)
          ELSE ce.classification END,
        -- valarm patch-present guard: the client recomputes the absolute trigger on every
        -- edit (a start-time change must move the reminder), so an event edit always resends
        -- valarm; an unrelated patch (no 'valarm' key) keeps the existing reminder.
        valarm = CASE WHEN v_patch ? 'valarm' THEN v_patch->'valarm' ELSE ce.valarm END,
        -- Invitations and meeting_create can set the meeting flag.
        -- A generic patch can only clear it and the associated URL.
        is_meeting = CASE WHEN v_patch ? 'isMeeting' AND NOT (v_patch->>'isMeeting')::bool
          THEN false ELSE ce.is_meeting END,
        meeting_url = CASE WHEN v_patch ? 'isMeeting' AND NOT (v_patch->>'isMeeting')::bool
          THEN NULL ELSE ce.meeting_url END,
        organizer_email = CASE WHEN v_patch ? 'organizer'
          THEN NULLIF(v_patch->'organizer'->>'email', '') ELSE ce.organizer_email END,
        organizer_name = CASE WHEN v_patch ? 'organizer'
          THEN NULLIF(v_patch->'organizer'->>'name', '') ELSE ce.organizer_name END,
        sequence = COALESCE((v_patch->>'sequence')::INT, ce.sequence),
        updated_at = now(),
        jmap_state = ce.jmap_state + 1,
        etag = public.generate_etag()
      FROM public.calendars c
      WHERE ce.id = v_id AND ce.calendar_id = v_event_cal_id
        AND c.id = ce.calendar_id AND c.mailbox_id = p_mailbox_id;

      IF FOUND THEN
        PERFORM public.notify_calendar_state(p_mailbox_id, v_id, v_event_cal_id, 'event_updated');
      END IF;

      v_updated := v_updated || to_jsonb(v_id);
    EXCEPTION WHEN OTHERS THEN
      v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
        jsonb_build_object('type', 'invalidArguments', 'description', 'update failed'));
    END;
  END LOOP;

  v_new_state := public.entity_state(p_mailbox_id, 'CalendarEvent');

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', (v_new_state - 1)::TEXT,
    'newState', v_new_state::TEXT,
    'updated', v_updated,
    'notUpdated', v_notUpdated
  );
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION public.jmap_calendar_event_set_update(bigint,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jmap_calendar_event_set_update(bigint,jsonb) TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/calendar_recurrence.sql
-- calendar_recurrence.sql — occurrence/following/series edit of a recurring event.

-- jmap_calendar_event_set_occurrence: edit OR delete one occurrence, this-and-following,
-- or the whole series of a recurring (master) event, using the existing exception model
-- (recurrence_override + exdate on the master). Atomic; bumps the calendar jmap_state
-- and pushes on calendar:{mailbox_id}.
--
--   p_scope = 'this'      → upsert (ON CONFLICT against the pre-existing
--                           calendar_events_calendar_id_uid_recurrence_key unique
--                           constraint) an override event for p_recurrence_id, append
--                           the occurrence to the master exdate. Master unchanged
--                           otherwise. p_patch = {"excluded":true} deletes the
--                           occurrence instead: exdate still gains the slot, but no
--                           override row is created/kept.
--   p_scope = 'following' → UNTIL-split the master at (p_recurrence_id - 1s) and create a
--                           new master carrying the patch and the original UNTIL
--                           or remaining COUNT, including the split occurrence.
--                           {"excluded":true} truncates the master's rrule the same way
--                           but creates no tail master, and drops any detached
--                           occurrences/exdates at or after the cut (they no longer
--                           belong to any recurrence).
--   p_scope = 'series'    → revise the master in place and return one REQUEST
--                           with its RRULE for invitees. {"excluded":true} destroys
--                           the whole series (master + all override siblings) and
--                           returns an organizer CANCEL without RECURRENCE-ID
--                           when there are attendees to notify.
--
-- Shared edits require a live explicit grant on this calendar and a verified
-- primary actor. Only inbound workers can supply organizer sequence numbers.
DROP FUNCTION IF EXISTS public.jmap_calendar_event_set_occurrence(bigint,bigint,timestamptz,text,jsonb);
CREATE OR REPLACE FUNCTION public.jmap_calendar_event_set_occurrence(
  p_mailbox_id     BIGINT,
  p_master_id      BIGINT,
  p_recurrence_id  TIMESTAMPTZ,
  p_scope          TEXT,
  p_patch          JSONB DEFAULT '{}'::JSONB,
  p_actor_user_id  BIGINT DEFAULT NULL,
  p_explicit_sequence INT DEFAULT NULL,
  p_suppress_invite BOOLEAN DEFAULT FALSE
) RETURNS JSONB SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_master      public.calendar_events%ROWTYPE;
  v_override    public.calendar_events%ROWTYPE;
  v_before      public.calendar_events%ROWTYPE;
  v_next        public.calendar_events%ROWTYPE;
  v_owner_mbox  bigint;
  v_actor       bigint := nullif(current_setting('app.current_user_id', true), '')::bigint;
  v_sent_by     text;
  v_delegation  jsonb;
  v_organizer   text;
  v_created_at  timestamptz;
  v_meeting     boolean;
  v_actor_mbox  bigint;
  v_grants      uuid[];
  v_grant       uuid;
  v_next_seq    integer;
  v_cancelled   boolean;
  v_cancel_seq  integer;
  v_calendar_id BIGINT;
  v_new_id      BIGINT;
  v_new_rrule   TEXT;
  v_tail_rrule  TEXT;
  v_remaining   INTEGER;
  v_new_state   BIGINT;
  v_excluded    BOOLEAN;
  v_event_name  TEXT := 'event_updated';
  v_new_uid     TEXT;
  v_attendees   JSONB;
  v_invite_payload JSONB;
  v_rrule_err   TEXT;
BEGIN
  IF p_mailbox_id IS NULL OR p_scope IS NULL OR p_recurrence_id IS NULL OR p_scope NOT IN ('this', 'following', 'series') THEN
    RETURN jsonb_build_object('type', 'invalidArguments',
      'description', 'scope must be this, following, or series');
  END IF;

  IF NOT public.rls_caller_is_privileged() AND
     (public.rls_mailbox_in_scope(p_mailbox_id) IS NOT TRUE
      OR p_explicit_sequence IS NOT NULL OR p_suppress_invite IS DISTINCT FROM false
      OR (p_actor_user_id IS NOT NULL AND p_actor_user_id IS DISTINCT FROM v_actor)) THEN
    RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
  END IF;
  IF p_explicit_sequence IS NOT NULL AND
     (p_explicit_sequence NOT BETWEEN 0 AND 2147483646 OR p_suppress_invite IS NOT TRUE
      OR p_scope <> 'this') THEN
    RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'Invalid occurrence sequence');
  END IF;
  v_actor := coalesce(p_actor_user_id, v_actor);
  SELECT c.id, c.mailbox_id, ce.organizer_email, ce.created_at, ce.is_meeting
    INTO v_calendar_id, v_owner_mbox, v_organizer, v_created_at, v_meeting
    FROM public.calendar_events ce JOIN public.calendars c ON c.id = ce.calendar_id
   WHERE ce.id = p_master_id AND ce.recurrence_override IS NULL
     AND (c.mailbox_id = p_mailbox_id OR (p_scope = 'this' AND ce.classification = 'PUBLIC'
       AND EXISTS (SELECT 1 FROM public.calendar_acls a WHERE a.calendar_id = c.id
                    AND a.user_id = v_actor AND a.permission IN ('write','admin'))));

  -- A delegated series can live on the actor's calendar. Include its
  -- organizer in the mailbox and grant lock pass before touching the series.
  IF p_scope = 'series' AND v_actor IS NOT NULL AND NOT p_suppress_invite AND v_meeting
     AND v_organizer IS NOT NULL THEN
    SELECT g.actor_mailbox_id, g.grant_instances INTO STRICT v_actor_mbox, v_grants
      FROM public.calendar_lock_delegate_grants(p_mailbox_id, v_actor, ARRAY[v_organizer]) g;
  ELSE
    PERFORM 1 FROM public.mailboxes WHERE id IN (p_mailbox_id, v_owner_mbox) ORDER BY id FOR KEY SHARE;
  END IF;
  PERFORM 1 FROM public.calendars WHERE id = v_calendar_id AND mailbox_id = v_owner_mbox
   ORDER BY id FOR NO KEY UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Recurring master event not found in this account'
      USING ERRCODE = 'BZ001', HINT = '{"type":"forbidden"}';
  END IF;
  v_excluded := COALESCE((p_patch->>'excluded')::BOOLEAN, FALSE);
  IF v_owner_mbox <> p_mailbox_id THEN
    SELECT m.email INTO v_sent_by
      FROM public.mailboxes m JOIN public.calendar_acls a ON a.user_id = m.user_id
     WHERE m.id = p_mailbox_id AND m.is_primary AND m.enabled AND m.user_id = v_actor
       AND a.calendar_id = v_calendar_id AND a.permission IN ('write','admin')
     FOR SHARE OF a;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Calendar edit denied' USING ERRCODE = 'BZ001', HINT = '{"type":"forbidden"}';
    END IF;
  ELSIF v_grants IS NOT NULL AND NOT v_excluded
     AND NOT EXISTS (SELECT 1 FROM public.mailboxes m WHERE m.id = v_owner_mbox
                      AND m.user_id = v_actor AND lower(m.email) = lower(v_organizer)) THEN
    -- A delegated master and an attendee copy can both be on the actor's
    -- calendar. Only the creation record identifies the original grant.
    SELECT l.details INTO v_delegation FROM public.mailbox_audit_log l
     WHERE l.mailbox_id = v_owner_mbox AND l.actor_user_id = v_actor
       AND l.occurred_at >= v_created_at AND l.action = 'calendar_delegated_create'
       AND l.details @> jsonb_build_object('calendarId', v_calendar_id, 'eventId', p_master_id,
                                          'organizerEmail', v_organizer)
     ORDER BY l.occurred_at DESC, l.id DESC LIMIT 1;
    IF FOUND THEN
      SELECT d.sent_by, d.grant_instance INTO v_sent_by, v_grant
        FROM public.calendar_delegate_invitation(v_owner_mbox, v_calendar_id, v_actor,
          v_organizer, v_delegation->>'mode', v_actor_mbox, v_grants) d
       WHERE d.grant_instance::text = v_delegation->>'grantInstance';
    END IF;
  END IF;

  SELECT ce.* INTO v_master
  FROM public.calendar_events ce
  WHERE ce.id = p_master_id
    AND ce.calendar_id = v_calendar_id
    AND ce.recurrence_override IS NULL
    AND (p_scope <> 'series' OR (ce.created_at = v_created_at AND ce.is_meeting = v_meeting
         AND ce.organizer_email IS NOT DISTINCT FROM v_organizer))
    AND (v_owner_mbox = p_mailbox_id OR ce.classification = 'PUBLIC')
  FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Recurring master event not found in this account'
      USING ERRCODE = 'BZ001',
            HINT = '{"type":"forbidden","master_id":"' || p_master_id || '"}';
  END IF;

  PERFORM 1 FROM public.calendar_events
  WHERE calendar_id = v_calendar_id
    AND uid = v_master.uid
    AND id <> p_master_id
  ORDER BY id FOR UPDATE;

  IF NOT public.calendar_valid_timezone(v_master.timezone)
     OR NOT public.calendar_valid_timezone(p_patch->>'timeZone') THEN
    RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'Invalid calendar time zone');
  END IF;
  IF p_patch->>'timeZone' = '' THEN
    p_patch := p_patch || '{"timeZone":"UTC"}'::jsonb;
  END IF;

  -- BZ123: reject a recurrence id that is not a real occurrence of this series —
  -- a typo or a timezone-shifted instant from the client would otherwise silently
  -- create/exclude a phantom slot. Valid when it's an RDATE, an EXDATE already
  -- recorded, an existing detached override, or a real expand_recurrence slot.
  IF NOT (
    p_recurrence_id = ANY(coalesce(v_master.rdate, '{}'))
    OR p_recurrence_id = ANY(coalesce(v_master.exdate, '{}'))
    OR EXISTS (SELECT 1 FROM public.calendar_events WHERE calendar_id = v_calendar_id
               AND uid = v_master.uid AND recurrence_override = p_recurrence_id)
    OR (v_master.rrule IS NOT NULL AND EXISTS (
      SELECT 1 FROM public.expand_recurrence_tz(v_master.start_at, v_master.end_at, v_master.rrule,
        p_recurrence_id, p_recurrence_id + interval '1 second', v_master.timezone)
       WHERE occ_start = p_recurrence_id))
  ) THEN
    RAISE EXCEPTION 'recurrenceId % is not an occurrence of event %', p_recurrence_id, p_master_id
      USING ERRCODE = 'BZ123',
            HINT = '{"type":"invalidArguments"}';
  END IF;

  IF p_scope = 'this' THEN
    SELECT * INTO v_override FROM public.calendar_events
     WHERE calendar_id = v_calendar_id AND uid = v_master.uid AND recurrence_override = p_recurrence_id;
    IF v_sent_by IS NOT NULL AND v_override.classification <> 'PUBLIC' THEN
      RAISE EXCEPTION 'Calendar edit denied' USING ERRCODE = 'BZ001', HINT = '{"type":"forbidden"}';
    END IF;
    v_cancelled := v_override.id IS NULL AND p_recurrence_id = ANY(coalesce(v_master.exdate, '{}'));
    -- A cancellation belongs to this instant, never to the series. The
    -- master lock protects both the EXDATE and the matching audit entry.
    IF v_cancelled THEN
      SELECT max((a.details->>'sequence')::integer) INTO v_cancel_seq
        FROM public.mailbox_audit_log a
       WHERE a.mailbox_id = v_owner_mbox AND a.action = 'calendar_occurrence_cancelled'
         AND a.details @> jsonb_build_object('calendarId', v_calendar_id, 'masterId', p_master_id,
                                             'originalEpoch', extract(epoch FROM p_recurrence_id));
      -- Imported EXDATE or expired evidence cannot authorize resurrection.
      IF p_explicit_sequence IS NOT NULL AND v_cancel_seq IS NULL AND NOT v_excluded THEN
        RETURN jsonb_build_object('ignored', true, 'reason', 'cancelled_occurrence');
      END IF;
    END IF;
    v_next_seq := greatest(v_master.sequence, v_override.sequence, v_cancel_seq);
    IF p_explicit_sequence IS NOT NULL AND
       (p_explicit_sequence < v_next_seq OR (NOT v_excluded AND
        (p_explicit_sequence <= v_override.sequence OR p_explicit_sequence <= v_cancel_seq))) THEN
      RETURN jsonb_build_object('ignored', true, 'reason', 'stale_sequence');
    END IF;

    IF v_override.id IS NULL THEN
      v_before := v_master;
      v_before.start_at := p_recurrence_id;
      v_before.end_at := p_recurrence_id + (v_master.end_at - v_master.start_at);
    ELSE
      v_before := v_override;
    END IF;
    v_next := v_before;
    IF NOT v_excluded THEN
      v_next.title := coalesce(p_patch->>'title', v_before.title);
      v_next.description := coalesce(p_patch->>'description', v_before.description);
      v_next.location := coalesce(p_patch->>'location', v_before.location);
      v_next.start_at := coalesce((p_patch->>'start')::timestamptz, v_before.start_at);
      v_next.end_at := coalesce((p_patch->>'end')::timestamptz, v_before.end_at);
      v_next.all_day := coalesce((p_patch->>'isAllDay')::boolean, v_before.all_day);
      v_next.timezone := coalesce(p_patch->>'timeZone', v_before.timezone);
      v_next.status := coalesce(p_patch->>'status', v_before.status);
      v_next.color := coalesce(p_patch->>'color', v_before.color);
      IF p_patch ? 'privacy' THEN
        v_next.classification := CASE p_patch->>'privacy'
          WHEN 'private' THEN 'PRIVATE' WHEN 'secret' THEN 'CONFIDENTIAL' ELSE 'PUBLIC' END;
      END IF;
      IF p_patch ? 'valarm' THEN v_next.valarm := p_patch->'valarm'; END IF;
    END IF;
    IF v_sent_by IS NOT NULL AND (v_next.classification <> 'PUBLIC'
        OR upper(p_patch->>'classification') IN ('PRIVATE','CONFIDENTIAL')) THEN
      RAISE EXCEPTION 'Calendar edit denied' USING ERRCODE = 'BZ001', HINT = '{"type":"forbidden"}';
    END IF;
    IF v_next.timezone = '' THEN v_next.timezone := 'UTC'; END IF;
    IF NOT public.calendar_valid_timezone(v_next.timezone)
       OR (v_next.end_at > v_next.start_at) IS NOT TRUE THEN
      RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'Invalid occurrence timing');
    END IF;
    -- Compare the complete prospective row before changing any metadata.
    IF (v_excluded AND v_cancelled AND (p_explicit_sequence IS NULL OR p_explicit_sequence <= v_cancel_seq))
       OR (NOT v_excluded AND NOT v_cancelled AND p_explicit_sequence IS NULL
           AND v_before IS NOT DISTINCT FROM v_next) THEN
      RETURN jsonb_build_object('ok', true, 'scope', p_scope, 'eventId', v_before.id::text,
        'newState', (SELECT jmap_state::text FROM public.calendars
                      WHERE id = v_calendar_id AND mailbox_id = v_owner_mbox), 'invitePayload', NULL);
    END IF;

    IF p_explicit_sequence IS NULL AND v_next_seq >= 2147483647 THEN
      RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'Sequence exhausted');
    END IF;
    v_next_seq := coalesce(p_explicit_sequence, v_next_seq + 1);
    UPDATE public.calendar_events
    SET exdate = (
          SELECT array_agg(DISTINCT d)
          FROM unnest(COALESCE(exdate, ARRAY[]::TIMESTAMPTZ[]) || ARRAY[p_recurrence_id]) AS d
        ),
        updated_at = now(),
        etag = public.generate_etag()
    WHERE id = p_master_id AND calendar_id = v_calendar_id;

    IF v_excluded THEN
      -- Delete: remove the override row too if this occurrence was already
      -- detached by a prior edit (re-delete of a detached occurrence).
      DELETE FROM public.calendar_events
      WHERE calendar_id = v_calendar_id AND uid = v_master.uid
        AND recurrence_override = p_recurrence_id;
      INSERT INTO public.mailbox_audit_log(mailbox_id, actor_user_id, action, details)
      VALUES (v_owner_mbox, v_actor, 'calendar_occurrence_cancelled', jsonb_build_object(
        'calendarId', v_calendar_id, 'masterId', p_master_id,
        'originalEpoch', extract(epoch FROM p_recurrence_id), 'sequence', v_next_seq));
      v_new_id := p_master_id;
      v_event_name := 'event_destroyed';
    ELSE
      -- Upsert the override event: a copy of the master at the occurrence instant,
      -- sharing the master uid, with recurrence_override set and the patch applied.
      -- ON CONFLICT targets the pre-existing
      -- calendar_events_calendar_id_uid_recurrence_key unique constraint — a repeat
      -- edit of the same occurrence updates the row instead of raising a
      -- unique_violation (the crash this used to be).
      INSERT INTO public.calendar_events AS target (
        calendar_id, uid, component_type, title, description, location, url,
        start_at, end_at, all_day, timezone, status, transp,
        is_meeting, meeting_url, organizer_email, organizer_name,
        color, classification, valarm,
        recurrence_override, parent_event_uid, etag, jmap_state, sequence
      ) VALUES (
        v_calendar_id, v_master.uid, v_master.component_type,
        v_next.title, v_next.description, v_next.location, v_master.url,
        v_next.start_at, v_next.end_at, v_next.all_day, v_next.timezone, v_next.status,
        v_master.transp, v_master.is_meeting, v_master.meeting_url,
        v_master.organizer_email, v_master.organizer_name,
        v_next.color, v_next.classification, v_next.valarm,
        p_recurrence_id, v_master.uid, public.generate_etag(), 1, v_next_seq
      )
      ON CONFLICT (calendar_id, uid, recurrence_override) DO UPDATE SET
        title          = EXCLUDED.title,
        description    = EXCLUDED.description,
        location       = EXCLUDED.location,
        start_at       = EXCLUDED.start_at,
        end_at         = EXCLUDED.end_at,
        all_day        = EXCLUDED.all_day,
        timezone       = EXCLUDED.timezone,
        status         = EXCLUDED.status,
        color          = EXCLUDED.color,
        classification = EXCLUDED.classification,
        valarm         = EXCLUDED.valarm,
        updated_at     = now(),
        etag           = public.generate_etag(),
        sequence       = EXCLUDED.sequence,
        jmap_state     = target.jmap_state + 1
      RETURNING id INTO v_new_id;

      -- Copy attendees onto the override row (once — ON CONFLICT DO NOTHING
      -- against event_attendees_event_email_uniq means a second 'this' edit of
      -- the same occurrence does not clobber an attendee's RSVP already recorded
      -- against the override).
      INSERT INTO public.event_attendees (event_id, email, name, role, status, rsvp)
      SELECT v_new_id, ea.email, ea.name, ea.role, ea.status, ea.rsvp
      FROM public.event_attendees ea WHERE ea.event_id = p_master_id
      ON CONFLICT DO NOTHING;
    END IF;

  ELSIF p_scope = 'following' THEN
    -- Only the head gets a new UNTIL. Match whole parts in any order, as
    -- expand_recurrence_tz accepts mixed case and an optional RRULE: prefix.
    v_tail_rrule := v_master.rrule;
    SELECT string_agg(btrim(part), ';' ORDER BY ord)
             FILTER (WHERE btrim(part) <> '' AND btrim(part) !~* '^(UNTIL|COUNT)='),
           max(substring(upper(btrim(part)) FROM '^COUNT=(.+)$')::integer)
      INTO v_new_rrule, v_remaining
      FROM unnest(string_to_array(regexp_replace(btrim(v_master.rrule), '^RRULE:', '', 'i'), ';'))
           WITH ORDINALITY AS parts(part, ord);

    IF NOT v_excluded AND v_remaining IS NOT NULL THEN
      -- COUNT applies to generated slots before EXDATE and independently of
      -- RDATE. The exclusive range end leaves the split slot in the tail.
      SELECT v_remaining - count(*) INTO v_remaining
        FROM public.expand_recurrence_tz(v_master.start_at, v_master.end_at, v_master.rrule,
          v_master.start_at, p_recurrence_id, v_master.timezone);
      IF v_remaining <= 0 THEN
        RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'No remaining recurrence slots');
      END IF;
      v_tail_rrule := v_new_rrule || ';COUNT=' || v_remaining;
    END IF;
    v_new_rrule := v_new_rrule || ';UNTIL=' ||
      to_char((p_recurrence_id - INTERVAL '1 second') AT TIME ZONE 'UTC', 'YYYYMMDD"T"HH24MISS"Z"');

    UPDATE public.calendar_events
    SET rrule = v_new_rrule,
        updated_at = now(),
        etag = public.generate_etag()
    WHERE id = p_master_id AND calendar_id = v_calendar_id;

    IF v_excluded THEN
      -- Delete-following: truncate the rrule (above) and drop everything at/after
      -- the cut — a detached occurrence or exdate past the cut no longer belongs
      -- to any recurrence, so there is nothing to re-parent onto (contrast the
      -- non-excluded split, which creates a tail master to carry them).
      DELETE FROM public.calendar_events
      WHERE calendar_id = v_calendar_id AND uid = v_master.uid
        AND recurrence_override >= p_recurrence_id;

      UPDATE public.calendar_events
      SET exdate = (SELECT array_agg(d) FROM unnest(exdate) d WHERE d < p_recurrence_id)
      WHERE id = p_master_id AND calendar_id = v_calendar_id;

      v_new_id := p_master_id;
      v_event_name := 'event_destroyed';
    ELSE
      v_new_uid := gen_random_uuid()::TEXT;

      INSERT INTO public.calendar_events (
        calendar_id, uid, component_type, title, description, location, url,
        start_at, end_at, all_day, timezone, status, transp,
        is_meeting, meeting_url, organizer_email, organizer_name,
        rrule, recurrence_override, etag, jmap_state
      ) VALUES (
        v_calendar_id,
        v_new_uid,
        v_master.component_type,
        COALESCE(p_patch->>'title', v_master.title),
        COALESCE(p_patch->>'description', v_master.description),
        COALESCE(p_patch->>'location', v_master.location),
        v_master.url,
        COALESCE((p_patch->>'start')::TIMESTAMPTZ, p_recurrence_id),
        COALESCE((p_patch->>'end')::TIMESTAMPTZ,
                 p_recurrence_id + (v_master.end_at - v_master.start_at)),
        COALESCE((p_patch->>'isAllDay')::BOOL, v_master.all_day),
        COALESCE(p_patch->>'timeZone', v_master.timezone),
        COALESCE(p_patch->>'status', v_master.status),
        v_master.transp,
        v_master.is_meeting,
        v_master.meeting_url,
        v_master.organizer_email,
        v_master.organizer_name,
        v_tail_rrule,
        NULL,
        public.generate_etag(),
        1
      ) RETURNING id INTO v_new_id;

      -- Re-parent tail overrides (>= cut) onto the new master's series — they no
      -- longer belong to the old (now UNTIL-truncated) master's recurrence.
      UPDATE public.calendar_events
      SET uid = v_new_uid, parent_event_uid = v_new_uid, updated_at = now(), etag = public.generate_etag()
      WHERE calendar_id = v_calendar_id AND uid = v_master.uid
        AND recurrence_override >= p_recurrence_id;

      -- Move tail exdates: trim on the old master, install on the new.
      UPDATE public.calendar_events
      SET exdate = (SELECT array_agg(d) FROM unnest(exdate) d WHERE d < p_recurrence_id)
      WHERE id = p_master_id AND calendar_id = v_calendar_id;

      UPDATE public.calendar_events
      SET exdate = (SELECT array_agg(d) FROM unnest(COALESCE(v_master.exdate, ARRAY[]::TIMESTAMPTZ[])) d
                    WHERE d >= p_recurrence_id)
      WHERE id = v_new_id AND calendar_id = v_calendar_id;
    END IF;

  ELSE  -- 'series'
    IF v_excluded THEN
      -- Keep the locked series until we have read its roster and revisions.
      v_next := v_master;
      v_new_id := p_master_id;
      v_event_name := 'event_destroyed';
    ELSE
      IF p_patch ? 'recurrenceRule' THEN
        v_rrule_err := public.validate_rrule(p_patch->>'recurrenceRule');
        IF v_rrule_err IS NOT NULL THEN
          RETURN jsonb_build_object('type', 'invalidArguments', 'description', v_rrule_err);
        END IF;
      END IF;

      -- Detached revisions are independent. A retry of the same patch must
      -- neither consume a master sequence nor send another invitation.
      v_next := v_master;
      v_next.title := COALESCE(p_patch->>'title', v_master.title);
      v_next.description := COALESCE(p_patch->>'description', v_master.description);
      v_next.location := COALESCE(p_patch->>'location', v_master.location);
      v_next.start_at := COALESCE((p_patch->>'start')::TIMESTAMPTZ, v_master.start_at);
      v_next.end_at := COALESCE((p_patch->>'end')::TIMESTAMPTZ, v_master.end_at);
      v_next.all_day := COALESCE((p_patch->>'isAllDay')::BOOL, v_master.all_day);
      v_next.timezone := COALESCE(p_patch->>'timeZone', v_master.timezone);
      v_next.status := COALESCE(p_patch->>'status', v_master.status);
      v_next.rrule := COALESCE(p_patch->>'recurrenceRule', v_master.rrule);
      IF v_next IS NOT DISTINCT FROM v_master THEN
        RETURN jsonb_build_object('ok', true, 'scope', p_scope, 'eventId', p_master_id::text,
          'newState', (SELECT jmap_state::text FROM public.calendars
                        WHERE id = v_calendar_id AND mailbox_id = v_owner_mbox), 'invitePayload', NULL);
      END IF;
      IF (v_next.end_at > v_next.start_at) IS NOT TRUE OR v_master.sequence >= 2147483647 THEN
        RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'Invalid series timing or sequence');
      END IF;

      -- The master still matches the organizer used for the ordered lock pass.
      IF v_actor IS NOT NULL AND NOT p_suppress_invite AND v_master.is_meeting
         AND NOT EXISTS (SELECT 1 FROM public.mailboxes m WHERE m.id = v_owner_mbox
                          AND m.user_id = v_actor AND lower(m.email) = lower(v_master.organizer_email)) THEN
        IF v_delegation IS NOT NULL THEN
          IF v_grant IS NULL OR v_master.classification <> 'PUBLIC' THEN
            RAISE EXCEPTION 'Calendar delegation unavailable' USING ERRCODE = 'BZ001', HINT = '{"type":"forbidden"}';
          END IF;
        ELSIF NOT EXISTS (SELECT 1 FROM public.mailboxes m
                          WHERE m.id = v_owner_mbox AND m.user_id = v_actor) THEN
          RAISE EXCEPTION 'Calendar edit denied' USING ERRCODE = 'BZ001', HINT = '{"type":"forbidden"}';
        END IF;
      END IF;

      UPDATE public.calendar_events ce SET
        title       = v_next.title,
        description = v_next.description,
        location    = v_next.location,
        start_at    = v_next.start_at,
        end_at      = v_next.end_at,
        all_day     = v_next.all_day,
        timezone    = v_next.timezone,
        status      = v_next.status,
        rrule       = v_next.rrule,
        sequence    = ce.sequence + 1,
        jmap_state  = ce.jmap_state + 1,
        updated_at  = now(),
        etag        = public.generate_etag()
      WHERE ce.id = p_master_id AND ce.calendar_id = v_calendar_id AND ce.recurrence_override IS NULL
      RETURNING ce.* INTO STRICT v_next;
      v_new_id := v_next.id;
      v_next_seq := v_next.sequence;
    END IF;
  END IF;

  -- Legacy JMAP meetings can have a roster but no stored organizer.
  IF NOT p_suppress_invite AND p_scope IN ('this','series') THEN
    IF v_master.organizer_email IS NULL THEN
      SELECT email, display_name INTO v_master.organizer_email, v_master.organizer_name
      FROM public.mailboxes WHERE id = v_owner_mbox;
    END IF;
    SELECT jsonb_agg(jsonb_build_object(
      'email', ea.email, 'name', ea.name, 'role', ea.role,
      'participationStatus', ea.status, 'expectReply', ea.rsvp
    ) ORDER BY ea.id) INTO v_attendees
    FROM public.event_attendees ea
    WHERE ea.event_id = v_master.id AND ea.role != 'resource'
      AND lower(ea.email) <> lower(v_master.organizer_email)
      -- Editing or removing an attendee's copy cannot revise the meeting.
      AND (p_scope = 'this' OR v_delegation IS NOT NULL OR EXISTS (
        SELECT 1 FROM public.resolve_identity(v_master.organizer_email) ri
         WHERE ri.primary_mailbox = v_owner_mbox));

    IF v_attendees IS NOT NULL AND jsonb_array_length(v_attendees) > 0 THEN
      IF p_scope = 'series' AND v_excluded THEN
        -- Cancelled instances can outlive their event rows in the audit log.
        SELECT greatest(max(ce.sequence), (
          SELECT max((a.details->>'sequence')::integer)
            FROM public.mailbox_audit_log a
           WHERE a.mailbox_id = v_owner_mbox AND a.action = 'calendar_occurrence_cancelled'
             AND a.details @> jsonb_build_object('calendarId', v_calendar_id, 'masterId', p_master_id)
        )) INTO v_next_seq
          FROM public.calendar_events ce
         WHERE ce.calendar_id = v_calendar_id AND ce.uid = v_master.uid;
        IF v_next_seq >= 2147483647 THEN
          RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'Sequence exhausted');
        END IF;
        v_next_seq := v_next_seq + 1;
      END IF;

      v_invite_payload := jsonb_build_object(
        'eventId', v_new_id::TEXT,
        'calendarId', v_calendar_id::text,
        'sentBy', v_sent_by,
        'uid', v_master.uid,
        'organizerEmail', v_master.organizer_email,
        'organizerName', v_master.organizer_name,
        'title', v_next.title,
        'description', v_next.description,
        'location', v_next.location,
        'start', v_next.start_at,
        'end', v_next.end_at,
        'allDay', v_next.all_day,
        'timezone', v_next.timezone,
        'status', CASE WHEN v_excluded THEN 'cancelled' ELSE v_next.status END,
        'sequence', v_next_seq,
        'rrule', CASE WHEN p_scope = 'series' AND NOT v_excluded THEN v_next.rrule END,
        'attendees', v_attendees,
        'method', CASE WHEN v_excluded THEN 'CANCEL' ELSE 'REQUEST' END
      );
      IF p_scope = 'this' THEN
        v_invite_payload := v_invite_payload || jsonb_build_object(
          'recurrenceId', to_char(p_recurrence_id AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'));
      END IF;
    END IF;
  END IF;

  IF p_scope = 'series' AND v_excluded THEN
    -- Deleting the master cascades to its attendees. Remove all overrides too.
    DELETE FROM public.calendar_events WHERE calendar_id = v_calendar_id AND uid = v_master.uid;
  END IF;

  IF p_scope = 'this' AND v_sent_by IS NOT NULL AND NOT v_excluded THEN
    INSERT INTO public.mailbox_audit_log(mailbox_id, actor_user_id, action, details)
    VALUES (v_owner_mbox, v_actor, 'calendar_shared_occurrence',
      jsonb_build_object('calendarId', v_calendar_id, 'masterId', p_master_id,
        'recurrenceId', p_recurrence_id, 'excluded', v_excluded, 'sequence', v_next_seq));
  END IF;
  v_new_state := public.notify_calendar_state(v_owner_mbox, v_new_id, v_calendar_id, v_event_name);

  RETURN jsonb_build_object(
    'ok', TRUE,
    'eventId', v_new_id::TEXT,
    'scope', p_scope,
    'newState', v_new_state::TEXT,
    'invitePayload', v_invite_payload
  );
END;
$$ LANGUAGE plpgsql;

ALTER FUNCTION public.jmap_calendar_event_set_occurrence(bigint,bigint,timestamptz,text,jsonb,bigint,integer,boolean) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.jmap_calendar_event_set_occurrence(bigint,bigint,timestamptz,text,jsonb,bigint,integer,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jmap_calendar_event_set_occurrence(bigint,bigint,timestamptz,text,jsonb,bigint,integer,boolean) TO setjoin_app, setjoin_owner, setjoin_worker;

-- The JMAP seam requires the actor in positional slot two. CalDAV and the
-- worker retain their mailbox-first, master-second calling convention.
CREATE OR REPLACE FUNCTION public.jmap_calendar_event_set_occurrence_as_actor(
  p_mailbox_id bigint, p_actor_user_id bigint, p_master_id bigint,
  p_recurrence_id timestamptz, p_scope text, p_patch jsonb
) RETURNS jsonb LANGUAGE sql VOLATILE SET search_path = pg_catalog, public, pg_temp AS $$
  SELECT public.jmap_calendar_event_set_occurrence(
    p_mailbox_id, p_master_id, p_recurrence_id, p_scope, p_patch,
    p_actor_user_id => p_actor_user_id);
$$;

REVOKE ALL ON FUNCTION public.jmap_calendar_event_set_occurrence_as_actor(bigint,bigint,bigint,timestamptz,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jmap_calendar_event_set_occurrence_as_actor(bigint,bigint,bigint,timestamptz,text,jsonb) TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/calendar_itip.sql
-- iTIP/iMIP: RSVP and invite sending reducers.
-- Canonical lock order: calendar -> event -> attendee (cascade order).
-- Take calendar and event row locks in separate statements to enforce it.

-- jmap_calendar_event_rsvp: update attendee participation status.
--
-- p_on_behalf_of (optional): the users.id of a delegate responding on the calendar
-- owner's behalf. When set, the delegate must hold a mailbox_delegates grant
-- (full_access or manage_calendar) on the owner's primary mailbox, else the call is
-- forbidden and no attendee row is flipped. Lock the event, its calendar and any
-- authorizing grant through both writes. NULL uses the caller's own account.
CREATE OR REPLACE FUNCTION jmap_calendar_event_rsvp(
  p_mailbox_id     BIGINT,
  p_event_id       BIGINT,
  p_attendee_email TEXT,
  p_status         TEXT,
  p_on_behalf_of   BIGINT DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_calendar_id BIGINT;
  v_new_state   BIGINT;
BEGIN
  IF p_status NOT IN ('accepted', 'tentative', 'declined') THEN
    RETURN jsonb_build_object('type', 'invalidArguments',
      'description', 'status must be accepted, tentative, or declined');
  END IF;

  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;

  SELECT c.id INTO v_calendar_id
  FROM calendars c
  JOIN calendar_events ce ON ce.calendar_id = c.id
  WHERE ce.id = p_event_id AND c.mailbox_id = p_mailbox_id
  FOR SHARE OF c;

  IF FOUND THEN
    PERFORM 1 FROM calendar_events
    WHERE id = p_event_id AND calendar_id = v_calendar_id
    FOR NO KEY UPDATE;
  END IF;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('type', 'notFound',
      'description', 'Event not found in this account');
  END IF;

  -- Delegate respond: verify the actor holds a calendar-respond delegation on the
  -- owner mailbox before flipping the owner's attendee row on their behalf.
  IF p_on_behalf_of IS NOT NULL THEN
    PERFORM 1 FROM mailbox_delegates
    WHERE mailbox_id = p_mailbox_id
      AND user_id = p_on_behalf_of
      AND permission IN ('full_access', 'manage_calendar')
    FOR SHARE;
    IF NOT FOUND THEN
      RETURN jsonb_build_object('type', 'forbidden',
        'description', 'Not authorized to respond on behalf of this mailbox');
    END IF;
  END IF;

  UPDATE event_attendees SET status = p_status
  WHERE event_id = p_event_id AND lower(email) = lower(p_attendee_email);

  IF NOT FOUND THEN
    RETURN jsonb_build_object('type', 'notFound',
      'description', 'Attendee not found for this event');
  END IF;

  UPDATE calendar_events SET
    jmap_state = jmap_state + 1,
    updated_at = now(),
    etag = generate_etag()
  WHERE id = p_event_id AND calendar_id = v_calendar_id;

  PERFORM app_notify(
    'calendar:' || p_mailbox_id,
    json_build_object(
      'event', 'rsvp',
      'event_id', p_event_id,
      'attendee', p_attendee_email,
      'status', p_status
    )::text
  );

  -- A4: the CalendarEvent /changes token is the monotonic entity_state counter
  -- (the UPDATE above fired trg_journal_calendar_event → journaled 'updated' at a
  -- fresh bump), not MAX(calendar_events.jmap_state).
  v_new_state := entity_state(p_mailbox_id, 'CalendarEvent');

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', (v_new_state - 1)::TEXT,
    'newState', v_new_state::TEXT,
    'updated', to_jsonb(p_event_id)
  );
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION jmap_calendar_event_rsvp(bigint,bigint,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION jmap_calendar_event_rsvp(bigint,bigint,text,text,bigint) TO setjoin_app, setjoin_worker;

-- calendar_send_invite: generate iMIP email payload for event attendees.
-- Returns JSONB with the email details for the gateway to send.
CREATE OR REPLACE FUNCTION calendar_send_invite(
  p_event_id        BIGINT,
  p_organizer_email TEXT,
  p_mailbox_id      BIGINT DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_event     RECORD;
  v_attendees JSONB;
  v_ical_uid  TEXT;
  v_result    JSONB;
BEGIN
  IF p_mailbox_id IS NOT NULL THEN
    -- p_mailbox_id is the caller's primary mailbox id (parseAccountID), so the organizer
    -- address must belong to THIS mailbox (id), not be a user_id of some other mailbox.
    PERFORM 1 FROM mailboxes WHERE email = p_organizer_email AND id = p_mailbox_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Organizer mailbox not found' USING ERRCODE = 'BZ001';
    END IF;
  END IF;

  SELECT ce.*, c.mailbox_id INTO v_event
  FROM calendar_events ce
  JOIN calendars c ON c.id = ce.calendar_id
  WHERE ce.id = p_event_id AND c.mailbox_id = p_mailbox_id;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('type', 'notFound', 'description', 'Event not found');
  END IF;

  IF NOT v_event.is_meeting THEN
    RETURN jsonb_build_object('type', 'notMeeting', 'description', 'Event is not a meeting');
  END IF;

  SELECT jsonb_agg(jsonb_build_object(
    'email', ea.email,
    'name', ea.name,
    'role', ea.role,
    'participationStatus', ea.status,
    'expectReply', ea.rsvp
  )) INTO v_attendees
  FROM event_attendees ea
  WHERE ea.event_id = p_event_id
    AND ea.role != 'resource'
    AND ea.email != v_event.organizer_email;

  IF v_attendees IS NULL OR jsonb_array_length(v_attendees) = 0 THEN
    RETURN jsonb_build_object('type', 'noRecipients', 'description', 'No external attendees to invite');
  END IF;

  v_ical_uid := v_event.uid;

  v_result := jsonb_build_object(
    'eventId', p_event_id::TEXT,
    'uid', v_ical_uid,
    'organizerEmail', v_event.organizer_email,
    'organizerName', v_event.organizer_name,
    'title', v_event.title,
    'description', v_event.description,
    'location', v_event.location,
    'start', v_event.start_at,
    'end', v_event.end_at,
    'allDay', v_event.all_day,
    'timezone', v_event.timezone,
    'status', v_event.status,
    'sequence', v_event.sequence,
    'rrule', v_event.rrule,
    'attendees', v_attendees,
    'meetingUrl', v_event.meeting_url
  );

  RETURN v_result;
END;
$$ LANGUAGE plpgsql;

-- calendar_process_itip_reply: process an incoming iTIP REPLY.
-- Called by the gateway when an iMIP email with METHOD:REPLY is received.
DROP FUNCTION IF EXISTS calendar_process_itip_reply(text,text,text,text,integer,bigint);
CREATE OR REPLACE FUNCTION calendar_process_itip_reply(
  p_uid             TEXT,
  p_attendee_email  TEXT,
  p_attendee_name   TEXT,
  p_status          TEXT,
  p_sequence        INT DEFAULT 0,
  p_mailbox_id      BIGINT DEFAULT NULL,
  p_recurrence_id   TIMESTAMPTZ DEFAULT NULL
) RETURNS JSONB SET search_path = pg_catalog, public AS $$
DECLARE
  v_master            public.calendar_events%ROWTYPE;
  v_override_sequence integer;
  v_override_status   text;
  v_occ_end           timestamptz;
  v_attendee_id       bigint;
  v_event_id          BIGINT;
  v_calendar_id       BIGINT;
  v_account_id        BIGINT;
BEGIN
  IF p_mailbox_id IS NOT NULL THEN
    PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;
    -- p_mailbox_id (when a JMAP caller ever supplies it) is a mailbox id, so scope by
    -- mb.id, consistent with the c.mailbox_id = p_mailbox_id filter used just below.
    PERFORM 1 FROM public.calendar_events ce
    JOIN public.calendars c ON c.id = ce.calendar_id
    JOIN public.mailboxes mb ON mb.id = c.mailbox_id
    WHERE ce.uid = p_uid AND mb.id = p_mailbox_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Event not found' USING ERRCODE = 'BZ001';
    END IF;
  END IF;

  SELECT ce.id, c.id, c.mailbox_id INTO v_event_id, v_calendar_id, v_account_id
  FROM public.calendars c
  JOIN public.calendar_events ce ON ce.calendar_id = c.id
  WHERE ce.uid = p_uid
    AND ce.recurrence_override IS NULL
    AND (ce.is_meeting OR EXISTS (
      SELECT 1 FROM public.event_attendees ea WHERE ea.event_id = ce.id
        AND lower(ea.email) = lower(p_attendee_email)))
    AND (p_mailbox_id IS NULL OR c.mailbox_id = p_mailbox_id)
  ORDER BY
    CASE
      WHEN p_mailbox_id IS NULL AND EXISTS (
        SELECT 1 FROM resolve_identity(p_attendee_email) ri
        WHERE ri.primary_mailbox = c.mailbox_id
      ) THEN 0
      ELSE 1
    END,
    ce.id ASC
  LIMIT 1;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('type', 'notFound', 'description', 'No matching event for UID');
  END IF;

  PERFORM 1 FROM public.mailboxes WHERE id = v_account_id FOR KEY SHARE;
  PERFORM 1 FROM public.calendars WHERE id = v_calendar_id AND mailbox_id = v_account_id FOR SHARE;

  IF FOUND THEN
    SELECT * INTO v_master FROM public.calendar_events
    WHERE id = v_event_id AND calendar_id = v_calendar_id AND uid = p_uid
      AND recurrence_override IS NULL
    FOR NO KEY UPDATE;
  END IF;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('type', 'notFound', 'description', 'No matching event for UID');
  END IF;

  -- For legacy unscoped callers, verify the attendee email
  -- belongs to a local user whose primary mailbox owns this calendar event.
  -- Address-aware (ADR-004): resolve the attendee by ANY of their addresses
  -- (primary ∪ alias ∪ UPN) through the one seam, so an attendee who replied from
  -- an alias or whose UPN differs from their SMTP address is still authorized —
  -- the bug class that previously refused a legitimate REPLY as "not authorized".
  IF p_mailbox_id IS NULL THEN
    IF NOT EXISTS (
      SELECT 1 FROM resolve_identity(p_attendee_email) ri
      WHERE ri.primary_mailbox = v_account_id
    ) THEN
      RETURN jsonb_build_object('type', 'forbidden',
        'description', 'Attendee is not authorized to modify this event');
    END IF;
  END IF;

  IF p_recurrence_id IS NOT NULL THEN
    -- Both edits and cancellations add EXDATE. A surviving exact override
    -- takes precedence. Never apply an occurrence reply to the entire series.
    SELECT id, sequence, status INTO v_event_id, v_override_sequence, v_override_status
      FROM public.calendar_events
     WHERE calendar_id = v_calendar_id AND uid = p_uid
       AND recurrence_override = p_recurrence_id
     FOR NO KEY UPDATE;
    IF v_master.status = 'cancelled' OR v_override_status = 'cancelled'
       OR (v_event_id IS NULL AND p_recurrence_id = ANY(v_master.exdate)) THEN
      RETURN jsonb_build_object('ignored', true, 'reason', 'cancelled_occurrence');
    END IF;
  END IF;
  IF coalesce(p_sequence, 0) < coalesce(v_override_sequence, v_master.sequence) THEN
    RETURN jsonb_build_object('ignored', true, 'reason', 'stale_sequence');
  END IF;

  IF p_status IS NULL OR p_status NOT IN ('accepted', 'tentative', 'declined') THEN
    -- Preserve the existing no-op response for an already stored event.
    IF v_event_id IS NOT NULL THEN
      RETURN jsonb_build_object('eventId', v_event_id::TEXT, 'processed', TRUE);
    END IF;
    RETURN jsonb_build_object('ignored', true, 'reason', 'unknown_occurrence');
  END IF;

  IF p_recurrence_id IS NOT NULL AND v_event_id IS NULL THEN
    -- The locked master serializes first replies with edits and cancellations.
    -- Verify the responder and the exact scheduled instant before detaching it.
    SELECT id INTO v_attendee_id FROM public.event_attendees
     WHERE event_id = v_master.id AND lower(email) = lower(p_attendee_email)
     FOR SHARE;
    IF NOT FOUND THEN
      RETURN jsonb_build_object('ignored', true, 'reason', 'unknown_attendee');
    END IF;

    IF v_master.component_type <> 'VEVENT' OR NOT isfinite(p_recurrence_id)
       OR (nullif(btrim(v_master.rrule), '') IS NULL AND coalesce(cardinality(v_master.rdate), 0) = 0) THEN
      RETURN jsonb_build_object('ignored', true, 'reason', 'unknown_occurrence');
    END IF;
    BEGIN
      SELECT occ_end INTO v_occ_end
        FROM public.expand_recurrence_tz(v_master.start_at, v_master.end_at, v_master.rrule,
          p_recurrence_id, p_recurrence_id + interval '1 second', v_master.timezone,
          v_master.rdate, v_master.exdate)
       WHERE occ_start = p_recurrence_id;
    EXCEPTION WHEN data_exception THEN
      -- Invalid stored timing or an instant beyond the expansion bound.
      RETURN jsonb_build_object('ignored', true, 'reason', 'unknown_occurrence');
    END;
    IF v_occ_end IS NULL THEN
      RETURN jsonb_build_object('ignored', true, 'reason', 'unknown_occurrence');
    END IF;

    -- A REPLY changes tracking only. Keep the organizer's revision and
    -- replace the generated slot with a single instance at the same time.
    UPDATE public.calendar_events SET
      exdate = array_append(exdate, p_recurrence_id),
      jmap_state = jmap_state + 1, updated_at = now(), etag = generate_etag()
    WHERE id = v_master.id AND calendar_id = v_calendar_id;

    INSERT INTO public.calendar_events (
      calendar_id, uid, component_type, title, description, location, url,
      start_at, end_at, all_day, timezone, status, transp, priority,
      is_meeting, meeting_url, organizer_email, organizer_name, color, classification, valarm,
      recurrence_override, parent_event_uid, etag, jmap_state, sequence
    ) VALUES (
      v_calendar_id, v_master.uid, v_master.component_type, v_master.title,
      v_master.description, v_master.location, v_master.url,
      p_recurrence_id, v_occ_end, v_master.all_day, v_master.timezone,
      v_master.status, v_master.transp, v_master.priority,
      v_master.is_meeting, v_master.meeting_url, v_master.organizer_email, v_master.organizer_name,
      v_master.color, v_master.classification, v_master.valarm,
      p_recurrence_id, v_master.uid, generate_etag(), 1, v_master.sequence
    ) RETURNING id INTO v_event_id;

    INSERT INTO public.event_attendees (event_id, email, name, role, status, rsvp)
    SELECT v_event_id, ea.email,
           CASE WHEN ea.id = v_attendee_id THEN coalesce(p_attendee_name, ea.name) ELSE ea.name END,
           ea.role, CASE WHEN ea.id = v_attendee_id THEN p_status ELSE ea.status END, ea.rsvp
      FROM public.event_attendees ea WHERE ea.event_id = v_master.id;
  ELSE
    UPDATE public.event_attendees SET
      status = p_status,
      name = COALESCE(p_attendee_name, name)
    WHERE event_id = v_event_id AND lower(email) = lower(p_attendee_email);

    IF NOT FOUND THEN
      RETURN jsonb_build_object('ignored', true, 'reason', 'unknown_attendee');
    END IF;

    UPDATE public.calendar_events SET
      jmap_state = jmap_state + 1,
      updated_at = now(),
      etag = generate_etag()
    WHERE id = v_event_id AND calendar_id = v_calendar_id;
  END IF;

  PERFORM app_notify(
    'calendar:' || v_account_id,
    json_build_object(
      'event', 'itip_reply',
      'event_id', v_event_id,
      'attendee', p_attendee_email,
      'status', p_status
    )::text
  );

  RETURN jsonb_build_object('eventId', v_event_id::TEXT, 'processed', TRUE);
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION calendar_process_itip_reply(text,text,text,text,integer,bigint,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION calendar_process_itip_reply(text,text,text,text,integer,bigint,timestamptz)
  TO setjoin_app, setjoin_worker;

-- calendar_process_itip_cancel: process an incoming iTIP CANCEL.
-- Drop the pre-organizer-scope 2-arg signature AND the pre-tenant-binding 3-arg
-- signature so no unscoped overload survives an incremental reload (a survivor
-- would let a 3-arg call reach the UNRESTRICTED sweep instead of failing).
DROP FUNCTION IF EXISTS calendar_process_itip_cancel(TEXT, BIGINT);
DROP FUNCTION IF EXISTS calendar_process_itip_cancel(TEXT, BIGINT, TEXT);
--
-- p_organizer_email (iMIP/SMTP path only): the verified organizer of the cancelled
-- meeting (SMTP verifies the organizer or authorized SENT-BY before calling). It
-- BOUNDS the blast radius: only copies whose organizer_email matches are cancelled,
-- so a cross-tenant UID collision (RFC-5545 UIDs are *meant* to be globally unique,
-- but nothing enforces it across tenants) cannot let one org's CANCEL nuke an
-- unrelated event that happens to share the UID. Required on the iMIP path.
--
-- p_signer_domain (iMIP/SMTP path only, round 4 tenant binding — Astra HOLD,
-- D-MAILSERVER-INTERNAL-CALDAV-004): the DNS domain of the transport evidence that
-- authenticated the sender (the transport derives it from the verified DKIM
-- alignment / S/MIME signer email / SPF'd envelope). organizer_email matching alone
-- still sweeps EVERY tenant whose copies share the uid+organizer, so trust earned
-- under one tenant's S/MIME anchor pool could cancel another tenant's copies. The
-- sweep below therefore joins through the calendar owner mailbox and cancels only
-- copies whose owner domain == p_signer_domain. Required on the iMIP path (BZ002).
DROP FUNCTION IF EXISTS public.calendar_process_itip_cancel(text,bigint,text,text);
CREATE OR REPLACE FUNCTION calendar_process_itip_cancel(
  p_uid             TEXT,
  p_mailbox_id      BIGINT DEFAULT NULL,
  p_organizer_email TEXT DEFAULT NULL,
  p_signer_domain   TEXT DEFAULT NULL,
  p_sequence        integer DEFAULT 0
) RETURNS JSONB AS $$
DECLARE
  v_event_id     BIGINT;
  v_calendar_id  BIGINT;
  v_account_id   BIGINT;
  v_mailbox_ids  BIGINT[];
  v_calendar_ids BIGINT[];
  v_event_ids    BIGINT[];
  v_rec          RECORD;
  v_count        INT := 0;
BEGIN
  IF p_mailbox_id IS NOT NULL THEN
    PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;

    -- JMAP caller: p_mailbox_id is a mailbox id; cancel ONLY the caller's own copy.
    SELECT ce.id, ce.calendar_id, c.mailbox_id INTO v_event_id, v_calendar_id, v_account_id
    FROM calendar_events ce
    JOIN calendars c ON c.id = ce.calendar_id
    WHERE ce.uid = p_uid AND c.mailbox_id = p_mailbox_id
    LIMIT 1;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'Event not found' USING ERRCODE = 'BZ001';
    END IF;

    PERFORM 1 FROM calendars WHERE id = v_calendar_id AND mailbox_id = p_mailbox_id FOR SHARE;
    IF FOUND THEN
      PERFORM 1 FROM calendar_events WHERE id = v_event_id AND calendar_id = v_calendar_id FOR NO KEY UPDATE;
    END IF;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Event not found' USING ERRCODE = 'BZ001';
    END IF;

    UPDATE calendar_events SET
      status = 'cancelled', jmap_state = jmap_state + 1, updated_at = now(), etag = generate_etag()
    WHERE id = v_event_id AND calendar_id = v_calendar_id;

    PERFORM app_notify('calendar:' || v_account_id,
      json_build_object('event', 'itip_cancel', 'event_id', v_event_id)::text);

    RETURN jsonb_build_object('eventId', v_event_id::TEXT, 'cancelled', TRUE);
  END IF;

  -- iMIP (SMTP) path: the organizer cancelled the meeting (organizer authority is
  -- verified by the transport and worker before this is invoked). EVERY local copy of this UID
  -- that shares the SAME organizer_email — the organizer's and each attendee's —
  -- belongs to the cancelled meeting. Cancel them ALL and push per mailbox. The old
  -- `LIMIT 1` without ORDER BY cancelled an arbitrary storage-order copy, leaving the
  -- others active (e.g. cancelled for the organizer but not the invitees).
  --
  -- Scope by organizer_email: a UID is only globally unique by RFC convention, not by
  -- DB constraint across tenants, so an unrelated event in another org that collides
  -- on UID must NOT be cancelled. Legitimate attendee copies all carry the meeting's
  -- organizer_email, so the real blast radius is unchanged; a colliding event with a
  -- different organizer is left untouched. The organizer is mandatory here.
  --
  -- Round 4 additionally bounds the sweep by the SIGNER's tenant domain: only copies
  -- whose calendar owner mailbox belongs to p_signer_domain are cancellable, so a
  -- signer trusted via one tenant's evidence (S/MIME anchors / DKIM key / SPF) can
  -- never cancel another tenant's copies, whatever uid+organizer pair they carry.
  IF p_organizer_email IS NULL THEN
    RAISE EXCEPTION 'iMIP CANCEL requires the verified organizer email'
      USING ERRCODE = 'BZ002',
            HINT = jsonb_build_object('type', 'invalidArguments', 'uid', p_uid)::TEXT;
  END IF;

  -- Tenant binding (round 4): the signer's trust domain bounds the sweep.
  -- Without it, evidence authenticated under one tenant's trust pool (its
  -- S/MIME anchors, its DKIM key) authorizes cancelling copies owned by every
  -- other tenant that happens to share the uid+organizer pair.
  IF p_signer_domain IS NULL THEN
    RAISE EXCEPTION 'iMIP CANCEL requires the authenticated signer domain'
      USING ERRCODE = 'BZ002',
            HINT = jsonb_build_object('type', 'invalidArguments', 'uid', p_uid)::TEXT;
  END IF;

  IF p_sequence IS NULL OR p_sequence NOT BETWEEN 0 AND 2147483646 THEN
    RETURN jsonb_build_object('ignored', true, 'reason', 'invalid_sequence');
  END IF;
  SELECT array_agg(DISTINCT c.mailbox_id ORDER BY c.mailbox_id),
         array_agg(DISTINCT c.id ORDER BY c.id),
         array_agg(ce.id ORDER BY ce.id)
    INTO v_mailbox_ids, v_calendar_ids, v_event_ids
  FROM calendar_events ce
  JOIN calendars c ON c.id = ce.calendar_id
  JOIN mailboxes mb ON mb.id = c.mailbox_id
  JOIN domains d ON d.id = mb.domain_id
  WHERE ce.uid = p_uid
    AND lower(ce.organizer_email) = lower(p_organizer_email)
    AND lower(d.name) = lower(p_signer_domain)
    AND ce.status <> 'cancelled';

  IF v_event_ids IS NULL THEN
    RETURN jsonb_build_object('type', 'notFound', 'description', 'No matching event for UID');
  END IF;

  -- No source event lock precedes the sweep. Acquire each set once in
  -- ascending order and take write locks directly for the affected events.
  PERFORM 1 FROM public.mailboxes WHERE id = ANY(v_mailbox_ids) ORDER BY id FOR KEY SHARE;
  PERFORM 1 FROM public.calendars WHERE id = ANY(v_calendar_ids) AND mailbox_id = ANY(v_mailbox_ids)
    ORDER BY id FOR NO KEY UPDATE;
  PERFORM 1 FROM public.calendar_events WHERE id = ANY(v_event_ids) AND calendar_id = ANY(v_calendar_ids)
    ORDER BY id FOR NO KEY UPDATE;

  FOR v_rec IN
    UPDATE calendar_events ce SET
      status = 'cancelled', sequence = p_sequence, jmap_state = ce.jmap_state + 1, updated_at = now(), etag = generate_etag()
    FROM calendars c
    JOIN mailboxes mb ON mb.id = c.mailbox_id
    JOIN domains d ON d.id = mb.domain_id
    WHERE c.id = ce.calendar_id
      AND ce.id = ANY(v_event_ids)
      AND c.id = ANY(v_calendar_ids) AND c.mailbox_id = ANY(v_mailbox_ids)
      AND ce.uid = p_uid
      AND lower(ce.organizer_email) = lower(p_organizer_email)
      AND lower(d.name) = lower(p_signer_domain)
      AND ce.status <> 'cancelled'
      AND ce.sequence <= p_sequence
      AND NOT EXISTS (
        SELECT 1 FROM public.calendar_events sibling
         WHERE sibling.calendar_id = ce.calendar_id AND sibling.uid = ce.uid
           AND sibling.status <> 'cancelled' AND sibling.sequence > p_sequence
      )
    RETURNING ce.id AS event_id, c.mailbox_id AS mailbox_id
  LOOP
    v_count := v_count + 1;
    v_event_id := v_rec.event_id;
    PERFORM app_notify('calendar:' || v_rec.mailbox_id,
      json_build_object('event', 'itip_cancel', 'event_id', v_rec.event_id)::text);
  END LOOP;

  IF v_count = 0 THEN
    RETURN jsonb_build_object('ignored', true, 'reason', 'stale_sequence');
  END IF;

  RETURN jsonb_build_object('eventId', v_event_id::TEXT, 'cancelled', TRUE, 'count', v_count);
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION public.calendar_process_itip_cancel(text,bigint,text,text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.calendar_process_itip_cancel(text,bigint,text,text,integer) TO setjoin_app, setjoin_worker;

-- jmap_calendar_event_send_update: re-issue an iTIP REQUEST for an existing meeting.
-- Bumps SEQUENCE (so attendees' clients treat it as an update, not a duplicate), bumps
-- the event jmap_state, and returns the calendar_send_invite payload for the Go gateway
-- to enqueue as an iMIP REQUEST. Ownership (R1/R3): the event must belong to
-- p_mailbox_id (= the calendar's mailbox_id), else BZ001. Non-meetings return notMeeting
-- without any mutation.
CREATE OR REPLACE FUNCTION jmap_calendar_event_send_update(
  p_mailbox_id BIGINT,
  p_event_id   BIGINT
) RETURNS JSONB AS $$
DECLARE
  v_calendar_id BIGINT;
  v_event       RECORD;
  v_payload     JSONB;
BEGIN
  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;

  -- notify_calendar_state writes the calendar, so acquire its write lock first.
  SELECT c.id INTO v_calendar_id
  FROM calendars c
  JOIN calendar_events ce ON ce.calendar_id = c.id
  WHERE ce.id = p_event_id AND c.mailbox_id = p_mailbox_id
  FOR NO KEY UPDATE OF c;

  IF FOUND THEN
    SELECT * INTO v_event FROM calendar_events
    WHERE id = p_event_id AND calendar_id = v_calendar_id
    FOR NO KEY UPDATE;
  END IF;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Event not found in this account'
      USING ERRCODE = 'BZ001',
            HINT = '{"type":"forbidden","event_id":"' || p_event_id || '"}';
  END IF;

  IF NOT v_event.is_meeting THEN
    RETURN jsonb_build_object('type', 'notMeeting',
      'description', 'Event is not a meeting');
  END IF;

  UPDATE calendar_events SET
    sequence   = sequence + 1,
    jmap_state = jmap_state + 1,
    updated_at = now(),
    etag       = generate_etag()
  WHERE id = p_event_id AND calendar_id = v_event.calendar_id;

  -- The locked calendar belongs to p_mailbox_id.
  PERFORM notify_calendar_state(p_mailbox_id, p_event_id, v_calendar_id, 'event_updated');

  -- calendar_send_invite builds the iTIP REQUEST payload (with the now-bumped sequence,
  -- attendees, organizer). It returns notMeeting / noRecipients shapes too; pass through.
  v_payload := calendar_send_invite(p_event_id, v_event.organizer_email, p_mailbox_id);

  RETURN v_payload;
END;
$$ LANGUAGE plpgsql;

-- jmap_calendar_event_counter: an INVITEE proposes new times to the organizer (outbound
-- iTIP COUNTER — RFC 5546 §3.2.7). The reply-direction twin of calendar_send_invite: it
-- returns a payload the gateway serializes as a COUNTER iMIP (attendee→organizer), but is
-- NON-MUTATING — a counter is only a proposal, so the invitee's own copy (sequence /
-- jmap_state / etag / attendee status) is NOT touched. It changes only if the organizer
-- later accepts the counter (that inbound path is deferred — ProcessITIP default-warns on
-- COUNTER today).
--
-- Ownership (R1/R3): the event must be a copy on THIS mailbox's calendar (the invitee's own
-- copy), else BZ001 — same code + shape as jmap_calendar_event_send_update. Gate: only an
-- actual attendee of the event may counter (else BZ002 forbidden). start/end are the PROPOSED
-- times; they ride the payload untouched and become the wire DTSTART/DTEND. Attendee display
-- name comes from the STORED event_attendees row (not trusted from the client) unless the
-- gateway supplies one.
CREATE OR REPLACE FUNCTION jmap_calendar_event_counter(
  p_mailbox_id     BIGINT,
  p_event_id       BIGINT,
  p_start          TIMESTAMPTZ,
  p_end            TIMESTAMPTZ,
  p_attendee_email TEXT,
  p_attendee_name  TEXT DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_event    RECORD;
  v_att_name TEXT;
BEGIN
  SELECT ce.*, c.mailbox_id AS cal_mailbox_id INTO v_event
  FROM calendar_events ce
  JOIN calendars c ON c.id = ce.calendar_id
  WHERE ce.id = p_event_id AND c.mailbox_id = p_mailbox_id;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Event not found in this account'
      USING ERRCODE = 'BZ001',
            HINT = '{"type":"forbidden","event_id":"' || p_event_id || '"}';
  END IF;

  -- Gate: the caller must be an actual attendee of this event to counter-propose. Also
  -- pull the stored display name so the wire ATTENDEE line has a name without trusting a
  -- client field.
  SELECT ea.name INTO v_att_name
  FROM event_attendees ea
  WHERE ea.event_id = p_event_id AND ea.email = p_attendee_email;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Not an attendee of this event' USING ERRCODE = 'BZ002';
  END IF;

  -- NON-MUTATING: no sequence / jmap_state / etag bump. The proposal lives only in the
  -- outbound COUNTER; the invitee's stored copy stays as-is until the organizer accepts.
  RETURN jsonb_build_object(
    'uid',            v_event.uid,
    'title',          v_event.title,
    'description',    v_event.description,
    'location',       v_event.location,
    'allDay',         v_event.all_day,
    'timezone',       v_event.timezone,
    'sequence',       v_event.sequence,
    'organizerEmail', v_event.organizer_email,
    'organizerName',  v_event.organizer_name,
    'attendeeEmail',  p_attendee_email,
    'attendeeName',   COALESCE(NULLIF(p_attendee_name, ''), v_att_name, ''),
    'start',          p_start,
    'end',            p_end
  );
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/rust_smtp_imip.sql
-- Cross-tenant SMTP iMIP; no request-owned user/mailbox IDs. Gate commits the
-- rate charge before the later import, matching Go's separate statements.
-- #544 (owner-approved security fix 2026-11-05): the attendee must be the owner of
-- the mailbox the delivered envelope recipient resolves to (alias, direct mailbox
-- address or catch-all, as deliver() resolves it). The body's attendee list is
-- sender-controlled and must not pick another tenant's calendar.
DROP FUNCTION IF EXISTS rust_smtp_imip_request_gate(jsonb);
CREATE OR REPLACE FUNCTION rust_smtp_imip_request_gate(p_attendees jsonb, p_recipient text)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE v_attendee jsonb; v_user bigint; v_mailbox bigint; v_email text; v_owner bigint; v_rcpt_mailbox bigint;
BEGIN
 IF coalesce(p_recipient,'')='' THEN RETURN NULL; END IF;
 SELECT mb.id INTO v_rcpt_mailbox FROM public.mailboxes mb JOIN public.aliases a ON a.mailbox_id=mb.id
  WHERE lower(a.email)=lower(p_recipient) AND mailbox_lifecycle_delivery_mode(mb.id)<>'rejecting' LIMIT 1;
 IF v_rcpt_mailbox IS NULL THEN
  SELECT id INTO v_rcpt_mailbox FROM public.mailboxes
   WHERE lower(email)=lower(p_recipient) AND mailbox_lifecycle_delivery_mode(id)<>'rejecting' LIMIT 1;
 END IF;
 IF v_rcpt_mailbox IS NULL THEN
  SELECT mb.id INTO v_rcpt_mailbox FROM public.mailboxes mb JOIN public.domains d ON d.catch_all_mailbox_id=mb.id
   WHERE lower(d.name)=lower(split_part(p_recipient,'@',2)) AND mailbox_lifecycle_delivery_mode(mb.id)<>'rejecting' LIMIT 1;
 END IF;
 IF v_rcpt_mailbox IS NULL THEN RETURN NULL; END IF;
 SELECT user_id INTO v_owner FROM public.mailboxes WHERE id=v_rcpt_mailbox;
 IF v_owner IS NULL THEN RETURN NULL; END IF;
 FOR v_attendee IN SELECT value FROM jsonb_array_elements(p_attendees) LOOP
  v_email:=v_attendee->>'email';
  IF coalesce(v_email,'')<>'' THEN
   SELECT ri.user_id INTO v_user FROM public.resolve_identity(v_email) ri
    WHERE ri.user_id=v_owner LIMIT 1;
   EXIT WHEN v_user IS NOT NULL;
  END IF;
 END LOOP;
 IF v_user IS NULL THEN RETURN NULL; END IF;
 IF NOT rate_limit_check('itip:recipient:'||v_user,20,60) THEN RETURN NULL; END IF;
 SELECT id INTO v_mailbox FROM public.mailboxes WHERE user_id=v_user AND is_primary=TRUE LIMIT 1;
 IF v_mailbox IS NULL THEN RETURN NULL; END IF;
 RETURN jsonb_build_object('user',v_user,'mailbox',v_mailbox,'email',v_email,
   'domain',(SELECT lower(d.name) FROM public.mailboxes m JOIN public.domains d ON d.id=m.domain_id
             WHERE m.id=v_mailbox AND m.user_id=v_user));
END $$;
CREATE OR REPLACE FUNCTION rust_smtp_imip_request_apply(p_context jsonb,p_event jsonb,p_recurrence timestamptz)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
 v_user bigint;
 v_mailbox bigint;
 v_master bigint;
 v_incoming_seq integer;
 v_start timestamptz;
 v_end timestamptz;
 v_sender text := p_context->>'authenticatedSender';
 v_cal_id bigint;
 v_event_id bigint;
 v_old_state bigint;
 v_new_state bigint;
 v_rrule_err text;
 v_org_email text;
 v_org_name text;
 v_exdates timestamptz[];
 v_is_meeting boolean;
 v_attendee jsonb;
 v_att_email text;
 v_att_role text;
 v_att_status text;
BEGIN
 IF NOT public.calendar_valid_timezone(p_event->>'timeZone')
    OR coalesce(p_event->>'sequence', '0') !~ '^[0-9]{1,10}$' THEN RETURN NULL; END IF;
 IF coalesce((p_event->>'sequence')::bigint, 0) >= 2147483647 THEN RETURN NULL; END IF;
 v_incoming_seq := coalesce((p_event->>'sequence')::integer, 0);
 -- The verified address arrives separately from the parsed calendar body.
 IF p_recurrence IS NOT NULL OR v_incoming_seq > 0 OR v_sender IS NOT NULL THEN
   IF NOT public.rust_smtp_imip_sender_authorized(
      p_event->>'uid', p_event->>'organizerEmail', v_sender,
      p_recurrence IS NOT NULL, (p_context->>'mailbox')::bigint)
   THEN RETURN NULL; END IF;
 END IF;
 SELECT m.id,u.id INTO v_mailbox,v_user FROM public.mailboxes m JOIN public.users u ON u.id=m.user_id
 WHERE m.id=(p_context->>'mailbox')::bigint AND u.id=(p_context->>'user')::bigint
 AND EXISTS (SELECT 1 FROM public.resolve_identity(p_context->>'email') ri
             WHERE ri.user_id=u.id AND ri.primary_mailbox=m.id)
 AND m.is_primary=TRUE AND u.enabled AND m.enabled
 AND EXISTS (SELECT 1 FROM public.domains d WHERE d.id=m.domain_id AND lower(d.name)=p_context->>'domain')
 ORDER BY m.id FOR SHARE OF m;
 IF v_mailbox IS NULL THEN RETURN NULL; END IF;
 IF p_recurrence IS NOT NULL AND EXISTS (
    SELECT 1 FROM public.calendar_events e JOIN public.calendars c ON c.id = e.calendar_id
     WHERE c.mailbox_id = v_mailbox AND e.uid = p_event->>'uid'
 ) THEN
  SELECT ce.id, c.id INTO v_master, v_cal_id FROM public.calendar_events ce JOIN public.calendars c ON c.id=ce.calendar_id
   WHERE ce.uid=p_event->>'uid' AND c.mailbox_id=v_mailbox AND ce.recurrence_override IS NULL
     AND lower(ce.organizer_email)=lower(p_event->>'organizerEmail') AND ce.status <> 'cancelled'
   ORDER BY c.is_default DESC, ce.id LIMIT 1 FOR NO KEY UPDATE OF c;
  IF NOT FOUND THEN RETURN NULL; END IF;
  PERFORM 1 FROM public.calendar_events
   WHERE id=v_master AND calendar_id=v_cal_id AND uid=p_event->>'uid' AND recurrence_override IS NULL
     AND lower(organizer_email)=lower(p_event->>'organizerEmail') AND status <> 'cancelled'
   FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  RETURN jmap_calendar_event_set_occurrence(v_mailbox,v_master,p_recurrence,'this',
    (p_event-'uid'-'timeZone'-'recurrenceRule'-'organizerEmail'-'organizerName'-'attendees'-'exdates')
    || jsonb_build_object('timeZone',coalesce(nullif(p_event->>'timeZone',''),'UTC'))
    || jsonb_build_object('description',coalesce(p_event->>'description',''),'location',coalesce(p_event->>'location','')),
    p_explicit_sequence => v_incoming_seq, p_suppress_invite => true);
 END IF;
 -- Lock the master's calendar even if the recipient moved the invitation.
 -- On first delivery serialize creation on the default calendar instead.
 SELECT c.id, ce.id INTO v_cal_id, v_event_id
 FROM public.calendars c LEFT JOIN public.calendar_events ce
   ON ce.calendar_id=c.id AND ce.uid=p_event->>'uid' AND ce.recurrence_override IS NULL
 WHERE c.mailbox_id=v_mailbox AND (ce.id IS NOT NULL OR c.is_default)
 ORDER BY (ce.id IS NOT NULL) DESC, c.is_default DESC, c.id
 LIMIT 1 FOR NO KEY UPDATE OF c;
 v_old_state := entity_state(v_mailbox, 'CalendarEvent');
 IF v_cal_id IS NULL THEN
  RETURN jsonb_build_object(
   'accountId', v_mailbox::TEXT,
   'oldState', v_old_state::TEXT,
   'newState', v_old_state::TEXT,
   'created', '{}'::jsonb,
   'notCreated', jsonb_build_object('k1', jsonb_build_object('type','invalidArguments','description','No default calendar'))
  );
 END IF;

 -- Recheck after locking: a concurrent initial delivery may have just committed.
 -- A known UID must never fall through to creation, even on organizer mismatch.
 IF v_event_id IS NOT NULL OR EXISTS (
   SELECT 1 FROM public.calendar_events e JOIN public.calendars c ON c.id=e.calendar_id
    WHERE c.mailbox_id=v_mailbox AND e.uid=p_event->>'uid'
 ) THEN
   IF p_recurrence IS NOT NULL OR v_incoming_seq = 0 THEN RETURN NULL; END IF;
   SELECT ce.id INTO v_master FROM public.calendar_events ce
    JOIN public.calendars c ON c.id=ce.calendar_id
    WHERE c.mailbox_id=v_mailbox AND c.id=v_cal_id AND ce.uid=p_event->>'uid'
      AND (v_event_id IS NULL OR ce.id=v_event_id)
      AND ce.recurrence_override IS NULL AND ce.component_type='VEVENT'
      AND lower(ce.organizer_email)=lower(p_event->>'organizerEmail')
      AND ce.status <> 'cancelled' AND ce.sequence < v_incoming_seq
    FOR UPDATE OF ce;
   IF NOT FOUND THEN RETURN NULL; END IF;
 ELSIF p_recurrence IS NOT NULL THEN
   -- A first authenticated RECURRENCE-ID is one standalone meeting.
   p_event := p_event - 'recurrenceRule' - 'exdates';
 END IF;
 v_rrule_err := validate_rrule(p_event->>'recurrenceRule');
 IF v_rrule_err IS NOT NULL THEN
  RETURN jsonb_build_object(
   'accountId', v_mailbox::TEXT,
   'oldState', v_old_state::TEXT,
   'newState', v_old_state::TEXT,
   'created', '{}'::jsonb,
   'notCreated', jsonb_build_object('k1', jsonb_build_object('type','invalidArguments','description',v_rrule_err))
  );
 END IF;

 -- #325: preserve organizer, attendees, is_meeting, and EXDATE from iMIP REQUEST.
 v_org_email := NULLIF(btrim(p_event->>'organizerEmail'), '');
 v_org_name := NULLIF(btrim(p_event->>'organizerName'), '');
 IF jsonb_typeof(p_event->'exdates') = 'array' AND jsonb_array_length(p_event->'exdates') > 0 THEN
  SELECT array_agg(elem::timestamptz) INTO v_exdates
   FROM jsonb_array_elements_text(p_event->'exdates') AS elem;
 END IF;
 IF v_master IS NOT NULL THEN
  -- The SMTP timestamp encoder uses year one for a missing instant.
  v_start := (p_event->>'start')::timestamptz;
  v_end := (p_event->>'end')::timestamptz;
  IF (v_start > timestamptz '0001-01-01 00:00:00+00' AND v_end > v_start) IS NOT TRUE THEN
    RETURN NULL;
  END IF;
  -- SMTP supplies a tentative status for new invitations. Keep the recipient's
  -- response, attendee rows and exclusions backing cancellations or overrides.
  UPDATE public.calendar_events ce SET
    title = coalesce(p_event->>'title', ce.title),
    description = p_event->>'description',
    location = p_event->>'location',
    start_at = v_start,
    end_at = v_end,
    all_day = coalesce((p_event->>'isAllDay')::boolean, ce.all_day),
    timezone = coalesce(nullif(p_event->>'timeZone',''), 'UTC'),
    rrule = coalesce(p_event->>'recurrenceRule', ce.rrule),
    exdate = CASE WHEN v_exdates IS NULL THEN ce.exdate ELSE
      (SELECT array_agg(DISTINCT d ORDER BY d) FROM unnest(ce.exdate || v_exdates) AS d) END,
    organizer_name = coalesce(v_org_name, ce.organizer_name),
    sequence = v_incoming_seq, etag = generate_etag(),
    jmap_state = ce.jmap_state + 1, updated_at = now()
  FROM public.calendars c
  WHERE ce.id=v_master AND ce.calendar_id=v_cal_id AND c.id=ce.calendar_id AND c.mailbox_id=v_mailbox
    AND ce.uid=p_event->>'uid' AND ce.recurrence_override IS NULL
    AND lower(ce.organizer_email)=lower(p_event->>'organizerEmail')
    AND ce.status <> 'cancelled' AND ce.sequence < v_incoming_seq;
  IF NOT FOUND THEN RETURN NULL; END IF;

  INSERT INTO public.mailbox_audit_log(mailbox_id, actor_user_id, action, details)
  VALUES (v_mailbox, NULL, 'calendar_master_updated', jsonb_build_object(
    'calendarId', v_cal_id, 'masterId', v_master, 'sequence', v_incoming_seq));
  PERFORM notify_calendar_state(v_mailbox, v_master, v_cal_id, 'event_updated');
  v_new_state := entity_state(v_mailbox, 'CalendarEvent');
  RETURN jsonb_build_object('accountId', v_mailbox::text, 'oldState', v_old_state::text,
    'newState', v_new_state::text, 'updated', jsonb_build_array(v_master),
    'notUpdated', '{}'::jsonb, 'invitePayload', NULL);
 END IF;

 v_is_meeting := (v_org_email IS NOT NULL)
  OR (jsonb_typeof(p_event->'attendees') = 'array' AND jsonb_array_length(p_event->'attendees') > 0);

 INSERT INTO public.calendar_events (
  calendar_id, uid, title, description, location,
  start_at, end_at, all_day, timezone, status, transp, classification,
  rrule, exdate, is_meeting, organizer_email, organizer_name, sequence, etag, jmap_state
 ) VALUES (
  v_cal_id,
  coalesce(p_event->>'uid', gen_random_uuid()::TEXT),
  coalesce(p_event->>'title', 'Untitled'),
  p_event->>'description',
  p_event->>'location',
  coalesce((p_event->>'start')::TIMESTAMPTZ, now()),
  coalesce((p_event->>'end')::TIMESTAMPTZ, now() + interval '1 hour'),
  coalesce((p_event->>'isAllDay')::BOOL, FALSE),
  -- A UTC wire value has no TZID. Persist a valid zone for new imports.
  coalesce(nullif(p_event->>'timeZone', ''), 'UTC'),
  coalesce(p_event->>'status', 'tentative'),
  'OPAQUE',
  'PUBLIC',
  p_event->>'recurrenceRule',
  v_exdates,
  v_is_meeting,
  v_org_email,
  v_org_name,
  v_incoming_seq,
  generate_etag(),
  (SELECT coalesce(MAX(ce2.jmap_state), 0) + 1
     FROM public.calendar_events ce2
     JOIN public.calendars c2 ON c2.id = ce2.calendar_id
    WHERE c2.mailbox_id = v_mailbox)
 ) RETURNING id INTO v_event_id;

 IF jsonb_typeof(p_event->'attendees') = 'array' THEN
  FOR v_attendee IN SELECT * FROM jsonb_array_elements(p_event->'attendees')
  LOOP
   v_att_email := NULLIF(btrim(v_attendee->>'email'), '');
   IF v_att_email IS NULL THEN CONTINUE; END IF;
   v_att_role := CASE lower(coalesce(v_attendee->>'role', ''))
    WHEN 'organizer' THEN 'organizer'
    WHEN 'optional' THEN 'optional'
    WHEN 'resource' THEN 'resource'
    ELSE 'required'
   END;
   v_att_status := CASE lower(coalesce(v_attendee->>'participationStatus', ''))
    WHEN 'accepted' THEN 'accepted'
    WHEN 'declined' THEN 'declined'
    WHEN 'tentative' THEN 'tentative'
    ELSE 'needs-action'
   END;
   INSERT INTO public.event_attendees (event_id, email, name, role, status, rsvp)
   VALUES (
    v_event_id,
    v_att_email,
    coalesce(v_attendee->>'name', ''),
    v_att_role,
    v_att_status,
    coalesce((v_attendee->>'expectReply')::BOOL, TRUE)
   ) ON CONFLICT (event_id, lower(email)) DO NOTHING;
  END LOOP;
 END IF;

 PERFORM notify_calendar_state(v_mailbox, v_event_id, v_cal_id, 'event_created');
 v_new_state := entity_state(v_mailbox, 'CalendarEvent');

 RETURN jsonb_build_object(
  'accountId', v_mailbox::TEXT,
  'oldState', v_old_state::TEXT,
  'newState', v_new_state::TEXT,
  'created', jsonb_build_object('k1', v_event_id::TEXT),
  'notCreated', '{}'::jsonb
 );
END $$;
ALTER FUNCTION rust_smtp_imip_request_apply(jsonb,jsonb,timestamptz) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION rust_smtp_imip_request_apply(jsonb,jsonb,timestamptz) FROM PUBLIC,setjoin_app;
GRANT EXECUTE ON FUNCTION rust_smtp_imip_request_apply(jsonb,jsonb,timestamptz) TO setjoin_worker;

ALTER FUNCTION rust_smtp_imip_request_gate(jsonb,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION rust_smtp_imip_request_gate(jsonb,text) FROM PUBLIC,setjoin_app;
GRANT EXECUTE ON FUNCTION rust_smtp_imip_request_gate(jsonb,text) TO setjoin_worker;

-- The transport wrapper below verifies organizer or authorized SENT-BY. Re-prove the target under
-- that same organizer and recipient mailbox, locking it through the mutation.
CREATE OR REPLACE FUNCTION rust_smtp_imip_cancel_occurrence(p_uid text,p_mailbox_id bigint,p_organizer text,p_recurrence timestamptz,p_sequence integer)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE v_master bigint; v_cal_id bigint;
BEGIN
 PERFORM 1 FROM public.mailboxes WHERE id=p_mailbox_id FOR KEY SHARE;
 SELECT ce.id, ce.calendar_id INTO v_master, v_cal_id
  FROM public.calendar_events ce JOIN public.calendars c ON c.id=ce.calendar_id
  WHERE ce.uid=p_uid AND c.mailbox_id=p_mailbox_id AND ce.recurrence_override IS NULL
  AND lower(ce.organizer_email)=lower(p_organizer) LIMIT 1;
 IF v_master IS NULL THEN RETURN NULL; END IF;
 PERFORM 1 FROM public.calendars WHERE id=v_cal_id AND mailbox_id=p_mailbox_id FOR NO KEY UPDATE;
 IF NOT FOUND THEN RETURN NULL; END IF;
 PERFORM 1 FROM public.calendar_events
  WHERE id=v_master AND calendar_id=v_cal_id AND uid=p_uid
    AND recurrence_override IS NULL AND lower(organizer_email)=lower(p_organizer)
  FOR UPDATE;
 IF NOT FOUND THEN RETURN NULL; END IF;
 RETURN jmap_calendar_event_set_occurrence(p_mailbox_id,v_master,p_recurrence,'this','{"excluded":true}'::jsonb,
   p_explicit_sequence => coalesce(p_sequence, 0), p_suppress_invite => true);
END $$;
ALTER FUNCTION rust_smtp_imip_cancel_occurrence(text,bigint,text,timestamptz,integer) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION rust_smtp_imip_cancel_occurrence(text,bigint,text,timestamptz,integer) FROM PUBLIC,setjoin_app;
GRANT EXECUTE ON FUNCTION rust_smtp_imip_cancel_occurrence(text,bigint,text,timestamptz,integer) TO setjoin_worker;

-- Older transports omitted SEQUENCE (RFC default zero).
CREATE OR REPLACE FUNCTION rust_smtp_imip_cancel_occurrence(p_uid text,p_mailbox_id bigint,p_organizer text,p_recurrence timestamptz)
RETURNS jsonb LANGUAGE sql VOLATILE AS $$
 SELECT public.rust_smtp_imip_cancel_occurrence(p_uid,p_mailbox_id,p_organizer,p_recurrence,0);
$$;
ALTER FUNCTION rust_smtp_imip_cancel_occurrence(text,bigint,text,timestamptz) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION rust_smtp_imip_cancel_occurrence(text,bigint,text,timestamptz) FROM PUBLIC,setjoin_app;
GRANT EXECUTE ON FUNCTION rust_smtp_imip_cancel_occurrence(text,bigint,text,timestamptz) TO setjoin_worker;

-- Source: sql/reducers/chat_message.sql
-- chat_message.sql: message mutation + read reducers (Pillar A1 Task 5).
--
-- Producers: chat_message_send, chat_message_edit, chat_message_delete,
-- chat_message_to_json (single-source row projection, message_to_jmap_email
-- pattern — list/thread/since all build off the SAME jsonb shape so the
-- reactions/mentionsMe/replyCount aggregates can never drift between them),
-- chat_messages_list, chat_thread_list, chat_messages_since. A3 QoL Task 10
-- widens chat_messages_list with an optional p_around_seq — the
-- jump-to-message substrate consumed by search hits/pins/saves/My-Threads
-- click-throughs (see the function's own comment below); it adds no new BZ
-- code (same BZ163 membership guard as every other read here).
--
-- BZ block (chat = BZ160-BZ175, this file's slice): BZ163 not a channel
-- member, BZ164 post restricted to admins (announcement channel), BZ165
-- invalid thread parent (missing / other channel / soft-deleted — one code,
-- all three shapes, no oracle on WHY), BZ166 @channel/@all restricted to
-- owner/admin UNLESS the channel's broadcast_permission = 'all' (V122,
-- Pillar A3 QoL Task 8 — chat_channel_update flips it, BZ161-gated there),
-- BZ167 edit/delete forbidden (non-author, non-owner/admin,
-- the acting user no longer a channel member, the message already deleted
-- (no double-delete), OR the message id doesn't exist — one code for all
-- of these so a client can't probe for the existence of a message it can't
-- otherwise see, or distinguish "removed from channel" from "not the
-- author"), BZ168 message body empty or over the 64KiB cap (NOT raised when
-- attachments are present — Chat A2 Task 3, Design decision D2 "attachment-
-- only messages are legal"), BZ171 mutation (send/edit/delete) attempted
-- against an archived channel — archive is read-only (Task 4 interface,
-- grill Q6b, decision-audit row 24). Chat A2 Task 3 adds BZ172 (attachment
-- payload invalid: bad shape/name or over the 8-per-message cap) and BZ173
-- (attachments attempted while feature.drive is OFF — reducer-level
-- defense; the route gate is primary). BZ144/BZ148 (chunk-claim anti-oracle,
-- quota) surface unchanged through drive_file_put_version; BZ260
-- (opaque name-unavailable collision) is caught and auto-suffixed, never
-- surfaced. Chat A3
-- QoL Task 6 adds BZ178 (voice message durationMs over the 300000ms cap).
-- Task 3 (pin/save) adds no new codes here — chat_message_to_json gains a
-- 'pinned' projection field read from chat_pin.sql's chat_message_pins.
--
-- A3.5 Task 2 — mobile-push enqueue: chat_message_send unconditionally writes ONE
-- chat_push_intents row per message (V124; feature.chat_push retired in V311).
-- Per-member fan-out + the notif_level/DND gate
-- (chat_push_should_notify, sql/reducers/chat_push_should_notify.sql) are
-- the pushjobs worker's job at drain time, not this reducer's.
--
-- A4a Task 10 — per-user send rate limit: chat_message_send raises BZ196
-- (own standalone registration, NOT part of the BZ160-175 A1/A2 slice above)
-- when system_config['chat.send_rate_per_minute'] (default 60, 0=disabled)
-- is exceeded in the current minute window (chat_send_counters, V126 §H).
-- Deliberately NOT gated on feature.chat_compliance — abuse control, ships
-- live to every deployment on merge, independently revertable.
--
-- Pillar C1 Task 2 — outbound chat<->federation bridge: chat_message_send
-- raises BZ206 (own standalone registration, like BZ196 above) when the
-- target is a federated DM (chat_channels.federated_peer_domain IS NOT
-- NULL, V139) and EITHER feature.federation is OFF OR the body exceeds the
-- 64KiB cap — both checked BEFORE the generic BZ168/BZ173 guards so a
-- federated-compose client gets the federation-specific code. On success,
-- the local chat_messages write is followed, in the SAME transaction, by
-- one federation_enqueue call (federation_dm_ensure.sql creates the
-- channel; federation_enqueue.sql, C0, is the outbox writer).
--
-- Pillar C1 Task 3 — user-facing surface: chat_message_to_json projects
-- federatedSenderAddr/deliveredAt/spamQuarantined (all V139 columns, all
-- NULL/false on an ordinary message) plus authorId, which reads NULL for a
-- federated inbound row (Task 4 is the reducer that writes one; this file
-- only projects the shape).
--

-- App-level-primary (ARCH-006): every reducer here scopes membership/
-- authorship via a direct SELECT, not the chat_member_role() DEFINER helper
-- (that helper exists solely for the latent FORCE-RLS policy).
--
-- Seq rail (the load-bearing invariant): send/edit/delete ALL bump the
-- channel's change_seq under its row lock and re-stamp the affected row's
-- seq. Because that UPDATE...RETURNING serializes on the channel row, seq
-- order == commit order for every mutation kind — a reconnecting client's
-- chat_messages_since(seq) replay can never skip a late-committing row, and
-- editing/deleting an old message re-surfaces it at the FRONT of a replay
-- instead of leaving a stale copy behind (chat_seq_cursor.pg is the pinning
-- test for this).
--
-- Chat A2 Task 3 — attachments land ATOMICALLY inside chat_message_send:
-- message row first (chat_message_attachments.message_id is NOT NULL —
-- Eng L1), then chat_space_ensure (lazy per-channel space, first attachment
-- provisions it), then one drive_node_create + drive_file_put_version per
-- attachment, then the link row. No separate land-then-send API exists, so
-- the only way a send can fail partway is a RAISE from deep inside this
-- call — and because the whole thing runs as one statement/transaction, that
-- unwinds the message insert and the seq bump too: an unsent message never
-- orphans a chat_message_attachments row (plan's atomicity invariant).
--
-- A3 Task 6 — msg_type/payload send seam: p_msg_type/p_payload widen every
-- structured-message kind (voice today, poll in Task 9) through the SAME
-- send/projection path attachments already use, instead of a bespoke insert
-- per kind. Voice = msg_type='voice' + payload {durationMs} + one audio/*
-- attachment on the A2 rail above; BZ178 caps durationMs at 300000ms (5 min).
-- The attachment BYTE-SIZE ceiling is deliberately NOT re-implemented here —
-- it already rides drive_file_put_version's own BZ148 quota/upload_max_bytes
-- check in the attachment loop above, for every attachment kind including
-- audio (ponytail: one size gate, not two).
--
-- Pillar C1 Task 2 — the outbound chat<->federation bridge: when the target
-- channel is a federated DM (chat_channels.federated_peer_domain IS NOT
-- NULL, V139), a send ALSO enqueues an outbound stanza in the SAME
-- transaction as the local chat_messages write (federation_enqueue, C0 —
-- EXECUTE-granted to setjoin_app via apply_worker_ownership, so this
-- invoker-rights reducer can call it directly). Two federation-specific
-- guards run BEFORE the generic BZ168 body checks below — via an early,
-- membership-independent peek at the target channel's federated_peer_domain
-- (chat_channels_read's policy already admits it: a federated channel's sole
-- member is always its own creator, so a legitimate caller can always see
-- their own channel; an illegitimate caller targeting someone else's
-- federated channel id sees zero rows here and falls through unharmed to
-- the ordinary BZ163 membership check below — no oracle, no bypass) — both
-- raise BZ206, NOT the generic BZ168/BZ173, so a federated-compose client
-- can tell "this failed because of federation" apart from "invalid in
-- general": (a) feature.federation OFF (the BZ173 toggle-refuse pattern —
-- never a silent queue) and (b) body over the SAME 64KiB cap the inbound
-- applier (Task 4) treats as poison — mirrored here so a compliant local
-- sender can't author a message the peer would silently discard (a
-- self-poison that would falsely tick "delivered").
--
-- Pillar C2 Task 3 — the room arm, a three-way split on the same choke
-- point: v_room_id/v_room_removed (chat_channels.federated_room_id/
-- federated_room_removed_at, V140) let this reducer tell a DM channel
-- (v_fed_domain set, v_room_id NULL) apart from a room channel (v_room_id
-- set, either shape). BZ213 = the kicked/closed-mirror send refusal (a
-- spoke whose federated_room_removed_at is set is archive-read-only — the
-- Q3/Q9 machinery, enforced here, not just in the UI). BZ212 = the Q11
-- content-scope refusal — attachments and non-'text' msg_type cannot
-- propagate to a federated room, so they're refused at send rather than
-- silently desyncing every member org's copy. The enqueue arm below is a
-- three-way split: DM unchanged, SPOKE enqueues one user-initiated frame to
-- the bound hub, HUB fans the same send out to the whole roster via
-- federation_room_fanout (the local land already happened above — this is
-- purely the relay leg).
DROP FUNCTION IF EXISTS chat_message_send(bigint,bigint,text,bigint,bigint[],text,jsonb);
-- audit: EXEMPT user-content chat message mutation outside WP3 admin/governance MUST classes
CREATE OR REPLACE FUNCTION chat_message_send(
    p_user_id bigint, p_channel_id bigint, p_body text,
    p_parent_id bigint DEFAULT NULL, p_mentions bigint[] DEFAULT '{}',
    p_broadcast text DEFAULT NULL, p_attachments jsonb DEFAULT '[]',
    p_msg_type text DEFAULT 'text', p_payload jsonb DEFAULT NULL
) RETURNS jsonb AS $$
DECLARE
    v_role      text;
    v_can_post  boolean;
    v_history_floor bigint;
    v_joined_at timestamptz;
    v_post      text;
    v_archived  boolean;
    v_seq       bigint;
    v_id        bigint;
    v_natt      int;
    v_att       jsonb;
    v_space_id  bigint;
    v_ord       int := 0;
    v_base      text;
    v_ext       text;
    v_candidate text;
    v_suffix    int;
    v_node_id   bigint;
    v_put       jsonb;
    v_msg_type  text;
    v_broadcast_perm text;
    v_rate      int;
    v_sent      int;
    v_fed_domain text;
    v_fed_remote text;
    v_room_id      text;
    v_room_removed timestamptz;
    v_channel_kind text;
    v_rec          record;
    v_payload      jsonb;
BEGIN
    PERFORM guest_require_active(p_user_id);  -- BZ219 belt (no-op for members)
    v_msg_type := COALESCE(p_msg_type, 'text');
    -- C2 Task 1 (V140 msg_type widening — the forge guard the widening
    -- requires): 'system' is reserved for the federation applier's own
    -- LOCAL gap-marker insert (Q9 coverage epochs, Task 5) — never a
    -- user-settable value. Without this refusal, V140's widened CHECK would
    -- let any user forge a 'system' row through the ordinary send path.
    -- Runs for EVERY channel, federated or not.
    IF v_msg_type = 'system' THEN
        RAISE EXCEPTION 'msg_type ''system'' is reserved for federation gap markers'
            USING ERRCODE='BZ168', HINT='{"type":"invalidArguments","detail":"msg_type ''system'' is not user-settable"}';
    END IF;
    -- C1 Task 2 / C2 Task 3: federation branch guards run FIRST, ahead of
    -- the generic BZ168 body checks below, so a federated channel's
    -- oversized/toggle-off/closed-room/wrong-content send surfaces a
    -- federation-specific code instead. v_room_id/v_room_removed cover BOTH
    -- room shapes (hub: federated_peer_domain NULL; spoke mirror:
    -- federated_peer_domain = the bound hub) — a spoke mirror carries BOTH
    -- v_fed_domain and v_room_id, so the toggle/body checks below fire off
    -- either condition alone (harmlessly redundant for a spoke send).
    SELECT federated_peer_domain, federated_remote_id, federated_room_id, federated_room_removed_at
      INTO v_fed_domain, v_fed_remote, v_room_id, v_room_removed
      FROM chat_channels WHERE id = p_channel_id;
    IF v_fed_domain IS NOT NULL OR v_room_id IS NOT NULL THEN
        IF NOT COALESCE((SELECT enabled FROM feature_toggles WHERE key = 'feature.federation'), FALSE) THEN
            RAISE EXCEPTION 'federated messaging unavailable (feature.federation is disabled)'
                USING ERRCODE='BZ206', HINT='{"type":"forbidden","detail":"feature.federation is disabled"}';
        END IF;
        -- BZ213: the kicked/closed-mirror choke, enforced at the send
        -- checkpoint (Q3/Q9's advisory reuses the SAME field) — never just
        -- a UI affordance. A hub channel never carries removed_at (only
        -- Task 5's spoke applier ever sets it), so this only ever fires for
        -- a spoke mirror.
        IF v_room_removed IS NOT NULL THEN
            RAISE EXCEPTION 'this federated room was closed (kicked or revoked) — archive-read-only'
                USING ERRCODE='BZ213', HINT='{"type":"forbidden","detail":"federated room removed/closed"}';
        END IF;
        IF p_body IS NOT NULL AND octet_length(p_body) > 65536 THEN
            RAISE EXCEPTION 'federated message body over 64KiB'
                USING ERRCODE='BZ206',
                      HINT='{"type":"invalidArguments","detail":"federated messages are capped at 64KiB, mirroring the inbound poison cap"}';
        END IF;
        -- BZ212 (Q11 content scope): a federated room propagates plain text
        -- messages only — an attachment or a non-'text' msg_type (poll/
        -- voice/call/etc.) could never propagate to the other member orgs'
        -- copies, structurally desyncing them. DM sends are unaffected
        -- (v_room_id IS NULL there). Computed inline (not v_natt, which is
        -- assigned further below) since this guard runs first.
        IF v_room_id IS NOT NULL AND (
             jsonb_array_length(COALESCE(p_attachments, '[]'::jsonb)) > 0
             OR v_msg_type <> 'text') THEN
            RAISE EXCEPTION 'federated rooms carry plain text messages only'
                USING ERRCODE='BZ212',
                      HINT='{"type":"invalidArguments","detail":"attachments and non-text msg_type cannot propagate to a federated room"}';
        END IF;
    END IF;
    -- BZ178: voice cap. A missing/non-numeric durationMs is left for the
    -- caller's own reducer (Task 9's poll wrapper, a future voice route) to
    -- shape-validate — this is strictly the numeric cap, same posture as
    -- BZ172's "cap first, shape second" split.
    IF v_msg_type = 'voice' AND jsonb_typeof(p_payload -> 'durationMs') = 'number'
       AND (p_payload ->> 'durationMs')::numeric > 300000 THEN
        RAISE EXCEPTION 'voice message exceeds the 5-minute (300000ms) cap'
            USING ERRCODE='BZ178', HINT='{"type":"invalidArguments","detail":"voice messages are capped at 300000ms"}';
    END IF;
    v_natt := jsonb_array_length(COALESCE(p_attachments, '[]'::jsonb));
    -- attachment-only messages are legal (Design C2/D2): empty/whitespace
    -- body is fine iff at least one attachment rides along.
    IF v_natt = 0 AND coalesce(btrim(p_body), '') = '' THEN
        RAISE EXCEPTION 'message body empty or over 64KiB'
            USING ERRCODE='BZ168', HINT='{"type":"invalidArguments"}';
    END IF;
    IF p_body IS NOT NULL AND octet_length(p_body) > 65536 THEN
        RAISE EXCEPTION 'message body empty or over 64KiB'
            USING ERRCODE='BZ168', HINT='{"type":"invalidArguments"}';
    END IF;
    -- BZ172: cap + basic shape (per-item deep manifest validation is
    -- drive_file_put_version's own BZ141 job — not duplicated here).
    IF v_natt > 8 THEN
        RAISE EXCEPTION 'too many attachments (max 8 per message)'
            USING ERRCODE='BZ172', HINT='{"type":"invalidArguments","detail":"max 8 attachments per message"}';
    END IF;
    IF v_natt > 0 AND EXISTS (
         SELECT 1 FROM jsonb_array_elements(p_attachments) a
          WHERE jsonb_typeof(a) <> 'object'
             OR NULLIF(btrim(a->>'sha256'), '') IS NULL
             OR NULLIF(btrim(a->>'name'), '') IS NULL
             OR (a->>'size') IS NULL OR (a->>'size')::bigint < 0
             OR jsonb_typeof(COALESCE(a->'manifest', '[]'::jsonb)) <> 'array') THEN
        RAISE EXCEPTION 'invalid attachment payload'
            USING ERRCODE='BZ172', HINT='{"type":"invalidArguments","detail":"bad attachment name/size/manifest"}';
    END IF;
    SELECT m.role, m.can_post, m.history_floor_seq, m.joined_at,
           c.post_permission, c.is_archived, c.broadcast_permission, c.kind
      INTO v_role, v_can_post, v_history_floor, v_joined_at,
           v_post, v_archived, v_broadcast_perm, v_channel_kind
      FROM chat_channel_members m JOIN chat_channels c ON c.id = m.channel_id
     WHERE m.channel_id = p_channel_id AND m.user_id = p_user_id;
    IF v_role IS NULL THEN
        RAISE EXCEPTION 'not a member of channel %', p_channel_id
            USING ERRCODE='BZ163', HINT='{"type":"forbidden"}';
    END IF;
    -- Guest G2: NULL is legacy-member inheritance only. A pre-V145 guest
    -- membership has no trustworthy posting snapshot, so it fails closed;
    -- ordinary members retain the historical NULL=allowed behavior. This
    -- check precedes every send-side write (rate counter, state, message,
    -- mention, intent, and notify).
    IF v_can_post IS FALSE OR (v_can_post IS NULL AND is_guest_account(p_user_id)) THEN
        RAISE EXCEPTION 'channel membership is read-only'
            USING ERRCODE='BZ220', HINT='{"type":"forbidden","detail":"channel membership is read-only"}';
    END IF;
    -- A4a Task 10 rate limit (send.sql BZ004 genre, per-minute window).
    -- 60/min default: a hard abuse ceiling no human sustains for a minute, while
    -- leaving CJK short-burst chat (好的/收到/嗯) unimpeded — 30/min is one message
    -- every 2s sustained and a lively 讨论 with IME quick-sends crosses it.
    -- Deliberately NOT gated on feature.chat_compliance — this is abuse
    -- control, not a compliance feature, and ships live to every deployment.
    -- ponytail: single-row upsert counter; per-channel or token-bucket limits
    -- only if a real deployment outgrows the flat per-user cap.
    v_rate := COALESCE((SELECT (value #>> '{}')::int FROM system_config
                         WHERE key = 'chat.send_rate_per_minute'), 60);
    IF v_rate > 0 THEN
      INSERT INTO chat_send_counters AS c (user_id, window_start, sent_count)
      VALUES (p_user_id, date_trunc('minute', now()), 1)
      ON CONFLICT (user_id) DO UPDATE SET
        sent_count   = CASE WHEN c.window_start = date_trunc('minute', now())
                            THEN c.sent_count + 1 ELSE 1 END,
        window_start = date_trunc('minute', now())
      RETURNING sent_count INTO v_sent;
      IF v_sent > v_rate THEN
        RAISE EXCEPTION 'chat send rate exceeded'
          USING ERRCODE='BZ196',
                HINT=jsonb_build_object('type','sending_quota_exceeded',
                        'detail','per-user chat send rate',
                        'retryAfterSeconds',
                        GREATEST(1, 60 - EXTRACT(SECOND FROM now())::int))::text;
      END IF;
    END IF;
    -- archive = read-only (Task 4 interface, decision-audit row 24): no new
    -- posts once a channel is archived.
    IF v_archived THEN
        RAISE EXCEPTION 'channel % is archived (read-only)', p_channel_id
            USING ERRCODE='BZ171', HINT='{"type":"forbidden"}';
    END IF;
    IF v_post = 'admins' AND v_role NOT IN ('owner', 'admin') THEN
        RAISE EXCEPTION 'announcement channel: post restricted to admins'
            USING ERRCODE='BZ164', HINT='{"type":"forbidden"}';
    END IF;
    -- Pillar A3 QoL Task 8: the gate now reads the channel's OWN
    -- broadcast_permission (V122, default 'admins') instead of a hard-coded
    -- owner/admin-only rule — chat_channel_update lets an owner/admin flip it
    -- to 'all' so any member may @channel/@all in that specific channel.
    IF p_broadcast IS NOT NULL AND v_broadcast_perm = 'admins' AND v_role NOT IN ('owner', 'admin') THEN
        RAISE EXCEPTION '@channel/@all restricted to channel admins'
            USING ERRCODE='BZ166', HINT='{"type":"forbidden"}';
    END IF;
    -- One code for every unusable parent, including a remembered pre-floor
    -- id after a guest is removed/re-added. A caller may only create a reply
    -- to a parent they can currently read; otherwise the write itself would
    -- confirm hidden history and create a permanent covert thread edge.
    IF p_parent_id IS NOT NULL AND NOT EXISTS (
         SELECT 1 FROM chat_messages
          WHERE id = p_parent_id AND channel_id = p_channel_id AND deleted_at IS NULL
            -- GUEST_HISTORY_FLOOR: chat_message_send
            AND seq > COALESCE(v_history_floor, 0)
            AND (v_history_floor IS NULL OR created_at >= v_joined_at)) THEN
        RAISE EXCEPTION 'thread parent not in this channel (or deleted)'
            USING ERRCODE='BZ165', HINT='{"type":"invalidArguments"}';
    END IF;
    -- BZ173: reducer-level defense (route gate is primary) — membership has
    -- already been proven above, so this fires strictly after BZ163.
    IF v_natt > 0 AND NOT COALESCE(
         (SELECT enabled FROM feature_toggles WHERE key = 'feature.drive'), FALSE) THEN
        RAISE EXCEPTION 'attachments unavailable (feature.drive is disabled)'
            USING ERRCODE='BZ173', HINT='{"type":"forbidden","detail":"feature.drive is disabled"}';
    END IF;
    -- commit-ordered seq: the channel row lock serializes concurrent
    -- senders, so seq order == commit order and since(seq) can never skip a
    -- row (the raw-identity cursor provably can — review C2/F2).
    UPDATE chat_channels SET change_seq = change_seq + 1
      WHERE id = p_channel_id RETURNING change_seq INTO v_seq;
    -- Trusted-preview provenance (med-chat-unfurl-href-001): payload.preview
    -- is EXCLUSIVELY the unfurl worker's write — chat_message_unfurl_apply
    -- copying the chat_link_previews record that internal/chat/unfurl.go
    -- fetched server-side (SSRF-hardened) for the message's own URL. A
    -- sender-supplied preview used to be stored verbatim, handing every
    -- future renderer an attacker-chosen anchor href plus fully
    -- attacker-authored title/description inside the trusted enrichment
    -- chrome (an HTTPS allowlist alone would still admit forged HTTPS
    -- cards). Stripping the key here binds the rendered card to the
    -- authoritative unfurl result: title/body/image can only ever come from
    -- the server-side unfurl record, never from attacker-authored payload
    -- fields. Sanitize (not RAISE): preview is best-effort enrichment, so a
    -- forged preview degrades to a plain message, the same silent posture as
    -- every unfurl failure mode (chat_unfurl.sql) — and the jsonb_typeof
    -- guard covers the non-object payload shapes (NULL / scalar / array)
    -- that `- 'preview'` cannot delete from.
    v_payload := p_payload;
    IF jsonb_typeof(v_payload) = 'object' THEN
        v_payload := v_payload - 'preview';
    END IF;
    -- message row FIRST: chat_message_attachments.message_id is NOT NULL
    -- (Eng L1), and an attachment-only send stores '' for the body (the
    -- projection already treats '' as empty for a soft-deleted row; here
    -- it's simply the literal body of a no-caption attachment message).
    INSERT INTO chat_messages (channel_id, seq, author_id, parent_message_id, body, broadcast, msg_type, payload)
      VALUES (p_channel_id, v_seq, p_user_id, p_parent_id, COALESCE(p_body, ''), p_broadcast, v_msg_type, v_payload)
      RETURNING id INTO v_id;
    PERFORM append_chat_change(p_channel_id, v_seq, v_id, 'created');

    -- C1 Task 2 / C2 Task 3: the outbound federation enqueue, SAME
    -- transaction as the local write above — a rollback of this call
    -- unwinds both. author_id stays the local sender here (normal) —
    -- author_id=NULL/federated_sender_addr is exclusively the INBOUND shape
    -- (Task 4), never written on send. clientMsgId = this sender's own
    -- local chat_messages.id (the plan's "Identity, keys, and the one
    -- poison-proof invariant": per-sender-DB, never a global key).
    --
    -- Three-way split (a spoke mirror carries BOTH v_fed_domain and
    -- v_room_id — the DM arm below MUST exclude v_room_id or every spoke
    -- send would double-enqueue as a DM too):
    --   DM      (v_fed_domain set, v_room_id NULL)     -> one federation_enqueue
    --           to the DM peer, application/x-setjoin-chat (C1, unchanged).
    --   SPOKE   (v_room_id set, v_fed_domain set)      -> one user-initiated
    --           federation_enqueue to the bound hub, application/x-setjoin-room.
    --   HUB     (v_room_id set, v_fed_domain NULL)     -> federation_room_fanout
    --           to the whole roster (the local land above already happened;
    --           this is the relay leg), BZ205-exempt system frames.
    IF v_fed_domain IS NOT NULL AND v_room_id IS NULL THEN
        -- C1 Task 7: p_user_initiated=true — this IS the one user-facing send
        -- path (federation_room_fanout.sql's system fanout and the C0
        -- fedharness control endpoint both stay on the DEFAULT false, so the
        -- backpressure/dead-peer cap (BZ205) only ever protects a human
        -- sender, never a system frame).
        PERFORM federation_enqueue(v_fed_domain, v_id::text, 'application/x-setjoin-chat',
          jsonb_build_object(
            'fromAddr', (SELECT email FROM users WHERE id = p_user_id),
            'toAddr', v_fed_remote,
            'body', COALESCE(p_body, ''),
            'sentAt', now(),
            'clientMsgId', v_id::text),
          p_user_initiated := true);
    ELSIF v_room_id IS NOT NULL AND v_fed_domain IS NOT NULL THEN
        -- SPOKE: a single, user-initiated enqueue to the bound hub (Q9 —
        -- BZ205 protects the human; webmail surfaces the stale-hub banner
        -- on refusal, Task 7). NO originDomain in the payload — the hub
        -- stamps origin from the stream peer, never trusts the payload (Q2).
        PERFORM federation_enqueue(v_fed_domain, v_id::text, 'application/x-setjoin-room',
          jsonb_build_object(
            'op', 'message',
            'roomId', v_room_id,
            'fromAddr', (SELECT email FROM users WHERE id = p_user_id),
            'body', COALESCE(p_body, ''),
            'sentAt', now(),
            'clientMsgId', v_id::text),
          p_user_initiated := true);
    ELSIF v_room_id IS NOT NULL THEN
        -- HUB: the local chat_messages row above IS this org's own copy;
        -- fan the SAME message out to every other roster member (the fan-out
        -- stamps originDomain from the room's own hub_domain since
        -- p_origin_domain is NULL here — this is the hub's own send, not a
        -- relay of someone else's). BZ205-exempt (Q9 — system frames).
        PERFORM federation_room_fanout(v_room_id, v_id::text, 'application/x-setjoin-room',
          jsonb_build_object(
            'op', 'message',
            'roomId', v_room_id,
            'fromAddr', (SELECT email FROM users WHERE id = p_user_id),
            'body', COALESCE(p_body, ''),
            'sentAt', now(),
            'clientMsgId', v_id::text),
          NULL);
    END IF;

    IF v_natt > 0 THEN
        -- lazy per-channel space (DES-009): zero drive_space_members rows,
        -- access derives from chat_channel_members via drive_member_role.
        v_space_id := chat_space_ensure(p_user_id, p_channel_id);
        FOR v_att IN SELECT * FROM jsonb_array_elements(p_attachments) LOOP
            -- name split for the collision suffix ("report.pdf" ->
            -- "report (2).pdf"); lower()-compared uniqueness lives in the
            -- drive_nodes_live_name_uniq index (V114), enforced by
            -- drive_node_create raising the opaque BZ260 on collision.
            v_base := left(btrim(v_att->>'name'), 255);
            IF v_base ~ '\.[^./]+$' THEN
                v_ext  := substring(v_base from '\.[^./]+$');
                v_base := left(v_base, length(v_base) - length(v_ext));
            ELSE
                v_ext := '';
            END IF;
            v_candidate := v_base || v_ext;
            v_suffix := 1;
            LOOP
                BEGIN
                    -- btrim: a dotfile base ('' from '.env') or a 255+-char
                    -- truncation can leave the candidate with a leading/
                    -- trailing space, which drive_nodes' `name = btrim(name)`
                    -- CHECK rejects (BZ141) instead of BZ260 auto-suffixing.
                    v_candidate := btrim(v_candidate);
                    v_node_id := drive_node_create(p_user_id, v_space_id, NULL, 'file',
                                                    v_candidate, v_att->>'contentType');
                    EXIT;
                EXCEPTION
                    WHEN SQLSTATE 'BZ260' THEN
                        v_suffix := v_suffix + 1;
                        v_candidate := ' (' || v_suffix || ')';
                        -- cap the WHOLE candidate at 255 (drive_nodes CHECK):
                        -- truncate the base, never the suffix or extension.
                        v_candidate := left(v_base, greatest(255 - length(v_candidate) - length(v_ext), 1))
                                       || v_candidate || v_ext;
                END;
            END LOOP;
            v_put := drive_file_put_version(p_user_id, v_node_id, v_att->>'sha256',
                       (v_att->>'size')::bigint, v_att->>'contentType', NULL,
                       COALESCE(v_att->'manifest', '[]'::jsonb), NULL, 'chat', NULL);
            INSERT INTO chat_message_attachments
                (channel_id, message_id, file_node_id, version_id, filename, content_type, size_bytes, ordinal)
              VALUES (p_channel_id, v_id, v_node_id, (v_put->>'versionId')::bigint,
                      v_candidate, v_att->>'contentType', (v_att->>'size')::bigint, v_ord);
            v_ord := v_ord + 1;
        END LOOP;
    END IF;

    -- R2: mention rows only for verified channel members; non-members
    -- dropped silently — no sentinel row, no oracle (F4/L1).
    INSERT INTO chat_mentions (message_id, mentioned_user_id)
      SELECT v_id, u FROM unnest(p_mentions) u
       WHERE EXISTS (SELECT 1 FROM chat_channel_members
                      WHERE channel_id = p_channel_id AND user_id = u)
      ON CONFLICT DO NOTHING;

    -- Guest G1 digest intents ride the real message transaction. The helper
    -- no-ops for members and while feature.guest_accounts is disabled.
    FOR v_rec IN
        SELECT DISTINCT mentioned_user_id
          FROM chat_mentions WHERE message_id = v_id
    LOOP
        PERFORM guest_notification_intent_enqueue(
            v_rec.mentioned_user_id, 'mention',
            p_channel_id::text || ':' || v_id::text);
    END LOOP;
    IF v_channel_kind = 'dm' THEN
        FOR v_rec IN
            SELECT user_id FROM chat_channel_members
             WHERE channel_id = p_channel_id AND user_id <> p_user_id
        LOOP
            PERFORM guest_notification_intent_enqueue(
                v_rec.user_id, 'dm', p_channel_id::text || ':' || v_id::text);
        END LOOP;
    END IF;

    -- A3.5 Task 2: one enqueue row per MESSAGE (not per member — a 1k-member
    -- channel must not write 1k rows in this txn). ON CONFLICT DO NOTHING is
    -- free insurance (message_id is a fresh identity per call, so the sole
    -- writer can never actually replay one) — see chat_push.pg's direct
    -- duplicate-INSERT test for the UNIQUE(message_id) itself.
    INSERT INTO chat_push_intents (channel_id, message_id, sender_user_id)
      VALUES (p_channel_id, v_id, p_user_id)
      ON CONFLICT (message_id) DO NOTHING;

    PERFORM notify_chat_state(p_channel_id, 'message_created', v_id, v_seq);
    RETURN jsonb_build_object('messageId', v_id, 'seq', v_seq);
END;
$$ LANGUAGE plpgsql;

-- audit: EXEMPT user-content chat message mutation outside WP3 admin/governance MUST classes
CREATE OR REPLACE FUNCTION chat_message_edit(
    p_user_id bigint, p_message_id bigint, p_body text
) RETURNS bigint AS $$
DECLARE
    v_channel_id bigint;
    v_author_id  bigint;
    v_deleted    timestamptz;
    v_seq        bigint;
BEGIN
    PERFORM guest_require_active(p_user_id);  -- BZ219 belt (no-op for members)
    IF coalesce(btrim(p_body), '') = '' OR octet_length(p_body) > 65536 THEN
        RAISE EXCEPTION 'message body empty or over 64KiB'
            USING ERRCODE='BZ168', HINT='{"type":"invalidArguments"}';
    END IF;
    SELECT channel_id, author_id, deleted_at
      INTO v_channel_id, v_author_id, v_deleted
      FROM chat_messages WHERE id = p_message_id;
    -- one code for "doesn't exist", "not yours", and "already deleted" — an
    -- author can't tell which of the three happened (BZ167, same anti-oracle
    -- posture as BZ170's channel-join lump).
    IF v_channel_id IS NULL OR v_author_id <> p_user_id OR v_deleted IS NOT NULL THEN
        RAISE EXCEPTION 'only the author may edit this message'
            USING ERRCODE='BZ167', HINT='{"type":"forbidden"}';
    END IF;
    -- Resolve history visibility before checking archival state. A remembered
    -- pre-floor id and an absent id must remain the same BZ167 even when the
    -- channel is archived; otherwise BZ171 becomes a hidden-history oracle.
    IF NOT EXISTS (
      SELECT 1 FROM chat_messages m
      JOIN chat_channel_members cm
        ON cm.channel_id = m.channel_id AND cm.user_id = p_user_id
     WHERE m.id = p_message_id AND m.author_id = p_user_id AND m.deleted_at IS NULL
       AND m.seq > COALESCE(cm.history_floor_seq, 0)
       AND (cm.history_floor_seq IS NULL OR m.created_at >= cm.joined_at)
    ) THEN
        RAISE EXCEPTION 'only the author may edit this message'
            USING ERRCODE='BZ167', HINT='{"type":"forbidden"}';
    END IF;
    -- archive = read-only: folded into the SAME row-lock UPDATE as the
    -- membership/authorship checks above it in this file's R3 pattern — a
    -- channel archived concurrently with this call closes the window the
    -- same way a concurrent chat_member_remove does (NOT FOUND below).
    UPDATE chat_channels SET change_seq = change_seq + 1
      WHERE id = v_channel_id AND NOT is_archived RETURNING change_seq INTO v_seq;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'channel is archived (read-only)'
            USING ERRCODE='BZ171', HINT='{"type":"forbidden"}';
    END IF;
    -- grill Q3: the prior body is captured AFTER the change_seq row lock is
    -- held, never from a pre-lock variable. Concurrent edits serialize on
    -- that lock, and this INSERT..SELECT is a new statement under READ
    -- COMMITTED — it re-reads the body the previous editor COMMITTED, so
    -- every committed body appears in the revision chain (an author cannot
    -- scrub a briefly-broadcast body by racing two edits). If the UPDATE
    -- below fails, the whole call unwinds and neither write lands.
    INSERT INTO chat_message_revisions (channel_id, message_id, prior_body, edited_by)
      SELECT channel_id, id, body, p_user_id
        FROM chat_messages WHERE id = p_message_id;
    -- R3: ownership + deleted_at IS NULL + a CURRENT channel membership (a
    -- member removed via chat_member_remove can no longer rewrite their own
    -- history) folded into the mutation's own WHERE — closes the
    -- check-then-act gap between the guard above and this row lock for a
    -- concurrent chat_member_remove or a concurrent delete/edit.
    UPDATE chat_messages m SET body = p_body, edited_at = now(), seq = v_seq
      WHERE m.id = p_message_id AND m.author_id = p_user_id AND m.deleted_at IS NULL
        AND EXISTS (SELECT 1 FROM chat_channel_members cm
                     WHERE cm.channel_id = m.channel_id AND cm.user_id = p_user_id
                       -- GUEST_HISTORY_FLOOR: chat_message_edit
                       AND m.seq > COALESCE(cm.history_floor_seq, 0)
                       AND (cm.history_floor_seq IS NULL OR m.created_at >= cm.joined_at));
    IF NOT FOUND THEN
        RAISE EXCEPTION 'only the author may edit this message'
            USING ERRCODE='BZ167', HINT='{"type":"forbidden"}';
    END IF;
    PERFORM append_chat_change(v_channel_id, v_seq, p_message_id, 'updated');
    -- A4a Task 3: chained ACT, never message content — the prior body is
    -- already evidenced by the chat_message_revisions insert above; the chain
    -- row just proves an edit act happened, at what seq, by whom. Inert
    -- (zero rows) while feature.chat_compliance is OFF (risk-4 rail: this is
    -- an act write, not a per-send hot-path cost).
    IF COALESCE((SELECT enabled FROM feature_toggles
                 WHERE key = 'feature.chat_compliance'), FALSE) THEN
        PERFORM chat_access_audit(p_user_id, v_channel_id, 'message.edit',
          'message', p_message_id, NULL, jsonb_build_object('seq', v_seq), NULL, NULL);
    END IF;
    PERFORM notify_chat_state(v_channel_id, 'message_edited', p_message_id, v_seq);
    RETURN v_seq;
END;
$$ LANGUAGE plpgsql;

-- audit: EXEMPT user-content chat message mutation outside WP3 admin/governance MUST classes
CREATE OR REPLACE FUNCTION chat_message_delete(
    p_user_id bigint, p_message_id bigint
) RETURNS bigint AS $$
DECLARE
    v_channel_id bigint;
    v_deleted    timestamptz;
    v_seq        bigint;
BEGIN
    PERFORM guest_require_active(p_user_id);  -- BZ219 belt (no-op for members)
    SELECT channel_id, deleted_at INTO v_channel_id, v_deleted
      FROM chat_messages WHERE id = p_message_id;
    -- one code for "doesn't exist" and "already deleted" (BZ167, same
    -- anti-oracle posture as edit) — a double-delete must not re-stamp seq,
    -- re-fire the message_deleted notify, or clobber the original deleted_at
    -- evidence timestamp with a fresh now().
    IF v_channel_id IS NULL OR v_deleted IS NOT NULL THEN
        RAISE EXCEPTION 'author or channel owner/admin required'
            USING ERRCODE='BZ167', HINT='{"type":"forbidden"}';
    END IF;
    -- Same anti-oracle order as edit: authorize the CURRENT, history-visible
    -- target before an archived-channel error may disclose its channel.
    IF NOT EXISTS (
      SELECT 1 FROM chat_messages m
      JOIN chat_channel_members cm
        ON cm.channel_id = m.channel_id AND cm.user_id = p_user_id
     WHERE m.id = p_message_id AND m.deleted_at IS NULL
       AND (m.author_id = p_user_id OR cm.role IN ('owner', 'admin'))
       AND m.seq > COALESCE(cm.history_floor_seq, 0)
       AND (cm.history_floor_seq IS NULL OR m.created_at >= cm.joined_at)
    ) THEN
        RAISE EXCEPTION 'author or channel owner/admin required'
            USING ERRCODE='BZ167', HINT='{"type":"forbidden"}';
    END IF;
    -- C1: body RETAINED — only deleted_at is set. A compliance product must
    -- never destroy content at user-delete time; real purge is A4 retention's
    -- job. seq is re-stamped exactly like send/edit so since(seq) replays the
    -- tombstone instead of silently leaving a stale live copy behind.
    -- archive = read-only, same fold-into-the-row-lock treatment as edit.
    UPDATE chat_channels SET change_seq = change_seq + 1
      WHERE id = v_channel_id AND NOT is_archived RETURNING change_seq INTO v_seq;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'channel is archived (read-only)'
            USING ERRCODE='BZ171', HINT='{"type":"forbidden"}';
    END IF;
    -- R3: ownership (author, OR a CURRENT owner/admin — a member removed via
    -- chat_member_remove can no longer delete their own old messages either)
    -- AND deleted_at IS NULL folded into the same WHERE as the mutation — no
    -- check-then-act window where a concurrent chat_member_remove or a
    -- concurrent double-delete/edit could slip a stale authorization through.
    UPDATE chat_messages m SET deleted_at = now(), seq = v_seq
      WHERE m.id = p_message_id
        AND m.deleted_at IS NULL
        AND EXISTS (
          SELECT 1 FROM chat_channel_members cm
           WHERE cm.channel_id = m.channel_id AND cm.user_id = p_user_id
             AND (m.author_id = p_user_id OR cm.role IN ('owner', 'admin'))
             -- GUEST_HISTORY_FLOOR: chat_message_delete
             AND m.seq > COALESCE(cm.history_floor_seq, 0)
             AND (cm.history_floor_seq IS NULL OR m.created_at >= cm.joined_at)
        );
    IF NOT FOUND THEN
        RAISE EXCEPTION 'author or channel owner/admin required'
            USING ERRCODE='BZ167', HINT='{"type":"forbidden"}';
    END IF;
    PERFORM append_chat_change(v_channel_id, v_seq, p_message_id, 'destroyed');
    -- Review blocker fix (chat_pin.sql Task 3): soft-delete closes any pin,
    -- mirroring the poll-anchor-soft-delete posture (chat_poll.sql, Task 9)
    -- — a pin on a message nobody can see is dead weight, not a curation
    -- record. Without this, chat_pin_toggle's BZ169 "message not
    -- found/deleted" guard fires before the toggle can ever run, so the pin
    -- row survives forever and no member/admin/owner can unpin it (a
    -- routine moderation delete of a pinned message would otherwise leave a
    -- permanently stuck pin — chat_message_pins is current-state-only, so
    -- there is no history to preserve here; the tombstoned message itself
    -- still carries the pin/unpin acts once A4's audit chain lands).
    DELETE FROM chat_message_pins WHERE message_id = p_message_id;
    -- A4a Task 3: chained ACT (same posture as edit above).
    IF COALESCE((SELECT enabled FROM feature_toggles
                 WHERE key = 'feature.chat_compliance'), FALSE) THEN
        PERFORM chat_access_audit(p_user_id, v_channel_id, 'message.delete',
          'message', p_message_id, NULL, jsonb_build_object('seq', v_seq), NULL, NULL);
    END IF;
    PERFORM notify_chat_state(v_channel_id, 'message_deleted', p_message_id, v_seq);
    RETURN v_seq;
END;
$$ LANGUAGE plpgsql;

-- Single-source row projection (message_to_jmap_email pattern): every reader
-- below (list/thread/since) builds the SAME jsonb shape off this one
-- function, so the reactions/mentionsMe/replyCount/body-blanking logic can
-- never drift between callers the way two hand-maintained blocks would.
-- STABLE (not IMMUTABLE): reads chat_message_reactions/chat_mentions/
-- chat_messages, so it depends on more than its own row argument.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION chat_message_to_json(p_row chat_messages, p_user_id bigint)
RETURNS jsonb AS $$
    SELECT jsonb_build_object(
      'messageId', p_row.id,
      'channelId', p_row.channel_id,
      'seq', p_row.seq,
      -- Pillar C1 Task 3: author_id is nullable since V139 — a federated
      -- inbound message (Task 4) has NO local author, only a remote
      -- address. jsonb_build_object already projects a SQL NULL as a JSON
      -- null here (no CASE needed to be "null-safe" — it always was), so
      -- this line is UNCHANGED; the null-safety is the reader's job below.
      'authorId', p_row.author_id,
      -- Guest G2: identity lifecycle is derived from the durable satellite,
      -- never membership or email-domain inference. Historical authors stay
      -- External after removal; persisted or effective expiry renders Removed.
      'authorExternal', is_guest_account(p_row.author_id),
      'authorRemoved', EXISTS (
        SELECT 1 FROM guest_account_status(p_row.author_id) gs
         WHERE gs.status IN ('disabled','expired')
            OR (gs.expires_at IS NOT NULL AND gs.expires_at <= now())
      ),
      'federatedSenderAddr', p_row.federated_sender_addr,
      'deliveredAt', p_row.delivered_at,
      'spamQuarantined', p_row.spam_quarantined,
      'parentMessageId', p_row.parent_message_id,
      'msgType', p_row.msg_type,
      'broadcast', p_row.broadcast,
      -- soft-deleted messages retain body in the row (C1); the PROJECTION
      -- blanks it for every reader.
      'body', CASE WHEN p_row.deleted_at IS NOT NULL THEN '' ELSE p_row.body END,
      -- A3 Task 6: payload (voice durationMs, poll pollId, …) gets the SAME
      -- soft-delete blanking as body/attachments — without it, a deleted
      -- voice/poll message's structured data would keep leaking through
      -- every read path.
      'payload', CASE WHEN p_row.deleted_at IS NOT NULL THEN NULL ELSE p_row.payload END,
      'editedAt', p_row.edited_at,
      'deletedAt', p_row.deleted_at,
      'createdAt', p_row.created_at,
      -- A3 Task 3: current-state pin flag (chat_message_pins, channel-scoped
      -- curation). Re-stamped seq means a client that missed the live
      -- message_pinned push still heals this via ordinary since(seq) replay.
      'pinned', EXISTS (SELECT 1 FROM chat_message_pins
                          WHERE channel_id = p_row.channel_id AND message_id = p_row.id),
      'reactions', COALESCE((
        SELECT jsonb_agg(jsonb_build_object('emoji', r.emoji, 'count', r.n, 'mine', r.mine)
                          ORDER BY r.emoji)
          FROM (SELECT emoji, count(*) n, bool_or(user_id = p_user_id) mine
                  FROM chat_message_reactions WHERE message_id = p_row.id GROUP BY emoji) r
      ), '[]'::jsonb),
      'mentionsMe', EXISTS (SELECT 1 FROM chat_mentions
                             WHERE message_id = p_row.id AND mentioned_user_id = p_user_id),
      'replyCount', (SELECT count(*) FROM chat_messages c2
                      JOIN chat_channel_members cm
                        ON cm.channel_id = c2.channel_id AND cm.user_id = p_user_id
                     WHERE c2.parent_message_id = p_row.id AND c2.deleted_at IS NULL
                       AND c2.seq > COALESCE(cm.history_floor_seq, 0)
                       AND (cm.history_floor_seq IS NULL OR c2.created_at >= cm.joined_at)),
      'lastReplyAt', (SELECT max(c3.created_at) FROM chat_messages c3
                       JOIN chat_channel_members cm
                         ON cm.channel_id = c3.channel_id AND cm.user_id = p_user_id
                      WHERE c3.parent_message_id = p_row.id AND c3.deleted_at IS NULL
                        AND c3.seq > COALESCE(cm.history_floor_seq, 0)
                        AND (cm.history_floor_seq IS NULL OR c3.created_at >= cm.joined_at)),
      -- Chat A2 Task 3: link rows are retained on soft-delete (C1 evidence
      -- posture — same as the body), but the PROJECTION hides them, same
      -- treatment as the body-blank above.
      'attachments', CASE WHEN p_row.deleted_at IS NOT NULL THEN '[]'::jsonb ELSE COALESCE((
        SELECT jsonb_agg(jsonb_build_object(
                 'id', a.id, 'fileNodeId', a.file_node_id, 'filename', a.filename,
                 'contentType', a.content_type, 'sizeBytes', a.size_bytes)
                ORDER BY a.ordinal)
          FROM chat_message_attachments a WHERE a.message_id = p_row.id
      ), '[]'::jsonb) END
    );
$$ LANGUAGE sql STABLE;

-- Design F8: top-level only (parent_message_id IS NULL) — thread replies
-- never appear in the channel timeline, only via the parent's replyCount /
-- chat_thread_list. Newest-first keyset on seq (p_before_seq, drive_activity_
-- feed's before_id pagination shape).
--
-- A3 QoL Task 10: p_around_seq is the jump-to-message substrate for
-- search/pins/saves/My-Threads click-throughs (Task 14's openChannelAt) — a
-- SEPARATE mode, not a filter combined with p_before_seq. When given, p_limit
-- is read as "N per side" (not a total page size): the window is the target
-- row itself plus up to p_limit rows immediately before it and up to
-- p_limit immediately after, ascending by seq (oldest first, matching a
-- normal scroll-down reading order) so the caller can render it directly
-- without a client-side reverse. A target near either end of the channel
-- returns fewer rows on that side — no phantom padding.
DROP FUNCTION IF EXISTS chat_messages_list(bigint,bigint,bigint,int);
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION chat_messages_list(
    p_user_id bigint, p_channel_id bigint,
    p_before_seq bigint DEFAULT NULL, p_limit int DEFAULT 50,
    p_around_seq bigint DEFAULT NULL
) RETURNS jsonb AS $$
DECLARE
    v_lim  int;
    v_floor bigint;
    v_joined_at timestamptz;
BEGIN
    SELECT history_floor_seq, joined_at INTO v_floor, v_joined_at
      FROM chat_channel_members
     WHERE channel_id = p_channel_id AND user_id = p_user_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'not a member of channel %', p_channel_id
            USING ERRCODE='BZ163', HINT='{"type":"forbidden"}';
    END IF;
    v_lim := LEAST(GREATEST(COALESCE(p_limit, 50), 1), 200);
    IF p_around_seq IS NOT NULL THEN
        RETURN COALESCE((
          SELECT jsonb_agg(chat_message_to_json(m, p_user_id) ORDER BY m.seq ASC)
            FROM (
              (SELECT * FROM chat_messages
                WHERE channel_id = p_channel_id AND parent_message_id IS NULL
                  -- GUEST_HISTORY_FLOOR: chat_messages_list
                  AND seq > COALESCE(v_floor, 0)
                  AND (v_floor IS NULL OR created_at >= v_joined_at)
                  AND seq < p_around_seq
                ORDER BY seq DESC LIMIT v_lim)
              UNION ALL
              (SELECT * FROM chat_messages
                WHERE channel_id = p_channel_id AND parent_message_id IS NULL
                  AND seq > COALESCE(v_floor, 0)
                  AND (v_floor IS NULL OR created_at >= v_joined_at)
                  AND seq = p_around_seq)
              UNION ALL
              (SELECT * FROM chat_messages
                WHERE channel_id = p_channel_id AND parent_message_id IS NULL
                  AND seq > COALESCE(v_floor, 0)
                  AND (v_floor IS NULL OR created_at >= v_joined_at)
                  AND seq > p_around_seq
                ORDER BY seq ASC LIMIT v_lim)
            ) m
        ), '[]'::jsonb);
    END IF;
    RETURN COALESCE((
      SELECT jsonb_agg(chat_message_to_json(m, p_user_id) ORDER BY m.seq DESC)
        FROM (
          SELECT * FROM chat_messages
           WHERE channel_id = p_channel_id
             AND parent_message_id IS NULL
             -- GUEST_HISTORY_FLOOR: chat_messages_list
             AND seq > COALESCE(v_floor, 0)
             AND (v_floor IS NULL OR created_at >= v_joined_at)
             AND (p_before_seq IS NULL OR seq < p_before_seq)
           ORDER BY seq DESC
           LIMIT v_lim
        ) m
    ), '[]'::jsonb);
END;
$$ LANGUAGE plpgsql STABLE;

-- Root + its replies, ascending. Membership resolved off the PARENT's
-- channel (a thread never crosses channels).
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION chat_thread_list(
    p_user_id bigint, p_parent_id bigint
) RETURNS jsonb AS $$
DECLARE
    v_channel_id bigint;
    v_floor bigint;
    v_joined_at timestamptz;
    v_parent_visible boolean;
BEGIN
    SELECT channel_id INTO v_channel_id FROM chat_messages WHERE id = p_parent_id;
    IF v_channel_id IS NULL THEN
        RAISE EXCEPTION 'thread parent not found'
            USING ERRCODE='BZ165', HINT='{"type":"notFound"}';
    END IF;
    SELECT history_floor_seq, joined_at INTO v_floor, v_joined_at
      FROM chat_channel_members
     WHERE channel_id = v_channel_id AND user_id = p_user_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'not a member of channel %', v_channel_id
            USING ERRCODE='BZ163', HINT='{"type":"forbidden"}';
    END IF;
    SELECT m.seq > COALESCE(v_floor, 0)
           AND (v_floor IS NULL OR m.created_at >= v_joined_at)
      INTO v_parent_visible FROM chat_messages m WHERE m.id = p_parent_id;
    IF NOT v_parent_visible THEN
        RAISE EXCEPTION 'thread parent not found'
            USING ERRCODE='BZ165', HINT='{"type":"notFound"}';
    END IF;
    RETURN COALESCE((
      SELECT jsonb_agg(chat_message_to_json(m, p_user_id) ORDER BY m.seq ASC)
        FROM (
          SELECT * FROM chat_messages WHERE id = p_parent_id
          UNION ALL
          SELECT * FROM chat_messages WHERE parent_message_id = p_parent_id
            -- GUEST_HISTORY_FLOOR: chat_thread_list
            AND seq > COALESCE(v_floor, 0)
            AND (v_floor IS NULL OR created_at >= v_joined_at)
        ) m
    ), '[]'::jsonb);
END;
$$ LANGUAGE plpgsql STABLE;

-- The reconnect/replay path (H2): ALL rows incl. replies + edit/delete
-- tombstones, seq > p_since_seq ascending. seq order == commit order by
-- construction (send/edit/delete all re-stamp seq under the channel row
-- lock), so this can never skip a late-committing or just-mutated row.
-- Guest G2: replay and replacement snapshots both show a visible reply to
-- a hidden parent as a standalone row (`parentMessageId:null`,
-- `parentUnavailable:true`). The client can advance its cursor using the
-- reply's seq without learning the parent id or losing the reply on resync.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION chat_messages_page(
    p_user_id bigint, p_channel_id bigint, p_since_seq bigint,
    p_limit bigint, p_max_bytes bigint
) RETURNS TABLE(messages jsonb, replay_cursor bigint, has_more boolean)
SET search_path = pg_catalog, public AS $$
DECLARE
    v_floor bigint;
    v_joined_at timestamptz;
    v_high_water bigint;
    v_rows refcursor;
    v_row chat_messages;
    v_item jsonb;
    v_items jsonb[] := '{}';
    v_bytes bigint := 3; -- JSON array brackets and the gateway's final newline
BEGIN
    SELECT m.history_floor_seq, m.joined_at, c.change_seq INTO v_floor, v_joined_at, v_high_water
      FROM chat_channel_members m JOIN chat_channels c ON c.id = m.channel_id
     WHERE m.channel_id = p_channel_id AND m.user_id = p_user_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'not a member of channel %', p_channel_id
            USING ERRCODE='BZ163', HINT='{"type":"forbidden"}';
    END IF;
    replay_cursor := COALESCE(p_since_seq, 0);
    has_more := false;
    -- NULL selects the latest top-level timeline window for a replacement snapshot.
    -- Separate keyset scans keep both directions on the channel/seq index.
    IF p_since_seq IS NULL THEN
        -- Exclude replies to visible parents before applying the page limit.
        -- A reply to a hidden parent is a standalone timeline entry.
        OPEN v_rows FOR SELECT m.* FROM chat_messages m
         WHERE m.channel_id = p_channel_id
           AND m.seq > COALESCE(v_floor, 0)
           AND (v_floor IS NULL OR m.created_at >= v_joined_at)
           AND (m.parent_message_id IS NULL OR NOT EXISTS (
               SELECT 1 FROM chat_messages parent
                WHERE parent.id = m.parent_message_id AND parent.channel_id = p_channel_id
                  AND parent.seq > COALESCE(v_floor, 0)
                  AND (v_floor IS NULL OR parent.created_at >= v_joined_at)))
         ORDER BY m.seq DESC LIMIT p_limit + 1;
    ELSE
        OPEN v_rows FOR SELECT m.* FROM chat_messages m
         WHERE m.channel_id = p_channel_id AND m.seq > p_since_seq
           -- GUEST_HISTORY_FLOOR: chat_messages_page
           AND m.seq > COALESCE(v_floor, 0)
           AND (v_floor IS NULL OR m.created_at >= v_joined_at)
         ORDER BY m.seq LIMIT p_limit + 1;
    END IF;
    LOOP
        FETCH NEXT FROM v_rows INTO v_row;
        EXIT WHEN NOT FOUND;
        IF cardinality(v_items) >= p_limit THEN
            has_more := true;
            EXIT;
        END IF;
        v_item := chat_message_to_json(v_row, p_user_id);
        -- Snapshot replies are already known to have no visible parent.
        IF v_row.parent_message_id IS NOT NULL AND (p_since_seq IS NULL OR NOT EXISTS (
            SELECT 1 FROM chat_messages parent
             WHERE parent.id = v_row.parent_message_id AND parent.channel_id = p_channel_id
               AND parent.seq > COALESCE(v_floor, 0)
               AND (v_floor IS NULL OR parent.created_at >= v_joined_at))) THEN
            v_item := v_item || jsonb_build_object('parentMessageId', NULL, 'parentUnavailable', true);
        END IF;
        IF p_max_bytes IS NOT NULL THEN
            -- jsonb::text separates array items with a comma and a space.
            v_bytes := v_bytes + octet_length(v_item::text) +
                       CASE WHEN cardinality(v_items) > 0 THEN 2 ELSE 0 END;
            IF v_bytes > p_max_bytes THEN
                has_more := true;
                EXIT;
            END IF;
        END IF;
        v_items := array_append(v_items, v_item);
        replay_cursor := GREATEST(replay_cursor, v_row.seq);
    END LOOP;
    CLOSE v_rows;
    IF NOT has_more AND p_since_seq IS NOT NULL THEN
        replay_cursor := GREATEST(replay_cursor, v_high_water);
    END IF;
    messages := to_jsonb(v_items);
    RETURN NEXT;
END;
$$ LANGUAGE plpgsql STABLE;

-- GUEST_HISTORY_FLOOR: chat_messages_since delegates all filtering to chat_messages_page.
-- Established unpaged SQL API for existing consumers.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION chat_messages_since(
    p_user_id bigint, p_channel_id bigint, p_since_seq bigint
) RETURNS jsonb AS $$
    SELECT messages FROM chat_messages_page(p_user_id, p_channel_id, COALESCE(p_since_seq, 0), NULL, NULL)
$$ LANGUAGE sql STABLE;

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
  v_holder_id BIGINT;
  v_retention_days INT; v_new_created_at TIMESTAMPTZ;
  v_scope_key TEXT; v_shas TEXT[];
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

  SELECT f.head_version_id, CASE WHEN s.classification = 'gxp' THEN s.retention_days END
    INTO v_main_head, v_retention_days
    FROM public.drive_files f
    JOIN public.drive_nodes n ON n.id = f.node_id AND n.space_id = f.space_id
    JOIN public.drive_spaces s ON s.id = f.space_id
   WHERE f.node_id = v_branch.file_node_id AND f.space_id = v_space_id FOR UPDATE OF f;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'file not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"file not found"}';
  END IF;

  -- Checkout acquisition and escalation lock the file above. Read separately
  -- under the SELECT policy because the UPDATE policy hides other holders.
  IF p_verb IN ('ff','adopt') THEN
    SELECT l.user_id INTO v_holder_id FROM public.drive_file_locks l
     WHERE l.space_id = v_space_id AND l.node_id = v_branch.file_node_id
       AND l.branch_id IS NULL AND l.mode = 'hard'
       AND l.user_id <> p_user_id AND l.expires_at > now();
    IF FOUND THEN
      RAISE EXCEPTION 'file checked out by another user' USING ERRCODE='BZ149',
        HINT=json_build_object('type','locked','detail','file is checked out',
                               'holderId', v_holder_id)::text;
    END IF;
  END IF;

  SELECT * INTO v_head FROM public.drive_file_versions
   WHERE id = v_branch.head_version_id AND space_id = v_space_id
     AND file_node_id = v_branch.file_node_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'branch head not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"branch head not found"}';
  END IF;

  CASE p_verb
  WHEN 'ff' THEN
    IF v_main_head IS DISTINCT FROM v_branch.forked_from_version_id THEN
      RAISE EXCEPTION 'main moved since fork' USING ERRCODE='BZ150',
        HINT='{"type":"branchError","detail":"fast-forward not possible: main has moved"}';
    END IF;
    UPDATE drive_files SET head_version_id = v_branch.head_version_id,
           size_bytes = v_head.size_bytes, content_type = v_head.content_type
     WHERE node_id = v_branch.file_node_id AND space_id = v_space_id;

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
    RETURNING id, created_at INTO v_new_id, v_new_created_at;
    INSERT INTO drive_version_chunks (version_id, stream, ordinal, scope_key, chunk_sha256)
    SELECT v_new_id, stream, ordinal, scope_key, chunk_sha256
      FROM drive_version_chunks WHERE version_id = v_head.id;
    UPDATE drive_files SET head_version_id = v_new_id, size_bytes = v_head.size_bytes,
           content_type = v_head.content_type
     WHERE node_id = v_branch.file_node_id AND space_id = v_space_id;

  WHEN 'keep_both' THEN
    -- The sibling inherits the original file's current parent. Re-read that
    -- placement under the same structural lock used by move/create so a
    -- concurrent reparent cannot leave the new node outside closure.
    SELECT n.space_id, n.parent_id, n.name
      INTO v_node_space, v_node_parent, v_node_name
      FROM drive_nodes n
     WHERE n.id = v_branch.file_node_id AND n.space_id = v_space_id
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
    RETURNING id, created_at INTO v_new_id, v_new_created_at;
    INSERT INTO drive_version_chunks (version_id, stream, ordinal, scope_key, chunk_sha256)
    SELECT v_new_id, stream, ordinal, scope_key, chunk_sha256
      FROM drive_version_chunks WHERE version_id = v_head.id;
    UPDATE drive_files SET head_version_id = v_new_id
     WHERE node_id = v_new_node_id AND space_id = v_space_id;
    v_kept_node_id := v_new_node_id;
    PERFORM drive_notify_change(v_branch.space_id, v_new_node_id, 'create');

  WHEN 'discard' THEN
    NULL;   -- status flip below is everything
  END CASE;

  -- Adopt and keep_both start a new WORM window. Use the copied content's
  -- actual scope since a space can be upgraded after the branch was saved.
  IF v_new_id IS NOT NULL AND v_retention_days IS NOT NULL THEN
    FOR v_scope_key, v_shas IN
      SELECT vc.scope_key, array_agg(DISTINCT vc.chunk_sha256)
        FROM public.drive_version_chunks vc
       WHERE vc.version_id = v_new_id AND vc.stream = 'content'
       GROUP BY vc.scope_key
    LOOP
      IF v_scope_key NOT IN ('g', 's' || v_space_id) THEN
        RAISE EXCEPTION 'invalid branch chunk scope' USING ERRCODE='BZ150',
          HINT='{"type":"branchError","detail":"content chunk belongs to another space"}';
      END IF;
      PERFORM public.drive_chunks_extend_retention(
        v_scope_key, v_shas, v_new_created_at + make_interval(days => v_retention_days));
    END LOOP;
    IF NOT FOUND AND v_head.size_bytes > 0 THEN
      RAISE EXCEPTION 'missing branch content' USING ERRCODE='BZ150',
        HINT='{"type":"branchError","detail":"missing content manifest"}';
    END IF;
  END IF;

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
    'headVersionId', (SELECT head_version_id FROM drive_files
                       WHERE node_id = v_branch.file_node_id AND space_id = v_space_id),
    'newNodeId', v_kept_node_id);
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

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
  IF (NEW.tenant_id,NEW.mailbox_id,NEW.user_id,NEW.device_id) IS DISTINCT FROM
     (OLD.tenant_id,OLD.mailbox_id,OLD.user_id,OLD.device_id) THEN
    RAISE EXCEPTION 'Immutable EAS binding' USING ERRCODE='23514';
  END IF;
  IF NEW.grant_generation < OLD.grant_generation THEN
    RAISE EXCEPTION 'Stale EAS grant' USING ERRCODE='23514';
  END IF;
  IF (NEW.wipe_state,NEW.wipe_requested_by,NEW.wipe_requested_at,NEW.wipe_delivered_at,
      NEW.wipe_delivery_generation,NEW.wipe_acked_at,NEW.wipe_executed_at) IS NOT DISTINCT FROM
     (OLD.wipe_state,OLD.wipe_requested_by,OLD.wipe_requested_at,OLD.wipe_delivered_at,
      OLD.wipe_delivery_generation,OLD.wipe_acked_at,OLD.wipe_executed_at) THEN
    RETURN NEW;
  END IF;
  IF NEW.grant_generation IS DISTINCT FROM OLD.grant_generation + 1 THEN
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
     ('offer','ack_policy','sync','request_wipe','deliver_wipe','ack_wipe','execute_wipe') THEN
    RAISE EXCEPTION 'Invalid EAS operation' USING ERRCODE='BZ040', HINT='{"type":"invalidArguments"}';
  END IF;
  IF nullif(current_setting('app.current_impersonator_id',true),'') IS NOT NULL
     OR nullif(current_setting('app.current_agent_grant_id',true),'') IS NOT NULL THEN
    RAISE EXCEPTION 'Exchange access denied' USING ERRCODE='42501';
  END IF;
  v_owner := public.ex13_lock_mailbox(p_mailbox_id,p_device_id,
                                      p_operation IN ('request_wipe','execute_wipe'),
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
      policy_key = v_row.policy_key, policy_key_generation = v_row.policy_key_generation,
      policy_status = v_row.policy_status, wipe_state = v_row.wipe_state,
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
      jsonb_build_object('device',p_device_id,'generation',v_row.grant_generation,'wipe',v_row.wipe_state));
  PERFORM public.app_notify('eas:' || p_mailbox_id, '{"event":"partnership_changed"}');
  RETURN v_row;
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

-- Source: sql/reducers/ex13_20_21_recoverable_quotas_pst.sql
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
-- Attachment writers serialize on the exact parent before reading its children.
CREATE OR REPLACE FUNCTION public.recoverable_item_capture()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_message public.messages%ROWTYPE;
  v_parent record;
  v_mailbox_id bigint;
  v_message_id bigint;
  v_received_at timestamptz;
  v_writer xid;
  v_box public.mailboxes%ROWTYPE;
  v_folder text := 'Versions';
  v_version bigint;
BEGIN
  IF TG_TABLE_NAME = 'message_attachments' THEN
    IF TG_OP = 'INSERT' THEN
      v_message_id := NEW.message_id;
      v_received_at := NEW.received_at;
    ELSE
      IF TG_OP = 'UPDATE' AND (NEW.message_id,NEW.received_at)
          IS DISTINCT FROM (OLD.message_id,OLD.received_at) THEN
        RAISE EXCEPTION 'Cannot reparent an attachment' USING ERRCODE='BZ002', HINT='{"type":"forbidden"}';
      END IF;
      v_message_id := OLD.message_id;
      v_received_at := OLD.received_at;
    END IF;
    -- Discover the mailbox without locking the message. Recheck the exact
    -- parent and caller scope after taking the mailbox lock (order 5 before 9).
    SELECT m.mailbox_id INTO v_mailbox_id FROM public.messages m
      WHERE m.id = v_message_id AND m.received_at = v_received_at
        AND (public.rls_caller_is_privileged() OR public.rls_mailbox_in_scope(m.mailbox_id));
    IF NOT FOUND THEN
      -- Only the FK cascade after an allowed message purge has no parent.
      IF TG_OP = 'DELETE' AND pg_trigger_depth() > 1 THEN RETURN OLD; END IF;
      -- PostgreSQL runs BEFORE INSERT triggers before RLS WITH CHECK; return
      -- 42501 for out-of-scope or missing parents to avoid an existence oracle.
      IF TG_OP = 'INSERT' AND NOT public.rls_caller_is_privileged() THEN
        RAISE EXCEPTION 'new row violates row-level security policy for table "message_attachments"' USING ERRCODE='42501';
      END IF;
      RAISE EXCEPTION 'Attachment parent unavailable' USING ERRCODE='BZ002', HINT='{"type":"forbidden"}';
    END IF;
  ELSE
    v_mailbox_id := OLD.mailbox_id;
    v_message := OLD;
    IF TG_OP = 'UPDATE' AND NEW.is_deleted AND NOT OLD.is_deleted THEN
      v_folder := 'Deletions';
    END IF;
  END IF;
  SELECT m.* INTO v_box FROM public.mailboxes m WHERE m.id = v_mailbox_id FOR SHARE;
  IF TG_TABLE_NAME = 'message_attachments' THEN
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Attachment mailbox unavailable' USING ERRCODE='BZ002', HINT='{"type":"forbidden"}';
    END IF;
    SELECT m AS parent_row, m.xmin AS writer INTO v_parent FROM public.messages m
      WHERE m.id = v_message_id AND m.received_at = v_received_at AND m.mailbox_id = v_mailbox_id
        AND (public.rls_caller_is_privileged() OR public.rls_mailbox_in_scope(m.mailbox_id))
      FOR UPDATE;
    IF NOT FOUND THEN
      IF TG_OP = 'INSERT' AND NOT public.rls_caller_is_privileged() THEN
        RAISE EXCEPTION 'new row violates row-level security policy for table "message_attachments"' USING ERRCODE='42501';
      END IF;
      RAISE EXCEPTION 'Attachment parent unavailable' USING ERRCODE='BZ002', HINT='{"type":"forbidden"}';
    END IF;
    v_message := v_parent.parent_row;
  END IF;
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
  IF TG_TABLE_NAME = 'message_attachments' THEN
    -- Delivery, sent copies and draft assembly declare attachments and stamp
    -- the parent with now(). A later UPDATE also changes xmin, so xmin alone
    -- cannot identify construction. Never skip an edit to a versioned item.
    IF TG_OP = 'INSERT' AND v_message.has_attachments AND v_message.received_at = transaction_timestamp()
       AND NOT EXISTS (
         SELECT 1 FROM public.recoverable_item_versions h
         WHERE h.mailbox_id=v_box.id AND h.tenant_id=v_box.domain_id
           AND h.message_id=v_message.id AND h.received_at=v_message.received_at
       ) THEN
      v_writer := v_parent.writer;
    END IF;
  ELSIF TG_OP = 'UPDATE' AND OLD.sent_at = OLD.received_at AND NEW.sent_at IS DISTINCT FROM OLD.sent_at
        AND public.rls_caller_is_privileged()
        AND EXISTS (
          SELECT 1 FROM public.pst_import_deliveries d
          WHERE d.tenant_id=v_box.domain_id AND d.mailbox_id=v_box.id AND d.user_id=v_box.user_id
            AND d.content_sha256=sha256(convert_to(OLD.raw_ref,'UTF8'))
            AND d.message_id=OLD.id AND d.received_at=OLD.received_at AND d.xmin=OLD.xmin
        ) THEN
    -- import_message initially copies received_at into sent_at. Only the
    -- worker's same-transaction, sent-time-only correction is construction.
    v_message.sent_at := NEW.sent_at;
    IF v_message IS NOT DISTINCT FROM NEW THEN v_writer := OLD.xmin; END IF;
    v_message := OLD;
  END IF;
  IF v_writer IS NOT NULL THEN
    -- A visible, still-running writer belongs to this transaction, possibly
    -- a delivery subtransaction. Reconstruct its full xid across wraparound.
    IF v_writer = pg_current_xact_id()::xid OR
       (age(v_writer) < 0 AND
        pg_xact_status((pg_current_xact_id()::text::bigint - age(v_writer))::text::xid8) = 'in progress') THEN
      RETURN NEW;
    END IF;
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
      AND b.item_sha256=p_item_sha256
      AND b.manifest_sha256=sha256(p_source_sha256 || (
        SELECT string_agg(d.digest,''::bytea ORDER BY d.ordinal)
        FROM unnest(p_item_sha256) WITH ORDINALITY AS d(digest,ordinal)
      ));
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

CREATE OR REPLACE FUNCTION public.pst_import_checkpoint_v2(p_mailbox_id bigint, p_batch_id uuid)
RETURNS TABLE (total integer, checkpoint integer, imported integer, duplicates integer,
               quarantined integer, pending integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_owner bigint := public.ex13_bound_owner(p_mailbox_id);
  v_tenant bigint := current_setting('app.current_tenant_id')::bigint;
BEGIN
  SELECT cardinality(b.item_sha256) INTO STRICT total FROM public.pst_import_batches b
    WHERE b.mailbox_id=p_mailbox_id AND b.user_id=v_owner AND b.tenant_id=v_tenant AND b.batch_id=p_batch_id;
  SELECT coalesce(max(i.ordinal),0),count(i.message_id) FILTER (WHERE NOT i.is_duplicate),
         count(i.message_id) FILTER (WHERE i.is_duplicate),count(i.quarantine_reason)
    INTO checkpoint,imported,duplicates,quarantined FROM public.pst_import_items i
    WHERE i.mailbox_id=p_mailbox_id AND i.user_id=v_owner AND i.tenant_id=v_tenant AND i.batch_id=p_batch_id;
  IF checkpoint <> imported + duplicates + quarantined OR checkpoint > total THEN
    RAISE EXCEPTION 'Invalid PST checkpoint' USING ERRCODE='23514';
  END IF;
  pending := total - checkpoint;
  RETURN NEXT;
END;
$$;

-- V029 counted every receipt with a destination as imported.
CREATE OR REPLACE FUNCTION public.pst_import_checkpoint(p_mailbox_id bigint, p_batch_id uuid)
RETURNS TABLE (total integer, checkpoint integer, imported integer, quarantined integer, pending integer)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
  SELECT c.total,c.checkpoint,c.imported+c.duplicates,c.quarantined,c.pending
  FROM public.pst_import_checkpoint_v2(p_mailbox_id,p_batch_id) c
$$;

-- The trusted decoder pins the UTF-8 JSON envelope in the manifest. Map
-- folder_path to destination_tag (an exact mailbox tag name), with optional
-- additional tag names in tags. content_sha256 is hex over the UTF-8 raw MIME.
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
  v_json text;
  v_payload jsonb;
  v_reason text;
  v_id bigint;
  v_date timestamptz;
  v_received_at timestamptz;
  v_sent_at timestamptz;
  v_timestamp_pattern constant text :=
    '^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]([.][0-9]{1,6})?(Z|[+-][0-9]{2}:[0-5][0-9])$';
  v_content_sha256 bytea;
  v_duplicate boolean := false;
  v_same_owner boolean;
  v_has_delivery boolean;
  v_tag_id bigint;
  v_tag_count bigint;
  v_tag_name text;
  v_extra_tags text[];
  v_bytes bigint;
BEGIN
  -- Serialize before taking shared binding locks. The valid-item path will
  -- charge the mailbox and must never race another import lock upgrade.
  PERFORM pg_advisory_xact_lock(hashtextextended('pst-import:' || p_mailbox_id,0));
  v_owner := public.ex13_bound_owner(p_mailbox_id);
  v_tenant := current_setting('app.current_tenant_id')::bigint;
  -- ex13_evidence_owner seals the ordered digest array on INSERT. The
  -- append-only batch pins each ordinal without rehashing the entire PST.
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
      v_json := convert_from(p_item,'UTF8');
      IF v_json IS JSON OBJECT WITH UNIQUE KEYS THEN
        v_payload := v_json::jsonb;
      END IF;
      IF NOT coalesce(jsonb_typeof(v_payload)='object'
          AND jsonb_typeof(v_payload->'raw')='string' AND (v_payload->>'raw') ~ E'\n'
          AND jsonb_typeof(v_payload->'from')='string' AND (v_payload->>'from') ~ '^[^@[:space:]]+@[^@[:space:]]+$'
          AND jsonb_typeof(v_payload->'message_id')='string' AND btrim(v_payload->>'message_id') <> ''
          AND (v_payload->>'message_id') !~ '[[:cntrl:]]'
          AND jsonb_typeof(v_payload->'folder_path')='string'
          AND (v_payload->>'folder_path') !~ '[[:cntrl:]]'
          AND NOT EXISTS (
            SELECT 1 FROM unnest(string_to_array(replace(v_payload->>'folder_path',chr(92),'/'),'/')) AS f(part)
            WHERE f.part ~ '^[[:space:]]*([.]{1,2})?[[:space:]]*$'
          )
          AND (v_payload->>'folder_path') <> ''
          AND jsonb_typeof(v_payload->'destination_tag')='string'
          AND (v_payload->>'destination_tag') !~ '^[[:space:]]*$|[[:cntrl:]]'
          AND NOT v_payload ?| ARRAY['tag_id','destination_tag_id','folder_id']
          AND (NOT v_payload ? 'tags' OR jsonb_typeof(v_payload->'tags')='array')
          AND jsonb_typeof(v_payload->'received_at')='string'
          AND (v_payload->>'received_at') ~ v_timestamp_pattern
          AND (v_payload->>'sent_at' IS NULL OR (jsonb_typeof(v_payload->'sent_at')='string'
               AND (v_payload->>'sent_at') ~ v_timestamp_pattern))
          AND jsonb_typeof(v_payload->'is_read')='boolean'
          AND jsonb_typeof(v_payload->'is_flagged')='boolean'
          AND jsonb_typeof(v_payload->'content_sha256')='string'
          AND (v_payload->>'content_sha256') ~ '^[0-9a-fA-F]{64}$'
          AND (NOT v_payload ? 'to' OR jsonb_typeof(v_payload->'to')='array')
          AND (NOT v_payload ? 'subject' OR jsonb_typeof(v_payload->'subject')='string')
          AND (NOT v_payload ? 'body' OR jsonb_typeof(v_payload->'body')='string'),false) THEN
        v_reason := 'invalid_item';
      ELSIF EXISTS (
        SELECT 1 FROM jsonb_array_elements(v_payload->'tags') AS t(name)
        WHERE jsonb_typeof(t.name)<>'string' OR (t.name #>> '{}') ~ '^[[:space:]]*$|[[:cntrl:]]'
      ) THEN
        v_reason := 'invalid_item';
      ELSE
        v_received_at := (v_payload->>'received_at')::timestamptz;
        v_sent_at := (v_payload->>'sent_at')::timestamptz;
        v_content_sha256 := sha256(convert_to(v_payload->>'raw','UTF8'));
        IF v_content_sha256 <> decode(v_payload->>'content_sha256','hex') THEN
          v_reason := 'digest_mismatch';
        END IF;
      END IF;
    EXCEPTION WHEN data_exception THEN
      v_reason := 'invalid_item';
    END;
  END IF;
  IF v_reason IS NULL THEN
    -- V029 actual_sha256 authenticates only the envelope. Require verified
    -- historical backfill before admitting any new delivery to this mailbox.
    IF EXISTS (
      SELECT 1 FROM public.pst_import_items i
      WHERE i.mailbox_id=p_mailbox_id AND i.tenant_id=v_tenant
        AND i.message_id IS NOT NULL AND i.content_sha256 IS NULL
    ) THEN
      RAISE EXCEPTION 'PST content reconciliation required' USING ERRCODE='23514';
    END IF;

    -- Reconcile immutable destination and measured ordinal evidence. Check
    -- all owners before returning even the lowest committed locator. V035
    -- should index receipts by mailbox, tenant, content digest and message.
    SELECT r.message_id,r.received_at,bool_and(r.user_id=v_owner) OVER (),bool_or(r.delivery) OVER ()
      INTO v_id,v_date,v_same_owner,v_has_delivery
    FROM (
      SELECT d.message_id,d.received_at,d.user_id,true AS delivery
      FROM public.pst_import_deliveries d
      WHERE d.mailbox_id=p_mailbox_id AND d.tenant_id=v_tenant AND d.content_sha256=v_content_sha256
      UNION ALL
      SELECT i.message_id,i.received_at,i.user_id,false
      FROM public.pst_import_items i
      WHERE i.mailbox_id=p_mailbox_id AND i.tenant_id=v_tenant AND i.content_sha256=v_content_sha256
        AND i.message_id IS NOT NULL
    ) r ORDER BY r.message_id,r.received_at LIMIT 1;
    v_duplicate := FOUND;
    IF v_duplicate AND (v_same_owner IS NOT TRUE OR v_id <= 0) THEN
      RAISE EXCEPTION 'PST destination unavailable' USING ERRCODE='42501';
    END IF;
  END IF;

  IF v_reason IS NULL AND NOT v_duplicate THEN
    -- Only a new delivery needs live tags. A rename after delivery cannot
    -- invalidate the original locator. Extra tags cannot evict a location.
    -- Take the lock needed by import_message and the quota charge before
    -- locking any tag, including the destination.
    PERFORM 1 FROM public.mailboxes m
      WHERE m.id=p_mailbox_id AND m.domain_id=v_tenant AND m.user_id=v_owner FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Exchange mailbox unavailable' USING ERRCODE='42501';
    END IF;
    v_extra_tags := ARRAY(
      SELECT DISTINCT t.name FROM jsonb_array_elements_text(v_payload->'tags') AS t(name)
      WHERE t.name <> v_payload->>'destination_tag' ORDER BY t.name
    );
    -- Names are unique per mailbox. Count only eligible rows from the
    -- locked set so a missing or ineligible extra tag rejects the item.
    SELECT max(locked.id) FILTER (WHERE locked.name=v_payload->>'destination_tag'), count(*)
      INTO v_tag_id,v_tag_count
    FROM (
      SELECT t.id,t.name FROM public.tags t
      WHERE t.mailbox_id=p_mailbox_id AND t.tag_type <> 'smart'
        AND (t.name=v_payload->>'destination_tag'
             OR (t.name=ANY(v_extra_tags) AND t.exclusive_group IS NULL))
      ORDER BY t.id FOR SHARE
    ) locked;
    IF v_tag_id IS NULL OR v_tag_count <> 1 + cardinality(v_extra_tags) THEN
      v_reason := 'invalid_item';
    END IF;
  END IF;

  IF v_reason IS NULL AND NOT v_duplicate THEN
    v_date := v_received_at;
    v_bytes := octet_length(convert_to(v_payload->>'raw','UTF8'));
    v_id := public.import_message(p_mailbox_id,v_tag_id,v_payload->>'message_id',v_payload->>'subject',
      v_payload->>'from',NULL,v_payload->'to',NULL,NULL,NULL,NULL,v_payload->>'body',NULL,
      v_bytes,(v_payload->>'is_read')::boolean,(v_payload->>'is_flagged')::boolean,v_payload->>'raw',v_date);
    -- DEFAULT leaves would silently absorb historical months the operator
    -- has not provisioned. Roll back both writes and leave the ordinal open.
    PERFORM 1 FROM public.messages m
      JOIN public.message_tags mt ON mt.message_id=m.id AND mt.received_at=m.received_at
      WHERE m.mailbox_id=p_mailbox_id AND m.id=v_id AND m.received_at=v_date
        AND mt.tag_id=v_tag_id AND mt.is_primary
        AND m.tableoid <> (SELECT partdefid FROM pg_catalog.pg_partitioned_table
                           WHERE partrelid='public.messages'::regclass)
        AND mt.tableoid <> (SELECT partdefid FROM pg_catalog.pg_partitioned_table
                            WHERE partrelid='public.message_tags'::regclass);
    IF NOT FOUND THEN
      RAISE EXCEPTION 'PST destination or monthly partition unavailable' USING ERRCODE='23514';
    END IF;
    UPDATE public.mailboxes SET used_bytes=used_bytes+v_bytes
      WHERE id=p_mailbox_id AND domain_id=v_tenant AND user_id=v_owner AND used_bytes+v_bytes <= quota_bytes;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'PST admission failed' USING ERRCODE='BZ001', HINT='{"type":"over_quota"}';
    END IF;
    FOREACH v_tag_name IN ARRAY v_extra_tags LOOP
      PERFORM public.tag_message(v_id,v_date,v_tag_name,p_mailbox_id,'import',false);
    END LOOP;
  END IF;
  IF v_reason IS NULL AND v_has_delivery IS NOT TRUE THEN
    INSERT INTO public.pst_import_deliveries
      (tenant_id,mailbox_id,user_id,content_sha256,message_id,received_at)
      VALUES (v_tenant,p_mailbox_id,v_owner,v_content_sha256,v_id,v_date);
  END IF;
  IF v_reason IS NULL AND NOT v_duplicate THEN
    IF v_sent_at IS DISTINCT FROM v_date THEN
      UPDATE public.messages m SET sent_at=v_sent_at
        WHERE m.mailbox_id=p_mailbox_id AND m.id=v_id AND m.received_at=v_date;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'PST destination unavailable' USING ERRCODE='42501';
      END IF;
    END IF;
    PERFORM public.append_email_change(p_mailbox_id,public.bump_email_state(p_mailbox_id),v_id,'created');
    PERFORM public.emit_wakeup_bell('sync','mailbox:' || p_mailbox_id || ':0:Email');
  END IF;
  INSERT INTO public.pst_import_items
    (tenant_id,mailbox_id,user_id,batch_id,ordinal,actual_sha256,content_sha256,is_duplicate,
     message_id,received_at,quarantine_reason,quarantined_item)
    VALUES (v_tenant,p_mailbox_id,v_owner,p_batch_id,p_ordinal,v_actual,v_content_sha256,v_duplicate,v_id,v_date,v_reason,
            CASE WHEN v_reason IS NOT NULL THEN p_item END) RETURNING * INTO v_result;
  PERFORM public.audit_write(NULL,'exchange.pst.item','mailbox',p_mailbox_id,NULL,
    jsonb_build_object('batch',p_batch_id,'ordinal',p_ordinal,'message',v_id,
                       'duplicate',v_duplicate,'quarantine',v_reason),NULL,NULL,'core');
  IF NOT v_duplicate THEN
    PERFORM public.app_notify('exchange:' || v_tenant,'{"event":"pst.item"}');
  END IF;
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
ALTER FUNCTION public.pst_import_checkpoint_v2(bigint,uuid) OWNER TO setjoin_worker;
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
REVOKE ALL ON FUNCTION public.pst_import_checkpoint_v2(bigint,uuid) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.pst_import_checkpoint(bigint,uuid) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.pst_import_item(bigint,uuid,integer,bytea) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.ex13_hold_authority() FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.ex13_evidence_owner() FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mailbox_quota_apply(bigint,text,bigint,bigint,bigint) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.mailbox_quota_status(bigint) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.pst_import_checkpoint(bigint,uuid) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.pst_import_checkpoint_v2(bigint,uuid) TO setjoin_app;

-- Source: sql/reducers/jmap_mailbox.sql
-- JMAP Mailbox/* reducers (RFC 8621 §2)

-- normalize_tag_color: server-side whitelist for user-tag (label) colors. The
-- webmail picker offers exactly the 8 TAG_COLORS hues; any other value (arbitrary
-- client text) is rejected to NULL so a client can never store an unbounded/garbage
-- color. Shared by Mailbox/set create + update so the two paths can't drift.
CREATE OR REPLACE FUNCTION normalize_tag_color(p_color TEXT)
RETURNS TEXT AS $$
  SELECT CASE
    WHEN p_color IN ('blue','teal','green','amber','orange','rose','purple','gray')
    THEN p_color
    ELSE NULL
  END;
$$ LANGUAGE sql IMMUTABLE;

-- jmap_mailbox_get: return Mailbox objects for the given account.
-- If p_ids is NULL, returns all tags (mailboxes) for the account.
CREATE OR REPLACE FUNCTION public.jmap_mailbox_get(
  p_mailbox_id BIGINT,
  p_ids        BIGINT[] DEFAULT NULL,
  p_properties TEXT[]   DEFAULT NULL
) RETURNS JSONB SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_actor     BIGINT := NULLIF(current_setting('app.current_user_id',true),'')::bigint;
  v_owner     BIGINT;
  v_result    JSONB := '[]'::JSONB;
  v_obj       JSONB;
  v_row       RECORD;
  v_state     BIGINT;
  v_found     TEXT[] := ARRAY[]::TEXT[];
BEGIN
  -- Only trusted legacy mailbox-only calls can infer an owner. A selected
  -- mailbox alone never establishes an application caller's identity.
  SELECT user_id INTO v_owner FROM public.account_scope(p_mailbox_id);
  SELECT mb.jmap_mailbox_state INTO v_state
  FROM public.mailboxes mb
  WHERE mb.id=p_mailbox_id AND mb.enabled AND public.mailbox_lifecycle_access_allowed(mb.id)
    AND ((v_actor IS NULL AND public.rls_caller_is_privileged() AND mb.user_id IS NOT NULL)
      OR (EXISTS (SELECT 1 FROM public.users u WHERE u.id=v_actor AND u.enabled)
        AND (mb.user_id=v_actor OR EXISTS (
          SELECT 1 FROM public.mailbox_delegates d WHERE d.mailbox_id=mb.id AND d.user_id=v_actor
            AND d.permission IN ('read','full_access','send_as','send_on_behalf')))));
  IF v_state IS NULL THEN
    RAISE EXCEPTION 'Account not found'
      USING ERRCODE = 'BZ006', HINT = '{"type":"accountNotFound"}';
  END IF;
  v_actor := COALESCE(v_actor,v_owner);

  FOR v_row IN
    SELECT t.*,
      (mb.user_id IS NOT DISTINCT FROM v_actor OR COALESCE(md.can_read,false)) AS can_read,
      (mb.user_id IS NOT DISTINCT FROM v_actor OR COALESCE(md.full_access,false)) AS can_manage,
      (mb.user_id IS NOT DISTINCT FROM v_actor OR COALESCE(md.can_submit,false)) AS can_submit
    FROM public.tags t
    JOIN public.mailboxes mb ON mb.id = t.mailbox_id
    LEFT JOIN (
      SELECT mailbox_id, bool_or(permission='full_access') AS full_access,
        bool_or(permission IN ('read','full_access')) AS can_read,
        bool_or(permission IN ('send_as','send_on_behalf')) AS can_submit
      FROM public.mailbox_delegates
      WHERE user_id=v_actor AND permission IN ('read','full_access','send_as','send_on_behalf')
      GROUP BY mailbox_id
    ) md ON md.mailbox_id=mb.id
    WHERE ((t.mailbox_id=p_mailbox_id AND mb.user_id=v_actor)
      OR (md.mailbox_id IS NOT NULL AND (t.mailbox_id=p_mailbox_id OR v_owner=v_actor)))
      AND mb.enabled AND public.mailbox_lifecycle_access_allowed(mb.id)
      AND (p_ids IS NULL OR t.id = ANY(p_ids))
    ORDER BY t.sort_order, t.name
  LOOP
    v_obj := jsonb_build_object(
      'id', v_row.id::TEXT,
      'name', v_row.name,
      'parentId', CASE WHEN v_row.parent_id IS NOT NULL THEN v_row.parent_id::TEXT END,
      'color', v_row.color,
      'role', CASE
        WHEN v_row.name = 'Inbox' THEN 'inbox'
        WHEN v_row.name = 'Sent' THEN 'sent'
        WHEN v_row.name = 'Drafts' THEN 'drafts'
        WHEN v_row.name = 'Trash' THEN 'trash'
        WHEN v_row.name = 'Spam' THEN 'spam'
        WHEN v_row.name = 'Archive' THEN 'archive'
        WHEN v_row.name = 'Templates' THEN 'templates'
        WHEN v_row.name = 'Snoozed' THEN 'snoozed'
        WHEN v_row.name = 'Scheduled' THEN 'scheduled'
        ELSE NULL
      END,
      'sortOrder', v_row.sort_order,
      'myRights', jsonb_build_object(
        'mayReadItems', v_row.can_read,
        'mayAddItems', v_row.can_manage,
        'mayRemoveItems', v_row.can_manage,
        'maySetSeen', v_row.can_read,
        'maySetKeywords', v_row.can_manage,
        'mayCreateChild', v_row.can_manage,
        'mayRename', v_row.can_manage AND v_row.tag_type = 'user',
        'mayDelete', v_row.can_manage AND v_row.tag_type = 'user',
        'maySubmit', v_row.can_submit
      ),
      'isSubscribed', v_row.imap_expose
    );
    -- Suppress counts before projection, including explicit property requests.
    IF v_row.can_read THEN
      v_obj := v_obj || jsonb_build_object(
        'totalEmails', v_row.total_count,
        'unreadEmails', v_row.unread_count,
        'totalThreads', v_row.total_count,
        'unreadThreads', v_row.unread_count
      );
    END IF;
    -- Property projection (RFC 8620 §5.1, #261): when p_properties is given,
    -- retain only requested keys plus id.
    IF p_properties IS NOT NULL THEN
      v_obj := (
        SELECT COALESCE(jsonb_object_agg(k, v), '{}'::JSONB)
        FROM jsonb_each(v_obj) AS e(k, v)
        WHERE e.k = 'id' OR e.k = ANY(p_properties)
      );
    END IF;
    v_result := v_result || v_obj;
    v_found := v_found || v_row.id::TEXT;
  END LOOP;

  RETURN public.build_jmap_get_response(
    p_mailbox_id, v_state, v_result, v_found,
    CASE WHEN p_ids IS NOT NULL
      THEN ARRAY(SELECT x::TEXT FROM unnest(p_ids) AS x) END
  );
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION public.jmap_mailbox_get(bigint,bigint[],text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jmap_mailbox_get(bigint,bigint[],text[]) TO setjoin_app, setjoin_worker;

-- jmap_mailbox_changes: return mailbox ids that changed since p_since_state.
CREATE OR REPLACE FUNCTION jmap_mailbox_changes(
  p_mailbox_id   BIGINT,
  p_since_state  TEXT
) RETURNS JSONB AS $$
DECLARE
  v_current BIGINT;
BEGIN
  SELECT jmap_mailbox_state INTO v_current
  FROM mailboxes WHERE id = p_mailbox_id;
  IF v_current IS NULL THEN
    RAISE EXCEPTION 'Account not found'
      USING ERRCODE = 'BZ006', HINT = '{"type":"accountNotFound"}';
  END IF;

  -- BZ011 on any state mismatch: future state (client ahead) OR gap (state advanced
  -- with no folder-change journal) — both cases are "cannot calculate changes".
  -- Equal state (no changes) falls through to the empty-but-correct return.
  IF p_since_state::BIGINT != v_current THEN
    RAISE EXCEPTION 'Cannot calculate changes'
      USING ERRCODE = 'BZ011', HINT = '{"type":"cannotCalculateChanges"}';
  END IF;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', p_since_state,
    'newState', v_current::TEXT,
    'hasMoreChanges', false,
    'created', '[]'::JSONB,
    'updated', '[]'::JSONB,
    'destroyed', '[]'::JSONB
  );
END;
$$ LANGUAGE plpgsql;

-- bump_mailbox_set_state: bump jmap_mailbox_state for the account and push on the
-- canonical 'tag:{mailbox_id}' channel (the channel the WS/IMAP consumers
-- subscribe to). Shared by the create/update/destroy halves of Mailbox/set so a
-- folder create/rename/destroy reaches the webmail. Returns the new state.
CREATE OR REPLACE FUNCTION bump_mailbox_set_state(
  p_mailbox_id BIGINT,
  p_event      TEXT
) RETURNS BIGINT AS $$
DECLARE
  v_new_state BIGINT;
BEGIN
  UPDATE mailboxes SET jmap_mailbox_state = jmap_mailbox_state + 1
  WHERE id = p_mailbox_id
  RETURNING jmap_mailbox_state INTO v_new_state;

  PERFORM app_notify('tag:' || p_mailbox_id,
    json_build_object('event', p_event, 'state', v_new_state)::TEXT);

  RETURN v_new_state;
END;
$$ LANGUAGE plpgsql;

-- jmap_mailbox_set_create: create new user mailboxes (tags). A "mailbox" in this
-- system is a TAG (a folder is a tag); creating one inserts a user tag
-- (tag_type='user', imap_expose=TRUE) so it surfaces over IMAP + JMAP. System
-- mailboxes (Inbox/Sent/Drafts/Trash/Spam and the other location/snooze/quarantine
-- exclusive-group tags) are NOT creatable here — those carry product semantics and
-- already exist per mailbox — so a create that names one is rejected as notCreated.
-- p_creates maps a client create-key to a JMAP Mailbox object {name, parentId?,
-- sortOrder?, isSubscribed?}. The 'created' map echoes each key -> the new tag id.
CREATE OR REPLACE FUNCTION jmap_mailbox_set_create(
  p_mailbox_id BIGINT,
  p_creates    JSONB
) RETURNS JSONB AS $$
DECLARE
  v_key         TEXT;
  v_obj         JSONB;
  v_created     JSONB := '{}'::JSONB;
  v_notCreated  JSONB := '{}'::JSONB;
  v_new_id      BIGINT;
  v_name        TEXT;
  v_parent_id   BIGINT;
  v_changed     BOOLEAN := FALSE;
  v_new_state   BIGINT;
BEGIN
  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Account not found'
      USING ERRCODE = 'BZ006', HINT = '{"type":"accountNotFound"}';
  END IF;

  FOR v_key, v_obj IN SELECT * FROM jsonb_each(p_creates)
  LOOP
    BEGIN
      v_name := NULLIF(btrim(COALESCE(v_obj->>'name', '')), '');

      -- A name is required and must not collide with an exclusive-group system
      -- tag (Inbox/Sent/Drafts/Trash/Spam/Snoozed/Scheduled/Quarantined etc),
      -- which are product-reserved and created automatically per mailbox.
      IF v_name IS NULL THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidProperties',
            'properties', jsonb_build_array('name'),
            'description', 'name is required'));
        CONTINUE;
      END IF;

      IF EXISTS (
        SELECT 1 FROM tags
        WHERE mailbox_id = p_mailbox_id
          AND tag_type = 'system'
          AND LOWER(name) = LOWER(v_name)
      ) THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'forbidden',
            'description', 'cannot create a system mailbox'));
        CONTINUE;
      END IF;

      -- parentId, if given, must be an existing tag in the SAME mailbox (R3).
      v_parent_id := NULL;
      IF v_obj ? 'parentId' AND v_obj->>'parentId' IS NOT NULL THEN
        v_parent_id := (v_obj->>'parentId')::BIGINT;
        IF NOT EXISTS (SELECT 1 FROM tags WHERE id = v_parent_id AND mailbox_id = p_mailbox_id) THEN
          v_notCreated := v_notCreated || jsonb_build_object(v_key,
            jsonb_build_object('type', 'invalidProperties',
              'properties', jsonb_build_array('parentId'),
              'description', 'parent mailbox not found'));
          CONTINUE;
        END IF;
      END IF;

      INSERT INTO tags (mailbox_id, parent_id, name, color, tag_type, sort_order, imap_expose)
      VALUES (
        p_mailbox_id, v_parent_id, v_name, normalize_tag_color(v_obj->>'color'), 'user',
        COALESCE((v_obj->>'sortOrder')::INT, 100),
        COALESCE((v_obj->>'isSubscribed')::BOOL, TRUE)
      )
      RETURNING id INTO v_new_id;

      v_created := v_created || jsonb_build_object(v_key,
        jsonb_build_object('id', v_new_id::TEXT));
      v_changed := TRUE;
    EXCEPTION
      WHEN unique_violation THEN
        -- A user tag with this name already exists in the mailbox.
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidProperties',
            'properties', jsonb_build_array('name'),
            'description', 'a mailbox with this name already exists'));
      WHEN OTHERS THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidArguments',
            'description', 'create failed'));
    END;
  END LOOP;

  IF v_changed THEN
    v_new_state := bump_mailbox_set_state(p_mailbox_id, 'mailbox_created');
  ELSE
    SELECT jmap_mailbox_state INTO v_new_state FROM mailboxes WHERE id = p_mailbox_id;
  END IF;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', CASE WHEN v_changed THEN (v_new_state - 1)::TEXT ELSE v_new_state::TEXT END,
    'newState', v_new_state::TEXT,
    'created', v_created,
    'notCreated', v_notCreated
  );
END;
$$ LANGUAGE plpgsql;

-- jmap_mailbox_set_destroy: destroy user mailboxes (tags). Per RFC 8621 §2.5 a
-- Mailbox may only be destroyed when empty (no Email belongs to it) — here that
-- means the tag has no message_tags rows; a non-empty tag returns notDestroyed
-- with a mailboxHasEmail SetError (NOT a cascade delete — message_tags has
-- ON DELETE CASCADE on tag_id, so a blind DELETE would silently strip the label
-- off live mail). System tags are never destroyable (forbidden). R3: every probe
-- and the DELETE are scoped to p_mailbox_id, so a foreign tag id is notFound.
CREATE OR REPLACE FUNCTION jmap_mailbox_set_destroy(
  p_mailbox_id BIGINT,
  p_ids        BIGINT[]
) RETURNS JSONB AS $$
DECLARE
  v_id          BIGINT;
  v_destroyed   JSONB := '[]'::JSONB;
  v_notDestroyed JSONB := '{}'::JSONB;
  v_tag_type    TEXT;
  v_has_email   BOOLEAN;
  v_has_child   BOOLEAN;
  v_changed     BOOLEAN := FALSE;
  v_new_state   BIGINT;
BEGIN
  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Account not found'
      USING ERRCODE = 'BZ006', HINT = '{"type":"accountNotFound"}';
  END IF;

  FOR v_id IN SELECT x FROM unnest(COALESCE(p_ids, ARRAY[]::BIGINT[])) AS x ORDER BY x
  LOOP
    BEGIN
      SELECT tag_type INTO v_tag_type
      FROM tags WHERE id = v_id AND mailbox_id = p_mailbox_id;

      IF v_tag_type IS NULL THEN
        v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'notFound', 'description', 'mailbox not found'));
        CONTINUE;
      END IF;

      -- System tags (Inbox/Sent/Drafts/Trash/Spam, location/snooze/quarantine
      -- exclusive groups) carry product semantics and are never destroyable.
      IF v_tag_type = 'system' THEN
        v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'forbidden', 'description', 'cannot destroy a system mailbox'));
        CONTINUE;
      END IF;

      -- A mailbox can only be destroyed when it holds no Email (RFC 8621 §2.5).
      v_has_email := EXISTS (SELECT 1 FROM message_tags WHERE tag_id = v_id);
      IF v_has_email THEN
        v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'mailboxHasEmail', 'description', 'mailbox is not empty'));
        CONTINUE;
      END IF;

      -- Refuse to orphan child mailboxes (RFC 8621 §2.5 — must have no children).
      v_has_child := EXISTS (SELECT 1 FROM tags WHERE parent_id = v_id AND mailbox_id = p_mailbox_id);
      IF v_has_child THEN
        v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'mailboxHasChild', 'description', 'mailbox has child mailboxes'));
        CONTINUE;
      END IF;

      DELETE FROM tags WHERE id = v_id AND mailbox_id = p_mailbox_id AND tag_type = 'user';
      IF FOUND THEN
        v_destroyed := v_destroyed || to_jsonb(v_id::TEXT);
        v_changed := TRUE;
      ELSE
        v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'notFound', 'description', 'mailbox not found'));
      END IF;
    EXCEPTION WHEN OTHERS THEN
      v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
        jsonb_build_object('type', 'invalidArguments', 'description', 'destroy failed'));
    END;
  END LOOP;

  IF v_changed THEN
    v_new_state := bump_mailbox_set_state(p_mailbox_id, 'mailbox_destroyed');
  ELSE
    SELECT jmap_mailbox_state INTO v_new_state FROM mailboxes WHERE id = p_mailbox_id;
  END IF;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', CASE WHEN v_changed THEN (v_new_state - 1)::TEXT ELSE v_new_state::TEXT END,
    'newState', v_new_state::TEXT,
    'destroyed', v_destroyed,
    'notDestroyed', v_notDestroyed
  );
END;
$$ LANGUAGE plpgsql;

-- jmap_mailbox_set_update: update mailbox properties (name, parentId, sortOrder, isSubscribed).
-- Does NOT handle create or destroy.
CREATE OR REPLACE FUNCTION jmap_mailbox_set_update(
  p_mailbox_id BIGINT,
  p_updates    JSONB
) RETURNS JSONB AS $$
DECLARE
  v_id          BIGINT;
  v_patch       JSONB;
  v_updated     JSONB := '[]'::JSONB;
  v_notUpdated  JSONB := '{}'::JSONB;
  v_new_state   BIGINT;
  v_new_parent  BIGINT;
BEGIN
  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;

  FOR v_id, v_patch IN SELECT k::BIGINT, v FROM jsonb_each(p_updates) AS t(k, v) ORDER BY k::BIGINT
  LOOP
    BEGIN
      -- Prevent rename/reparent/recolor of system tags (Inbox/Sent/… carry product
      -- semantics + render with icons, not user hues — recolor is meaningless there).
      IF EXISTS (SELECT 1 FROM tags WHERE id = v_id AND mailbox_id = p_mailbox_id AND tag_type = 'system'  -- #478: own tags only
                 AND (v_patch ? 'name' OR v_patch ? 'parentId' OR v_patch ? 'color')) THEN
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'invalidArguments', 'description', 'Cannot modify system tag'));
        CONTINUE;
      END IF;

      -- Validate parentId when the patch sets it. set_create only checks
      -- same-mailbox existence (a fresh tag has no descendants); set_update must
      -- ALSO reject self-parent and cycles, since reparenting an existing tag
      -- under its own descendant would form a loop a recursive client tree-builder
      -- could spin on. Without this, the bare COALESCE accepted ANY parentId value
      -- (incl. a foreign mailbox's tag id).
      IF v_patch ? 'parentId' AND v_patch->>'parentId' IS NOT NULL THEN
        v_new_parent := (v_patch->>'parentId')::BIGINT;
        IF v_new_parent = v_id
           OR NOT EXISTS (SELECT 1 FROM tags WHERE id = v_new_parent AND mailbox_id = p_mailbox_id)
           OR EXISTS (
             WITH RECURSIVE anc(id, parent_id) AS (
               SELECT id, parent_id FROM tags WHERE id = v_new_parent AND mailbox_id = p_mailbox_id
               UNION ALL
               SELECT t.id, t.parent_id FROM tags t
                 JOIN anc ON t.id = anc.parent_id
                WHERE t.mailbox_id = p_mailbox_id
             )
             SELECT 1 FROM anc WHERE id = v_id
           ) THEN
          v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
            jsonb_build_object('type', 'invalidProperties',
              'properties', jsonb_build_array('parentId'),
              'description', 'invalid parent mailbox'));
          CONTINUE;
        END IF;
      END IF;

      -- color: patch-present + whitelist guarded in one COALESCE — an absent key or
      -- an out-of-whitelist hue both normalize to NULL and keep the existing color;
      -- only a present, whitelisted hue recolors the user tag.
      UPDATE tags SET
        name = COALESCE(v_patch->>'name', name),
        color = COALESCE(normalize_tag_color(v_patch->>'color'), color),
        parent_id = CASE WHEN v_patch ? 'parentId' THEN (v_patch->>'parentId')::BIGINT ELSE parent_id END,
        sort_order = COALESCE((v_patch->>'sortOrder')::INT, sort_order),
        imap_expose = COALESCE((v_patch->>'isSubscribed')::BOOL, imap_expose),
        updated_at = now()
      WHERE id = v_id AND mailbox_id = p_mailbox_id;

      IF FOUND THEN
        v_updated := v_updated || to_jsonb(v_id);
      ELSE
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'notFound', 'description', 'tag not found'));
      END IF;
    EXCEPTION WHEN OTHERS THEN
      v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
        jsonb_build_object('type', 'invalidArguments', 'description', 'update failed'));
    END;
  END LOOP;

  -- Bump the mailbox/tag-level state and push on the canonical
  -- 'tag:{mailbox_id}' channel (the channel the WS/IMAP consumers subscribe
  -- to). The legacy 'mailbox:{id}' channel had NO subscriber, so Mailbox/set
  -- (folder rename/reparent/subscribe) never reached the webmail. The push
  -- payload carries 'state' so the consumer wakes and re-reads jmap_mailbox_state.
  v_new_state := bump_mailbox_set_state(p_mailbox_id, 'mailbox_updated');

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', (v_new_state - 1)::TEXT,
    'newState', v_new_state::TEXT,
    'updated', v_updated,
    'notUpdated', v_notUpdated
  );
END;
$$ LANGUAGE plpgsql;

-- jmap_mailbox_query: search mailboxes (tags) with filter/sort/pagination.
-- Returns {accountId, state, position, total, ids} per JMAP /query pattern.
CREATE OR REPLACE FUNCTION jmap_mailbox_query(
  p_mailbox_id BIGINT,
  p_filter     JSONB DEFAULT NULL,
  p_sort       JSONB DEFAULT NULL,
  p_position   INT   DEFAULT 0,
  p_limit      INT   DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_state     BIGINT;
  v_total     BIGINT;
  v_ids       JSONB;
  v_where     TEXT := '';
  v_order     TEXT := 'ORDER BY t.sort_order, t.name';
  v_limit     INT  := COALESCE(p_limit, 50);
  v_filter_name TEXT;
  v_filter_role TEXT;
BEGIN
  IF v_limit < 1 THEN v_limit := 1; END IF;
  IF v_limit > 256 THEN v_limit := 256; END IF;

  SELECT jmap_mailbox_state INTO v_state FROM mailboxes WHERE id = p_mailbox_id;
  IF v_state IS NULL THEN
    RAISE EXCEPTION 'Account not found'
      USING ERRCODE = 'BZ006', HINT = '{"type":"accountNotFound"}';
  END IF;

  v_where := format('t.mailbox_id = %s', p_mailbox_id);

  IF p_filter IS NOT NULL THEN
    IF p_filter ? 'parentId' AND p_filter->>'parentId' IS NOT NULL THEN
      v_where := v_where || format(' AND t.parent_id = %s', (p_filter->>'parentId')::BIGINT);
    END IF;
    IF p_filter ? 'name' AND p_filter->>'name' IS NOT NULL THEN
      v_filter_name := p_filter->>'name';
      v_filter_name := '%' || v_filter_name || '%';
      v_where := v_where || format(' AND t.name ILIKE %L', v_filter_name);
    END IF;
    IF p_filter ? 'role' AND p_filter->>'role' IS NOT NULL THEN
      v_filter_role := p_filter->>'role';
      v_where := v_where || format(' AND LOWER(t.name) = LOWER(%L)', v_filter_role);
    END IF;
    IF p_filter ? 'hasAnyRole' AND (p_filter->>'hasAnyRole')::BOOL THEN
      v_where := v_where || ' AND LOWER(t.name) IN (''inbox'',''sent'',''drafts'',''trash'',''spam'',''archive'',''templates'')';
    END IF;
    IF p_filter ? 'isSubscribed' THEN
      v_where := v_where || format(' AND t.imap_expose = %L', (p_filter->>'isSubscribed')::BOOL);
    END IF;
  END IF;

  IF p_sort IS NOT NULL AND jsonb_array_length(p_sort) > 0 THEN
    v_order := 'ORDER BY ';
    FOR i IN 0..jsonb_array_length(p_sort)-1 LOOP
      DECLARE
        v_sort_obj JSONB := p_sort->i;
        v_prop     TEXT := v_sort_obj->>'property';
        v_asc      BOOL := COALESCE(v_sort_obj->>'isAscending', 'true') = 'true';
      BEGIN
        IF i > 0 THEN v_order := v_order || ', '; END IF;
        IF v_prop = 'sortOrder' THEN
          v_order := v_order || 't.sort_order ' || CASE WHEN v_asc THEN 'ASC' ELSE 'DESC' END;
        ELSIF v_prop = 'name' THEN
          v_order := v_order || 't.name ' || CASE WHEN v_asc THEN 'ASC' ELSE 'DESC' END;
        ELSE
          v_order := v_order || 't.sort_order ASC';
        END IF;
      END;
    END LOOP;
  END IF;

  EXECUTE 'SELECT COUNT(*) FROM tags t WHERE ' || v_where INTO v_total;
  EXECUTE 'SELECT COALESCE(to_jsonb(array_agg(id::TEXT)), ''[]''::JSONB) FROM (SELECT id FROM tags t WHERE ' || v_where || ' ' || v_order || ' LIMIT ' || v_limit || ' OFFSET ' || p_position || ') sub'
    INTO v_ids;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'state', v_state::TEXT,
    'canCalculateChanges', true,
    'position', p_position,
    'total', v_total,
    'ids', COALESCE(v_ids, '[]'::JSONB)
  );
END;
$$ LANGUAGE plpgsql;

-- jmap_mailbox_query_changes: return mailbox ids that changed since a query state.
CREATE OR REPLACE FUNCTION jmap_mailbox_query_changes(
  p_mailbox_id         BIGINT,
  p_filter             JSONB DEFAULT NULL,
  p_sort               JSONB DEFAULT NULL,
  p_since_query_state  TEXT DEFAULT '0'
) RETURNS JSONB AS $$
DECLARE
  v_current_state BIGINT;
  v_since_state   BIGINT;
BEGIN
  v_since_state := p_since_query_state::BIGINT;

  SELECT jmap_mailbox_state INTO v_current_state FROM mailboxes WHERE id = p_mailbox_id;
  IF v_current_state IS NULL THEN
    RAISE EXCEPTION 'Account not found'
      USING ERRCODE = 'BZ006', HINT = '{"type":"accountNotFound"}';
  END IF;

  -- BZ011 on any state mismatch: jmap_mailbox_set_destroy hard-DELETEs the tag
  -- row with no tombstone, so a "removed" folder can never be enumerated once
  -- state has advanced past it — the naive '[]' removed was always wrong for a
  -- destroy. Byte-follow jmap_mailbox_changes' guard: equal state (no changes)
  -- is the only case answerable correctly; any diff forces the client to
  -- re-query from scratch instead of silently keeping a destroyed folder.
  IF v_since_state != v_current_state THEN
    RAISE EXCEPTION 'Cannot calculate changes'
      USING ERRCODE = 'BZ011', HINT = '{"type":"cannotCalculateChanges"}';
  END IF;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldQueryState', p_since_query_state,
    'newQueryState', v_current_state::TEXT,
    'removed', '[]'::JSONB,
    'added', '[]'::JSONB
  );
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/mail_policy_write_guard.sql
CREATE OR REPLACE FUNCTION public.mail_policy_write_guard()
RETURNS trigger
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_actor bigint;
BEGIN
  IF TG_OP = 'INSERT' THEN
    -- Accept the paired V035 defaults and legacy inserts that enable both.
    -- Mixed policies still require an authorized policy update.
    IF NEW.delegated_sent_policy = 'both'
       AND NEW.message_copy_for_sent_as_enabled = NEW.message_copy_for_send_on_behalf_enabled THEN
      RETURN NEW;
    END IF;

    RAISE EXCEPTION
      'mailboxes must be created with the default Sent policy'
      USING ERRCODE = '42501';
  END IF;

  IF NEW.delegated_sent_policy
       IS NOT DISTINCT FROM OLD.delegated_sent_policy
     AND NEW.message_copy_for_sent_as_enabled IS NOT DISTINCT FROM OLD.message_copy_for_sent_as_enabled
     AND NEW.message_copy_for_send_on_behalf_enabled IS NOT DISTINCT FROM OLD.message_copy_for_send_on_behalf_enabled
  THEN
    RETURN NEW;
  END IF;

  IF current_user <> 'setjoin_worker'
     OR NOT public.rls_caller_is_privileged()
  THEN
    RAISE EXCEPTION 'administrator policy command required'
      USING ERRCODE = '42501';
  END IF;

  v_actor := NULLIF(
    current_setting('app.mail_policy_actor', true),
    ''
  )::bigint;

  IF v_actor IS NULL OR v_actor IS DISTINCT FROM NULLIF(current_setting('app.current_user_id',true),'')::bigint
     OR public.mail_delegation_admin_allowed(
       v_actor, OLD.id
     ) IS DISTINCT FROM TRUE
     OR NEW.id IS DISTINCT FROM OLD.id
     OR NEW.domain_id IS DISTINCT FROM OLD.domain_id
  THEN
    RAISE EXCEPTION 'administrator policy command required'
      USING ERRCODE = '42501';
  END IF;

  RETURN NEW;
END;
$$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.mail_policy_write_guard() OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_policy_write_guard() FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_policy_write_guard() TO setjoin_worker;

-- Source: sql/reducers/mail_delegation_policy_set.sql
-- Keep the worker-only V017 signature. p_policy accepts a legacy policy name
-- or a JSON patch, e.g. {"messageCopyForSentAsEnabled":true,
-- "messageCopyForSendOnBehalfEnabled":false}. Omitted settings stay unchanged.
CREATE OR REPLACE FUNCTION public.mail_delegation_policy_set(
  p_actor_user_id bigint, p_mailbox_id bigint, p_policy text, p_reason text
) RETURNS void LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_previous text := current_setting('app.current_user_id',true);
  v_previous_policy_actor text := current_setting('app.mail_policy_actor',true);
  v_patch jsonb;
  v_old jsonb;
  v_new jsonb;
BEGIN
  IF p_policy IS JSON OBJECT WITH UNIQUE KEYS AND pg_input_is_valid(p_policy,'jsonb') THEN
    v_patch := p_policy::jsonb;
  ELSE
    v_patch := jsonb_build_object('policy',p_policy);
  END IF;
  IF NULLIF(btrim(p_reason),'') IS NULL OR v_patch = '{}'::jsonb
     OR v_patch - ARRAY['policy','messageCopyForSentAsEnabled','messageCopyForSendOnBehalfEnabled'] <> '{}'::jsonb
     OR (v_patch ? 'policy' AND COALESCE(v_patch->>'policy','') NOT IN ('both','shared_only','delegate_only'))
     OR jsonb_typeof(v_patch->'messageCopyForSentAsEnabled') <> 'boolean'
     OR jsonb_typeof(v_patch->'messageCopyForSendOnBehalfEnabled') <> 'boolean' THEN
    RAISE EXCEPTION 'Policy and audit reason required'
      USING ERRCODE='BZ301', HINT='{"type":"invalidArguments"}';
  END IF;
  PERFORM set_config('app.current_user_id',p_actor_user_id::text,true);
  PERFORM set_config('app.mail_policy_actor',p_actor_user_id::text,true);
  SELECT jsonb_build_object(
    'policy',delegated_sent_policy,
    'messageCopyForSentAsEnabled',message_copy_for_sent_as_enabled,
    'messageCopyForSendOnBehalfEnabled',message_copy_for_send_on_behalf_enabled)
  INTO v_old FROM public.mailboxes
  WHERE id=p_mailbox_id AND public.mail_delegation_admin_allowed(p_actor_user_id,id) FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Mailbox unavailable' USING ERRCODE='BZ114';
  END IF;

  v_new := v_old || v_patch;
  IF v_old IS DISTINCT FROM v_new THEN
    UPDATE public.mailboxes SET
      delegated_sent_policy=v_new->>'policy',
      message_copy_for_sent_as_enabled=(v_new->'messageCopyForSentAsEnabled')::boolean,
      message_copy_for_send_on_behalf_enabled=(v_new->'messageCopyForSendOnBehalfEnabled')::boolean
    WHERE id=p_mailbox_id AND public.mail_delegation_admin_allowed(p_actor_user_id,id);
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Mailbox unavailable' USING ERRCODE='BZ114';
    END IF;
    PERFORM public.audit_write(p_actor_user_id,'delegated_sent_policy_changed','mailbox',p_mailbox_id,
      v_old,v_new,NULL,p_reason,'core');
    PERFORM public.notify_state_change(p_mailbox_id,NULL,NULL,'updated');
  END IF;
  PERFORM set_config('app.mail_policy_actor',COALESCE(v_previous_policy_actor,''),true);
  PERFORM set_config('app.current_user_id',COALESCE(v_previous,''),true);
EXCEPTION WHEN OTHERS THEN
  PERFORM set_config('app.mail_policy_actor',COALESCE(v_previous_policy_actor,''),true);
  PERFORM set_config('app.current_user_id',COALESCE(v_previous,''),true);
  RAISE;
END;
$$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.mail_delegation_policy_set(bigint,bigint,text,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_delegation_policy_set(bigint,bigint,text,text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_delegation_policy_set(bigint,bigint,text,text) TO setjoin_worker;

-- Source: sql/reducers/mail_submit_identity.sql
CREATE OR REPLACE FUNCTION public.mail_submit_identity(
  p_user_id bigint, p_mailbox_id bigint, p_from_addr text, p_mode text, p_lock boolean
) RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_actor public.users%ROWTYPE;
  v_box public.mailboxes%ROWTYPE;
  v_personal bigint;
  v_mode text := p_mode;
  v_selector text := lower(btrim(p_from_addr));
  v_shared text;
  v_behalf boolean;
  v_grant public.mailbox_delegates%ROWTYPE;
BEGIN
  IF p_lock THEN
    PERFORM 1 FROM public.users WHERE id=p_user_id FOR SHARE;
    PERFORM 1 FROM public.mailboxes WHERE id=p_mailbox_id
      OR (user_id=p_user_id AND is_primary) ORDER BY id FOR UPDATE;
    PERFORM 1 FROM public.mailbox_lifecycle l JOIN public.mailboxes mb ON mb.id=l.mailbox_id
      WHERE mb.id=p_mailbox_id OR (mb.user_id=p_user_id AND mb.is_primary)
      ORDER BY l.mailbox_id FOR SHARE OF l;
    PERFORM 1 FROM public.mailbox_delegates
      WHERE mailbox_id=p_mailbox_id AND user_id=p_user_id ORDER BY permission FOR SHARE;
    PERFORM 1 FROM public.aliases a JOIN public.mailboxes m ON m.id=a.mailbox_id
      WHERE lower(a.email)=v_selector AND (a.mailbox_id=p_mailbox_id
        OR (m.user_id=p_user_id AND m.is_primary)) FOR SHARE OF a;
  END IF;
  SELECT * INTO v_actor FROM public.users WHERE id=p_user_id AND enabled;
  SELECT * INTO v_box FROM public.mailboxes WHERE id=p_mailbox_id AND enabled
    AND public.mailbox_lifecycle_access_allowed(id);
  IF v_actor.id IS NULL OR v_box.id IS NULL THEN
    RAISE EXCEPTION 'Mailbox unavailable' USING ERRCODE='BZ002', HINT='{"type":"forbidden"}';
  END IF;
  IF NULLIF(v_selector,'') IS NULL OR v_selector ~ '[[:cntrl:]]' OR p_from_addr<>btrim(p_from_addr) THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  SELECT id INTO v_personal FROM public.mailboxes WHERE user_id=p_user_id AND is_primary
    AND enabled AND public.mailbox_lifecycle_access_allowed(id);
  IF lower(v_box.email)=v_selector THEN
    v_shared := v_box.email;
  ELSE
    SELECT email INTO v_shared FROM public.aliases WHERE mailbox_id=p_mailbox_id AND lower(email)=v_selector;
  END IF;
  IF v_box.user_id=p_user_id THEN
    IF v_shared IS NULL OR COALESCE(v_mode,'owner') <> 'owner' THEN
      RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;
    v_mode := 'owner';
  ELSE
    v_behalf := lower(v_actor.email)=v_selector OR EXISTS (
      SELECT 1 FROM public.aliases WHERE mailbox_id=v_personal AND lower(email)=v_selector);
    IF (p_mode IS NOT NULL AND p_mode NOT IN ('send_as','send_on_behalf'))
       OR (v_shared IS NOT NULL AND v_behalf) THEN
      RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;
    -- Select one grant before validating the selector. Replays supply the
    -- recorded mode and compare the entire authority, including grant_instance.
    SELECT * INTO v_grant FROM public.mailbox_delegates d
    WHERE d.mailbox_id=p_mailbox_id AND d.user_id=p_user_id
      AND d.permission IN ('send_as','send_on_behalf')
      AND (p_mode IS NULL OR d.permission=p_mode)
    ORDER BY CASE d.permission WHEN 'send_as' THEN 0 ELSE 1 END
    LIMIT 1;
    v_mode := v_grant.permission;
    IF v_grant.grant_instance IS NULL
       OR (v_mode='send_as' AND v_shared IS NULL)
       OR (v_mode='send_on_behalf' AND (v_behalf IS NOT TRUE OR v_shared IS NOT NULL))
       OR (v_personal IS NULL AND public.mail_sent_policy(v_box,v_mode) <> 'shared_only') THEN
      RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;
  END IF;
  RETURN jsonb_build_object('actor_user_id',p_user_id,'submission_mailbox_id',p_mailbox_id,
    'personal_mailbox_id',v_personal,'mode',v_mode,'permission',v_grant.permission,
    'grant_instance',v_grant.grant_instance,'authorized_from',v_selector,'envelope_from',v_selector,
    'wire_from',CASE WHEN v_mode='send_on_behalf' THEN v_box.email ELSE v_shared END,
    'wire_from_name',CASE WHEN v_mode='owner' THEN v_actor.display_name
                          ELSE COALESCE(NULLIF(btrim(v_box.display_name),''),v_box.email) END,
    'sender_addr',CASE WHEN v_mode='send_on_behalf' THEN v_actor.email END);
END;
$$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.mail_submit_identity(bigint,bigint,text,text,boolean) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_submit_identity(bigint,bigint,text,text,boolean) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_submit_identity(bigint,bigint,text,text,boolean) TO setjoin_worker;

-- Source: sql/reducers/retention.sql
-- Retention reducers: tag messages with their governing retention policy
-- at delivery time, then purge expired tags on a daily schedule.

-- tag_retention: pick the most specific applicable retention_policy for the
-- target mailbox's domain, or the global default if none is domain-specific.
-- No policy → no tag (retention silently disabled for that domain).
-- Called from deliver() and send() after the message row is committed.
CREATE OR REPLACE FUNCTION tag_retention(
  p_message_id  BIGINT,
  p_received_at TIMESTAMPTZ,
  p_mailbox_id  BIGINT
) RETURNS VOID AS $$
DECLARE
  v_domain_id BIGINT;
  v_policy    RECORD;
  v_expires   TIMESTAMPTZ;
BEGIN
  -- Domain behind the mailbox via the one resolver seam (ADR-003), not a
  -- hand-join of `mailboxes`. Same lookup; centralises the mapping.
  SELECT domain_id INTO v_domain_id FROM account_scope(p_mailbox_id);

  -- Domain-specific policy wins over global default.
  SELECT * INTO v_policy
  FROM retention_policies
  WHERE (domain_id = v_domain_id) OR (domain_id IS NULL AND is_default)
  ORDER BY (domain_id IS NOT NULL) DESC, id ASC
  LIMIT 1;

  IF v_policy.id IS NULL THEN
    RETURN;
  END IF;

  v_expires := CASE
                 WHEN v_policy.retain_days IS NULL THEN NULL  -- keep forever
                 ELSE p_received_at + make_interval(days => v_policy.retain_days)
               END;

  INSERT INTO message_retention_tags (message_id, received_at, policy_id, expires_at)
  VALUES (p_message_id, p_received_at, v_policy.id, v_expires)
  ON CONFLICT (message_id, received_at) DO NOTHING;
END;
$$ LANGUAGE plpgsql;

-- enforce_retention: pg_cron worker. Processes message_retention_tags whose
-- expires_at is in the past. Only the 'delete' action is processed; 'hold'
-- is a no-op (leave the message in place).
--
-- Exclude item and mailbox holds before both limits so expired held tags
-- cannot fill every batch. The DELETE triggers still catch concurrent holds.
CREATE OR REPLACE FUNCTION enforce_retention(p_batch_size INT DEFAULT 1000) RETURNS INT
SET search_path = pg_catalog, public AS $$
DECLARE
  v_row             RECORD;
  v_new_email_state BIGINT;
  v_deleted         INT := 0;
BEGIN
  -- Canonical #481 lock order: pre-lock all distinct affected mailboxes in
  -- deterministic ascending order before deleting retention tags / messages.
  PERFORM 1
    FROM mailboxes
   WHERE id IN (
     SELECT m.mailbox_id
       FROM message_retention_tags t
       JOIN retention_policies p ON p.id = t.policy_id
       JOIN messages m ON m.id = t.message_id AND m.received_at = t.received_at
       JOIN mailboxes mb ON mb.id = m.mailbox_id
      WHERE t.expires_at IS NOT NULL
        AND t.expires_at <= now()
        AND p.action = 'delete'
        AND NOT m.held
        AND NOT mb.litigation_hold
      ORDER BY t.expires_at, t.message_id, t.received_at
      LIMIT p_batch_size
   )
   ORDER BY id
   FOR UPDATE;

  FOR v_row IN
    SELECT * FROM (
      SELECT t.message_id, t.received_at, p.action,
             m.message_id AS rfc_msgid, m.from_addr, m.mailbox_id,
             m.size_bytes, m.imap_uid, m.folder_id,
             (SELECT mt.tag_id FROM message_tags mt
               WHERE mt.message_id = m.id AND mt.received_at = m.received_at AND mt.is_primary = TRUE
               LIMIT 1) AS primary_tag_id
      FROM message_retention_tags t
      JOIN retention_policies p ON p.id = t.policy_id
      JOIN messages m ON m.id = t.message_id AND m.received_at = t.received_at
      JOIN mailboxes mb ON mb.id = m.mailbox_id
      WHERE t.expires_at IS NOT NULL
        AND t.expires_at <= now()
        AND p.action = 'delete'
        AND NOT m.held
        AND NOT mb.litigation_hold
      ORDER BY t.expires_at, t.message_id, t.received_at
      LIMIT p_batch_size
    ) batch
    ORDER BY batch.mailbox_id, batch.message_id, batch.received_at
  LOOP
    BEGIN
      PERFORM 1 FROM mailboxes WHERE id = v_row.mailbox_id FOR UPDATE;

      DELETE FROM message_retention_tags
      WHERE message_id = v_row.message_id AND received_at = v_row.received_at;

      DELETE FROM messages
      WHERE id = v_row.message_id AND received_at = v_row.received_at;
      IF NOT FOUND THEN
        CONTINUE;
      END IF;

      PERFORM trace(v_row.rfc_msgid, 'expired', v_row.from_addr, '',
        NULL, jsonb_build_object('policy_action', 'delete',
                                 'mailbox_id', v_row.mailbox_id));

      -- Free the mailbox quota + advance JMAP state with a precise 'destroyed'
      -- journal entry carrying (collection_id, imap_uid) so both JMAP Email/changes
      -- and IMAP QRESYNC VANISHED observe retention deletes incrementally (#554).
      -- The message_tags ON DELETE CASCADE counter trigger (trg_message_tags_counters)
      -- already decrements tags.total_count/unread_count for this message.
      UPDATE mailboxes
      SET used_bytes         = GREATEST(0, used_bytes - v_row.size_bytes),
          jmap_mailbox_state = jmap_mailbox_state + 1,
          jmap_email_state   = jmap_email_state + 1
      WHERE id = v_row.mailbox_id
      RETURNING jmap_email_state INTO v_new_email_state;
      PERFORM append_email_change(
        v_row.mailbox_id, v_new_email_state, v_row.message_id, 'destroyed',
        COALESCE(v_row.primary_tag_id, v_row.folder_id), v_row.imap_uid
      );

      v_deleted := v_deleted + 1;

    EXCEPTION WHEN SQLSTATE 'BZ015' THEN
      -- ONLY the litigation-hold trigger (trg_messages_hold_check raises BZ015) is a
      -- "skip this row, keep going" outcome. Catching WHEN OTHERS silently miscounted
      -- every other failure (OOM, constraint/permission error, replication lag) as a
      -- litigation hold and reported apparent success. Let any non-BZ015 exception
      -- propagate so the enforcer fails loudly instead of lying. (Mirrors
      -- content_purge_messages, which had this exact hazard and was narrowed first.)
      NULL;
    END;
  END LOOP;

  RETURN v_deleted;
END;
$$ LANGUAGE plpgsql;

-- Register pg_cron enforcer: runs daily at 02:05.
-- Batch size scales dynamically with queue depth to prevent multi-year backlogs.
-- [pg_cron→Go cron worker] SELECT cron.schedule('enforce-retention', '5 2 * * *',
--   $$ SELECT enforce_retention(LEAST(GREATEST(1000,

-- Source: sql/reducers/rule_apply_action.sql
-- TRUE means the action was admitted, including an idempotent repeat.
-- Suppression is decided here, beside each action, for every caller.
CREATE OR REPLACE FUNCTION public.rule_apply_action(
  p_message_id  BIGINT,
  p_received_at TIMESTAMPTZ,
  p_mailbox_id  BIGINT,
  p_action      JSONB,
  p_rule_id     BIGINT,
  p_organize_only BOOLEAN
) RETURNS BOOLEAN LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  v_type      TEXT := p_action->>'type';
  v_params    JSONB := p_action->'params';
  v_folder_id      BIGINT;
  v_forward_to     TEXT;
  v_was_primary    BOOLEAN;
  v_location_count BIGINT;
  v_muted_tag_id   BIGINT;
  v_muted_added    BOOLEAN := FALSE;
  v_email_state    BIGINT;
BEGIN
  -- Retro sweep (organize_only) must NOT re-fire send-time actions: forward_to /
  -- redirect / bcc queue or mutate the outbound recipient set, add_header /
  -- append_footer inject into outbound MIME — replaying any of them over
  -- historical mail would mass re-send. Organize actions (move_to / flag /
  -- mark_read / categorize / archive / mute_thread / delete / discard) reshape only
  -- the local mailbox and still run. Single root-cause guard in the shared reducer
  -- (all callers route through here), not a fork.
  IF p_organize_only AND v_type IN ('forward_to','redirect','bcc','append_footer','add_header') THEN
    RETURN FALSE;
  END IF;

  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;

  CASE v_type

    WHEN 'move_to' THEN
      SELECT id INTO v_folder_id FROM tags
      WHERE mailbox_id = p_mailbox_id
        AND name = COALESCE(NULLIF(v_params->>'folder', ''), NULLIF(v_params->>'role', ''))
      LIMIT 1;
      IF v_folder_id IS NULL THEN
        RETURN FALSE;
      END IF;
      PERFORM transition_message_location(
        p_message_id, p_received_at,
        (SELECT name FROM tags WHERE id = v_folder_id AND mailbox_id = p_mailbox_id),
        p_mailbox_id, 'rule');

    WHEN 'archive', 'mute_thread' THEN
      -- Check target tag existence before locking/removing the location tag so a
      -- missing Muted tag fails closed without partial archival.
      IF v_type = 'mute_thread' THEN
        SELECT id INTO v_muted_tag_id FROM tags
        WHERE mailbox_id = p_mailbox_id AND name = 'Muted';
        IF v_muted_tag_id IS NULL THEN
          RETURN FALSE;
        END IF;
      END IF;

      -- The shared KEY SHARE above remains compatible with a second archiver.
      -- Serialize membership changes before locking the exact message.
      PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR NO KEY UPDATE;
      PERFORM 1 FROM messages
       WHERE id = p_message_id AND received_at = p_received_at AND mailbox_id = p_mailbox_id
       FOR NO KEY UPDATE;
      IF NOT FOUND THEN
        RETURN FALSE;
      END IF;

      WITH removed AS (
        DELETE FROM message_tags mt USING tags t, messages m
         WHERE mt.tag_id = t.id AND t.mailbox_id = p_mailbox_id AND t.exclusive_group = 'location'
           AND m.id = p_message_id AND m.received_at = p_received_at AND m.mailbox_id = p_mailbox_id
           AND mt.message_id = m.id AND mt.received_at = m.received_at
        RETURNING mt.tag_id, mt.is_primary
      )
      SELECT count(*), min(tag_id), bool_or(is_primary)
        INTO v_location_count, v_folder_id, v_was_primary FROM removed;
      IF v_location_count > 1 THEN
        RAISE EXCEPTION 'message % carries % location tags (expected <=1)', p_message_id, v_location_count
          USING ERRCODE = 'BZ035',
                HINT = jsonb_build_object('type', 'location_invariant_violation',
                                          'message_id', p_message_id, 'count', v_location_count)::text;
      END IF;

      IF v_type = 'mute_thread' THEN
        -- Skip INSERT when Muted already exists under the mailbox lock so the
        -- BEFORE INSERT UID trigger never creates an orphan UID ledger row.
        IF NOT EXISTS (
          SELECT 1 FROM message_tags mt
           WHERE mt.message_id = p_message_id
             AND mt.received_at = p_received_at
             AND mt.tag_id = v_muted_tag_id
        ) THEN
          INSERT INTO message_tags (message_id, received_at, tag_id, added_by, is_primary)
          VALUES (p_message_id, p_received_at, v_muted_tag_id, 'rule', FALSE)
          ON CONFLICT (message_id, received_at, tag_id) DO NOTHING;
          v_muted_added := FOUND;
        END IF;
        IF v_location_count = 0 AND NOT v_muted_added THEN
          RETURN TRUE;
        END IF;
      ELSIF v_location_count = 0 THEN
        RETURN TRUE;
      END IF;

      -- Match Email/set's choice among surviving labels without reallocating
      -- their IMAP membership UIDs or replacing snooze and provenance fields.
      IF v_was_primary THEN
        UPDATE message_tags mt SET is_primary = TRUE
         WHERE (mt.message_id, mt.received_at, mt.tag_id) = (
           SELECT s.message_id, s.received_at, s.tag_id
             FROM message_tags s
             JOIN tags t ON t.id = s.tag_id AND t.mailbox_id = p_mailbox_id
             JOIN messages m ON m.id = s.message_id AND m.received_at = s.received_at
            WHERE m.id = p_message_id AND m.received_at = p_received_at AND m.mailbox_id = p_mailbox_id
            ORDER BY s.is_primary DESC, s.tag_id LIMIT 1
         ) AND NOT mt.is_primary;
      END IF;
      v_email_state := notify_state_change(
        p_mailbox_id, COALESCE(v_folder_id, v_muted_tag_id), p_message_id, 'updated');
      IF v_folder_id IS NOT NULL AND v_muted_added AND v_email_state IS NOT NULL THEN
        UPDATE tags
           SET imap_modseq = GREATEST(COALESCE(imap_modseq, 0), GREATEST(v_email_state, 0) + 1)
         WHERE id = v_muted_tag_id
           AND mailbox_id = p_mailbox_id;
      END IF;

    WHEN 'flag' THEN
      UPDATE messages SET is_flagged = TRUE
      WHERE id = p_message_id AND received_at = p_received_at
        AND mailbox_id = p_mailbox_id;
      -- Mailbox-wide change (no single tag) → bump email state and push.
      PERFORM notify_state_change(p_mailbox_id, NULL, p_message_id, 'updated');

    WHEN 'mark_read' THEN
      DECLARE
        v_already_read BOOL;
      BEGIN
        SELECT is_read INTO v_already_read FROM messages
        WHERE id = p_message_id AND received_at = p_received_at AND mailbox_id = p_mailbox_id;
        UPDATE messages SET is_read = TRUE
        WHERE id = p_message_id AND received_at = p_received_at
          AND mailbox_id = p_mailbox_id;
        -- Adjust tag unread counts for all tags on this message. The per-tag
        -- jmap_state bump here is the counter side (orthogonal to the
        -- mailbox-level email-state bump done by notify_state_change below).
        IF NOT v_already_read THEN
          UPDATE tags SET
            unread_count = GREATEST(0, unread_count - 1),
            jmap_state = jmap_state + 1
          WHERE mailbox_id = p_mailbox_id AND id IN (
            SELECT tag_id FROM message_tags
            WHERE message_id = p_message_id AND received_at = p_received_at
          );
        END IF;
      END;
      -- Mailbox-wide change (read flag) → bump email state and push.
      PERFORM notify_state_change(p_mailbox_id, NULL, p_message_id, 'updated');

    WHEN 'categorize' THEN
      UPDATE messages SET
        categories = array_append(categories, v_params->>'category')
      WHERE id = p_message_id AND received_at = p_received_at
        AND mailbox_id = p_mailbox_id
        AND NOT (v_params->>'category' = ANY(categories));
      -- Mailbox-wide change → bump email state and push only if row changed.
      IF FOUND THEN
        PERFORM notify_state_change(p_mailbox_id, NULL, p_message_id, 'updated');
      END IF;

    WHEN 'delete' THEN
      -- Move to Trash + notify consolidated into the single location seam (it
      -- resolves the Trash tag id and emits the one notify_state_change).
      PERFORM transition_message_location(p_message_id, p_received_at, 'Trash', p_mailbox_id, 'rule');

    WHEN 'discard' THEN
      IF NOT (SELECT litigation_hold FROM mailboxes WHERE id = p_mailbox_id) THEN
        BEGIN
          PERFORM delete_draft_message(p_message_id, p_received_at, p_mailbox_id);
        EXCEPTION WHEN SQLSTATE 'BZ015' THEN
          -- A hold can veto deletion after tag removal. Roll back only the
          -- discard so an accepted forward survives, as for a mailbox hold.
          RETURN FALSE;
        END;
      ELSE
        RETURN FALSE;
      END IF;

    WHEN 'forward_to' THEN
      v_forward_to := v_params->>'address';
      IF NOT rule_forwarding_address_valid(v_params->'address') THEN
        RAISE invalid_parameter_value USING MESSAGE = 'invalid forwarding recipient';
      END IF;

      -- Queue a copy for forwarding via the outbound SMTP pipeline.
      -- LINK-PROTECT rail (security correctness): the stored raw_ref body of an
      -- inbound message has had external URLs rewritten to the RECIPIENT's
      -- /link-protect?token=… redirects, which (a) are broken for the forward
      -- target and (b) leak the recipient mailbox_id + message_id encoded in the
      -- HMAC token. forward_unwrap_links=TRUE makes SMTP egress un-rewrite those
      -- tokens back to the original URLs before signing/transmission, so the
      -- forwarded copy never re-emits the recipient's protected redirects.
      INSERT INTO outbound_queue (message_id, from_addr, rcpt_addrs, raw_ref, status, forward_unwrap_links)
      SELECT message_id,
             'noreply-forward@' || COALESCE(
               (SELECT name FROM domains WHERE is_primary = TRUE LIMIT 1),
               (SELECT name FROM domains WHERE is_local = TRUE LIMIT 1),
               'localhost'
             ),
             ARRAY[v_forward_to],
             raw_ref,
             'pending',
             TRUE
      FROM messages
      WHERE id = p_message_id AND received_at = p_received_at AND mailbox_id = p_mailbox_id
        AND raw_ref ~ '[^[:space:]]';
      IF NOT FOUND THEN
        RAISE no_data_found USING MESSAGE = 'forwarding source message or raw data unavailable';
      END IF;

    WHEN 'add_header' THEN
      -- Stored as metadata; Go SMTP layer injects into outbound messages.
      UPDATE messages SET spam_headers =
        coalesce(spam_headers,'{}') || jsonb_build_object(
          'X-Rule-' || p_rule_id::TEXT, v_params->>'value')
      WHERE id = p_message_id AND received_at = p_received_at
        AND mailbox_id = p_mailbox_id;

    WHEN 'bcc' THEN
      -- Silent copy: appended to bcc_addrs — never a visible header (that's the
      -- definition of BCC). Mirrors the existing per-identity auto-BCC in
      -- send.sql (the "Auto-BCC" step); send() re-reads bcc_addrs from this row
      -- right after apply_rules() so a rule-added BCC reaches the real outbound
      -- recipient set (SMTP envelope RCPT TO / local deliver() fan-out), not
      -- just this row. Deduped so a stacked/repeated bcc action targeting the
      -- same address doesn't add it twice.
      UPDATE messages SET bcc_addrs =
        COALESCE(bcc_addrs, '[]'::JSONB) || jsonb_build_array(
          jsonb_build_object('email', lower(v_params->>'address')))
      WHERE id = p_message_id AND received_at = p_received_at
        AND mailbox_id = p_mailbox_id
        AND NOT COALESCE(bcc_addrs, '[]'::JSONB) @> jsonb_build_array(
          jsonb_build_object('email', lower(v_params->>'address')));

    WHEN 'append_footer' THEN
      -- Disclaimer/footer append. Idempotent (skips if the exact text is
      -- already present, so stacked footer actions append once) — same guard
      -- style as the identity-signature append in send.sql. Reaches the Sent
      -- copy, any local recipient's stored copy, and JMAP body rendering
      -- (message_to_jmap_email reads body_text/body_html directly). KNOWN
      -- CEILING (ponytail): this does NOT rewrite the wire raw_ref MIME blob,
      -- so an externally-SMTP-relayed recipient's own mail client (or this
      -- server's IMAP FETCH, which serves raw_ref verbatim) will not see it —
      -- the same pre-existing gap the identity-signature append already has.
      -- Upgrade path if wire-level disclaimer injection becomes a real need:
      -- Go-side raw_ref MIME rewrite in the outbound worker, mirroring the
      -- existing link-protect-unwrap/DKIM-sign step (internal/smtp/outbound.go).
      -- SP1: skipped entirely on the encrypted-at-rest path (crypto_type =
      -- 'smime-encrypted') — body_text/body_html are NULL by design there
      -- (raw_ref carries the ciphertext); appending would inject a cleartext
      -- footer into a column that must stay NULL.
      UPDATE messages SET
        body_text = CASE
          WHEN COALESCE(body_text,'') LIKE '%' || (v_params->>'text') || '%' THEN body_text
          ELSE COALESCE(body_text,'') || E'\n\n' || (v_params->>'text')
        END,
        body_html = CASE
          WHEN body_html IS NULL THEN NULL
          WHEN body_html LIKE '%' || replace(v_params->>'text', E'\n', '<br>') || '%' THEN body_html
          ELSE body_html || '<br><br>' || replace(v_params->>'text', E'\n', '<br>')
        END
      WHERE id = p_message_id AND received_at = p_received_at
        AND mailbox_id = p_mailbox_id
        AND crypto_type IS DISTINCT FROM 'smime-encrypted';
      RETURN FOUND;

    WHEN 'redirect' THEN
      -- Exchange-parity semantics: REDIRECT REPLACES the recipient set (to/cc/
      -- bcc all become just the redirect target) — the original addressee is
      -- never notified (no bounce, no forward-marker; their copy is simply
      -- never queued/delivered). This differs deliberately from forward_to,
      -- which ADDS a copy alongside normal delivery. send() re-reads to/cc/
      -- bcc_addrs from this row right after apply_rules() so the replacement
      -- reaches the real outbound recipient set.
      -- Loop protection: no new primitive is needed. Unlike distribution-group
      -- expansion (deliver()'s p_depth recursion guard, capped at 10), redirect
      -- fires once per send() call and does not re-invoke apply_rules against
      -- the new target — there is nothing here that can recurse within a
      -- single send.
      UPDATE messages SET
        to_addrs = jsonb_build_array(jsonb_build_object('email', lower(v_params->>'address'))),
        cc_addrs = '[]'::JSONB,
        bcc_addrs = '[]'::JSONB
      WHERE id = p_message_id AND received_at = p_received_at
        AND mailbox_id = p_mailbox_id;

    ELSE
      RAISE WARNING 'rule_engine: unknown action type % for rule_id=%', p_action, p_rule_id;
      RETURN FALSE;
  END CASE;
  RETURN TRUE;
END;
$$;
REVOKE ALL ON FUNCTION public.rule_apply_action(bigint,timestamptz,bigint,jsonb,bigint,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_apply_action(bigint,timestamptz,bigint,jsonb,bigint,boolean)
  TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/rule_engine_or.sql
-- Validate the stored syntax of every child. Once a group result is decided,
-- its remaining children need no message lookup, conversion or comparison.
-- The optional precomputed protection is derived by a mailbox-scoped batch.
-- Individual callers derive it lazily, only for a visited protected leaf.
CREATE OR REPLACE FUNCTION public.rule_condition_node(
  p_message RECORD, p_node JSONB, p_compare BOOLEAN, p_protected BOOLEAN
) RETURNS BOOLEAN SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  v_field TEXT := p_node->>'field';
  v_op TEXT := p_node->>'op';
  v_value TEXT := p_node->>'value';
  v_header BOOLEAN := v_field IN ('list_id', 'to_or_cc');
  v_trim CONSTANT TEXT := E' \t\r\n\f\013';
  v_operator TEXT;
  v_item JSONB;
  v_result BOOLEAN;
  v_compare_child BOOLEAN;
  v_child BOOLEAN;
BEGIN
  IF jsonb_typeof(p_node) IS DISTINCT FROM 'object' THEN
    RAISE invalid_text_representation USING MESSAGE = 'rule group child must be a condition or group';
  END IF;
  IF v_field = 'protected' THEN
    IF p_node <> '{"field":"protected","op":"is_true"}'::jsonb THEN
      RAISE invalid_text_representation USING MESSAGE = 'invalid protected condition';
    END IF;
    IF NOT p_compare THEN
      RETURN FALSE;
    END IF;
    IF p_protected IS NOT NULL THEN
      RETURN p_protected;
    END IF;
    RETURN (SELECT replied OR marked OR trusted OR rescued
              FROM public.rule_protection(p_message.mailbox_id, p_message.id, p_message.received_at,
                   p_message.thread_id, p_message.from_addr, p_message.is_flagged, p_message.pinned_at));
  END IF;
  IF p_node ? 'field' THEN
    IF p_node ? 'conditions' OR p_node ? 'operator'
       OR v_field IS NULL OR v_field NOT IN ('list_id','to_or_cc','from_addr','subject','body',
                                            'spam_score','size_bytes','has_attachments','sender_domain')
       OR v_op IS NULL OR v_op NOT IN ('equals','not_equals','contains','not_contains','starts_with',
                                      'matches_regex','in_list','gt','lt','gt_bytes','lt_bytes','is_true')
       OR (v_op <> 'is_true' AND (v_value IS NULL OR jsonb_typeof(p_node->'value') NOT IN ('string','number','boolean'))) THEN
      RAISE invalid_text_representation USING MESSAGE = 'invalid rule condition field, operator or operand';
    END IF;
    IF v_header THEN
      v_value := btrim(v_value, v_trim);
      IF v_field = 'list_id' AND v_op IN ('equals','not_equals') THEN
        v_value := btrim(normalize_list_id(v_value), v_trim);
      END IF;
      IF jsonb_typeof(p_node->'value') IS DISTINCT FROM 'string' OR NULLIF(v_value,'') IS NULL
         OR v_op NOT IN ('equals','not_equals','contains','not_contains','starts_with','matches_regex','in_list') THEN
        RAISE invalid_text_representation USING MESSAGE = 'invalid rule header comparison';
      END IF;
    END IF;
    -- These casts/compilations concern only the stored operand. The selected
    -- comparison below may separately need to convert this message's value.
    IF v_op IN ('gt','lt') THEN
      PERFORM v_value::NUMERIC;
    ELSIF v_op IN ('gt_bytes','lt_bytes') THEN
      PERFORM v_value::BIGINT;
    ELSIF v_op = 'matches_regex' THEN
      IF v_header THEN
        PERFORM '' ~* v_value;
      ELSE
        PERFORM '' ~ lower(v_value);
      END IF;
    END IF;
    IF p_compare THEN
      RETURN eval_condition(p_message, p_node);
    END IF;
    RETURN FALSE;
  END IF;

  v_operator := CASE WHEN p_node ? 'operator' THEN upper(p_node->>'operator') ELSE 'AND' END;
  IF v_operator IS NULL OR v_operator NOT IN ('AND','OR','NOT')
     OR jsonb_typeof(p_node->'conditions') IS DISTINCT FROM 'array' OR p_node ? 'op' THEN
    RAISE invalid_text_representation USING MESSAGE = 'invalid rule condition group';
  END IF;
  v_result := v_operator <> 'OR';
  FOR v_item IN SELECT * FROM jsonb_array_elements(p_node->'conditions') LOOP
    v_compare_child := p_compare AND CASE WHEN v_operator = 'OR' THEN NOT v_result ELSE v_result END;
    v_child := public.rule_condition_node(p_message, v_item, v_compare_child, p_protected);
    IF v_compare_child THEN
      v_result := CASE WHEN v_operator = 'NOT' THEN NOT v_child ELSE v_child END;
    END IF;
  END LOOP;
  RETURN v_result;
END;
$$ LANGUAGE plpgsql STABLE;

CREATE OR REPLACE FUNCTION rule_condition_node(
  p_message RECORD, p_node JSONB, p_compare BOOLEAN
) RETURNS BOOLEAN AS $$
BEGIN
  RETURN public.rule_condition_node(p_message, p_node, p_compare, NULL);
END;
$$ LANGUAGE plpgsql STABLE;

-- Adapt the persisted flat-array and grouped forms at the common execution and
-- preview boundary. Only the top level can be a flat implicit conjunction.
CREATE OR REPLACE FUNCTION public.rule_conditions_match(
  p_message RECORD, p_program JSONB, p_protected BOOLEAN
) RETURNS BOOL AS $$
BEGIN
  CASE jsonb_typeof(p_program)
    WHEN 'array' THEN RETURN public.rule_condition_node(p_message, jsonb_build_object('conditions', p_program), TRUE, p_protected);
    WHEN 'object' THEN RETURN public.rule_condition_node(p_message, p_program, TRUE, p_protected);
    ELSE RETURN FALSE;
  END CASE;
END;
$$ LANGUAGE plpgsql STABLE;

CREATE OR REPLACE FUNCTION rule_conditions_match(p_message RECORD, p_program JSONB) RETURNS BOOL AS $$
BEGIN
  RETURN public.rule_conditions_match(p_message, p_program, NULL);
END;
$$ LANGUAGE plpgsql STABLE;

REVOKE ALL ON FUNCTION public.rule_conditions_match(record,jsonb,boolean),
  public.rule_condition_node(record,jsonb,boolean,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_conditions_match(record,jsonb,boolean),
  public.rule_condition_node(record,jsonb,boolean,boolean) TO setjoin_app, setjoin_worker;

-- Earlier caller bodies evaluate one top-level leaf/group at a time.
CREATE OR REPLACE FUNCTION eval_conditions(v_msg RECORD, v_conds JSONB) RETURNS BOOL AS $$
BEGIN
  RETURN rule_conditions_match(v_msg, v_conds);
END;
$$ LANGUAGE plpgsql STABLE;

-- Historical sweeps skip the whole forwarding rule, including companion actions
-- and stop_processing. rule_apply_action suppresses other send-time actions during sweeps.
-- p_rule_id (single-rule apply): when non-NULL, only that one rule is evaluated;
--   NULL (default) = all enabled rules, the original behaviour.
CREATE OR REPLACE FUNCTION apply_rules(
  p_message_id  BIGINT,
  p_received_at TIMESTAMPTZ,
  p_mailbox_id  BIGINT,
  p_side        TEXT,
  p_organize_only BOOLEAN DEFAULT FALSE,
  p_rule_id     BIGINT DEFAULT NULL
) RETURNS VOID LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
  PERFORM public.apply_rules(p_message_id, p_received_at, p_mailbox_id,
                             p_side, p_organize_only, p_rule_id, NULL);
END;
$$;

-- A durable sweep passes its UUID across all chunks and retries. NULL is the
-- initial delivery. Standalone organize-only evaluations have no sweep handle.
CREATE OR REPLACE FUNCTION public.apply_rules(
  p_message_id  BIGINT,
  p_received_at TIMESTAMPTZ,
  p_mailbox_id  BIGINT,
  p_side        TEXT,
  p_organize_only BOOLEAN,
  p_rule_id     BIGINT,
  p_sweep_id    UUID
) RETURNS VOID LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
  PERFORM public.apply_rules(p_message_id, p_received_at, p_mailbox_id,
                             p_side, p_organize_only, p_rule_id, p_sweep_id, NULL);
END;
$$;

-- Only a worker may supply the sender membership from its bounded chunk.
-- Other protection signals are checked against the current message after
-- earlier actions run, so a higher-priority flag immediately takes effect.
CREATE OR REPLACE FUNCTION public.apply_rules(
  p_message_id  BIGINT,
  p_received_at TIMESTAMPTZ,
  p_mailbox_id  BIGINT,
  p_side        TEXT,
  p_organize_only BOOLEAN,
  p_rule_id     BIGINT,
  p_sweep_id    UUID,
  p_trusted     BOOLEAN
) RETURNS VOID LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
BEGIN
  PERFORM public.apply_rules_result(p_message_id, p_received_at, p_mailbox_id,
                                   p_side, p_organize_only, p_rule_id, p_sweep_id, p_trusted);
END;
$$;

-- Return the acting discard rule ID only after its entire subtransaction
-- succeeds. Existing void callers share the same evaluator and permissions.
CREATE OR REPLACE FUNCTION public.apply_rules_result(
  p_message_id BIGINT, p_received_at TIMESTAMPTZ, p_mailbox_id BIGINT,
  p_side TEXT, p_organize_only BOOLEAN, p_rule_id BIGINT,
  p_sweep_id UUID, p_trusted BOOLEAN
) RETURNS BIGINT SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_msg        RECORD;
  v_orig_msgid TEXT;
  v_orig_from  TEXT;
  v_discarded  BOOL := FALSE;
  v_rule       RECORD;
  v_action     JSONB;
  v_claim_id   BIGINT;
  v_acted      BOOLEAN;
  v_admitted   BOOLEAN;
  v_protected  BOOLEAN;
BEGIN
  IF p_trusted IS NOT NULL AND NOT public.rls_caller_is_privileged() THEN
    RAISE insufficient_privilege USING MESSAGE = 'worker required for rule sweep membership';
  END IF;

  -- Bound delivery-path latency here. Retro sweeps use their worker
  -- transaction's timeout for the entire chunk or legacy scheduled action.
  IF NOT p_organize_only THEN
    PERFORM set_config('statement_timeout', '1000ms', true);
  END IF;

  IF p_side NOT IN ('server', 'outbound') THEN
    RAISE EXCEPTION 'invalid rule evaluation side: %', p_side USING ERRCODE = 'BZ010';
  END IF;

  -- Guard: prevent runaway rule count from degrading delivery performance
  IF (SELECT COUNT(*) FROM rules r
      WHERE r.enabled = TRUE
        AND r.run_on IN ('server', 'both')
        AND (
          (r.is_transport_rule = TRUE)
          OR (p_side = 'server' AND r.is_transport_rule = FALSE AND r.mailbox_id = p_mailbox_id)
        )) > 200 THEN
    RAISE WARNING 'too_many_rules: mailbox % has >200 active rules, delivery performance may degrade', p_mailbox_id;
  END IF;

  SELECT * INTO v_msg FROM messages
  WHERE id = p_message_id AND received_at = p_received_at
    AND mailbox_id = p_mailbox_id;
  IF NOT FOUND THEN
    RETURN NULL;
  END IF;
  -- Check current eligibility here for WorkQueue and legacy sweeps alike.
  -- Their cursors count inspected rows, so even a full chunk of drafts still
  -- advances within the same bounded budget without actions or attribution.
  IF p_organize_only AND (v_msg.is_deleted OR v_msg.received_at > now()
      OR NOT public.rule_replay_eligible(p_mailbox_id, v_msg.id, v_msg.received_at,
          v_msg.is_draft, v_msg.scheduled_at, v_msg.submission_handed_off)) THEN
    RETURN NULL;
  END IF;
  v_orig_msgid := v_msg.message_id;
  v_orig_from  := v_msg.from_addr;

  FOR v_rule IN
    SELECT r.* FROM rules r
    WHERE r.enabled = TRUE
      AND r.run_on IN ('server', 'both')
      AND (p_rule_id IS NULL OR r.id = p_rule_id)
      AND (NOT p_organize_only OR NOT (r.actions @> '[{"type":"forward_to"}]'::JSONB))
      AND (
        (r.is_transport_rule = TRUE)
        OR
        (p_side = 'server'
         AND r.is_transport_rule = FALSE
         AND r.mailbox_id = p_mailbox_id)
      )
    ORDER BY r.is_transport_rule DESC, r.priority ASC, r.id ASC
  LOOP
    BEGIN
      v_protected := NULL;
      IF p_trusted IS NOT NULL AND v_rule.conditions @? '$.** ? (@.field == "protected")' THEN
        SELECT replied OR marked OR trusted OR rescued INTO v_protected
          FROM public.rule_protection(p_mailbox_id, v_msg.id, v_msg.received_at, v_msg.thread_id,
              v_msg.from_addr, v_msg.is_flagged, v_msg.pinned_at, p_trusted);
      END IF;
      IF public.rule_conditions_match(v_msg, v_rule.conditions, v_protected) IS NOT TRUE THEN
        CONTINUE;
      END IF;
    EXCEPTION
      WHEN deadlock_detected OR serialization_failure OR lock_not_available THEN
        RAISE;
      WHEN invalid_text_representation OR invalid_regular_expression OR numeric_value_out_of_range THEN
        PERFORM trace(COALESCE(v_msg.message_id, v_orig_msgid), 'rule_applied', COALESCE(v_msg.from_addr, v_orig_from), '',
          NULL, jsonb_build_object('rule_id', v_rule.id, 'status', 'skipped_invalid_condition'));
        v_discarded := FALSE;
        SELECT * INTO v_msg FROM messages
        WHERE id = p_message_id AND received_at = p_received_at AND mailbox_id = p_mailbox_id;
        CONTINUE;
      WHEN OTHERS THEN
        IF p_sweep_id IS NOT NULL THEN
          RAISE;
        END IF;
        PERFORM trace(COALESCE(v_msg.message_id, v_orig_msgid), 'rule_applied', COALESCE(v_msg.from_addr, v_orig_from), '',
          NULL, jsonb_build_object('rule_id', v_rule.id, 'status', 'skipped_error', 'error', 'rule evaluation failed'));
        v_discarded := FALSE;
        SELECT * INTO v_msg FROM messages
        WHERE id = p_message_id AND received_at = p_received_at AND mailbox_id = p_mailbox_id;
        CONTINUE;
    END;

    BEGIN
      -- Reserve before the first action so even a racing retry cannot forward
      -- twice. Only a program with an admitted action keeps the reservation.
      v_claim_id := NULL;
      v_acted := FALSE;
      IF p_side = 'server' AND NOT v_rule.is_transport_rule AND public.rls_caller_is_privileged()
         AND jsonb_array_length(v_rule.actions) > 0
         AND (NOT p_organize_only OR p_sweep_id IS NOT NULL) THEN
        INSERT INTO public.rule_applications (mailbox_id, message_id, received_at, rule_id, sweep_id)
        VALUES (p_mailbox_id, p_message_id, p_received_at, v_rule.id, p_sweep_id)
        ON CONFLICT DO NOTHING RETURNING id INTO v_claim_id;
        IF NOT FOUND THEN
          EXIT WHEN v_rule.stop_processing;
          CONTINUE;
        END IF;
      END IF;

      -- Forward each copy before a local action can remove its source. Preserve
      -- the saved order within each group. The enclosing subtransaction commits
      -- or rolls back the queue entries together with all companion actions.
      FOR v_action IN
        SELECT action FROM jsonb_array_elements(v_rule.actions) WITH ORDINALITY AS a(action, position)
        ORDER BY (action->>'type' IS DISTINCT FROM 'forward_to'), position
      LOOP
        -- delete_draft_message returns void. Establish that this exact
        -- copy still exists immediately before asking it to discard.
        IF v_action->>'type' = 'discard' AND NOT EXISTS (
          SELECT 1 FROM public.messages m
           WHERE m.mailbox_id=p_mailbox_id AND m.id=p_message_id AND m.received_at=p_received_at
        ) THEN
          RAISE serialization_failure USING MESSAGE='Missing rule discard source';
        END IF;
        v_admitted := public.rule_apply_action(p_message_id, p_received_at, p_mailbox_id,
                                               v_action, v_rule.id, p_organize_only);
        IF v_admitted THEN
          v_acted := TRUE;
        END IF;
        -- A previous admitted action (e.g. forwarding) cannot prove discard.
        v_discarded := v_admitted IS TRUE AND v_action->>'type' = 'discard';
        SELECT * INTO v_msg FROM messages
        WHERE id = p_message_id AND received_at = p_received_at
          AND mailbox_id = p_mailbox_id;
        IF (NOT FOUND) IS DISTINCT FROM v_discarded THEN
          RAISE serialization_failure USING MESSAGE='Rule action and message presence disagree';
        END IF;
        EXIT WHEN v_discarded;
      END LOOP;

      IF v_claim_id IS NOT NULL THEN
        IF v_acted THEN
          UPDATE public.rules SET match_count = match_count + 1,
                                  last_matched_at = greatest(last_matched_at, now())
           WHERE mailbox_id = p_mailbox_id AND id = v_rule.id AND NOT is_transport_rule;
          IF NOT FOUND THEN
            RAISE no_data_found USING MESSAGE = 'acting rule no longer belongs to this mailbox';
          END IF;
          PERFORM public.rule_personal_changed(p_mailbox_id, NULL, 'rule.match', v_rule.id);
        ELSE
          DELETE FROM public.rule_applications WHERE id = v_claim_id AND mailbox_id = p_mailbox_id;
        END IF;
      END IF;

      PERFORM trace(COALESCE(v_msg.message_id, v_orig_msgid), 'rule_applied', COALESCE(v_msg.from_addr, v_orig_from), '',
        NULL, jsonb_build_object('rule_id', v_rule.id, 'rule_name', v_rule.name));

      IF v_discarded OR v_rule.stop_processing THEN
        EXIT;
      END IF;
      CONTINUE;

    EXCEPTION
      WHEN deadlock_detected OR serialization_failure OR lock_not_available THEN
        RAISE;
      WHEN invalid_text_representation OR invalid_regular_expression OR numeric_value_out_of_range THEN
        IF p_sweep_id IS NOT NULL THEN
          RAISE;
        END IF;
        PERFORM trace(COALESCE(v_msg.message_id, v_orig_msgid), 'rule_applied', COALESCE(v_msg.from_addr, v_orig_from), '',
          NULL, jsonb_build_object('rule_id', v_rule.id, 'status', 'skipped_invalid_condition'));
      WHEN OTHERS THEN
        IF p_sweep_id IS NOT NULL THEN
          RAISE;
        END IF;
        PERFORM trace(COALESCE(v_msg.message_id, v_orig_msgid), 'rule_applied', COALESCE(v_msg.from_addr, v_orig_from), '',
          NULL, jsonb_build_object('rule_id', v_rule.id, 'status', 'skipped_error', 'error', 'rule evaluation failed'));
    END;

    -- PL/pgSQL rolls back table writes on a rule error, but retains variable values.
    -- Evaluate subsequent rules against the stored copy after rollback.
    v_discarded := FALSE;
    SELECT * INTO v_msg FROM messages
    WHERE id = p_message_id AND received_at = p_received_at AND mailbox_id = p_mailbox_id;
  END LOOP;
  IF v_discarded AND (current_user='setjoin_worker' OR public.rls_caller_is_privileged()) THEN
    RETURN v_rule.id;
  END IF;
  RETURN NULL;
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION public.apply_rules_result(bigint,timestamptz,bigint,text,boolean,bigint,uuid,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.apply_rules_result(bigint,timestamptz,bigint,text,boolean,bigint,uuid,boolean)
  TO setjoin_app, setjoin_worker;

REVOKE ALL ON FUNCTION public.apply_rules(bigint,timestamptz,bigint,text,boolean,bigint,uuid,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.apply_rules(bigint,timestamptz,bigint,text,boolean,bigint,uuid,boolean)
  TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/mail_deliver_attributed.sql
-- Evidence is local to this call, including nested groups and duplicate
-- destinations. Only the rule evaluator can supply a discard rule ID.
CREATE OR REPLACE FUNCTION public.mail_deliver_attributed_v2(
  p_held_group       BIGINT,
  p_expected_member  BIGINT,
  p_raw_ref         TEXT,
  p_message_id      TEXT,
  p_from_addr       TEXT,
  p_from_name       TEXT,
  p_rcpt_addr       TEXT,
  p_to_addrs        JSONB,
  p_cc_addrs        JSONB,
  p_bcc_addrs       JSONB,
  p_subject         TEXT,
  p_in_reply_to     TEXT,
  p_references_hdr  TEXT,
  p_body_text       TEXT,
  p_body_html       TEXT,
  p_size_bytes      BIGINT,
  p_has_attachments BOOL,
  p_sent_at         TIMESTAMPTZ,
  p_spf_result      TEXT,
  p_dkim_result     TEXT,
  p_dmarc_result    TEXT,
  p_spam_score      REAL,
  p_spam_headers    JSONB,
  p_vote_response   TEXT,
  p_crypto_type     TEXT,
  p_is_external       BOOL,
  p_sender_display_name TEXT,
  p_is_name_spoof     BOOL,
  p_depth           INT,
  p_list_id         TEXT,
  p_smime_status        TEXT,
  p_smime_signer_email  TEXT,
  p_smime_signer_cn     TEXT,
  p_smime_issuer_cn     TEXT,
  p_is_encrypted        BOOLEAN, -- SP1: TRUE = encrypted-at-rest (raw_ref is ciphertext); null the body cols
  -- Attachment-metadata source: the sender's own message (draft id + its
  -- received_at) to copy message_attachments rows FROM, onto THIS delivered
  -- copy's own (message_id, received_at) key. NULL for callers with no such
  -- source (genuine external-inbound SMTP — no prior message_attachments rows
  -- exist to copy from; vacation auto-reply / NDR / DSN system messages).
  p_source_message_id   BIGINT,
  p_source_received_at  TIMESTAMPTZ,
  p_source_mailbox_id bigint,
  p_sender_addr text
) RETURNS jsonb SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
  v_mailbox         RECORD;
  v_folder_id       BIGINT;
  v_inbox_tag_id    BIGINT;
  v_spam_tag_id     BIGINT;
  v_message_id      BIGINT;
  v_received_at     TIMESTAMPTZ;
  v_thread_id       TEXT;
  v_imap_uid        BIGINT;
  v_spam_threshold  REAL := 5.0;
  v_member          RECORD;
  v_vacation        RECORD;
  v_domain          TEXT;
  v_is_local        BOOL;
  v_sender_is_internal BOOL;
  v_send_reply      BOOL;
  v_reply_text      TEXT;
  v_reply_html      TEXT;
  v_is_muted        BOOL := FALSE;
  v_muted_tag_id    BIGINT;
  v_is_first_time   BOOL := TRUE;
  v_group_id        BIGINT;
  v_member_copy     jsonb;
  v_leaves          jsonb[] := '{}';
  v_discard_rule_id bigint;
BEGIN
  IF current_user <> 'setjoin_worker' AND NOT public.rls_caller_is_privileged() THEN
    RAISE insufficient_privilege USING MESSAGE='Delivery worker required';
  END IF;
  -- 1. Resolve the target mailbox (alias → mailbox, or direct mailbox email)
  SELECT mb.* INTO v_mailbox
  FROM mailboxes mb
  JOIN aliases a ON a.mailbox_id = mb.id
  WHERE lower(a.email) = lower(p_rcpt_addr)
    AND mailbox_lifecycle_delivery_mode(mb.id) <> 'rejecting';

  IF v_mailbox.id IS NULL THEN
    -- lower(email) match, index-backed by mailboxes_email_lower_idx: a mailbox
    -- stored with any uppercase (the unique index is on lower(email), so mixed
    -- case is allowed) must still be deliverable — case-sensitive '=' left such
    -- addresses silently undeliverable.
    SELECT * INTO v_mailbox FROM mailboxes
    WHERE lower(email) = lower(p_rcpt_addr)
      AND mailbox_lifecycle_delivery_mode(id) <> 'rejecting';
  END IF;

  IF v_mailbox.id IS NULL THEN
    v_domain := split_part(p_rcpt_addr, '@', 2);
    SELECT mb.* INTO v_mailbox
    FROM mailboxes mb
    JOIN domains d ON d.catch_all_mailbox_id = mb.id
    WHERE lower(d.name) = lower(v_domain)
      AND mailbox_lifecycle_delivery_mode(mb.id) <> 'rejecting';
  END IF;

  IF v_mailbox.id IS NULL THEN
    RAISE EXCEPTION 'no mailbox for %', p_rcpt_addr
      USING ERRCODE = 'BZ007', HINT = jsonb_build_object('type', 'no_mailbox', 'rcpt', p_rcpt_addr)::TEXT;
  END IF;

  -- Cycle guard: abort if recursion depth exceeds 10 (max nested groups).
  IF p_depth IS NULL OR p_depth NOT BETWEEN 0 AND 10 THEN
    RAISE EXCEPTION 'delivery_loop: distribution group nesting exceeded max depth';
  END IF;

  -- 1a. Distribution group expansion (detected via satellite table, not type enum)
  SELECT id INTO v_group_id FROM distribution_groups WHERE mailbox_id = v_mailbox.id;

  IF p_expected_member IS NOT NULL AND v_mailbox.id IS DISTINCT FROM p_expected_member THEN
    RAISE serialization_failure USING MESSAGE='Group member binding changed';
  END IF;
  IF p_held_group IS NOT NULL AND p_expected_member IS NULL
     AND v_group_id IS DISTINCT FROM p_held_group THEN
    RAISE EXCEPTION 'held group delivery target changed' USING ERRCODE = 'BZ108';
  END IF;

  IF v_group_id IS NOT NULL THEN
    FOR v_member IN
      SELECT m.mailbox_id AS id FROM expand_group(v_group_id) m ORDER BY m.mailbox_id
    LOOP
      -- Skip only a missing or over-quota mailbox. Journal failures and other
      -- unexpected errors must roll back the entire group delivery.
      BEGIN
        -- Deliver individually to each member's primary email
        v_member_copy := public.mail_deliver_attributed_v2(
          p_held_group, v_member.id,
          p_raw_ref, p_message_id, p_from_addr, p_from_name,
          (SELECT email FROM mailboxes WHERE id = v_member.id),
          p_to_addrs, p_cc_addrs, '[]'::JSONB, p_subject,
          p_in_reply_to, p_references_hdr, p_body_text, p_body_html,
          p_size_bytes, p_has_attachments, p_sent_at,
          p_spf_result, p_dkim_result, p_dmarc_result,
          p_spam_score, p_spam_headers,
          p_vote_response, p_crypto_type,
          p_is_external, p_sender_display_name, p_is_name_spoof,
          p_depth + 1, p_list_id,
          p_smime_status, p_smime_signer_email, p_smime_signer_cn, p_smime_issuer_cn,
          -- SP1: thread encrypted-at-rest flag through to each member copy. Omitting it
          -- defaulted FALSE → members kept CLEARTEXT body cols even when the send was
          -- encrypted (raw_ref ciphertext but plaintext-at-rest body cache leak).
          p_is_encrypted => p_is_encrypted,
          -- Thread the attachment-metadata source through group fan-out too, so a
          -- distribution-group send with attachments doesn't regress the same way.
          p_source_message_id => p_source_message_id,
          p_source_received_at => p_source_received_at,
          p_source_mailbox_id => p_source_mailbox_id, p_sender_addr => p_sender_addr
        );
        IF v_member_copy->>'outcome' = 'expanded' THEN
          v_leaves := v_leaves || ARRAY(SELECT jsonb_array_elements(v_member_copy->'leaves'));
        ELSE
          v_leaves := array_append(v_leaves, v_member_copy);
        END IF;
      EXCEPTION WHEN SQLSTATE 'BZ001' OR SQLSTATE 'BZ007' THEN
        RAISE WARNING 'distribution group % fan-out: delivery to member % skipped: %',
          v_group_id, v_member.id, SQLERRM;
      END;
    END LOOP;
    RETURN jsonb_build_object('outcome','expanded', 'group_id',v_group_id,
                              'envelope_to',p_rcpt_addr, 'leaves',v_leaves);
  END IF;

  -- Canonical lock order: mailboxes FOR UPDATE before check_quota()/tags/messages/journal.
  PERFORM 1 FROM mailboxes WHERE id = v_mailbox.id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE serialization_failure USING MESSAGE='Delivery mailbox disappeared';
  END IF;
  SELECT mb.* INTO STRICT v_mailbox FROM public.mailboxes mb
   WHERE mb.id=v_mailbox.id AND mb.domain_id=v_mailbox.domain_id
     AND mb.user_id IS NOT DISTINCT FROM v_mailbox.user_id
     AND public.mailbox_lifecycle_delivery_mode(mb.id) <> 'rejecting';

  -- 2. Quota check (advisory early-exit; atomic enforcement at step 7b)
  IF NOT check_quota(v_mailbox.id, p_size_bytes) THEN
    RAISE EXCEPTION 'mailbox % is over quota', v_mailbox.id
      USING ERRCODE = 'BZ001', HINT = jsonb_build_object('type', 'over_quota', 'mailbox_id', v_mailbox.id)::TEXT;
  END IF;

  -- 3. Spam threshold
  SELECT (value #>> '{}')::REAL INTO v_spam_threshold
  FROM system_config WHERE key = 'spam_threshold';
  v_spam_threshold := coalesce(v_spam_threshold, 5.0);

  -- 4. Target tag (Inbox or Spam) — tag system with exclusivity
  v_inbox_tag_id := get_tag_id('Inbox', v_mailbox.id);
  v_spam_tag_id  := get_tag_id('Spam', v_mailbox.id);

  IF v_inbox_tag_id IS NULL THEN
    RAISE EXCEPTION 'mailbox % has no Inbox tag', v_mailbox.id
      USING ERRCODE = 'BZ008', HINT = jsonb_build_object('type', 'missing_inbox', 'mailbox_id', v_mailbox.id)::TEXT;
  END IF;

  IF v_mailbox.spam_folder_enabled
    AND p_spam_score IS NOT NULL
    AND p_spam_score >= v_spam_threshold THEN
    v_folder_id := COALESCE(v_spam_tag_id, v_inbox_tag_id);
  ELSE
    v_folder_id := v_inbox_tag_id;
  END IF;

  -- 5. Thread ID
  v_thread_id := compute_thread_id(p_message_id, p_in_reply_to, p_references_hdr, v_mailbox.id);

  -- 5b. First-time sender check (skip if feature toggle disabled)
  -- is_first_time defaults to TRUE; set to FALSE if a prior message from
  -- the same from_addr exists in this mailbox.
  IF current_setting('app.skip_external_sender_first_time', true) IS DISTINCT FROM 'true' THEN
    -- messages.from_addr is stored case-preserved (the gateway does not lowercase it),
    -- so compare case-insensitively. Comparing stored case vs lower(p_from_addr) made
    -- every message from a mixed-case sender (e.g. John.Doe@Example.com) look first-time,
    -- firing the external-sender banner every time and defeating its purpose.
    v_is_first_time := NOT EXISTS(
      SELECT 1 FROM messages
      WHERE mailbox_id = v_mailbox.id
        AND lower(from_addr) = lower(p_from_addr)
      LIMIT 1
    );
  END IF;

  -- 5a. Mute / Ignore Conversation (Gmail "Mute"): a muted thread carries the
  -- Muted tag on ≥1 of its messages, applied via Email/set or the mute_thread
  -- rule action in rule_engine.sql. A reply to such a thread skips the Inbox
  -- (auto-archived — step 7 tags it Muted only, no Inbox location), so the
  -- conversation stays quiet but remains in All Mail / search.
  v_muted_tag_id := get_tag_id('Muted', v_mailbox.id);
  IF v_muted_tag_id IS NOT NULL THEN
    v_is_muted := EXISTS(
      SELECT 1 FROM message_tags mt
      JOIN tags t ON t.id = mt.tag_id
      JOIN messages m ON m.id = mt.message_id AND m.received_at = mt.received_at
      WHERE m.thread_id = v_thread_id
        AND m.mailbox_id = v_mailbox.id
        AND t.name = 'Muted'
    );

    -- Breakout: an explicit To/Cc recipient overrides the mute (the reply is
    -- directed at this user, so it should reach the Inbox).
    IF v_is_muted AND EXISTS (
      SELECT 1 FROM jsonb_array_elements(COALESCE(p_to_addrs, '[]'::jsonb)) AS elem
      WHERE lower(btrim(elem->>'email')) = lower(btrim(p_rcpt_addr))
      UNION ALL
      SELECT 1 FROM jsonb_array_elements(COALESCE(p_cc_addrs, '[]'::jsonb)) AS elem
      WHERE lower(btrim(elem->>'email')) = lower(btrim(p_rcpt_addr))
    ) THEN
      v_is_muted := FALSE;
    END IF;
  END IF;

  -- 6. IMAP UID
  v_imap_uid := next_imap_uid_for_tag(v_folder_id);

  -- 7. Insert message (folder_id kept for backward compat, synced by primary tag trigger)
  INSERT INTO messages (
    mailbox_id, folder_id,
    message_id, subject, from_addr, from_name,
    to_addrs, cc_addrs, bcc_addrs,
    in_reply_to, references_hdr,
    body_text, body_html,
    size_bytes, has_attachments,
    thread_id, raw_ref, sent_at,
    spf_result, dkim_result, dmarc_result,
    spam_score, spam_headers,
    vote_response, crypto_type,
    is_external, sender_display_name, sender_addr, is_name_spoof, is_first_time,
    imap_uid, imap_modseq,
    held, received_at,
    list_id,
    smime_status, smime_signer_email, smime_signer_cn, smime_issuer_cn
  ) VALUES (
    v_mailbox.id, v_folder_id,
    p_message_id, p_subject, p_from_addr, p_from_name,
    p_to_addrs, p_cc_addrs, '[]'::JSONB,
    p_in_reply_to, p_references_hdr,
    -- SP1 encrypted-at-rest: store NO cleartext for the encrypted recipient copy.
    -- raw_ref carries the ciphertext; the FTS trigger blanks body_tsv from a NULL
    -- body_text. subject stays (S/MIME headers are unencrypted).
    CASE WHEN p_is_encrypted THEN NULL ELSE p_body_text END,
    CASE WHEN p_is_encrypted THEN NULL ELSE p_body_html END,
    p_size_bytes, p_has_attachments,
    v_thread_id, p_raw_ref, p_sent_at,
    p_spf_result, p_dkim_result, p_dmarc_result,
    p_spam_score, p_spam_headers,
    -- SP1: tie the at-rest crypto discriminator to the SAME flag that nulls the
    -- body cols (p_is_encrypted) so they can never diverge. Without this the
    -- encrypted recipient copy stored body=NULL but crypto_type=NULL, and the
    -- decrypt-on-read gate (mail_decrypt.go: cryptoType=='smime-encrypted') +
    -- the V029 FTS guard both silently skipped it → blank, unreadable mail.
    -- When NOT encrypted, preserve the inbound-detected p_crypto_type.
    p_vote_response, CASE WHEN p_is_encrypted THEN 'smime-encrypted' ELSE p_crypto_type END,
    p_is_external, p_sender_display_name, p_sender_addr, p_is_name_spoof, v_is_first_time,
    v_imap_uid, COALESCE(v_mailbox.jmap_email_state, 0) + 2,
    v_mailbox.litigation_hold, now(),
    normalize_list_id(p_list_id),
    p_smime_status, p_smime_signer_email, p_smime_signer_cn, p_smime_issuer_cn
  ) RETURNING id, received_at INTO v_message_id, v_received_at;

  -- 7a. Add tag (trigger enforces location exclusivity and updates counters)
  IF v_is_muted THEN
    -- No location tag → All Mail only; add Muted label for tracking
    PERFORM tag_message(v_message_id, now()::TIMESTAMPTZ, 'Muted', v_mailbox.id, 'deliver', FALSE);
  ELSE
    PERFORM tag_message(v_message_id, now()::TIMESTAMPTZ,
      CASE WHEN v_folder_id = v_spam_tag_id THEN 'Spam' ELSE 'Inbox' END,
      v_mailbox.id, 'deliver', TRUE);

    -- Focused/Other split: only for a message that actually landed in Inbox
    -- (not Spam). classify_focus (deterministic, first-match-wins) decides; a
    -- TRUE verdict adds the 'Other' tag (absence = Focused). The Other tag's
    -- counters come free from the message_tags counter trigger.
    IF v_folder_id = v_inbox_tag_id
       AND classify_focus(v_mailbox.id, p_from_addr, p_is_external, v_is_first_time, p_list_id) THEN
      PERFORM tag_message(v_message_id, now()::TIMESTAMPTZ, 'Other', v_mailbox.id, 'deliver', FALSE);
    END IF;
  END IF;

  -- 7a2. Copy attachment metadata (message_attachments rows) from the source
  -- message (the sender's own draft) onto THIS delivered copy's own (message_id,
  -- received_at) key. jmap_email_get / message_to_jmap_email project attachments
  -- and inlineImages by joining message_attachments on (message_id, received_at)
  -- per copy — without this, a locally-delivered copy (send() → deliver() for a
  -- local recipient) carried has_attachments=TRUE but zero message_attachments
  -- rows: Email/get showed attachments:[] / inlineImages:null and cid: images
  -- rendered as raw text. Mirrors the copy jmap_email_submission_set already does
  -- onto the SENT copy. p_source_message_id is NULL for callers with nothing to
  -- copy from (see the parameter's doc comment above).
  IF p_source_message_id IS NOT NULL AND p_has_attachments THEN
    INSERT INTO message_attachments
      (message_id, received_at, blob_sha256, content_type, filename, content_id, disposition, size_bytes)
    SELECT v_message_id, v_received_at, ma.blob_sha256, ma.content_type, ma.filename,
           ma.content_id, ma.disposition, ma.size_bytes
    FROM message_attachments ma
    WHERE ma.message_id = p_source_message_id AND ma.received_at = p_source_received_at
      AND EXISTS (SELECT 1 FROM public.messages src WHERE src.id=ma.message_id
        AND src.received_at=ma.received_at AND src.mailbox_id=p_source_mailbox_id);
  END IF;

  -- 7b. Atomic quota enforcement (serialized via row lock, prevents TOCTOU race)
  UPDATE mailboxes
  SET used_bytes = used_bytes + p_size_bytes
  WHERE id = v_mailbox.id
    AND used_bytes + p_size_bytes <= quota_bytes;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'mailbox % is over quota (needed % bytes, available %)',
      v_mailbox.id, p_size_bytes,
      (SELECT quota_bytes - used_bytes FROM mailboxes WHERE id = v_mailbox.id)
      USING ERRCODE = 'BZ001', HINT = jsonb_build_object('type', 'over_quota', 'mailbox_id', v_mailbox.id)::TEXT;
  END IF;

  -- 7c. The domain sum already includes the charge from step 7b.
  DECLARE
    v_domain_quota BIGINT;
    v_domain_used  BIGINT;
  BEGIN
    SELECT d.quota_bytes, COALESCE(SUM(mb.used_bytes), 0)
    INTO v_domain_quota, v_domain_used
    FROM domains d
    LEFT JOIN mailboxes mb ON mb.domain_id = d.id
    WHERE d.id = v_mailbox.domain_id
    GROUP BY d.id, d.quota_bytes;

    IF v_domain_quota IS NOT NULL AND v_domain_used > v_domain_quota THEN
      RAISE EXCEPTION 'domain % is over quota (needed % bytes, available %)',
        v_mailbox.domain_id, p_size_bytes,
        v_domain_quota - v_domain_used + p_size_bytes
        USING ERRCODE = 'BZ009', HINT = jsonb_build_object('type', 'domain_over_quota', 'domain_id', v_mailbox.domain_id)::TEXT;
    END IF;
  END;

  -- 8. Rules (test-isolation GUC only; feature.rules_engine retired in V311)
  IF current_setting('app.skip_rules', true) IS DISTINCT FROM 'true' THEN
    v_discard_rule_id := public.apply_rules_result(
      v_message_id, v_received_at, v_mailbox.id, 'server', FALSE, NULL, NULL, NULL);
  END IF;

  -- 10. Skip retention tagging for discarded mail. Journal the envelope
  -- even on discard and let enqueue failures abort the transaction.
  IF current_setting('app.skip_retention', true) IS DISTINCT FROM 'true'
     AND v_discard_rule_id IS NULL THEN
    PERFORM tag_retention(v_message_id, v_received_at, v_mailbox.id);
  END IF;
  IF current_setting('app.skip_journaling', true) IS DISTINCT FROM 'true' THEN
    PERFORM public.journal_if_policy_matches(
      p_message_id, p_from_addr, p_rcpt_addr, p_raw_ref,
      v_mailbox.domain_id, 'inbound'
    );
  END IF;

  -- 11. Vacation auto-reply (test-isolation GUC only; feature.vacation retired in V311)
  IF current_setting('app.skip_vacation', true) IS DISTINCT FROM 'true' THEN
    SELECT * INTO v_vacation FROM vacation_settings
    WHERE mailbox_id = v_mailbox.id
      AND enabled = TRUE
      AND (start_date IS NULL OR start_date <= CURRENT_DATE)
      AND (end_date IS NULL OR end_date >= CURRENT_DATE);

    -- RFC 3834: never auto-reply to spam, mailing-list traffic, or a null/empty
    -- return-path. Auto-replying to spam (almost always a forged third party) is
    -- backscatter that gets the server blacklisted; list mail must not be answered;
    -- an empty Return-Path means a bounce/null sender. v_folder_id = v_spam_tag_id
    -- catches the spam-foldered case; the p_spam_score check also catches a high-spam
    -- message that stayed in Inbox because spam_folder_enabled is off.
    IF v_vacation.mailbox_id IS NOT NULL
       AND v_folder_id IS DISTINCT FROM v_spam_tag_id
       AND NOT (p_spam_score IS NOT NULL AND p_spam_score >= v_spam_threshold)
       AND p_list_id IS NULL
       AND p_from_addr IS NOT NULL AND p_from_addr <> '' THEN
    -- Rate limit: one reply per sender per day
    IF NOT EXISTS (
      SELECT 1 FROM vacation_replies
      WHERE sender_email = lower(p_from_addr)
        AND mailbox_id = v_mailbox.id
        AND replied_at > now() - interval '1 day'
    ) THEN
      -- Sender locality (independent of the legacy only_contacts gate): a sender is
      -- internal when their address is a local mailbox or on a local domain.
      v_domain := split_part(lower(p_from_addr), '@', 2);
      SELECT EXISTS(SELECT 1 FROM mailboxes WHERE email = lower(p_from_addr))
          OR EXISTS(SELECT 1 FROM domains WHERE lower(name) = v_domain AND is_local)
        INTO v_sender_is_internal;

      -- Decide whether to reply at all.
      v_send_reply := TRUE;

      -- Legacy only_contacts gate: when set, never reply to non-local senders.
      IF v_vacation.only_contacts AND NOT v_sender_is_internal THEN
        v_send_reply := FALSE;
      END IF;

      -- A5 external-audience gate (only applies to EXTERNAL senders):
      --   'none'     → never auto-reply to external senders
      --   'contacts' → reply only when the sender is in the OWNER's address book
      --   'all'      → reply to every external sender
      IF v_send_reply AND NOT v_sender_is_internal THEN
        IF v_vacation.external_audience = 'none' THEN
          v_send_reply := FALSE;
        ELSIF v_vacation.external_audience = 'contacts' THEN
          v_send_reply := EXISTS (
            SELECT 1
            FROM contacts c
            JOIN addressbooks ab ON ab.id = c.addressbook_id
            WHERE ab.mailbox_id = v_mailbox.id
              AND EXISTS (
                SELECT 1 FROM jsonb_array_elements(c.emails) e
                WHERE lower(e->>'address') = lower(p_from_addr)
              )
          );
        END IF;
        -- 'all' leaves v_send_reply = TRUE.
      END IF;

      IF v_send_reply THEN
        -- Body selection: external sender uses the external body when present;
        -- internal senders (and a blank external body) fall back to the internal body.
        IF v_sender_is_internal OR v_vacation.body_external IS NULL THEN
          v_reply_text := COALESCE(v_vacation.body_text, '');
          v_reply_html := COALESCE(v_vacation.body_html, v_vacation.body_text);
        ELSE
          v_reply_text := COALESCE(v_vacation.body_external, '');
          v_reply_html := COALESCE(v_vacation.body_external_html, v_vacation.body_external);
        END IF;

        PERFORM send(
          NULL, v_mailbox.id, 'internal://vacation-reply',
          '<vacation-' || v_mailbox.id || '-' || extract(epoch from now())::bigint || '@mailserver>',
          v_mailbox.email,
          jsonb_build_array(jsonb_build_object('email', lower(p_from_addr))),
          '[]'::jsonb, '[]'::jsonb,
          coalesce(v_vacation.subject, 'Out of office'),
          p_message_id, '',
          v_reply_text,
          v_reply_html,
          0, FALSE, NULL
        );

        INSERT INTO vacation_replies (sender_email, mailbox_id, vacation_start, replied_at)
        VALUES (lower(p_from_addr), v_mailbox.id, COALESCE(v_vacation.start_date, CURRENT_DATE), now())
        ON CONFLICT (sender_email, mailbox_id, vacation_start) DO UPDATE SET replied_at = now();
      END IF;
    END IF;
  END IF;
  END IF; -- app.skip_vacation

  -- 12. Trace
  PERFORM trace(p_message_id, 'received', p_from_addr, p_rcpt_addr,
    NULL, jsonb_build_object('mailbox_id', v_mailbox.id, 'spam_score', p_spam_score));

  -- 13. Notify & 14. Push intent: skip if an inbound rule 'discard'ed the message
  --     at step 8 (delete_draft_message already emitted the precise 'destroyed' delta).
  IF EXISTS (
    SELECT 1 FROM messages
     WHERE id = v_message_id
       AND received_at = v_received_at
       AND mailbox_id = v_mailbox.id
  ) IS DISTINCT FROM (v_discard_rule_id IS NULL) THEN
    RAISE serialization_failure USING MESSAGE='Delivery result and message presence disagree';
  END IF;
  IF v_discard_rule_id IS NULL THEN
    PERFORM notify_state_change(v_mailbox.id, v_folder_id, v_message_id, 'created');

    -- 14. Push intent (QoL #9): enqueue for the mail-push worker when the feature is
    -- ON, the message did not land in Spam, and the thread isn't muted. The worker
    -- (pushjobs) re-checks push_should_notify (prefs / VIP / DND) before dispatching
    -- — this is only the cheap in-txn enqueue. Idempotent per delivered row via
    -- UNIQUE (mailbox_id, message_id).
    IF v_folder_id IS DISTINCT FROM v_spam_tag_id
       AND NOT v_is_muted THEN
      INSERT INTO push_intents (mailbox_id, message_id, received_at)
      VALUES (v_mailbox.id, v_message_id, v_received_at)
      ON CONFLICT (mailbox_id, message_id) DO NOTHING;
    END IF;
  END IF;

  RETURN jsonb_build_object(
    'outcome', CASE WHEN v_discard_rule_id IS NULL THEN 'delivered' ELSE 'discarded' END,
    'envelope_to', p_rcpt_addr,
    'subject_user_id', v_mailbox.user_id, 'subject_mailbox_id', v_mailbox.id,
    'message_id', CASE WHEN v_discard_rule_id IS NULL THEN v_message_id END,
    'received_at', CASE WHEN v_discard_rule_id IS NULL THEN v_received_at END,
    'discard', CASE WHEN v_discard_rule_id IS NOT NULL THEN jsonb_build_object(
      'rule_id', v_discard_rule_id, 'message_id', v_message_id, 'received_at', v_received_at) END);
END;
$$ LANGUAGE plpgsql;

ALTER FUNCTION public.mail_deliver_attributed_v2(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz,bigint,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_deliver_attributed_v2(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz,bigint,text) FROM PUBLIC, setjoin_app, setjoin_owner;
GRANT EXECUTE ON FUNCTION public.mail_deliver_attributed_v2(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz,bigint,text) TO setjoin_worker;

-- Keep scalar callers (including held replay) on the same delivery path.
-- Held replay requires a surviving copy. Other callers can correlate a destroyed delta by ID.
CREATE OR REPLACE FUNCTION public.mail_deliver_attributed(
  p_held_group       BIGINT,
  p_expected_member  BIGINT,
  p_raw_ref         TEXT,
  p_message_id      TEXT,
  p_from_addr       TEXT,
  p_from_name       TEXT,
  p_rcpt_addr       TEXT,
  p_to_addrs        JSONB,
  p_cc_addrs        JSONB,
  p_bcc_addrs       JSONB,
  p_subject         TEXT,
  p_in_reply_to     TEXT,
  p_references_hdr  TEXT,
  p_body_text       TEXT,
  p_body_html       TEXT,
  p_size_bytes      BIGINT,
  p_has_attachments BOOL,
  p_sent_at         TIMESTAMPTZ,
  p_spf_result      TEXT,
  p_dkim_result     TEXT,
  p_dmarc_result    TEXT,
  p_spam_score      REAL,
  p_spam_headers    JSONB,
  p_vote_response   TEXT,
  p_crypto_type     TEXT,
  p_is_external       BOOL,
  p_sender_display_name TEXT,
  p_is_name_spoof     BOOL,
  p_depth           INT,
  p_list_id         TEXT,
  p_smime_status        TEXT,
  p_smime_signer_email  TEXT,
  p_smime_signer_cn     TEXT,
  p_smime_issuer_cn     TEXT,
  p_is_encrypted        BOOLEAN, -- SP1: TRUE = encrypted-at-rest (raw_ref is ciphertext); null the body cols
  p_source_message_id   BIGINT,
  p_source_received_at  TIMESTAMPTZ,
  p_source_mailbox_id bigint,
  p_sender_addr text
) RETURNS BIGINT SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
  v_result jsonb;
  v_survivor bigint;
BEGIN
  v_result := public.mail_deliver_attributed_v2(
    p_held_group, p_expected_member, p_raw_ref, p_message_id,
    p_from_addr, p_from_name, p_rcpt_addr, p_to_addrs,
    p_cc_addrs, p_bcc_addrs, p_subject, p_in_reply_to,
    p_references_hdr, p_body_text, p_body_html, p_size_bytes,
    p_has_attachments, p_sent_at, p_spf_result, p_dkim_result,
    p_dmarc_result, p_spam_score, p_spam_headers, p_vote_response,
    p_crypto_type, p_is_external, p_sender_display_name, p_is_name_spoof,
    COALESCE(p_depth,0), p_list_id, p_smime_status, p_smime_signer_email,
    p_smime_signer_cn, p_smime_issuer_cn, p_is_encrypted, p_source_message_id,
    p_source_received_at, p_source_mailbox_id, p_sender_addr);
  IF v_result->>'outcome' = 'expanded' THEN
    IF p_held_group IS NOT NULL THEN
      SELECT (leaf->>'message_id')::bigint INTO v_survivor
        FROM jsonb_array_elements(v_result->'leaves') WITH ORDINALITY AS l(leaf, ord)
       WHERE leaf->>'outcome' = 'delivered' ORDER BY ord DESC LIMIT 1;
    END IF;
    RETURN v_survivor;
  END IF;
  RETURN CASE WHEN p_held_group IS NOT NULL THEN (v_result->>'message_id')::bigint
              ELSE COALESCE(v_result->>'message_id', v_result#>>'{discard,message_id}')::bigint END;
END;
$$ LANGUAGE plpgsql;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.mail_deliver_attributed(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz,bigint,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_deliver_attributed(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz,bigint,text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_deliver_attributed(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz,bigint,text) TO setjoin_worker;

-- Source: sql/reducers/send.sql
-- send(): called by JMAP EmailSubmission when a user sends a message.
-- Validates authorization, runs outbound transport rules, saves to Sent,
-- queues for SMTP delivery, and notifies clients.
--
-- INPUT: p_user_id (BIGINT, REQUIRED) — authenticated user performing the send
-- INPUT: p_mailbox_id (BIGINT, REQUIRED) — sending mailbox (ownership verified)
-- INPUT: p_raw_ref (TEXT, REQUIRED) — RFC 5322 raw message (MinIO path or inline)
-- INPUT: p_from_addr (TEXT, REQUIRED) — verified against send_as delegation
-- INPUT: p_to_addrs, p_cc_addrs, p_bcc_addrs (JSONB) — recipient arrays
-- INPUT: p_subject, p_body_text, p_body_html (TEXT) — message content
-- INPUT: p_size_bytes (BIGINT) — charged to the mailbox for the saved Sent copy
-- AUTHORIZATION: ownership or explicit send_as / send_on_behalf verified before dispatch
-- deps: dlp_check_outbound
CREATE OR REPLACE FUNCTION send(
  p_user_id         BIGINT,
  p_mailbox_id      BIGINT,    -- the sending mailbox (personal or shared)
  p_raw_ref         TEXT,      -- MinIO path to the composed RFC 5322 message
  p_message_id      TEXT,
  p_from_addr       TEXT,
  p_to_addrs        JSONB,
  p_cc_addrs        JSONB,
  p_bcc_addrs        JSONB,
  p_subject         TEXT,
  p_in_reply_to     TEXT,
  p_references_hdr  TEXT,
  p_body_text       TEXT,
  p_body_html       TEXT,
  p_size_bytes      BIGINT,
  p_has_attachments BOOL,
  p_send_at         TIMESTAMPTZ DEFAULT NULL,   -- NULL = send now; future = scheduled send
  p_is_encrypted    BOOLEAN DEFAULT FALSE,       -- SP1: TRUE = encrypted-at-rest (raw_ref ciphertext); null the body cols, skip signature-append
  p_skip_approval   BOOLEAN DEFAULT FALSE,       -- T7: TRUE = bypass the external-send approval hold (set only by the approve-replay path)
  -- Attachment-metadata source for LOCAL delivery: threaded straight through to
  -- deliver() (see deliver.sql) so a local recipient's copy inherits the SAME
  -- message_attachments rows as the Sent copy (jmap_email_submission_set copies
  -- them onto the Sent copy separately, AFTER this call returns — local delivery
  -- has no other way to see them). Callers with nothing to copy (health-check
  -- alerts, vacation auto-reply — both p_has_attachments=>FALSE) simply omit it.
  p_source_message_id   BIGINT DEFAULT NULL,
  p_source_received_at  TIMESTAMPTZ DEFAULT NULL
) RETURNS BIGINT SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_mailbox       RECORD;
  v_sent_folder   BIGINT;
  v_sent_bytes    BIGINT;
  v_sent_exists   BOOLEAN := TRUE;
  v_message_id    BIGINT;
  v_rcpts         TEXT[];
  v_rcpt          TEXT;
  v_domain        TEXT;
  v_is_local      BOOL;
  v_is_owner boolean;
  v_parent_id     BIGINT;
  v_parent_at     TIMESTAMPTZ;
  v_parent_thread TEXT;
  v_dlp_enabled   BOOL;
  v_dlp_attachments JSONB;
  v_has_att_snap  BOOL := FALSE;
  v_smtp_att_raw  TEXT;
  v_dlp_violation RECORD;
  v_prev_timeout  TEXT := current_setting('statement_timeout', true);
BEGIN
  IF p_user_id IS NOT NULL THEN
    PERFORM 1 FROM public.users WHERE id=p_user_id AND enabled FOR SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'User unavailable' USING ERRCODE='BZ002';
    END IF;
  END IF;
  PERFORM 1 FROM mailboxes mb WHERE mb.id=p_mailbox_id
     OR (mb.user_id=p_user_id AND mb.is_primary) ORDER BY mb.id FOR UPDATE;
  SELECT mb.* INTO v_mailbox FROM mailboxes mb
  WHERE mb.id = p_mailbox_id AND mb.enabled = TRUE AND public.mailbox_lifecycle_access_allowed(mb.id)
  FOR UPDATE;

  IF v_mailbox.id IS NULL THEN
    RAISE EXCEPTION 'Mailbox not found or disabled'
      USING ERRCODE = 'BZ002', HINT = jsonb_build_object('type', 'forbidden', 'user_id', p_user_id)::TEXT;
  END IF;

  IF NOT public.rls_caller_is_privileged() AND (p_user_id IS NULL
     OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id',true),'')::bigint
     OR p_skip_approval OR p_is_encrypted) THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  v_is_owner := p_user_id IS NOT NULL AND v_mailbox.user_id IS NOT DISTINCT FROM p_user_id;
  IF v_is_owner AND p_is_encrypted AND NOT p_skip_approval AND public.rls_caller_is_privileged() THEN
    RETURN public.send(p_user_id,p_mailbox_id,p_raw_ref,p_message_id,p_from_addr,p_to_addrs,
      p_cc_addrs,p_bcc_addrs,p_subject,p_in_reply_to,p_references_hdr,p_body_text,p_body_html,
      p_size_bytes,p_has_attachments,p_send_at,true,false,p_source_message_id,p_source_received_at,'owner','{}');
  END IF;
  IF p_user_id IS NOT NULL AND NOT v_is_owner THEN
    IF NOT public.rls_caller_is_privileged() OR p_skip_approval OR NOT EXISTS (
        SELECT 1 FROM public.mailbox_delegates WHERE mailbox_id=p_mailbox_id
        AND user_id=p_user_id AND permission IN ('send_as','send_on_behalf')) THEN
      RAISE EXCEPTION 'User cannot send from this mailbox' USING ERRCODE='BZ002';
    END IF;
    RETURN public.send(p_user_id,p_mailbox_id,p_raw_ref,p_message_id,p_from_addr,p_to_addrs,
      p_cc_addrs,p_bcc_addrs,p_subject,p_in_reply_to,p_references_hdr,p_body_text,p_body_html,
      p_size_bytes,p_has_attachments,p_send_at,p_is_encrypted,false,p_source_message_id,
      p_source_received_at,NULL,'{}');
  END IF;
  IF p_from_addr IS NULL OR btrim(p_from_addr)='' OR
     (lower(p_from_addr)<>lower(v_mailbox.email) AND NOT EXISTS (
       SELECT 1 FROM public.aliases WHERE mailbox_id=p_mailbox_id
         AND lower(email)=lower(p_from_addr) FOR SHARE)) THEN
    RAISE EXCEPTION 'Not authorized to send from this address'
      USING ERRCODE='BZ003', HINT='{"type":"send_as_unauthorized"}';
  END IF;

  -- 2. Sending quota check (reset daily by pg_cron)
  IF v_mailbox.sending_quota_reset_at < CURRENT_DATE THEN
    UPDATE mailboxes SET sending_sent_today = 0, sending_quota_reset_at = CURRENT_DATE
    WHERE id = p_mailbox_id;
    v_mailbox.sending_sent_today := 0;
  END IF;

  IF v_mailbox.sending_sent_today >= v_mailbox.sending_quota_day THEN
    RAISE EXCEPTION 'Daily sending quota reached'
      USING ERRCODE = 'BZ004', HINT = jsonb_build_object('type', 'sending_quota_exceeded', 'mailbox_id', p_mailbox_id)::TEXT;
  END IF;
  IF p_size_bytes IS NULL OR p_size_bytes < 0 THEN
    RAISE EXCEPTION 'Invalid message size' USING ERRCODE = 'BZ301', HINT = '{"type":"invalidArguments"}';
  END IF;

  -- Resolve once, before an approval can park this submission. During replay
  -- only an exact live parent of the locked, approved request is eligible.
  -- Missing and explicitly unresolved snapshots never fall back to a fresh
  -- Message-ID lookup, even if that header is now unique.
  IF v_is_owner AND NULLIF(p_in_reply_to, '') IS NOT NULL
     AND NULLIF(current_setting('app.current_agent_grant_id', true), '') IS NULL THEN
    IF p_skip_approval THEN
      SELECT m.id, m.received_at, m.thread_id INTO v_parent_id, v_parent_at, v_parent_thread
        FROM public.approval_requests a
        CROSS JOIN LATERAL public.verified_reply_parent(p_mailbox_id,
          (a.payload #>> '{reply_parent,id}')::bigint,
          (a.payload #>> '{reply_parent,received_at}')::timestamptz, p_in_reply_to) m
       WHERE a.id = NULLIF(current_setting('app.mail_approval_request_id', true), '')::bigint
         AND public.rls_caller_is_privileged()
         AND a.consumer_type = 'mail.external_send' AND a.status = 'approved'
         AND a.requester_user_id = p_user_id AND a.payload->>'p_mailbox_id' = p_mailbox_id::text
         AND a.payload->>'p_message_id' = p_message_id AND a.payload->>'p_in_reply_to' = p_in_reply_to
         AND a.payload->>'p_webhook_origin' IN ('jmap_submission','smtp_submission');
    ELSIF p_source_message_id IS NOT NULL AND current_setting('app.webhook_origin', true) = 'jmap_submission' THEN
      SELECT m.id, m.received_at, m.thread_id
        INTO v_parent_id, v_parent_at, v_parent_thread
        FROM public.messages d
        CROSS JOIN LATERAL public.verified_reply_parent(p_mailbox_id,
          d.reply_parent_id, d.reply_parent_received_at, p_in_reply_to) m
       WHERE d.mailbox_id = p_mailbox_id AND d.id = p_source_message_id
         AND d.received_at = p_source_received_at AND d.in_reply_to = p_in_reply_to
         AND d.reply_parent_id IS NOT NULL AND NOT d.is_deleted;
    ELSIF p_source_message_id IS NULL AND current_setting('app.webhook_origin', true) = 'smtp_submission' THEN
      SELECT id, received_at, thread_id INTO v_parent_id, v_parent_at, v_parent_thread
        FROM public.resolve_reply_parent(p_mailbox_id, jsonb_build_array(p_in_reply_to));
    END IF;
  END IF;

  v_dlp_enabled := current_setting('app.skip_dlp', true) IS DISTINCT FROM 'true'
    AND COALESCE((SELECT enabled FROM feature_toggles WHERE key = 'feature.dlp'), TRUE);
  IF v_dlp_enabled OR (NOT COALESCE(p_skip_approval, FALSE) AND p_has_attachments) THEN
    IF COALESCE(p_skip_approval, FALSE)
       AND NULLIF(current_setting('app.mail_approval_request_id', true), '') IS NOT NULL
       AND public.rls_caller_is_privileged() THEN
      SELECT (a.payload ? 'dlp_attachments'),
             CASE WHEN jsonb_typeof(a.payload->'dlp_attachments') = 'array'
                  THEN NULLIF(a.payload->'dlp_attachments', '[]'::jsonb) END
        INTO v_has_att_snap, v_dlp_attachments
        FROM public.approval_requests a
       WHERE a.id = NULLIF(current_setting('app.mail_approval_request_id', true), '')::bigint
         AND a.consumer_type = 'mail.external_send'
         AND a.status = 'approved'
         AND a.requester_user_id = p_user_id
         AND a.payload->>'p_mailbox_id' = p_mailbox_id::text;
      v_has_att_snap := COALESCE(v_has_att_snap, FALSE);
    END IF;

    IF NOT v_has_att_snap AND p_has_attachments
       AND p_source_message_id IS NOT NULL AND p_source_received_at IS NOT NULL THEN
      -- Bind attachment metadata strictly to this mailbox + exact source draft identity.
      SELECT NULLIF(jsonb_agg(jsonb_build_object('filename', filename, 'size_bytes', size_bytes)), '[]'::jsonb)
        INTO v_dlp_attachments
      FROM message_attachments
      WHERE message_id = p_source_message_id AND received_at = p_source_received_at
        AND EXISTS (SELECT 1 FROM public.messages src WHERE src.id = p_source_message_id
          AND src.received_at = p_source_received_at AND src.mailbox_id = p_mailbox_id);
    END IF;

    IF NOT v_has_att_snap AND v_dlp_attachments IS NULL AND p_has_attachments
       AND public.rls_caller_is_privileged() THEN
      v_smtp_att_raw := NULLIF(current_setting('app.smtp_dlp_attachments', true), '');
      IF v_smtp_att_raw IS NOT NULL AND jsonb_typeof(v_smtp_att_raw::jsonb) = 'array' THEN
        v_dlp_attachments := NULLIF(v_smtp_att_raw::jsonb, '[]'::jsonb);
      END IF;
    END IF;
  END IF;
  -- Clear any caller-supplied SMTP attachment metadata immediately so it cannot linger across calls.
  PERFORM set_config('app.smtp_dlp_attachments', '', true);

  -- 2.6 Outbound external-send approval hold (T7). When approval.mail_external is on
  -- and a real user is sending to an external recipient, a matching policy can park the
  -- whole submission as an approval_request and RETURN NULL — BEFORE the Sent copy,
  -- quota bump, or outbound queue — so a denied message leaves no phantom Sent / consumed
  -- quota. The approve path replays this same send() with p_skip_approval=>true. Captured
  -- here (pre-signature/pre-auto-BCC) so the replay re-derives those exactly once.
  -- Skipped for: p_skip_approval (the replay), NULL p_user_id (system sends e.g. vacation;
  -- also requester_user_id is NOT NULL), toggle off, all-local recipients, or no policy.
  IF NOT COALESCE(p_skip_approval, FALSE)
     AND p_user_id IS NOT NULL
     AND COALESCE((SELECT enabled FROM feature_toggles WHERE key = 'approval.mail_external'), FALSE)
  THEN
    DECLARE
      v_ext_domain TEXT;
      v_match      RECORD;
      v_akind      TEXT;
      v_aref       BIGINT;
      v_askip      BOOLEAN;
      v_ttl        INT;
    BEGIN
      -- First external recipient domain across to/cc/bcc (NULL = all local).
      -- ponytail: one domain drives the policy match (recipient_domain condition); a
      -- per-domain fan-out is YAGNI until a policy actually keys on a specific domain.
      SELECT split_part(addr, '@', 2) INTO v_ext_domain
      FROM (
        SELECT (jsonb_array_elements(COALESCE(p_to_addrs,  '[]'::JSONB))->>'email') AS addr
        UNION ALL
        SELECT (jsonb_array_elements(COALESCE(p_cc_addrs,  '[]'::JSONB))->>'email')
        UNION ALL
        SELECT (jsonb_array_elements(COALESCE(p_bcc_addrs, '[]'::JSONB))->>'email')
      ) r
      WHERE r.addr IS NOT NULL
        AND NOT EXISTS (
          SELECT 1 FROM domains d
          WHERE lower(d.name) = lower(split_part(r.addr, '@', 2)) AND d.is_local
        )
      ORDER BY 1
      LIMIT 1;

      IF v_ext_domain IS NOT NULL THEN
        -- Enforce blocking outbound DLP before approval policy matching, reviewer
        -- resolution, or persisting an external-send request (#840 / #843). Nonblocking
        -- verdicts leave zero side effects here and run once on actual dispatch.
        IF v_dlp_enabled THEN
          PERFORM dlp_check_outbound(
            p_mailbox_id, v_mailbox.domain_id,
            p_subject, p_body_text, p_body_html, v_dlp_attachments, NULL
          );
        END IF;

        SELECT * INTO v_match FROM approval_match_policies(
          'mail.external_send',
          jsonb_build_object('external', true, 'recipient_domain', v_ext_domain)
        );

        IF v_match.required THEN
          SELECT kind, ref, skip INTO v_akind, v_aref, v_askip
            FROM approval_resolve_approver(p_user_id, v_match.approver_spec);

          IF NOT COALESCE(v_askip, FALSE) THEN
            v_ttl := COALESCE(
              (SELECT (value #>> '{}')::int FROM system_config WHERE key = 'approval.request_ttl_minutes'),
              2880
            );
            PERFORM approval_request_create(
              'mail.external_send',
              p_user_id,
              'Send to ' || v_ext_domain,
              -- Replay payload: every send() arg, verbatim, so the approve path can
              -- re-invoke send() byte-identically (keys = the parameter names).
              jsonb_build_object(
                'p_user_id',         p_user_id,
                'p_mailbox_id',      p_mailbox_id,
                'p_raw_ref',         p_raw_ref,
                'p_message_id',      p_message_id,
                'p_from_addr',       p_from_addr,
                'p_to_addrs',        p_to_addrs,
                'p_cc_addrs',        p_cc_addrs,
                'p_bcc_addrs',       p_bcc_addrs,
                'p_subject',         p_subject,
                'p_in_reply_to',     p_in_reply_to,
                'p_references_hdr',  p_references_hdr,
                'p_body_text', CASE WHEN NOT p_is_encrypted THEN p_body_text END,
                'p_body_html', CASE WHEN NOT p_is_encrypted THEN p_body_html END,
                'p_size_bytes',      p_size_bytes,
                'p_has_attachments', p_has_attachments,
                'p_send_at',         p_send_at,
                'p_is_encrypted',    p_is_encrypted,
                'p_source_message_id',  p_source_message_id,
                'p_source_received_at', p_source_received_at,
                -- Private replay metadata, never a send() argument.
                'dlp_attachments', v_dlp_attachments,
                'reply_parent', CASE WHEN v_parent_id IS NOT NULL THEN
                  jsonb_build_object('id', v_parent_id, 'received_at', v_parent_at) END,
                -- Protocol wrappers set these transaction-local values before
                -- calling send(). They are replay context only; send() itself
                -- never publishes, and generic/system callers leave them NULL.
                'p_webhook_origin', NULLIF(current_setting('app.webhook_origin',true),''),
                'p_webhook_envelope_rcpts', CASE
                  WHEN NULLIF(current_setting('app.webhook_envelope_rcpts',true),'') IS NULL THEN NULL
                  ELSE current_setting('app.webhook_envelope_rcpts',true)::jsonb
                END
              ),
              v_match.winner_policy_id,
              v_akind,
              v_aref,
              v_ttl
            );
            RETURN NULL;   -- held: no Sent, no quota, no queue (NULL means pending approval)
          END IF;
          -- v_askip=true (manager→skip fallback): fall through to a normal send.
        END IF;
      END IF;
    END;
  END IF;

  -- 2.5 Apply per-identity rules (signature, reply-to, auto-BCC)
  IF p_from_addr IS NOT NULL THEN
    DECLARE
      v_identity_sig      TEXT;
      v_identity_reply_to TEXT;
      v_identity_bcc      TEXT;
    BEGIN
      SELECT signature, reply_to, bcc_send
      INTO v_identity_sig, v_identity_reply_to, v_identity_bcc
      FROM aliases WHERE mailbox_id = p_mailbox_id AND lower(email) = lower(p_from_addr);

      -- Auto-BCC: add to BCC recipients
      IF v_identity_bcc IS NOT NULL AND v_identity_bcc != '' THEN
        p_bcc_addrs := COALESCE(p_bcc_addrs, '[]'::JSONB) || jsonb_build_array(
          jsonb_build_object('email', v_identity_bcc, 'name', COALESCE(v_identity_sig, ''))
        );
      END IF;

      -- Signature: append if not already present in body. SKIP entirely on the
      -- encrypted path: the body columns are not the wire artifact there (raw_ref
      -- is the ciphertext, built upstream WITH any signature already inside it), so
      -- mutating p_body_text/p_body_html would only corrupt the cleartext we are
      -- about to discard (3.4 stores the signature inside the encrypted blob).
      IF NOT p_is_encrypted
         AND v_identity_sig IS NOT NULL AND v_identity_sig != ''
         AND p_body_text NOT LIKE '%' || v_identity_sig || '%' THEN
        p_body_text := p_body_text || E'\n\n-- \n' || v_identity_sig;
        IF p_body_html IS NOT NULL THEN
          p_body_html := p_body_html || '<br><br>--<br>' || replace(v_identity_sig, E'\n', '<br>');
        END IF;
      END IF;
    END;
  END IF;

  -- 3. Get Sent tag
  v_sent_folder := get_tag_id('Sent', p_mailbox_id);

  -- 4. Save copy to Sent tag
  INSERT INTO messages (
    mailbox_id, folder_id,
    message_id, subject, from_addr, from_name,
    to_addrs, cc_addrs, bcc_addrs,
    in_reply_to, references_hdr, reply_parent_id, reply_parent_received_at,
    body_text, body_html,
    size_bytes, has_attachments,
    thread_id, raw_ref, sent_at,
    is_read, imap_uid,
    priority, sensitivity, read_receipt_requested, delivery_receipt_requested,
    scheduled_at, submission_handed_off,
    crypto_type,
    held, received_at
  )
  SELECT
    p_mailbox_id, v_sent_folder,
    p_message_id, p_subject, p_from_addr,
    (SELECT display_name FROM users WHERE id = p_user_id),
    p_to_addrs, p_cc_addrs, p_bcc_addrs,
    p_in_reply_to, p_references_hdr, v_parent_id, v_parent_at,
    -- SP1 encrypted-at-rest: store NO cleartext for the Sent copy. raw_ref carries
    -- the ciphertext; the FTS trigger blanks body_tsv from a NULL body_text.
    -- subject stays. DLP at step 5a still scans the cleartext p_body_text args.
    CASE WHEN p_is_encrypted THEN NULL ELSE p_body_text END,
    CASE WHEN p_is_encrypted THEN NULL ELSE p_body_html END,
    p_size_bytes, p_has_attachments,
    COALESCE(v_parent_thread,
      compute_thread_id(p_message_id, p_in_reply_to, p_references_hdr, p_mailbox_id)),
    p_raw_ref, coalesce(p_send_at, now()),
    TRUE,   -- sent messages are pre-read
    next_imap_uid_for_tag(v_sent_folder),
    0, NULL, FALSE, FALSE,
    p_send_at, FALSE,
    -- SP1: mark the encrypted-at-rest Sent copy so decrypt-on-read fires for the
    -- sender's own copy (encrypt-to-self). Same flag that nulled the body above.
    CASE WHEN p_is_encrypted THEN 'smime-encrypted' ELSE NULL END,
    v_mailbox.litigation_hold, now()
  RETURNING id, size_bytes INTO v_message_id, v_sent_bytes;

  -- 4a. Add Sent tag (trigger handles location exclusivity and counters)
  PERFORM tag_message(v_message_id, now()::TIMESTAMPTZ, 'Sent', p_mailbox_id, 'send', TRUE);

  -- 5. Run outbound admin transport rules (DLP, disclaimers, BCC archive).
  -- Runs AFTER the Sent insert but within the same transaction. A DLP RAISE
  -- EXCEPTION rolls back the entire submission (Sent insert + quota bump +
  -- queue insert) — the user never sees a sent copy that never actually went out.
  IF current_setting('app.skip_rules', true) IS DISTINCT FROM 'true' THEN
    PERFORM apply_rules(v_message_id, now()::TIMESTAMPTZ, p_mailbox_id, 'outbound');
    PERFORM set_config('statement_timeout', COALESCE(NULLIF(v_prev_timeout, ''), '0'), true);

    -- 5.2 Re-read rule-mutated recipient/body columns. apply_action has no
    -- return channel back into this function's locals — a bcc/append_footer/
    -- redirect rule action (rule_engine.sql) UPDATEs the Sent-copy `messages`
    -- row directly. The recipient/content resolution below (steps 6-8) must
    -- see those mutations, not the stale pre-rule parameters, so the effect
    -- actually reaches the SMTP envelope / local deliver() fan-out. When no
    -- such action fired this is a no-op (re-reads back the same values).
    -- Preserve cleartext bodies when p_is_encrypted=TRUE so Step 5a DLP scans real
    -- content while the Sent copy retains NULL body_text/body_html.
    SELECT to_addrs, cc_addrs, bcc_addrs,
           CASE WHEN p_is_encrypted THEN p_body_text ELSE body_text END,
           CASE WHEN p_is_encrypted THEN p_body_html ELSE body_html END
    INTO p_to_addrs, p_cc_addrs, p_bcc_addrs, p_body_text, p_body_html
    FROM messages WHERE id = v_message_id AND received_at = now() AND mailbox_id = p_mailbox_id;
    IF NOT FOUND THEN
      -- A discard action removed the copy before it consumed storage.
      v_sent_exists := FALSE;
      v_sent_bytes := 0;
    END IF;
  END IF;

  -- 5a. DLP check (skip if feature.dlp disabled or app.skip_dlp='true')
  IF v_dlp_enabled THEN
    SELECT * INTO v_dlp_violation FROM dlp_check_outbound(
      p_mailbox_id, v_mailbox.domain_id,
      p_subject, p_body_text, p_body_html, v_dlp_attachments, v_message_id
    ) LIMIT 1;

    IF v_dlp_violation.violated THEN
      CASE v_dlp_violation.action
        WHEN 'quarantine' THEN
          -- Move to Spam through the single location seam. send() emits ONE
          -- notify_state_change at step 10, so suppress the per-swap push here
          -- (p_notify => FALSE) — no double bump. Provenance preserved ('dlp').
          PERFORM transition_message_location(v_message_id, now()::TIMESTAMPTZ, 'Spam', p_mailbox_id, 'dlp', FALSE);
        WHEN 'notify_admin' THEN
          UPDATE messages SET spam_headers = coalesce(spam_headers,'{}') || jsonb_build_object('dlp_flag', TRUE)
          WHERE id = v_message_id AND received_at = now() AND mailbox_id = p_mailbox_id;
        ELSE NULL;
      END CASE;
    END IF;
  END IF; -- v_dlp_enabled

  -- 5b. Charge once before local delivery. The quota trigger evaluates the
  -- send and storage thresholds against the same projected mailbox usage.
  UPDATE public.mailboxes
     SET used_bytes = used_bytes + v_sent_bytes,
         sending_sent_today = sending_sent_today + 1
   WHERE id = p_mailbox_id AND enabled
     AND user_id IS NOT DISTINCT FROM v_mailbox.user_id
     AND v_sent_bytes BETWEEN 0 AND quota_bytes - used_bytes;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Destination quota exceeded'
      USING ERRCODE = 'BZ004', HINT = jsonb_build_object('type', 'sending_quota_exceeded', 'mailbox_id', p_mailbox_id)::TEXT;
  END IF;

  -- 5c. Tag retention.
  IF current_setting('app.skip_retention', true) IS DISTINCT FROM 'true' AND v_sent_exists THEN
    PERFORM tag_retention(v_message_id, now()::TIMESTAMPTZ, p_mailbox_id);
  END IF;

  -- 6. Collect all recipient addresses into a flat array
  SELECT COALESCE(array_agg(r->>'email'), ARRAY[]::TEXT[])
  INTO v_rcpts
  FROM (
    SELECT jsonb_array_elements(p_to_addrs) AS r
    UNION ALL
    SELECT jsonb_array_elements(p_cc_addrs)
    UNION ALL
    SELECT jsonb_array_elements(p_bcc_addrs)
  ) x;

  -- The journal stores one envelope_to per row. Use the same post-rule
  -- recipients as delivery, including Bcc-only submissions.
  IF current_setting('app.skip_journaling', true) IS DISTINCT FROM 'true' THEN
    PERFORM public.journal_if_policy_matches(
      p_message_id, p_from_addr, r.addr, p_raw_ref, v_mailbox.domain_id, 'outbound'
    ) FROM unnest(v_rcpts) AS r(addr);
  END IF;

  -- 7. For local recipients, deliver directly via deliver() (avoids SMTP round-trip).
  --    We build a separate array of external recipients for the outbound queue.
  DECLARE
    v_external_rcpts TEXT[] := ARRAY[]::TEXT[];
  BEGIN
    FOREACH v_rcpt IN ARRAY v_rcpts
    LOOP
      v_domain := split_part(v_rcpt, '@', 2);
      SELECT EXISTS(SELECT 1 FROM domains WHERE lower(name) = lower(v_domain) AND is_local)
      INTO v_is_local;

      IF v_is_local THEN
        -- p_body_text/p_body_html are passed as the CLEARTEXT for the recipient's
        -- in-deliver scanning; deliver() nulls them for storage when p_is_encrypted.
        PERFORM deliver(
          p_raw_ref, p_message_id,
          p_from_addr, (SELECT display_name FROM users WHERE id = p_user_id),
          v_rcpt,
          p_to_addrs, p_cc_addrs, '[]'::JSONB,
          p_subject, p_in_reply_to, p_references_hdr,
          p_body_text, p_body_html,
          p_size_bytes, p_has_attachments, now(),
          'pass', NULL, NULL,
          0.0, NULL,
          p_is_encrypted => p_is_encrypted,
          p_source_message_id => p_source_message_id,
          p_source_received_at => p_source_received_at
        );
        PERFORM set_config('statement_timeout', COALESCE(NULLIF(v_prev_timeout, ''), '0'), true);
      ELSE
        v_external_rcpts := array_append(v_external_rcpts, v_rcpt);
      END IF;
    END LOOP;

    -- 8. Queue only external recipients for outbound SMTP delivery
    IF array_length(v_external_rcpts, 1) > 0 THEN
      IF p_send_at IS NULL OR p_send_at <= now() THEN
        INSERT INTO outbound_queue_hot
          (message_id, from_addr, rcpt_addrs, raw_ref, status, next_attempt_at, mailbox_id, message_pk)
        VALUES
          (p_message_id, p_from_addr, v_external_rcpts, p_raw_ref, 'pending', now(), p_mailbox_id, v_message_id);
      ELSE
        INSERT INTO outbound_queue
          (message_id, from_addr, rcpt_addrs, raw_ref, status, next_attempt_at, mailbox_id, message_pk)
        VALUES
          (p_message_id, p_from_addr, v_external_rcpts, p_raw_ref, 'deferred', p_send_at, p_mailbox_id, v_message_id);
      END IF;
    END IF;
    -- 9. The Sent copy is provisional until every recipient is handed off.
    -- A local-only send has no undoable queue row, even with a future date.
    IF cardinality(v_rcpts) > 0 AND
       (p_send_at IS NULL OR p_send_at <= now() OR cardinality(v_external_rcpts) = 0) THEN
      UPDATE public.messages SET submission_handed_off = true
       WHERE mailbox_id = p_mailbox_id AND id = v_message_id AND received_at = now();
      IF v_parent_id IS NOT NULL THEN
        PERFORM public.rule_rescue(p_mailbox_id, v_parent_id, v_parent_at, 'reply', p_user_id);
      END IF;
    END IF;
  END;

  -- 10. Notify clients: precise 'created' journal row for the Sent copy
  --     (offline #3, T8) + tag state bump + push on tag:{mailbox_id}.
  PERFORM notify_state_change(p_mailbox_id, v_sent_folder, v_message_id, 'created');

  RETURN v_message_id;
END;
$$ LANGUAGE plpgsql;

-- send_read_receipt: queues an MDN (RFC 3798) when a recipient reads a message.
--
-- Privacy gate (Track A): the RECIPIENT controls whether an MDN is ever sent via the
-- per-user read_receipt_policy ∈ {ask, always, never} (V081). This is a HARD gate —
-- "logic where the data is" — so a buggy or hostile client cannot leak a receipt the
-- recipient disallowed:
--   never  → NEVER send (returns status 'suppressed'), even if a client passes consent.
--   ask    → send only with explicit recipient consent (p_consent = TRUE); otherwise
--            'declined'. The webmail prompts the user and passes their choice.
--   always → send.
-- Default policy is 'ask', so the privacy-preserving behavior holds with no setup.
-- p_consent is nullable per project rule (no NOT NULL on params); NULL is treated as FALSE.
--
-- The prior 3-arg overload (no policy gate) is dropped so the gate cannot be bypassed by
-- resolving to the older signature.
--
-- ADR-003 currency: p_mailbox_id is the caller's account MAILBOX id (parseAccountID),
-- never a users.id. Ownership is the mailbox itself (mb.id = p_mailbox_id). The sender
-- user behind that mailbox — needed for the per-recipient privacy policy — is resolved
-- through the account_scope() seam, not by treating the mailbox id as a user id.
-- (account_scope is declared in this file's top-of-file deps header.)
DROP FUNCTION IF EXISTS send_read_receipt(BIGINT, BIGINT, TEXT);

CREATE OR REPLACE FUNCTION send_read_receipt(
  p_mailbox_id BIGINT,
  p_message_id BIGINT,
  p_recipient_email TEXT,
  p_consent BOOLEAN DEFAULT FALSE
) RETURNS JSONB SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_orig_msg_id   TEXT;
  v_orig_from     TEXT;
  v_orig_subject  TEXT;
  v_orig_received TIMESTAMPTZ;
  v_mdn_raw       TEXT;
  v_mdn_msg_id    TEXT;
  v_now           TIMESTAMPTZ := now();
  v_boundary      TEXT := 'mdn-boundary-20384727';
  v_policy        TEXT;
  v_user_id       BIGINT;
BEGIN
  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;

  -- Ownership: the message must live in the caller's account mailbox (R1/R3).
  -- p_mailbox_id is a mailbox id, so scope by mb.id (NOT mb.user_id, which would
  -- treat the mailbox id as a user id and match zero rows for any real account).
  PERFORM 1 FROM messages m
  JOIN mailboxes mb ON mb.id = m.mailbox_id
  WHERE m.id = p_message_id AND mb.id = p_mailbox_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Message not found'
      USING ERRCODE = 'BZ002', HINT = jsonb_build_object('type', 'forbidden', 'message_id', p_message_id, 'mailbox_id', p_mailbox_id)::TEXT;
  END IF;

  -- Resolve the owning (sender) user behind the account mailbox for the policy
  -- lookup. NULL for a shared/resource mailbox or an unknown one; a NULL user_id
  -- has no global policy row, so get_read_receipt_policy() falls back to 'ask'.
  SELECT s.user_id INTO v_user_id FROM account_scope(p_mailbox_id) s;

  -- Privacy gate (the enforcement point — every policy value is honored here).
  v_policy := get_read_receipt_policy(v_user_id);
  IF v_policy = 'never' THEN
    RETURN jsonb_build_object('status', 'suppressed', 'reason', 'policy_never');
  END IF;
  IF v_policy = 'ask' AND COALESCE(p_consent, FALSE) = FALSE THEN
    RETURN jsonb_build_object('status', 'declined', 'reason', 'no_consent');
  END IF;
  -- policy 'always', or 'ask' with consent -> fall through and send.

  -- Ownership already established above (mb.id = p_mailbox_id); fetch by message id.
  SELECT m.message_id, m.from_addr, COALESCE(m.subject, ''),
         COALESCE(m.sent_at, m.received_at)
  INTO v_orig_msg_id, v_orig_from, v_orig_subject, v_orig_received
  FROM messages m WHERE m.id = p_message_id;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('type', 'notFound', 'description', 'message not found');
  END IF;

  IF EXISTS (SELECT 1 FROM read_receipts WHERE message_id = p_message_id AND recipient_email = p_recipient_email) THEN
    RETURN jsonb_build_object('status', 'already_sent');
  END IF;

  v_mdn_msg_id := '<mdn-' || p_message_id || '-' || EXTRACT(EPOCH FROM v_now)::TEXT || '@mailserver>';

  -- email_header_value(): strip CR/LF from echoed original-message fields (From/Subject/
  -- Message-ID were attacker-supplied on the inbound side) → no MDN header injection.
  v_mdn_raw := 'From: ' || email_header_value(p_recipient_email) || E'\r\n' ||
    'To: ' || email_header_value(v_orig_from) || E'\r\n' ||
    'Message-ID: ' || v_mdn_msg_id || E'\r\n' ||
    'Date: ' || to_char(v_now AT TIME ZONE 'UTC', 'Dy, DD Mon YYYY HH24:MI:SS +0000') || E'\r\n' ||
    'Subject: Read: ' || email_header_value(v_orig_subject) || E'\r\n' ||
    'MIME-Version: 1.0' || E'\r\n' ||
    'Content-Type: multipart/report; report-type=disposition-notification; boundary="' || v_boundary || '"' || E'\r\n' ||
    E'\r\n' ||
    '--' || v_boundary || E'\r\n' ||
    'Content-Type: text/plain; charset=utf-8' || E'\r\n' || E'\r\n' ||
    'Your message was displayed on ' || to_char(v_now AT TIME ZONE 'UTC', 'Dy, DD Mon YYYY HH24:MI:SS +0000') || E'\r\n' ||
    '--' || v_boundary || E'\r\n' ||
    'Content-Type: message/disposition-notification' || E'\r\n' || E'\r\n' ||
    'Reporting-UA: mailserver; JMAP Webmail' || E'\r\n' ||
    'Original-Recipient: rfc822;' || email_header_value(p_recipient_email) || E'\r\n' ||
    'Final-Recipient: rfc822;' || email_header_value(p_recipient_email) || E'\r\n' ||
    'Original-Message-ID: ' || email_header_value(v_orig_msg_id) || E'\r\n' ||
    'Disposition: manual-action/MDN-sent-manually; displayed' || E'\r\n' ||
    '--' || v_boundary || '--';

  INSERT INTO outbound_queue (message_id, from_addr, rcpt_addrs, raw_ref, status)
  VALUES (v_mdn_msg_id, p_recipient_email, ARRAY[v_orig_from], v_mdn_raw, 'pending');

  INSERT INTO read_receipts (message_id, received_at, recipient_email, read_at)
  VALUES (p_message_id, v_orig_received, p_recipient_email, v_now)
  ON CONFLICT DO NOTHING;

  RETURN jsonb_build_object('status', 'sent', 'mdnMessageId', v_mdn_msg_id);
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION public.send_read_receipt(bigint,bigint,text,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.send_read_receipt(bigint,bigint,text,boolean) TO setjoin_app, setjoin_worker;

CREATE OR REPLACE FUNCTION send(
  p_user_id         BIGINT,
  p_mailbox_id      BIGINT,
  p_raw_ref         TEXT,
  p_message_id      TEXT,
  p_from_addr       TEXT,
  p_to_addrs        JSONB,
  p_cc_addrs        JSONB,
  p_bcc_addrs        JSONB,
  p_subject         TEXT,
  p_in_reply_to     TEXT,
  p_references_hdr  TEXT,
  p_body_text       TEXT,
  p_body_html       TEXT,
  p_size_bytes      BIGINT,
  p_has_attachments BOOL,
  p_send_at         TIMESTAMPTZ,
  p_is_encrypted    BOOLEAN,
  p_skip_approval   BOOLEAN,
  p_source_message_id   BIGINT,
  p_source_received_at  TIMESTAMPTZ,
  p_mode text,
  p_context jsonb
) RETURNS bigint LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
  v_identity jsonb;
  v_mailbox public.mailboxes%ROWTYPE;
  v_source public.messages%ROWTYPE;
  v_snapshot jsonb;
  v_dlp_attachments jsonb;
  v_verdict jsonb;
  v_policy text;
  v_evidence jsonb;
  v_fire boolean := p_context ? 'action_id';
  v_future boolean := COALESCE(p_send_at>now(),false);
  v_approved boolean := COALESCE(p_skip_approval,false);
  v_result jsonb;
  v_id bigint;
  v_dest bigint;
  v_at timestamptz := now();
  v_rcpt text;
  v_external text[] := '{}';
  v_rcpts text[];
  v_audit bigint;
  v_audit_at timestamptz;
  v_ordinal integer := 0;
  v_origin text := CASE WHEN v_fire THEN 'scheduled_send' WHEN v_approved THEN 'approval_replay'
    ELSE NULLIF(current_setting('app.webhook_origin',true),'') END;
  v_dlp_enabled boolean;
  v_delegated boolean;
  v_original_raw text := p_raw_ref;
  v_stage jsonb;
  v_unprocessed jsonb;
  v_prev_timeout text := current_setting('statement_timeout',true);
BEGIN
  v_identity := public.mail_submit_identity(p_user_id,p_mailbox_id,p_from_addr,p_mode,true);
  v_delegated := v_identity->>'mode'<>'owner';
  IF ((v_fire OR v_approved) AND v_delegated AND NOT (p_context ? 'authority'))
     OR (p_context ? 'authority' AND p_context->'authority' IS DISTINCT FROM v_identity) THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  SELECT * INTO STRICT v_mailbox FROM public.mailboxes WHERE id=p_mailbox_id;
  IF p_source_message_id IS NOT NULL THEN
    SELECT * INTO v_source FROM public.messages WHERE mailbox_id=p_mailbox_id AND id=p_source_message_id
      AND received_at=p_source_received_at AND NOT is_deleted FOR UPDATE;
    IF NOT FOUND AND (v_delegated OR v_fire OR p_is_encrypted) THEN
      RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;
    PERFORM 1 FROM public.message_attachments a WHERE a.message_id=v_source.id
      AND a.received_at=v_source.received_at FOR SHARE;
    SELECT jsonb_agg(jsonb_build_object('filename',a.filename,'size_bytes',a.size_bytes) ORDER BY a.id)
    INTO v_dlp_attachments FROM public.message_attachments a
    WHERE a.message_id=v_source.id AND a.received_at=v_source.received_at;
  ELSE
    v_dlp_attachments := COALESCE(p_context->'dlp_attachments',
      NULLIF(current_setting('app.smtp_dlp_attachments',true),'')::jsonb);
  END IF;
  IF v_delegated AND public.mail_sent_policy(v_mailbox,v_identity->>'mode')='delegate_only'
     AND public.mail_submission_held(p_mailbox_id,p_source_message_id,p_source_received_at) THEN
    RAISE EXCEPTION 'Shared copy required by hold' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  IF v_delegated AND (
       (v_source.id IS NOT NULL AND v_source.held AND (v_fire OR v_future OR (v_approved AND p_context->>'submit_only'='true')))
       OR (p_context ? 'inline' AND v_future AND v_mailbox.litigation_hold)
     ) THEN
    RAISE EXCEPTION 'Submission conflicts with hold' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  PERFORM set_config('app.smtp_dlp_attachments','',true);
  v_policy := public.mail_policy_fingerprint(p_mailbox_id);
  v_evidence := jsonb_build_object('version',17,'authority',v_identity,
    'actor_user_id',p_user_id,'submission_mailbox_id',p_mailbox_id,
    'is_encrypted',p_is_encrypted,'policy',v_policy,
    'source_fingerprint',public.mail_source_fingerprint(p_mailbox_id,p_source_message_id,p_source_received_at),
    'wire_fingerprint',encode(sha256(convert_to(p_raw_ref,'UTF8')),'hex'),
    'submit_only',COALESCE((p_context->>'submit_only')::boolean,false),
    'approved',v_approved,'staged_charge',0,
    'to_addrs',p_to_addrs,'cc_addrs',p_cc_addrs,'bcc_addrs',p_bcc_addrs);
  -- An owner can detach a reply without changing the wire. Compare all
  -- other fields against the scheduled source, but never use the saved
  -- header as authority for rescue.
  IF NOT v_delegated AND NOT p_is_encrypted AND p_in_reply_to IS NOT NULL THEN
    v_evidence := v_evidence || jsonb_build_object('reply_header',p_in_reply_to);
  END IF;
  IF v_fire AND NOT v_delegated AND NOT p_is_encrypted AND p_in_reply_to IS NULL
     AND p_context ? 'reply_header' THEN
    v_evidence := v_evidence || jsonb_build_object('source_fingerprint',
      public.mail_source_fingerprint(p_mailbox_id,p_source_message_id,p_source_received_at,p_context->>'reply_header'));
  END IF;
  IF (v_fire OR v_approved) AND p_context ? 'version' AND (
       p_context->>'version'<>'17'
       OR (v_delegated OR p_is_encrypted) AND (
          v_evidence->>'source_fingerprint' IS DISTINCT FROM p_context->>'source_fingerprint'
          OR v_evidence->>'wire_fingerprint' IS DISTINCT FROM p_context->>'wire_fingerprint')) THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  IF (v_fire OR v_approved) AND p_is_encrypted AND p_context ? 'version'
     AND p_context->>'policy' IS DISTINCT FROM v_policy THEN
    RAISE EXCEPTION 'Encrypted submission requires a new policy review'
      USING ERRCODE='BZ005', HINT='{"type":"dlp_blocked"}';
  END IF;
  IF v_delegated THEN
    -- Only a trusted preparation bound to this identity may vouch for an
    -- opaque object. Raw inline wire is normalized even without Rust.
    IF p_context->'authority'=v_identity AND p_context->>'prepared_wire'=v_evidence->>'wire_fingerprint' THEN
      v_evidence := v_evidence || jsonb_build_object('prepared_wire',p_context->>'prepared_wire');
      IF NOT p_is_encrypted AND v_source.id IS NOT NULL AND p_raw_ref IS DISTINCT FROM v_source.raw_ref THEN
        v_evidence := v_evidence || jsonb_build_object('prepared_raw_ref',p_raw_ref,'prepared_size',p_size_bytes);
      END IF;
    ELSIF p_is_encrypted THEN
      RAISE EXCEPTION 'Unverified encrypted wire' USING ERRCODE='BZ003';
    ELSE
      p_raw_ref := public.mail_render_wire(p_raw_ref,v_identity);
    END IF;
  END IF;
  IF p_context->>'undo'='true' THEN
    v_evidence := v_evidence || jsonb_build_object('undo',true);
  END IF;
  v_snapshot := jsonb_build_object('authority',v_identity,'source_id',p_source_message_id,
    'source_at',p_source_received_at,'message_id',p_message_id,'subject',p_subject,
    'from_addr',v_identity->>'wire_from','from_name',v_identity->>'wire_from_name',
    'sender_addr',v_identity->>'sender_addr','in_reply_to',p_in_reply_to,'references_hdr',p_references_hdr,
    'body_text',p_body_text,'body_html',p_body_html,'size_bytes',p_size_bytes,'has_attachments',p_has_attachments,
    'crypto_type',CASE WHEN p_is_encrypted THEN 'smime-encrypted' END,'raw_ref',p_raw_ref,
    'thread_id',COALESCE(v_source.thread_id,public.compute_thread_id(p_message_id,p_in_reply_to,p_references_hdr,p_mailbox_id)),
    'to_addrs',p_to_addrs,'cc_addrs',p_cc_addrs,'bcc_addrs',p_bcc_addrs);
  IF p_context ? 'inline' THEN
    v_snapshot := v_snapshot||jsonb_build_object('attachments',p_context->'attachments');
    v_dlp_attachments := p_context->'attachments';
    IF v_future THEN
      v_stage := public.mail_inline_stage(p_mailbox_id,p_user_id,v_snapshot,true);
      v_source.id := (v_stage->>'id')::bigint;
      v_source.received_at := (v_stage->>'received_at')::timestamptz;
      v_evidence := v_evidence||jsonb_build_object('source_fingerprint',
        public.mail_source_fingerprint(p_mailbox_id,v_source.id,v_source.received_at));
      p_source_message_id := v_source.id;
      p_source_received_at := v_source.received_at;
    END IF;
  END IF;
  v_unprocessed := v_snapshot;
  v_dlp_enabled := current_setting('app.skip_dlp',true) IS DISTINCT FROM 'true'
    AND COALESCE((SELECT enabled FROM public.feature_toggles WHERE key='feature.dlp'),true);
  IF v_fire AND (p_context ? 'version') AND (
      (p_context->>'is_encrypted')::boolean IS DISTINCT FROM p_is_encrypted OR
      p_context->>'source_fingerprint' IS DISTINCT FROM v_evidence->>'source_fingerprint') THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  IF p_is_encrypted AND (v_fire OR v_approved) THEN
    IF p_context ? 'version' THEN
      IF NOT (p_context ? 'verdict' AND p_context ? 'effective') THEN
        RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
      END IF;
      v_snapshot := v_snapshot || (p_context->'effective');
      v_verdict := p_context->'verdict';
    ELSIF EXISTS (SELECT 1 FROM public.rules WHERE enabled AND is_transport_rule)
       OR (v_dlp_enabled AND EXISTS (SELECT 1 FROM public.dlp_policies d WHERE d.enabled
         AND (d.domain_id IS NULL OR d.domain_id=v_mailbox.domain_id) AND (d.applies_to_all OR EXISTS (
           SELECT 1 FROM public.dlp_policy_targets t WHERE t.policy_id=d.id AND t.mailbox_id=p_mailbox_id)))) THEN
      RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;
  ELSE
    IF current_setting('app.skip_rules',true) IS DISTINCT FROM 'true' THEN
      v_snapshot := public.mail_outbound_evaluate(p_user_id,p_mailbox_id,v_snapshot,
        CASE WHEN v_future THEN 'schedule' WHEN v_approved THEN 'approval_replay' ELSE 'dispatch' END);
    END IF;
    IF v_dlp_enabled THEN
      SELECT to_jsonb(d) - 'reason' INTO v_verdict FROM public.dlp_check_outbound(
        p_mailbox_id,v_mailbox.domain_id,p_subject,v_snapshot->>'body_text',p_body_html,v_dlp_attachments,NULL) d;
    END IF;
  END IF;
  p_to_addrs := v_snapshot->'to_addrs';
  p_cc_addrs := v_snapshot->'cc_addrs';
  p_bcc_addrs := v_snapshot->'bcc_addrs';
  -- Only a successful policy evaluation may discard the cleartext source.
  IF p_is_encrypted AND NOT v_fire AND NOT v_approved AND v_source.id IS NOT NULL THEN
    UPDATE public.messages SET body_text=NULL, body_html=NULL, crypto_type='smime-encrypted'
      WHERE mailbox_id=p_mailbox_id AND id=v_source.id AND received_at=v_source.received_at
        AND raw_ref=p_raw_ref;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;
    v_evidence := v_evidence||jsonb_build_object('source_fingerprint',
      public.mail_source_fingerprint(p_mailbox_id,v_source.id,v_source.received_at));
  END IF;
  v_evidence := v_evidence || jsonb_build_object('verdict',v_verdict,'effective',
    jsonb_build_object('to_addrs',p_to_addrs,'cc_addrs',p_cc_addrs,'bcc_addrs',p_bcc_addrs,
      'forward',COALESCE(v_snapshot->'forward','[]')));
  SELECT array_agg(addr ORDER BY ord) INTO v_rcpts FROM (
    SELECT lower(btrim(r->>'email')) addr,min(n) ord
    FROM jsonb_array_elements(p_to_addrs||p_cc_addrs||p_bcc_addrs) WITH ORDINALITY t(r,n)
    GROUP BY lower(btrim(r->>'email'))) x;
  IF COALESCE(cardinality(v_rcpts),0)=0 OR EXISTS (SELECT 1 FROM unnest(v_rcpts) addr
      WHERE addr IS NULL OR addr !~ '^[^@[:space:]]+@[^@[:space:]]+$') THEN
    RAISE EXCEPTION 'Invalid recipients' USING ERRCODE='BZ301';
  END IF;
  IF v_policy IS DISTINCT FROM public.mail_policy_fingerprint(p_mailbox_id) THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  IF NOT v_approved
     AND p_user_id IS NOT NULL
     AND COALESCE((SELECT enabled FROM feature_toggles WHERE key = 'approval.mail_external'), FALSE)
  THEN
    DECLARE
      v_ext_domain TEXT;
      v_match      RECORD;
      v_akind      TEXT;
      v_aref       BIGINT;
      v_askip      BOOLEAN;
      v_ttl        INT;
    BEGIN
      -- First external recipient domain across to/cc/bcc (NULL = all local).
      -- ponytail: one domain drives the policy match (recipient_domain condition); a
      -- per-domain fan-out is YAGNI until a policy actually keys on a specific domain.
      SELECT split_part(addr, '@', 2) INTO v_ext_domain
      FROM (
        SELECT (jsonb_array_elements(COALESCE(p_to_addrs,  '[]'::JSONB))->>'email') AS addr
        UNION ALL
        SELECT (jsonb_array_elements(COALESCE(p_cc_addrs,  '[]'::JSONB))->>'email')
        UNION ALL
        SELECT (jsonb_array_elements(COALESCE(p_bcc_addrs, '[]'::JSONB))->>'email')
        UNION ALL
        SELECT value FROM jsonb_array_elements_text(v_snapshot->'forward')
      ) r
      WHERE r.addr IS NOT NULL
        AND NOT EXISTS (
          SELECT 1 FROM domains d
          WHERE lower(d.name) = lower(split_part(r.addr, '@', 2)) AND d.is_local
        )
      ORDER BY 1
      LIMIT 1;

      IF v_ext_domain IS NOT NULL THEN

        SELECT * INTO v_match FROM approval_match_policies(
          'mail.external_send',
          jsonb_build_object('external', true, 'recipient_domain', v_ext_domain)
        );

        IF v_match.required THEN
          SELECT kind, ref, skip INTO v_akind, v_aref, v_askip
            FROM approval_resolve_approver(p_user_id, v_match.approver_spec);

          IF NOT COALESCE(v_askip, FALSE) THEN
            v_ttl := COALESCE(
              (SELECT (value #>> '{}')::int FROM system_config WHERE key = 'approval.request_ttl_minutes'),
              2880
            );
            IF v_fire THEN
              RAISE EXCEPTION 'Policy now requires approval' USING ERRCODE='BZ003';
            END IF;
            IF p_context ? 'inline' AND NOT v_future THEN
              IF v_mailbox.litigation_hold THEN
                RAISE EXCEPTION 'Cannot retire a held inline stage' USING ERRCODE='BZ003';
              END IF;
              v_stage := public.mail_inline_stage(p_mailbox_id,p_user_id,v_unprocessed,false);
              p_source_message_id := (v_stage->>'id')::bigint;
              p_source_received_at := (v_stage->>'received_at')::timestamptz;
              v_evidence := v_evidence||jsonb_build_object('source_fingerprint',
                public.mail_source_fingerprint(p_mailbox_id,p_source_message_id,p_source_received_at));
            END IF;
            PERFORM approval_request_create(
              'mail.external_send',
              p_user_id,
              'Send to ' || v_ext_domain,
              -- Replay payload: every send() arg, verbatim, so the approve path can
              -- re-invoke send() byte-identically (keys = the parameter names).
              jsonb_build_object(
                'authority', v_identity, 'evidence', v_evidence,
                'p_user_id',         p_user_id,
                'p_mailbox_id',      p_mailbox_id,
                'p_raw_ref',         v_original_raw,
                'p_message_id',      p_message_id,
                'p_from_addr',       p_from_addr,
                'p_to_addrs',        v_unprocessed->'to_addrs',
                'p_cc_addrs',        v_unprocessed->'cc_addrs',
                'p_bcc_addrs',       v_unprocessed->'bcc_addrs',
                'p_subject',         p_subject,
                'p_in_reply_to',     p_in_reply_to,
                'p_references_hdr',  p_references_hdr,
                'p_body_text', CASE WHEN NOT p_is_encrypted THEN p_body_text END,
                'p_body_html', CASE WHEN NOT p_is_encrypted THEN p_body_html END,
                'p_size_bytes',      p_size_bytes,
                'p_has_attachments', p_has_attachments,
                'p_send_at',         p_send_at,
                'p_is_encrypted',    p_is_encrypted,
                'p_source_message_id',  p_source_message_id,
                'p_source_received_at', p_source_received_at,
                -- Private replay metadata, never a send() argument.
                'dlp_attachments', v_dlp_attachments,
                'reply_parent', NULL,
                -- Protocol wrappers set these transaction-local values before
                -- calling send(). They are replay context only; send() itself
                -- never publishes, and generic/system callers leave them NULL.
                'p_webhook_origin', NULLIF(current_setting('app.webhook_origin',true),''),
                'p_webhook_envelope_rcpts', CASE
                  WHEN NULLIF(current_setting('app.webhook_envelope_rcpts',true),'') IS NULL THEN NULL
                  ELSE current_setting('app.webhook_envelope_rcpts',true)::jsonb
                END
              ),
              v_match.winner_policy_id,
              v_akind,
              v_aref,
              v_ttl
            );
            RETURN NULL;
          END IF;
          -- v_askip=true (manager→skip fallback): fall through to a normal send.
        END IF;
      END IF;
    END;
  END IF;
  IF v_future THEN
    IF v_source.id IS NULL THEN
      RAISE EXCEPTION 'Scheduled source required' USING ERRCODE='BZ301';
    END IF;
    PERFORM public.message_schedule(p_mailbox_id,v_source.id,p_send_at,NULL,v_evidence);
    PERFORM public.notify_state_change(p_mailbox_id,NULL,v_source.id,'updated');
    RETURN v_source.id;
  END IF;

  UPDATE public.mailboxes SET sending_sent_today=CASE WHEN sending_quota_reset_at<current_date
    THEN 1 ELSE sending_sent_today+1 END,sending_quota_reset_at=current_date
  WHERE id=p_mailbox_id AND enabled AND sending_quota_day >
    CASE WHEN sending_quota_reset_at<current_date THEN 0 ELSE sending_sent_today END;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Daily sending quota reached' USING ERRCODE='BZ004';
  END IF;
  IF v_verdict->>'action'='notify_admin' THEN
    v_snapshot := v_snapshot||jsonb_build_object('spam_headers',
      COALESCE(v_snapshot->'spam_headers','{}')||jsonb_build_object('dlp_flag',true));
  END IF;
  IF v_fire AND NOT v_delegated THEN
    v_id := v_source.id;
    v_dest := p_mailbox_id;
    UPDATE public.messages SET submission_handed_off=true,is_draft=false,scheduled_at=NULL,
      to_addrs=p_to_addrs,cc_addrs=p_cc_addrs,bcc_addrs=p_bcc_addrs,
      body_text=v_snapshot->>'body_text',raw_ref=v_snapshot->>'raw_ref',
      spam_headers=CASE WHEN v_snapshot ? 'spam_headers' THEN
        COALESCE(spam_headers,'{}')||(v_snapshot->'spam_headers') ELSE spam_headers END
    WHERE mailbox_id=p_mailbox_id AND id=v_id AND received_at=p_source_received_at;
    IF NOT EXISTS (
      SELECT 1 FROM public.message_tags
      WHERE message_id=v_id AND received_at=p_source_received_at
        AND tag_id=public.get_tag_id('Sent',p_mailbox_id)
    ) THEN
      PERFORM public.tag_message(v_id,p_source_received_at,'Sent',p_mailbox_id,'schedule',true);
    END IF;
    IF current_setting('app.skip_retention',true) IS DISTINCT FROM 'true' THEN
      PERFORM public.tag_retention(v_id,p_source_received_at,p_mailbox_id);
    END IF;
    PERFORM public.notify_state_change(p_mailbox_id,public.get_tag_id('Sent',p_mailbox_id),v_id,'created');
  ELSE
    v_result := public.mail_sent_finalize(p_user_id,p_mailbox_id,v_snapshot,v_at);
    v_dest := (v_result->>'canonical_mailbox_id')::bigint;
    v_id := (v_result->>'canonical_message_id')::bigint;
  END IF;
  IF v_delegated THEN
    INSERT INTO public.mailbox_audit_log(mailbox_id,actor_user_id,action,message_id,details,occurred_at)
    VALUES(p_mailbox_id,p_user_id,'delegated_send',(v_result->>'shared_message_id')::bigint,v_result||jsonb_build_object(
      'grant_instance',v_identity->'grant_instance','mode',v_identity->>'mode',
      'wire_message_id',p_message_id,'thread_id',v_snapshot->>'thread_id'),v_at)
    RETURNING id,occurred_at INTO v_audit,v_audit_at;
    PERFORM public.mail_work_record_first_response(p_mailbox_id,p_user_id,v_snapshot->>'thread_id',
      (v_result->>'handoff_id')::uuid,v_audit,v_audit_at,v_dest,v_id,v_at);
  END IF;
  IF (v_verdict->>'violated')::boolean THEN
    INSERT INTO public.dlp_violations(policy_id,message_id,mailbox_id,violation_type,matched_text,action_taken)
    VALUES((v_verdict->>'policy_id')::bigint,
      CASE WHEN v_delegated THEN (v_result->>'shared_message_id')::bigint ELSE v_id END,p_mailbox_id,'content_match','outbound policy',v_verdict->>'action');
    IF v_verdict->>'action'='quarantine' THEN
      RAISE EXCEPTION 'Quarantine requires review' USING ERRCODE='BZ005';
    END IF;
  END IF;
  IF current_setting('app.skip_journaling',true) IS DISTINCT FROM 'true' THEN
    -- Transport forwards are queued separately from the normal delivery loop.
    PERFORM public.journal_if_policy_matches(p_message_id,v_identity->>'wire_from',r.addr,
      v_snapshot->>'raw_ref',v_mailbox.domain_id,'outbound')
    FROM (
      SELECT unnest(v_rcpts) AS addr
      UNION ALL
      SELECT jsonb_array_elements_text(v_snapshot->'forward')
    ) r;
  END IF;
  FOREACH v_rcpt IN ARRAY v_rcpts LOOP
    v_ordinal := v_ordinal+1;
    IF EXISTS(SELECT 1 FROM public.domains WHERE lower(name)=split_part(v_rcpt,'@',2) AND is_local) THEN
      PERFORM public.mail_deliver_attributed(NULL,NULL,v_snapshot->>'raw_ref',p_message_id,
        v_identity->>'wire_from',v_identity->>'wire_from_name',v_rcpt,p_to_addrs,p_cc_addrs,'[]',
        p_subject,p_in_reply_to,p_references_hdr,v_snapshot->>'body_text',p_body_html,
        p_size_bytes,p_has_attachments,v_at,'pass',NULL,NULL,0::real,NULL,NULL,NULL,false,NULL,
        false,0,NULL,NULL,NULL,NULL,NULL,p_is_encrypted,COALESCE(p_source_message_id,v_id),
        COALESCE(p_source_received_at,v_at),CASE WHEN p_source_message_id IS NULL THEN v_dest ELSE p_mailbox_id END,v_identity->>'sender_addr');
      PERFORM set_config('statement_timeout',COALESCE(NULLIF(v_prev_timeout,''),'0'),true);
    ELSE
      v_external := array_append(v_external,v_rcpt);
    END IF;
    IF v_origin IN ('jmap_submission','scheduled_send','approval_replay','smtp_submission') THEN
      IF v_delegated THEN
        PERFORM public.webhook_mail_committed_publish(p_mailbox_id,v_dest,v_id,v_at,
          (v_result->>'handoff_id')::uuid,'mail.sent',v_origin,v_identity->>'envelope_from',v_rcpt,v_ordinal);
      ELSE
        PERFORM public.webhook_mail_committed_publish(v_id,'mail.sent',v_origin,v_identity->>'envelope_from',v_rcpt,v_ordinal);
      END IF;
    END IF;
  END LOOP;
  IF cardinality(v_external)>0 THEN
    INSERT INTO public.outbound_queue_hot(message_id,from_addr,rcpt_addrs,raw_ref,status,next_attempt_at,
      mailbox_id,message_pk,dedup_key)
    VALUES(p_message_id,v_identity->>'envelope_from',v_external,v_snapshot->>'raw_ref',
      'pending',now(),v_dest,v_id,p_context->>'dedup_key');
  END IF;
  INSERT INTO public.outbound_queue(message_id,from_addr,rcpt_addrs,raw_ref,status,forward_unwrap_links)
    SELECT p_message_id,v_identity->>'envelope_from',ARRAY[value],v_snapshot->>'raw_ref','pending',true
      FROM jsonb_array_elements_text(v_snapshot->'forward');
  IF v_delegated AND (v_fire OR (v_approved AND p_context->>'submit_only'='true')) THEN
    IF v_mailbox.litigation_hold THEN
      -- The shared Sent copy is committed with this handoff. Soft-delete the
      -- source so recoverable_item_capture preserves it in Deletions.
      UPDATE public.messages SET is_deleted=true,deleted_at=v_at,scheduled_at=NULL
        WHERE mailbox_id=p_mailbox_id AND id=v_source.id AND received_at=v_source.received_at
          AND NOT held AND NOT is_deleted;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'Submission conflicts with hold' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
      END IF;
      DELETE FROM public.message_tags mt USING public.tags t
        WHERE mt.message_id=v_source.id AND mt.received_at=v_source.received_at
          AND mt.tag_id=t.id AND t.mailbox_id=p_mailbox_id;
      PERFORM public.notify_state_change(p_mailbox_id,NULL,v_source.id,'destroyed');
    ELSE
      PERFORM public.delete_draft_message(v_source.id,v_source.received_at,p_mailbox_id,true);
    END IF;
  ELSIF NOT v_delegated AND v_source.reply_parent_id IS NOT NULL AND NULLIF(v_source.in_reply_to,'') IS NOT NULL THEN
    PERFORM public.rule_rescue(p_mailbox_id,parent.id,parent.received_at,'reply',p_user_id)
      FROM public.verified_reply_parent(p_mailbox_id,v_source.reply_parent_id,
        v_source.reply_parent_received_at,v_source.in_reply_to) parent;
  END IF;
  IF v_policy IS DISTINCT FROM public.mail_policy_fingerprint(p_mailbox_id) THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  RETURN v_id;
END;
$$;

-- V017 execution boundary (also enforced after role provisioning).
REVOKE ALL ON FUNCTION public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz) TO setjoin_app, setjoin_worker;
ALTER FUNCTION public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz,text,jsonb) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz,text,jsonb) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz,text,jsonb) TO setjoin_worker;

-- V024: both send paths charge the same UTC quota day, including deferred dispatch.
ALTER FUNCTION public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz) SET timezone = 'UTC';
ALTER FUNCTION public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz,text,jsonb) SET timezone = 'UTC';

-- Source: sql/reducers/smtp_submission_send.sql
-- SMTP-submission transaction wrapper.  The nullable send() result is
-- load-bearing: NULL means accepted-and-held, so neither durable enrollment nor
-- the post-commit legacy compatibility path may emit mail.sent.
CREATE OR REPLACE FUNCTION smtp_submission_send(
  p_user_id bigint,
  p_mailbox_id bigint,
  p_raw_ref text,
  p_message_id text,
  p_from_addr text,
  p_to_addrs jsonb,
  p_cc_addrs jsonb,
  p_bcc_addrs jsonb,
  p_subject text,
  p_in_reply_to text,
  p_references_hdr text,
  p_body_text text,
  p_body_html text,
  p_size_bytes bigint,
  p_has_attachments boolean,
  p_send_at timestamptz,
  p_envelope_rcpts jsonb
) RETURNS TABLE(
  message_id bigint,
  subject_user_id bigint,
  subject_mailbox_id bigint,
  publication_enrolled boolean
) LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_message_id bigint;
  v_to jsonb;
  v_cc jsonb;
  v_bcc jsonb;
  v_recipient text;
  v_ordinal bigint;
  v_publication record;
  v_subject_user_id bigint;
  v_subject_mailbox_id bigint;
  v_enrolled boolean := false;
BEGIN
  IF jsonb_typeof(p_envelope_rcpts) IS DISTINCT FROM 'array' OR p_envelope_rcpts='[]'::jsonb THEN
    RAISE EXCEPTION 'SMTP submission requires envelope recipients'
      USING ERRCODE='BZ301', HINT='{"type":"invalidArguments"}';
  END IF;
  IF EXISTS (
    SELECT 1 FROM jsonb_array_elements(p_envelope_rcpts) AS r(addr)
    WHERE jsonb_typeof(addr)<>'string' OR btrim(addr #>> '{}') !~ '^[^@[:space:]]+@[^@[:space:]]+$'
  ) THEN
    RAISE EXCEPTION 'Invalid recipients'
      USING ERRCODE='BZ301', HINT='{"type":"invalidArguments"}';
  END IF;

  -- Only RCPT TO authorizes delivery. Keep the first envelope spelling and
  -- use headers for display names and visibility, preferring To over Cc.
  WITH recipients AS (
    SELECT DISTINCT ON (lower(btrim(addr))) btrim(addr) AS email, n AS ord
    FROM jsonb_array_elements_text(p_envelope_rcpts) WITH ORDINALITY AS r(addr,n)
    ORDER BY lower(btrim(addr)), n
  ), headers AS (
    SELECT DISTINCT ON (lower(btrim(item->>'email')))
      lower(btrim(item->>'email')) AS email, priority, item
    FROM (VALUES (1,p_to_addrs),(2,p_cc_addrs),(3,p_bcc_addrs)) AS h(priority,addrs)
    CROSS JOIN LATERAL jsonb_array_elements(
      CASE WHEN jsonb_typeof(addrs) = 'array' THEN addrs ELSE '[]'::jsonb END
    ) WITH ORDINALITY AS a(item,n)
    ORDER BY lower(btrim(item->>'email')), priority, n
  ), resolved AS (
    SELECT r.ord, COALESCE(h.priority,3) AS priority,
           COALESCE(h.item,'{}'::jsonb) || jsonb_build_object('email',r.email) AS recipient
    FROM recipients r LEFT JOIN headers h ON h.email=lower(r.email)
  )
  SELECT COALESCE(jsonb_agg(recipient ORDER BY ord) FILTER (WHERE priority=1),'[]'),
         COALESCE(jsonb_agg(recipient ORDER BY ord) FILTER (WHERE priority=2),'[]'),
         COALESCE(jsonb_agg(recipient ORDER BY ord) FILTER (WHERE priority=3),'[]')
    INTO v_to,v_cc,v_bcc FROM resolved;

  PERFORM set_config('app.webhook_origin','smtp_submission',true);
  PERFORM set_config('app.webhook_envelope_rcpts',p_envelope_rcpts::text,true);
  v_message_id := public.send(
    p_user_id,p_mailbox_id,p_raw_ref,p_message_id,p_from_addr,
    v_to,v_cc,v_bcc,p_subject,p_in_reply_to,p_references_hdr,
    p_body_text,p_body_html,p_size_bytes,p_has_attachments,p_send_at);

  IF v_message_id IS NULL THEN
    RETURN QUERY SELECT NULL::bigint,NULL::bigint,NULL::bigint,false;
    RETURN;
  END IF;

  SELECT s.user_id INTO STRICT v_subject_user_id
    FROM public.account_scope(p_mailbox_id) s;
  IF v_subject_user_id IS DISTINCT FROM p_user_id THEN
    -- The extended dispatch has already published against the submitting mailbox.
    RETURN QUERY SELECT v_message_id,v_subject_user_id,p_mailbox_id,v_subject_user_id IS NOT NULL;
    RETURN;
  END IF;

  FOR v_recipient,v_ordinal IN
    SELECT value,ordinality
      FROM jsonb_array_elements_text(p_envelope_rcpts) WITH ORDINALITY
  LOOP
    SELECT * INTO v_publication
      FROM webhook_mail_committed_publish(
        v_message_id,'mail.sent','smtp_submission',p_from_addr,v_recipient,v_ordinal::integer);
    v_subject_user_id := v_publication.subject_user_id;
    v_subject_mailbox_id := v_publication.subject_mailbox_id;
    v_enrolled := v_enrolled OR v_publication.publication_enrolled;
  END LOOP;

  RETURN QUERY SELECT v_message_id,v_subject_user_id,v_subject_mailbox_id,v_enrolled;
END $$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.smtp_submission_send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,jsonb) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.smtp_submission_send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,jsonb) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.smtp_submission_send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,jsonb) TO setjoin_worker;

-- Source: sql/reducers/smtp_inbound_deliver.sql
-- Structured companions to the installed scalar helpers. Keep SMTP's input
-- allowlist aligned with deliver_json_internal. No request field can supply
-- held-release authority, recursion depth, source credentials or evidence.
CREATE OR REPLACE FUNCTION public.deliver_internal_v2(p_params jsonb, p_rcpt_addr text)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
BEGIN
  RETURN public.mail_deliver_attributed_v2(NULL, NULL,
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
    FALSE, NULL, NULL, NULL, NULL);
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
  delivery_evidence := public.deliver_json_internal_v2(p_params,p_envelope_to);
  outcome := delivery_evidence->>'outcome';
  publication_enrolled := false;
  IF outcome = 'expanded' THEN
    RETURN NEXT;
    RETURN;
  END IF;

  v_leaf := delivery_evidence#>'{leaves,0}';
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

-- Source: sql/reducers/rust_smtp_inbound_security.sql
-- SMTP DATA: moderation + delivery + condemnation in one call.
-- Worker-only, cross-tenant transport: recipient and each copy's mailbox are
-- resolved by reducers, never supplied as a client-owned identity.
CREATE OR REPLACE FUNCTION public.rust_smtp_inbound_security_v2(
  p_params jsonb,
  p_envelope_from text,
  p_envelope_to text,
  p_moderation boolean,
  p_condemned text
) RETURNS TABLE(
  message_id bigint,
  subject_user_id bigint,
  subject_mailbox_id bigint,
  publication_enrolled boolean,
  outcome text,
  received_at timestamptz,
  delivery_evidence jsonb
) LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_group_id bigint;
  v_sender_domain text;
  v_external boolean := true;
  v_verdict text;
  v_result record;
  v_copy record;
  v_received_at timestamptz;
  v_reason text;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    RAISE insufficient_privilege USING MESSAGE='SMTP worker required';
  END IF;
  IF nullif(p_envelope_to,'') IS NULL OR p_params->>'p_rcpt_addr' IS DISTINCT FROM p_envelope_to THEN
    RAISE EXCEPTION 'SMTP recipient mismatch' USING ERRCODE='BZ301';
  END IF;
  IF p_moderation THEN
    SELECT dg.id INTO v_group_id
      FROM distribution_groups dg
      JOIN mailboxes mb ON mb.id=dg.mailbox_id
      LEFT JOIN aliases a ON a.mailbox_id=mb.id
     WHERE mailbox_lifecycle_delivery_mode(mb.id)<>'rejecting'
       AND (lower(mb.email)=lower(p_envelope_to) OR lower(a.email)=lower(p_envelope_to))
     LIMIT 1;
    IF v_group_id IS NOT NULL THEN
      IF position('@' IN p_envelope_from)>0 THEN
        v_sender_domain := reverse(split_part(reverse(p_envelope_from),'@',1));
        IF v_sender_domain<>'' THEN
          SELECT NOT EXISTS(SELECT 1 FROM domains d WHERE d.is_local=TRUE AND lower(d.name)=lower(v_sender_domain)) INTO v_external;
        END IF;
      END IF;
      SELECT group_moderation_check(v_group_id,v_external) INTO v_verdict;
      IF v_verdict='reject' THEN
        RETURN QUERY SELECT NULL::bigint,NULL::bigint,NULL::bigint,false,'rejected'::text,
          NULL::timestamptz,jsonb_build_object('group_id',v_group_id,'envelope_to',p_envelope_to,'leaves','[]'::jsonb);
        RETURN;
      ELSIF v_verdict='hold' THEN
        IF coalesce(p_condemned,'')<>'' THEN
          RETURN QUERY SELECT NULL::bigint,NULL::bigint,NULL::bigint,false,'deferred'::text,
            NULL::timestamptz,jsonb_build_object('group_id',v_group_id,'envelope_to',p_envelope_to,'leaves','[]'::jsonb);
          RETURN;
        END IF;
        PERFORM group_moderation_hold(v_group_id,p_envelope_from,p_params->>'p_raw_ref',
          jsonb_build_object('mail_from',p_envelope_from,'rcpt_to',p_envelope_to),p_params);
        RETURN QUERY SELECT NULL::bigint,NULL::bigint,NULL::bigint,false,'held'::text,
          NULL::timestamptz,jsonb_build_object('group_id',v_group_id,'envelope_to',p_envelope_to,'leaves','[]'::jsonb);
        RETURN;
      END IF;
    END IF;
  END IF;

  SELECT * INTO STRICT v_result FROM public.smtp_inbound_deliver_v2(p_params,p_envelope_from,p_envelope_to);
  IF p_moderation AND (v_result.delivery_evidence->>'group_id')::bigint IS DISTINCT FROM v_group_id THEN
    RAISE serialization_failure USING MESSAGE='Moderated delivery target changed';
  END IF;
  IF coalesce(p_condemned,'')<>'' AND v_result.outcome IN ('delivered','expanded') THEN
    v_reason := CASE p_condemned
      WHEN 'ClamAV:unavailable' THEN 'Malware scan unavailable — quarantined fail-closed (message never verified clean)'
      WHEN 'MIME:unparseable' THEN 'MIME structure failed safe parsing — quarantined fail-closed (body never link-protect rewritten)'
      ELSE 'Virus detected: '||p_condemned END;
    -- A discarded direct copy never enters this loop. A discarded member
    -- cannot accidentally quarantine a sibling with the same MIME identity.
    FOR v_copy IN
      SELECT l.* FROM jsonb_to_recordset(v_result.delivery_evidence->'leaves')
        AS l(outcome text, subject_mailbox_id bigint, message_id bigint, received_at timestamptz)
       ORDER BY l.subject_mailbox_id,l.message_id,l.received_at
    LOOP
      CONTINUE WHEN v_copy.outcome='discarded';
      -- quarantine_message resolves by mailbox and ID. Fail on ambiguity
      -- across partitions or if the resolved locator differs from our insert.
      SELECT m.received_at INTO STRICT v_received_at FROM public.messages m
       WHERE m.mailbox_id=v_copy.subject_mailbox_id AND m.id=v_copy.message_id;
      IF v_copy.outcome IS DISTINCT FROM 'delivered' OR v_received_at IS DISTINCT FROM v_copy.received_at THEN
        RAISE EXCEPTION 'Invalid SMTP quarantine locator' USING ERRCODE='BZ074';
      END IF;
      PERFORM public.quarantine_message(v_copy.message_id,v_copy.subject_mailbox_id,v_reason,'virus',p_condemned);
    END LOOP;
  END IF;
  RETURN QUERY SELECT v_result.message_id,v_result.subject_user_id,
    v_result.subject_mailbox_id,v_result.publication_enrolled,v_result.outcome,
    v_result.received_at,v_result.delivery_evidence;
END $$;
ALTER FUNCTION public.rust_smtp_inbound_security_v2(jsonb,text,text,boolean,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.rust_smtp_inbound_security_v2(jsonb,text,text,boolean,text) FROM PUBLIC, setjoin_app, setjoin_owner;
GRANT EXECUTE ON FUNCTION public.rust_smtp_inbound_security_v2(jsonb,text,text,boolean,text) TO setjoin_worker;

-- Preserve the installed five-column ABI. Legacy callers treat successful
-- group expansion as delivered. Discard always has its own terminal outcome.
CREATE OR REPLACE FUNCTION public.rust_smtp_inbound_security(
  p_params jsonb, p_envelope_from text, p_envelope_to text, p_moderation boolean, p_condemned text
) RETURNS TABLE(
  message_id bigint, subject_user_id bigint, subject_mailbox_id bigint,
  publication_enrolled boolean, outcome text
) LANGUAGE sql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
  SELECT d.message_id,d.subject_user_id,d.subject_mailbox_id,d.publication_enrolled,
         CASE WHEN d.outcome='expanded' THEN 'delivered' ELSE d.outcome END
    FROM public.rust_smtp_inbound_security_v2(
      p_params,p_envelope_from,p_envelope_to,p_moderation,p_condemned) d;
$$;
ALTER FUNCTION rust_smtp_inbound_security(jsonb,text,text,boolean,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION rust_smtp_inbound_security(jsonb,text,text,boolean,text) FROM PUBLIC,setjoin_app;
GRANT EXECUTE ON FUNCTION rust_smtp_inbound_security(jsonb,text,text,boolean,text) TO setjoin_worker;

-- Source: sql/reducers/migration_orchestrate.sql
-- migration_orchestrate.sql: A — atomic migration phase state machine.
-- Replaces ~35 scattered pool.Exec calls in internal/migration/orchestrator.go.
-- Every mutation of a migration_jobs row happens here, in ONE transaction, so a
-- crash can never strand status against cursor/progress/error-log. resume_cursor
-- (a TEXT column holding {"uids":{...},"delta":{...}}) is merged with jsonb
-- operators in SQL — no Go read-modify-write race (pause + delta-save could
-- previously lose a cursor). Go keeps connector/MinIO I/O and webhook dispatch.
--
-- Ownership (R1/R3): the job id IS the ownership key (the gateway resolves the
-- caller's job before invoking the orchestrator); every statement keys on
-- p_job_id and the row is SELECT ... FOR UPDATE first to serialize concurrent
-- pause/progress and lock the transition.
CREATE OR REPLACE FUNCTION migration_orchestrate(
    p_job_id BIGINT,
    p_phase  TEXT,
    p_patch  JSONB
) RETURNS JSONB AS $$
DECLARE
    v_status   TEXT;
    v_cursor   JSONB;
    v_progress JSONB;
    v_errors   JSONB;
    v_new      TEXT;
    v_user_id  BIGINT;
    v_mailbox_id BIGINT;
    v_event_type TEXT;
    v_publication_enrolled BOOLEAN := FALSE;
    v_domain_id BIGINT;
    v_active_domain INTEGER;
BEGIN
    IF p_patch IS NULL THEN p_patch := '{}'::jsonb; END IF;

    -- R1/R3: load + lock the job; ownership is the job id itself (gateway-scoped).
    SELECT status,
           COALESCE(resume_cursor::jsonb, '{}'::jsonb),
           COALESCE(progress, '{}'::jsonb),
           COALESCE(error_log, '[]'::jsonb),
           user_id,target_mailbox_id
      INTO v_status, v_cursor, v_progress, v_errors, v_user_id, v_mailbox_id
      FROM migration_jobs
     WHERE id = p_job_id
       FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Migration job not found'
            USING ERRCODE='BZ049',
                  HINT = jsonb_build_object('type','job_not_found','job_id',p_job_id)::text;
    END IF;

    -- Merge cursor (uids + delta) — deep, additive (no lost-update).
    IF p_patch ? 'cursor_uids' THEN
        v_cursor := jsonb_set(v_cursor, '{uids}',
            COALESCE(v_cursor->'uids','{}'::jsonb) || (p_patch->'cursor_uids'), TRUE);
    END IF;
    IF p_patch ? 'delta' THEN
        v_cursor := jsonb_set(v_cursor, '{delta}',
            COALESCE(v_cursor->'delta','{}'::jsonb) || (p_patch->'delta'), TRUE);
    END IF;
    IF p_patch ? 'progress' THEN
        v_progress := v_progress || (p_patch->'progress');
    END IF;
    IF p_patch ? 'errors' THEN
        -- cap at 1000 entries (mirrors the old appendError sentinel behaviour).
        IF jsonb_array_length(v_errors) < 1000 THEN
            v_errors := v_errors || (p_patch->'errors');
        END IF;
    END IF;

    -- Resolve target status from (current, phase). Terminal = completed/cancelled/failed.
    v_new := v_status;
    CASE p_phase
        WHEN 'start' THEN
            IF v_status IN ('completed','cancelled','failed') THEN
                RAISE EXCEPTION 'Cannot start a terminal job'
                    USING ERRCODE='BZ048',
                          HINT=jsonb_build_object('from',v_status,'phase',p_phase)::text;
            END IF;
            SELECT COALESCE(m.domain_id, u.domain_id)
              INTO v_domain_id
              FROM migration_jobs j
              JOIN users u ON u.id = j.user_id
              LEFT JOIN mailboxes m ON m.id = j.target_mailbox_id
             WHERE j.id = p_job_id;
            PERFORM pg_advisory_xact_lock(hashtextextended('migration-domain:' || v_domain_id::TEXT, 0));
            SELECT count(*) INTO v_active_domain
              FROM migration_jobs j
              JOIN users u ON u.id = j.user_id
              LEFT JOIN mailboxes m ON m.id = j.target_mailbox_id
             WHERE j.id <> p_job_id
               AND COALESCE(m.domain_id, u.domain_id) = v_domain_id
               AND j.status IN ('fetching','importing');
            IF v_active_domain >= 8 THEN
                RAISE EXCEPTION 'Migration concurrency limit reached'
                    USING ERRCODE='BZ048',
                          HINT=jsonb_build_object('scope','domain','limit',8)::text;
            END IF;
            v_new := 'fetching';
        WHEN 'resume' THEN
            IF v_status <> 'paused' THEN
                RAISE EXCEPTION 'Resume requires paused'
                    USING ERRCODE='BZ048', HINT=jsonb_build_object('from',v_status,'phase',p_phase)::text;
            END IF;
            v_new := 'fetching';
        WHEN 'progress' THEN
            v_new := v_status;       -- no status change
        WHEN 'pause' THEN
            IF v_status NOT IN ('fetching','importing') THEN
                RAISE EXCEPTION 'Pause requires an active phase'
                    USING ERRCODE='BZ048', HINT=jsonb_build_object('from',v_status,'phase',p_phase)::text;
            END IF;
            v_new := 'paused';
        WHEN 'cancel' THEN
            IF v_status IN ('completed','cancelled','failed') THEN
                RAISE EXCEPTION 'Cannot cancel a terminal job'
                    USING ERRCODE='BZ048', HINT=jsonb_build_object('from',v_status,'phase',p_phase)::text;
            END IF;
            v_new := 'cancelled';
        WHEN 'complete' THEN
            IF v_status IN ('completed','cancelled','failed') THEN
                RAISE EXCEPTION 'Cannot complete a terminal job'
                    USING ERRCODE='BZ048', HINT=jsonb_build_object('from',v_status,'phase',p_phase)::text;
            END IF;
            v_new := 'completed';
        WHEN 'fail' THEN
            v_new := 'failed';
        ELSE
            RAISE EXCEPTION 'Unknown phase'
                USING ERRCODE='BZ050', HINT=jsonb_build_object('phase',p_phase)::text;
    END CASE;

    UPDATE migration_jobs SET
        status            = v_new,
        progress          = v_progress,
        error_log         = v_errors,
        resume_cursor     = CASE WHEN v_new='completed' THEN NULL ELSE v_cursor::text END,
        started_at        = CASE WHEN p_phase='start' THEN COALESCE(started_at, now()) ELSE started_at END,
        completed_at      = CASE WHEN v_new='completed' THEN now() ELSE completed_at END,
        source_config_enc = CASE WHEN v_new IN ('completed','cancelled') THEN NULL ELSE source_config_enc END
    WHERE id = p_job_id;

    IF v_new='completed' THEN
        v_event_type := 'migration.completed';
    ELSIF v_new='failed' THEN
        v_event_type := 'migration.failed';
    END IF;
    IF v_event_type IS NOT NULL THEN
        v_publication_enrolled := webhook_migration_terminal_publish(p_job_id,v_event_type);
    END IF;

    RETURN jsonb_build_object('status', v_new, 'resume_cursor',
        CASE WHEN v_new='completed' THEN NULL ELSE v_cursor END,
        'event_type',v_event_type,
        'subject_user_id',v_user_id,
        'subject_mailbox_id',v_mailbox_id,
        'publication_enrolled',v_publication_enrolled);
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

-- Bulk recovery: mark orphaned active jobs failed on gateway restart; return
-- their ids so the runtime can dispatch migration.failed webhooks AFTER commit.
-- Paused jobs release their lease by design and must retain their checkpoints for resume.
-- Fenced (#317 item 8): skips any job whose per-job session advisory lock
-- ('migration-job:<id>') is currently held by a live worker process, so starting
-- a peer process never fails another live process's active migration jobs.
CREATE OR REPLACE FUNCTION migration_recover_stuck() RETURNS JSONB AS $$
DECLARE
    v_ids BIGINT[] := '{}'::bigint[];
    v_events JSONB := '[]'::jsonb;
    v_row RECORD;
    v_enrolled BOOLEAN;
BEGIN
    FOR v_row IN
        SELECT id, user_id, target_mailbox_id
          FROM migration_jobs
         WHERE status IN ('fetching','importing')
         ORDER BY id
         FOR UPDATE SKIP LOCKED
    LOOP
        IF NOT pg_try_advisory_xact_lock(hashtextextended('migration-job:' || v_row.id::TEXT, 0)) THEN
            CONTINUE;
        END IF;
        UPDATE migration_jobs
           SET status='failed',
               error_log = COALESCE(error_log,'[]'::jsonb)
                           || '["startup_recovery: gateway restart during migration"]'::jsonb
         WHERE id = v_row.id
           AND user_id = v_row.user_id
           AND status IN ('fetching','importing');
        IF NOT FOUND THEN
            CONTINUE;
        END IF;
        v_enrolled := webhook_migration_terminal_publish(v_row.id,'migration.failed');
        v_ids := array_append(v_ids,v_row.id);
        v_events := v_events || jsonb_build_array(jsonb_build_object(
            'job_id',v_row.id,
            'event_type','migration.failed',
            'subject_user_id',v_row.user_id,
            'subject_mailbox_id',v_row.target_mailbox_id,
            'publication_enrolled',v_enrolled
        ));
    END LOOP;
    RETURN jsonb_build_object('ids', to_jsonb(v_ids), 'terminal_events',v_events);
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

-- Source: sql/reducers/migration_aux_object_begin.sql
-- Lock and classify one calendar/contact source object before projection.
CREATE OR REPLACE FUNCTION public.migration_aux_object_begin(
  p_job_id bigint,p_operation_id uuid,p_object_type text,
  p_source_object_id text,p_source_version text,p_source_folder_id text,
  p_source_change text,p_content_hash text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_instance_id uuid;
  v_mailbox_id bigint;
  v_user_id bigint;
  v_existing public.migration_source_objects%ROWTYPE;
  v_operation public.migration_object_operations%ROWTYPE;
  v_same_version boolean;
  v_contact_folder_changed boolean;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    RAISE insufficient_privilege USING MESSAGE='Migration worker required';
  END IF;
  IF p_object_type NOT IN ('calendar','contact') OR p_source_object_id IS NULL
     OR p_source_object_id='' OR p_source_change NOT IN ('upsert','move','delete') THEN
    RAISE EXCEPTION 'Invalid auxiliary source object envelope' USING ERRCODE='BZ265';
  END IF;
  -- Lock only the mailbox during discovery. Recheck the binding under the
  -- job lock before locking the instance, matching migration_source_bind.
  -- The legacy auxiliary caller already holds KEY SHARE. Never wait on a
  -- competing upgrade here. Propagate 55P03 to the transaction owner.
  SELECT m.id, m.user_id INTO v_mailbox_id, v_user_id
    FROM public.mailboxes m
    JOIN public.migration_jobs j ON j.target_mailbox_id=m.id AND j.user_id=m.user_id
   WHERE j.id=p_job_id FOR UPDATE OF m NOWAIT;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Migration target mailbox is missing'
      USING ERRCODE='BZ270', HINT=jsonb_build_object('type','notFound','job_id',p_job_id)::text;
  END IF;
  PERFORM 1 FROM public.migration_jobs j
   WHERE j.id=p_job_id AND j.target_mailbox_id=v_mailbox_id AND j.user_id=v_user_id
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE serialization_failure USING MESSAGE='Migration target binding changed';
  END IF;
  SELECT i.id INTO v_instance_id FROM public.migration_source_instances i
   WHERE i.job_id=p_job_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Migration source instance is not bound' USING ERRCODE='BZ265';
  END IF;

  INSERT INTO public.migration_object_operations(
    operation_id,job_id,source_instance_id,object_type,source_object_id,
    source_version,source_folder_id,source_change,content_hash,state)
  VALUES(p_operation_id,p_job_id,v_instance_id,p_object_type,p_source_object_id,
    COALESCE(p_source_version,''),COALESCE(p_source_folder_id,''),p_source_change,
    p_content_hash,'accepted')
  ON CONFLICT(operation_id) DO NOTHING;
  SELECT * INTO v_operation FROM public.migration_object_operations
   WHERE operation_id=p_operation_id AND job_id=p_job_id AND source_instance_id=v_instance_id
   FOR UPDATE;
  IF NOT FOUND OR v_operation.object_type<>p_object_type
     OR v_operation.source_object_id<>p_source_object_id
     OR v_operation.source_version<>COALESCE(p_source_version,'')
     OR (p_object_type='contact' AND v_operation.source_folder_id<>COALESCE(p_source_folder_id,''))
     OR v_operation.source_change<>p_source_change
     OR v_operation.content_hash IS DISTINCT FROM p_content_hash THEN
    RAISE EXCEPTION 'Migration operation replay conflict' USING ERRCODE='BZ266';
  END IF;
  IF v_operation.state='completed' THEN
    RETURN jsonb_build_object('action','replay','targetKind',v_operation.target_kind,
      'targetId',v_operation.target_id);
  END IF;

  SELECT * INTO v_existing FROM public.migration_source_objects
   WHERE source_instance_id=v_instance_id AND object_type=p_object_type
     AND source_object_id=p_source_object_id FOR UPDATE;

  -- Graph contact deltas are per folder. A destination upsert must record
  -- the new folder even at the same version. A later removal from the old
  -- folder only completes its receipt, regardless of the removal version.
  v_same_version := v_existing.source_version=v_operation.source_version;
  v_contact_folder_changed := p_object_type='contact'
    AND v_existing.source_folder_id<>v_operation.source_folder_id;
  IF FOUND AND (
       (p_source_change='delete' AND v_existing.projection_state='applied'
        AND v_contact_folder_changed
        AND v_existing.source_folder_id<>'' AND v_operation.source_folder_id<>'')
    OR (v_same_version AND p_source_change='delete' AND v_existing.projection_state='tombstoned')
    OR (v_same_version AND p_source_change<>'delete' AND v_existing.projection_state='applied'
        AND NOT v_contact_folder_changed)
  ) THEN
    UPDATE public.migration_object_operations SET state='completed',
      target_kind=v_existing.target_kind,target_id=v_existing.target_id,completed_at=now()
     WHERE operation_id=p_operation_id AND job_id=p_job_id AND source_instance_id=v_instance_id;
    RETURN jsonb_build_object('action','unchanged','targetKind',v_existing.target_kind,
      'targetId',v_existing.target_id);
  END IF;
  RETURN jsonb_build_object('action',CASE WHEN p_source_change='delete' THEN 'delete' ELSE 'apply' END,
    'targetKind',v_existing.target_kind,'targetId',v_existing.target_id);
END;
$$;

-- Worker-only function ACLs (security_event_enqueue.sql:72-78 form, #536). NOT
-- apply_worker_ownership(): that applicator grants setjoin_app EXECUTE, and these definer
-- functions take a caller-chosen job id that alone selects the target mailbox, so only the
-- migration worker credential may run them.
ALTER FUNCTION public.migration_aux_object_begin(bigint,uuid,text,text,text,text,text,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.migration_aux_object_begin(bigint,uuid,text,text,text,text,text,text) FROM PUBLIC, setjoin_app, setjoin_owner;
GRANT EXECUTE ON FUNCTION public.migration_aux_object_begin(bigint,uuid,text,text,text,text,text,text) TO setjoin_worker;

-- Source: sql/reducers/migration_apply_mail_object.sql
-- migration_apply_mail_object.sql: exactly-once mail projection for one source object.
CREATE OR REPLACE FUNCTION public.migration_apply_mail_object(
  p_job_id bigint,
  p_operation_id uuid,
  p_source_object_id text,
  p_source_version text,
  p_source_folder_id text,
  p_source_change text,
  p_content_hash text,
  p_tag_id bigint,
  p_message_id text,
  p_subject text,
  p_from_addr text,
  p_from_name text,
  p_to_addrs jsonb,
  p_cc_addrs jsonb,
  p_bcc_addrs jsonb,
  p_in_reply_to text,
  p_references_hdr text,
  p_body_text text,
  p_body_html text,
  p_size_bytes bigint,
  p_is_read boolean,
  p_is_flagged boolean,
  p_raw_ref text,
  p_date timestamptz
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_instance_id uuid;
  v_mailbox_id bigint;
  v_user_id bigint;
  v_existing public.migration_source_objects%ROWTYPE;
  v_operation public.migration_object_operations%ROWTYPE;
  v_target_id bigint;
  v_target_received_at timestamptz;
  v_removed_bytes bigint;
  v_had_existing boolean := false;
  v_outcome text;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    RAISE insufficient_privilege USING MESSAGE='Migration worker required';
  END IF;
  -- Lock only the mailbox during discovery. Recheck the binding under the
  -- job lock before locking the instance, matching migration_source_bind.
  SELECT m.id, m.user_id INTO v_mailbox_id, v_user_id
    FROM public.mailboxes m
    JOIN public.migration_jobs j ON j.target_mailbox_id=m.id AND j.user_id=m.user_id
   WHERE j.id=p_job_id FOR UPDATE OF m;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Migration target mailbox is missing'
      USING ERRCODE='BZ270', HINT=jsonb_build_object('type','notFound','job_id',p_job_id)::text;
  END IF;
  PERFORM 1 FROM public.migration_jobs j
   WHERE j.id=p_job_id AND j.target_mailbox_id=v_mailbox_id AND j.user_id=v_user_id
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE serialization_failure USING MESSAGE='Migration target binding changed';
  END IF;
  SELECT i.id INTO v_instance_id FROM public.migration_source_instances i
   WHERE i.job_id=p_job_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Migration source instance is not bound'
      USING ERRCODE='BZ265', HINT='Call migration_source_bind first';
  END IF;
  IF p_source_object_id IS NULL OR p_source_object_id = ''
     OR p_source_change NOT IN ('upsert','move','delete') THEN
    RAISE EXCEPTION 'Invalid source object envelope' USING ERRCODE='BZ265';
  END IF;

  INSERT INTO public.migration_object_operations (
    operation_id, job_id, source_instance_id, object_type, source_object_id,
    source_version, source_folder_id, source_change, content_hash, state)
  VALUES (p_operation_id, p_job_id, v_instance_id, 'mail', p_source_object_id,
    COALESCE(p_source_version,''), COALESCE(p_source_folder_id,''), p_source_change,
    p_content_hash, 'accepted')
  ON CONFLICT (operation_id) DO NOTHING;

  SELECT * INTO v_operation FROM public.migration_object_operations
   WHERE operation_id=p_operation_id AND job_id=p_job_id AND source_instance_id=v_instance_id
   FOR UPDATE;
  IF NOT FOUND OR v_operation.object_type <> 'mail'
     OR v_operation.source_object_id <> p_source_object_id
     OR v_operation.source_version <> COALESCE(p_source_version,'')
     OR v_operation.source_change <> p_source_change
     OR v_operation.content_hash IS DISTINCT FROM p_content_hash THEN
    RAISE EXCEPTION 'Migration operation replay conflict' USING ERRCODE='BZ266';
  END IF;
  IF v_operation.state = 'completed' THEN
    RETURN jsonb_build_object('replayed',true,'outcome','replayed','targetKind',v_operation.target_kind,
      'targetId',v_operation.target_id);
  END IF;

  SELECT * INTO v_existing FROM public.migration_source_objects
   WHERE source_instance_id = v_instance_id AND object_type='mail'
     AND source_object_id = p_source_object_id FOR UPDATE;
  v_had_existing := FOUND;

  IF FOUND AND v_existing.source_version = COALESCE(p_source_version,'')
     AND ((p_source_change = 'delete' AND v_existing.projection_state='tombstoned')
       OR (p_source_change <> 'delete' AND v_existing.projection_state='applied'
           AND v_existing.source_folder_id=COALESCE(p_source_folder_id,''))) THEN
    UPDATE public.migration_object_operations SET state='completed',
      target_kind=v_existing.target_kind, target_id=v_existing.target_id,
      completed_at=now() WHERE operation_id=p_operation_id AND job_id=p_job_id AND source_instance_id=v_instance_id;
    RETURN jsonb_build_object('replayed',true,'outcome','unchanged','targetKind',v_existing.target_kind,
      'targetId',v_existing.target_id);
  END IF;

  -- Graph message delta is folder-scoped. During a move, the destination
  -- upsert and old-folder removal can arrive in either order. Once an applied
  -- object names a different current folder, the old-folder removal is stale
  -- evidence and must not tombstone the destination projection.
  IF v_had_existing AND p_source_change='delete'
     AND v_existing.projection_state='applied'
     AND v_existing.source_folder_id<>'' AND COALESCE(p_source_folder_id,'')<>''
     AND v_existing.source_folder_id<>p_source_folder_id THEN
    UPDATE public.migration_object_operations SET state='completed',
      target_kind=v_existing.target_kind,target_id=v_existing.target_id,completed_at=now()
     WHERE operation_id=p_operation_id AND job_id=p_job_id AND source_instance_id=v_instance_id;
    RETURN jsonb_build_object('replayed',false,'outcome','unchanged',
      'targetKind',v_existing.target_kind,'targetId',v_existing.target_id);
  END IF;

  IF p_source_change <> 'delete' AND (p_size_bytes IS NULL OR p_size_bytes < 0) THEN
    RAISE EXCEPTION 'Invalid migration message size'
      USING ERRCODE='BZ265', HINT=jsonb_build_object('type','invalidArguments','job_id',p_job_id)::text;
  END IF;

  IF v_had_existing AND v_existing.projection_state='applied' THEN
    SELECT received_at INTO v_target_received_at FROM public.messages
     WHERE id=v_existing.target_id AND mailbox_id=v_mailbox_id FOR UPDATE;
    IF FOUND THEN
      -- Release live bytes before import_message checks the replacement.
      -- A local soft delete already released its bytes.
      DELETE FROM public.messages
       WHERE id=v_existing.target_id AND received_at=v_target_received_at
         AND mailbox_id=v_mailbox_id
       RETURNING CASE WHEN is_deleted THEN 0 ELSE size_bytes END INTO v_removed_bytes;
      IF v_removed_bytes > 0 THEN
        UPDATE public.mailboxes SET used_bytes=GREATEST(0,used_bytes-v_removed_bytes)
         WHERE id=v_mailbox_id;
      END IF;
    END IF;
  END IF;

  IF p_source_change = 'delete' THEN
    INSERT INTO public.migration_source_objects (
      source_instance_id,object_type,source_object_id,source_version,
      source_folder_id,projection_state,target_kind,target_id,content_hash,
      applied_operation_id,applied_at)
    VALUES (v_instance_id,'mail',p_source_object_id,COALESCE(p_source_version,''),
      COALESCE(p_source_folder_id,''),'tombstoned',NULL,NULL,p_content_hash,
      p_operation_id,now())
    ON CONFLICT (source_instance_id,object_type,source_object_id) DO UPDATE SET
      source_version=EXCLUDED.source_version, source_folder_id=EXCLUDED.source_folder_id,
      projection_state='tombstoned', target_kind=NULL, target_id=NULL,
      content_hash=EXCLUDED.content_hash, applied_operation_id=EXCLUDED.applied_operation_id,
      applied_at=now();
  ELSE
    -- System migration path (round 4, Astra r13): import_message carries an
    -- authorization tail (p_actor_id/p_domain_scope). This reducer has no human
    -- actor, so the tail is passed as explicit NULLs by name — p_actor_id IS NULL
    -- selects the reducer's system arm that skips the statement-level
    -- authorization predicate, and named notation pins the tail so positional
    -- drift can never land an actor in the vestigial p_user_id/p_list_id params
    -- or resolve against a stale overload.
    v_target_id := public.import_message(v_mailbox_id,p_tag_id,p_message_id,p_subject,
      p_from_addr,p_from_name,p_to_addrs,p_cc_addrs,p_bcc_addrs,p_in_reply_to,
      p_references_hdr,p_body_text,p_body_html,p_size_bytes,p_is_read,p_is_flagged,
      p_raw_ref,p_date,
      p_actor_id => NULL, p_domain_scope => NULL);
    -- import_message holds the mailbox lock but only checks headroom.
    UPDATE public.mailboxes SET used_bytes=used_bytes+p_size_bytes
     WHERE id=v_mailbox_id AND used_bytes+p_size_bytes <= quota_bytes;
    IF NOT FOUND OR v_target_id IS NULL THEN
      RAISE EXCEPTION 'Mailbox over quota'
        USING ERRCODE='BZ001', HINT=jsonb_build_object('type','over_quota','mailbox_id',v_mailbox_id)::text;
    END IF;

    INSERT INTO public.migration_source_objects (
      source_instance_id,object_type,source_object_id,source_version,
      source_folder_id,projection_state,target_kind,target_id,content_hash,
      applied_operation_id,applied_at)
    VALUES (v_instance_id,'mail',p_source_object_id,COALESCE(p_source_version,''),
      COALESCE(p_source_folder_id,''),'applied','message',v_target_id,p_content_hash,
      p_operation_id,now())
    ON CONFLICT (source_instance_id,object_type,source_object_id) DO UPDATE SET
      source_version=EXCLUDED.source_version, source_folder_id=EXCLUDED.source_folder_id,
      projection_state='applied', target_kind='message', target_id=EXCLUDED.target_id,
      content_hash=EXCLUDED.content_hash, applied_operation_id=EXCLUDED.applied_operation_id,
      applied_at=now();
  END IF;

  UPDATE public.migration_object_operations SET state='completed',
    target_kind=CASE WHEN p_source_change='delete' THEN NULL ELSE 'message' END,
    target_id=CASE WHEN p_source_change='delete' THEN NULL ELSE v_target_id END,
    completed_at=now() WHERE operation_id=p_operation_id AND job_id=p_job_id AND source_instance_id=v_instance_id;

  v_outcome := CASE
    WHEN p_source_change='delete' THEN 'deleted'
    WHEN p_source_change='move' THEN 'moved'
    WHEN v_had_existing AND v_existing.source_folder_id<>COALESCE(p_source_folder_id,'') THEN 'moved'
    WHEN v_had_existing THEN 'updated'
    ELSE 'imported'
  END;
  RETURN jsonb_build_object('replayed',false,'outcome',v_outcome,'targetKind',
    CASE WHEN p_source_change='delete' THEN NULL ELSE 'message' END,
    'targetId',CASE WHEN p_source_change='delete' THEN NULL ELSE v_target_id END);
END;
$$;

-- This definer calls the system import path. Preserve this exact worker-only
-- signature in the post-provisioning exclusions from broad EXECUTE grants.
ALTER FUNCTION public.migration_apply_mail_object(bigint,uuid,text,text,text,text,text,bigint,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,bigint,boolean,boolean,text,timestamptz) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.migration_apply_mail_object(bigint,uuid,text,text,text,text,text,bigint,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,bigint,boolean,boolean,text,timestamptz) FROM PUBLIC, setjoin_app, setjoin_owner;
GRANT EXECUTE ON FUNCTION public.migration_apply_mail_object(bigint,uuid,text,text,text,text,text,bigint,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,bigint,boolean,boolean,text,timestamptz) TO setjoin_worker;

-- Source: sql/reducers/rust_migration_self_service.sql
-- rust_migration_self_service.sql — Wave 1.8d (#546d)
-- Owning mailboxes/migration_jobs self-service reducers retiring direct
-- cross-domain writes from identity/src/self_service.rs. Enforces strict
-- p_user_id <-> app.current_user_id GUC binding for non-privileged callers.

CREATE OR REPLACE FUNCTION rust_migration_history_delete(
  p_user_id BIGINT
) RETURNS BIGINT AS $$
DECLARE
  v_count BIGINT;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF p_user_id IS NULL
       OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  WITH d AS (
    DELETE FROM public.migration_jobs
     WHERE user_id = p_user_id
       AND status IN ('completed', 'cancelled', 'failed')
       -- Successor checks need the prior EWS fence even after rollback.
       AND NOT (progress ? 'ewsFenceV2')
    RETURNING id
  )
  SELECT count(*)::bigint INTO v_count FROM d;
  RETURN v_count;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

CREATE OR REPLACE FUNCTION rust_migration_job_insert(
  p_user_id           BIGINT,
  p_source_type       TEXT,
  p_source_config_enc BYTEA,
  p_target_mailbox_id BIGINT,
  p_conflict_strategy TEXT
) RETURNS BIGINT AS $$
DECLARE
  v_id BIGINT;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF p_user_id IS NULL
       OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  INSERT INTO public.migration_jobs (
    user_id, source_type, source_config_enc, target_mailbox_id, conflict_strategy, status
  )
  SELECT p_user_id, p_source_type, p_source_config_enc, p_target_mailbox_id, p_conflict_strategy, 'pending'
   WHERE EXISTS (
     SELECT 1
       FROM public.mailboxes
      WHERE id = p_target_mailbox_id
        AND user_id = p_user_id
   )
  RETURNING id INTO v_id;

  RETURN v_id;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

ALTER FUNCTION public.migration_orchestrate(bigint,text,jsonb) OWNER TO setjoin_worker;
ALTER FUNCTION public.migration_recover_stuck() OWNER TO setjoin_worker;
ALTER FUNCTION public.enforce_retention(integer) OWNER TO setjoin_worker;

REVOKE CREATE ON SCHEMA public FROM setjoin_worker;

-- Match V027 stream identity on every read, including conflict lookups.
DROP TRIGGER IF EXISTS trg_mapi_ics_scope_guard ON public.mapi_ics_watermarks;
CREATE TRIGGER trg_mapi_ics_scope_guard BEFORE INSERT OR UPDATE ON public.mapi_ics_watermarks
  FOR EACH ROW EXECUTE FUNCTION public.mapi_ics_scope_guard();

DROP TRIGGER IF EXISTS trg_eas_wipe_transition_guard ON public.eas_device_partnerships;
CREATE TRIGGER trg_eas_wipe_transition_guard BEFORE INSERT OR UPDATE ON public.eas_device_partnerships
  FOR EACH ROW EXECUTE FUNCTION public.eas_wipe_transition_guard();

ALTER POLICY mapi_ics_watermarks_select ON public.mapi_ics_watermarks USING (
  actor_user_id IS NOT NULL AND impersonator_id IS NULL
  AND EXISTS (
    SELECT 1 FROM public.ex13_ics_authority(mapi_ics_watermarks.mailbox_id) a
    WHERE a.tenant_id = mapi_ics_watermarks.tenant_id
      AND a.actor_user_id = mapi_ics_watermarks.actor_user_id
      AND a.binding_generation = mapi_ics_watermarks.binding_generation
      AND a.authority_generation = mapi_ics_watermarks.authority_generation
      AND a.grant_instance IS NOT DISTINCT FROM mapi_ics_watermarks.grant_instance
  )
);

-- The subquery runs under the caller's watermark SELECT policy.
ALTER POLICY mapi_ics_conflicts_select ON public.mapi_ics_conflicts USING (
  EXISTS (
    SELECT 1 FROM public.mapi_ics_watermarks w
    WHERE w.tenant_id = mapi_ics_conflicts.tenant_id
      AND w.mailbox_id = mapi_ics_conflicts.mailbox_id
      AND w.stream_id = mapi_ics_conflicts.stream_id
      AND w.actor_user_id IS NOT NULL
  )
);

CREATE TRIGGER trg_pst_import_deliveries_owner BEFORE INSERT ON public.pst_import_deliveries
  FOR EACH ROW EXECUTE FUNCTION public.ex13_evidence_owner();
CREATE TRIGGER trg_pst_import_deliveries_immutable BEFORE UPDATE OR DELETE ON public.pst_import_deliveries
  FOR EACH ROW EXECUTE FUNCTION public.trg_audit_append_only();
CREATE TRIGGER trg_pst_import_job_bindings_owner BEFORE INSERT ON public.pst_import_job_bindings
  FOR EACH ROW EXECUTE FUNCTION public.ex13_evidence_owner();

DROP TRIGGER trg_recoverable_attachment ON public.message_attachments;
CREATE TRIGGER trg_recoverable_attachment BEFORE INSERT OR UPDATE OR DELETE ON public.message_attachments
  FOR EACH ROW EXECUTE FUNCTION public.recoverable_item_capture();

DROP TRIGGER IF EXISTS ews_fence_progress_guard ON public.migration_jobs;
CREATE TRIGGER ews_fence_progress_guard BEFORE INSERT OR UPDATE OR DELETE ON public.migration_jobs
  FOR EACH ROW EXECUTE FUNCTION public.ews_fence_progress_guard();

-- Pin execution for application invokers created on a migrations-only catalog.
DO $invokers$
DECLARE v_fn regprocedure;
BEGIN
  FOREACH v_fn IN ARRAY ARRAY[
    'public.validate_rrule(text)'::regprocedure,
    'public.expand_recurrence(timestamptz,timestamptz,text,timestamptz,timestamptz,timestamptz[],timestamptz[],integer)'::regprocedure,
    'public.expand_recurrence_bysetpos(timestamptz,timestamptz,text,timestamptz,timestamptz,timestamptz[],timestamptz[],integer)'::regprocedure,
    'public.day_of_week_num(text,text)'::regprocedure,
    'public.positional_week(text)'::regprocedure,
    'public.nth_day_of_week_in_month(timestamptz,integer,integer)'::regprocedure,
    'public.day_in_byday(timestamptz,text,text)'::regprocedure,
    'public.nth_month_day(timestamptz,integer)'::regprocedure,
    'public.is_excluded(timestamptz,timestamptz[])'::regprocedure,
    'public.is_byweekno_match(timestamptz,text)'::regprocedure,
    'public.calendar_busy_intervals(bigint,bigint,timestamptz,timestamptz)'::regprocedure,
    'public.calendar_find_free_slots(bigint,bigint[],timestamptz,timestamptz,integer,integer,time,time,integer)'::regprocedure,
    'public.jmap_calendar_event_rsvp(bigint,bigint,text,text,bigint)'::regprocedure,
    'public.calendar_send_invite(bigint,text,bigint)'::regprocedure,
    'public.jmap_calendar_event_send_update(bigint,bigint)'::regprocedure,
    'public.jmap_calendar_event_counter(bigint,bigint,timestamptz,timestamptz,text,text)'::regprocedure,
    'public.jmap_calendar_event_set_occurrence_as_actor(bigint,bigint,bigint,timestamptz,text,jsonb)'::regprocedure,
    'public.chat_message_send(bigint,bigint,text,bigint,bigint[],text,jsonb,text,jsonb)'::regprocedure,
    'public.chat_message_edit(bigint,bigint,text)'::regprocedure,
    'public.chat_message_delete(bigint,bigint)'::regprocedure,
    'public.chat_message_to_json(public.chat_messages,bigint)'::regprocedure,
    'public.chat_messages_list(bigint,bigint,bigint,integer,bigint)'::regprocedure,
    'public.chat_thread_list(bigint,bigint)'::regprocedure,
    'public.chat_messages_page(bigint,bigint,bigint,bigint,bigint)'::regprocedure,
    'public.chat_messages_since(bigint,bigint,bigint)'::regprocedure,
    'public.drive_branch_resolve(bigint,bigint,text,text)'::regprocedure,
    'public.jmap_calendar_get(bigint,bigint[])'::regprocedure,
    'public.calendar_finalize_create_invites(bigint,bigint[],text,text)'::regprocedure,
    'public.jmap_calendar_event_set_create(bigint,bigint,text,jsonb)'::regprocedure,
    'public.jmap_calendar_event_set_destroy(bigint,bigint[])'::regprocedure,
    'public.jmap_calendar_changes(bigint,text)'::regprocedure,
    'public.caldav_create_calendar(bigint,text,text,text,text)'::regprocedure,
    'public.jmap_calendar_set_update(bigint,jsonb)'::regprocedure,
    'public.jmap_calendar_event_get(bigint,bigint[])'::regprocedure,
    'public.jmap_calendar_event_query(bigint,jsonb,jsonb,integer,integer)'::regprocedure,
    'public.jmap_calendar_event_changes(bigint,text)'::regprocedure,
    'public.jmap_calendar_event_set_update(bigint,jsonb)'::regprocedure,
    'public.normalize_tag_color(text)'::regprocedure,
    'public.jmap_mailbox_get(bigint,bigint[],text[])'::regprocedure,
    'public.jmap_mailbox_changes(bigint,text)'::regprocedure,
    'public.bump_mailbox_set_state(bigint,text)'::regprocedure,
    'public.jmap_mailbox_set_create(bigint,jsonb)'::regprocedure,
    'public.jmap_mailbox_set_destroy(bigint,bigint[])'::regprocedure,
    'public.jmap_mailbox_set_update(bigint,jsonb)'::regprocedure,
    'public.jmap_mailbox_query(bigint,jsonb,jsonb,integer,integer)'::regprocedure,
    'public.jmap_mailbox_query_changes(bigint,jsonb,jsonb,text)'::regprocedure,
    'public.journal_op(bigint,text,bigint,text,bigint,text)'::regprocedure,
    'public.journal_resync(bigint,text)'::regprocedure,
    'public.tag_retention(bigint,timestamptz,bigint)'::regprocedure,
    'public.rule_apply_action(bigint,timestamptz,bigint,jsonb,bigint,boolean)'::regprocedure,
    'public.rule_condition_node(record,jsonb,boolean,boolean)'::regprocedure,
    'public.rule_condition_node(record,jsonb,boolean)'::regprocedure,
    'public.rule_conditions_match(record,jsonb,boolean)'::regprocedure,
    'public.rule_conditions_match(record,jsonb)'::regprocedure,
    'public.eval_conditions(record,jsonb)'::regprocedure,
    'public.apply_rules(bigint,timestamptz,bigint,text,boolean,bigint)'::regprocedure,
    'public.apply_rules(bigint,timestamptz,bigint,text,boolean,bigint,uuid)'::regprocedure,
    'public.apply_rules(bigint,timestamptz,bigint,text,boolean,bigint,uuid,boolean)'::regprocedure,
    'public.rust_migration_history_delete(bigint)'::regprocedure,
    'public.rust_migration_job_insert(bigint,text,bytea,bigint,text)'::regprocedure,
    'public.send_read_receipt(bigint,bigint,text,boolean)'::regprocedure,
    'public.jmap_entity_changes(bigint,text,text,integer)'::regprocedure
  ] LOOP
    EXECUTE format('ALTER FUNCTION %s SET search_path = pg_catalog, public, pg_temp', v_fn);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', v_fn);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO setjoin_app, setjoin_worker', v_fn);
  END LOOP;
END;
$invokers$;

DO $v035_acl$
DECLARE
  v_fn record;
  v_table record;
BEGIN
  -- V035 private evidence. The batch UNIQUE index also covers its composite FK.
  REVOKE ALL ON TABLE public.pst_import_deliveries, public.pst_import_job_bindings,
    public.ews_cutover_heads, public.ews_target_write_journal FROM PUBLIC, setjoin_app, setjoin_worker;
  GRANT SELECT, INSERT ON TABLE public.pst_import_deliveries TO setjoin_worker;
  GRANT SELECT, INSERT, UPDATE (checkpoint, checkpoint_sha256, settled, generation)
    ON TABLE public.pst_import_job_bindings TO setjoin_worker;
  GRANT SELECT, INSERT, UPDATE (fence_epoch, authority_epoch, version_sha256, signed_evidence,
    journal_sequence, journal_sha256, updated_at) ON TABLE public.ews_cutover_heads TO setjoin_worker;
  GRANT SELECT, INSERT ON TABLE public.ews_target_write_journal TO setjoin_worker;

  -- Ownership and application access are independent. The scoped ICS writer,
  -- checkpoint readers and invoker rule wrappers retain their caller grants.
  FOR v_fn IN SELECT * FROM (VALUES
    ('public.guest_account_status(bigint)'::regprocedure, true, true, true, false),
    ('public.sync_tombstone_floor_at()'::regprocedure, true, true, true, false),
    ('public.calendar_free_busy(bigint,bigint[],timestamptz,timestamptz)'::regprocedure, true, true, true, false),
    ('public.calendar_check_conflict(bigint,bigint,timestamptz,timestamptz,bigint,bigint)'::regprocedure, true, true, true, false),
    ('public.calendar_book_resource(bigint,bigint,bigint,bigint,bigint)'::regprocedure, true, true, true, false),
    ('public.jmap_calendar_resource_list(bigint)'::regprocedure, true, true, true, false),
    ('public.calendar_process_itip_reply(text,text,text,text,integer,bigint,timestamptz)'::regprocedure, true, false, false, false),
    ('public.calendar_process_itip_cancel(text,bigint,text,text,integer)'::regprocedure, true, false, false, false),
    ('public.jmap_calendar_event_set_occurrence(bigint,bigint,timestamptz,text,jsonb,bigint,integer,boolean)'::regprocedure, true, true, true, false),
    ('public.eas_mailbox_owner_guard()'::regprocedure, false, true, true, false),
    ('public.ex13_lock_mailbox(bigint,bigint,boolean,boolean)'::regprocedure, false, true, false, false),
    ('public.ex13_ics_authority(bigint)'::regprocedure, true, true, true, false),
    ('public.ex13_lock_ics_mailbox(bigint,boolean)'::regprocedure, false, true, false, false),
    ('public.mapi_ics_scope_guard()'::regprocedure, false, true, false, false),
    ('public.mapi_ics_advance_v2(bigint,text,numeric,uuid,bigint,bigint,bigint,bigint,integer,boolean,bytea)'::regprocedure, true, true, true, true),
    ('public.mapi_ics_advance(bigint,text,uuid,bigint,bigint,bigint,bigint,integer,boolean,bytea)'::regprocedure, true, true, true, true),
    ('public.mapi_ics_record_conflict(bigint,uuid,bigint,text,text,bytea,bytea,bytea)'::regprocedure, true, true, true, true),
    ('public.eas_wipe_transition_guard()'::regprocedure, false, true, false, false),
    ('public.eas_partnership_apply(bigint,bigint,text,bigint,bigint)'::regprocedure, true, true, true, true),
    ('public.ex13_bound_owner(bigint,text)'::regprocedure, false, true, false, true),
    ('public.ex13_hold_authority()'::regprocedure, false, true, false, true),
    ('public.ex13_evidence_owner()'::regprocedure, false, true, false, true),
    ('public.recoverable_item_capture()'::regprocedure, false, true, true, true),
    ('public.message_tracking_append(bigint,uuid,text,integer,text,text)'::regprocedure, false, true, false, true),
    ('public.mailbox_quota_apply(bigint,text,bigint,bigint,bigint)'::regprocedure, true, true, true, true),
    ('public.ex13_quota_limits(public.mailboxes)'::regprocedure, false, true, false, true),
    ('public.mailbox_quota_status(bigint)'::regprocedure, true, true, true, true),
    ('public.ex13_quota_charge()'::regprocedure, false, true, true, true),
    ('public.pst_import_begin(bigint,bytea,bytea[])'::regprocedure, false, true, false, true),
    ('public.pst_import_checkpoint_v2(bigint,uuid)'::regprocedure, true, true, true, true),
    ('public.pst_import_checkpoint(bigint,uuid)'::regprocedure, true, true, true, true),
    ('public.pst_import_item(bigint,uuid,integer,bytea)'::regprocedure, false, true, false, true),
    ('public.calendar_lock_delegate_grants(bigint,bigint,text[])'::regprocedure, true, true, true, false),
    ('public.calendar_delegate_invitation(bigint,bigint,bigint,text,text,bigint,uuid[])'::regprocedure, true, true, true, false),
    ('public.calendar_delegate_invitation(bigint,bigint,bigint,text,text)'::regprocedure, true, true, false, false),
    ('public.jmap_calendar_event_set_create_with_replace(bigint,bigint,text,jsonb,jsonb)'::regprocedure, true, false, false, true),
    ('public.calendar_enqueue_imip(bigint,text,text,text[],text,jsonb)'::regprocedure, true, true, true, true),
    ('public.mail_delegation_policy_set(bigint,bigint,text,text)'::regprocedure, false, true, false, false),
    ('public.mail_deliver_attributed_v2(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz,bigint,text)'::regprocedure, false, true, false, false),
    ('public.mail_deliver_attributed(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz,bigint,text)'::regprocedure, false, true, false, false),
    ('public.mail_policy_write_guard()'::regprocedure, false, true, false, false),
    ('public.mail_submit_identity(bigint,bigint,text,text,boolean)'::regprocedure, false, true, false, false),
    ('public.migration_apply_mail_object(bigint,uuid,text,text,text,text,text,bigint,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,bigint,boolean,boolean,text,timestamptz)'::regprocedure, false, true, true, false),
    ('public.migration_aux_object_begin(bigint,uuid,text,text,text,text,text,text)'::regprocedure, false, true, true, false),
    ('public.migration_orchestrate(bigint,text,jsonb)'::regprocedure, false, true, false, false),
    ('public.migration_recover_stuck()'::regprocedure, false, true, false, false),
    ('public.enforce_retention(integer)'::regprocedure, false, true, false, false),
    ('public.apply_rules_result(bigint,timestamptz,bigint,text,boolean,bigint,uuid,boolean)'::regprocedure, true, false, false, false),
    ('public.rust_smtp_imip_request_gate(jsonb,text)'::regprocedure, false, true, false, false),
    ('public.rust_smtp_imip_request_apply(jsonb,jsonb,timestamptz)'::regprocedure, false, true, false, false),
    ('public.rust_smtp_imip_cancel_occurrence(text,bigint,text,timestamptz,integer)'::regprocedure, false, true, false, false),
    ('public.rust_smtp_imip_cancel_occurrence(text,bigint,text,timestamptz)'::regprocedure, false, true, false, false),
    ('public.rust_smtp_inbound_security_v2(jsonb,text,text,boolean,text)'::regprocedure, false, true, false, false),
    ('public.rust_smtp_inbound_security(jsonb,text,text,boolean,text)'::regprocedure, false, true, false, false),
    ('public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz)'::regprocedure, true, false, false, true),
    ('public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz,text,jsonb)'::regprocedure, false, true, false, true),
    ('public.deliver_internal_v2(jsonb,text)'::regprocedure, false, true, false, false),
    ('public.deliver_json_internal_v2(jsonb,text)'::regprocedure, false, true, false, false),
    ('public.smtp_inbound_deliver_v2(jsonb,text,text)'::regprocedure, false, true, false, false),
    ('public.smtp_inbound_deliver(jsonb,text,text)'::regprocedure, false, true, false, false),
    ('public.ews_fence_bytes(jsonb,integer)'::regprocedure, false, true, false, false),
    ('public.ews_fence_progress_guard()'::regprocedure, false, true, false, false),
    ('public.ews_target_write_append(bigint,bigint,bigint,bigint,bytea,jsonb,jsonb)'::regprocedure, false, true, false, false),
    ('public.smtp_submission_send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,jsonb)'::regprocedure, false, true, false, false)
  ) AS expected(fn, app_entry, worker_owned, is_definer, utc) LOOP
    IF v_fn.worker_owned AND EXISTS (
      SELECT 1 FROM pg_catalog.pg_proc WHERE oid = v_fn.fn AND proowner <> 'setjoin_worker'::regrole
    ) THEN
      GRANT CREATE ON SCHEMA public TO setjoin_worker;
      EXECUTE format('ALTER FUNCTION %s OWNER TO setjoin_worker', v_fn.fn);
      REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
    END IF;
    EXECUTE format('ALTER FUNCTION %s SET search_path = pg_catalog, public, pg_temp', v_fn.fn);
    IF v_fn.utc THEN
      EXECUTE format('ALTER FUNCTION %s SET timezone = %L', v_fn.fn, 'UTC');
    END IF;
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, setjoin_app', v_fn.fn);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO setjoin_worker', v_fn.fn);
    IF v_fn.app_entry THEN
      EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO setjoin_app', v_fn.fn);
    END IF;
    IF NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_proc p
      WHERE p.oid = v_fn.fn AND p.prosecdef = v_fn.is_definer
        AND (NOT v_fn.worker_owned OR p.proowner = 'setjoin_worker'::regrole)
        AND 'search_path=pg_catalog, public, pg_temp' = ANY(p.proconfig)
        AND (NOT v_fn.utc OR EXISTS (SELECT FROM unnest(p.proconfig) cfg WHERE lower(cfg) = 'timezone=utc'))
        AND NOT pg_catalog.has_function_privilege('public', p.oid, 'EXECUTE')
        AND pg_catalog.has_function_privilege('setjoin_app', p.oid, 'EXECUTE') = v_fn.app_entry
        AND pg_catalog.has_function_privilege('setjoin_worker', p.oid, 'EXECUTE')
    ) THEN
      RAISE EXCEPTION 'V035 unexpected function authority for %', v_fn.fn;
    END IF;
  END LOOP;

  IF pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE')
     OR pg_catalog.has_schema_privilege('setjoin_app','public','CREATE') THEN
    RAISE EXCEPTION 'V035 unexpected runtime schema privilege';
  END IF;
  FOR v_table IN SELECT * FROM (VALUES
    ('public.pst_import_deliveries'::regclass, ARRAY[]::text[]),
    ('public.pst_import_job_bindings'::regclass, ARRAY['checkpoint','checkpoint_sha256','settled','generation']),
    ('public.ews_cutover_heads'::regclass, ARRAY['fence_epoch','authority_epoch','version_sha256',
      'signed_evidence','journal_sequence','journal_sha256','updated_at']),
    ('public.ews_target_write_journal'::regclass, ARRAY[]::text[])
  ) AS expected(rel, writable) LOOP
    IF NOT EXISTS (
        SELECT FROM pg_catalog.pg_class c WHERE c.oid = v_table.rel AND c.relkind = 'r'
          AND c.relowner = 'setjoin_owner'::regrole AND c.relrowsecurity AND c.relforcerowsecurity
       )
       OR EXISTS (SELECT FROM pg_catalog.pg_policy WHERE polrelid = v_table.rel)
       OR pg_catalog.has_table_privilege('setjoin_app', v_table.rel,
            'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
       OR pg_catalog.has_any_column_privilege('setjoin_app', v_table.rel, 'SELECT,INSERT,UPDATE,REFERENCES')
       OR NOT pg_catalog.has_table_privilege('setjoin_worker', v_table.rel, 'SELECT')
       OR NOT pg_catalog.has_table_privilege('setjoin_worker', v_table.rel, 'INSERT')
       OR pg_catalog.has_table_privilege('setjoin_worker', v_table.rel,
            'UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
       OR pg_catalog.has_any_column_privilege('setjoin_worker', v_table.rel, 'REFERENCES')
       OR EXISTS (
         SELECT FROM pg_catalog.pg_attribute a
         WHERE a.attrelid = v_table.rel AND a.attnum > 0 AND NOT a.attisdropped
           AND pg_catalog.has_column_privilege('setjoin_worker', v_table.rel, a.attnum, 'UPDATE')
               IS DISTINCT FROM (a.attname::text = ANY(v_table.writable))
       ) THEN
      RAISE EXCEPTION 'V035 unexpected policy or privileges on %', v_table.rel;
    END IF;
  END LOOP;
  -- End V035 private evidence.
END;
$v035_acl$;

DO $postcondition$
BEGIN
  IF pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE')
     OR pg_catalog.has_schema_privilege('setjoin_app','public','CREATE') THEN
    RAISE EXCEPTION 'V035 runtime schema privilege leaked';
  END IF;
  -- V025 already installed the mailbox trigger. Replacing the function keeps its OID.
  IF NOT EXISTS (
    SELECT FROM pg_catalog.pg_trigger
    WHERE tgrelid = 'public.mailboxes'::regclass AND tgname = 'mailboxes_delegated_sent_policy_guard'
      AND tgfoid = 'public.mail_policy_write_guard()'::regprocedure AND tgenabled = 'O'
  ) THEN
    RAISE EXCEPTION 'V035 missing delegated Sent policy guard';
  END IF;
END;
$postcondition$;

INSERT INTO public.schema_migrations (version) VALUES (35);
