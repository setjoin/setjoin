-- Submitted avatars must belong to the uploading account. Keep proof for
-- deduplicated uploads separately from the single charge per stored blob.
BEGIN;
SET LOCAL search_path = public, pg_catalog;
CREATE TABLE public.blob_dedup_uploads (
    user_id bigint NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    blob_sha256 text NOT NULL REFERENCES public.blobs(sha256) ON DELETE CASCADE,
    PRIMARY KEY (user_id, blob_sha256)
);
CREATE INDEX blob_dedup_uploads_blob_idx ON public.blob_dedup_uploads(blob_sha256);
ALTER TABLE public.blob_dedup_uploads ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.blob_dedup_uploads FORCE ROW LEVEL SECURITY;
CREATE POLICY blob_dedup_uploads_app ON public.blob_dedup_uploads
    FOR ALL TO setjoin_app
    USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::bigint)
    WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), '')::bigint);
REVOKE ALL ON TABLE public.blob_dedup_uploads FROM PUBLIC, setjoin_app;
GRANT SELECT, INSERT ON public.blob_dedup_uploads TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/blob_upload_account.sql
CREATE OR REPLACE FUNCTION blob_upload_account(
    p_user_id       BIGINT,
    p_blob_sha256   TEXT,
    p_minio_ref     TEXT,
    p_size_bytes    BIGINT,
    p_content_type  TEXT,
    p_grace_minutes INTEGER,
    p_quota_bytes   BIGINT DEFAULT 0,
    p_staging_key   TEXT DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
    v_stored     TEXT;
    v_charged    BIGINT;
    v_react      JSONB;
    v_promote_id BIGINT := NULL;
BEGIN
    IF p_user_id IS NULL OR p_user_id <= 0 THEN
        RAISE EXCEPTION 'blob_upload_account: p_user_id must be a positive user id'
            USING ERRCODE = 'BZ040',
                  HINT = '{"type":"invalidArguments","field":"user_id"}'::TEXT;
    END IF;
    IF p_blob_sha256 IS NULL OR p_blob_sha256 !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'blob_upload_account: p_blob_sha256 must be a lowercase hex SHA-256'
            USING ERRCODE = 'BZ040',
                  HINT = '{"type":"invalidArguments","field":"blob_sha256"}'::TEXT;
    END IF;
    IF p_size_bytes IS NULL OR p_size_bytes < 0 THEN
        RAISE EXCEPTION 'blob_upload_account: p_size_bytes must be a measured non-negative byte count'
            USING ERRCODE = 'BZ040',
                  HINT = '{"type":"invalidArguments","field":"size_bytes"}'::TEXT;
    END IF;
    IF p_grace_minutes IS NULL OR p_grace_minutes <= 0 THEN
        RAISE EXCEPTION 'blob_upload_account: p_grace_minutes must be a positive grace window'
            USING ERRCODE = 'BZ040',
                  HINT = '{"type":"invalidArguments","field":"grace_minutes"}'::TEXT;
    END IF;
    IF p_staging_key IS NOT NULL
       AND p_staging_key !~ '^tmp/blob-upload/[0-9a-f]{16,64}$' THEN
        RAISE EXCEPTION 'blob_upload_account: p_staging_key must match ^tmp/blob-upload/[0-9a-f]{16,64}$'
            USING ERRCODE = 'BZ040',
                  HINT = '{"type":"invalidArguments","field":"staging_key"}'::TEXT;
    END IF;

    -- 0. SERIALIZE WITH MARK-AND-SWEEP GC (#550/#551): acquire the per-sha256
    -- transaction advisory lock before admitting/deduping blobs so Tx 2A/2B
    -- cannot concurrently delete bytes we are about to promote.
    PERFORM pg_catalog.pg_advisory_xact_lock(public.blob_gc_lock_key(p_blob_sha256));

    -- 1. ADMISSION: content-addressed insert; a conflict is a dedup (the
    -- canonical key holds identical bytes — no new bytes stored).
    INSERT INTO blobs (sha256, minio_ref, size_bytes, content_type)
    VALUES (p_blob_sha256, p_minio_ref, p_size_bytes, p_content_type)
    ON CONFLICT (sha256) DO NOTHING
    RETURNING sha256 INTO v_stored;

    IF v_stored IS NOT NULL THEN
        -- 2./3. CHARGE + QUOTA: only a NEWLY stored blob charges bytes. The
        -- aggregate is read FOR UPDATE, so concurrent uploads by one user
        -- serialize here and the bound can never be exceeded.
        INSERT INTO blob_user_usage (user_id, charged_bytes) VALUES (p_user_id, 0)
            ON CONFLICT (user_id) DO NOTHING;

        SELECT charged_bytes INTO v_charged
            FROM blob_user_usage
            WHERE user_id = p_user_id
            FOR UPDATE;

        IF p_quota_bytes > 0 AND v_charged > p_quota_bytes - p_size_bytes THEN
            RAISE EXCEPTION 'blob upload rejected: per-user storage bound exceeded'
                USING ERRCODE = 'BZ001',
                      HINT = jsonb_build_object(
                          'type', 'over_quota',
                          'user_id', p_user_id,
                          'charged_bytes', v_charged,
                          'limit_bytes', p_quota_bytes,
                          'size_bytes', p_size_bytes)::TEXT;
        END IF;

        INSERT INTO blob_user_charges (blob_sha256, user_id, size_bytes)
            VALUES (p_blob_sha256, p_user_id, p_size_bytes);
    ELSE
        -- A deduplicated PUT also verifies the uploader's bytes. Record that
        -- fact without assigning a second charge or keeping the blob alive.
        INSERT INTO blob_dedup_uploads (user_id, blob_sha256)
        SELECT u.id, p_blob_sha256 FROM users u
        WHERE u.id = p_user_id
          AND NOT EXISTS (
              SELECT 1 FROM blob_user_charges bc
              WHERE bc.blob_sha256 = p_blob_sha256 AND bc.user_id = p_user_id
          )
        ON CONFLICT (user_id, blob_sha256) DO NOTHING;
    END IF;

    -- 4. Reactivate any reclaim_eligible/purging companion GC state row and
    -- proactively enqueue delayed blob.promote_verify when reactivating from
    -- purging (#551).
    v_react := public.blob_gc_reactivate_v2(p_blob_sha256, p_staging_key);

    -- 5. Durably enqueue staging promote recovery when caller staged under
    -- tmp/blob-upload/* (#551).
    IF p_staging_key IS NOT NULL THEN
        v_promote_id := public.blob_promote_recover_enqueue(p_blob_sha256, p_staging_key, 30.0);
    END IF;

    RETURN jsonb_build_object(
        'result',            CASE WHEN v_stored IS NOT NULL THEN 'stored' ELSE 'dedup' END,
        'charged',           v_stored IS NOT NULL,
        'wasPurging',        COALESCE((v_react->>'was_purging')::BOOLEAN, FALSE),
        'promoteWorkItemId', v_promote_id,
        'verifyWorkItemId',  (v_react->>'verify_work_item_id')::BIGINT
    );
END;
$$ LANGUAGE plpgsql;

-- Both rows are established only after a measured, digest-checked upload.
-- This records provenance. A download must also check a live owned reference.
CREATE OR REPLACE FUNCTION blob_uploaded_by(p_user_id bigint, p_blob_sha256 text)
RETURNS boolean AS $$
    SELECT EXISTS (
        SELECT 1 FROM blob_user_charges
        WHERE user_id = p_user_id AND blob_sha256 = p_blob_sha256
    ) OR EXISTS (
        SELECT 1 FROM blob_dedup_uploads
        WHERE user_id = p_user_id AND blob_sha256 = p_blob_sha256
    )
$$ LANGUAGE sql STABLE;

-- Source: sql/reducers/jmap_contact.sql (jmap_contact_set_create, jmap_contact_set_update)
CREATE OR REPLACE FUNCTION jmap_contact_set_create(
  p_mailbox_id BIGINT,
  p_creates    JSONB
) RETURNS JSONB AS $$
DECLARE
  v_client_key  TEXT;
  v_obj         JSONB;
  v_id          BIGINT;
  v_ab_id       BIGINT;
  v_uid         TEXT;
  v_created     JSONB := '{}'::JSONB;
  v_notCreated  JSONB := '{}'::JSONB;
  v_avatar      TEXT;
  v_old_state   BIGINT;
  v_new_state   BIGINT;
BEGIN
  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;
  PERFORM 1 FROM addressbooks WHERE mailbox_id = p_mailbox_id ORDER BY id FOR NO KEY UPDATE;
  v_old_state := entity_state(p_mailbox_id, 'ContactCard');

  FOR v_client_key, v_obj IN SELECT * FROM jsonb_each(p_creates)
  LOOP
    BEGIN
      v_ab_id := COALESCE((v_obj->>'addressbookId')::BIGINT,
        (SELECT id FROM addressbooks WHERE mailbox_id = p_mailbox_id AND is_default = TRUE LIMIT 1));

      IF v_ab_id IS NULL THEN
        v_notCreated := v_notCreated || jsonb_build_object(
          v_client_key, jsonb_build_object('type', 'invalidArguments', 'description', 'no addressbook specified and no default exists')
        );
        CONTINUE;
      END IF;

      IF NOT EXISTS (SELECT 1 FROM addressbooks WHERE id = v_ab_id AND mailbox_id = p_mailbox_id) THEN
        v_notCreated := v_notCreated || jsonb_build_object(
          v_client_key, jsonb_build_object('type', 'invalidArguments', 'description', 'addressbook not found')
        );
        CONTINUE;
      END IF;

      v_avatar := NULLIF(v_obj->>'avatar', '');
      IF v_avatar IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM account_scope(p_mailbox_id) a
        WHERE blob_uploaded_by(a.user_id, v_avatar)
      ) THEN
        v_notCreated := v_notCreated || jsonb_build_object(
          v_client_key, jsonb_build_object('type', 'invalidArguments', 'description', 'avatar unavailable')
        );
        CONTINUE;
      END IF;
      v_uid := COALESCE(v_obj->>'uid', gen_random_uuid()::TEXT);

      INSERT INTO contacts (
        addressbook_id, vcard_uid, display_name, first_name, last_name,
        company, job_title, department, emails, phones, addresses, urls,
        instant_msgs, notes, birthday, anniversary, avatar_sha256, categories, etag
      ) VALUES (
        v_ab_id, v_uid,
        COALESCE(
          CASE WHEN NULLIF(TRIM(COALESCE(v_obj->>'displayName', '')), '') IS NOT NULL
            THEN v_obj->>'displayName' END,
          NULLIF(TRIM(COALESCE(v_obj->>'firstName', '') || ' ' || COALESCE(v_obj->>'lastName', '')), ''),
          'Unnamed Contact'
        ),
        v_obj->>'firstName', v_obj->>'lastName',
        v_obj->>'company', v_obj->>'jobTitle', v_obj->>'department',
        COALESCE(v_obj->'emails', '[]'::JSONB),
        COALESCE(v_obj->'phones', '[]'::JSONB),
        COALESCE(v_obj->'addresses', '[]'::JSONB),
        COALESCE(v_obj->'urls', '[]'::JSONB),
        COALESCE(v_obj->'instantMessengers', '[]'::JSONB),
        v_obj->>'notes',
        (v_obj->>'birthday')::DATE,
        (v_obj->>'anniversary')::DATE,
        v_avatar,
        COALESCE(array(SELECT jsonb_array_elements_text(v_obj->'categories')), '{}'),
        encode(digest(v_uid || now()::TEXT, 'md5'), 'hex')
      )
      RETURNING id INTO v_id;

      -- Bump the contacts-domain state + push on 'contact:{mailbox_id}' through the
      -- contact seam.
      PERFORM notify_contact_state(p_mailbox_id, 'contact_created', v_id);

      v_created := v_created || jsonb_build_object(
        v_client_key, jsonb_build_object('id', v_id::TEXT)
      );
    EXCEPTION WHEN OTHERS THEN
      v_notCreated := v_notCreated || jsonb_build_object(
        v_client_key, jsonb_build_object('type', 'invalidArguments', 'description', 'creation failed')
      );
    END;
  END LOOP;

  v_new_state := entity_state(p_mailbox_id, 'ContactCard');

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', v_old_state::TEXT,
    'newState', v_new_state::TEXT,
    'created', v_created,
    'notCreated', v_notCreated
  );
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION jmap_contact_set_update(
  p_mailbox_id BIGINT,
  p_updates    JSONB
) RETURNS JSONB AS $$
DECLARE
  v_id          BIGINT;
  v_patch       JSONB;
  v_updated     JSONB := '[]'::JSONB;
  v_notUpdated  JSONB := '{}'::JSONB;
  v_avatar      TEXT;
  v_old_state   BIGINT;
  v_new_state   BIGINT;
BEGIN
  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;
  PERFORM 1 FROM addressbooks WHERE mailbox_id = p_mailbox_id ORDER BY id FOR NO KEY UPDATE;
  v_old_state := entity_state(p_mailbox_id, 'ContactCard');

  FOR v_id, v_patch IN SELECT k::BIGINT, v FROM jsonb_each(p_updates) AS t(k, v) ORDER BY k::BIGINT
  LOOP
    BEGIN
      v_avatar := NULLIF(v_patch->>'avatar', '');
      IF v_avatar IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM account_scope(p_mailbox_id) a
        WHERE blob_uploaded_by(a.user_id, v_avatar)
      ) THEN
        v_notUpdated := v_notUpdated || jsonb_build_object(
          v_id::TEXT, jsonb_build_object('type', 'invalidArguments', 'description', 'avatar unavailable')
        );
        CONTINUE;
      END IF;
      UPDATE contacts c SET
        display_name = COALESCE(v_patch->>'displayName', c.display_name),
        first_name = COALESCE(v_patch->>'firstName', c.first_name),
        last_name = COALESCE(v_patch->>'lastName', c.last_name),
        company = COALESCE(v_patch->>'company', c.company),
        job_title = COALESCE(v_patch->>'jobTitle', c.job_title),
        department = COALESCE(v_patch->>'department', c.department),
        emails = COALESCE(v_patch->'emails', c.emails),
        phones = COALESCE(v_patch->'phones', c.phones),
        addresses = COALESCE(v_patch->'addresses', c.addresses),
        urls = COALESCE(v_patch->'urls', c.urls),
        instant_msgs = COALESCE(v_patch->'instantMessengers', c.instant_msgs),
        notes = COALESCE(v_patch->>'notes', c.notes),
        birthday = COALESCE((v_patch->>'birthday')::DATE, c.birthday),
        anniversary = COALESCE((v_patch->>'anniversary')::DATE, c.anniversary),
        avatar_sha256 = CASE WHEN v_patch ? 'avatar' THEN v_avatar ELSE c.avatar_sha256 END,
        categories = CASE WHEN v_patch ? 'categories'
          THEN ARRAY(SELECT jsonb_array_elements_text(v_patch->'categories')) ELSE c.categories END,
        updated_at = now(),
        etag = encode(digest(c.vcard_uid || now()::TEXT, 'md5'), 'hex')
        -- No inline jmap_state bump: the contacts domain token is
        -- addressbooks.jmap_state, advanced by notify_contact_state below.
      FROM addressbooks ab
      WHERE c.id = v_id AND c.addressbook_id = ab.id AND ab.mailbox_id = p_mailbox_id;

      IF FOUND THEN
        v_updated := v_updated || to_jsonb(v_id);
        PERFORM notify_contact_state(p_mailbox_id, 'contact_updated', v_id);
      ELSE
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'notFound', 'description', 'contact not found'));
      END IF;
    EXCEPTION WHEN OTHERS THEN
      v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
        jsonb_build_object('type', 'invalidArguments', 'description', 'update failed'));
    END;
  END LOOP;

  v_new_state := entity_state(p_mailbox_id, 'ContactCard');

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', v_old_state::TEXT,
    'newState', v_new_state::TEXT,
    'updated', v_updated,
    'notUpdated', v_notUpdated
  );
END;
$$ LANGUAGE plpgsql;

INSERT INTO public.schema_migrations (version, applied_at) VALUES (328, now())
    ON CONFLICT (version) DO NOTHING;
COMMIT;
