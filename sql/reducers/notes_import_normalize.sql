-- Record-level errors stay recoverable. No external error text enters item metadata.
CREATE OR REPLACE FUNCTION public.notes_import_normalize(p_raw jsonb)
RETURNS jsonb LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public AS $$
DECLARE
  v_account text := btrim(p_raw->>'sourceAccountKey');
  v_item text := btrim(p_raw->>'sourceItemId');
  v_field text;
  v_categories text[];
  v_payload jsonb;
BEGIN
  IF jsonb_typeof(p_raw) IS DISTINCT FROM 'object' THEN
    RETURN '{"reason":"invalid_record"}';
  END IF;
  IF p_raw ?| ARRAY['mailRefs','emailRefs','mailRef','mailboxId','messageId','receivedAt','sourceMailboxId','sourceMessageId'] THEN
    RETURN '{"reason":"mail_ref_forbidden"}';
  END IF;
  -- Closed record shape: no owner overrides, HTML bodies, attachments or file paths.
  IF p_raw - ARRAY['sourceAccountKey','sourceItemId','sourceCreatedAt','sourceModifiedAt',
                   'title','content','categories','color'] <> '{}' THEN
    RETURN '{"reason":"invalid_record"}';
  END IF;
  IF coalesce(v_account,'') = '' OR coalesce(v_item,'') = '' THEN
    RETURN '{"reason":"missing_identity"}';
  END IF;
  IF jsonb_typeof(p_raw->'sourceAccountKey') <> 'string' OR jsonb_typeof(p_raw->'sourceItemId') <> 'string'
     OR octet_length(v_account) > 512 OR octet_length(v_item) > 512
     OR jsonb_typeof(p_raw->'title') <> 'string'
     OR jsonb_typeof(p_raw->'color') NOT IN ('string','null')
     OR jsonb_typeof(p_raw->'categories') <> 'array' THEN
    RETURN '{"reason":"invalid_record"}';
  END IF;
  FOREACH v_field IN ARRAY ARRAY['sourceCreatedAt','sourceModifiedAt'] LOOP
    IF p_raw->>v_field IS NOT NULL THEN
      IF p_raw->>v_field !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]([.][0-9]{1,9})?(Z|[-+][0-9]{2}:[0-5][0-9])$' THEN
        RETURN '{"reason":"invalid_timestamp"}';
      END IF;
      PERFORM (p_raw->>v_field)::timestamptz;
    END IF;
  END LOOP;
  IF EXISTS (SELECT FROM jsonb_array_elements(p_raw->'categories') WHERE jsonb_typeof(value) <> 'string') THEN
    RETURN '{"reason":"invalid_record"}';
  END IF;
  v_categories := public.notes_categories_normalize(ARRAY(SELECT jsonb_array_elements_text(p_raw->'categories')));
  PERFORM public.notes_content_validate(p_raw->'content');
  PERFORM public.notes_content_search_text(p_raw->'content');
  v_payload := jsonb_build_object('title', public.notes_title_normalize(coalesce(p_raw->>'title','')),
    'content', p_raw->'content', 'categories', v_categories, 'color', public.notes_color_validate(p_raw->>'color'));
  -- Canonical text is always rendered as text. Quarantine tag-like markup in
  -- individual display strings without interpreting HTML or rewriting content.
  IF EXISTS (
    SELECT FROM jsonb_path_query(v_payload, 'strict $.** ? (@.type() == "string")') AS field(value)
     WHERE (value #>> '{}') ~ '<[!?/A-Za-z][^<>]*>'
  ) THEN
    RETURN '{"reason":"invalid_record"}';
  END IF;
  RETURN v_payload || jsonb_build_object('sourceAccountKey', v_account, 'sourceItemId', v_item,
    'sourceCreatedAt', p_raw->>'sourceCreatedAt', 'sourceModifiedAt', p_raw->>'sourceModifiedAt',
    'digest', encode(sha256(convert_to(v_payload::text, 'UTF8')), 'hex'));
EXCEPTION
  WHEN invalid_datetime_format OR datetime_field_overflow OR invalid_time_zone_displacement_value THEN
    RETURN '{"reason":"invalid_timestamp"}';
  WHEN SQLSTATE 'BZ335' OR SQLSTATE 'BZ336' OR data_exception THEN
    RETURN '{"reason":"invalid_record"}';
END;
$$;
