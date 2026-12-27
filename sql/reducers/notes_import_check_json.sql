-- PostgreSQL jsonb rejects U+0000 at input. Check decoded keys and values too.
CREATE OR REPLACE FUNCTION public.notes_import_check_json(p_value jsonb, p_depth integer DEFAULT 1)
RETURNS void LANGUAGE plpgsql IMMUTABLE SET search_path = pg_catalog, public AS $$
DECLARE
  v_key text;
  v_child jsonb;
BEGIN
  IF p_depth > 16 THEN
    RAISE EXCEPTION 'import nesting limit' USING ERRCODE = 'BZ335',
      HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
  END IF;
  IF jsonb_typeof(p_value) = 'object' THEN
    FOR v_key, v_child IN SELECT * FROM jsonb_each(p_value) LOOP
      IF v_key ~ E'[[:cntrl:]\u007F-\u009F]' THEN
        RAISE EXCEPTION 'invalid key' USING ERRCODE = 'BZ335',
          HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
      END IF;
      PERFORM public.notes_import_check_json(v_child, p_depth + 1);
    END LOOP;
  ELSIF jsonb_typeof(p_value) = 'array' THEN
    FOR v_child IN SELECT value FROM jsonb_array_elements(p_value) LOOP
      PERFORM public.notes_import_check_json(v_child, p_depth + 1);
    END LOOP;
  ELSIF jsonb_typeof(p_value) = 'string' AND (p_value #>> '{}') ~ E'[[:cntrl:]\u007F-\u009F]' THEN
    RAISE EXCEPTION 'invalid text' USING ERRCODE = 'BZ335',
      HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
  END IF;
END;
$$;
