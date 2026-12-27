-- notes_audit_write.sql — worker-owned SECURITY DEFINER append helper for
-- public.notes_audit_log (E03 / #999, plan P1-1 option A).
--
-- notes_audit_log is ENABLE + FORCE RLS with ZERO policies (deny-all). The
-- application role cannot read or write the table directly; reducers call this
-- helper in the SAME transaction so audit failure rolls the business mutation
-- back. The helper accepts metadata only: never title, content, search_text,
-- query text, categories, color or mail source data. actor_user_id,
-- notebook_id and target_id intentionally carry no FK (audit outlives subjects).
-- audit: EXEMPT Notes audit sink is notes_audit_write (same transaction).
CREATE OR REPLACE FUNCTION public.notes_audit_write(
  p_actor_user_id BIGINT,
  p_notebook_id   UUID,
  p_action        TEXT,
  p_target_type   TEXT,
  p_target_id     UUID,
  p_request_id    TEXT,
  p_operation_id  UUID,
  p_outcome       TEXT,
  p_ip            INET
)
RETURNS BIGINT
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_id        BIGINT;
  v_actor_guc BIGINT;
  v_outcome   TEXT := COALESCE(NULLIF(btrim(p_outcome, E' \t\r\n\f\013'), ''), 'success');
BEGIN
  IF p_action IS NULL OR NOT (p_action = ANY(public.notes_audit_actions())) THEN
    RAISE EXCEPTION 'unknown notes audit action'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  IF p_target_type IS NOT NULL
     AND p_target_type NOT IN ('notebook', 'section', 'page', 'attachment', 'member', 'import_batch', 'import_item') THEN
    RAISE EXCEPTION 'invalid notes audit target type'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  v_actor_guc := NULLIF(current_setting('app.current_user_id', true), '')::BIGINT;
  IF p_actor_user_id IS NULL OR p_actor_user_id IS DISTINCT FROM v_actor_guc THEN
    RAISE EXCEPTION 'notes audit actor does not match authenticated context'
      USING ERRCODE = '42501';
  END IF;
  IF p_ip IS NOT NULL AND current_setting('app.current_user_id', true) IS NULL THEN
    RAISE EXCEPTION 'notes audit requires authenticated context'
      USING ERRCODE = '42501';
  END IF;
  INSERT INTO public.notes_audit_log (
    notebook_id, actor_user_id, action, target_type, target_id,
    occurred_at, request_id, operation_id, outcome, ip
  ) VALUES (
    p_notebook_id, p_actor_user_id, p_action, p_target_type, p_target_id,
    now(), NULLIF(left(COALESCE(p_request_id, ''), 128), ''),
    p_operation_id, left(v_outcome, 32), p_ip
  )
  RETURNING id INTO v_id;
  RETURN v_id;
END;
$$;

REVOKE ALL ON FUNCTION public.notes_audit_write(BIGINT, UUID, TEXT, TEXT, UUID, TEXT, UUID, TEXT, INET) FROM PUBLIC;
DO $ownership$
DECLARE
  v_had_create boolean := pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE');
BEGIN
  IF NOT v_had_create THEN
    GRANT CREATE ON SCHEMA public TO setjoin_worker;
  END IF;
  ALTER FUNCTION public.notes_audit_write(BIGINT, UUID, TEXT, TEXT, UUID, TEXT, UUID, TEXT, INET) OWNER TO setjoin_worker;
  IF NOT v_had_create THEN
    REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
  END IF;
END;
$ownership$;
GRANT EXECUTE ON FUNCTION public.notes_audit_write(BIGINT, UUID, TEXT, TEXT, UUID, TEXT, UUID, TEXT, INET) TO setjoin_app, setjoin_worker;
