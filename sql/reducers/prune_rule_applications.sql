-- Cross-mailbox retention runs on the worker credential, even for idle accounts.
CREATE OR REPLACE FUNCTION public.prune_rule_applications(p_batch_size integer DEFAULT 5000)
RETURNS integer LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_deleted integer;
BEGIN
    PERFORM public.work_queue_require_worker();
    IF p_batch_size IS NULL OR p_batch_size NOT BETWEEN 1 AND 5000 THEN
        RAISE EXCEPTION 'rule application prune batch must be between 1 and 5000'
            USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments","param":"p_batch_size"}';
    END IF;
    WITH expired AS (
        SELECT mailbox_id, id FROM public.rule_applications
         WHERE applied_at <= now() - interval '168 hours'
         ORDER BY applied_at, id LIMIT p_batch_size FOR UPDATE SKIP LOCKED
    )
    DELETE FROM public.rule_applications a USING expired e
     WHERE a.id = e.id AND a.mailbox_id = e.mailbox_id;
    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    RETURN v_deleted;
END;
$$;

REVOKE ALL ON FUNCTION public.prune_rule_applications(integer) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.prune_rule_applications(integer) TO setjoin_worker;
