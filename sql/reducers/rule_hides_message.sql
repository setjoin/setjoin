-- Compare the exact same folder/role names as apply_action.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_hides_message(p_actions jsonb)
RETURNS boolean LANGUAGE sql IMMUTABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1 FROM jsonb_array_elements(p_actions) a
         WHERE a->>'type' IN ('archive','delete','discard','mute_thread')
            OR (a->>'type' = 'move_to'
                AND (a->'params'->>'folder' <> 'Inbox' OR a->'params'->>'role' <> 'Inbox'))
    );
$$;

REVOKE ALL ON FUNCTION public.rule_hides_message(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_hides_message(jsonb) TO setjoin_app, setjoin_worker;
