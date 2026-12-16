-- The caller validates the entire program first. As in delivery, an individual
-- message whose text cannot be converted to a number is a nonmatch. Do not
-- catch invalid patterns, timeouts or failures in the protection lookups.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_replay_match(
    p_message record, p_conditions jsonb, p_protected boolean
) RETURNS boolean LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    RETURN public.rule_conditions_match(p_message, p_conditions, p_protected);
EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range THEN
    RETURN false;
END;
$$;

REVOKE ALL ON FUNCTION public.rule_replay_match(record,jsonb,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_replay_match(record,jsonb,boolean) TO setjoin_app, setjoin_worker;
