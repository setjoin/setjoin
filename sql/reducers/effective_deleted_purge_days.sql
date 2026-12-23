-- #922. The configured mailbox value is authoritative, including zero.
-- NULL as a result means unknown, never a deletion default. No data access.
CREATE OR REPLACE FUNCTION public.effective_deleted_purge_days(
    p_mailbox_days integer, p_global_value jsonb, p_encrypted boolean
) RETURNS integer
LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_text text;
    v_days numeric;
BEGIN
    IF p_mailbox_days IS NOT NULL THEN
        RETURN CASE WHEN p_mailbox_days >= 0 THEN p_mailbox_days END;
    END IF;
    IF p_encrypted IS DISTINCT FROM false THEN
        RETURN NULL;
    END IF;

    CASE jsonb_typeof(p_global_value)
        WHEN 'number' THEN
            v_days := p_global_value::numeric;
        WHEN 'string' THEN
            v_text := p_global_value #>> '{}';
            IF v_text COLLATE "C" !~ '^[0-9]+$' THEN
                RETURN NULL;
            END IF;
            v_text := ltrim(v_text, '0');
            IF v_text = '' THEN
                RETURN 0;
            ELSIF length(v_text) > 10 THEN
                RETURN NULL;
            END IF;
            v_days := v_text::numeric;
        ELSE
            RETURN NULL;
    END CASE;
    IF v_days BETWEEN 0 AND 2147483647 AND trunc(v_days) = v_days THEN
        RETURN v_days::integer;
    END IF;
    RETURN NULL;
END;
$$;

REVOKE ALL ON FUNCTION public.effective_deleted_purge_days(integer,jsonb,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.effective_deleted_purge_days(integer,jsonb,boolean) TO setjoin_app, setjoin_worker;
