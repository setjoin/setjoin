-- A bounded key keeps malformed imported addresses from exceeding the GIN
-- entry size. The candidate is checked again in full before granting trust.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_contact_addresses(p_emails jsonb)
RETURNS text[] LANGUAGE sql IMMUTABLE STRICT SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT ARRAY(
        SELECT left(lower(btrim(e->>'address')),320)
          FROM jsonb_array_elements(CASE WHEN jsonb_typeof(p_emails) = 'array'
                                       THEN p_emails ELSE '[]'::jsonb END) e
         WHERE NULLIF(btrim(e->>'address'),'') IS NOT NULL
    );
$$;

REVOKE ALL ON FUNCTION public.rule_contact_addresses(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_contact_addresses(jsonb) TO setjoin_app, setjoin_worker;
