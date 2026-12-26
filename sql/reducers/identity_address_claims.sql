-- V020: retain the baseline signature and bind every application object explicitly.
CREATE OR REPLACE FUNCTION public.identity_address_claims(p_address text) RETURNS TABLE(user_id bigint)
    LANGUAGE sql STABLE
    SET search_path = pg_catalog, public
    AS $$
  SELECT u.id
    FROM public.users u
   WHERE u.enabled = TRUE
     AND (
       lower(u.email) = lower(p_address)
       OR lower(u.ad_upn) = lower(p_address)
       OR EXISTS (
         SELECT 1 FROM public.aliases a
         JOIN public.mailboxes m ON m.id = a.mailbox_id
         WHERE m.user_id = u.id AND lower(a.email) = lower(p_address)
       )
     )
$$;

CREATE OR REPLACE FUNCTION public.identity_address_claim_count(p_address text) RETURNS bigint
    LANGUAGE sql STABLE
    SET search_path = pg_catalog, public
    AS $$
  SELECT count(*)::bigint FROM public.identity_address_claims(p_address)
$$;
