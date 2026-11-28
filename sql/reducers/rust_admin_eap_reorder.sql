-- EmailAddressPolicyHandler.Reorder: two-phase priority swap in one transaction
-- so swapping two enabled policies never collides on the partial unique index
-- eap_priority_unique_idx (#184). Unknown ids update nothing. If an unlisted
-- enabled policy already holds a target priority, phase 2 raises 23505 and the
-- entire transaction rolls back cleanly. No audit row.
CREATE OR REPLACE FUNCTION rust_admin_eap_reorder(p_order bigint[])
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE
 v_min int;
BEGIN
 IF COALESCE(cardinality(p_order), 0) = 0 THEN
  RETURN;
 END IF;
 SELECT LEAST(0, COALESCE(MIN(priority), 0)) INTO v_min FROM email_address_policies;
 UPDATE email_address_policies e
    SET priority = v_min - s.ord, updated_at = now()
   FROM (
    SELECT id, row_number() OVER (ORDER BY id)::int AS ord
      FROM (SELECT DISTINCT unnest(p_order) AS id) d
   ) s
  WHERE e.id = s.id;
 FOR i IN 1..cardinality(p_order) LOOP
  UPDATE email_address_policies SET priority = i * 10, updated_at = now() WHERE id = p_order[i];
 END LOOP;
END;
$$;
