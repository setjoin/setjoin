-- EmailAddressPolicyHandler.Reorder: serialized two-phase priority swap in one
-- transaction so swapping enabled policies never collides on the partial unique
-- index eap_priority_unique_idx or underflows int4 at INT_MIN (#184). Unknown
-- ids update nothing. If an unlisted enabled policy already holds a target
-- priority, phase 2 raises 23505 and the entire transaction rolls back cleanly.
-- No audit row.
CREATE OR REPLACE FUNCTION rust_admin_eap_reorder(p_order bigint[])
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE
 v_total int;
 v_count int;
BEGIN
 IF COALESCE(cardinality(p_order), 0) = 0 THEN
  RETURN;
 END IF;
 PERFORM 1 FROM email_address_policies ORDER BY id FOR UPDATE;
 SELECT count(*)::int INTO v_total FROM email_address_policies;
 SELECT count(*)::int INTO v_count FROM email_address_policies WHERE id = ANY(p_order);
 IF v_count = 0 THEN
  RETURN;
 END IF;
 WITH targets AS (
  SELECT id, row_number() OVER (ORDER BY id)::int AS ord
    FROM email_address_policies
   WHERE id = ANY(p_order)
 ),
 free_slots AS (
  SELECT tmp_prio, row_number() OVER (ORDER BY tmp_prio DESC)::int AS ord
    FROM (
     SELECT g::int AS tmp_prio
       FROM generate_series(-1, -(v_total + v_count), -1) AS g
      WHERE NOT EXISTS (SELECT 1 FROM email_address_policies e2 WHERE e2.priority = g)
      LIMIT v_count
    ) avail
 )
 UPDATE email_address_policies e
    SET priority = f.tmp_prio, updated_at = now()
   FROM targets t
   JOIN free_slots f ON f.ord = t.ord
  WHERE e.id = t.id;
 FOR i IN 1..cardinality(p_order) LOOP
  UPDATE email_address_policies SET priority = i * 10, updated_at = now() WHERE id = p_order[i];
 END LOOP;
END;
$$;
