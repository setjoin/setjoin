-- Global MAM policy upsert transaction (#217). PostgreSQL's UNIQUE(device_id, policy_key)
-- treats NULL device_id values as distinct, so a plain ON CONFLICT inserts duplicate
-- global rows. Serialize per key in deterministic order with an advisory xact lock and
-- UPDATE-then-INSERT so global policy keys never duplicate.
CREATE OR REPLACE FUNCTION public.rust_mam_global_policy_set(p_policies jsonb)
RETURNS bigint LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE v_key text; v_value text; v_count bigint;
BEGIN
 FOR v_key, v_value IN
  SELECT key, value FROM jsonb_each_text(COALESCE(p_policies,'{}'::jsonb)) ORDER BY hashtext(key), key
 LOOP
  PERFORM pg_advisory_xact_lock(hashtext('mam_global_policy'), hashtext(v_key));
  UPDATE device_policy
     SET policy_value = v_value,
         updated_at = now()
   WHERE device_id IS NULL
     AND policy_key = v_key;
  IF NOT FOUND THEN
   INSERT INTO device_policy(device_id,policy_key,policy_value,updated_at)
   VALUES(NULL,v_key,v_value,now());
  END IF;
 END LOOP;
 SELECT count(*) INTO v_count FROM device_policy WHERE device_id IS NULL;
 PERFORM public.rust_mam_notify(0, v_count, 'policy_updated');
 RETURN v_count;
END;
$$;
