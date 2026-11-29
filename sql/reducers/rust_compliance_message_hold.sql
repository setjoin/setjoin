-- Litigation hold/release plus mandatory core audit in one atomic transaction (#218).
-- Organization-wide verified grants are admitted at the HTTP boundary. This
-- function runs only on the explicitly configured worker credential. Both UPDATE
-- failures and audit_write failures propagate and roll back the transaction.
CREATE OR REPLACE FUNCTION rust_compliance_message_hold(
 p_actor bigint,p_ids bigint[],p_on boolean,p_ip text
) RETURNS bigint[] LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE v_ids bigint[] := '{}'::bigint[];
BEGIN
 IF p_actor IS NULL OR p_actor<=0 THEN RETURN v_ids; END IF;
 WITH changed AS (
  UPDATE messages SET held=p_on
  WHERE id=ANY(p_ids) AND held=NOT p_on AND p_actor>0 RETURNING id
 ) SELECT COALESCE(array_agg(id),'{}'::bigint[]) INTO v_ids FROM changed;
 PERFORM audit_write(p_actor,CASE WHEN p_on THEN 'ediscovery_hold' ELSE 'ediscovery_release' END,
  'message',NULL,COALESCE(to_jsonb(p_ids),'null'::jsonb),NULL,NULLIF(p_ip,'')::inet,'','core');
 RETURN v_ids;
END;
$$;

-- Partition-safe hold/release returning (id, received_at) references for S3 object-lock lookup.
CREATE OR REPLACE FUNCTION rust_compliance_message_hold(
 p_actor bigint,p_ids bigint[],p_on boolean,p_ip text,p_with_refs boolean
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE v_refs jsonb := '[]'::jsonb;
BEGIN
 IF p_actor IS NULL OR p_actor<=0 THEN RETURN v_refs; END IF;
 WITH changed AS (
  UPDATE messages SET held=p_on
  WHERE id=ANY(p_ids) AND held=NOT p_on AND p_actor>0 RETURNING id,received_at
 ) SELECT COALESCE(jsonb_agg(jsonb_build_object('id',id,'received_at',received_at)),'[]'::jsonb)
 INTO v_refs FROM changed;
 PERFORM audit_write(p_actor,CASE WHEN p_on THEN 'ediscovery_hold' ELSE 'ediscovery_release' END,
  'message',NULL,COALESCE(to_jsonb(p_ids),'null'::jsonb),NULL,NULLIF(p_ip,'')::inet,'','core');
 RETURN v_refs;
END;
$$;
