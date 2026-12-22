-- Litigation hold/release plus mandatory core audit in one atomic transaction (#218).
-- Organization-wide verified grants are admitted at the HTTP boundary. The
-- service calls this invoker on its explicitly configured worker credential. Both UPDATE
-- failures and audit_write failures propagate and roll back the transaction.
-- Return (id, received_at) for every changed row to support object lock.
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
