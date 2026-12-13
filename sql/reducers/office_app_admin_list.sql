CREATE OR REPLACE FUNCTION office_app_admin_list(p_user_id bigint)
RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE
  v_provider jsonb;
BEGIN
  IF NOT (public.drive_has_admin_perm(p_user_id,'apps.view')
          OR public.drive_has_admin_perm(p_user_id,'apps.manage')) THEN
    RAISE EXCEPTION 'application management forbidden' USING ERRCODE='BZ323';
  END IF;
  SELECT jsonb_build_object('providerId',p.provider_id,'generation',p.generation,
      'ready',p.route_state IN ('connected_inactive','fenced'),'state',p.route_state,
      'remedy',CASE WHEN p.route_state IN ('connected_inactive','fenced') THEN NULL
        ELSE 'Configure an inactive Office provider under Admin > System > Office' END)
    INTO v_provider
    FROM public.office_provider_policies p
   WHERE p.provider_id='collabora' AND p.removed_at IS NULL;
  -- Managed Collabora CODE delivery is retired (ARCH-042); never advertise
  -- install or recovery actions while preserving historical revisions/ops.
  RETURN jsonb_build_object(
    'app',jsonb_build_object(
      'appId','collabora-code','name','Collabora CODE','channel','test',
      'allowedActions','[]'::jsonb,'providerReadiness',v_provider,
      'managedDeliveryEnabled',false),
    'revisions',COALESCE((SELECT jsonb_agg(jsonb_build_object(
      'revisionId',r.id::text,'revision',r.revision,'providerId',r.provider_id,
      'state',r.state,'imageReference',r.image_reference,'imageDigest',r.image_digest,
      'artifactReceipt',r.artifact_receipt,'runtimeConfig',r.runtime_config,
      'createdAt',r.created_at,'updatedAt',r.updated_at) ORDER BY r.revision DESC)
      FROM public.office_app_revisions r),'[]'::jsonb),
    'operations',COALESCE((SELECT jsonb_agg(jsonb_build_object(
      'operationId',o.id::text,'kind',o.kind,'state',o.state,
      'stateGeneration',o.state_generation,'phase',o.phase,'progress',o.progress,
      'error',o.error,'providerId',o.request->>'providerId',
      'allowedActions','[]'::jsonb,
      'recovery',NULL,
      'createdAt',o.created_at,'updatedAt',o.updated_at) ORDER BY o.created_at DESC)
      FROM public.office_app_operations o
      WHERE o.created_at>statement_timestamp()-interval '30 days'),'[]'::jsonb));
END;
$$;
SELECT apply_worker_ownership('office_app_admin_list(bigint)'::regprocedure);
