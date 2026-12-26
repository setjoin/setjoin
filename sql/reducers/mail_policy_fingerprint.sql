CREATE OR REPLACE FUNCTION public.mail_policy_fingerprint(
  p_mailbox_id bigint
) RETURNS text LANGUAGE sql STABLE SECURITY INVOKER
SET timezone = 'UTC' SET search_path = pg_catalog, public AS $$
SELECT encode(sha256(convert_to(jsonb_build_array(
  current_setting('app.skip_rules',true) IS NOT DISTINCT FROM 'true',
  current_setting('app.skip_dlp',true) IS NOT DISTINCT FROM 'true',
  (SELECT jsonb_agg(to_jsonb(f) ORDER BY f.key) FROM public.feature_toggles f
    WHERE f.key IN ('feature.dlp','approval.mail_external')),
  (SELECT jsonb_agg(to_jsonb(dp) ORDER BY dp.priority,dp.id)
     FROM public.dlp_policies dp WHERE dp.enabled
       AND (dp.domain_id IS NULL OR dp.domain_id=mb.domain_id)
       AND (dp.applies_to_all OR EXISTS (SELECT 1 FROM public.dlp_policy_targets t
         WHERE t.policy_id=dp.id AND t.mailbox_id=p_mailbox_id))),
  (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.priority,r.id) FROM public.rules r
    WHERE r.enabled AND r.is_transport_rule AND r.run_on IN ('server','both')),
  (SELECT jsonb_agg(to_jsonb(a) ORDER BY a.priority,a.id) FROM public.approval_policies a
    WHERE a.enabled AND a.consumer_type='mail.external_send')
)::text,'UTF8')), 'hex')
FROM public.mailboxes mb WHERE mb.id=p_mailbox_id
$$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.mail_policy_fingerprint(bigint) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_policy_fingerprint(bigint) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_policy_fingerprint(bigint) TO setjoin_worker;
