-- The adapter runs a separate ordered mailbox lock statement for the whole
-- batch before locking any job. The mailctl fixture also prepares this file
-- directly, so enforce the same dependency for that single-mailbox caller.
WITH locked_mailbox AS MATERIALIZED (
  SELECT m.id,m.domain_id,m.user_id,m.enabled
  FROM public.mailboxes m
  WHERE m.id=$2 AND m.domain_id=$3 AND m.user_id=$4 AND m.enabled
  FOR UPDATE OF m
)
SELECT (j.progress->'ewsFenceV2')::text FROM public.migration_jobs j
JOIN locked_mailbox m ON m.id=j.target_mailbox_id AND m.user_id=j.user_id
JOIN public.users u ON u.id=m.user_id AND u.domain_id=m.domain_id
JOIN public.migration_source_instances i ON i.job_id=j.id AND i.source_type='ews'
WHERE j.id=$1 AND j.target_mailbox_id=$2 AND m.domain_id=$3 AND j.user_id=$4
  AND j.status = 'completed' AND j.source_type = 'ews' AND m.enabled
  AND u.enabled AND public.mailbox_lifecycle_access_allowed(m.id)
  AND NOT EXISTS (SELECT 1 FROM public.migration_jobs newer
    WHERE newer.target_mailbox_id=m.id AND newer.id>j.id AND newer.progress ? 'ewsFenceV2')
  AND pg_catalog.jsonb_typeof(j.progress)='object'
FOR UPDATE OF j
