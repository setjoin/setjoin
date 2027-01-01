SELECT CASE
       WHEN $16::text[] IS NOT NULL AND EXISTS (
           SELECT FROM unnest(policy.reason_required_areas) AS required(area)
           -- Match Rust trim and ASCII case folding even under another database locale.
            WHERE area IS NULL OR lower(btrim(area,
                U&'\0009\000A\000B\000C\000D\0020\0085\00A0\1680\2000\2001\2002\2003' ||
                U&'\2004\2005\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000'
            ) COLLATE "C") = ANY($16)
       ) THEN NULL
       ELSE public.agent_admin_audit_query(
           $1, $2, $3, $4::text::uuid, $5, $6, $7, $8::text::timestamptz,
           $9::text::timestamptz, $10, $11, $12
       )::text END
  FROM public.audit_policy policy
 WHERE policy.id = 1
   AND (
       SELECT bool_and(COALESCE(ra.domain_override, rg.domain_scope) IS NULL)
          AND CASE WHEN $13::boolean
                   THEN bool_or(k.perm IS NOT NULL AND ra.scope_type IS NULL)
                   ELSE bool_and(COALESCE(
                       ra.scope_type = 'ou' AND btrim(dept.path) <> ''
                       AND CASE k.perm
                           WHEN 'audit.read' THEN dept.id = ANY($14::bigint[])
                           WHEN 'audit.export' THEN dept.id = ANY($15::bigint[])
                           ELSE FALSE
                       END, FALSE
                   )) FILTER (WHERE k.perm IS NOT NULL)
              END
         FROM public.admin_role_assignments ra
         JOIN public.admin_role_groups rg ON rg.id = ra.role_group_id
         LEFT JOIN public.departments dept ON ra.scope_type = 'ou' AND dept.id = ra.scope_id
         LEFT JOIN unnest($2::text[]) AS k(perm) ON k.perm = ANY(rg.permissions)
        WHERE ra.user_id = $1
          AND (ra.expires_at IS NULL OR ra.expires_at > now())
          AND public.admin_assignment_active(ra.eligible, ra.activated_until)
   )
   AND ($13 OR $4::text IS NULL OR EXISTS (
       SELECT FROM public.agent_grants g
        WHERE g.id = $4::text::uuid AND public.admin_can_reach_perm($1, g.user_id, $2)
   ))
