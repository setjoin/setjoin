-- pg_database_owner confers grant authority on PG15+'s default public schema.
SELECT has_schema_privilege(current_user, 'public', 'CREATE WITH GRANT OPTION')
       AND has_schema_privilege(current_user, 'public', 'USAGE WITH GRANT OPTION'),
       (SELECT count(*) = 3 FROM pg_catalog.pg_extension
          WHERE extnamespace = 'public'::regnamespace
            AND extname IN ('pgcrypto','pg_trgm','pg_stat_statements')),
       EXISTS (SELECT FROM pg_catalog.pg_class
                WHERE oid = 'public.schema_migrations'::regclass AND relkind = 'r'
                  AND relowner = current_user::regrole)
       AND NOT EXISTS (
           SELECT FROM (
               SELECT 'pg_class'::regclass AS classid, oid, relowner AS owner
                 FROM pg_catalog.pg_class
                WHERE relnamespace = 'public'::regnamespace
                  AND relkind IN ('r','p','S','v','m','f')
               UNION ALL
               SELECT 'pg_proc'::regclass, oid, proowner
                 FROM pg_catalog.pg_proc WHERE pronamespace = 'public'::regnamespace
           ) AS object
           WHERE owner NOT IN (current_user::regrole, 'setjoin_worker'::regrole)
             AND NOT EXISTS (SELECT FROM pg_catalog.pg_depend d
                       WHERE d.classid = object.classid AND d.objid = object.oid AND d.deptype = 'e')
       ),
       pg_has_role('setjoin_owner', 'setjoin_worker', 'USAGE')
       AND pg_has_role('setjoin_owner', 'setjoin_worker', 'SET')
       AND NOT pg_has_role('setjoin_app', 'setjoin_worker', 'MEMBER')
       AND NOT pg_has_role('setjoin_app', 'setjoin_owner', 'MEMBER')
       AND NOT pg_has_role('setjoin_worker', 'setjoin_owner', 'MEMBER')
       AND NOT has_schema_privilege('setjoin_app', 'public', 'CREATE')
