-- #756.19. Run only on the CLI's isolated synthetic predecessor, after
-- the V005 sentinels. The report belongs to a separate rolled-back control.
BEGIN;
SET LOCAL search_path = pg_catalog, public;
SET LOCAL lock_timeout = '2s';
DO $fixture$
BEGIN
    IF current_database() !~ '^(gofree_[a-zA-Z0-9_]+|[a-zA-Z0-9_]+_test)$'
       OR current_user <> session_user
       OR current_user IN ('setjoin_app','setjoin_worker','setjoin_owner')
       OR row_security_active('public.users'::regclass)
       OR row_security_active('public.identity_address_quarantine'::regclass)
       OR (SELECT array_agg(id ORDER BY id) FROM public.users)
            IS DISTINCT FROM ARRAY[70501,70502]::bigint[]
       OR (SELECT count(*) FROM public.users WHERE domain_id=70500 AND NOT enabled
            AND (id,email) IN ((70501,'first@v005.invalid'),(70502,'other@v005.invalid'))) <> 2
       OR EXISTS (SELECT FROM public.identity_address_quarantine)
       OR NOT EXISTS (SELECT FROM public.work_items WHERE kind='fixture.v005'
                       AND payload='{"fixture":true}' AND status='pending')
       OR NOT EXISTS (SELECT FROM public.identity_sources WHERE source_key='legacy:scim'
                       AND state='active' AND kind='scim')
    THEN RAISE EXCEPTION 'V006 requires the isolated V005 sentinel fixture';
    END IF;
END
$fixture$;

INSERT INTO domains (id,name,is_local) VALUES (70600,'v006.invalid',true);
INSERT INTO users (id,username,domain_id,email,display_name,enabled) VALUES
    (70601,'single',70600,'single@v006.invalid','One',true),
    (70602,'held',70600,'held@v006.invalid','Two',true);
INSERT INTO mailboxes (id,user_id,domain_id,email,display_name,type,is_primary)
SELECT id+10,id,domain_id,email,display_name,'personal',true FROM users
 WHERE domain_id=70600 AND id IN (70601,70602);

\if :historical
-- V005 historical control only. Keep the application, workers and unrelated
-- identities out of the transaction that recreates the pre-admission overlap.
LOCK TABLE public.users IN ACCESS EXCLUSIVE MODE;
DO $history_guard$
BEGIN
    IF (SELECT array_agg(version ORDER BY version) FROM public.schema_migrations)
           IS DISTINCT FROM ARRAY[1,2,3,4,5]
       OR EXISTS (SELECT FROM pg_stat_activity WHERE datname=current_database()
                   AND backend_type='client backend' AND pid<>pg_backend_pid()
                   AND usename IN ('setjoin_worker','setjoin_app'))
       OR (SELECT array_agg(id ORDER BY id) FROM public.users WHERE enabled)
           IS DISTINCT FROM ARRAY[70601,70602]::bigint[]
       OR EXISTS (SELECT FROM public.aliases)
       OR NOT EXISTS (SELECT FROM pg_trigger WHERE tgrelid='public.users'::regclass
                       AND tgname='trg_identity_address_admission_users' AND tgenabled='O')
    THEN RAISE EXCEPTION 'V006 historical report requires a private V005 sample';
    END IF;
END
$history_guard$;

-- Same isolated setup as the historical identity_address_admission.pg.
ALTER TABLE public.users DISABLE TRIGGER trg_identity_address_admission_users;
UPDATE public.users SET ad_upn='held@v006.invalid'
 WHERE id=70601 AND domain_id=70600 AND email='single@v006.invalid';
ALTER TABLE public.users ENABLE TRIGGER trg_identity_address_admission_users;

DO $history$
DECLARE
    report record;
    guest_id bigint;
BEGIN
    IF identity_address_claim_count('held@v006.invalid') <> 2
       OR EXISTS (SELECT FROM resolve_identity('held@v006.invalid'))
    THEN RAISE EXCEPTION 'ambiguous historical address must not resolve';
    END IF;
    SELECT * INTO STRICT report FROM public.identity_address_overlap_backfill();
    IF report.quarantined_address IS DISTINCT FROM 'held@v006.invalid'
       OR report.owner_ids IS DISTINCT FROM ARRAY[70601,70602]::bigint[]
       OR report.action IS DISTINCT FROM 'quarantined'
       OR NOT EXISTS (SELECT FROM public.identity_address_quarantine
                       WHERE address='held@v006.invalid' AND owners=report.owner_ids
                         AND reason='cross_person_overlap')
       OR (SELECT count(*) FROM public.identity_address_quarantine) <> 1
    THEN RAISE EXCEPTION 'historical report does not match both owners';
    END IF;
    IF (SELECT count(*) FROM public.identity_address_overlap_backfill()) <> 0 THEN
        RAISE EXCEPTION 'historical report did not converge';
    END IF;

    guest_id := (provision_account(
        p_email=>'guest@partner.v006.invalid', p_guest=>true, p_invited_by=>70601
    )->>'user_id')::bigint;
    INSERT INTO public.domains(name,is_local) VALUES ('partner.v006.invalid',true);
    BEGIN
        PERFORM public.scim_upsert_user('v006-legacy','guest@partner.v006.invalid',
            'No conversion',NULL,NULL,NULL,NULL,NULL,NULL,true,false);
        RAISE EXCEPTION 'historical SCIM accepted a guest collision';
    EXCEPTION WHEN SQLSTATE 'BZ221' THEN NULL;
    END;
    IF NOT EXISTS (SELECT FROM public.guest_accounts WHERE user_id=guest_id
                    AND invited_by=70601 AND status='invited')
       OR EXISTS (SELECT FROM public.mailboxes WHERE user_id=guest_id)
       OR EXISTS (SELECT FROM public.user_identity_links WHERE user_id=guest_id)
    THEN RAISE EXCEPTION 'historical SCIM changed the guest';
    END IF;
END
$history$;
ROLLBACK;
\else
-- Single claimant, pending operator release. The real upgrade may neither
-- remove this fact nor quarantine the neighboring unambiguous address.
INSERT INTO public.identity_address_quarantine(address,owners,reason)
VALUES ('held@v006.invalid',ARRAY[70601,70602]::bigint[],'cross_person_overlap');
COMMIT;
\endif
