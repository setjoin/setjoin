-- Keep the catalog change and ledger entry atomic for mailctl and psql replay.
DO $migration$
BEGIN
    DROP FUNCTION IF EXISTS
        public.fold_stored_address(text),
        public.greylist_prune(),
        public.prune_saml_assertions(),
        public.get_mailbox_delegates(bigint)
    RESTRICT;

    INSERT INTO public.schema_migrations (version, applied_at) VALUES (317, now())
    ON CONFLICT (version) DO NOTHING;
END
$migration$;
