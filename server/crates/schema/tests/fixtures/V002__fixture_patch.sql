-- Test-only first forward migration.
CREATE TABLE public.schema_fixture_patch (id integer PRIMARY KEY);
INSERT INTO public.schema_fixture_patch VALUES (2);
INSERT INTO public.schema_migrations(version) VALUES (2);
