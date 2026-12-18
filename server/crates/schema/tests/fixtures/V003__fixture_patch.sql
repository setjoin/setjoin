-- Test-only follow-up migration for prefix and atomic batch tests.
CREATE TABLE public.schema_fixture_followup (id integer PRIMARY KEY);
INSERT INTO public.schema_fixture_followup VALUES (3);
INSERT INTO public.schema_migrations(version) VALUES (3);
