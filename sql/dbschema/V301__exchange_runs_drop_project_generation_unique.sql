-- V301__exchange_runs_drop_project_generation_unique.sql — Fix #216:
-- exchange_assessment_runs.generation is a per-run optimistic-concurrency
-- counter incremented independently by transition, decision, artifact commit,
-- and deletion reducers. Project-wide UNIQUE (project_id, generation) collided
-- whenever an older run incremented onto a generation already held by a newer
-- run in the same project (transition_generation_clash -> 500).

BEGIN;

ALTER TABLE public.exchange_assessment_runs
  DROP CONSTRAINT IF EXISTS exchange_assessment_runs_project_id_generation_key;

INSERT INTO public.schema_migrations (version, applied_at) VALUES (301, now())
  ON CONFLICT (version) DO NOTHING;

COMMIT;
