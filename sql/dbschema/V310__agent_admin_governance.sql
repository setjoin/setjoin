-- ═════════════════════════════════════════════════════════════════════════════
-- V310__agent_admin_governance.sql — Admin Portal Agent Access governance &
-- org-wide audit export indexes/retention posture (Issue #727, ARCH-039).
--
--   1. Adds `audit_retention_days` (default 365 days; 0 = unlimited; WORM rows
--      in `agent_audit_log` remain append-only via `trg_audit_append_only`) to
--      `public.agent_org_policies`.
--   2. Adds org-wide query/export index `agent_audit_log_occurred_id_idx` on
--      `public.agent_audit_log (occurred_at DESC, id DESC)` and active-grants
--      index `agent_grants_active_created_idx` on `public.agent_grants`.
-- ═════════════════════════════════════════════════════════════════════════════

ALTER TABLE public.agent_org_policies
  ADD COLUMN IF NOT EXISTS audit_retention_days INTEGER NOT NULL DEFAULT 365
  CHECK (audit_retention_days BETWEEN 0 AND 3650);

CREATE INDEX IF NOT EXISTS agent_audit_log_occurred_id_idx
  ON public.agent_audit_log USING btree (occurred_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS agent_grants_active_created_idx
  ON public.agent_grants USING btree (created_at DESC)
  WHERE revoked_at IS NULL;

INSERT INTO public.schema_migrations (version, applied_at) VALUES (310, now())
  ON CONFLICT (version) DO NOTHING;
