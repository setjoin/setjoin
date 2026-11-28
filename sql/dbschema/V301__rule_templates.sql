-- V301__rule_templates.sql — Fix #267: add rule_templates and
-- rule_template_visibility to the active schema (replaces archived
-- 032_rule_templates.sql whose expression PRIMARY KEY was invalid SQL;
-- uses an expression UNIQUE INDEX instead), enforce FORCE RLS on
-- rule_template_visibility for setjoin_app, and seed built-in system templates.

BEGIN;

CREATE TABLE IF NOT EXISTS public.rule_templates (
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT NOT NULL,
    description TEXT,
    category    TEXT NOT NULL DEFAULT 'general'
                    CHECK (category IN ('forwarding','organization','automation','security','general')),
    conditions  JSONB NOT NULL DEFAULT '[]',
    actions     JSONB NOT NULL DEFAULT '[]',
    parameters  JSONB NOT NULL DEFAULT '[]',
    is_system   BOOLEAN NOT NULL DEFAULT FALSE,
    enabled     BOOLEAN NOT NULL DEFAULT TRUE,
    sort_order  INTEGER NOT NULL DEFAULT 0,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS templates_category_idx
    ON public.rule_templates (category, enabled, sort_order);

-- Per-user visibility override. NULL user_id = global override.
CREATE TABLE IF NOT EXISTS public.rule_template_visibility (
    template_id BIGINT NOT NULL REFERENCES public.rule_templates(id) ON DELETE CASCADE,
    user_id     BIGINT REFERENCES public.users(id) ON DELETE CASCADE,
    hidden      BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE UNIQUE INDEX IF NOT EXISTS rule_template_visibility_unique_idx
    ON public.rule_template_visibility (template_id, (COALESCE(user_id, -1)));

-- Native FORCE RLS on user-scoped visibility overrides:
-- Regular setjoin_app users can only read global overrides (user_id IS NULL) and
-- their own rows. Active template admins (console/pipeline grants) can read and
-- manage overrides across users via the V114 worker-owned DEFINER helper
-- `drive_has_admin_perm` (avoids migration/reducer load-order coupling and
-- avoids FORCE-starving setjoin_app on admin_role_assignments).
ALTER TABLE public.rule_template_visibility ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.rule_template_visibility FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rule_template_visibility_app_select ON public.rule_template_visibility;
CREATE POLICY rule_template_visibility_app_select ON public.rule_template_visibility
    FOR SELECT TO setjoin_app
    USING (
        user_id IS NULL
        OR user_id = NULLIF(current_setting('app.current_user_id', true), '')::bigint
        OR public.drive_has_admin_perm((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), '*')
        OR public.drive_has_admin_perm((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), 'domains.read')
        OR public.drive_has_admin_perm((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), 'queue.read')
        OR public.drive_has_admin_perm((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), 'reports.read')
        OR public.drive_has_admin_perm((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), 'mail.pipeline')
        OR public.drive_has_admin_perm((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), 'mail.security')
    );
DROP POLICY IF EXISTS rule_template_visibility_app_admin_write ON public.rule_template_visibility;
CREATE POLICY rule_template_visibility_app_admin_write ON public.rule_template_visibility
    FOR ALL TO setjoin_app
    USING (
        public.drive_has_admin_perm((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), '*')
        OR public.drive_has_admin_perm((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), 'mail.pipeline')
    )
    WITH CHECK (
        public.drive_has_admin_perm((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), '*')
        OR public.drive_has_admin_perm((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), 'mail.pipeline')
    );

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON public.rule_templates, public.rule_template_visibility TO setjoin_app;
    GRANT USAGE, SELECT ON SEQUENCE public.rule_templates_id_seq TO setjoin_app;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_worker') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON public.rule_templates, public.rule_template_visibility TO setjoin_worker;
    GRANT USAGE, SELECT ON SEQUENCE public.rule_templates_id_seq TO setjoin_worker;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_owner') THEN
    GRANT ALL ON public.rule_templates, public.rule_template_visibility TO setjoin_owner;
    GRANT ALL ON SEQUENCE public.rule_templates_id_seq TO setjoin_owner;
  END IF;
END $$;

-- Idempotently seed built-in system templates from archived 032_rule_templates.sql.
INSERT INTO public.rule_templates (name, description, category, conditions, actions, parameters, is_system, sort_order)
SELECT v.name, v.description, v.category, v.conditions, v.actions, v.parameters, TRUE, v.sort_order
FROM (VALUES
  ('Auto-forward all mail',
   'Forward every incoming message to another email address.',
   'forwarding',
   '[]'::jsonb,
   '[{"type":"forward_to"}]'::jsonb,
   '[{"key":"address","label":"Forward to","type":"email","required":true}]'::jsonb,
   1),
  ('Forward non-spam only',
   'Forward incoming mail, but skip messages marked as spam.',
   'forwarding',
   '[{"field":"spam_score","op":"lt","value":"5.0"}]'::jsonb,
   '[{"type":"forward_to"}]'::jsonb,
   '[{"key":"address","label":"Forward to","type":"email","required":true}]'::jsonb,
   2),
  ('Forward & keep copy',
   'Forward a copy and keep the original in your Inbox.',
   'forwarding',
   '[]'::jsonb,
   '[{"type":"forward_to"},{"type":"categorize","params":{"category":"Forwarded"}}]'::jsonb,
   '[{"key":"address","label":"Forward to","type":"email","required":true}]'::jsonb,
   3),
  ('Forward only (skip inbox)',
   'Forward all mail and do not keep a local copy.',
   'forwarding',
   '[]'::jsonb,
   '[{"type":"forward_to"},{"type":"discard"}]'::jsonb,
   '[{"key":"address","label":"Forward to","type":"email","required":true}]'::jsonb,
   4),
  ('Smart Mute',
   'When a muted conversation gets new replies, skip your Inbox unless you are in the To or Cc line.',
   'automation',
   '[]'::jsonb,
   '[{"type":"mute_thread"}]'::jsonb,
   '[]'::jsonb,
   5),
  ('Auto-archive from sender',
   'Automatically archive messages from a specific sender.',
   'organization',
   '[{"field":"from_addr","op":"eq"}]'::jsonb,
   '[{"type":"move_to","params":{"role":"archive"}}]'::jsonb,
   '[{"key":"sender","label":"Sender email","type":"email","required":true}]'::jsonb,
   6),
  ('Auto-label by sender',
   'Apply a label to all messages from a specific sender.',
   'organization',
   '[{"field":"from_addr","op":"eq"}]'::jsonb,
   '[{"type":"categorize"}]'::jsonb,
   '[{"key":"sender","label":"Sender email","type":"email","required":true},{"key":"label","label":"Label name","type":"text","required":true}]'::jsonb,
   7),
  ('Move to Trash from sender',
   'Move all messages from a specific sender directly to Trash.',
   'organization',
   '[{"field":"from_addr","op":"eq"}]'::jsonb,
   '[{"type":"move_to","params":{"role":"trash"}}]'::jsonb,
   '[{"key":"sender","label":"Sender email","type":"email","required":true}]'::jsonb,
   8),
  ('Auto-delete spam',
   'Automatically discard messages with a high spam score.',
   'security',
   '[{"field":"spam_score","op":"gte","value":"7.0"}]'::jsonb,
   '[{"type":"discard"}]'::jsonb,
   '[]'::jsonb,
   9),
  ('Mark newsletters as read',
   'Mark all mail containing certain keywords as read and label them.',
   'general',
   '[{"field":"subject","op":"contains"}]'::jsonb,
   '[{"type":"mark_read"},{"type":"categorize"}]'::jsonb,
   '[{"key":"keyword","label":"Subject contains","type":"text","required":true},{"key":"label","label":"Label name","type":"text","required":true}]'::jsonb,
   10)
) AS v(name, description, category, conditions, actions, parameters, sort_order)
WHERE NOT EXISTS (
    SELECT 1 FROM public.rule_templates rt
     WHERE rt.is_system = TRUE AND rt.name = v.name
);

INSERT INTO public.schema_migrations (version, applied_at) VALUES (301, now())
    ON CONFLICT (version) DO NOTHING;

COMMIT;
