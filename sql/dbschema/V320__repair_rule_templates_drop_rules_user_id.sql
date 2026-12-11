DO $migration$
BEGIN
    -- Match the lock order of mailbox-scoped rule writers.
    LOCK TABLE public.mailboxes IN ACCESS EXCLUSIVE MODE;
    LOCK TABLE public.rules IN ACCESS EXCLUSIVE MODE;

    IF EXISTS (SELECT 1 FROM public.schema_migrations WHERE version = 320) THEN
        IF EXISTS (
            SELECT 1 FROM pg_catalog.pg_attribute
            WHERE attrelid = 'public.rules'::regclass AND attname = 'user_id' AND NOT attisdropped
        ) THEN
            RAISE EXCEPTION 'V320 is recorded but the retired rules user column still exists';
        END IF;
        IF NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_constraint
            WHERE conrelid = 'public.rules'::regclass AND conname = 'rules_scope_shape_chk'
              AND contype = 'c' AND convalidated
              AND pg_catalog.pg_get_expr(conbin, conrelid) =
                  '((is_transport_rule AND (mailbox_id IS NULL)) OR ((NOT is_transport_rule) AND (mailbox_id IS NOT NULL)))'
        ) THEN
            RAISE EXCEPTION 'V320 is recorded but the validated rules scope constraint is missing or incorrect';
        END IF;
        RETURN;
    END IF;

    UPDATE public.rule_templates AS t
    SET description = COALESCE(v.description, t.description),
        conditions = v.conditions,
        actions = v.actions,
        parameters = v.parameters
    FROM (VALUES
        ('Auto-forward all mail', NULL,
         '[]'::jsonb,
         '[{"type":"forward_to","params":{"address":"{{address}}"}}]'::jsonb,
         '[{"key":"address","label":"Forward to","type":"email","required":true}]'::jsonb),
        ('Forward non-spam only', NULL,
         '[{"field":"spam_score","op":"lt","value":"5.0"}]'::jsonb,
         '[{"type":"forward_to","params":{"address":"{{address}}"}}]'::jsonb,
         '[{"key":"address","label":"Forward to","type":"email","required":true}]'::jsonb),
        ('Forward & keep copy', NULL,
         '[]'::jsonb,
         '[{"type":"forward_to","params":{"address":"{{address}}"}},{"type":"categorize","params":{"category":"Forwarded"}}]'::jsonb,
         '[{"key":"address","label":"Forward to","type":"email","required":true}]'::jsonb),
        ('Forward only (skip inbox)', NULL,
         '[]'::jsonb,
         '[{"type":"forward_to","params":{"address":"{{address}}"}},{"type":"discard"}]'::jsonb,
         '[{"key":"address","label":"Forward to","type":"email","required":true}]'::jsonb),
        ('Smart Mute',
         'Mute conversations from a mailing list so replies skip your Inbox unless your address is in the To or Cc line.',
         '{"operator":"AND","conditions":[{"field":"list_id","op":"equals","value":"{{list_id}}"},{"operator":"NOT","conditions":[{"field":"to_or_cc","op":"equals","value":"{{my_address}}"}]}]}'::jsonb,
         '[{"type":"mute_thread"}]'::jsonb,
         '[{"key":"list_id","label":"Mailing list ID","type":"text","required":true},{"key":"my_address","label":"Your email address","type":"email","required":true}]'::jsonb),
        ('Auto-archive from sender', NULL,
         '[{"field":"from_addr","op":"equals","value":"{{sender}}"}]'::jsonb,
         '[{"type":"archive"}]'::jsonb,
         '[{"key":"sender","label":"Sender email","type":"email","required":true}]'::jsonb),
        ('Auto-label by sender', NULL,
         '[{"field":"from_addr","op":"equals","value":"{{sender}}"}]'::jsonb,
         '[{"type":"categorize","params":{"category":"{{label}}"}}]'::jsonb,
         '[{"key":"sender","label":"Sender email","type":"email","required":true},{"key":"label","label":"Label name","type":"text","required":true}]'::jsonb),
        ('Move to Trash from sender', NULL,
         '[{"field":"from_addr","op":"equals","value":"{{sender}}"}]'::jsonb,
         '[{"type":"delete"}]'::jsonb,
         '[{"key":"sender","label":"Sender email","type":"email","required":true}]'::jsonb),
        ('Auto-delete spam',
         'Automatically discard messages with a spam score above 7.0.',
         '[{"field":"spam_score","op":"gt","value":"7.0"}]'::jsonb,
         '[{"type":"discard"}]'::jsonb,
         '[]'::jsonb),
        ('Mark newsletters as read', NULL,
         '[{"field":"subject","op":"contains","value":"{{keyword}}"}]'::jsonb,
         '[{"type":"mark_read"},{"type":"categorize","params":{"category":"{{label}}"}}]'::jsonb,
         '[{"key":"keyword","label":"Subject contains","type":"text","required":true},{"key":"label","label":"Label name","type":"text","required":true}]'::jsonb)
    ) AS v(name, description, conditions, actions, parameters)
    WHERE t.is_system = TRUE AND t.name = v.name;

    -- Validated constraints preflight all rows, including rows hidden from the
    -- migration owner by FORCE RLS. MATCH SIMPLE skips pairs with a NULL user_id.
    ALTER TABLE public.rules ADD CONSTRAINT rules_scope_shape_chk
        CHECK ((is_transport_rule AND mailbox_id IS NULL) OR (NOT is_transport_rule AND mailbox_id IS NOT NULL));
    ALTER TABLE public.rules ADD CONSTRAINT rules_transport_no_legacy_user_chk
        CHECK (NOT is_transport_rule OR user_id IS NULL);
    ALTER TABLE public.rules DROP CONSTRAINT rules_transport_no_legacy_user_chk;

    ALTER TABLE public.mailboxes ADD CONSTRAINT mailboxes_v320_id_user_uniq UNIQUE (id, user_id);
    ALTER TABLE public.rules ADD CONSTRAINT rules_v320_mailbox_user_fkey
        FOREIGN KEY (mailbox_id, user_id) REFERENCES public.mailboxes (id, user_id);
    ALTER TABLE public.rules DROP CONSTRAINT rules_v320_mailbox_user_fkey;
    ALTER TABLE public.mailboxes DROP CONSTRAINT mailboxes_v320_id_user_uniq;

    ALTER TABLE public.rules DROP COLUMN user_id RESTRICT;
    INSERT INTO public.schema_migrations (version, applied_at) VALUES (320, now());
END
$migration$;
