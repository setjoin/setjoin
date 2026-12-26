CREATE OR REPLACE FUNCTION public.trg_mailbox_primary_enforce() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, public
    AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    IF OLD.user_id IS NOT NULL AND OLD.is_primary THEN
      IF NOT EXISTS (
        SELECT 1 FROM public.mailboxes
        WHERE user_id = OLD.user_id AND is_primary AND id != OLD.id
      ) THEN
        RAISE EXCEPTION 'User % must have at least one primary mailbox; reassign before deleting', OLD.user_id
          USING ERRCODE = 'BZ013', HINT = jsonb_build_object('type', 'must_set_primary', 'user_id', OLD.user_id)::TEXT;
      END IF;
    END IF;
    RETURN OLD;
  ELSIF TG_OP IN ('INSERT', 'UPDATE') THEN
    IF NEW.user_id IS NOT NULL THEN
      IF NOT EXISTS (
        SELECT 1 FROM public.mailboxes
        WHERE user_id = NEW.user_id AND id != COALESCE(NEW.id, 0) AND is_primary
      ) AND NOT NEW.is_primary THEN
        RAISE EXCEPTION 'User % has no primary mailbox; set is_primary = TRUE on one mailbox', NEW.user_id
          USING ERRCODE = 'BZ014', HINT = jsonb_build_object('type', 'no_primary', 'user_id', NEW.user_id)::TEXT;
      END IF;
    END IF;
    RETURN NEW;
  END IF;
  RETURN NULL;
END;
$$;
