-- V020: retain the baseline signature and bind every application object explicitly.
CREATE OR REPLACE FUNCTION public.journal_task_change() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    PERFORM public.journal_op(OLD.mailbox_id, 'Task', OLD.id, 'DELETE');
  ELSE
    PERFORM public.journal_op(NEW.mailbox_id, 'Task', NEW.id, TG_OP);
  END IF;
  RETURN NULL;
END;
$$ SET search_path = pg_catalog, public;
