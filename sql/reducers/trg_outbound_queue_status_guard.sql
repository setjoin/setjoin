-- audit: EXEMPT enforces outbound evidence retention, no mailbox mutation.
-- The owner performs explicit maintenance. Neither runtime role may erase
-- a live or uncertain delivery, including legacy rows without claim metadata.
CREATE OR REPLACE FUNCTION public.trg_outbound_queue_status_guard()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_maintenance boolean := pg_catalog.pg_has_role(current_user, 'setjoin_owner', 'USAGE');
  v_block boolean;
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.status IN ('sending','uncertain') AND NOT v_maintenance THEN
      RAISE EXCEPTION 'Cannot insert % queue item %', NEW.status, NEW.id
        USING ERRCODE = 'BZ012', HINT = jsonb_build_object(
          'type','immutable_status','id',NEW.id,'from_status','new','to_status',NEW.status)::text;
    END IF;
    RETURN NEW;
  END IF;
  IF TG_OP = 'DELETE' THEN
    IF OLD.status IN ('sending','uncertain') AND NOT v_maintenance THEN
      RAISE EXCEPTION 'Cannot remove % queue item %', OLD.status, OLD.id
        USING ERRCODE = 'BZ012', HINT = jsonb_build_object(
          'type','immutable_status','id',OLD.id,'from_status',OLD.status,'to_status','deleted')::text;
    END IF;
    RETURN OLD;
  END IF;

  v_block := OLD.status IN ('delivered','bounced','uncertain') AND NEW.status IS DISTINCT FROM OLD.status;
  IF NOT v_maintenance THEN
    IF OLD.status = 'uncertain' THEN
      v_block := true;
    ELSIF current_user <> 'setjoin_worker' THEN
      -- Do not read the private claims table on the application connection.
      v_block := v_block OR OLD.status = 'sending' OR NEW.status IN ('sending','uncertain');
    ELSIF OLD.status = 'sending' THEN
      -- Settlement and release consume the locked claim before changing
      -- the queue row. Recovery can also hold an expired, mismatched claim.
      v_block := NEW.status = 'sending' OR EXISTS (
        SELECT 1 FROM public.smtp_outbound_claims c WHERE c.queue_id = OLD.id
          AND (NEW.status <> 'uncertain' OR c.lease_until > clock_timestamp() OR
               (c.mailbox_id IS NOT DISTINCT FROM OLD.mailbox_id AND c.attempt = OLD.attempt_count))
      );
    END IF;
  END IF;
  IF v_block THEN
    RAISE EXCEPTION 'Cannot change status of % item from % to %', OLD.id, OLD.status, NEW.status
      USING ERRCODE = 'BZ012', HINT = jsonb_build_object(
        'type','immutable_status','id',OLD.id,'from_status',OLD.status,'to_status',NEW.status)::text;
  END IF;
  RETURN NEW;
END $$;
