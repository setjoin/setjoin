-- audit: EXEMPT internal transfer between two logged queue heaps.
-- Preserve every field. A queue ID collision rolls back the entire drain.
-- Separate actions may reuse a deduplication key across mailboxes or after
-- completion. A second drain sees no rows from a successful transfer.
CREATE OR REPLACE FUNCTION public.drain_outbound_hot() RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
BEGIN
  WITH drained AS (
    DELETE FROM public.outbound_queue_hot RETURNING *
  )
  INSERT INTO public.outbound_queue SELECT * FROM drained;
END;
$$;
