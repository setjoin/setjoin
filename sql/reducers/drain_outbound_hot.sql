-- audit: EXEMPT internal transfer between two logged queue heaps.
-- Preserve the complete row. A duplicate ID or deduplication conflict must
-- abort the deletion as well. A repeated successful drain sees no rows.
CREATE OR REPLACE FUNCTION public.drain_outbound_hot() RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
BEGIN
  WITH drained AS (
    DELETE FROM public.outbound_queue_hot RETURNING *
  )
  INSERT INTO public.outbound_queue SELECT * FROM drained;
END;
$$;
