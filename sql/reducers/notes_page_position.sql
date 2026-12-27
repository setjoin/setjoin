-- notes_page_position.sql — server-authoritative page ordering helpers (E03).
-- Positions are BIGINT interval keys (step 1024). Clients never submit raw
-- positions: they submit a before/after anchor or append. Exhausted gaps are
-- rebalanced in the same transaction under the section row lock; the unique
-- scope constraint is DEFERRABLE INITIALLY DEFERRED so the rebalance commits
-- atomically. All helpers are SECURITY INVOKER and keep the explicit
-- notes_notebook_role predicate alongside FORCE RLS.
-- audit: EXEMPT position helpers are invoked inside audited page reducers.

CREATE OR REPLACE FUNCTION public.notes_scope_next_position(
  p_user_id         BIGINT,
  p_section_id      UUID,
  p_parent_page_id  UUID,
  p_exclude_page_id UUID DEFAULT NULL
)
RETURNS BIGINT
LANGUAGE plpgsql
STABLE
AS $$
DECLARE
  v_next BIGINT;
BEGIN
  SELECT COALESCE(MAX(p.position), 0) + 1024 INTO v_next
    FROM public.notes_pages p
   WHERE p.section_id = p_section_id
     AND p.parent_page_id IS NOT DISTINCT FROM p_parent_page_id
     AND (p_exclude_page_id IS NULL OR p.id <> p_exclude_page_id)
     AND public.notes_notebook_role(p_user_id, p.notebook_id) IN ('owner', 'editor');
  RETURN v_next;
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_scope_rebalance(
  p_user_id         BIGINT,
  p_section_id      UUID,
  p_parent_page_id  UUID,
  p_exclude_page_id UUID DEFAULT NULL
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
AS $$
BEGIN
  UPDATE public.notes_pages p
     SET position = x.new_position
    FROM (
      SELECT p2.id,
             (row_number() OVER (ORDER BY p2.position, p2.id) * 1024)::BIGINT AS new_position
        FROM public.notes_pages p2
       WHERE p2.section_id = p_section_id
         AND p2.parent_page_id IS NOT DISTINCT FROM p_parent_page_id
         AND (p_exclude_page_id IS NULL OR p2.id <> p_exclude_page_id)
         AND public.notes_notebook_role(p_user_id, p2.notebook_id) = 'owner'
    ) AS x
   WHERE p.id = x.id
     AND p.section_id = p_section_id
     AND p.parent_page_id IS NOT DISTINCT FROM p_parent_page_id
     AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner';
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_page_anchor_position(
  p_user_id         BIGINT,
  p_section_id      UUID,
  p_parent_page_id  UUID,
  p_before_page_id  UUID,
  p_after_page_id   UUID,
  p_exclude_page_id UUID DEFAULT NULL
)
RETURNS BIGINT
LANGUAGE plpgsql
VOLATILE
AS $$
DECLARE
  v_anchor_pos BIGINT;
  v_prev_pos   BIGINT;
  v_next_pos   BIGINT;
BEGIN
  IF p_before_page_id IS NOT NULL AND p_after_page_id IS NOT NULL THEN
    RAISE EXCEPTION 'notes move accepts at most one anchor'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_move"}';
  END IF;
  IF p_before_page_id IS NULL AND p_after_page_id IS NULL THEN
    RETURN public.notes_scope_next_position(
      p_user_id, p_section_id, p_parent_page_id, p_exclude_page_id
    );
  END IF;

  IF p_before_page_id IS NOT NULL THEN
    SELECT p.position INTO v_anchor_pos
      FROM public.notes_pages p
     WHERE p.id = p_before_page_id
       AND p.section_id = p_section_id
       AND p.parent_page_id IS NOT DISTINCT FROM p_parent_page_id
       AND (p_exclude_page_id IS NULL OR p.id <> p_exclude_page_id)
       AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner';
    IF NOT FOUND THEN
      RAISE EXCEPTION 'notes move anchor is invalid'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_move"}';
    END IF;
    SELECT p.position INTO v_prev_pos
      FROM public.notes_pages p
     WHERE p.section_id = p_section_id
       AND p.parent_page_id IS NOT DISTINCT FROM p_parent_page_id
       AND (p_exclude_page_id IS NULL OR p.id <> p_exclude_page_id)
       AND (p.position < v_anchor_pos
            OR (p.position = v_anchor_pos AND p.id < p_before_page_id))
       AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
     ORDER BY p.position DESC, p.id DESC
     LIMIT 1;
    IF v_prev_pos IS NULL THEN
      IF v_anchor_pos > 1 THEN
        RETURN v_anchor_pos / 2;
      END IF;
    ELSIF v_anchor_pos - v_prev_pos > 1 THEN
      RETURN v_prev_pos + ((v_anchor_pos - v_prev_pos) / 2);
    END IF;
    PERFORM public.notes_scope_rebalance(
      p_user_id, p_section_id, p_parent_page_id, p_exclude_page_id
    );
    RETURN public.notes_page_anchor_position(
      p_user_id, p_section_id, p_parent_page_id,
      p_before_page_id, p_after_page_id, p_exclude_page_id
    );
  END IF;

  -- after anchor
  SELECT p.position INTO v_anchor_pos
    FROM public.notes_pages p
   WHERE p.id = p_after_page_id
     AND p.section_id = p_section_id
     AND p.parent_page_id IS NOT DISTINCT FROM p_parent_page_id
     AND (p_exclude_page_id IS NULL OR p.id <> p_exclude_page_id)
     AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes move anchor is invalid'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_move"}';
  END IF;
  SELECT p.position INTO v_next_pos
    FROM public.notes_pages p
   WHERE p.section_id = p_section_id
     AND p.parent_page_id IS NOT DISTINCT FROM p_parent_page_id
     AND (p_exclude_page_id IS NULL OR p.id <> p_exclude_page_id)
     AND (p.position > v_anchor_pos
          OR (p.position = v_anchor_pos AND p.id > p_after_page_id))
     AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
   ORDER BY p.position ASC, p.id ASC
   LIMIT 1;
  IF v_next_pos IS NULL THEN
    IF v_anchor_pos <= 9223372036854774783 THEN
      RETURN v_anchor_pos + 1024;
    END IF;
  ELSIF v_next_pos - v_anchor_pos > 1 THEN
    RETURN v_anchor_pos + ((v_next_pos - v_anchor_pos) / 2);
  END IF;
  PERFORM public.notes_scope_rebalance(
    p_user_id, p_section_id, p_parent_page_id, p_exclude_page_id
  );
  RETURN public.notes_page_anchor_position(
    p_user_id, p_section_id, p_parent_page_id,
    p_before_page_id, p_after_page_id, p_exclude_page_id
  );
END;
$$;

-- Ordered ancestor ids (nearest parent first) bounded to 64 levels; used for
-- cycle rejection and depth measurement.
CREATE OR REPLACE FUNCTION public.notes_page_ancestor_ids(
  p_user_id BIGINT,
  p_page_id UUID
)
RETURNS UUID[]
LANGUAGE plpgsql
STABLE
AS $$
BEGIN
  RETURN (
    WITH RECURSIVE ancestors AS (
      SELECT p.id, p.parent_page_id, 1 AS depth
        FROM public.notes_pages p
       WHERE p.id = p_page_id
         AND public.notes_notebook_role(p_user_id, p.notebook_id) IS NOT NULL
      UNION ALL
      SELECT parent.id, parent.parent_page_id, a.depth + 1
        FROM ancestors a
        JOIN public.notes_pages parent ON parent.id = a.parent_page_id
       WHERE a.depth < 64
         AND public.notes_notebook_role(p_user_id, parent.notebook_id) IS NOT NULL
    )
    SELECT COALESCE(array_agg(id ORDER BY depth), ARRAY[]::uuid[])
      FROM ancestors
     WHERE depth > 1
  );
END;
$$;

-- All page ids in the subtree rooted at p_page_id (root included), within the
-- same notebook, bounded by the 1000-page subtree ceiling + 1 to fail closed.
CREATE OR REPLACE FUNCTION public.notes_page_descendant_ids(
  p_user_id BIGINT,
  p_page_id UUID
)
RETURNS UUID[]
LANGUAGE plpgsql
STABLE
AS $$
BEGIN
  RETURN (
    WITH RECURSIVE tree AS (
      SELECT p.id, 1 AS depth
        FROM public.notes_pages p
       WHERE p.id = p_page_id
         AND public.notes_notebook_role(p_user_id, p.notebook_id) IS NOT NULL
      UNION ALL
      SELECT child.id, t.depth + 1
        FROM tree t
        JOIN public.notes_pages child ON child.parent_page_id = t.id
       WHERE t.depth < 1001
         AND public.notes_notebook_role(p_user_id, child.notebook_id) IS NOT NULL
    )
    SELECT COALESCE(array_agg(id), ARRAY[]::uuid[])
      FROM (SELECT id FROM tree LIMIT 1001) AS bounded
  );
END;
$$;
