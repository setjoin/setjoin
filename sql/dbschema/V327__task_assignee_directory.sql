-- Task/get labels must follow the same visibility rules as the GAL picker.
BEGIN;
SET LOCAL search_path = public, pg_catalog;

-- Source: sql/reducers/jmap_task.sql (jmap_task_get)
CREATE OR REPLACE FUNCTION jmap_task_get(
  p_mailbox_id BIGINT,
  p_ids        BIGINT[] DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_result    JSONB := '[]'::JSONB;
  v_row       RECORD;
  v_state     BIGINT;
  v_found     TEXT[] := ARRAY[]::TEXT[];
BEGIN
  v_state := entity_state(p_mailbox_id, 'Task');

  FOR v_row IN
    WITH requested AS (
      SELECT t.*
      FROM tasks t
      WHERE t.mailbox_id = p_mailbox_id
        AND (p_ids IS NULL OR t.id = ANY(p_ids))
        -- Personal/shared split (shared task lists Phase 1): the unfiltered
        -- personal view excludes tasks that live in a shared list (they surface
        -- via TaskList/tasks + the assigned-to-me view instead) — a task moved
        -- into a list must leave the owner's personal Task list, not appear
        -- twice. An EXPLICIT id lookup (p_ids given — deep links) still resolves
        -- a list task as long as it's on the caller's own mailbox (ownership
        -- unchanged; list tasks keep mailbox_id = the creating member).
        AND (p_ids IS NOT NULL OR t.list_id IS NULL)
    )
    SELECT t.*, u.email AS assignee_email, u.display_name AS assignee_name
    FROM requested t
    -- A direct users join under application RLS only labels the caller.
    -- Resolve visible people once, and skip the directory on unassigned lists.
    LEFT JOIN (
      SELECT v.id, v.email, v.display_name
      FROM directory_visible_users(p_mailbox_id) v
      WHERE EXISTS (SELECT 1 FROM requested WHERE assignee_user_id IS NOT NULL)
    ) u ON u.id = t.assignee_user_id
    -- Manual sort_order (QoL #20) leads: the client renders tasks in the order
    -- Task/get returns them (it re-sorts, ignoring the Task/query id order), so
    -- the persisted drag order MUST win here too — the old derived keys only
    -- break ties.
    ORDER BY t.sort_order ASC, t.priority DESC, t.due_at NULLS LAST, t.created_at DESC
  LOOP
    v_result := v_result || jsonb_build_object(
      'id', v_row.id::TEXT,
      'title', v_row.title,
      'description', v_row.description,
      'status', v_row.status,
      'priority', v_row.priority,
      'startAt', v_row.start_at,
      'dueAt', v_row.due_at,
      'reminderAt', v_row.reminder_at,
      'completedAt', v_row.completed_at,
      'assigneeUserId', v_row.assignee_user_id::TEXT,
      'assigneeEmail', v_row.assignee_email,
      'assigneeName', v_row.assignee_name,
      'parentId', v_row.parent_id::TEXT,
      'linkedMessageId', v_row.linked_message_id::TEXT,
      'linkedEventId', v_row.linked_event_id::TEXT,
      'categories', v_row.categories,
      'recurrenceRule', v_row.rrule,
      'sortOrder', v_row.sort_order,
      'checklist', COALESCE(v_row.checklist, '[]'::JSONB),
      'createdAt', v_row.created_at,
      'updatedAt', v_row.updated_at
    );
    v_found := v_found || v_row.id::TEXT;
  END LOOP;

  RETURN build_jmap_get_response(
    p_mailbox_id, v_state, v_result, v_found,
    CASE WHEN p_ids IS NOT NULL
      THEN ARRAY(SELECT x::TEXT FROM unnest(p_ids) AS x) END
  );
END;
$$ LANGUAGE plpgsql;

INSERT INTO public.schema_migrations (version, applied_at) VALUES (327, now())
    ON CONFLICT (version) DO NOTHING;
COMMIT;
