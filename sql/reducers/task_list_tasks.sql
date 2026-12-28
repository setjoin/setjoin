-- task_list_tasks.sql — member-scoped read/write over shared-list tasks
-- (plan 2026-07-08-shared-team-task-lists.md, Phase 1). THE cross-mailbox
-- surface: any list member may read/create/edit/destroy any task in a list
-- they belong to (Planner semantics — roles beyond owner/member are Phase 2).
-- Scope list and task statements to the authenticated actor through
-- task_list_role (R1/R3). A foreign/personal task id is unreachable here.
--
-- Error codes: BZ132 = caller is not a list member (404-indistinguishable, no
-- membership oracle); BZ133 = invalid arguments (assignee not a list member,
-- bad status, caller has no primary mailbox to create into).

-- task_list_tasks: the member-scoped read — same JSONB shape as jmap_task_get
-- (the webmail Task type is reused verbatim) plus listId/creatorEmail/
-- creatorName so members can see whose task it is. Wrapped with the list's
-- OWN sync token (task_lists.state_seq), not the creator's per-mailbox one.
CREATE OR REPLACE FUNCTION task_list_tasks(
  p_user_id BIGINT,
  p_list_id BIGINT
) RETURNS JSONB AS $$
DECLARE
  v_state  BIGINT;
  v_result JSONB;
BEGIN
  -- The worker read transaction is read-only. Authorize the list and fetch
  -- both its state and its tasks in the same statement snapshot.
  SELECT l.state_seq, COALESCE((
    SELECT jsonb_agg(jsonb_build_object(
      'id', t.id::TEXT,
      'title', t.title,
      'description', t.description,
      'status', t.status,
      'priority', t.priority,
      'startAt', t.start_at,
      'dueAt', t.due_at,
      'reminderAt', t.reminder_at,
      'completedAt', t.completed_at,
      'assigneeUserId', t.assignee_user_id::TEXT,
      'assigneeEmail', au.email,
      'assigneeName', au.display_name,
      'parentId', t.parent_id::TEXT,
      'linkedMessageId', m.id::TEXT,
      'linkedMessageReceivedAt', m.received_at,
      'linkedEventId', t.linked_event_id::TEXT,
      'categories', t.categories,
      'recurrenceRule', t.rrule,
      'sortOrder', t.sort_order,
      'checklist', COALESCE(t.checklist, '[]'::JSONB),
      'listId', t.list_id::TEXT,
      'creatorEmail', mb.email,
      'creatorName', mb.display_name,
      'createdAt', t.created_at,
      'updatedAt', t.updated_at
    ) ORDER BY t.sort_order ASC, t.priority DESC, t.due_at NULLS LAST, t.created_at DESC)
    FROM public.tasks t
    LEFT JOIN public.users au ON au.id = t.assignee_user_id
    JOIN public.mailboxes mb ON mb.id = t.mailbox_id
    LEFT JOIN public.messages m ON m.mailbox_id = t.mailbox_id AND mb.user_id = p_user_id
      AND m.id = t.linked_message_id AND m.received_at = t.linked_message_received_at
      AND NOT m.is_deleted AND public.check_user_app_entitlement(p_user_id, 'mail')
    WHERE t.list_id = l.id
  ), '[]'::JSONB) INTO v_state, v_result
  FROM public.task_lists l
  WHERE l.id = p_list_id AND public.task_list_role(l.id, p_user_id) IS NOT NULL;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'task list not found'
      USING ERRCODE = 'BZ132', HINT = '{"type":"notFound"}';
  END IF;

  RETURN jsonb_build_object('listId', p_list_id::TEXT, 'state', v_state::TEXT, 'list', v_result);
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

-- task_list_task_set: the member-scoped mirror of jmap_task_set_{create,
-- update,destroy} collapsed into one call (a user-scoped surface has no
-- CallScopedBatch to fan out over). The per-key create/update/destroy phases
-- recheck membership, each in its own exception block
-- (a single bad key never aborts its siblings). Returns the RFC 8620 Set
-- shape with oldState/newState from task_lists.state_seq (the list's own
-- sync token — distinct from any member's personal Task/changes cursor).
CREATE OR REPLACE FUNCTION task_list_task_set(
  p_user_id  BIGINT,
  p_list_id  BIGINT,
  p_creates  JSONB DEFAULT NULL,
  p_updates  JSONB DEFAULT NULL,
  p_destroys JSONB DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_mailbox_id    BIGINT;
  v_old_state     BIGINT;
  v_new_state     BIGINT;
  v_created       JSONB := '{}'::JSONB;
  v_notCreated    JSONB := '{}'::JSONB;
  v_updated       JSONB := '[]'::JSONB;
  v_notUpdated    JSONB := '{}'::JSONB;
  v_destroyed     JSONB := '[]'::JSONB;
  v_notDestroyed  JSONB := '{}'::JSONB;
  v_key           TEXT;
  v_constraint    TEXT;
  v_client_key    TEXT;
  v_obj           JSONB;
  v_patch         JSONB;
  v_id            BIGINT;
  v_email         TEXT;
  v_assignee_id   BIGINT;
  v_assignee_set  BOOLEAN;
  v_row           public.tasks%ROWTYPE;
  v_prev_status   TEXT;
  v_prev_assignee BIGINT;
  v_prev_due     TIMESTAMPTZ;
  v_prev_reminder TIMESTAMPTZ;
  v_new_id        BIGINT;
  v_anchor        TIMESTAMPTZ;
  v_next          TIMESTAMPTZ;
  v_delta         INTERVAL;
  v_rr_count      INT;
  v_new_rrule     TEXT;
  v_user_ids      BIGINT[];
  v_mailbox_ids   BIGINT[];
BEGIN
  SELECT state_seq INTO v_old_state FROM public.task_lists
  WHERE id = p_list_id AND public.task_list_role(p_list_id, p_user_id) IS NOT NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'task list not found'
      USING ERRCODE = 'BZ132', HINT = '{"type":"notFound"}';
  END IF;

  -- Canonical lock order: users (sorted) -> mailboxes (sorted) -> task_lists -> tasks (sorted).
  SELECT array_agg(DISTINCT u_id ORDER BY u_id) INTO v_user_ids
  FROM (
    SELECT p_user_id AS u_id WHERE p_user_id IS NOT NULL
    UNION
    SELECT ri.user_id AS u_id
      FROM jsonb_each(COALESCE(p_creates, '{}'::JSONB)) e(k, obj)
      CROSS JOIN LATERAL public.resolve_identity(NULLIF(btrim(e.obj->>'assigneeEmail'), '')) ri
     WHERE NULLIF(btrim(e.obj->>'assigneeEmail'), '') IS NOT NULL
       AND ri.user_id IS NOT NULL
    UNION
    SELECT ri.user_id AS u_id
      FROM jsonb_each(COALESCE(p_updates, '{}'::JSONB)) e(k, patch)
      CROSS JOIN LATERAL public.resolve_identity(NULLIF(btrim(e.patch->>'assigneeEmail'), '')) ri
     WHERE (e.patch ? 'assigneeEmail')
       AND NULLIF(btrim(e.patch->>'assigneeEmail'), '') IS NOT NULL
       AND ri.user_id IS NOT NULL
  ) u;

  IF v_user_ids IS NOT NULL THEN
    PERFORM 1 FROM public.users WHERE id = ANY(v_user_ids) ORDER BY id FOR KEY SHARE;
  END IF;

  SELECT array_agg(DISTINCT mb_id ORDER BY mb_id) INTO v_mailbox_ids
  FROM (
    SELECT mb.id AS mb_id
      FROM public.mailboxes mb
     WHERE v_user_ids IS NOT NULL
       AND mb.user_id = ANY(v_user_ids)
       AND mb.is_primary
    UNION
    SELECT t.mailbox_id AS mb_id
      FROM public.tasks t
     WHERE t.list_id = p_list_id
       AND (
         (p_updates IS NOT NULL AND t.id IN (
           SELECT k::BIGINT FROM jsonb_object_keys(p_updates) AS k WHERE k ~ '^[0-9]+$'
         ))
         OR (p_destroys IS NOT NULL AND t.id IN (
           SELECT d::BIGINT FROM jsonb_array_elements_text(p_destroys) AS d WHERE d ~ '^[0-9]+$'
         ))
       )
  ) m;

  IF v_mailbox_ids IS NOT NULL THEN
    PERFORM 1 FROM public.mailboxes WHERE id = ANY(v_mailbox_ids) ORDER BY id FOR NO KEY UPDATE;
  END IF;

  SELECT state_seq INTO v_old_state FROM public.task_lists
  WHERE id = p_list_id AND public.task_list_role(p_list_id, p_user_id) IS NOT NULL
  FOR NO KEY UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'task list not found'
      USING ERRCODE = 'BZ132', HINT = '{"type":"notFound"}';
  END IF;

  -- ── create ────────────────────────────────────────────────────────────
  IF p_creates IS NOT NULL THEN
    SELECT id INTO v_mailbox_id FROM public.mailboxes WHERE user_id = p_user_id AND is_primary;

    FOR v_client_key, v_obj IN SELECT * FROM jsonb_each(p_creates)
    LOOP
      BEGIN
        IF v_mailbox_id IS NULL THEN
          RAISE EXCEPTION 'caller has no primary mailbox'
            USING ERRCODE = 'BZ133', HINT = '{"type":"invalidArguments","detail":"no primary mailbox"}';
        END IF;

        v_email := NULLIF(btrim(v_obj->>'assigneeEmail'), '');
        v_assignee_id := NULL;
        IF v_email IS NOT NULL THEN
          SELECT user_id INTO v_assignee_id FROM public.resolve_identity(v_email);
          IF v_assignee_id IS NULL OR public.task_list_role(p_list_id, v_assignee_id) IS NULL THEN
            RAISE EXCEPTION 'assigneeEmail % is not a member of this list', v_email
              USING ERRCODE = 'BZ133', HINT = '{"type":"invalidArguments","detail":"assignee is not a list member"}';
          END IF;
        END IF;

        v_key := NULL;
        IF v_obj->>'linkedMessageId' IS NOT NULL OR v_obj->>'linkedMessageReceivedAt' IS NOT NULL THEN
          v_key := public.task_message_key(v_mailbox_id, (v_obj->>'linkedMessageId')::BIGINT,
                                    (v_obj->>'linkedMessageReceivedAt')::TIMESTAMPTZ);
          IF v_key IS NULL THEN
            v_notCreated := v_notCreated || jsonb_build_object(v_client_key, jsonb_build_object('type','notFound'));
            CONTINUE;
          END IF;
        END IF;
        INSERT INTO public.tasks (
          mailbox_id, list_id, parent_id, title, description, status, priority,
          start_at, due_at, reminder_at, assignee_user_id,
          source_dedup_key, linked_message_id, linked_message_received_at, linked_event_id,
          categories, rrule, sort_order, checklist, jmap_state
        )
        SELECT v_mailbox_id, p_list_id,
          (SELECT id FROM public.tasks WHERE id = (v_obj->>'parentId')::BIGINT AND list_id = p_list_id),
          COALESCE(v_obj->>'title', 'Untitled Task'),
          v_obj->>'description',
          COALESCE(v_obj->>'status', 'needs-action'),
          COALESCE((v_obj->>'priority')::INT, 0),
          (v_obj->>'startAt')::TIMESTAMPTZ,
          (v_obj->>'dueAt')::TIMESTAMPTZ,
          (v_obj->>'reminderAt')::TIMESTAMPTZ,
          v_assignee_id,
          v_key, (v_obj->>'linkedMessageId')::BIGINT,
          (v_obj->>'linkedMessageReceivedAt')::TIMESTAMPTZ,
          (SELECT ce.id FROM public.calendar_events ce JOIN public.calendars c ON c.id = ce.calendar_id
            WHERE ce.id = (v_obj->>'linkedEventId')::BIGINT AND c.mailbox_id = v_mailbox_id),
          COALESCE(array(SELECT jsonb_array_elements_text(v_obj->'categories')), '{}'),
          v_obj->>'recurrenceRule',
          -- Board order is PER-LIST (the plan's "board order is per-list" call).
          COALESCE((v_obj->>'sortOrder')::DOUBLE PRECISION,
                   (SELECT COALESCE(MAX(sort_order), 0) + 1 FROM public.tasks WHERE list_id = p_list_id)),
          public.task_checklist_normalize(v_obj->'checklist'),
          -- Per-row jmap_state stays scoped to the creator's MAILBOX (not the
          -- list) — trg_journal_task (V095) journals this write under
          -- v_mailbox_id automatically, keeping the creator's own personal
          -- Task/changes cursor truthful even though the row is list-owned.
          (SELECT COALESCE(MAX(jmap_state), 0) + 1 FROM public.tasks WHERE mailbox_id = v_mailbox_id)
        WHERE public.task_list_role(p_list_id, p_user_id) IS NOT NULL
        RETURNING id INTO v_id;

        IF NOT FOUND THEN
          v_notCreated := v_notCreated || jsonb_build_object(v_client_key,
            jsonb_build_object('type', 'notFound', 'description', 'task list not found'));
          CONTINUE;
        END IF;
        PERFORM public.notify_task_list_state(p_list_id, 'task_created', v_id);

        IF v_assignee_id IS NOT NULL AND v_assignee_id IS DISTINCT FROM p_user_id THEN
          BEGIN
            PERFORM public.notify_task_assignee(v_mailbox_id, v_id, v_assignee_id, v_obj->>'title');
          EXCEPTION WHEN OTHERS THEN
            NULL; -- ponytail: best-effort notification, not load-bearing for the create
          END;
        END IF;

        v_created := v_created || jsonb_build_object(v_client_key, jsonb_build_object('id', v_id::TEXT));
      EXCEPTION WHEN unique_violation THEN
        GET STACKED DIAGNOSTICS v_constraint = CONSTRAINT_NAME;
        IF v_constraint <> 'tasks_mailbox_source_dedup_uidx' THEN RAISE; END IF;
        v_notCreated := v_notCreated || jsonb_build_object(v_client_key, jsonb_build_object('type','alreadyExists'));
      WHEN OTHERS THEN
        v_notCreated := v_notCreated || jsonb_build_object(
          v_client_key, jsonb_build_object('type', 'invalidArguments', 'description', 'creation failed'));
      END;
    END LOOP;
  END IF;

  -- ── update ────────────────────────────────────────────────────────────
  IF p_updates IS NOT NULL THEN
    FOR v_id, v_patch IN SELECT k::BIGINT, v FROM jsonb_each(p_updates) AS t(k, v) ORDER BY k::BIGINT
    LOOP
      BEGIN
        v_assignee_set := v_patch ? 'assigneeEmail';
        v_assignee_id  := NULL;
        IF v_assignee_set THEN
          v_email := NULLIF(btrim(v_patch->>'assigneeEmail'), '');
          IF v_email IS NOT NULL THEN
            SELECT user_id INTO v_assignee_id FROM public.resolve_identity(v_email);
            IF v_assignee_id IS NULL OR public.task_list_role(p_list_id, v_assignee_id) IS NULL THEN
              RAISE EXCEPTION 'assigneeEmail % is not a member of this list', v_email
                USING ERRCODE = 'BZ133', HINT = '{"type":"invalidArguments","detail":"assignee is not a list member"}';
            END IF;
          END IF;
        END IF;

        SELECT status, assignee_user_id, due_at, reminder_at
        INTO v_prev_status, v_prev_assignee, v_prev_due, v_prev_reminder
        FROM public.tasks WHERE id = v_id AND list_id = p_list_id
          AND public.task_list_role(p_list_id, p_user_id) IS NOT NULL FOR UPDATE;

        UPDATE public.tasks SET
          title = COALESCE(v_patch->>'title', title),
          description = COALESCE(v_patch->>'description', description),
          status = COALESCE(v_patch->>'status', status),
          priority = COALESCE((v_patch->>'priority')::INT, priority),
          start_at = CASE WHEN v_patch ? 'startAt' THEN (v_patch->>'startAt')::TIMESTAMPTZ ELSE start_at END,
          due_at = CASE WHEN v_patch ? 'dueAt' THEN (v_patch->>'dueAt')::TIMESTAMPTZ ELSE due_at END,
          reminder_at = CASE WHEN v_patch ? 'reminderAt' THEN (v_patch->>'reminderAt')::TIMESTAMPTZ ELSE reminder_at END,
          completed_at = CASE
            WHEN v_patch->>'status' = 'completed' AND status != 'completed' AND NOT v_patch ? 'completedAt' THEN now()
            WHEN v_patch ? 'completedAt' THEN (v_patch->>'completedAt')::TIMESTAMPTZ
            WHEN v_patch ? 'status' AND v_patch->>'status' != 'completed' AND status = 'completed' THEN NULL
            ELSE completed_at
          END,
          assignee_user_id = CASE WHEN v_assignee_set THEN v_assignee_id ELSE assignee_user_id END,
          parent_id = CASE
            WHEN v_patch ? 'parentId' THEN
              (SELECT id FROM public.tasks WHERE id = NULLIF(v_patch->>'parentId', '')::BIGINT
                 AND list_id = p_list_id AND id <> v_id)
            ELSE parent_id
          END,
          categories = CASE WHEN v_patch ? 'categories'
            THEN ARRAY(SELECT jsonb_array_elements_text(v_patch->'categories')) ELSE categories END,
          rrule = COALESCE(v_patch->>'recurrenceRule', rrule),
          sort_order = COALESCE((v_patch->>'sortOrder')::DOUBLE PRECISION, sort_order),
          checklist = CASE WHEN v_patch ? 'checklist'
            THEN public.task_checklist_normalize(v_patch->'checklist') ELSE checklist END,
          updated_at = now(),
          jmap_state = jmap_state + 1
        WHERE id = v_id AND list_id = p_list_id
          AND public.task_list_role(p_list_id, p_user_id) IS NOT NULL
        RETURNING * INTO v_row;

        IF FOUND THEN
          PERFORM public.notify_task_list_state(p_list_id, 'task_updated', v_id);

          IF v_row.status IS DISTINCT FROM v_prev_status THEN
            INSERT INTO public.task_activity (task_id, mailbox_id, author_user_id, kind, meta)
            VALUES (v_id, v_row.mailbox_id, p_user_id, 'status_change',
                    jsonb_build_object('old', v_prev_status, 'new', v_row.status));
          END IF;
          IF v_row.assignee_user_id IS DISTINCT FROM v_prev_assignee THEN
            INSERT INTO public.task_activity (task_id, mailbox_id, author_user_id, kind, meta)
            VALUES (v_id, v_row.mailbox_id, p_user_id, 'assignee_change',
                    jsonb_build_object('old', v_prev_assignee, 'new', v_row.assignee_user_id));
          END IF;
          IF v_row.due_at IS DISTINCT FROM v_prev_due THEN
            INSERT INTO public.task_activity (task_id, mailbox_id, author_user_id, kind, meta)
            VALUES (v_id, v_row.mailbox_id, p_user_id, 'due_change',
                    jsonb_build_object('old', v_prev_due, 'new', v_row.due_at));
          END IF;

          IF v_assignee_set AND v_assignee_id IS NOT NULL
             AND v_assignee_id IS DISTINCT FROM v_prev_assignee THEN
            BEGIN
              PERFORM public.notify_task_assignee(v_row.mailbox_id, v_id, v_assignee_id, v_row.title);
            EXCEPTION WHEN OTHERS THEN
              NULL; -- ponytail: best-effort notification, not load-bearing for the update
            END;
          END IF;

          -- Recurring regeneration (mirrors jmap_task_set_update): the
          -- spawned successor carries list_id forward so the series stays
          -- in the same shared list.
          IF v_patch->>'status' = 'completed'
             AND COALESCE(v_prev_status, '') <> 'completed'
             AND v_row.rrule IS NOT NULL AND v_row.rrule <> '' THEN

            v_rr_count := substring(v_row.rrule FROM 'COUNT=(\d+)')::INT;
            v_anchor   := COALESCE(v_row.due_at, v_row.start_at);

            IF v_anchor IS NOT NULL AND (v_rr_count IS NULL OR v_rr_count > 1) THEN
              SELECT MIN(occ_start) INTO v_next
              FROM public.expand_recurrence(v_anchor, v_anchor, v_row.rrule,
                                     v_anchor + INTERVAL '1 microsecond',
                                     'infinity'::TIMESTAMPTZ)
              WHERE occ_start > v_anchor;

              IF v_next IS NOT NULL THEN
                v_delta := v_next - v_anchor;
                v_new_rrule := CASE WHEN v_rr_count IS NOT NULL
                  THEN regexp_replace(v_row.rrule, 'COUNT=\d+', 'COUNT=' || (v_rr_count - 1))
                  ELSE v_row.rrule END;

                INSERT INTO public.tasks (
                  mailbox_id, list_id, parent_id, title, description, status, priority,
                  start_at, due_at, reminder_at, assignee_user_id,
                  linked_message_id, linked_message_received_at, linked_event_id,
                  categories, rrule, sort_order, jmap_state
                )
                SELECT v_row.mailbox_id, p_list_id, v_row.parent_id, v_row.title, v_row.description,
                  'needs-action', v_row.priority,
                  CASE WHEN v_row.start_at    IS NOT NULL THEN v_row.start_at    + v_delta END,
                  CASE WHEN v_row.due_at      IS NOT NULL THEN v_row.due_at      + v_delta END,
                  CASE WHEN v_row.reminder_at IS NOT NULL THEN v_row.reminder_at + v_delta END,
                  v_row.assignee_user_id,
                  v_row.linked_message_id, v_row.linked_message_received_at, v_row.linked_event_id,
                  v_row.categories, v_new_rrule,
                  (SELECT COALESCE(MAX(sort_order), 0) + 1 FROM public.tasks WHERE list_id = p_list_id),
                  (SELECT COALESCE(MAX(jmap_state), 0) + 1 FROM public.tasks WHERE mailbox_id = v_row.mailbox_id)
                WHERE public.task_list_role(p_list_id, p_user_id) IS NOT NULL
                RETURNING id INTO v_new_id;

                IF FOUND THEN
                  PERFORM public.notify_task_list_state(p_list_id, 'task_created', v_new_id);
                END IF;
              END IF;
            END IF;
          END IF;
          IF v_row.reminder_at IS DISTINCT FROM v_prev_reminder
             OR v_prev_status IN ('completed','cancelled')
             OR v_row.status IN ('completed','cancelled') THEN
            PERFORM public.cancel_source_reminders(v_row.mailbox_id, 'task', v_id);
          END IF;
          IF v_prev_status NOT IN ('completed','cancelled') AND v_row.status IN ('completed','cancelled') THEN
            PERFORM public.finish_task_followup(v_row.mailbox_id, v_id, p_user_id);
          END IF;
          v_updated := v_updated || to_jsonb(v_id);
        ELSE
          v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
            jsonb_build_object('type', 'notFound', 'description', 'task not found'));
        END IF;
      EXCEPTION WHEN OTHERS THEN
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'invalidArguments', 'description', 'update failed'));
      END;
    END LOOP;
  END IF;

  -- ── destroy ───────────────────────────────────────────────────────────
  IF p_destroys IS NOT NULL THEN
    FOR v_id IN SELECT d::BIGINT FROM jsonb_array_elements_text(p_destroys) AS d ORDER BY d::BIGINT
    LOOP
      BEGIN
        DELETE FROM public.tasks WHERE id = v_id AND list_id = p_list_id
          AND public.task_list_role(p_list_id, p_user_id) IS NOT NULL RETURNING mailbox_id INTO v_mailbox_id;
        IF FOUND THEN
          PERFORM public.cancel_source_reminders(v_mailbox_id, 'task', v_id);
          v_destroyed := v_destroyed || to_jsonb(v_id);
          PERFORM public.notify_task_list_state(p_list_id, 'task_destroyed', v_id);
        ELSE
          v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
            jsonb_build_object('type', 'notFound', 'description', 'task not found'));
        END IF;
      EXCEPTION WHEN OTHERS THEN
        v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'serverFail', 'description', 'destroy failed'));
      END;
    END LOOP;
  END IF;

  -- A revocation during the batch aborts any earlier mutations and pushes.
  SELECT state_seq INTO v_new_state FROM public.task_lists
  WHERE id = p_list_id AND public.task_list_role(p_list_id, p_user_id) IS NOT NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'task list not found'
      USING ERRCODE = 'BZ132', HINT = '{"type":"notFound"}';
  END IF;

  RETURN jsonb_build_object(
    'listId', p_list_id::TEXT,
    'oldState', v_old_state::TEXT,
    'newState', v_new_state::TEXT,
    'created', v_created, 'notCreated', v_notCreated,
    'updated', v_updated, 'notUpdated', v_notUpdated,
    'destroyed', v_destroyed, 'notDestroyed', v_notDestroyed
  );
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;
