-- JMAP Mailbox/* reducers (RFC 8621 §2)

-- normalize_tag_color: server-side whitelist for user-tag (label) colors. The
-- webmail picker offers exactly the 8 TAG_COLORS hues; any other value (arbitrary
-- client text) is rejected to NULL so a client can never store an unbounded/garbage
-- color. Shared by Mailbox/set create + update so the two paths can't drift.
CREATE OR REPLACE FUNCTION normalize_tag_color(p_color TEXT)
RETURNS TEXT AS $$
  SELECT CASE
    WHEN p_color IN ('blue','teal','green','amber','orange','rose','purple','gray')
    THEN p_color
    ELSE NULL
  END;
$$ LANGUAGE sql IMMUTABLE;

-- jmap_mailbox_get: return Mailbox objects for the given account.
-- If p_ids is NULL, returns all tags (mailboxes) for the account.
CREATE OR REPLACE FUNCTION public.jmap_mailbox_get(
  p_mailbox_id BIGINT,
  p_ids        BIGINT[] DEFAULT NULL,
  p_properties TEXT[]   DEFAULT NULL
) RETURNS JSONB SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_actor     BIGINT := NULLIF(current_setting('app.current_user_id',true),'')::bigint;
  v_owner     BIGINT;
  v_result    JSONB := '[]'::JSONB;
  v_obj       JSONB;
  v_row       RECORD;
  v_state     BIGINT;
  v_found     TEXT[] := ARRAY[]::TEXT[];
BEGIN
  -- Only trusted legacy mailbox-only calls can infer an owner. A selected
  -- mailbox alone never establishes an application caller's identity.
  SELECT user_id INTO v_owner FROM public.account_scope(p_mailbox_id);
  SELECT mb.jmap_mailbox_state INTO v_state
  FROM public.mailboxes mb
  WHERE mb.id=p_mailbox_id AND mb.enabled AND public.mailbox_lifecycle_access_allowed(mb.id)
    AND ((v_actor IS NULL AND public.rls_caller_is_privileged() AND mb.user_id IS NOT NULL)
      OR (EXISTS (SELECT 1 FROM public.users u WHERE u.id=v_actor AND u.enabled)
        AND (mb.user_id=v_actor OR EXISTS (
          SELECT 1 FROM public.mailbox_delegates d WHERE d.mailbox_id=mb.id AND d.user_id=v_actor
            AND d.permission IN ('read','full_access','send_as','send_on_behalf')))));
  IF v_state IS NULL THEN
    RAISE EXCEPTION 'Account not found'
      USING ERRCODE = 'BZ006', HINT = '{"type":"accountNotFound"}';
  END IF;
  v_actor := COALESCE(v_actor,v_owner);

  FOR v_row IN
    SELECT t.*,
      (mb.user_id IS NOT DISTINCT FROM v_actor OR COALESCE(md.can_read,false)) AS can_read,
      (mb.user_id IS NOT DISTINCT FROM v_actor OR COALESCE(md.full_access,false)) AS can_manage,
      (mb.user_id IS NOT DISTINCT FROM v_actor OR COALESCE(md.can_submit,false)) AS can_submit
    FROM public.tags t
    JOIN public.mailboxes mb ON mb.id = t.mailbox_id
    LEFT JOIN (
      SELECT mailbox_id, bool_or(permission='full_access') AS full_access,
        bool_or(permission IN ('read','full_access')) AS can_read,
        bool_or(permission IN ('send_as','send_on_behalf')) AS can_submit
      FROM public.mailbox_delegates
      WHERE user_id=v_actor AND permission IN ('read','full_access','send_as','send_on_behalf')
      GROUP BY mailbox_id
    ) md ON md.mailbox_id=mb.id
    WHERE ((t.mailbox_id=p_mailbox_id AND mb.user_id=v_actor)
      OR (md.mailbox_id IS NOT NULL AND (t.mailbox_id=p_mailbox_id OR v_owner=v_actor)))
      AND mb.enabled AND public.mailbox_lifecycle_access_allowed(mb.id)
      AND (p_ids IS NULL OR t.id = ANY(p_ids))
    ORDER BY t.sort_order, t.name
  LOOP
    v_obj := jsonb_build_object(
      'id', v_row.id::TEXT,
      'name', v_row.name,
      'parentId', CASE WHEN v_row.parent_id IS NOT NULL THEN v_row.parent_id::TEXT END,
      'color', v_row.color,
      'role', CASE
        WHEN v_row.name = 'Inbox' THEN 'inbox'
        WHEN v_row.name = 'Sent' THEN 'sent'
        WHEN v_row.name = 'Drafts' THEN 'drafts'
        WHEN v_row.name = 'Trash' THEN 'trash'
        WHEN v_row.name = 'Spam' THEN 'spam'
        WHEN v_row.name = 'Archive' THEN 'archive'
        WHEN v_row.name = 'Templates' THEN 'templates'
        WHEN v_row.name = 'Snoozed' THEN 'snoozed'
        WHEN v_row.name = 'Scheduled' THEN 'scheduled'
        ELSE NULL
      END,
      'sortOrder', v_row.sort_order,
      'myRights', jsonb_build_object(
        'mayReadItems', v_row.can_read,
        'mayAddItems', v_row.can_manage,
        'mayRemoveItems', v_row.can_manage,
        'maySetSeen', v_row.can_read,
        'maySetKeywords', v_row.can_manage,
        'mayCreateChild', v_row.can_manage,
        'mayRename', v_row.can_manage AND v_row.tag_type = 'user',
        'mayDelete', v_row.can_manage AND v_row.tag_type = 'user',
        'maySubmit', v_row.can_submit
      ),
      'isSubscribed', v_row.imap_expose
    );
    -- Suppress counts before projection, including explicit property requests.
    IF v_row.can_read THEN
      v_obj := v_obj || jsonb_build_object(
        'totalEmails', v_row.total_count,
        'unreadEmails', v_row.unread_count,
        'totalThreads', v_row.total_count,
        'unreadThreads', v_row.unread_count
      );
    END IF;
    -- Property projection (RFC 8620 §5.1, #261): when p_properties is given,
    -- retain only requested keys plus id.
    IF p_properties IS NOT NULL THEN
      v_obj := (
        SELECT COALESCE(jsonb_object_agg(k, v), '{}'::JSONB)
        FROM jsonb_each(v_obj) AS e(k, v)
        WHERE e.k = 'id' OR e.k = ANY(p_properties)
      );
    END IF;
    v_result := v_result || v_obj;
    v_found := v_found || v_row.id::TEXT;
  END LOOP;

  RETURN public.build_jmap_get_response(
    p_mailbox_id, v_state, v_result, v_found,
    CASE WHEN p_ids IS NOT NULL
      THEN ARRAY(SELECT x::TEXT FROM unnest(p_ids) AS x) END
  );
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION public.jmap_mailbox_get(bigint,bigint[],text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jmap_mailbox_get(bigint,bigint[],text[]) TO setjoin_app, setjoin_worker;

-- jmap_mailbox_changes: return mailbox ids that changed since p_since_state.
CREATE OR REPLACE FUNCTION jmap_mailbox_changes(
  p_mailbox_id   BIGINT,
  p_since_state  TEXT
) RETURNS JSONB AS $$
DECLARE
  v_current BIGINT;
BEGIN
  SELECT jmap_mailbox_state INTO v_current
  FROM mailboxes WHERE id = p_mailbox_id;
  IF v_current IS NULL THEN
    RAISE EXCEPTION 'Account not found'
      USING ERRCODE = 'BZ006', HINT = '{"type":"accountNotFound"}';
  END IF;

  -- BZ011 on any state mismatch: future state (client ahead) OR gap (state advanced
  -- with no folder-change journal) — both cases are "cannot calculate changes".
  -- Equal state (no changes) falls through to the empty-but-correct return.
  IF p_since_state::BIGINT != v_current THEN
    RAISE EXCEPTION 'Cannot calculate changes'
      USING ERRCODE = 'BZ011', HINT = '{"type":"cannotCalculateChanges"}';
  END IF;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', p_since_state,
    'newState', v_current::TEXT,
    'hasMoreChanges', false,
    'created', '[]'::JSONB,
    'updated', '[]'::JSONB,
    'destroyed', '[]'::JSONB
  );
END;
$$ LANGUAGE plpgsql;

-- bump_mailbox_set_state: bump jmap_mailbox_state for the account and push on the
-- canonical 'tag:{mailbox_id}' channel (the channel the WS/IMAP consumers
-- subscribe to). Shared by the create/update/destroy halves of Mailbox/set so a
-- folder create/rename/destroy reaches the webmail. Returns the new state.
CREATE OR REPLACE FUNCTION bump_mailbox_set_state(
  p_mailbox_id BIGINT,
  p_event      TEXT
) RETURNS BIGINT AS $$
DECLARE
  v_new_state BIGINT;
BEGIN
  UPDATE mailboxes SET jmap_mailbox_state = jmap_mailbox_state + 1
  WHERE id = p_mailbox_id
  RETURNING jmap_mailbox_state INTO v_new_state;

  PERFORM app_notify('tag:' || p_mailbox_id,
    json_build_object('event', p_event, 'state', v_new_state)::TEXT);

  RETURN v_new_state;
END;
$$ LANGUAGE plpgsql;

-- All Mailbox/set phases lock the mailbox FOR UPDATE before touching tags
-- (#481). This serializes parent validation, reparenting and destruction
-- without upgrading a shared mailbox lock after taking tag locks.

-- Called after the mailbox lock, only for a non-null proposed parent.
-- A create has no child id yet. For a move, exclude the edge being replaced
-- and charge the entire moved subtree against the JMAP/FolderSync depth cap.
CREATE OR REPLACE FUNCTION public.jmap_mailbox_parent_valid(
  p_mailbox_id BIGINT,
  p_parent_id  BIGINT,
  p_child_id   BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_max_depth CONSTANT INT := 64; -- eas_folder_sync::MAX_DEPTH, top level is 1
  v_parent_depth INT;
BEGIN
  -- Require a root. A missing or foreign hop, a repeated id, the child
  -- itself or exhaustion of the depth budget all terminate short of one.
  WITH RECURSIVE ancestors(parent_id, visited) AS (
    SELECT t.parent_id, ARRAY[t.id]
      FROM public.tags t
     WHERE t.mailbox_id = p_mailbox_id AND t.id = p_parent_id
       AND t.id IS DISTINCT FROM p_child_id
    UNION ALL
    SELECT t.parent_id, a.visited || t.id
      FROM ancestors a JOIN public.tags t ON t.id = a.parent_id
     WHERE t.mailbox_id = p_mailbox_id AND t.id IS DISTINCT FROM p_child_id
       AND t.id <> ALL(a.visited) AND cardinality(a.visited) < v_max_depth - 1
  )
  SELECT cardinality(visited) INTO v_parent_depth FROM ancestors WHERE parent_id IS NULL;
  IF NOT FOUND THEN
    RETURN FALSE;
  END IF;
  IF p_child_id IS NULL THEN
    RETURN TRUE;
  END IF;

  -- Each tag has a single parent. The only possible back edge in this
  -- downward walk is the moved tag's old edge, which we must ignore.
  RETURN NOT EXISTS (
    WITH RECURSIVE subtree(id, depth) AS (
      SELECT t.id, v_parent_depth + 1
        FROM public.tags t
       WHERE t.mailbox_id = p_mailbox_id AND t.id = p_child_id
      UNION ALL
      SELECT t.id, s.depth + 1
        FROM subtree s JOIN public.tags t ON t.parent_id = s.id
       WHERE t.mailbox_id = p_mailbox_id AND t.id <> p_child_id
         AND s.depth <= v_max_depth
    )
    SELECT 1 FROM subtree WHERE depth > v_max_depth
  );
END;
$$;

REVOKE ALL ON FUNCTION public.jmap_mailbox_parent_valid(bigint,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jmap_mailbox_parent_valid(bigint,bigint,bigint) TO setjoin_app, setjoin_worker;

-- jmap_mailbox_set_create: create new user mailboxes (tags). A "mailbox" in this
-- system is a TAG (a folder is a tag); creating one inserts a user tag
-- (tag_type='user', imap_expose=TRUE) so it surfaces over IMAP + JMAP. System
-- mailboxes (Inbox/Sent/Drafts/Trash/Spam and the other location/snooze/quarantine
-- exclusive-group tags) are NOT creatable here — those carry product semantics and
-- already exist per mailbox — so a create that names one is rejected as notCreated.
-- p_creates maps a client create-key to a JMAP Mailbox object {name, parentId?,
-- sortOrder?, isSubscribed?}. The 'created' map echoes each key -> the new tag id.
CREATE OR REPLACE FUNCTION jmap_mailbox_set_create(
  p_mailbox_id BIGINT,
  p_creates    JSONB
) RETURNS JSONB AS $$
DECLARE
  v_key         TEXT;
  v_obj         JSONB;
  v_created     JSONB := '{}'::JSONB;
  v_notCreated  JSONB := '{}'::JSONB;
  v_new_id      BIGINT;
  v_name        TEXT;
  v_parent_id   BIGINT;
  v_changed     BOOLEAN := FALSE;
  v_new_state   BIGINT;
BEGIN
  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Account not found'
      USING ERRCODE = 'BZ006', HINT = '{"type":"accountNotFound"}';
  END IF;

  FOR v_key, v_obj IN SELECT * FROM jsonb_each(p_creates)
  LOOP
    BEGIN
      v_name := NULLIF(btrim(COALESCE(v_obj->>'name', '')), '');

      -- A name is required and must not collide with an exclusive-group system
      -- tag (Inbox/Sent/Drafts/Trash/Spam/Snoozed/Scheduled/Quarantined etc),
      -- which are product-reserved and created automatically per mailbox.
      IF v_name IS NULL THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidProperties',
            'properties', jsonb_build_array('name'),
            'description', 'name is required'));
        CONTINUE;
      END IF;

      IF EXISTS (
        SELECT 1 FROM tags
        WHERE mailbox_id = p_mailbox_id
          AND tag_type = 'system'
          AND LOWER(name) = LOWER(v_name)
      ) THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'forbidden',
            'description', 'cannot create a system mailbox'));
        CONTINUE;
      END IF;

      -- Check the entire chain even for a brand new leaf.
      v_parent_id := NULL;
      IF v_obj ? 'parentId' AND v_obj->>'parentId' IS NOT NULL THEN
        v_parent_id := (v_obj->>'parentId')::BIGINT;
        IF NOT public.jmap_mailbox_parent_valid(p_mailbox_id, v_parent_id, NULL) THEN
          v_notCreated := v_notCreated || jsonb_build_object(v_key,
            jsonb_build_object('type', 'invalidProperties',
              'properties', jsonb_build_array('parentId'),
              'description', 'parent mailbox not found'));
          CONTINUE;
        END IF;
      END IF;

      INSERT INTO tags (mailbox_id, parent_id, name, color, tag_type, sort_order, imap_expose)
      VALUES (
        p_mailbox_id, v_parent_id, v_name, normalize_tag_color(v_obj->>'color'), 'user',
        COALESCE((v_obj->>'sortOrder')::INT, 100),
        COALESCE((v_obj->>'isSubscribed')::BOOL, TRUE)
      )
      RETURNING id INTO v_new_id;

      v_created := v_created || jsonb_build_object(v_key,
        jsonb_build_object('id', v_new_id::TEXT));
      v_changed := TRUE;
    EXCEPTION
      WHEN unique_violation THEN
        -- A user tag with this name already exists in the mailbox.
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidProperties',
            'properties', jsonb_build_array('name'),
            'description', 'a mailbox with this name already exists'));
      WHEN OTHERS THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidArguments',
            'description', 'create failed'));
    END;
  END LOOP;

  IF v_changed THEN
    v_new_state := bump_mailbox_set_state(p_mailbox_id, 'mailbox_created');
  ELSE
    SELECT jmap_mailbox_state INTO v_new_state FROM mailboxes WHERE id = p_mailbox_id;
  END IF;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', CASE WHEN v_changed THEN (v_new_state - 1)::TEXT ELSE v_new_state::TEXT END,
    'newState', v_new_state::TEXT,
    'created', v_created,
    'notCreated', v_notCreated
  );
END;
$$ LANGUAGE plpgsql;

-- jmap_mailbox_set_destroy: destroy user mailboxes (tags). Per RFC 8621 §2.5 a
-- Mailbox may only be destroyed when empty (no Email belongs to it) — here that
-- means the tag has no message_tags rows; a non-empty tag returns notDestroyed
-- with a mailboxHasEmail SetError (NOT a cascade delete — message_tags has
-- ON DELETE CASCADE on tag_id, so a blind DELETE would silently strip the label
-- off live mail). System tags are never destroyable (forbidden). R3: every probe
-- and the DELETE are scoped to p_mailbox_id, so a foreign tag id is notFound.
CREATE OR REPLACE FUNCTION jmap_mailbox_set_destroy(
  p_mailbox_id BIGINT,
  p_ids        BIGINT[]
) RETURNS JSONB AS $$
DECLARE
  v_id          BIGINT;
  v_destroyed   JSONB := '[]'::JSONB;
  v_notDestroyed JSONB := '{}'::JSONB;
  v_tag_type    TEXT;
  v_has_email   BOOLEAN;
  v_has_child   BOOLEAN;
  v_changed     BOOLEAN := FALSE;
  v_new_state   BIGINT;
BEGIN
  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Account not found'
      USING ERRCODE = 'BZ006', HINT = '{"type":"accountNotFound"}';
  END IF;

  FOR v_id IN SELECT x FROM unnest(COALESCE(p_ids, ARRAY[]::BIGINT[])) AS x ORDER BY x
  LOOP
    BEGIN
      -- Block FK KEY SHARE from new children and message labels. Keep both
      -- probes in later statements so they see writers we waited for.
      SELECT tag_type INTO v_tag_type
      FROM tags WHERE id = v_id AND mailbox_id = p_mailbox_id FOR UPDATE;

      IF v_tag_type IS NULL THEN
        v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'notFound', 'description', 'mailbox not found'));
        CONTINUE;
      END IF;

      -- System tags (Inbox/Sent/Drafts/Trash/Spam, location/snooze/quarantine
      -- exclusive groups) carry product semantics and are never destroyable.
      IF v_tag_type = 'system' THEN
        v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'forbidden', 'description', 'cannot destroy a system mailbox'));
        CONTINUE;
      END IF;

      -- A mailbox can only be destroyed when it holds no Email (RFC 8621 §2.5).
      v_has_email := EXISTS (SELECT 1 FROM message_tags WHERE tag_id = v_id);
      IF v_has_email THEN
        v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'mailboxHasEmail', 'description', 'mailbox is not empty'));
        CONTINUE;
      END IF;

      -- Refuse to orphan child mailboxes (RFC 8621 §2.5 — must have no children).
      v_has_child := EXISTS (SELECT 1 FROM tags WHERE parent_id = v_id AND mailbox_id = p_mailbox_id);
      IF v_has_child THEN
        v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'mailboxHasChild', 'description', 'mailbox has child mailboxes'));
        CONTINUE;
      END IF;

      DELETE FROM tags WHERE id = v_id AND mailbox_id = p_mailbox_id AND tag_type = 'user';
      IF FOUND THEN
        v_destroyed := v_destroyed || to_jsonb(v_id::TEXT);
        v_changed := TRUE;
      ELSE
        v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'notFound', 'description', 'mailbox not found'));
      END IF;
    EXCEPTION WHEN OTHERS THEN
      v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
        jsonb_build_object('type', 'invalidArguments', 'description', 'destroy failed'));
    END;
  END LOOP;

  IF v_changed THEN
    v_new_state := bump_mailbox_set_state(p_mailbox_id, 'mailbox_destroyed');
  ELSE
    SELECT jmap_mailbox_state INTO v_new_state FROM mailboxes WHERE id = p_mailbox_id;
  END IF;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', CASE WHEN v_changed THEN (v_new_state - 1)::TEXT ELSE v_new_state::TEXT END,
    'newState', v_new_state::TEXT,
    'destroyed', v_destroyed,
    'notDestroyed', v_notDestroyed
  );
END;
$$ LANGUAGE plpgsql;

-- jmap_mailbox_set_update: update mailbox properties (name, parentId, sortOrder, isSubscribed).
-- Does NOT handle create or destroy.
CREATE OR REPLACE FUNCTION jmap_mailbox_set_update(
  p_mailbox_id BIGINT,
  p_updates    JSONB
) RETURNS JSONB AS $$
DECLARE
  v_id          BIGINT;
  v_patch       JSONB;
  v_updated     JSONB := '[]'::JSONB;
  v_notUpdated  JSONB := '{}'::JSONB;
  v_old_state   BIGINT;
  v_new_state   BIGINT;
  v_new_parent  BIGINT;
  v_parent_patch BOOLEAN := FALSE;
BEGIN
  SELECT jmap_mailbox_state INTO v_old_state FROM mailboxes WHERE id = p_mailbox_id FOR UPDATE;

  FOR v_id, v_patch IN SELECT k::BIGINT, v FROM jsonb_each(p_updates) AS t(k, v) ORDER BY k::BIGINT
  LOOP
    v_parent_patch := v_parent_patch OR (v_patch ? 'parentId');
    BEGIN
      -- Prevent rename/reparent/recolor of system tags (Inbox/Sent/… carry product
      -- semantics + render with icons, not user hues — recolor is meaningless there).
      IF EXISTS (SELECT 1 FROM tags WHERE id = v_id AND mailbox_id = p_mailbox_id AND tag_type = 'system'  -- #478: own tags only
                 AND (v_patch ? 'name' OR v_patch ? 'parentId' OR v_patch ? 'color')) THEN
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'invalidArguments', 'description', 'Cannot modify system tag'));
        CONTINUE;
      END IF;

      -- An explicit null detaches the tag, including from a corrupt chain.
      -- An absent parentId leaves the existing edge alone.
      IF v_patch ? 'parentId' AND v_patch->>'parentId' IS NOT NULL THEN
        v_new_parent := (v_patch->>'parentId')::BIGINT;
        IF NOT public.jmap_mailbox_parent_valid(p_mailbox_id, v_new_parent, v_id) THEN
          v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
            jsonb_build_object('type', 'invalidProperties',
              'properties', jsonb_build_array('parentId'),
              'description', 'invalid parent mailbox'));
          CONTINUE;
        END IF;
      END IF;

      -- color: patch-present + whitelist guarded in one COALESCE — an absent key or
      -- an out-of-whitelist hue both normalize to NULL and keep the existing color;
      -- only a present, whitelisted hue recolors the user tag.
      UPDATE tags SET
        name = COALESCE(v_patch->>'name', name),
        color = COALESCE(normalize_tag_color(v_patch->>'color'), color),
        parent_id = CASE WHEN v_patch ? 'parentId' THEN (v_patch->>'parentId')::BIGINT ELSE parent_id END,
        sort_order = COALESCE((v_patch->>'sortOrder')::INT, sort_order),
        imap_expose = COALESCE((v_patch->>'isSubscribed')::BOOL, imap_expose),
        updated_at = now()
      WHERE id = v_id AND mailbox_id = p_mailbox_id;

      IF FOUND THEN
        v_updated := v_updated || to_jsonb(v_id);
      ELSE
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'notFound', 'description', 'tag not found'));
      END IF;
    EXCEPTION WHEN OTHERS THEN
      v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
        jsonb_build_object('type', 'invalidArguments', 'description', 'update failed'));
    END;
  END LOOP;

  -- A rejected move must leave the locked state and tag channel untouched.
  -- Preserve the existing phase bump for batches without hierarchy edits.
  v_new_state := v_old_state;
  IF NOT v_parent_patch OR jsonb_array_length(v_updated) > 0 THEN
    v_new_state := bump_mailbox_set_state(p_mailbox_id, 'mailbox_updated');
  END IF;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', v_old_state::TEXT,
    'newState', v_new_state::TEXT,
    'updated', v_updated,
    'notUpdated', v_notUpdated
  );
END;
$$ LANGUAGE plpgsql;

-- jmap_mailbox_query: search mailboxes (tags) with filter/sort/pagination.
-- Returns {accountId, state, position, total, ids} per JMAP /query pattern.
CREATE OR REPLACE FUNCTION jmap_mailbox_query(
  p_mailbox_id BIGINT,
  p_filter     JSONB DEFAULT NULL,
  p_sort       JSONB DEFAULT NULL,
  p_position   INT   DEFAULT 0,
  p_limit      INT   DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_state     TEXT;
  v_total     BIGINT;
  v_ids       JSONB;
  v_where     TEXT := '';
  v_order     TEXT := 'ORDER BY t.sort_order, t.name';
  v_limit     INT  := COALESCE(p_limit, 50);
  v_filter_name TEXT;
  v_filter_role TEXT;
BEGIN
  IF v_limit < 1 THEN v_limit := 1; END IF;
  IF v_limit > 256 THEN v_limit := 256; END IF;

  SELECT jmap_mailbox_state::TEXT INTO v_state FROM mailboxes WHERE id = p_mailbox_id;
  IF v_state IS NULL THEN
    RAISE EXCEPTION 'Account not found'
      USING ERRCODE = 'BZ006', HINT = '{"type":"accountNotFound"}';
  END IF;

  v_where := format('t.mailbox_id = %s', p_mailbox_id);

  IF p_filter IS NOT NULL THEN
    -- RFC 8621 §2.3: an explicit null selects roots. Omission allows all levels.
    IF p_filter->'parentId' = 'null'::JSONB THEN
      v_where := v_where || ' AND t.parent_id IS NULL';
      -- Older versions returned descendants at this same mailbox counter.
      v_state := 'root1-' || v_state;
    ELSIF p_filter ? 'parentId' AND p_filter->>'parentId' IS NOT NULL THEN
      v_where := v_where || format(' AND t.parent_id = %s', (p_filter->>'parentId')::BIGINT);
    END IF;
    IF p_filter ? 'name' AND p_filter->>'name' IS NOT NULL THEN
      v_filter_name := p_filter->>'name';
      v_filter_name := '%' || v_filter_name || '%';
      v_where := v_where || format(' AND t.name ILIKE %L', v_filter_name);
    END IF;
    IF p_filter ? 'role' AND p_filter->>'role' IS NOT NULL THEN
      v_filter_role := p_filter->>'role';
      v_where := v_where || format(' AND LOWER(t.name) = LOWER(%L)', v_filter_role);
    END IF;
    IF p_filter ? 'hasAnyRole' AND (p_filter->>'hasAnyRole')::BOOL THEN
      v_where := v_where || ' AND LOWER(t.name) IN (''inbox'',''sent'',''drafts'',''trash'',''spam'',''archive'',''templates'')';
    END IF;
    IF p_filter ? 'isSubscribed' THEN
      v_where := v_where || format(' AND t.imap_expose = %L', (p_filter->>'isSubscribed')::BOOL);
    END IF;
  END IF;

  IF p_sort IS NOT NULL AND jsonb_array_length(p_sort) > 0 THEN
    v_order := 'ORDER BY ';
    FOR i IN 0..jsonb_array_length(p_sort)-1 LOOP
      DECLARE
        v_sort_obj JSONB := p_sort->i;
        v_prop     TEXT := v_sort_obj->>'property';
        v_asc      BOOL := COALESCE(v_sort_obj->>'isAscending', 'true') = 'true';
      BEGIN
        IF i > 0 THEN v_order := v_order || ', '; END IF;
        IF v_prop = 'sortOrder' THEN
          v_order := v_order || 't.sort_order ' || CASE WHEN v_asc THEN 'ASC' ELSE 'DESC' END;
        ELSIF v_prop = 'name' THEN
          v_order := v_order || 't.name ' || CASE WHEN v_asc THEN 'ASC' ELSE 'DESC' END;
        ELSE
          v_order := v_order || 't.sort_order ASC';
        END IF;
      END;
    END LOOP;
  END IF;

  EXECUTE 'SELECT COUNT(*) FROM tags t WHERE ' || v_where INTO v_total;
  EXECUTE 'SELECT COALESCE(to_jsonb(array_agg(id::TEXT)), ''[]''::JSONB) FROM (SELECT id FROM tags t WHERE ' || v_where || ' ' || v_order || ' LIMIT ' || v_limit || ' OFFSET ' || p_position || ') sub'
    INTO v_ids;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'state', v_state,
    'canCalculateChanges', true,
    'position', p_position,
    'total', v_total,
    'ids', COALESCE(v_ids, '[]'::JSONB)
  );
END;
$$ LANGUAGE plpgsql;

-- jmap_mailbox_query_changes: return mailbox ids that changed since a query state.
CREATE OR REPLACE FUNCTION jmap_mailbox_query_changes(
  p_mailbox_id         BIGINT,
  p_filter             JSONB DEFAULT NULL,
  p_sort               JSONB DEFAULT NULL,
  p_since_query_state  TEXT DEFAULT '0'
) RETURNS JSONB AS $$
DECLARE
  v_current_state BIGINT;
  v_since_state   BIGINT;
  v_roots BOOLEAN := COALESCE(p_filter->'parentId' = 'null'::JSONB, FALSE);
  v_query_state TEXT;
BEGIN
  IF NOT v_roots THEN
    v_since_state := p_since_query_state::BIGINT;
  END IF;

  SELECT jmap_mailbox_state INTO v_current_state FROM mailboxes WHERE id = p_mailbox_id;
  IF v_current_state IS NULL THEN
    RAISE EXCEPTION 'Account not found'
      USING ERRCODE = 'BZ006', HINT = '{"type":"accountNotFound"}';
  END IF;

  -- No tombstones are available for a delta. Only the exact versioned
  -- token proves a root listing used the corrected filter. Preserve numeric
  -- comparison for every other query, including unfiltered mailbox scope.
  v_query_state := CASE WHEN v_roots THEN 'root1-' ELSE '' END || v_current_state::TEXT;
  IF (v_roots AND p_since_query_state IS DISTINCT FROM v_query_state)
     OR (NOT v_roots AND v_since_state != v_current_state) THEN
    RAISE EXCEPTION 'Cannot calculate changes'
      USING ERRCODE = 'BZ011', HINT = '{"type":"cannotCalculateChanges"}';
  END IF;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldQueryState', p_since_query_state,
    'newQueryState', v_query_state,
    'removed', '[]'::JSONB,
    'added', '[]'::JSONB
  );
END;
$$ LANGUAGE plpgsql;
