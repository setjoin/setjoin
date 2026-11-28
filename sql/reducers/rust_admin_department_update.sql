-- DepartmentsHandler.Update after edge decode: scope checks, SECFIX4 org-wide
-- guard, up-front input validation (empty body, non-positive/self/descendant
-- parentId, out-of-range sortOrder all return 400 before any mutation; #184),
-- and atomic subtree path rewrite + field UPDATE in one transaction. Any
-- unexpected SQL error propagates so the entire transaction rolls back cleanly
-- (never leaving rewritten subtree paths behind).
-- p_name/p_ldap_ou '' and p_parent/p_sort NULL mean "absent".
CREATE OR REPLACE FUNCTION rust_admin_department_update(
 p_actor bigint,p_id bigint,p_name text,p_parent bigint,p_ldap_ou text,p_sort bigint,p_grant_domain bigint
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE
 v_ok boolean; v_old text; v_parent_path text := ''; v_name text; v_new text;
 v_p_name text := COALESCE(p_name, ''); v_p_ldap_ou text := COALESCE(p_ldap_ou, '');
 v_sets text[] := ARRAY[]::text[]; v_args text[] := ARRAY[]::text[]; v_sql text;
BEGIN
 SELECT admin_scope_within(p_actor,'ou',p_id,p_grant_domain) INTO v_ok;
 IF v_ok IS NOT TRUE THEN
  RETURN jsonb_build_object('status',403,'detail','department not within your administrative scope');
 END IF;
 -- Owner-approved security fix 2026-11-05 (#402, #510): departments carry no domain, so the
 -- tree is an organization-wide object. An actor whose users.create grants reach a whole domain
 -- (a grant with no OU/set narrowing) may not create, rename, move or delete departments unless
 -- one of them is organization-wide; OU/set-confined actors stay inside their subtree through
 -- admin_scope_within. Derived from grants that carry users.create only; same transaction.
 IF NOT admin_org_wide_grant(p_actor,ARRAY['users.create'])
    AND admin_perm_unconfined(p_actor,ARRAY['users.create']) THEN
  RETURN jsonb_build_object('status',403,'detail','department not within your administrative scope');
 END IF;
 IF p_parent IS NOT NULL AND p_parent > 0 THEN
  SELECT admin_scope_within(p_actor,'ou',p_parent,p_grant_domain) INTO v_ok;
  IF v_ok IS NOT TRUE THEN
   RETURN jsonb_build_object('status',403,'detail','department not within your administrative scope');
  END IF;
 END IF;
 -- Validate all inputs before mutating anything (#184).
 IF p_parent IS NOT NULL AND p_parent <= 0 THEN
  RETURN jsonb_build_object('status',400,'detail','invalid parentId');
 END IF;
 IF p_parent IS NOT NULL AND p_parent = p_id THEN
  RETURN jsonb_build_object('status',400,'detail','department cannot be its own parent');
 END IF;
 IF p_sort IS NOT NULL AND (p_sort < -2147483648 OR p_sort > 2147483647) THEN
  RETURN jsonb_build_object('status',400,'detail','invalid sortOrder');
 END IF;
 IF v_p_name = '' AND v_p_ldap_ou = '' AND p_parent IS NULL AND p_sort IS NULL THEN
  RETURN jsonb_build_object('status',400,'detail','no fields to update');
 END IF;
 IF v_p_name <> '' OR p_parent IS NOT NULL THEN
  SELECT path INTO v_old FROM departments WHERE id=p_id FOR UPDATE;
  IF NOT FOUND THEN RETURN jsonb_build_object('status',404,'detail','department not found'); END IF;
  v_name := v_p_name;
  IF v_name = '' THEN v_name := (string_to_array(v_old,'/'))[cardinality(string_to_array(v_old,'/'))]; END IF;
  IF p_parent IS NOT NULL THEN
   SELECT path INTO v_parent_path FROM departments WHERE id=p_parent;
   IF NOT FOUND THEN RETURN jsonb_build_object('status',400,'detail','parent not found'); END IF;
   IF EXISTS (
    WITH RECURSIVE anc(id, parent_id, visited) AS (
     SELECT id, parent_id, ARRAY[id] FROM departments WHERE id = p_parent
     UNION ALL
     SELECT d.id, d.parent_id, a.visited || d.id
       FROM departments d
       JOIN anc a ON d.id = a.parent_id
      WHERE NOT (d.id = ANY(a.visited))
    )
    SELECT 1 FROM anc WHERE id = p_id
   ) THEN
    RETURN jsonb_build_object('status',400,'detail','cannot move department under its own descendant');
   END IF;
  END IF;
  v_new := v_name;
  IF v_parent_path <> '' THEN v_new := v_parent_path || '/' || v_name; END IF;
  WITH RECURSIVE subtree(id, path, visited) AS (
   SELECT id, path, ARRAY[id] FROM departments WHERE id = p_id
   UNION ALL
   SELECT d.id, d.path, s.visited || d.id
     FROM departments d
     JOIN subtree s ON d.parent_id = s.id
    WHERE NOT (d.id = ANY(s.visited))
  )
  UPDATE departments d SET path = v_new || SUBSTRING(s.path FROM LENGTH(v_old)+1)
  FROM subtree s WHERE d.id = s.id;
 END IF;
 IF v_p_name <> '' THEN v_sets := v_sets || ('name = $' || (cardinality(v_sets)+1)); v_args := v_args || v_p_name; END IF;
 IF v_p_ldap_ou <> '' THEN v_sets := v_sets || ('ldap_ou = $' || (cardinality(v_sets)+1)); v_args := v_args || v_p_ldap_ou; END IF;
 IF p_parent IS NOT NULL THEN v_sets := v_sets || ('parent_id = $' || (cardinality(v_sets)+1) || '::bigint'); v_args := v_args || p_parent::text; END IF;
 IF p_sort IS NOT NULL THEN v_sets := v_sets || ('sort_order = $' || (cardinality(v_sets)+1) || '::bigint::integer'); v_args := v_args || p_sort::text; END IF;
 v_sql := 'UPDATE departments SET ' || array_to_string(v_sets,', ') || ' WHERE id = $' || (cardinality(v_sets)+1) || '::bigint';
 CASE cardinality(v_sets)
  WHEN 1 THEN EXECUTE v_sql USING v_args[1], p_id;
  WHEN 2 THEN EXECUTE v_sql USING v_args[1], v_args[2], p_id;
  WHEN 3 THEN EXECUTE v_sql USING v_args[1], v_args[2], v_args[3], p_id;
  ELSE EXECUTE v_sql USING v_args[1], v_args[2], v_args[3], v_args[4], p_id;
 END CASE;
 RETURN jsonb_build_object('status',204);
END;
$$;
