-- get_approval_delegation(p_user_id): read the caller's out-of-office approval entrust
-- V286 enforces FORCE RLS. A caller reads their own latest delegation.
-- Resolution for a different approver uses approval_active_delegate.
CREATE OR REPLACE FUNCTION get_approval_delegation(p_user_id bigint)
RETURNS approval_delegations AS $$
  SELECT * FROM approval_delegations
   WHERE delegator_user_id = p_user_id
   ORDER BY created_at DESC
   LIMIT 1;
$$ LANGUAGE sql STABLE;
