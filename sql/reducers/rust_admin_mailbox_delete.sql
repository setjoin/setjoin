-- Admin mailbox deletion transaction (worker credential):
-- aliases, attachments, messages, folders, then the mailbox, in this order and
-- one transaction. The domain-scope predicate rides in the same statements
-- (R3); a missing mailbox or one outside the actor's domain changes nothing
-- and returns false (404 for global/missing, 403/404 for scoped).
CREATE OR REPLACE FUNCTION rust_admin_mailbox_delete(
 p_mailbox bigint,p_domain_scope bigint
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
BEGIN
 PERFORM admin_authority_fence();
 PERFORM 1 FROM mailboxes
  WHERE id=p_mailbox AND (COALESCE(p_domain_scope,0)=0 OR domain_id=p_domain_scope)
  FOR UPDATE;
 IF NOT FOUND THEN
  RETURN false;
 END IF;
 DELETE FROM aliases WHERE mailbox_id=p_mailbox;
 DELETE FROM message_attachments WHERE message_id IN (SELECT id FROM messages WHERE mailbox_id=p_mailbox);
 DELETE FROM messages WHERE mailbox_id=p_mailbox;
 DELETE FROM folders WHERE mailbox_id=p_mailbox;
 DELETE FROM mailboxes WHERE id=p_mailbox AND (COALESCE(p_domain_scope,0)=0 OR domain_id=p_domain_scope);
 RETURN true;
END;
$$;
