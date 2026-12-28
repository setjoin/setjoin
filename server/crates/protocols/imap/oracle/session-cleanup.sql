-- Disposable IMAP fixture 3 only (#345). Recover a committed, interrupted
-- gateway projection before the ordinary per-message triggers and cascades.
-- Only the append-only audit log and the inert, owner-seeded prefix qualify.
DO $cleanup$
BEGIN
  SET LOCAL session_replication_role = replica;
  DELETE FROM mailbox_audit_log WHERE mailbox_id BETWEEN 9345021 AND 9345029;
  WITH prefix AS (
    DELETE FROM messages m USING tags t
     WHERE m.mailbox_id = 9345021 AND t.mailbox_id = m.mailbox_id
       AND t.id = m.folder_id AND t.name = 'Empty' AND t.imap_uid_validity = 6666
       AND m.id BETWEEN 9346000001 AND 9346100000
       AND m.imap_uid = 2 * (m.id - 9346000000)
       AND m.message_id = '<bulk-' || (m.id - 9346000000) || '@imap3.test>'
       AND m.raw_ref = 'bulk/' || (m.id - 9346000000)
    RETURNING m.id, m.received_at, m.folder_id, m.imap_uid
  ), ledger AS (
    DELETE FROM imap_membership_uid_ledger l USING prefix p
     WHERE (l.tag_id, l.imap_uid, l.message_id, l.received_at)
         = (p.folder_id, p.imap_uid, p.id, p.received_at)
  )
  DELETE FROM message_tags mt USING prefix p
   WHERE (mt.tag_id, mt.imap_uid, mt.message_id, mt.received_at)
       = (p.folder_id, p.imap_uid, p.id, p.received_at);
  SET LOCAL session_replication_role = origin;
END;
$cleanup$;
-- The real final row (9346100001) must take the normal deletion path.
DELETE FROM jmap_changes_journal WHERE mailbox_id BETWEEN 9345021 AND 9345029;
DELETE FROM orphaned_message_blobs WHERE raw_ref LIKE 'imap3/%';
DELETE FROM messages WHERE mailbox_id BETWEEN 9345021 AND 9345029;
DELETE FROM user_imap_settings WHERE user_id BETWEEN 9345011 AND 9345019;
DELETE FROM app_passwords WHERE user_id BETWEEN 9345011 AND 9345019;
DELETE FROM tags WHERE mailbox_id BETWEEN 9345021 AND 9345029;
DELETE FROM mailboxes WHERE id BETWEEN 9345021 AND 9345029;
DELETE FROM users WHERE id BETWEEN 9345011 AND 9345019;
DELETE FROM domains WHERE id = 9345001;
DELETE FROM auth_event_log WHERE email LIKE '%@imap3.test';
