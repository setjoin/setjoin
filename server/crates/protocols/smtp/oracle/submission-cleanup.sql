-- Disposable gofree_e2e_smtp5 only. Fixed IDs 9501xxx.
BEGIN;
SET LOCAL session_replication_role='replica';
DELETE FROM mailbox_audit_log WHERE mailbox_id BETWEEN 9501021 AND 9501023;
DELETE FROM audit_log WHERE user_id BETWEEN 9501011 AND 9501015;
COMMIT;
BEGIN;
DELETE FROM auth_event_log WHERE user_id BETWEEN 9501011 AND 9501015 OR email LIKE '%@smtp5.test';
DELETE FROM auth_attempts WHERE target_username LIKE '%@smtp5.test';
DELETE FROM login_events WHERE user_id BETWEEN 9501011 AND 9501015 OR (user_id IS NULL AND client='smtp' AND source_ip='127.0.0.1');
DELETE FROM auth_lockouts WHERE lockout_key LIKE '%smtp5.test%' OR lockout_key='ip:127.0.0.1';
DELETE FROM device_registry WHERE user_id BETWEEN 9501011 AND 9501015;
DELETE FROM threat_feed_blocks WHERE source='smtp5';
DELETE FROM ip_rules WHERE description='smtp5';
DELETE FROM conditional_access_policies WHERE id=9501900;
DELETE FROM rate_limit_counters WHERE key LIKE 'ip:127.0.0.1%' OR key LIKE 'acct:%smtp5.test' OR key='acct:' OR key LIKE 'auth:smtp:%';
DELETE FROM app_passwords WHERE user_id BETWEEN 9501011 AND 9501015;
DELETE FROM guest_accounts WHERE user_id BETWEEN 9501011 AND 9501015;
DELETE FROM webhook_publications WHERE subject_user_id BETWEEN 9501011 AND 9501015 OR subject_mailbox_id BETWEEN 9501021 AND 9501023;
DELETE FROM outbound_queue_hot WHERE mailbox_id BETWEEN 9501021 AND 9501023 OR from_addr LIKE '%@smtp5.test';
DELETE FROM outbound_queue WHERE mailbox_id BETWEEN 9501021 AND 9501023 OR from_addr LIKE '%@smtp5.test';
DELETE FROM delivery_attempts WHERE mailbox_id BETWEEN 9501021 AND 9501023;
DELETE FROM push_intents WHERE mailbox_id BETWEEN 9501021 AND 9501023;
DELETE FROM dlp_violations WHERE mailbox_id BETWEEN 9501021 AND 9501023;
DELETE FROM message_trace WHERE details->>'mailbox_id' IN ('9501021','9501022','9501023');
DELETE FROM notify_intents WHERE channel IN ('tag:9501021','tag:9501022','tag:9501023');
COMMIT;

-- Release message partition locks before deleting identities. Keep hold checks
-- and the mailbox, tag and IMAP membership UID ledger cascades active.
BEGIN;
-- Simulate passage of the baseline 30 days only for these synthetic deliveries.
-- A hold or changed deadline still blocks DELETE and rolls back this update.
UPDATE message_retention_tags r SET expires_at = now() - interval '1 day'
  FROM messages m
  JOIN mailboxes mb ON mb.id = m.mailbox_id
  JOIN domains d ON d.id = mb.domain_id
  JOIN users u ON u.id = mb.user_id AND u.domain_id = d.id AND u.email = mb.email
  JOIN retention_policies p ON p.id = 1 AND p.domain_id IS NULL
      AND p.is_default AND p.action = 'delete' AND p.retain_days = 30
 WHERE (r.message_id, r.received_at) = (m.id, m.received_at)
   AND r.policy_id = p.id AND isfinite(r.expires_at) AND r.expires_at > now()
   AND r.expires_at = m.received_at + interval '30 days'
   AND d.id = 9501001 AND d.name = 'smtp5.test'
   AND mb.type = 'personal' AND mb.is_primary AND NOT mb.litigation_hold AND NOT m.held
   AND (m.mailbox_id, mb.user_id, mb.email) IN (
       (9501021, 9501011, 'alice@smtp5.test'),
       (9501022, 9501012, 'bob@smtp5.test'),
       (9501023, 9501013, 'guest@smtp5.test')
   );
DELETE FROM messages WHERE mailbox_id BETWEEN 9501021 AND 9501023;
COMMIT;

-- Alias deletion needs the live mailbox lifecycle row. The deferred primary
-- mailbox check must see the user deletion in the same transaction.
BEGIN;
DELETE FROM aliases WHERE mailbox_id BETWEEN 9501021 AND 9501023;
DELETE FROM mailboxes WHERE id BETWEEN 9501021 AND 9501023;
DELETE FROM users WHERE id BETWEEN 9501011 AND 9501015;
DELETE FROM domains WHERE id=9501001;
COMMIT;
