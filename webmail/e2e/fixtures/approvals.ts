import { randomUUID } from 'node:crypto';
import { psql } from '../helpers';

const group = 'review@moderation.test';
const member = 'member@moderation.test';

// A real hold and a per-case sender and message reference keep the queue and
// delivery assertions independent of other projects, reruns, and adjacent specs.
export function holdPost() {
  const ref = `review-${randomUUID()}`;
  const sender = `${ref}@outside.test`;
  const id = psql(`
    WITH settings AS MATERIALIZED (
      SELECT set_config('app.audit_hmac_key', 'e2e-audit-hmac-key-32-bytes-fixed', true)
    )
    SELECT group_moderation_hold(g.id, '${sender}', '${ref}',
      jsonb_build_object('mail_from', '${sender}', 'rcpt_to', mb.email),
      jsonb_build_object(
        'p_raw_ref', '${ref}', 'p_message_id', '${ref}', 'p_from_addr', '${sender}',
        'p_from_name', 'Sender', 'p_rcpt_addr', mb.email,
        'p_to_addrs', '[]'::jsonb, 'p_cc_addrs', '[]'::jsonb, 'p_bcc_addrs', '[]'::jsonb,
        'p_subject', 'Moderated message', 'p_body_text', 'Held content',
        'p_size_bytes', 100, 'p_has_attachments', false, 'p_sent_at', clock_timestamp(),
        'p_spf_result', 'pass', 'p_dkim_result', 'pass', 'p_dmarc_result', 'pass',
        'p_spam_score', 3.7, 'p_spam_headers', '[]'::jsonb, 'p_is_external', true,
        'p_sender_display_name', 'Sender', 'p_is_name_spoof', false, 'p_depth', 0,
        'p_smime_status', 'valid', 'p_smime_signer_email', '${sender}',
        'p_smime_signer_cn', 'Sender', 'p_smime_issuer_cn', 'Test CA'))
    FROM distribution_groups g JOIN mailboxes mb ON mb.id = g.mailbox_id
    JOIN mailboxes reviewer ON reviewer.id = g.moderator_mailbox_id CROSS JOIN settings
    WHERE mb.email = '${group}' AND reviewer.email = 'admin@test.local' AND g.moderated`);
  if (!/^[1-9]\d*$/.test(id)) throw new Error('Expected one moderated post.');
  const [approver, expiresAt, revision] = psql(`
    SELECT r.approver_ref, floor(extract(epoch FROM r.expires_at)), r.revision
    FROM approval_requests r JOIN users u ON u.id = r.approver_ref
    WHERE r.id = ${id} AND r.consumer_type = 'mail.group_moderation'
      AND r.approver_kind = 'user' AND u.email = 'admin@test.local'`).split('|');
  if (![approver, expiresAt, revision].every(n => /^[1-9]\d*$/.test(n))) {
    throw new Error('Expected a live assignment and revision.');
  }
  return { id, ref, approver, expiresAt, revision, subject: `Moderate post from ${sender} to group` };
}

export function moderationState(post: ReturnType<typeof holdPost>) {
  return JSON.parse(psql(`
    SELECT json_build_object('status', r.status, 'revision', r.revision,
      'held', (SELECT count(*) FROM held_inbound_messages
        WHERE approval_request_id = r.id AND raw_ref = '${post.ref}'),
      'delivered', (SELECT count(*) FROM messages m JOIN mailboxes mb ON mb.id = m.mailbox_id
        WHERE mb.email = '${member}' AND m.raw_ref = '${post.ref}'))
    FROM approval_requests r WHERE r.id = ${post.id} AND r.approver_kind = 'user'
      AND r.approver_ref = ${post.approver} AND r.consumer_type = 'mail.group_moderation'`));
}
