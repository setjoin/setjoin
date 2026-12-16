-- dlp_check_outbound(): evaluates dlp_check() (enforcing its cooperative 500ms
-- clock_timestamp() budget without altering caller statement_timeout). Optionally logs
-- to dlp_violations (when p_message_id IS NOT NULL) and enforces blocking verdicts (BZ005).
-- deps: dlp_check
CREATE OR REPLACE FUNCTION dlp_check_outbound(
  p_mailbox_id    BIGINT,
  p_domain_id     BIGINT,
  p_subject       TEXT,
  p_body_text     TEXT,
  p_body_html     TEXT,
  p_attachments   JSONB,
  p_message_id    BIGINT DEFAULT NULL
) RETURNS TABLE (
  violated   BOOLEAN,
  policy_id  BIGINT,
  action     TEXT,
  reason     TEXT
) SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_hit RECORD;
BEGIN
  SELECT d.violated, d.policy_id, d.action, d.reason
    INTO v_hit
    FROM dlp_check(p_mailbox_id, p_domain_id, p_subject, p_body_text, p_body_html, p_attachments) d
   LIMIT 1;

  IF COALESCE(v_hit.violated, FALSE) THEN
    IF p_message_id IS NOT NULL THEN
      INSERT INTO dlp_violations (policy_id, message_id, mailbox_id, violation_type, matched_text, action_taken)
      VALUES (v_hit.policy_id, p_message_id, p_mailbox_id, 'content_match', v_hit.reason, v_hit.action);
    END IF;
    IF v_hit.action = 'block' THEN
      RAISE EXCEPTION 'Message blocked by DLP policy'
        USING ERRCODE = 'BZ005',
              HINT = jsonb_build_object('type', 'dlp_blocked', 'policy_id', v_hit.policy_id, 'reason', v_hit.reason)::TEXT;
    END IF;
  END IF;

  RETURN QUERY SELECT COALESCE(v_hit.violated, FALSE), v_hit.policy_id, v_hit.action, v_hit.reason;
END;
$$ LANGUAGE plpgsql;
