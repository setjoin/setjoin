-- dlp_check(): canonical outbound & draft DLP evaluator under a 500ms wall-clock budget
-- enforced cooperatively via clock_timestamp() checks between and after operations
-- (raising ERRCODE 57014 on overrun without altering caller statement_timeout).
CREATE OR REPLACE FUNCTION public.dlp_check(
  p_mailbox_id  bigint,
  p_domain_id   bigint,
  p_subject     text,
  p_body_text   text,
  p_body_html   text,
  p_attachments jsonb DEFAULT '[]'::jsonb
) RETURNS TABLE(violated boolean, policy_id bigint, action text, reason text)
  SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_policy      RECORD;
  v_content     TEXT;
  v_match_count INT;
  v_total_count INT;
  v_att         JSONB;
  v_blocked     BOOL := FALSE;
  v_budget_ms   INT := LEAST(GREATEST(COALESCE(NULLIF(current_setting('app.dlp_budget_ms', true), '')::INT, 500), 0), 500);
  v_deadline    TIMESTAMPTZ := clock_timestamp() + make_interval(secs => v_budget_ms::DOUBLE PRECISION / 1000.0);
BEGIN
  IF clock_timestamp() >= v_deadline THEN
    RAISE EXCEPTION 'DLP evaluation budget exceeded' USING ERRCODE = '57014';
  END IF;
  v_content := lower(coalesce(p_subject,'') || ' ' || coalesce(p_body_text,'') || ' ' || coalesce(p_body_html,''));

  FOR v_policy IN
    SELECT dp.* FROM dlp_policies dp
    WHERE dp.enabled = TRUE
      AND (dp.domain_id IS NULL OR dp.domain_id = p_domain_id)
      AND (dp.applies_to_all = TRUE OR EXISTS (
        SELECT 1 FROM dlp_policy_targets dpt
        WHERE dpt.policy_id = dp.id AND dpt.mailbox_id = p_mailbox_id
      ))
    ORDER BY dp.priority
  LOOP
    IF clock_timestamp() >= v_deadline THEN
      RAISE EXCEPTION 'DLP evaluation budget exceeded' USING ERRCODE = '57014';
    END IF;

    -- Regex check
    IF array_length(v_policy.regex_patterns, 1) > 0 THEN
      FOR i IN 1..array_length(v_policy.regex_patterns, 1) LOOP
        IF clock_timestamp() >= v_deadline THEN
          RAISE EXCEPTION 'DLP evaluation budget exceeded' USING ERRCODE = '57014';
        END IF;
        IF v_content ~* v_policy.regex_patterns[i] THEN
          IF clock_timestamp() >= v_deadline THEN
            RAISE EXCEPTION 'DLP evaluation budget exceeded' USING ERRCODE = '57014';
          END IF;
          v_blocked := TRUE;
          RETURN QUERY SELECT TRUE, v_policy.id, v_policy.action,
            'Matched regex: ' || v_policy.regex_patterns[i];
        END IF;
      END LOOP;
    END IF;

    IF v_blocked THEN CONTINUE; END IF;

    -- Keyword check
    IF array_length(v_policy.keywords, 1) > 0 THEN
      v_match_count := 0;
      v_total_count := array_length(v_policy.keywords, 1);
      FOR i IN 1..v_total_count LOOP
        IF clock_timestamp() >= v_deadline THEN
          RAISE EXCEPTION 'DLP evaluation budget exceeded' USING ERRCODE = '57014';
        END IF;
        IF v_content LIKE '%' || lower(v_policy.keywords[i]) || '%' THEN
          v_match_count := v_match_count + 1;
        END IF;
      END LOOP;
      IF clock_timestamp() >= v_deadline THEN
        RAISE EXCEPTION 'DLP evaluation budget exceeded' USING ERRCODE = '57014';
      END IF;
      IF v_match_count::REAL / v_total_count >= v_policy.min_confidence THEN
        v_blocked := TRUE;
        RETURN QUERY SELECT TRUE, v_policy.id, v_policy.action,
          'Matched keywords: ' || v_match_count || '/' || v_total_count;
      END IF;
    END IF;

    IF v_blocked THEN CONTINUE; END IF;

    -- Attachment checks
    FOR v_att IN SELECT * FROM jsonb_array_elements(p_attachments) LOOP
      IF clock_timestamp() >= v_deadline THEN
        RAISE EXCEPTION 'DLP evaluation budget exceeded' USING ERRCODE = '57014';
      END IF;
      -- File type check
      IF array_length(v_policy.blocked_file_types, 1) > 0 THEN
        FOR i IN 1..array_length(v_policy.blocked_file_types, 1) LOOP
          IF clock_timestamp() >= v_deadline THEN
            RAISE EXCEPTION 'DLP evaluation budget exceeded' USING ERRCODE = '57014';
          END IF;
          IF lower(v_att->>'filename') LIKE '%.' || lower(v_policy.blocked_file_types[i]) THEN
            IF clock_timestamp() >= v_deadline THEN
              RAISE EXCEPTION 'DLP evaluation budget exceeded' USING ERRCODE = '57014';
            END IF;
            v_blocked := TRUE;
            RETURN QUERY SELECT TRUE, v_policy.id, v_policy.action,
              'Blocked file type: ' || (v_att->>'filename');
          END IF;
        END LOOP;
      END IF;

      -- Size check
      IF clock_timestamp() >= v_deadline THEN
        RAISE EXCEPTION 'DLP evaluation budget exceeded' USING ERRCODE = '57014';
      END IF;
      IF v_policy.max_attachment_size > 0 AND (v_att->>'size_bytes')::BIGINT > v_policy.max_attachment_size THEN
        v_blocked := TRUE;
        RETURN QUERY SELECT TRUE, v_policy.id, v_policy.action,
          'Oversized attachment: ' || (v_att->>'filename');
      END IF;
    END LOOP;
  END LOOP;

  IF clock_timestamp() >= v_deadline THEN
    RAISE EXCEPTION 'DLP evaluation budget exceeded' USING ERRCODE = '57014';
  END IF;

  RETURN QUERY SELECT FALSE, NULL::BIGINT, NULL::TEXT, NULL::TEXT;
END;
$$ LANGUAGE plpgsql;
