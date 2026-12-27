-- mailserver/sql/reducers/drive_alarm_evaluate.sql
-- Standalone worker transaction. Resolve global rules to the most-hit
-- space before ordering audit keys. Prefix matching treats only a trailing
-- star as special, never SQL wildcard characters.
CREATE OR REPLACE FUNCTION drive_alarm_action_matches(p_action TEXT, p_pattern TEXT) RETURNS boolean
LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN right(p_pattern, 1) = '*'
              THEN left(p_action, length(p_pattern) - 1) = left(p_pattern, length(p_pattern) - 1)
              ELSE p_action = p_pattern END;
$$;

CREATE OR REPLACE FUNCTION drive_alarm_evaluate() RETURNS INT AS $$
DECLARE
  v_fired INT := 0;
  v_rule RECORD;
BEGIN
  PERFORM public.work_queue_require_worker();
  FOR v_rule IN
    SELECT r.id, r.action_pattern, r.window_minutes, hit.space_id, hit.hits
      FROM drive_audit_alarms r
      CROSS JOIN LATERAL (
        SELECT a.space_id, sum(count(*)) OVER ()::bigint AS hits
          FROM drive_audit_log a
         WHERE (r.space_id IS NULL OR a.space_id = r.space_id)
           AND a.occurred_at > now() - make_interval(mins => r.window_minutes)
           AND a.action <> 'alarm.fire'
           AND drive_alarm_action_matches(a.action, r.action_pattern)
         GROUP BY a.space_id
         ORDER BY count(*) DESC, a.space_id LIMIT 1
      ) hit
     WHERE r.enabled AND hit.hits >= r.threshold
     ORDER BY hit.space_id, r.id
  LOOP
    -- Serialize the dedupe check with other evaluators. A global rule's
    -- locus may change, so check its receipt across all spaces.
    PERFORM pg_advisory_xact_lock(hashtext('drive_audit_' || v_rule.space_id::text));
    IF NOT EXISTS (
      SELECT 1 FROM drive_audit_log
       WHERE action = 'alarm.fire' AND target_type = 'alarm' AND target_id = v_rule.id
         AND occurred_at > now() - make_interval(mins => v_rule.window_minutes)
    ) THEN
      PERFORM drive_access_audit(NULL, v_rule.space_id, 'alarm.fire', 'alarm', v_rule.id,
                                 NULL, jsonb_build_object('pattern', v_rule.action_pattern,
                                                          'hits', v_rule.hits,
                                                          'windowMinutes', v_rule.window_minutes),
                                 NULL, 'threshold crossed');
      PERFORM app_notify('drive-alarm', json_build_object(
        'ruleId', v_rule.id, 'spaceId', v_rule.space_id, 'pattern', v_rule.action_pattern,
        'hits', v_rule.hits)::text);
      v_fired := v_fired + 1;
    END IF;
  END LOOP;
  RETURN v_fired;
END;
$$ LANGUAGE plpgsql;
