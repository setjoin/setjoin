# Run isolationtester with a disposable pgTAP database clone and its test
# loader role. All business operations below run as the scoped application.
# Require seven blocked statements and their completions, the final marker,
# and no errors. Discard the clone after each run.
setup
{
  INSERT INTO domains(id,name,is_local) OVERRIDING SYSTEM VALUE VALUES (97900,'approval-race.test',true);
  INSERT INTO users(id,username,domain_id,email,display_name,enabled) OVERRIDING SYSTEM VALUE VALUES
    (97910,'race-owner',97900,'owner@approval-race.test','Race Owner',true),
    (97911,'race-reviewer',97900,'reviewer@approval-race.test','Race Reviewer',true);
  INSERT INTO mailboxes(id,user_id,domain_id,email,display_name,type,is_primary) OVERRIDING SYSTEM VALUE VALUES
    (97920,97910,97900,'owner@approval-race.test','Race Owner','personal',true),
    (97921,97911,97900,'reviewer@approval-race.test','Race Reviewer','personal',true);
  INSERT INTO admin_role_groups(id,name,permissions) OVERRIDING SYSTEM VALUE
  VALUES (97925,'race-reviewer',ARRAY['approvals.manage']);
  INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES (97911,97925,97911);
  INSERT INTO approval_requests(id,consumer_type,requester_user_id,subject,payload,approver_kind,approver_ref,expires_at)
  SELECT n,'guest.invite',97910,'race-' || n,jsonb_build_object(),'user',97911,now()+interval '1 hour'
  FROM generate_series(97931,97933) n;
}

session "first"
step "take" { BEGIN; SET LOCAL ROLE setjoin_app; SET LOCAL app.current_user_id='97911'; }
step "win" { SELECT status FROM guest_invite_approval_decide(97931,97911,'deny','committed'); }
step "abandon" { SELECT status FROM guest_invite_approval_decide(97932,97911,'deny','rolled back'); }
step "expire" { UPDATE approval_requests SET expires_at=clock_timestamp() WHERE id=97933; }
step "lock_due" { SELECT id FROM approval_requests WHERE id=97933 AND approver_ref=97911 FOR UPDATE; }
step "first_policy"
{
  SELECT rust_approval_policy_create(97911,
    jsonb_build_object('consumerType','guest.invite','name','first','conditions',jsonb_build_object(),
      'approverSpec',jsonb_build_object('kind','manager')),NULL);
}
step "third_policy"
{
  SELECT rust_approval_policy_create(97911,
    jsonb_build_object('consumerType','guest.invite','name','third','conditions',jsonb_build_object(),
      'approverSpec',jsonb_build_object('kind','manager')),NULL);
}
step "delete_policy"
{
  SELECT rust_approval_policy_delete(97911,
    (SELECT id FROM approval_policies WHERE consumer_type='guest.invite' AND name='third'),NULL);
}
step "commit_first" { COMMIT; }
step "rollback_first" { ROLLBACK; }

session "second"
step "start" { BEGIN; SET LOCAL ROLE setjoin_app; SET LOCAL app.current_user_id='97911'; }
step "lose"
{
  DO $check$ BEGIN
    PERFORM guest_invite_approval_decide(97931,97911,'approve',NULL);
    RAISE EXCEPTION 'opposite decision succeeded';
  EXCEPTION WHEN SQLSTATE 'BZ108' THEN NULL;
  END $check$;
}
step "retry" { SELECT status FROM guest_invite_approval_decide(97932,97911,'deny','replacement'); }
step "late"
{
  DO $check$ BEGIN
    PERFORM guest_invite_approval_decide(97933,97911,'deny',NULL);
    RAISE EXCEPTION 'late decision succeeded';
  EXCEPTION WHEN SQLSTATE 'BZ108' THEN NULL;
  END $check$;
}
step "second_policy"
{
  SELECT rust_approval_policy_create(97911,
    jsonb_build_object('consumerType','guest.invite','name','second','conditions',jsonb_build_object(),
      'approverSpec',jsonb_build_object('kind','manager')),NULL);
}
step "stale_order"
{
  DO $check$ DECLARE v_order jsonb;
  BEGIN
    SELECT jsonb_build_object('consumerType','guest.invite','orderedIds',jsonb_agg(id ORDER BY priority DESC))
      INTO v_order FROM approval_policies WHERE consumer_type='guest.invite';
    PERFORM rust_approval_policy_reorder(97911,v_order,NULL);
    RAISE EXCEPTION 'stale order succeeded';
  EXCEPTION WHEN SQLSTATE 'BZ040' THEN NULL;
  END $check$;
}
step "after_revocation"
{
  DO $check$ BEGIN
    PERFORM rust_approval_policy_delete(97911,
      (SELECT id FROM approval_policies WHERE consumer_type='guest.invite' AND name='first'),NULL);
    RAISE EXCEPTION 'revoked manager changed a policy';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END $check$;
}
step "commit_second" { COMMIT; }

session "observer"
step "uncommitted"
{
  DO $check$ BEGIN
    IF (SELECT status FROM approval_requests WHERE id=97931) <> 'pending'
       OR EXISTS (SELECT 1 FROM admin_audit_log WHERE target_type='approval_request' AND target_id=97931)
       OR EXISTS (SELECT 1 FROM notify_intents WHERE channel='approval_decided') THEN
      RAISE EXCEPTION 'uncommitted decision became visible';
    END IF;
  END $check$;
}
step "skip_locked"
{
  BEGIN;
  SET LOCAL ROLE setjoin_worker;
  DO $check$ BEGIN
    IF approval_expire_due() <> 0 THEN RAISE EXCEPTION 'worker expired a locked row'; END IF;
  END $check$;
  COMMIT;
}
step "revoke_grant"
{
  BEGIN;
  DELETE FROM admin_role_assignments WHERE role_group_id=97925 AND user_id=97911;
}
step "commit_revocation" { COMMIT; }
step "verify"
{
  DO $check$ BEGIN
    IF (SELECT count(*) FROM approval_requests WHERE id IN (97931,97932) AND status='denied'
          AND revision=2 AND decided_by_user_id=97911 AND decision_comment IN ('committed','replacement')) <> 2
       OR (SELECT status FROM approval_requests WHERE id=97933) <> 'pending'
       OR (SELECT count(*) FROM admin_audit_log WHERE target_type='approval_request'
           AND action='approval_denied' AND user_id=97911) <> 2
       OR (SELECT count(*) FROM notify_intents WHERE channel='approval_decided') <> 2 THEN
      RAISE EXCEPTION 'decision or rollback evidence diverged';
    END IF;
    IF (SELECT array_agg(name ORDER BY priority) FROM approval_policies WHERE consumer_type='guest.invite')
            IS DISTINCT FROM ARRAY['first','second']
       OR (SELECT generation FROM approval_policy_generations WHERE consumer_type='guest.invite') <> 4
       OR (SELECT count(*) FROM admin_audit_log WHERE user_id=97911 AND target_type='approval_policy') <> 4
       OR (SELECT count(*) FROM notify_intents WHERE channel='approval_policy_changed') <> 4 THEN
      RAISE EXCEPTION 'policy state or evidence diverged';
    END IF;
  END $check$;
  SELECT 'approvals isolated' AS result;
}

permutation
  "take" "win" "uncommitted" "start" "lose" "commit_first" "commit_second"
  "take" "abandon" "start" "retry" "rollback_first" "commit_second"
  "start" "take" "expire" "late" "commit_first" "commit_second"
  "take" "lock_due" "skip_locked" "rollback_first"
  "take" "first_policy" "start" "second_policy" "commit_first" "commit_second"
  "take" "third_policy" "start" "stale_order" "commit_first" "commit_second"
  "take" "delete_policy" "start" "stale_order" "commit_first" "commit_second"
  "revoke_grant" "start" "after_revocation" "commit_revocation" "commit_second"
  "verify"
