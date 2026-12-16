"""Exercise approval retirement through the same owner-only CLI as the V318 rehearsal."""

SEED = """
DO $fixture$
DECLARE
  mb bigint := mk_account('before334');
  actor bigint := (SELECT user_id FROM mailboxes WHERE id=mb);
  tenant bigint := (SELECT domain_id FROM users WHERE id=actor);
  rid bigint;
  pid bigint;
BEGIN
  INSERT INTO public.blobs(sha256,minio_ref,size_bytes,content_type)
  VALUES (repeat('a7',32),'before334-expense',37,'application/pdf');
  INSERT INTO public.approval_policies(consumer_type,name,enabled,priority,conditions,requires_approval,approver_spec)
  VALUES ('hr.expense','before334-expense',true,185,'{}',true,'{"kind":"manager"}') RETURNING id INTO pid;
  INSERT INTO public.approval_requests(consumer_type,requester_user_id,domain_id,policy_id,subject,payload,approver_kind,approver_ref,
        status,decided_by_user_id,decided_at,decision_comment,expires_at)
  VALUES ('hr.expense',actor,tenant,pid,'before334-expense','{"proof":"kept","lines":[{"number":1}]}','user',actor,
          'pending',NULL,NULL,NULL,now()+interval '1 day') RETURNING id INTO rid;
  INSERT INTO public.hr_expense_receipts(approval_request_id,line_index,blob_sha256,filename)
  VALUES(rid,1,repeat('a7',32),'report-测试.pdf');
  INSERT INTO public.approval_requests(consumer_type,requester_user_id,domain_id,subject,payload,approver_kind,approver_ref,status,expires_at)
  VALUES ('hr.leave',actor,tenant,'before334-leave','{}','user',actor,'denied',now()+interval '1 day'),
         ('guest.invite',actor,tenant,'before334-guest','{}','user',actor,'pending',now()+interval '1 day');
  INSERT INTO public.notify_intents(channel,payload)
  VALUES ('approval_created',jsonb_build_object('request_id',rid,'consumer_type','hr.expense')::text),
         ('approval_decided',jsonb_build_object('request_id',rid,'status','approved')::text),
         ('unrelated','not-json'),
         ('unrelated',jsonb_build_object('request_id',rid)::text),
         ('approval_created',jsonb_build_object('request_id',(SELECT id FROM approval_requests WHERE subject='before334-guest'),'consumer_type','guest.invite')::text);
  UPDATE public.feature_toggles SET enabled=true WHERE key IN ('approval.hr_expense','approval.mail_external');
END;
$fixture$;
"""

# Compare complete row images. Archive keys for settings and flags are not integers.
INVENTORY = """
    SELECT 'policy' AS kind, to_jsonb(p) AS data
      FROM approval_policies p WHERE consumer_type IN ('hr.leave','hr.expense')
    UNION ALL SELECT 'request',to_jsonb(r)
      FROM approval_requests r WHERE consumer_type IN ('hr.leave','hr.expense')
    UNION ALL SELECT 'receipt',to_jsonb(x) FROM hr_expense_receipts x
    UNION ALL SELECT 'intent',to_jsonb(n) FROM notify_intents n
      WHERE CASE WHEN channel IN ('approval_created','approval_decided')
        THEN (payload::jsonb->>'request_id')::bigint END IN (
          SELECT id FROM approval_requests WHERE consumer_type IN ('hr.leave','hr.expense')
        )
    UNION ALL SELECT 'toggle',to_jsonb(f) FROM feature_toggles f
      WHERE key IN ('approval.hr_leave','approval.hr_expense')
    UNION ALL SELECT 'setting',to_jsonb(s) FROM system_config s
      WHERE key IN ('approval.hr_long_leave_days','approval.hr_expense_tier_cents')
"""

LIVE = """
    SELECT 'request',to_jsonb(r)-'revision' FROM approval_requests r WHERE subject='before334-guest'
    UNION ALL SELECT 'intent',to_jsonb(n) FROM notify_intents n
      WHERE channel='unrelated' OR CASE WHEN channel='approval_created'
        THEN payload::jsonb->>'consumer_type' END='guest.invite'
    UNION ALL SELECT 'blob',to_jsonb(b) FROM blobs b WHERE minio_ref='before334-expense'
    UNION ALL SELECT 'toggle',to_jsonb(t) FROM feature_toggles t WHERE key='approval.mail_external'
    UNION ALL SELECT 'audit',to_jsonb(a) FROM admin_audit_log a WHERE notes='before334'
"""

ARCHIVED = """
    SELECT record_kind, record_data FROM retired_approval_records
      WHERE (record_kind <> 'receipt' OR blob_sha256 = record_data->>'blob_sha256')
        AND record_kind NOT IN ('upgrade_intent', 'upgrade_event')
        AND COALESCE(record_data->>'consumer_type', '') <> 'system_upgrade'
"""


def prepare(db, require):
    """Stop with V333 intact, then model the operator resolving the pending item."""
    worker = "setjoin_worker"
    db.sql(SEED, role=worker)
    db.apply("unresolved requests")
    ledger = db.ledger()
    require(ledger[-1].startswith("333|"), ledger)
    require(db.sql("SELECT to_regclass('public.retired_approval_records') IS NULL") == "t")
    require(db.sql(
        "SELECT status FROM approval_requests WHERE subject='before334-expense'", role=worker
    ) == "pending")
    db.sql("""
        WITH resolved AS (
            UPDATE approval_requests SET status='applied', decided_by_user_id=approver_ref,
                decided_at=now(), decision_comment='retained'
            WHERE subject='before334-expense' AND status='pending'
            RETURNING id,requester_user_id
        )
        SELECT public.audit_write(requester_user_id,'approval_applied','approval_request',id,
                                  NULL,NULL,NULL,'before334','core') FROM resolved
    """, role=worker)
    retired = db.sql(INVENTORY + " ORDER BY 1,2", role=worker)
    live = db.sql(LIVE + " ORDER BY 1,2", role=worker)
    require("report-测试.pdf" in retired and "before334-leave" in retired)
    require("before334-guest" in live and "not-json" in live and "approval_applied" in live)
    # A V333 decision may omit consumer_type. Its request must still exist.
    orphan = """channel='approval_decided' AND payload='{"request_id":9223372036854775807,"status":"approved"}'"""
    db.sql("""
        INSERT INTO public.notify_intents(channel,payload)
        VALUES ('approval_decided','{"request_id":9223372036854775807,"status":"approved"}')
    """, role=worker)
    db.apply("V334 requires reconciliation of inconsistent approval intents")
    require(db.ledger() == ledger)
    require(db.sql("SELECT to_regclass('public.retired_approval_records') IS NULL") == "t")
    require(db.sql(INVENTORY + " ORDER BY 1,2", role=worker) == retired)
    require(db.sql(LIVE + " ORDER BY 1,2", role=worker) == live)
    require(db.sql("SELECT count(*) FROM notify_intents WHERE " + orphan, role=worker) == "1")
    db.sql("DELETE FROM notify_intents WHERE " + orphan, role=worker)
    return ledger, retired, live


def verify(db, require, before):
    worker = "setjoin_worker"
    ledger, retired, live = before
    require(db.ledger()[:len(ledger)] == ledger)
    require(db.sql(ARCHIVED + " ORDER BY 1,2", role=worker) == retired)
    require(db.sql(LIVE + " ORDER BY 1,2", role=worker) == live)
    require(db.sql("""
        SELECT to_regclass('public.hr_expense_receipts') IS NULL
          AND NOT has_table_privilege('setjoin_app','retired_approval_records','SELECT,INSERT,UPDATE,DELETE')
          AND NOT has_table_privilege('setjoin_worker','retired_approval_records','INSERT,UPDATE,DELETE')
    """) == "t")
    require(db.sql("""
        SELECT NOT EXISTS(SELECT FROM approval_requests WHERE consumer_type IN ('hr.leave','hr.expense'))
          AND NOT EXISTS(SELECT FROM approval_policies WHERE consumer_type IN ('hr.leave','hr.expense'))
          AND public.blob_has_live_reference(repeat('a7',32))
    """, role=worker) == "t")
