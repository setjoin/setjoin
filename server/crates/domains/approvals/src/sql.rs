//! Static typed SQL contract catalog for `setjoin-approvals` (F10).
use setjoin_sql_catalog::{ColumnSpec, RlsCheck, SqlAuditPosture, SqlContract, SqlScope, Type};

macro_rules! approval_cols {
    () => {
        r#"id,consumer_type,subject,status,requester_user_id,approver_kind,approver_ref,
 to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
 to_char(expires_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
 to_char(decided_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),decided_by_user_id,decision_comment,
 (CASE WHEN consumer_type='drive.access' THEN COALESCE((SELECT jsonb_build_object(
 'nodeId',d.node_id::text,'spaceId',d.space_id::text,'requestedCapabilities',to_jsonb(d.requested_capabilities),
 'requestedPropagation',d.requested_propagation,'requestedExpiresAt',d.requested_expires_at,'requestedMaxUses',d.requested_max_uses,
 'emergency',d.emergency,'reason',d.reason,'expectedEpoch',d.expected_epoch::text,'grantId',CASE WHEN d.grant_id IS NULL THEN NULL ELSE d.grant_id::text END)
 FROM drive_access_request_details d WHERE d.request_id=approval_requests.id),
 CASE WHEN status <> 'pending' THEN '{}'::jsonb END) ELSE payload END)::text"#
    };
}

const ITEM_COLUMNS: &[ColumnSpec] = &[
    ColumnSpec::named("id", Type::INT8),
    ColumnSpec::named("consumer_type", Type::TEXT),
    ColumnSpec::named("subject", Type::TEXT),
    ColumnSpec::named("status", Type::TEXT),
    ColumnSpec::named("requester_user_id", Type::INT8),
    ColumnSpec::named("approver_kind", Type::TEXT),
    ColumnSpec::named("approver_ref", Type::INT8),
    ColumnSpec::unnamed(Type::TEXT),
    ColumnSpec::unnamed(Type::TEXT),
    ColumnSpec::unnamed(Type::TEXT),
    ColumnSpec::named("decided_by_user_id", Type::INT8),
    ColumnSpec::named("decision_comment", Type::TEXT),
    ColumnSpec::unnamed(Type::TEXT),
];

pub const MY_APPROVALS_PENDING: SqlContract = SqlContract {
    id: "approvals.my_approvals_pending",
    domain: "approvals",
    sql: concat!(
        "SELECT ",
        approval_cols!(),
        r#" FROM approval_requests
             WHERE public.approval_personal_consumer(consumer_type)
               AND status='pending' AND expires_at>clock_timestamp()
               AND requester_user_id IS DISTINCT FROM $1
               AND ((approver_kind='user' AND approver_ref=$1)
                OR (approver_kind='role_group' AND EXISTS (
                  SELECT 1 FROM public.admin_role_assignments a
                   WHERE a.role_group_id=approval_requests.approver_ref AND a.user_id=$1
                     AND (a.expires_at IS NULL OR a.expires_at>clock_timestamp())
                     AND public.admin_assignment_active(a.eligible,
                         CASE WHEN a.activated_until>clock_timestamp() THEN a.activated_until END))))
             ORDER BY created_at,id"#
    ),
    params: &[Type::INT8],
    columns: ITEM_COLUMNS,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareExplainAndRlsDenyProbe,
    audit: SqlAuditPosture::Standard,
};

pub const MY_APPROVALS_MINE: SqlContract = SqlContract {
    id: "approvals.my_approvals_mine",
    domain: "approvals",
    sql: concat!(
        "SELECT ",
        approval_cols!(),
        " FROM approval_requests WHERE requester_user_id=$1 AND public.approval_personal_consumer(consumer_type) ORDER BY created_at DESC,id DESC"
    ),
    params: &[Type::INT8],
    columns: ITEM_COLUMNS,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareExplainAndRlsDenyProbe,
    audit: SqlAuditPosture::Standard,
};

pub const CANCEL_REQUEST: SqlContract = SqlContract {
    id: "approvals.cancel_request",
    domain: "approvals",
    sql: "SELECT approval_request_cancel($1,$2)",
    params: &[Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

// Both the routing read and the Drive detail projection must apply the same
// requester, current reviewer or scoped audit-reader fence for the verified user.
macro_rules! visible_to_actor {
    () => {
        r#" (r.requester_user_id=$2
          OR (r.approver_kind='user' AND r.approver_ref=$2)
          OR (r.approver_kind='role_group' AND EXISTS (
            SELECT 1 FROM public.admin_role_assignments a
             WHERE a.user_id=$2 AND a.role_group_id=r.approver_ref
               AND (a.expires_at IS NULL OR a.expires_at>clock_timestamp())
               AND public.admin_assignment_active(a.eligible,
                   CASE WHEN a.activated_until>clock_timestamp() THEN a.activated_until END)))
          OR public.admin_domain_restriction($2, ARRAY['approvals.view','approvals.manage']) IN (0,r.domain_id))"#
    };
}

pub const VISIBLE_CONSUMER: SqlContract = SqlContract {
    id: "approvals.visible_consumer",
    domain: "approvals",
    sql: concat!("SELECT consumer_type FROM approval_requests r WHERE r.id=$1 AND public.approval_personal_consumer(r.consumer_type) AND",visible_to_actor!()),
    params: &[Type::INT8, Type::INT8],
    columns: &[ColumnSpec::named("consumer_type", Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareExplainAndRlsDenyProbe,
    audit: SqlAuditPosture::Standard,
};

pub const DECIDE_RBAC: SqlContract = SqlContract {
    id: "approvals.decide_rbac",
    domain: "approvals",
    sql: "SELECT rbac_approval_decide($1,$2,$3,$4)",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const DECIDE_DRIVE_EXPORT: SqlContract = SqlContract {
    id: "approvals.decide_drive_export",
    domain: "approvals",
    sql: "SELECT drive_export_approval_decide($1,$2,$3,$4)",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const DECIDE_DRIVE_SHARE: SqlContract = SqlContract {
    id: "approvals.decide_drive_share",
    domain: "approvals",
    sql: "SELECT drive_share_approval_decide($1,$2,$3,$4)",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const DECIDE_MAIL_EXTERNAL: SqlContract = SqlContract {
    id: "approvals.decide_mail_external",
    domain: "approvals",
    sql: "SELECT mail_external_approval_decide($1,$2,$3,$4)",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const DECIDE_GROUP_MODERATION: SqlContract = SqlContract {
    id: "approvals.decide_group_moderation",
    domain: "approvals",
    sql: "SELECT group_moderation_approval_decide($1,$2,$3,$4)",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const ADMIN_AUTHORITY: SqlContract = SqlContract {
    id: "approvals.admin_authority",
    domain: "approvals",
    sql: "SELECT public.approval_policy_manager($1), public.admin_domain_restriction($1,ARRAY['approvals.view','approvals.manage'])",
    params: &[Type::INT8],
    columns: &[
        ColumnSpec::unnamed(Type::BOOL),
        ColumnSpec::unnamed(Type::INT8),
    ],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const POLICIES_LIST: SqlContract = SqlContract {
    id: "approvals.policies_list",
    domain: "approvals",
    sql: "SELECT id,consumer_type,name,enabled,priority,conditions::text,requires_approval,approver_spec::text,created_at::text,updated_at::text FROM approval_policies \
          WHERE ($1::text='' OR consumer_type=$1) \
            AND consumer_type IN ('rbac.jit_activation','mail.external_send','mail.group_moderation','drive.export','drive.share','guest.invite') \
            AND public.admin_domain_restriction($2, ARRAY['approvals.view','approvals.manage']) >= 0 \
          ORDER BY consumer_type,priority",
    params: &[Type::TEXT, Type::INT8],
    columns: &[
        ColumnSpec::named("id", Type::INT8),
        ColumnSpec::named("consumer_type", Type::TEXT),
        ColumnSpec::named("name", Type::TEXT),
        ColumnSpec::named("enabled", Type::BOOL),
        ColumnSpec::named("priority", Type::INT4),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::named("requires_approval", Type::BOOL),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
    ],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareExplainAndRlsDenyProbe,
    audit: SqlAuditPosture::Standard,
};

pub const CONSOLE_DENIED: SqlContract = SqlContract {
    id: "approvals.console_denied",
    domain: "approvals",
    sql: "SELECT audit_write(NULL,'console.denied','console',NULL,$1::text::jsonb,NULL,NULL,$2,'core')",
    params: &[Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::VOID)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const POLICY_CREATE: SqlContract = SqlContract {
    id: "approvals.policy_create",
    domain: "approvals",
    sql: "SELECT rust_approval_policy_create($1,$2::text::jsonb,$3)",
    params: &[Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::INT8)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const POLICY_UPDATE: SqlContract = SqlContract {
    id: "approvals.policy_update",
    domain: "approvals",
    sql: "SELECT rust_approval_policy_update($1,$2,$3::text::jsonb,$4)",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::INT8)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const POLICY_DELETE: SqlContract = SqlContract {
    id: "approvals.policy_delete",
    domain: "approvals",
    sql: "SELECT rust_approval_policy_delete($1,$2,$3)",
    params: &[Type::INT8, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::INT8)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const POLICY_REORDER: SqlContract = SqlContract {
    id: "approvals.policy_reorder",
    domain: "approvals",
    sql: "SELECT rust_approval_policy_reorder($1,$2::text::jsonb,$3)",
    params: &[Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::INT8)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const AUDIT_REQUESTS: SqlContract = SqlContract {
    id: "approvals.audit_requests",
    domain: "approvals",
    sql: "SELECT id,consumer_type,requester_user_id,subject,status,approver_kind,approver_ref,decided_by_user_id,decided_at::text,decision_comment,created_at::text,expires_at::text FROM approval_requests \
          WHERE ($2::bigint=0 OR domain_id=$2) \
            AND public.admin_domain_restriction($1, ARRAY['approvals.view','approvals.manage']) IN (0,domain_id) \
           ORDER BY approval_requests.created_at DESC,id DESC LIMIT $3 OFFSET $4",
    params: &[Type::INT8, Type::INT8, Type::INT8, Type::INT8],
    columns: &[
        ColumnSpec::named("id", Type::INT8),
        ColumnSpec::named("consumer_type", Type::TEXT),
        ColumnSpec::named("requester_user_id", Type::INT8),
        ColumnSpec::named("subject", Type::TEXT),
        ColumnSpec::named("status", Type::TEXT),
        ColumnSpec::named("approver_kind", Type::TEXT),
        ColumnSpec::named("approver_ref", Type::INT8),
        ColumnSpec::named("decided_by_user_id", Type::INT8),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::named("decision_comment", Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
    ],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareExplainAndRlsDenyProbe,
    audit: SqlAuditPosture::Standard,
};

pub const DECIDE_DRIVE_ACCESS: SqlContract = SqlContract {
    id: "approvals.decide_drive_access",
    domain: "approvals",
    sql: concat!(
        r#"SELECT (drive_access_approval_decide($1,$2,$3,$4,
                    COALESCE($5::text[],d.requested_capabilities),
                    COALESCE($6,d.requested_propagation),
                    COALESCE($7::text::timestamptz,d.requested_expires_at),
                    COALESCE($8::bigint::integer,d.requested_max_uses),$9))->>'status'
             FROM drive_access_request_details d
            WHERE d.request_id=$1 AND EXISTS(
               SELECT 1 FROM approval_requests r
                WHERE r.id=d.request_id AND r.consumer_type='drive.access' AND"#,
        visible_to_actor!(),
        ")"
    ),
    params: &[
        Type::INT8,
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT_ARRAY,
        Type::TEXT,
        Type::TEXT,
        Type::INT8,
        Type::INT8,
    ],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

// After waiting for the lock, re-read eligibility under a fresh statement snapshot.
macro_rules! email_eligible {
    () => {
        r#" FROM approval_requests r
            JOIN LATERAL (
              SELECT r.approver_ref AS user_id WHERE r.approver_kind='user'
              UNION ALL
              SELECT DISTINCT a.user_id FROM public.admin_role_assignments a
               WHERE r.approver_kind='role_group' AND a.role_group_id=r.approver_ref
                 AND (a.expires_at IS NULL OR a.expires_at>clock_timestamp())
                 AND public.admin_assignment_active(a.eligible,
                     CASE WHEN a.activated_until>clock_timestamp() THEN a.activated_until END)
            ) reviewer ON true
            JOIN users u ON u.id=reviewer.user_id AND u.enabled
            JOIN mailboxes m ON m.user_id=u.id AND m.is_primary AND m.enabled
           WHERE r.id=$1 AND r.status='pending'
             AND r.requester_user_id IS DISTINCT FROM u.id
             AND r.expires_at > clock_timestamp()
             AND public.mailbox_lifecycle_access_allowed(m.id)"#
    };
}

macro_rules! email_request {
    () => {
        email_request!("SELECT r.subject")
    };
    ($projection:literal) => {
        concat!(
            $projection,
            email_eligible!(),
            r#"
             AND u.id=$2 AND r.revision=$3 AND r.consumer_type=$4
             AND $5>floor(extract(epoch FROM clock_timestamp()))::bigint
             AND $5<=floor(extract(epoch FROM r.expires_at))::bigint"#
        )
    };
}

pub const EMAIL_REQUEST: SqlContract = SqlContract {
    id: "approvals.email_request",
    domain: "approvals",
    sql: email_request!(),
    params: &[Type::INT8, Type::INT8, Type::INT8, Type::TEXT, Type::INT8],
    columns: &[ColumnSpec::named("subject", Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareExplainAndRlsDenyProbe,
    audit: SqlAuditPosture::Standard,
};

pub const EMAIL_LOCK: SqlContract = SqlContract {
    id: "approvals.email_lock",
    sql: concat!(email_request!(), " FOR UPDATE OF r"),
    ..EMAIL_REQUEST
};

pub const EMAIL_WORKER_LOCK: SqlContract = SqlContract {
    id: "approvals.email_worker_lock",
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    ..EMAIL_LOCK
};

pub const EMAIL_WORKER_REQUEST: SqlContract = SqlContract {
    id: "approvals.email_worker_request",
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    ..EMAIL_REQUEST
};

pub const EMAIL_DECIDE_DRIVE_EXPORT: SqlContract = SqlContract {
    id: "approvals.email_decide_drive_export",
    sql: "SELECT drive_export_approval_decide($1,$2,$3,NULL::text,$4)",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::INT8],
    ..DECIDE_DRIVE_EXPORT
};

pub const EMAIL_DECIDE_DRIVE_SHARE: SqlContract = SqlContract {
    id: "approvals.email_decide_drive_share",
    sql: "SELECT drive_share_approval_decide($1,$2,$3,NULL::text,$4)",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::INT8],
    ..DECIDE_DRIVE_SHARE
};

pub const EMAIL_DECIDE_MAIL_EXTERNAL: SqlContract = SqlContract {
    id: "approvals.email_decide_mail_external",
    sql: "SELECT mail_external_approval_decide($1,$2,$3,NULL::text,$4)",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::INT8],
    ..DECIDE_MAIL_EXTERNAL
};

pub const EMAIL_DECIDE_GROUP_MODERATION: SqlContract = SqlContract {
    id: "approvals.email_decide_group_moderation",
    sql: "SELECT group_moderation_approval_decide($1,$2,$3,NULL::text,$4)",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::INT8],
    ..DECIDE_GROUP_MODERATION
};

pub const NOTIFY_REQUEST_LOOKUP: SqlContract = SqlContract {
    id: "approvals.notify_request_lookup",
    domain: "approvals",
    sql: concat!(
        r#"SELECT u.id, COALESCE(m.email,u.email), r.subject,
                   floor(extract(epoch FROM r.expires_at))::bigint,
                   to_char(r.expires_at AT TIME ZONE 'UTC','Dy, DD Mon YYYY HH24:MI:SS')||' UTC',
                   r.revision"#,
        email_eligible!(),
        r#"
             AND r.consumer_type=$2
             AND floor(extract(epoch FROM r.expires_at))>floor(extract(epoch FROM clock_timestamp()))
             ORDER BY u.id"#
    ),
    params: &[Type::INT8, Type::TEXT],
    columns: &[
        ColumnSpec::named("id", Type::INT8),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::named("subject", Type::TEXT),
        ColumnSpec::unnamed(Type::INT8),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::named("revision", Type::INT8),
    ],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

const NOTIFY_LOCK: SqlContract = SqlContract {
    id: "approvals.notify_lock",
    sql: concat!(email_request!("SELECT r.id"), " FOR SHARE OF r"),
    columns: &[ColumnSpec::named("id", Type::INT8)],
    ..EMAIL_WORKER_REQUEST
};

pub const NOTIFY_DELIVER: SqlContract = SqlContract {
    id: "approvals.notify_deliver",
    domain: "approvals",
    // Check the signed deadline again after any wait for the request lock.
    sql: concat!(
        r#"SELECT deliver($6,$7,$8,'SetJoin Approvals',$9,$10::text::jsonb,'[]'::jsonb,'[]'::jsonb,
                          'Approval required: '||$11,'','',$12,$13,$14,FALSE,clock_timestamp(),
                          'none','none','none',0::real,'{}'::jsonb)
             FROM ("#,
        email_request!(),
        r#"
             AND COALESCE(m.email,u.email)=$9 AND r.subject=$11
             LIMIT 1 FOR SHARE OF r) AS eligible
            WHERE $5>floor(extract(epoch FROM clock_timestamp()))::bigint"#
    ),
    params: &[
        Type::INT8,
        Type::INT8,
        Type::INT8,
        Type::TEXT,
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::INT8,
    ],
    columns: &[ColumnSpec::unnamed(Type::INT8)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub(crate) const NOTIFY_STEPS: &[SqlContract; 2] = &[NOTIFY_LOCK, NOTIFY_DELIVER];

pub const SQL_CONTRACTS: &[SqlContract] = &[
    MY_APPROVALS_PENDING,
    MY_APPROVALS_MINE,
    CANCEL_REQUEST,
    VISIBLE_CONSUMER,
    DECIDE_RBAC,
    DECIDE_DRIVE_EXPORT,
    DECIDE_DRIVE_SHARE,
    DECIDE_MAIL_EXTERNAL,
    DECIDE_GROUP_MODERATION,
    ADMIN_AUTHORITY,
    POLICIES_LIST,
    CONSOLE_DENIED,
    POLICY_CREATE,
    POLICY_UPDATE,
    POLICY_DELETE,
    POLICY_REORDER,
    AUDIT_REQUESTS,
    DECIDE_DRIVE_ACCESS,
    EMAIL_REQUEST,
    EMAIL_LOCK,
    EMAIL_WORKER_LOCK,
    EMAIL_WORKER_REQUEST,
    EMAIL_DECIDE_DRIVE_EXPORT,
    EMAIL_DECIDE_DRIVE_SHARE,
    EMAIL_DECIDE_MAIL_EXTERNAL,
    EMAIL_DECIDE_GROUP_MODERATION,
    NOTIFY_REQUEST_LOOKUP,
    NOTIFY_LOCK,
    NOTIFY_DELIVER,
];

#[cfg(test)]
mod tests {
    use super::{AUDIT_REQUESTS, EMAIL_WORKER_REQUEST, NOTIFY_DELIVER, NOTIFY_STEPS};

    #[test]
    fn missing_pending_drive_details_leave_a_null_payload_in_both_lists() {
        for query in [&super::MY_APPROVALS_PENDING, &super::MY_APPROVALS_MINE] {
            let sql = query.sql.split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(sql.contains(
                "FROM drive_access_request_details d WHERE d.request_id=approval_requests.id), \
                 CASE WHEN status <> 'pending' THEN '{}'::jsonb END) ELSE payload END)::text"
            ));
        }
    }

    #[test]
    fn delivery_rechecks_role_membership_in_a_new_statement_after_locking() {
        let [lock, send] = NOTIFY_STEPS;
        assert!(lock.sql.ends_with(" FOR SHARE OF r"));
        assert!(!lock.sql.contains("deliver("));
        assert_eq!(lock.params, &send.params[..5]);
        assert_eq!(send.sql, NOTIFY_DELIVER.sql);
        for step in [lock, send] {
            assert!(step.sql.contains("a.expires_at>clock_timestamp()"));
            assert!(step.sql.contains("a.activated_until>clock_timestamp()"));
            assert!(step
                .sql
                .contains("u.id=$2 AND r.revision=$3 AND r.consumer_type=$4"));
        }
    }

    #[test]
    fn delivery_rechecks_the_bound_reviewer_and_deadline_before_sending() {
        let sql = NOTIFY_DELIVER.sql;
        assert_eq!(&NOTIFY_DELIVER.params[..5], EMAIL_WORKER_REQUEST.params);
        assert_eq!(NOTIFY_DELIVER.params.len(), 14);
        let (delivery, gate) = sql.split_once("FROM (").unwrap();
        assert!(delivery.contains("'SetJoin Approvals',$9,"));
        assert!(delivery.contains("'Approval required: '||$11,"));
        let checks = gate.strip_prefix(EMAIL_WORKER_REQUEST.sql).unwrap();
        assert!(gate.contains("r.status='pending'"));
        assert!(gate.contains("u.id=$2 AND r.revision=$3 AND r.consumer_type=$4"));
        assert!(gate.contains("$5<=floor(extract(epoch FROM r.expires_at))::bigint"));
        assert_eq!(
            checks.split_whitespace().collect::<Vec<_>>().join(" "),
            "AND COALESCE(m.email,u.email)=$9 AND r.subject=$11 LIMIT 1 FOR SHARE OF r) AS eligible \
             WHERE $5>floor(extract(epoch FROM clock_timestamp()))::bigint"
        );
    }

    #[test]
    fn audit_pages_sort_by_stored_time_then_unique_request_id() {
        // An unqualified created_at resolves to the text projection.
        assert!(AUDIT_REQUESTS
            .sql
            .ends_with("ORDER BY approval_requests.created_at DESC,id DESC LIMIT $3 OFFSET $4"));
    }
}
