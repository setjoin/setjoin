//! Static typed SQL contract catalog for `setjoin-rules` (F09).
use setjoin_sql_catalog::{
    pg_rfc3339, ColumnSpec, RlsCheck, SqlAuditPosture, SqlContract, SqlScope, Type,
};

macro_rules! rule_columns {
    () => {
        concat!(
            "id,mailbox_id,name,enabled,priority,run_on,is_transport_rule,conditions::text,actions::text,stop_processing,",
            pg_rfc3339!("created_at"),
            ",",
            pg_rfc3339!("updated_at")
        )
    };
}

macro_rules! template_columns {
    () => {
        "id,name,description,category,conditions::text,actions::text,parameters::text,is_system,sort_order"
    };
}

macro_rules! rule_row_columns {
    ($($extra:expr),*) => { &[
    ColumnSpec::named("id", Type::INT8),
    ColumnSpec::named("mailbox_id", Type::INT8),
    ColumnSpec::named("name", Type::TEXT),
    ColumnSpec::named("enabled", Type::BOOL),
    ColumnSpec::named("priority", Type::INT4),
    ColumnSpec::named("run_on", Type::TEXT),
    ColumnSpec::named("is_transport_rule", Type::BOOL),
    ColumnSpec::unnamed(Type::TEXT),
    ColumnSpec::unnamed(Type::TEXT),
    ColumnSpec::named("stop_processing", Type::BOOL),
    ColumnSpec::unnamed(Type::TEXT),
    ColumnSpec::unnamed(Type::TEXT),
        $($extra),*
    ] };
}
const RULE_ROW_COLUMNS: &[ColumnSpec] = rule_row_columns!();

const TEMPLATE_ROW_COLUMNS: &[ColumnSpec] = &[
    ColumnSpec::named("id", Type::INT8),
    ColumnSpec::named("name", Type::TEXT),
    ColumnSpec::named("description", Type::TEXT),
    ColumnSpec::named("category", Type::TEXT),
    ColumnSpec::unnamed(Type::TEXT),
    ColumnSpec::unnamed(Type::TEXT),
    ColumnSpec::unnamed(Type::TEXT),
    ColumnSpec::named("is_system", Type::BOOL),
    ColumnSpec::named("sort_order", Type::INT4),
];

const TEMPLATE_DETAIL_COLUMNS: &[ColumnSpec] = &[
    ColumnSpec::named("id", Type::INT8),
    ColumnSpec::named("name", Type::TEXT),
    ColumnSpec::named("description", Type::TEXT),
    ColumnSpec::named("category", Type::TEXT),
    ColumnSpec::unnamed(Type::TEXT),
    ColumnSpec::unnamed(Type::TEXT),
    ColumnSpec::unnamed(Type::TEXT),
    ColumnSpec::named("is_system", Type::BOOL),
    ColumnSpec::named("sort_order", Type::INT4),
    ColumnSpec::named("enabled", Type::BOOL),
];

pub const PERSONAL_LIST: SqlContract = SqlContract {
    id: "rules.personal_list",
    domain: "rules",
    sql: concat!(
        "SELECT ",
        rule_columns!(),
        " FROM rules WHERE mailbox_id IN(SELECT id FROM mailboxes WHERE user_id=$1) AND is_transport_rule=FALSE ORDER BY priority,id"
    ),
    params: &[Type::INT8],
    columns: RULE_ROW_COLUMNS,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PERSONAL_REPLAY: SqlContract = SqlContract {
    id: "rules.personal_replay",
    domain: "rules",
    sql: "SELECT public.rule_personal_replay($1,$2::text::jsonb,$3::text::jsonb)::text",
    params: &[Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PERSONAL_CREATE: SqlContract = SqlContract {
    id: "rules.personal_create",
    domain: "rules",
    sql: "SELECT public.rule_personal_create($1,$2,$3,$4,$5,$6,$7::text::jsonb,$8::text::jsonb,$9)::text",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::BOOL, Type::INT4, Type::TEXT, Type::TEXT, Type::TEXT, Type::BOOL],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PERSONAL_UPDATE: SqlContract = SqlContract {
    id: "rules.personal_update",
    domain: "rules",
    sql: "SELECT public.rule_personal_update($1,$2,$3,$4,$5,$6,$7,$8::text::jsonb,$9::text::jsonb,$10)::text",
    params: &[Type::INT8, Type::INT8, Type::INT8, Type::TEXT, Type::BOOL, Type::INT4, Type::TEXT, Type::TEXT, Type::TEXT, Type::BOOL],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PERSONAL_DELETE: SqlContract = SqlContract {
    id: "rules.personal_delete",
    domain: "rules",
    sql: "SELECT public.rule_personal_delete($1,$2,$3)::text",
    params: &[Type::INT8, Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const APPLY_RETROACTIVE: SqlContract = SqlContract {
    id: "rules.apply_retroactive",
    domain: "rules",
    sql: "SELECT public.rules_apply_retroactive($1,$2,$3)::text",
    params: &[Type::INT8, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const APPLY_STATUS: SqlContract = SqlContract {
    id: "rules.apply_status",
    domain: "rules",
    sql: "SELECT status, processed, truncated, total_estimate
          FROM (
              SELECT status, processed, truncated, total_estimate, 0 AS source_rank
              FROM public.rules_retro_sweeps
              WHERE id=$1::text::uuid AND mailbox_id IN (SELECT id FROM public.mailboxes WHERE user_id=$2)
              UNION ALL
              SELECT CASE WHEN status='enqueued' THEN 'pending' ELSE status END,
                     (payload->>'processed')::bigint, (payload->>'truncated')::boolean, NULL::bigint, 1
              FROM public.scheduled_actions
              WHERE id=$1::text::uuid AND action_kind='rules_retro'
                AND mailbox_id IN (SELECT id FROM public.mailboxes WHERE user_id=$2)
          ) AS candidates
          ORDER BY source_rank LIMIT 1",
    params: &[Type::TEXT, Type::INT8],
    columns: &[
        ColumnSpec::named("status", Type::TEXT),
        ColumnSpec::unnamed(Type::INT8),
        ColumnSpec::unnamed(Type::BOOL),
        ColumnSpec::unnamed(Type::INT8),
    ],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const ADMIN_LIST_BY_MAILBOX: SqlContract = SqlContract {
    id: "rules.admin_list_by_mailbox",
    domain: "rules",
    sql: concat!(
        "SELECT ",
        rule_columns!(),
        " FROM rules WHERE mailbox_id=$1 ORDER BY priority,id"
    ),
    params: &[Type::INT8],
    columns: RULE_ROW_COLUMNS,
    scope: SqlScope::AdminRead,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const ADMIN_LIST_ALL: SqlContract = SqlContract {
    id: "rules.admin_list_all",
    domain: "rules",
    sql: concat!(
        "SELECT ",
        rule_columns!(),
        " FROM rules ORDER BY is_transport_rule DESC,priority,id"
    ),
    params: &[],
    columns: RULE_ROW_COLUMNS,
    scope: SqlScope::AdminRead,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const ADMIN_GET: SqlContract = SqlContract {
    id: "rules.admin_get",
    domain: "rules",
    sql: concat!("SELECT ", rule_columns!(), " FROM rules WHERE id=$1"),
    params: &[Type::INT8],
    columns: RULE_ROW_COLUMNS,
    scope: SqlScope::AdminRead,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const ADMIN_FORWARDING_LIST: SqlContract = SqlContract {
    id: "rules.admin_forwarding_list",
    domain: "rules",
    sql: concat!("SELECT ", rule_columns!(), ",rule_forwarding_keep(actions) FROM rules WHERE ($1::bigint IS NULL OR mailbox_id=$1) ORDER BY is_transport_rule DESC,priority,id"),
    params: &[Type::INT8],
    columns: rule_row_columns!(ColumnSpec::unnamed(Type::BOOL)),
    scope: SqlScope::AdminRead,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const ADMIN_FORWARDING_SAVE: SqlContract = SqlContract {
    id: "rules.admin_forwarding_save",
    domain: "rules",
    sql: "SELECT rule_config_forwarding_save($1,$2,$3,$4::text::jsonb,$5,$6)",
    params: &[
        Type::INT8,
        Type::INT8,
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::BOOL,
    ],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::AdminWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::ReducerWritesCoreAudit,
};

pub const ADMIN_CREATE: SqlContract = SqlContract {
    id: "rules.admin_create",
    domain: "rules",
    sql:
        "SELECT rule_config_create($1,$2,$3,$4,$5,$6,$7,$8::text::jsonb,$9::text::jsonb,$10)::text",
    params: &[
        Type::INT8,
        Type::INT8,
        Type::TEXT,
        Type::BOOL,
        Type::INT4,
        Type::TEXT,
        Type::BOOL,
        Type::TEXT,
        Type::TEXT,
        Type::BOOL,
    ],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::AdminWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::ReducerWritesCoreAudit,
};

pub const ADMIN_UPDATE: SqlContract = SqlContract {
    id: "rules.admin_update",
    domain: "rules",
    sql: "SELECT rule_config_update($1,$2,$3,$4,$5,$6,$7,$8,$9::text::jsonb,$10::text::jsonb,$11)::text",
    params: &[Type::INT8, Type::INT8, Type::INT8, Type::TEXT, Type::BOOL, Type::INT4, Type::TEXT, Type::BOOL, Type::TEXT, Type::TEXT, Type::BOOL],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::AdminWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::ReducerWritesCoreAudit,
};

pub const ADMIN_DELETE: SqlContract = SqlContract {
    id: "rules.admin_delete",
    domain: "rules",
    sql: "SELECT rule_config_delete($1,$2)::text",
    params: &[Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::AdminWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::ReducerWritesCoreAudit,
};

pub const ADMIN_TRANSPORT_REPLAY: SqlContract = SqlContract {
    id: "rules.admin_transport_replay",
    domain: "rules",
    sql: "SELECT public.admin_transport_replay($1::text::jsonb,$2::text::jsonb)::text",
    params: &[Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::AdminRead,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const ADMIN_DLP_REPLAY: SqlContract = SqlContract {
    id: "rules.admin_dlp_replay",
    domain: "rules",
    sql: "SELECT public.admin_dlp_replay($1,$2,$3,$4,$5,$6)::text",
    params: &[
        Type::TEXT_ARRAY,
        Type::TEXT_ARRAY,
        Type::FLOAT4,
        Type::TEXT_ARRAY,
        Type::INT8,
        Type::TEXT,
    ],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::AdminRead,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const AUTHORITY_RESOLVE: SqlContract = SqlContract {
    id: "rules.authority_resolve",
    domain: "rules",
    sql: "SELECT COALESCE((SELECT array_agg(DISTINCT p) FROM public.admin_role_assignments ra JOIN public.admin_role_groups rg ON rg.id=ra.role_group_id CROSS JOIN LATERAL unnest(rg.permissions) p WHERE ra.user_id=$1 AND (ra.expires_at IS NULL OR ra.expires_at>now()) AND public.admin_assignment_active(ra.eligible,ra.activated_until)),'{}'::text[]), (SELECT MIN(COALESCE(ra.domain_override,rg.domain_scope)) FROM public.admin_role_assignments ra JOIN public.admin_role_groups rg ON rg.id=ra.role_group_id WHERE ra.user_id=$1 AND (ra.expires_at IS NULL OR ra.expires_at>now()) AND public.admin_assignment_active(ra.eligible,ra.activated_until))",
    params: &[Type::INT8],
    columns: &[
        ColumnSpec::unnamed(Type::TEXT_ARRAY),
        ColumnSpec::unnamed(Type::INT8),
    ],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const AUTHORITY_DENIED_AUDIT: SqlContract = SqlContract {
    id: "rules.authority_denied_audit",
    domain: "rules",
    sql: "SELECT audit_write(NULL,'console.denied','console',NULL,jsonb_build_object('actor_id',$1::bigint,'surface',$2::text,'operation',$3::text),NULL,NULL,NULL,'core')::text",
    params: &[Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const TEMPLATE_LIST_ADMIN: SqlContract = SqlContract {
    id: "rules.template_list_admin",
    domain: "rules",
    sql: concat!(
        "SELECT ",
        template_columns!(),
        " FROM rule_templates WHERE enabled=TRUE ORDER BY category,sort_order"
    ),
    params: &[],
    columns: TEMPLATE_ROW_COLUMNS,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const TEMPLATE_LIST_USER: SqlContract = SqlContract {
    id: "rules.template_list_user",
    domain: "rules",
    sql: concat!(
        "SELECT ",
        template_columns!(),
        " FROM rule_templates t WHERE t.enabled=TRUE AND COALESCE((SELECT v.hidden FROM rule_template_visibility v WHERE v.template_id=t.id AND v.user_id=$1 LIMIT 1),(SELECT v.hidden FROM rule_template_visibility v WHERE v.template_id=t.id AND v.user_id IS NULL LIMIT 1),FALSE)=FALSE ORDER BY t.category,t.sort_order"
    ),
    params: &[Type::INT8],
    columns: TEMPLATE_ROW_COLUMNS,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const TEMPLATE_GET: SqlContract = SqlContract {
    id: "rules.template_get",
    domain: "rules",
    sql: concat!(
        "SELECT ",
        template_columns!(),
        ",enabled FROM rule_templates WHERE id=$1"
    ),
    params: &[Type::INT8],
    columns: TEMPLATE_DETAIL_COLUMNS,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const TEMPLATE_LOAD: SqlContract = SqlContract {
    id: "rules.template_load",
    domain: "rules",
    sql: "SELECT name,category,conditions::text,actions::text,parameters::text FROM rule_templates WHERE id=$1 AND enabled=TRUE",
    params: &[Type::INT8],
    columns: &[
        ColumnSpec::named("name", Type::TEXT),
        ColumnSpec::named("category", Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
    ],
    scope: SqlScope::AdminRead,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const TEMPLATE_LOAD_USER: SqlContract = SqlContract {
    id: "rules.template_load_user",
    domain: "rules",
    sql: "SELECT name,category,conditions::text,actions::text,parameters::text FROM rule_templates WHERE id=$1 AND enabled=TRUE",
    params: &[Type::INT8],
    columns: &[
        ColumnSpec::named("name", Type::TEXT),
        ColumnSpec::named("category", Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
    ],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const TEMPLATE_CREATE: SqlContract = SqlContract {
    id: "rules.template_create",
    domain: "rules",
    sql: "SELECT public.rule_template_create($1,$2,$3,$4,$5::text::jsonb,$6::text::jsonb,$7::text::jsonb,$8,$9)::text",
    params: &[Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::BOOL, Type::INT4],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::AdminWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::ReducerWritesCoreAudit,
};

pub const TEMPLATE_UPDATE: SqlContract = SqlContract {
    id: "rules.template_update",
    domain: "rules",
    sql: "SELECT public.rule_template_update($1,$2,$3,$4,$5,$6,$7::text::jsonb,$8::text::jsonb,$9::text::jsonb,$10,$11)::text",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT, Type::BOOL, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::BOOL, Type::INT4],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::AdminWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::ReducerWritesCoreAudit,
};

pub const TEMPLATE_DELETE: SqlContract = SqlContract {
    id: "rules.template_delete",
    domain: "rules",
    sql: "SELECT public.rule_template_delete($1,$2)::text",
    params: &[Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::AdminWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::ReducerWritesCoreAudit,
};

pub const TEMPLATE_VISIBILITY_LIST: SqlContract = SqlContract {
    id: "rules.template_visibility_list",
    domain: "rules",
    sql: "SELECT user_id,hidden FROM rule_template_visibility WHERE template_id=$1",
    params: &[Type::INT8],
    columns: &[
        ColumnSpec::named("user_id", Type::INT8),
        ColumnSpec::named("hidden", Type::BOOL),
    ],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const TEMPLATE_VISIBILITY_SET: SqlContract = SqlContract {
    id: "rules.template_visibility_set",
    domain: "rules",
    sql: "SELECT public.rule_template_visibility_set($1,$2,$3,$4)::text",
    params: &[Type::INT8, Type::INT8, Type::INT8, Type::BOOL],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::AdminWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::ReducerWritesCoreAudit,
};

pub const TEMPLATE_INSTANTIATE: SqlContract = SqlContract {
    id: "rules.template_instantiate",
    domain: "rules",
    sql: "SELECT rule_config_template_create($1,$2,$3,$4::text::jsonb,$5::text::jsonb)::text",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::AdminWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::ReducerWritesCoreAudit,
};

// All rules and template contracts are verified against the active schema (V304, #267).
pub const SQL_CONTRACTS: &[SqlContract] = &[
    PERSONAL_LIST,
    PERSONAL_REPLAY,
    PERSONAL_CREATE,
    PERSONAL_UPDATE,
    PERSONAL_DELETE,
    APPLY_RETROACTIVE,
    APPLY_STATUS,
    ADMIN_LIST_BY_MAILBOX,
    ADMIN_LIST_ALL,
    ADMIN_GET,
    ADMIN_CREATE,
    ADMIN_FORWARDING_LIST,
    ADMIN_FORWARDING_SAVE,
    ADMIN_UPDATE,
    ADMIN_DELETE,
    ADMIN_TRANSPORT_REPLAY,
    ADMIN_DLP_REPLAY,
    AUTHORITY_RESOLVE,
    AUTHORITY_DENIED_AUDIT,
    TEMPLATE_LIST_ADMIN,
    TEMPLATE_LIST_USER,
    TEMPLATE_GET,
    TEMPLATE_LOAD,
    TEMPLATE_LOAD_USER,
    TEMPLATE_CREATE,
    TEMPLATE_UPDATE,
    TEMPLATE_DELETE,
    TEMPLATE_VISIBILITY_LIST,
    TEMPLATE_VISIBILITY_SET,
    TEMPLATE_INSTANTIATE,
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn denied_audit_contract_projects_only_metadata_fields() {
        assert_eq!(
            AUTHORITY_DENIED_AUDIT.params,
            &[Type::INT8, Type::TEXT, Type::TEXT]
        );
        assert_eq!(AUTHORITY_DENIED_AUDIT.scope, SqlScope::UserScoped);
        let sql = AUTHORITY_DENIED_AUDIT.sql;
        assert_eq!(sql.matches("jsonb_build_object").count(), 1);
        assert!(sql.contains(
            "jsonb_build_object('actor_id',$1::bigint,'surface',$2::text,'operation',$3::text)"
        ));
        assert!(sql.contains("'console.denied'"));
        assert!(sql.contains("'console'"));
        for forbidden in [
            "@",
            "email",
            "path",
            "detail",
            "missingPermission",
            "rule_name",
            "conditions",
            "actions",
            "address",
            "mailbox_id",
        ] {
            assert!(
                !sql.contains(forbidden),
                "console.denied SQL must not carry {forbidden}"
            );
        }
    }

    #[test]
    fn list_contracts_keep_transport_then_priority_then_id_order() {
        assert!(ADMIN_LIST_ALL
            .sql
            .contains("ORDER BY is_transport_rule DESC,priority,id"));
        assert!(ADMIN_FORWARDING_LIST
            .sql
            .contains("ORDER BY is_transport_rule DESC,priority,id"));
        assert!(ADMIN_LIST_BY_MAILBOX.sql.contains("ORDER BY priority,id"));
        assert!(PERSONAL_LIST
            .sql
            .contains("is_transport_rule=FALSE ORDER BY priority,id"));
        assert_eq!(PERSONAL_LIST.params, &[Type::INT8]);
        assert_eq!(PERSONAL_LIST.scope, SqlScope::UserScoped);
    }

    #[test]
    fn admin_writes_declare_core_audited_reducers_and_personal_writes_are_mailbox_scoped() {
        for contract in [
            &ADMIN_CREATE,
            &ADMIN_UPDATE,
            &ADMIN_DELETE,
            &ADMIN_FORWARDING_SAVE,
            &TEMPLATE_CREATE,
            &TEMPLATE_UPDATE,
            &TEMPLATE_DELETE,
            &TEMPLATE_VISIBILITY_SET,
            &TEMPLATE_INSTANTIATE,
        ] {
            assert_eq!(
                contract.audit,
                SqlAuditPosture::ReducerWritesCoreAudit,
                "{}",
                contract.id
            );
            assert_eq!(contract.scope, SqlScope::AdminWrite, "{}", contract.id);
        }
        for contract in [
            &PERSONAL_CREATE,
            &PERSONAL_UPDATE,
            &PERSONAL_DELETE,
            &APPLY_RETROACTIVE,
        ] {
            assert_eq!(
                contract.scope,
                SqlScope::MailboxReadWrite,
                "{}",
                contract.id
            );
            assert_eq!(contract.audit, SqlAuditPosture::Standard, "{}", contract.id);
            assert_eq!(
                contract.params.first(),
                Some(&Type::INT8),
                "{}",
                contract.id
            );
        }
    }

    #[test]
    fn personal_contracts_bind_actor_and_mailbox_before_user_data_access() {
        assert_eq!(
            PERSONAL_CREATE.params,
            &[
                Type::INT8,
                Type::INT8,
                Type::TEXT,
                Type::BOOL,
                Type::INT4,
                Type::TEXT,
                Type::TEXT,
                Type::TEXT,
                Type::BOOL,
            ]
        );
        assert!(PERSONAL_CREATE
            .sql
            .starts_with("SELECT public.rule_personal_create($1,$2,"));
        assert_eq!(
            PERSONAL_UPDATE.params,
            &[
                Type::INT8,
                Type::INT8,
                Type::INT8,
                Type::TEXT,
                Type::BOOL,
                Type::INT4,
                Type::TEXT,
                Type::TEXT,
                Type::TEXT,
                Type::BOOL,
            ]
        );
        assert!(PERSONAL_UPDATE
            .sql
            .starts_with("SELECT public.rule_personal_update($1,$2,$3,"));
        assert_eq!(
            PERSONAL_DELETE.params,
            &[Type::INT8, Type::INT8, Type::INT8]
        );
        assert_eq!(
            PERSONAL_DELETE.sql,
            "SELECT public.rule_personal_delete($1,$2,$3)::text"
        );
        assert_eq!(
            PERSONAL_REPLAY.params,
            &[Type::INT8, Type::TEXT, Type::TEXT]
        );
        assert_eq!(PERSONAL_REPLAY.scope, SqlScope::MailboxReadOnly);
        assert_eq!(APPLY_STATUS.scope, SqlScope::UserScoped);
        assert_eq!(
            APPLY_STATUS
                .sql
                .matches("mailbox_id IN (SELECT id FROM public.mailboxes WHERE user_id=$2)")
                .count(),
            2
        );
    }

    #[test]
    fn catalog_ids_are_unique_and_complete() {
        assert_eq!(SQL_CONTRACTS.len(), 30);
        let ids = SQL_CONTRACTS
            .iter()
            .map(|contract| contract.id)
            .collect::<BTreeSet<_>>();
        assert_eq!(ids.len(), SQL_CONTRACTS.len());
        for contract in SQL_CONTRACTS {
            assert_eq!(contract.domain, "rules", "{}", contract.id);
            assert!(!contract.sql.is_empty(), "{}", contract.id);
        }
    }
}
