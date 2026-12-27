#![forbid(unsafe_code)]

use setjoin_sql_catalog::{ColumnSpec, RlsCheck, SqlScope, Type};

// Compile the production declarations against this leaf
// crate without introducing a dependency cycle through their owning crates.
#[path = "../../domains/approvals/src/sql.rs"]
mod approvals;
#[path = "../../domains/static/src/sql.rs"]
mod public_site;

#[test]
fn catalog_ids_are_unique_and_statements_use_builtin_types() {
    for (domain, contracts) in [
        ("approvals", approvals::SQL_CONTRACTS),
        ("static", public_site::SQL_CONTRACTS),
    ] {
        assert!(!contracts.is_empty(), "{domain}");
        for contract in contracts {
            let id = contract.id;
            assert_eq!(contract.domain, domain, "{id}");
            assert!(
                matches!(id.split_once('.'), Some((owner, key)) if owner == domain && !key.trim().is_empty()),
                "{id}"
            );
            let registrations = approvals::SQL_CONTRACTS
                .iter()
                .chain(public_site::SQL_CONTRACTS)
                .filter(|entry| entry.id == id)
                .count();
            assert_eq!(registrations, 1, "duplicate ID {id}");
            let results = contract.columns.iter().map(|column| &column.ty);
            for ty in contract.params.iter().chain(results) {
                assert!(ty.oid() < 16384, "{id}: custom type {ty}");
                assert_eq!(Type::from_oid(ty.oid()).as_ref(), Some(ty), "{id}");
            }
        }
    }
}

#[test]
fn identical_email_sql_requires_distinct_user_and_worker_keys() {
    let user = &approvals::EMAIL_REQUEST;
    let worker = &approvals::EMAIL_WORKER_REQUEST;
    assert_eq!(user.id, "approvals.email_request");
    assert_eq!(worker.id, "approvals.email_worker_request");
    assert!(approvals::SQL_CONTRACTS.contains(user));
    assert!(approvals::SQL_CONTRACTS.contains(worker));
    assert_eq!(user.sql, worker.sql);
    assert_eq!(user.scope, SqlScope::UserScoped);
    assert!(!user.scope.is_worker_bypass());
    assert_eq!(user.rls_check, RlsCheck::PrepareExplainAndRlsDenyProbe);
    assert!(worker.scope.is_worker_bypass());
    assert_eq!(worker.rls_check, RlsCheck::PrepareAndExplain);
    for contract in [user, worker] {
        assert_eq!(
            contract.params,
            &[Type::INT8, Type::INT8, Type::INT8, Type::TEXT, Type::INT8]
        );
        assert_eq!(
            contract.columns,
            &[ColumnSpec::named("subject", Type::TEXT)]
        );
        assert!(!contract.audit.writes_core_audit());
    }
}

#[test]
fn public_readiness_has_one_canonical_contract() {
    let ping = &public_site::READY_PING;
    assert_eq!(ping.id, "static.ready_ping");
    assert_eq!(ping.scope, SqlScope::AuthPreScope);
    assert!(ping.scope.is_read_only());
    assert!(!ping.scope.is_admin());
    assert!(!ping.scope.is_worker_bypass());
    assert_eq!(ping.sql, "SELECT 1");
    assert!(ping.params.is_empty());
    assert_eq!(ping.columns, &[ColumnSpec::unnamed(Type::INT4)]);
    assert!(public_site::SQL_CONTRACTS.contains(ping));
    // Contracts are selected statically. Check every registration of this SQL.
    let mut ids = public_site::SQL_CONTRACTS
        .iter()
        .chain(approvals::SQL_CONTRACTS)
        .filter(|contract| contract.sql == ping.sql)
        .map(|contract| contract.id);
    assert_eq!(ids.next(), Some(ping.id));
    assert_eq!(ids.next(), None);
}

#[test]
fn builtin_type_lookup_rejects_invalid_and_unknown_oids() {
    assert_eq!(Type::from_oid(0), None);
    assert_eq!(Type::from_oid(u32::MAX), None);
}
