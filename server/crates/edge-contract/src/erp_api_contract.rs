//! Default-off data contracts for the V030-V034 reducers granted to setjoin_app.
//! No routes or dispatch. Tenant and company arguments must agree with the
//! authenticated scope. Only the host binds the actor and enters CompanyTx.
//! Request fields follow SQL argument order, dropping the p_ prefix. Dates
//! and zoned timestamps travel as text. SQL owns business validation.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReducerContract {
    pub migration: u16,
    pub reducer: &'static str,
    pub default_enabled: bool,
}

/// Associates each request with the reducer's scalar or table result.
pub trait ReducerRequest: Serialize + serde::de::DeserializeOwned {
    const CONTRACT: ReducerContract;
    type Response: Serialize + serde::de::DeserializeOwned;
}

// Match CompanyTx's positive PostgreSQL bigint spelling in both directions.
mod decimal_id {
    use serde::{Deserialize, Deserializer, Serializer};

    const INVALID: &str = "expected a canonical positive bigint string";

    pub fn serialize<S: Serializer>(value: &i64, serializer: S) -> Result<S::Ok, S::Error> {
        if *value <= 0 {
            return Err(serde::ser::Error::custom(INVALID));
        }
        serializer.collect_str(value)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<i64, D::Error> {
        let text = String::deserialize(deserializer)?;
        if text.len() > 19 || !matches!(text.as_bytes(), [b'1'..=b'9', ..]) {
            return Err(serde::de::Error::custom(INVALID));
        }
        text.parse().map_err(|_| serde::de::Error::custom(INVALID))
    }
}

/// A reducer returning a generated bigint ID emits just the decimal string.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Id(#[serde(with = "decimal_id")] pub i64);

mod optional_id {
    use super::Id;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(value: &Option<i64>, serializer: S) -> Result<S::Ok, S::Error> {
        value.map(Id).serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<i64>, D::Error> {
        Ok(Option::<Id>::deserialize(deserializer)?.map(|id| id.0))
    }
}

// A derived struct also accepts positional arrays. Require named fields
// before handing the original map to Serde for field and duplicate checks.
macro_rules! reducer_object {
    ($expected:literal, $(#[$attr:meta])* $name:ident { $($fields:tt)* }) => {
        $(#[$attr])*
        #[derive(Clone, Debug, Eq, PartialEq, Serialize)]
        #[serde(rename_all = "camelCase")]
        pub struct $name {
            $($fields)*
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                use serde::de::{value::MapAccessDeserializer, MapAccess, Visitor};

                struct RequestVisitor;

                impl<'de> Visitor<'de> for RequestVisitor {
                    type Value = $name;

                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str($expected)
                    }

                    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<$name, A::Error> {
                        type Request = $name;
                        #[derive(Deserialize)]
                        #[serde(remote = "Request", rename_all = "camelCase", deny_unknown_fields)]
                        struct Fields {
                            $($fields)*
                        }

                        Fields::deserialize(MapAccessDeserializer::new(map))
                    }
                }

                deserializer.deserialize_map(RequestVisitor)
            }
        }
    };
}

macro_rules! reducer_request {
    ($($request:tt)*) => {
        reducer_object!("a reducer request object", $($request)*);
    };
}

// CompanyTx commands always begin with the same two bigint arguments.
macro_rules! company_request {
    ($name:ident { $($fields:tt)* }) => {
        reducer_request!($name {
            #[serde(with = "decimal_id")]
            pub tenant_id: i64,
            #[serde(with = "decimal_id")]
            pub company_id: i64,
            $($fields)*
        });
    };
}

fn default_jurisdiction() -> String {
    "CN".to_owned()
}

// V030 CompanyTx

reducer_request!(CurrentCompanyRolesRequest {});

company_request!(CompanyTxEnterRequest {});

reducer_request!(CompanyCreateRequest {
    #[serde(with = "decimal_id")]
    pub tenant_id: i64,
    pub code: String,
    pub name: String,
    pub currency_code: String,
    #[serde(with = "decimal_id")]
    pub admin_user_id: i64,
    #[serde(default = "default_jurisdiction")]
    pub jurisdiction_code: String,
});

company_request!(CompanyGrantMembershipRequest {
    #[serde(with = "decimal_id")]
    pub user_id: i64,
    pub role_key: String,
});

company_request!(CompanyRevokeMembershipRequest {
    #[serde(with = "decimal_id")]
    pub user_id: i64,
    pub role_key: String,
});

reducer_request!(GroupConsolidationAssertReadonlyRequest {
    #[serde(with = "decimal_id")]
    pub tenant_id: i64,
});

// V031 Accounting

company_request!(AccountCreateRequest {
    pub code: String,
    pub name: String,
    pub account_type: String,
});

company_request!(JournalCreateRequest {
    pub code: String,
    pub name: String,
    pub journal_kind: String,
});

company_request!(PartyCreateRequest {
    pub code: String,
    pub legal_name: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub tax_id: Option<String>,
    pub is_customer: bool,
    pub is_vendor: bool,
    pub currency_code: String,
});

company_request!(SequenceNextRequest {
    pub series_key: String,
});

company_request!(FiscalPeriodTransitionRequest {
    #[serde(with = "decimal_id")]
    pub period_id: i64,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
});

/// JSONB keys must match the columns read by jsonb_to_recordset in erp_book_entry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct JournalLine {
    #[serde(with = "decimal_id")]
    pub account_id: i64,
    #[serde(with = "optional_id", skip_serializing_if = "Option::is_none")]
    pub party_id: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub debit_minor: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credit_minor: Option<i64>,
}

impl<'de> Deserialize<'de> for JournalLine {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::{value::MapAccessDeserializer, MapAccess, Visitor};

        struct LineVisitor;

        impl<'de> Visitor<'de> for LineVisitor {
            type Value = JournalLine;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a journal line object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<JournalLine, A::Error> {
                #[derive(Deserialize)]
                #[serde(remote = "JournalLine", deny_unknown_fields)]
                struct Fields {
                    #[serde(with = "decimal_id")]
                    account_id: i64,
                    #[serde(default, with = "optional_id")]
                    party_id: Option<i64>,
                    debit_minor: Option<i64>,
                    credit_minor: Option<i64>,
                }

                Fields::deserialize(MapAccessDeserializer::new(map))
            }
        }

        deserializer.deserialize_map(LineVisitor)
    }
}

company_request!(JournalEntryPostRequest {
    #[serde(with = "decimal_id")]
    pub journal_id: i64,
    #[serde(with = "decimal_id")]
    pub period_id: i64,
    pub posting_date: String,
    pub currency_code: String,
    pub lines: Vec<JournalLine>,
});

company_request!(JournalEntryReverseRequest {
    #[serde(with = "decimal_id")]
    pub entry_id: i64,
    #[serde(with = "decimal_id")]
    pub period_id: i64,
    pub posting_date: String,
});

// V032 Trade and inventory

company_request!(WarehouseCreateRequest {
    pub code: String,
    pub name: String,
});

company_request!(ProductCreateRequest {
    pub sku: String,
    pub name: String,
    pub uom: String,
    pub cost_method: String,
    pub unit_cost_minor: i64,
    #[serde(default)]
    pub track_lots: bool,
});

company_request!(LotCreateRequest {
    #[serde(with = "decimal_id")]
    pub product_id: i64,
    pub lot_code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_on: Option<String>,
});

company_request!(SalesOrderCreateRequest {
    pub order_number: String,
    #[serde(with = "decimal_id")]
    pub party_id: i64,
    pub currency_code: String,
    pub total_minor: i64,
    pub margin_minor: i64,
});

company_request!(SalesOrderConfirmRequest {
    #[serde(with = "decimal_id")]
    pub order_id: i64,
});

company_request!(PurchaseOrderCreateRequest {
    pub po_number: String,
    #[serde(with = "decimal_id")]
    pub party_id: i64,
    pub currency_code: String,
    pub total_minor: i64,
});

company_request!(PurchaseOrderApproveRequest {
    #[serde(with = "decimal_id")]
    pub po_id: i64,
});

company_request!(StockMovePostRequest {
    #[serde(with = "decimal_id")]
    pub product_id: i64,
    #[serde(with = "decimal_id")]
    pub warehouse_id: i64,
    #[serde(with = "optional_id")]
    pub lot_id: Option<i64>,
    pub move_kind: String,
    pub qty_milli: i64,
    pub unit_cost_minor: i64,
    pub reference_key: String,
    #[serde(default, with = "optional_id", skip_serializing_if = "Option::is_none")]
    pub po_id: Option<i64>,
    #[serde(default, with = "optional_id", skip_serializing_if = "Option::is_none")]
    pub order_id: Option<i64>,
});

company_request!(VendorBillThreeWayMatchRequest {
    #[serde(with = "decimal_id")]
    pub po_id: i64,
    pub invoice_number: String,
    #[serde(with = "decimal_id")]
    pub party_id: i64,
    pub currency_code: String,
    pub total_minor: i64,
    pub qty_milli: i64,
});

// V033 Operations and governance

company_request!(BomEdgeAddRequest {
    #[serde(with = "decimal_id")]
    pub parent_product_id: i64,
    #[serde(with = "decimal_id")]
    pub component_product_id: i64,
    pub qty_milli: i64,
});

company_request!(ExpenseClaimSubmitRequest {
    pub total_minor: i64,
    pub currency_code: String,
    pub receipt_sha256: String,
});

company_request!(ExpenseClaimApproveRequest {
    #[serde(with = "decimal_id")]
    pub claim_id: i64,
});

company_request!(TimesheetLogRequest {
    #[serde(with = "decimal_id")]
    pub employee_user_id: i64,
    pub work_date: String,
    pub minutes: i32,
    #[serde(default)]
    pub billable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note_ref_id: Option<String>,
});

company_request!(JurisdictionPackActivateRequest {
    pub pack_code: String,
    pub pack_version: String,
});

company_request!(BankStatementImportRequest {
    pub external_ref: String,
    pub statement_date: String,
    pub amount_minor: i64,
    pub currency_code: String,
    pub format_kind: String,
    #[serde(default, with = "optional_id", skip_serializing_if = "Option::is_none")]
    pub reconciled_invoice_id: Option<i64>,
});

company_request!(SubscriptionTransitionRequest {
    #[serde(with = "decimal_id")]
    pub sub_id: i64,
    pub state: String,
});

company_request!(CnEinvoiceIssueRequest {
    #[serde(with = "decimal_id")]
    pub invoice_id: i64,
    pub fapiao_code: String,
    pub fapiao_number: String,
    pub vat_rate_bp: i32,
    #[serde(default)]
    pub is_red_letter: bool,
});

company_request!(CnSealRecordRequest {
    pub seal_kind: String,
    pub contract_digest_sha256: String,
    #[serde(with = "decimal_id")]
    pub requested_by: i64,
});

// V034 Migration and consolidation

company_request!(MigrationBatchCreateRequest {
    pub source_ref: String,
});

company_request!(MigrationMappingAddRequest {
    #[serde(with = "decimal_id")]
    pub batch_id: i64,
    pub entity_kind: String,
    pub legacy_id: String,
    #[serde(with = "decimal_id")]
    pub target_id: i64,
});

company_request!(MigrationBatchTransitionRequest {
    #[serde(with = "decimal_id")]
    pub batch_id: i64,
    pub state: String,
});

company_request!(ConsolidationGroupCreateRequest {
    pub group_code: String,
    pub currency_code: String,
});

company_request!(IntercompanyEliminationPostRequest {
    #[serde(with = "decimal_id")]
    pub group_id: i64,
    #[serde(with = "decimal_id")]
    pub counterparty_company_id: i64,
    pub reference_key: String,
    pub debit_minor: i64,
    pub credit_minor: i64,
});

mod decimal_total {
    use serde::{Deserialize, Deserializer, Serializer};

    fn validate(value: &str) -> Result<(), &'static str> {
        let digits = value.strip_prefix('-').unwrap_or(value);
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err("expected an integer minor-unit total in decimal text");
        }
        Ok(())
    }

    pub fn serialize<S: Serializer>(value: &str, serializer: S) -> Result<S::Ok, S::Error> {
        validate(value).map_err(serde::ser::Error::custom)?;
        serializer.serialize_str(value)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
        let value = String::deserialize(deserializer)?;
        validate(&value).map_err(serde::de::Error::custom)?;
        Ok(value)
    }
}

reducer_object!(
    "a consolidation total object",
    /// SUM(bigint) returns numeric. Decimal text preserves totals beyond i64.
    ConsolidationTotal {
        pub currency_code: String,
        #[serde(with = "decimal_total")]
        pub debit_minor: String,
        #[serde(with = "decimal_total")]
        pub credit_minor: String,
    }
);

company_request!(GroupConsolidationTotalsRequest {
    #[serde(with = "decimal_id")]
    pub group_id: i64,
});

company_request!(FixedAssetRegisterRequest {
    pub asset_code: String,
    pub acquisition_cost_minor: i64,
    pub salvage_value_minor: i64,
    pub useful_life_months: i32,
    pub depreciation_method: String,
});

company_request!(FixedAssetDepreciateRequest {
    #[serde(with = "decimal_id")]
    pub asset_id: i64,
    pub month: i32,
});

company_request!(PayrollRunPrepareRequest {
    pub period_start: String,
    pub period_end: String,
    pub gross_minor: i64,
    pub social_minor: i64,
    pub tax_minor: i64,
    pub net_minor: i64,
});

company_request!(PayrollRunApproveRequest {
    #[serde(with = "decimal_id")]
    pub run_id: i64,
});

company_request!(HelpdeskTicketCreateRequest {
    pub subject: String,
    pub priority: String,
    pub due_at: String,
    #[serde(with = "decimal_id")]
    pub assignee_user_id: i64,
});

company_request!(HelpdeskTicketTransitionRequest {
    #[serde(with = "decimal_id")]
    pub ticket_id: i64,
    pub state: String,
});

company_request!(CustomFieldDefineRequest {
    pub entity_kind: String,
    pub field_key: String,
    pub field_type: String,
});

// Keep the type bindings and the iterable catalog in one list. The names
// identify SQL functions only and grant no access.
macro_rules! contracts {
    ($( $version:literal, $reducer:literal, $request:ident => $response:ty; )+) => {
        $(
            impl ReducerRequest for $request {
                const CONTRACT: ReducerContract = ReducerContract {
                    migration: $version,
                    reducer: $reducer,
                    default_enabled: false,
                };
                type Response = $response;
            }
        )+

        pub const ERP_API_CONTRACTS: &[ReducerContract] = &[$($request::CONTRACT),+];
    };
}

contracts! {
    30, "erp_current_company_roles", CurrentCompanyRolesRequest => Option<Vec<String>>;
    30, "erp_company_tx_enter", CompanyTxEnterRequest => Vec<String>;
    30, "erp_company_create", CompanyCreateRequest => Id;
    30, "erp_company_grant_membership", CompanyGrantMembershipRequest => ();
    30, "erp_company_revoke_membership", CompanyRevokeMembershipRequest => ();
    30, "erp_group_consolidation_assert_readonly", GroupConsolidationAssertReadonlyRequest => ();

    31, "erp_account_create", AccountCreateRequest => Id;
    31, "erp_journal_create", JournalCreateRequest => Id;
    31, "erp_party_create", PartyCreateRequest => Id;
    31, "erp_sequence_next", SequenceNextRequest => String;
    31, "erp_fiscal_period_transition", FiscalPeriodTransitionRequest => ();
    31, "erp_journal_entry_post", JournalEntryPostRequest => Id;
    31, "erp_journal_entry_reverse", JournalEntryReverseRequest => Id;

    32, "erp_warehouse_create", WarehouseCreateRequest => Id;
    32, "erp_product_create", ProductCreateRequest => Id;
    32, "erp_lot_create", LotCreateRequest => Id;
    32, "erp_sales_order_create", SalesOrderCreateRequest => Id;
    32, "erp_sales_order_confirm", SalesOrderConfirmRequest => ();
    32, "erp_purchase_order_create", PurchaseOrderCreateRequest => Id;
    32, "erp_purchase_order_approve", PurchaseOrderApproveRequest => ();
    32, "erp_stock_move_post", StockMovePostRequest => Id;
    32, "erp_vendor_bill_three_way_match", VendorBillThreeWayMatchRequest => Id;

    33, "erp_bom_edge_add", BomEdgeAddRequest => ();
    33, "erp_expense_claim_submit", ExpenseClaimSubmitRequest => Id;
    33, "erp_expense_claim_approve", ExpenseClaimApproveRequest => ();
    33, "erp_timesheet_log", TimesheetLogRequest => Id;
    33, "erp_jurisdiction_pack_activate", JurisdictionPackActivateRequest => ();
    33, "erp_bank_statement_import", BankStatementImportRequest => Id;
    33, "erp_subscription_transition", SubscriptionTransitionRequest => ();
    33, "erp_cn_einvoice_issue", CnEinvoiceIssueRequest => Id;
    33, "erp_cn_seal_record", CnSealRecordRequest => Id;

    34, "erp_migration_batch_create", MigrationBatchCreateRequest => Id;
    34, "erp_migration_mapping_add", MigrationMappingAddRequest => Id;
    34, "erp_migration_batch_transition", MigrationBatchTransitionRequest => ();
    34, "erp_consolidation_group_create", ConsolidationGroupCreateRequest => Id;
    34, "erp_intercompany_elimination_post", IntercompanyEliminationPostRequest => Id;
    34, "erp_group_consolidation_totals", GroupConsolidationTotalsRequest => Vec<ConsolidationTotal>;
    34, "erp_fixed_asset_register", FixedAssetRegisterRequest => Id;
    34, "erp_fixed_asset_depreciate", FixedAssetDepreciateRequest => i64;
    34, "erp_payroll_run_prepare", PayrollRunPrepareRequest => Id;
    34, "erp_payroll_run_approve", PayrollRunApproveRequest => ();
    34, "erp_helpdesk_ticket_create", HelpdeskTicketCreateRequest => Id;
    34, "erp_helpdesk_ticket_transition", HelpdeskTicketTransitionRequest => ();
    34, "erp_custom_field_define", CustomFieldDefineRequest => Id;
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use std::collections::BTreeSet;

    fn round_trip<T: Serialize + serde::de::DeserializeOwned>(
        wire: Value,
    ) -> Result<T, serde_json::Error> {
        let dto: T = serde_json::from_value(wire.clone())?;
        assert_eq!(serde_json::to_value(&dto)?, wire);
        Ok(dto)
    }

    #[test]
    fn reducer_names_are_unique_and_default_off() {
        let mut names = BTreeSet::new();
        let mut counts = [0; 5];
        for contract in ERP_API_CONTRACTS {
            assert!(!contract.default_enabled);
            assert!(names.insert(contract.reducer));
            assert!((30..=34).contains(&contract.migration));
            counts[usize::from(contract.migration - 30)] += 1;
        }
        assert_eq!(counts, [6, 7, 9, 9, 13]);
        assert_eq!(
            CompanyTxEnterRequest::CONTRACT.reducer,
            "erp_company_tx_enter"
        );
        assert_eq!(GroupConsolidationTotalsRequest::CONTRACT.migration, 34);
    }

    #[test]
    fn scope_and_results_preserve_full_bigint_ids() -> Result<(), serde_json::Error> {
        let scope = round_trip::<CompanyTxEnterRequest>(json!({
            "tenantId": "9007199254740993", "companyId": "9223372036854775807"
        }))?;
        assert_eq!(scope.tenant_id, 9_007_199_254_740_993);
        assert_eq!(scope.company_id, i64::MAX);
        let id = round_trip::<<CompanyCreateRequest as ReducerRequest>::Response>(json!(
            "9223372036854775807"
        ))?;
        assert_eq!(id, Id(i64::MAX));
        round_trip::<CurrentCompanyRolesRequest>(json!({}))?;
        round_trip::<<CurrentCompanyRolesRequest as ReducerRequest>::Response>(json!(null))?;
        round_trip::<<CompanyTxEnterRequest as ReducerRequest>::Response>(json!(["viewer"]))?;
        Ok(())
    }

    #[test]
    fn ids_reject_invalid_spellings_types_and_overflow() {
        for invalid in [
            json!(""),
            json!("0"),
            json!("01"),
            json!("+1"),
            json!("-1"),
            json!(" 1"),
            json!("1 "),
            json!("1.0"),
            json!("1e3"),
            json!("1a"),
            json!("9223372036854775808"),
            json!("10000000000000000000"),
            json!(1),
            json!(-1),
            json!(1.5),
            json!(true),
            json!(null),
        ] {
            assert!(
                serde_json::from_value::<Id>(invalid.clone()).is_err(),
                "{invalid}"
            );
            for key in ["tenantId", "companyId", "userId"] {
                let mut grant = json!({
                    "tenantId":"1", "companyId":"2", "userId":"3", "roleKey":"viewer"
                });
                grant[key] = invalid.clone();
                assert!(
                    serde_json::from_value::<CompanyGrantMembershipRequest>(grant).is_err(),
                    "{key} accepted {invalid}"
                );
            }
        }
        for id in [0, -1, i64::MIN] {
            assert!(serde_json::to_string(&Id(id)).is_err());
            let scope = CompanyTxEnterRequest {
                tenant_id: 1,
                company_id: id,
            };
            assert!(serde_json::to_string(&scope).is_err());
        }
    }

    #[test]
    fn reducer_requests_reject_positional_arguments() {
        assert!(serde_json::from_str::<CurrentCompanyRolesRequest>("[]").is_err());
        let tenant = json!(["1"]);
        assert!(serde_json::from_value::<GroupConsolidationAssertReadonlyRequest>(tenant).is_err());
        assert!(serde_json::from_str::<CompanyTxEnterRequest>(r#"["1","2"]"#).is_err());
        let grant = json!(["1", "2", "3", "viewer"]);
        assert!(serde_json::from_value::<CompanyGrantMembershipRequest>(grant).is_err());
        let create = json!(["1", "A", "Alpha", "CNY", "2", "CN"]);
        assert!(serde_json::from_value::<CompanyCreateRequest>(create).is_err());
    }

    #[test]
    fn scope_rejects_duplicate_fields_and_caller_identity() {
        for wire in [
            r#"{"tenantId":"1","companyId":"2","companyId":"3"}"#,
            r#"{"tenantId":"1","companyId":"2","actorId":"3"}"#,
            r#"{"tenantId":"1","companyId":"2","defaultEnabled":true}"#,
        ] {
            assert!(serde_json::from_str::<CompanyTxEnterRequest>(wire).is_err());
        }
    }

    #[test]
    fn accounting_preserves_nullable_tax_id_and_sequence_text() -> Result<(), serde_json::Error> {
        let mut party = json!({
            "tenantId":"1", "companyId":"2", "code":"A", "legalName":"Alpha",
            "isCustomer":true, "isVendor":false, "currencyCode":"CNY"
        });
        assert!(serde_json::from_value::<PartyCreateRequest>(party.clone()).is_err());
        party["taxId"] = Value::Null;
        round_trip::<PartyCreateRequest>(party.clone())?;
        party["taxId"] = json!("001-A");
        round_trip::<PartyCreateRequest>(party)?;
        round_trip::<<SequenceNextRequest as ReducerRequest>::Response>(json!("000001"))?;
        round_trip::<<FiscalPeriodTransitionRequest as ReducerRequest>::Response>(json!(null))?;
        Ok(())
    }

    #[test]
    fn journal_jsonb_uses_recordset_keys_and_checks_nested_ids() -> Result<(), serde_json::Error> {
        let mut post = round_trip::<JournalEntryPostRequest>(json!({
            "tenantId":"1", "companyId":"2", "journalId":"3", "periodId":"4",
            "postingDate":"2026-01-15", "currencyCode":"CNY",
            "lines":[
                {"account_id":"5", "debit_minor":125},
                {"account_id":"6", "party_id":"7", "credit_minor":125}
            ]
        }))?;
        post.lines[1].party_id = Some(-1);
        assert!(serde_json::to_value(post).is_err());
        assert!(serde_json::from_value::<JournalLine>(json!({
            "account_id":"5", "party_id":"0", "debit_minor":125
        }))
        .is_err());
        Ok(())
    }

    #[test]
    fn journal_lines_require_named_recordset_fields() {
        for line in [
            r#"["5",null,125,null]"#,
            r#"{"account_id":"5","account_id":"6","debit_minor":125}"#,
            r#"{"account_id":"5","debitMinor":125}"#,
        ] {
            assert!(serde_json::from_str::<JournalLine>(line).is_err(), "{line}");
        }
        let post = json!({
            "tenantId":"1", "companyId":"2", "journalId":"3", "periodId":"4",
            "postingDate":"2026-01-15", "currencyCode":"CNY",
            "lines":[["5", null, 125, null], {"account_id":"6", "credit_minor":125}]
        });
        assert!(serde_json::from_value::<JournalEntryPostRequest>(post).is_err());
    }

    #[test]
    fn stock_move_requires_nullable_lot_and_allows_omitted_order() -> Result<(), serde_json::Error>
    {
        let mut wire = json!({
            "tenantId":"1", "companyId":"2", "productId":"3", "warehouseId":"4",
            "lotId":null, "moveKind":"receipt", "qtyMilli":1000,
            "unitCostMinor":50, "referenceKey":"receipt-A", "poId":"5"
        });
        let receipt = round_trip::<StockMovePostRequest>(wire.clone())?;
        assert_eq!(receipt.lot_id, None);
        assert_eq!(receipt.po_id, Some(5));
        assert_eq!(receipt.order_id, None);
        for invalid in [json!("-1"), json!("9223372036854775808"), json!(5)] {
            let mut bad = wire.clone();
            bad["poId"] = invalid;
            assert!(serde_json::from_value::<StockMovePostRequest>(bad).is_err());
        }
        if let Some(map) = wire.as_object_mut() {
            map.remove("lotId");
        }
        assert!(serde_json::from_value::<StockMovePostRequest>(wire).is_err());
        Ok(())
    }

    #[test]
    fn defaults_and_text_references_follow_sql() -> Result<(), serde_json::Error> {
        let company: CompanyCreateRequest = serde_json::from_value(json!({
            "tenantId":"1", "code":"A", "name":"Alpha", "currencyCode":"CNY", "adminUserId":"2"
        }))?;
        assert_eq!(company.jurisdiction_code, "CN");
        let entry: TimesheetLogRequest = serde_json::from_value(json!({
            "tenantId":"1", "companyId":"2", "employeeUserId":"3",
            "workDate":"2026-01-15", "minutes":30, "noteRefId":"note-A"
        }))?;
        assert!(!entry.billable);
        assert_eq!(entry.note_ref_id.as_deref(), Some("note-A"));
        round_trip::<MigrationMappingAddRequest>(json!({
            "tenantId":"1", "companyId":"2", "batchId":"3",
            "entityKind":"party", "legacyId":"0004", "targetId":"5"
        }))?;
        Ok(())
    }

    #[test]
    fn consolidation_totals_require_named_rows() -> Result<(), serde_json::Error> {
        type Totals = <GroupConsolidationTotalsRequest as ReducerRequest>::Response;
        for wire in [
            r#"[["CNY","125","75"]]"#,
            r#"[{"currencyCode":"CNY","debitMinor":"125","debitMinor":"75","creditMinor":"0"}]"#,
            r#"[{"currencyCode":"CNY","debitMinor":"125","creditMinor":"75","extra":"0"}]"#,
        ] {
            assert!(serde_json::from_str::<Totals>(wire).is_err(), "{wire}");
        }
        let rows: Totals = serde_json::from_str(
            r#"[{"creditMinor":"75","currencyCode":"CNY","debitMinor":"125"}]"#,
        )?;
        assert_eq!(rows[0].debit_minor, "125");
        assert_eq!(rows[0].credit_minor, "75");
        Ok(())
    }

    #[test]
    fn consolidation_totals_require_integer_text() -> Result<(), serde_json::Error> {
        type Totals = <GroupConsolidationTotalsRequest as ReducerRequest>::Response;
        round_trip::<Totals>(json!([{
            "currencyCode":"CNY", "debitMinor":"-9223372036854775809", "creditMinor":"0"
        }]))?;
        for invalid in ["", "-", "NaN", "1.5", "1e3", " 1", "1 ", "--1", "１２"] {
            for (debit, credit) in [(invalid, "0"), ("0", invalid)] {
                let wire = json!([{
                    "currencyCode":"CNY", "debitMinor":debit, "creditMinor":credit
                }]);
                assert!(
                    serde_json::from_value::<Totals>(wire).is_err(),
                    "{invalid:?}"
                );
                let row = ConsolidationTotal {
                    currency_code: "CNY".to_owned(),
                    debit_minor: debit.to_owned(),
                    credit_minor: credit.to_owned(),
                };
                assert!(serde_json::to_string(&row).is_err(), "{invalid:?}");
            }
        }
        Ok(())
    }

    #[test]
    fn monetary_values_are_distinct_from_ids() -> Result<(), serde_json::Error> {
        round_trip::<BankStatementImportRequest>(json!({
            "tenantId":"1", "companyId":"2", "externalRef":"bank-A",
            "statementDate":"2026-01-15", "amountMinor":-125, "currencyCode":"CNY",
            "formatKind":"csv", "reconciledInvoiceId":"3"
        }))?;
        round_trip::<<FixedAssetDepreciateRequest as ReducerRequest>::Response>(json!(0))?;
        round_trip::<<GroupConsolidationTotalsRequest as ReducerRequest>::Response>(json!([{
            "currencyCode":"CNY", "debitMinor":"9223372036854775808",
            "creditMinor":"9223372036854775808"
        }]))?;
        Ok(())
    }
}
