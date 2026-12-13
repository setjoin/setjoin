//! Brand display name and blob URL in organization configuration.
use super::{command, deadline, done, envelope, s, sql};
use setjoin_authz::principals::{AdminPermissionProof, TxFactory, UserPrincipal};
use setjoin_pg::{CommandOutcome, StatementFailure};

/// A missing key has an installation default. Query and decoding failures
/// must reach the caller instead of looking like missing configuration.
pub async fn get(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
) -> Result<String, StatementFailure> {
    let rows = factory
        .run_admin_read_contract(admin, &sql::BRANDING_GET, &[])
        .await?;
    let [row] = rows.as_slice() else {
        return Err(super::invalid());
    };
    let name: String = row.try_get(0).map_err(|_| super::invalid())?;
    let logo: String = row.try_get(1).map_err(|_| super::invalid())?;
    Ok(done(format!(
        "{{\"logoUrl\":{},\"name\":{}}}",
        s(&logo),
        s(&name)
    )))
}
/// One of the two upserts, encoding `value` as a valid JSON string for `system_config.value`.
pub async fn set(
    factory: &TxFactory,
    user: &UserPrincipal,
    _admin: &AdminPermissionProof,
    key: &str,
    value: &str,
    operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let (description, name) = if key == "brand_name" {
        ("Brand display name", "brand_name")
    } else {
        ("Brand logo URL", "brand_logo_url")
    };
    let json_value = serde_json::to_string(value).expect("string serializes to json");
    let env = envelope(
        user.user(),
        user.generation(),
        operation,
        &format!("{name}:{value}"),
    );
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::BRANDING_SET,
            &[&name, &json_value, &description],
            Some(command("branding_set")),
            |_| Ok(()),
        )
        .await
}
