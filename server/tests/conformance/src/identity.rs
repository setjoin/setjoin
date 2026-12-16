//! Shared identity fixtures. Caller holds the identity advisory lock on the disposable DB.

pub async fn signing_key(c: &tokio_postgres::Client) {
    let f: serde_json::Value =
        serde_json::from_str(include_str!("../identity-login/keys.json")).unwrap();
    let raw = f["envelope"].as_str().unwrap();
    let envelope: Vec<u8> = (0..raw.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).unwrap())
        .collect();
    c.execute("DELETE FROM signing_keys", &[]).await.unwrap();
    c.execute("INSERT INTO signing_keys(kid,alg,public_jwk,private_key_enc,status) VALUES($1,'ES256',$2::text::jsonb,$3,'active')",&[&f["kid"].as_str().unwrap(),&f["jwks"]["keys"][0].to_string(),&envelope]).await.unwrap();
}

pub fn metadata(binding: &str) -> String {
    format!("<EntityDescriptor xmlns=\"urn:oasis:names:tc:SAML:2.0:metadata\" entityID=\"https://idp.idfed3.test\"><IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\"><SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-{binding}\" Location=\"https://idp.idfed3.test/sso\"/></IDPSSODescriptor></EntityDescriptor>")
}

pub async fn seed_idp(
    c: &tokio_postgres::Client,
    entity: &str,
    binding: &str,
    key: &str,
) -> Result<(), tokio_postgres::Error> {
    c.execute(
        "DELETE FROM saml_sp_registrations WHERE id IN (34101,34102)",
        &[],
    )
    .await?;
    c.execute("INSERT INTO saml_sp_registrations(id,idp_entity_id,idp_metadata_url,idp_sso_url,idp_cert_enc,sp_entity_id,sp_acs_url,group_mappings) VALUES(34101,$1,$2,'',pgp_sym_encrypt('unused-cert',$3),'https://auth.idfed3.test/ignored/path','','[]')",&[&entity,&metadata(binding),&key]).await?;
    c.execute(
        "SELECT pg_notify('config_changed','{\"key\":\"saml_sp\"}')",
        &[],
    )
    .await?;
    Ok(())
}
