//! Exercise both exported macros in a host that links the directory types.
use setjoin_conformance::fixture;
use setjoin_conformance::harness::{request_tx, BoxError, Db};
use setjoin_contracts::ids::ActorId;
use setjoin_directory_sync::ad_diff_planner::MAX_ROWS;
use setjoin_directory_sync::proxy_addresses::{
    LegacyExchangeDnResolver, ProxyAddresses, Recipient as DirectoryRecipient,
};
use setjoin_ldap::ldap_proxy_attributes;
use setjoin_smtp::proxy_address_lookup::{LookupError, ProxyAddressLookup};
use setjoin_smtp::smtp_proxy_lookup;

const PRIMARY: &str = "Ada@example.org";
const CURRENT: &str = "/cn=Ada";
const PROXIES: &[&str] = &[
    "SMTP:Ada@example.org",
    "smtp:alias@example.org",
    "smtp:IMCEAEX-_cn=Old@example.org",
];

fn row(
    tenant_id: i64,
    recipient_id: i64,
    proxies: &[&'static str],
) -> Result<DirectoryRecipient<'static>, String> {
    Ok(DirectoryRecipient {
        tenant_id,
        recipient_id,
        legacy_exchange_dn: Some(CURRENT),
        proxy_addresses: ProxyAddresses::parse(proxies).map_err(|e| format!("{e:?}"))?,
    })
}

#[test]
fn smtp_index_outlives_owned_decoded_proxy_and_row_storage() -> Result<(), String> {
    // A caller's Recipient must not be shadowed by the macro.
    struct Recipient;
    impl Recipient {
        const TENANT: i64 = 7;
    }
    let lookup: ProxyAddressLookup<'static> = {
        let rows = [row(7, 11, PROXIES)?];
        smtp_proxy_lookup!(Recipient::TENANT, &rows).map_err(|e| format!("{e:?}"))?
    };
    for target in [
        "ALIAS@example.org",
        CURRENT,
        "x500:/cn=old",
        "imceaex-_cn=Old@example.org",
    ] {
        assert_eq!(lookup.resolve(7, target), Ok(Some(PRIMARY)));
    }
    assert_eq!(lookup.resolve(7, "/cn=missing"), Ok(None));
    for target in [" /cn=Sales@example.org", "/cn=Sales@example.org "] {
        assert_eq!(lookup.resolve(7, target), Err(LookupError::InvalidTarget));
    }
    Ok(())
}

#[test]
fn smtp_reports_directory_conflicts_limits_and_invalid_recipients() -> Result<(), String> {
    let rows = [row(7, 11, PROXIES)?, row(7, 12, &[])?];
    assert_eq!(
        smtp_proxy_lookup!(7, &rows).err(),
        Some(LookupError::Ambiguous)
    );
    for id in [0, -1] {
        let rows = [row(7, id, PROXIES)?];
        assert_eq!(
            smtp_proxy_lookup!(7, &rows).err(),
            Some(LookupError::InvalidSnapshot)
        );
    }
    // The adapter normally catches the same limit before building the resolver.
    let rows = (0..=MAX_ROWS)
        .map(|_| row(7, 11, &[]))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        smtp_proxy_lookup!(7, &rows).err(),
        Some(LookupError::LimitExceeded)
    );
    let error = LegacyExchangeDnResolver::build(&rows)
        .err()
        .ok_or("oversized directory snapshot admitted")?;
    assert_eq!(
        smtp_proxy_lookup!(@build_error error),
        LookupError::LimitExceeded
    );
    Ok(())
}

#[tokio::test]
async fn ldap_projects_decoded_history_for_a_bound_member() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("ldap_proxy_attributes_macro") else {
        return Ok(());
    };
    let factory = request_tx(db.app_dsn(), 1)?;
    let owner = db.connect().await?;
    let account = fixture::account(&owner, "proxy-member").await?;
    let result: Result<_, BoxError> = async {
        let actor = ActorId::new(account.user).map_err(|_| "invalid fixture actor")?;
        let viewer = factory.mint_capability_user(actor, PRIMARY, "").await?;
        let recipient = row(account.domain, account.user, PROXIES)?;
        let attrs = ldap_proxy_attributes!(&viewer, &recipient).map_err(|e| format!("{e:?}"))?;
        Ok(attrs)
    }
    .await;
    fixture::remove(&owner, &account).await?;
    let projected = result?.project(&[], false).map_err(|e| format!("{e:?}"))?;
    assert_eq!(projected.len(), 2);
    assert_eq!(projected[0].atype, "proxyAddresses");
    assert_eq!(
        projected[0].vals,
        [
            "SMTP:Ada@example.org",
            "smtp:alias@example.org",
            "X500:/cn=Old"
        ]
        .map(|s| s.as_bytes().to_vec())
    );
    assert_eq!(projected[1].atype, "legacyExchangeDN");
    assert_eq!(projected[1].vals, [CURRENT.as_bytes().to_vec()]);
    Ok(())
}
