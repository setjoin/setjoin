//! Mail dashboard and reporting. A missing aggregate or unreadable row is an
//! error. Never publish partial data as a quiet period with zero activity.
use super::{done, invalid, sql};
use serde_json::{json, Value};
use setjoin_authz::principals::{AdminPermissionProof, TxFactory};
use setjoin_pg::{SqlContract, StatementFailure};

async fn counts<const N: usize>(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    contract: &'static SqlContract,
) -> Result<[i64; N], StatementFailure> {
    let rows = factory
        .run_admin_read_contract(admin, contract, &[])
        .await?;
    let [row] = rows.as_slice() else {
        return Err(invalid());
    };
    let mut out = [0; N];
    for (index, n) in out.iter_mut().enumerate() {
        *n = row.try_get(index).map_err(|_| invalid())?;
    }
    Ok(out)
}

pub const SECTIONS: [&str; 6] = [
    "dmarc",
    "queue",
    "quarantine",
    "volume",
    "threats",
    "system",
];

pub async fn live(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    sections: &[&str],
    active_tasks: u64,
) -> Result<String, StatementFailure> {
    let mut out = json!({"timestamp":jiff::Timestamp::now().to_string()});
    for &section in sections {
        out[section] = match section {
            "dmarc" => {
                let [pass, fail, none, temperror] =
                    counts(factory, admin, &sql::MONITOR_DMARC_COUNTS).await?;
                let mut domains = vec![];
                for row in factory
                    .run_admin_read_contract(admin, &sql::MONITOR_DMARC_BY_DOMAIN, &[])
                    .await?
                {
                    let domain: String = row.try_get(0).map_err(|_| invalid())?;
                    let pass: i64 = row.try_get(1).map_err(|_| invalid())?;
                    let fail: i64 = row.try_get(2).map_err(|_| invalid())?;
                    let found = factory
                        .run_admin_read_contract(
                            admin,
                            &sql::MONITOR_DOMAIN_DMARC_POLICY,
                            &[&domain],
                        )
                        .await?;
                    // A report can outlive its domain. Only a genuine miss means no local policy.
                    let policy: String = match found.as_slice() {
                        [] => String::new(),
                        [row] => row.try_get(0).map_err(|_| invalid())?,
                        _ => return Err(invalid()),
                    };
                    domains.push(json!({"domain":domain,"pass":pass,"fail":fail,"policy":policy}));
                }
                json!({"pass":pass,"fail":fail,"none":none,"temperror":temperror,
                  "byDomain":(!domains.is_empty()).then_some(domains)})
            }
            "queue" => {
                let [pending, deferred, bounced] =
                    counts(factory, admin, &sql::MONITOR_QUEUE_COUNTS).await?;
                json!({"pending":pending,"deferred":deferred,"bounced":bounced})
            }
            "quarantine" => {
                let [active] = counts(factory, admin, &sql::MONITOR_QUARANTINE_ACTIVE).await?;
                let [today] = counts(factory, admin, &sql::MONITOR_QUARANTINE_TODAY).await?;
                let [released] = counts(factory, admin, &sql::MONITOR_QUARANTINE_RELEASED).await?;
                json!({"active":active,"today":today,"released":released})
            }
            "volume" => {
                let [received] = counts(factory, admin, &sql::MONITOR_VOLUME_RECEIVED).await?;
                let [sent] = counts(factory, admin, &sql::MONITOR_VOLUME_SENT).await?;
                let [bytes] = counts(factory, admin, &sql::MONITOR_VOLUME_BYTES).await?;
                json!({"received24h":received,"sent24h":sent,"bytes24h":bytes})
            }
            "threats" => {
                let [auth] = counts(factory, admin, &sql::MONITOR_THREATS_AUTH).await?;
                let [rbl] = counts(factory, admin, &sql::MONITOR_THREATS_RBL).await?;
                let names = ranked(
                    factory
                        .run_admin_read_contract(admin, &sql::MONITOR_THREATS_VIRUS, &[])
                        .await?,
                    "name",
                )?;
                json!({"authFailures":auth,"rblBlocks":rbl,"topVirusNames":(!names.is_empty()).then_some(names)})
            }
            // Keep the dashboard's published field name for installed clients.
            "system" => json!({"goroutines":active_tasks}),
            _ => return Err(invalid()),
        };
    }
    Ok(done(out.to_string()))
}

fn ranked(rows: Vec<setjoin_pg::Row>, key: &str) -> Result<Vec<Value>, StatementFailure> {
    rows.into_iter()
        .map(|row| {
            let name: String = row.try_get(0).map_err(|_| invalid())?;
            let count: i64 = row.try_get(1).map_err(|_| invalid())?;
            Ok(json!({(key):name,"count":count}))
        })
        .collect()
}

pub async fn summary(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    days: i64,
) -> Result<String, StatementFailure> {
    let totals = factory
        .run_admin_read_contract(admin, &sql::REPORTS_SUMMARY_TOTALS, &[&days])
        .await?;
    let [row] = totals.as_slice() else {
        return Err(invalid());
    };
    let sent: i64 = row.try_get(0).map_err(|_| invalid())?;
    let received: i64 = row.try_get(1).map_err(|_| invalid())?;
    let bounced: i64 = row.try_get(2).map_err(|_| invalid())?;
    let spam: i64 = row.try_get(3).map_err(|_| invalid())?;
    let mut daily = vec![];
    for row in factory
        .run_admin_read_contract(admin, &sql::REPORTS_SUMMARY_DAILY, &[&days])
        .await?
    {
        let date: String = row.try_get(0).map_err(|_| invalid())?;
        let sent: i64 = row.try_get(1).map_err(|_| invalid())?;
        let received: i64 = row.try_get(2).map_err(|_| invalid())?;
        let bounced: i64 = row.try_get(3).map_err(|_| invalid())?;
        let spam: i64 = row.try_get(4).map_err(|_| invalid())?;
        daily.push(
            json!({"date":date,"sent":sent,"received":received,"bounced":bounced,"spam":spam}),
        );
    }
    let senders = ranked(
        factory
            .run_admin_read_contract(admin, &sql::REPORTS_TOP_SENDERS, &[&days])
            .await?,
        "email",
    )?;
    let recipients = ranked(
        factory
            .run_admin_read_contract(admin, &sql::REPORTS_TOP_RECIPIENTS, &[&days])
            .await?,
        "email",
    )?;
    let rules = ranked(
        factory
            .run_admin_read_contract(admin, &sql::REPORTS_RULE_TRIGGERS, &[&days])
            .await?,
        "ruleName",
    )?;
    Ok(done(json!({"period":days.to_string(),"totalSent":sent,"totalReceived":received,
       "totalBounced":bounced,"spamCount":spam,"daily":daily,"topSenders":senders,"topRecipients":recipients,"ruleTriggers":rules}).to_string()))
}
