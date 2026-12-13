//! Public command seam: a contact may disappear after the HTTP ownership read.
use super::{common, fixture, BoxError, Db};
use serde_json::json;
pub async fn stale() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("cal5-stale-contact") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "cal5-stale").await?;
    let result = async {
        let book: i64 = owner
            .query_one(
                "INSERT INTO addressbooks(mailbox_id,name) VALUES($1,'CAL5 stale') RETURNING id",
                &[&a.mailbox],
            )
            .await?
            .get(0);
        let contact:i64=owner.query_one("INSERT INTO contacts(addressbook_id,vcard_uid,display_name) VALUES($1,'cal5-stale','Stale') RETURNING id",&[&book]).await?.get(0);
        let exec = common::patient_exec(db.app.as_deref().unwrap_or(&db.dsn), 1)?;
        let keys = std::sync::Arc::new(common::recovery_keys());
        let mut headers = hyper::HeaderMap::new();
        headers.insert(
            "authorization",
            format!("Bearer {}", common::recovery_token(a.user)).parse()?,
        );
        let auth =
            setjoin_authz::authorize_user_request(&exec, &keys, "mailserver", &headers, "http")
                .await
                .ok_or("authority")?;
        let tx = crate::common::tx_factory(&exec, None);
        let user = tx
            .mint_user_from_authorized(&auth, "127.0.0.1")
            .await
            .map_err(|e| format!("{e:?}"))?;
        owner
            .execute("DELETE FROM contacts WHERE id=$1", &[&contact])
            .await?;
        use setjoin_calendar::carddav::{publish, ContactTarget, Operation, Publication};
        for (kind, failed) in [
            (Operation::Update, "notUpdated"),
            (Operation::Delete, "notDestroyed"),
        ] {
            let payload =
                json!({contact.to_string():{"displayName":"Changed","addressbookId":book}})
                    .to_string();
            let target = ContactTarget { book, id: contact, uid: "cal5-stale" };
            let outcome = publish(&tx, &user, target, &payload, kind, {
                let mut id = [0; 16];
                ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut id)
                    .map_err(|_| "random operation")?;
                id
            })
            .await;
            let setjoin_pg::CommandOutcome::Committed(Publication::Rejected(raw)) = outcome else {
                return Err("canonical missing contact was not accounted".into());
            };
            if raw[failed][contact.to_string()]["type"] != "notFound" {
                return Err(format!("missing contact lost per-item accounting: {raw}").into());
            }
        }
        Ok::<_, BoxError>(())
    }.await;
    if let Err(error) = &result {
        eprintln!("stale-contact result before cleanup: {error}");
    }
    owner
        .execute(
            "DELETE FROM addressbooks WHERE mailbox_id=$1",
            &[&a.mailbox],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM jmap_changes_journal WHERE mailbox_id=$1",
            &[&a.mailbox],
        )
        .await?;
    common::remove_blob_account(&owner, &a).await?;
    result
}
