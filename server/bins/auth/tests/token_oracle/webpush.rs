use super::*;
const KEY: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const FOREIGN: &str = r#"{"endpoint":"https://foreign.push.idlogin3.test/send","keys":{"auth":"foreign","p256dh":"foreign"}}"#;
impl Seed {
    pub(super) async fn webpush_seed(&self, c: &tokio_postgres::Client) -> Result<(), Err> {
        c.execute("INSERT INTO push_devices(user_id,push_provider,push_token_enc,device_name) VALUES($1,'webpush',pgp_sym_encrypt($2::text,$3),'Foreign subscription')",&[&self.b.user,&FOREIGN,&KEY]).await?;
        Ok(())
    }
    pub(super) async fn webpush_cleanup(&self, c: &tokio_postgres::Client) -> Result<(), Err> {
        c.execute(
            "DELETE FROM push_devices WHERE user_id=ANY($1::bigint[])",
            &[&vec![self.a.user, self.b.user]],
        )
        .await?;
        Ok(())
    }
}

impl Scenario<'_> {
    pub(super) async fn webpush(
        &self,
        step: usize,
        wanted: &mut Value,
        after: &Value,
    ) -> Result<Expected, Err> {
        self.c.query_one("SELECT 1 FROM push_devices WHERE user_id=$1 AND pgp_sym_decrypt(push_token_enc,$2)=$3",
            &[&self.seed.b.user,&KEY,&FOREIGN]).await?;
        let detail = match self.kind {
            "oversized" => {
                return Ok((
                    413,
                    json!({"content-type":"text/plain; charset=utf-8","x-content-type-options":"nosniff"}),
                    json!("request body too large\n"),
                ))
            }
            "malformed" | "field-type" | "null" | "trailing" => "invalid JSON",
            "invalid-input" => "provider and push_token are required",
            "provider" => "provider must be webpush, apns, fcm or hms",
            "subscription-json" | "subscription-trailing" => {
                "push_token is not a valid PushSubscription JSON"
            }
            "missing-endpoint" => "push_token is missing the push service endpoint",
            "subscription-limit" => "push_token exceeds the subscription size bound",
            "http" | "localhost" | "private-ip" | "mapped-ip" | "documentation-ip" | "bad-url" => {
                "push service endpoint is not a valid public HTTPS URL"
            }
            "success" | "repeat" | "cross-tenant" | "numeric-host" => {
                let actor = self.seed.a.user;
                let mut rows = after["devices"].clone();
                let row = check::row_mut(&mut rows, "user_id", &json!(actor))?;
                let input: Value = serde_json::from_str(self.payload)?;
                let subscription = input["push_token"].as_str().unwrap();
                self.c.query_one("SELECT 1 FROM push_devices WHERE user_id=$1 AND pgp_sym_decrypt(push_token_enc,$2)=$3",
                    &[&actor,&KEY,&subscription]).await?;
                if step == 0 {
                    let rows = wanted["devices"].as_array_mut().unwrap();
                    let id = fresh_id(row, rows.last())?;
                    timestamp(&row["created_at"], self.started)?;
                    rows.push(json!({"id":id,"user_id":actor,"push_provider":"webpush","push_token_enc":row["push_token_enc"],
                        "device_name":"Oracle subscription","device_public_key":null,"created_at":row["created_at"],
                        "last_used_at":null,"revoked_at":null}));
                }
                return Ok((204, json!({}), json!("")));
            }
            _ => unreachable!(),
        };
        Ok(problem(400, self.path, detail))
    }
}
