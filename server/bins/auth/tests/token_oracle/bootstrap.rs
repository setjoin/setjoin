use super::*;
const FOREIGN_SECRET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
impl Seed {
    pub(super) async fn bootstrap_seed(
        &self,
        c: &tokio_postgres::Client,
        keys: &Value,
    ) -> Result<(), Err> {
        let sealed = setjoin_config_secret::seal_column(
            FOREIGN_SECRET.as_bytes(),
            keys["secret"].as_str().unwrap().as_bytes(),
            setjoin_config_secret::CryptoProfile::Standard,
        )?;
        c.execute("INSERT INTO devices(user_id,device_name,platform,os_version,app_version,fingerprint,hmac_secret_enc,hmac_secret_key_id,last_seen) VALUES($1,'Foreign device','foreign','foreign-os','0.0.1','idlogin3-fingerprint-0123456789abcdef',$2,'v1',now())",&[&self.b.user,&sealed]).await?;
        Ok(())
    }
    pub(super) async fn bootstrap_cleanup(&self, c: &tokio_postgres::Client) -> Result<(), Err> {
        c.batch_execute(&format!("BEGIN;SET LOCAL session_replication_role=replica;DELETE FROM device_events WHERE device_id IN (SELECT id FROM devices WHERE user_id IN ({},{}));DELETE FROM devices WHERE user_id IN ({},{});COMMIT;",self.a.user,self.b.user,self.a.user,self.b.user)).await?;
        c.execute(
            "DELETE FROM session_revocations WHERE user_id=ANY($1::bigint[])",
            &[&vec![self.a.user, self.b.user]],
        )
        .await?;
        Ok(())
    }
}

impl Scenario<'_> {
    async fn envelope(&self, owner: i64, id: i64, expected: &str) -> Result<(), Err> {
        let row=self.c.query_one("SELECT hmac_secret_enc FROM devices WHERE user_id=$1 AND id=$2 AND hmac_secret_key_id='v1'",&[&owner,&id]).await?;
        let sealed: Vec<u8> = row.get(0);
        let keys: Value = serde_json::from_str(include_str!(
            "../../../../tests/conformance/identity-login/keys.json"
        ))?;
        let plain = setjoin_config_secret::open_column(
            &sealed,
            keys["secret"].as_str().unwrap().as_bytes(),
        )?;
        if plain != expected.as_bytes() {
            return Err("device secret and sealed envelope disagree".into());
        }
        Ok(())
    }

    pub(super) async fn bootstrap(
        &self,
        step: usize,
        raw: &str,
        wanted: &mut Value,
        after: &Value,
    ) -> Result<Expected, Err> {
        let other = self.seed.b.user;
        let foreign = check::row_mut(&mut wanted["desktop"], "user_id", &json!(other))?;
        self.envelope(
            other,
            foreign["id"].as_i64().ok_or("no other device")?,
            FOREIGN_SECRET,
        )
        .await?;
        match self.kind {
            "cookie" | "revoked" | "bound" => return Ok(factors::unauthorized()),
            "unauthenticated" => return Ok(problem(401, "", "Unauthorized")),
            "invalid-input" => {
                return Ok(problem(
                    400,
                    self.path,
                    "fingerprint and platform are required",
                ))
            }
            "field-type" | "malformed" | "null" | "trailing" | "oversized"
            | "unicode-surrogate" => return Ok(problem(400, self.path, "Invalid request body")),
            "short-fingerprint" | "long-fingerprint" | "fault" => {
                return Ok(problem(500, self.path, "Device registration failed"))
            }
            "cross-tenant" | "repeat" | "success" => {}
            _ => unreachable!(),
        }
        let body: Value = serde_json::from_str(raw)?;
        let secret = body["hmac_secret"]
            .as_str()
            .ok_or("missing device registration field")?;
        let registered = timestamp(&body["registered_at"], self.started)?;
        let owner = self.seed.a.user;
        let mut rows = after["desktop"].clone();
        let actual = check::row_mut(&mut rows, "user_id", &json!(owner))?;
        let last_seen = &actual["last_seen"];
        let seen = timestamp(last_seen, self.started)?;
        if registered < seen {
            return Err("registration predates the stored device".into());
        }
        let id = if step == 0 {
            if secret.len() != 64
                || !secret.bytes().all(|b| b.is_ascii_hexdigit())
                || secret == FOREIGN_SECRET
            {
                return Err("invalid generated device secret".into());
            }
            let id = self.created_device(actual, wanted)?;
            self.envelope(owner, id, secret).await?;
            id
        } else {
            if !secret.is_empty() {
                return Err("registration repeated the device secret".into());
            }
            let device = check::row_mut(&mut wanted["desktop"], "user_id", &json!(owner))?;
            if device["last_seen"] == *last_seen {
                return Err("repeat did not advance last_seen".into());
            }
            device["last_seen"] = last_seen.clone();
            device["id"].as_i64().unwrap()
        };
        self.registration_event(id, last_seen, wanted, after)?;
        Ok(outcome::wire(
            201,
            json!({"device_id":id,"hmac_secret":secret,"registered_at":body["registered_at"]}),
        ))
    }

    fn created_device(&self, actual: &Value, wanted: &mut Value) -> Result<i64, Err> {
        let owner = self.seed.a.user;
        let last_seen = &actual["last_seen"];
        let devices = wanted["desktop"].as_array_mut().unwrap();
        let id = fresh_id(actual, devices.last())?;
        devices.push(json!({"id":id,"user_id":owner,"device_name":"Oracle device","platform":"desktop","os_version":"oracle-os",
                "app_version":"1.2.3","fingerprint":"idlogin3-fingerprint-0123456789abcdef","hmac_secret":null,
                "hmac_secret_enc":actual["hmac_secret_enc"],"hmac_secret_key_id":"v1","compliance_status":"unknown",
                "wipe_requested":false,"created_at":last_seen,"updated_at":last_seen,"last_seen":last_seen,"push_token_enc":null,
                "push_provider":null,"device_public_key":null,"push_enabled":true,"revoked_at":null,"enroll_state":"unenrolled",
                "enrolled_by":null,"approved_by":null,"approved_at":null,"credential_kind":"hmac"}));
        Ok(id)
    }

    fn registration_event(
        &self,
        id: i64,
        last_seen: &Value,
        wanted: &mut Value,
        after: &Value,
    ) -> Result<(), Err> {
        let events = wanted["events"].as_array_mut().unwrap();
        let event = &after["events"][events.len()];
        let event_id = fresh_id(event, events.last())?;
        events.push(json!({"id":event_id,"device_id":id,"event_type":"registered","severity":"info","details":{},
            "event_data":{"platform":"desktop","os_version":"oracle-os","app_version":"1.2.3"},
            "occurred_at":last_seen,"created_at":last_seen}));
        Ok(())
    }

    pub(super) fn interrupted_registration(
        &self,
        wanted: &mut Value,
        after: &Value,
    ) -> Result<(), Err> {
        let mut rows = after["desktop"].clone();
        let actual = check::row_mut(&mut rows, "user_id", &json!(self.seed.a.user))?;
        let last_seen = &actual["last_seen"];
        timestamp(last_seen, self.started)?;
        let sealed = actual["hmac_secret_enc"]
            .as_str()
            .ok_or("missing device envelope")?;
        if !sealed.starts_with("\\x454b3031") || sealed == wanted["desktop"][0]["hmac_secret_enc"] {
            return Err("expected a new EK01 device envelope".into());
        }
        let id = self.created_device(actual, wanted)?;
        self.registration_event(id, last_seen, wanted, after)
    }
}
