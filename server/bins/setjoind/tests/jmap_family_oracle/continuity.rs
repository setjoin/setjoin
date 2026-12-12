//! A continuity receipt represents an observation of a mailbox timeline.
use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ring::signature::{self, KeyPair};
use sha2::{Digest as _, Sha256};

impl<'a> Call<'a> {
    pub(super) fn continuity(&self, e: &mut Effects, actual: &Value) -> Result<Answer<'a>> {
        if self.method == "Continuity/get"
            && self.step != Step::Setup
            && self.case.kind == "invalid-input"
        {
            return self.invalid("invalid continuity request");
        }
        if self.method == "Continuity/present" && self.args["token"] == "" {
            return self.invalid("invalid continuity witness");
        }
        let m = if self.case.kind == "delegate-allowed" {
            self.fx.f.mailbox
        } else {
            self.fx.a.mailbox
        };
        let account = m.to_string();
        let control = e.observe_timeline()?;
        let generation = &control["timeline_generation"];
        let installation = &control["installation_id"];
        let watermark = e.watermark(m)?;
        if self.method == "Continuity/get" {
            let token = actual
                .pointer("/methodResponses/0/1/token")
                .and_then(Value::as_str)
                .ok_or("missing timeline receipt")?;
            let issued = verified_receipt(token)?;
            let instant: jiff::Timestamp = issued["issuedAt"]
                .as_str()
                .ok_or("missing receipt time")?
                .parse()?;
            if !(e.start.as_second()..=e.end.as_second()).contains(&instant.as_second()) {
                return Err("receipt timestamp outside request".into());
            }
            check::same(
                "timeline receipt",
                &json!({"v":1,"installationId":installation,"accountId":account,
                "timelineGeneration":generation.to_string(),"stateWatermark":watermark.to_string(),
                "issuedAt":instant.strftime("%Y-%m-%dT%H:%M:%SZ").to_string(),"bootEpoch":BOOT,"keyId":CONTINUITY_KEY_ID}),
                &issued,
            )?;
            return self.ok(json!({"accountId":account,"token":token,"timelineGeneration":generation.to_string(),
                "stateWatermark":watermark.to_string(),"bootEpoch":BOOT}));
        }
        if self.method != "Continuity/present" {
            return Err("unknown continuity call".into());
        }
        if self.case.kind == "invalid-input" {
            let status = match self.case.name {
                "continuity-present-invalid-signature" => "invalid",
                "continuity-present-expired" | "continuity-present-unknown-key" => "unverifiable",
                _ => return Err("unknown receipt fixture".into()),
            };
            return self.ok(json!({"accountId":account,"verificationStatus":status,"signalClass":"none","recoveryIntakeAllowed":false}));
        }
        let token = self.args["token"].as_str().ok_or("missing receipt input")?;
        let claims = verified_receipt(token)?;
        let newer = self.case.name == "continuity-present-newer-timeline";
        let signal = if newer {
            "client_observed_newer_timeline"
        } else {
            "none"
        };
        let observed = if newer { 999_999 } else { watermark };
        let replay = self.step == Step::Repeat;
        let key = json!({"mailbox_id":m,"token_sha256":format!("\\x{:x}",Sha256::digest(token.as_bytes()))});
        if replay {
            e.original("continuity_client_witnesses", key)?;
        } else {
            let witness = e.allocated("continuity_client_witnesses", key.clone())?;
            let issued = claims["issuedAt"]
                .as_str()
                .and_then(|s| s.strip_suffix('Z'))
                .ok_or("UTC receipt time")?;
            e.insert("continuity_client_witnesses",key,json!({"id":generated_id(&witness)?,"installation_id":installation,
                "timeline_generation":generation,"state_watermark":observed,"issued_at":format!("{issued}+00:00"),
                "boot_epoch":BOOT,"signal_class":signal,"observed_at":e.stamp(&witness["observed_at"])?}))?;
            if newer {
                let key = json!({"user_id":self.fx.a.user,"action":"continuity_client_observed_newer","target_type":"mailbox","target_id":m});
                let row = e.allocated("admin_audit_log", key.clone())?;
                e.insert("admin_audit_log",key,json!({"id":generated_id(&row)?,"occurred_at":e.stamp(&row["occurred_at"])?,
                    "after_state":{"timelineGeneration":generation.to_string(),"stateWatermark":observed.to_string(),"bootEpoch":BOOT},
                    "checksum":row["checksum"]}))?;
                e.notify(
                    "continuity_signal_changed",
                    json!({"mailbox_id":m,"signal_class":signal}),
                );
            }
        }
        self.ok(json!({"accountId":account,"verificationStatus":"verified","recoveryIntakeAllowed":false,
            "signalClass":signal,"localTimelineGeneration":generation.to_string(),
            "localStateWatermark":watermark.to_string(),"replayed":replay}))
    }
}

impl Effects {
    fn observe_timeline(&mut self) -> Result<Value> {
        let key = json!({"singleton":true});
        let original = self.original("upgrade_control_state", key.clone())?;
        let current = self.committed("upgrade_control_state", key.clone())?;
        let wall = self.stamp(&current["continuity_last_wall_clock"])?;
        let boot = if original["continuity_last_boot_epoch"] == BOOT {
            &original["continuity_last_boot_at"]
        } else {
            &wall
        };
        self.patch(
            "upgrade_control_state",
            key,
            json!({"continuity_last_wall_clock":wall,
            "continuity_last_boot_epoch":BOOT,"continuity_last_boot_at":boot}),
        )?;
        Ok(original)
    }

    fn watermark(&self, mailbox: i64) -> Result<i64> {
        let row = self.mailbox(mailbox)?;
        let mut max = 0;
        for state in [
            "jmap_email_state",
            "jmap_thread_state",
            "jmap_mailbox_state",
            "jmap_tag_state",
        ] {
            max = max.max(row[state].as_i64().ok_or("missing mailbox state")?);
        }
        for table in ["calendars", "tasks", "addressbooks"] {
            for row in rows(&self.before, table)?
                .iter()
                .filter(|r| r["mailbox_id"] == mailbox)
            {
                max = max.max(
                    row["jmap_state"]
                        .as_i64()
                        .ok_or("missing collection state")?,
                );
            }
        }
        Ok(max)
    }
}

fn verified_receipt(receipt: &str) -> Result<Value> {
    let (body, signature) = receipt.split_once('.').ok_or("incomplete receipt")?;
    let bytes = URL_SAFE_NO_PAD.decode(body)?;
    let verification_key = signature::Ed25519KeyPair::from_seed_unchecked(&CONTINUITY_SEED)
        .map_err(|_| "continuity fixture")?;
    signature::UnparsedPublicKey::new(&signature::ED25519, verification_key.public_key())
        .verify(&bytes, &URL_SAFE_NO_PAD.decode(signature)?)
        .map_err(|_| "invalid receipt signature")?;
    Ok(serde_json::from_slice(&bytes)?)
}
