//! Check the dashboard and reporting endpoints against independent fixture totals.
//! Calendar dates come from the seeded events, including boundary-hour runs.
use super::terms::Case;
use super::terms::RequestCheck;
use crate::common::BoxError;
use serde_json::{json, Value};
fn ago(hours: i64) -> String {
    format!("now() - interval '{hours} hours'")
}

/// Counts are chosen so no ranking has a tie (Postgres orders ties arbitrarily): in the
/// last hour senders are a 7, b 3, c 1 and recipients b 5, a 3, c 2, d 1; older buckets add
/// to those without equalling them.
fn trace() -> String {
    let mut rows: Vec<(&str, &str, &str, i64, &str)> = vec![];
    let mut push = |count: usize, event, from, to, hours, details| {
        for _ in 0..count {
            rows.push((event, from, to, hours, details));
        }
    };
    push(5, "received", "alice@x.test", "bob@y.test", 1, "null");
    push(2, "received", "alice@x.test", "carol@y.test", 1, "null");
    push(3, "delivered", "bob@y.test", "alice@x.test", 1, "null");
    push(1, "deferred", "carol@y.test", "dave@z.test", 1, "null");
    push(1, "bounced", "bob@y.test", "gone@z.test", 1, "null");
    push(
        1,
        "spam_filtered",
        "spam@bad.test",
        "alice@x.test",
        1,
        "null",
    );
    push(
        2,
        "rule_applied",
        "alice@x.test",
        "bob@y.test",
        1,
        r#"'{"rule_name":"tag-it"}'"#,
    );
    push(1, "rule_applied", "alice@x.test", "bob@y.test", 1, "'{}'");
    push(1, "received", "alice@x.test", "bob@y.test", 27, "null");
    push(1, "delivered", "bob@y.test", "alice@x.test", 27, "null");
    push(1, "bounced", "alice@x.test", "bob@y.test", 53, "null");
    push(1, "received", "alice@x.test", "carol@y.test", 79, "null");
    push(1, "delivered", "bob@y.test", "alice@x.test", 200, "null");
    push(
        3,
        "rule_applied",
        "old@x.test",
        "bob@y.test",
        200,
        r#"'{"rule_name":"old-rule"}'"#,
    );
    let values: Vec<String> = rows
        .iter()
        .enumerate()
        .map(|(i, (event, from, to, h, details))| {
            let details = if *details == "null" {
                "NULL".to_owned()
            } else {
                details.to_string()
            };
            format!(
                "('plat5-{i}','{event}','{from}','{to}',{details},{})",
                ago(*h)
            )
        })
        .collect();
    format!(
        "INSERT INTO message_trace(message_id,event,from_addr,rcpt_addr,details,occurred_at) VALUES {}",
        values.join(",")
    )
}

fn live_seeds() -> Vec<String> {
    let end = "date_trunc('day', now() AT TIME ZONE 'UTC')";
    vec![
        "INSERT INTO domains(id,name,dmarc_policy,created_at,updated_at) VALUES (9501,'plat5-known.test','reject','2026-10-01 10:00:00+00','2026-10-01 10:00:00+00')".into(),
        format!("INSERT INTO dmarc_reports(domain,report_uri,begin_time,end_time,count_none,count_pass,count_fail,count_temperror) VALUES ('plat5-known.test','plat5-1',{end} - interval '1 day',{end},1,5,2,3),('plat5-known.test','plat5-2',{end} - interval '2 days',{end},0,4,1,0),('plat5-unknown.test','plat5-3',{end} - interval '1 day',{end},2,0,7,1),('plat5-old.test','plat5-4',{end} - interval '2 days',{end} - interval '1 day',9,9,9,9)"),
        "INSERT INTO outbound_queue(message_id,from_addr,rcpt_addrs,raw_ref,status,queued_at) VALUES ('plat5-q1','a@x.test','{b@y.test}','ref','pending',now()),('plat5-q2','a@x.test','{b@y.test}','ref','pending',now()),('plat5-q3','a@x.test','{b@y.test}','ref','deferred',now() - interval '30 hours'),('plat5-q4','a@x.test','{b@y.test}','ref','delivered',now()),('plat5-q5','a@x.test','{b@y.test}','ref','bounced',now()),('plat5-q6','a@x.test','{b@y.test}','ref','bounced',now() - interval '40 hours')".into(),
        "INSERT INTO quarantined_messages(message_id,mailbox_id,original_tag,reason,virus_name,quarantined_at,released_at,rejected_at) VALUES ({a_msg1},{a_mailbox},'plat5','r','EICAR',now(),NULL,NULL),({a_msg2},{a_mailbox},'plat5','r','EICAR',now() - interval '2 days',NULL,NULL),({a_msg1},{a_mailbox},'plat5','r','Worm.A',now() - interval '3 days',now(),NULL),({a_msg2},{a_mailbox},'plat5','r',NULL,now() - interval '9 days',NULL,now()),({a_msg2},{a_mailbox},'plat5','r','Old.Virus',now() - interval '9 days',NULL,NULL)".into(),
    ]
}

pub fn specs(action: &str, label: &str) -> Option<Case> {
    let (method, pattern, perm) = match action {
        "monitor-live" => ("GET", "/admin/monitor/live", "domains.read"),
        "reports-summary" => ("GET", "/admin/reports/summary", "reports.read"),
        _ => return None,
    };
    let mut c = Case {
        method,
        pattern,
        fill: vec![],
        query: String::new(),
        perm,
        body: String::new(),
        headers: vec![],
        seed: vec![],
        cleanup: vec![
            "DELETE FROM quarantined_messages WHERE original_tag='plat5'".into(),
            "DELETE FROM outbound_queue WHERE message_id LIKE 'plat5-%'".into(),
            "DELETE FROM dmarc_reports WHERE report_uri LIKE 'plat5-%'".into(),
            "DELETE FROM message_trace WHERE message_id LIKE 'plat5-%'".into(),
            "DELETE FROM domains WHERE id=9501".into(),
        ],
        effects: "SELECT to_jsonb(t)::text FROM message_trace AS t ORDER BY message_id",

        table: "message_trace",
        channels: vec![],
    };
    match action {
        "monitor-live" => {
            // The harness compares this snapshot before and after the request. Include
            // the entire 24-hour population, even mail outside the two test accounts.
            c.effects = "SELECT jsonb_build_object( \
                'trace', (SELECT jsonb_agg(t ORDER BY message_id) FROM message_trace t), \
                'sizes', (SELECT jsonb_object_agg(mailbox_id, sizes) FROM ( \
                    SELECT mailbox_id, array_agg(size_bytes ORDER BY id, received_at) AS sizes \
                    FROM messages WHERE received_at >= now() - interval '24 hours' \
                    GROUP BY mailbox_id) AS mail))::text";
            if label != "empty-db" {
                c.seed = live_seeds();
            }
            match label {
                "success" | "denied" | "scoped" | "empty-db" => {}
                "failed-domain-policy" => {
                    c.seed.push(
                        "ALTER TABLE domains RENAME COLUMN dmarc_policy TO unavailable_policy"
                            .into(),
                    );
                    c.cleanup.insert(
                        0,
                        "ALTER TABLE domains RENAME COLUMN unavailable_policy TO dmarc_policy"
                            .into(),
                    );
                }
                "failed-queue" => {
                    c.seed.push(
                        "ALTER TABLE outbound_queue RENAME COLUMN status TO unavailable_status"
                            .into(),
                    );
                    c.cleanup.insert(
                        0,
                        "ALTER TABLE outbound_queue RENAME COLUMN unavailable_status TO status"
                            .into(),
                    );
                }
                "sections-dmarc" => c.query = "?sections=dmarc".into(),
                "sections-queue" => c.query = "?sections=queue".into(),
                "sections-quarantine" => c.query = "?sections=quarantine".into(),
                "sections-volume" => c.query = "?sections=volume".into(),
                "sections-threats" => c.query = "?sections=threats".into(),
                "sections-system" => c.query = "?sections=system".into(),
                "sections-two" => c.query = "?sections=queue,volume".into(),
                "sections-substring" => c.query = "?sections=xxdmarcxx".into(),
                "sections-unknown" => c.query = "?sections=bogus".into(),
                "sections-case" => c.query = "?sections=QUEUE".into(),
                "sections-empty" => c.query = "?sections=".into(),
                "sections-repeated" => c.query = "?sections=queue&sections=system".into(),
                "ignored-query" => c.query = "?x=%zz&sections=queue&y=%00".into(),
                _ => return None,
            }
        }
        "reports-summary" => {
            if label != "empty" {
                c.seed = vec![trace()];
            }
            match label {
                "success" | "denied" | "scoped" | "empty" => {}
                "failed-rule-names" => {
                    c.seed.push(
                        "ALTER TABLE message_trace RENAME COLUMN details TO unavailable_details"
                            .into(),
                    );
                    c.cleanup.insert(
                        0,
                        "ALTER TABLE message_trace RENAME COLUMN unavailable_details TO details"
                            .into(),
                    );
                }
                "days-1" => c.query = "?days=1".into(),
                "days-2" => c.query = "?days=2".into(),
                "days-3" => c.query = "?days=3".into(),
                "days-90" => c.query = "?days=90".into(),
                "days-91" => c.query = "?days=91".into(),
                "days-0" => c.query = "?days=0".into(),
                "days-negative" => c.query = "?days=-5".into(),
                "days-bad" => c.query = "?days=abc".into(),
                "days-float" => c.query = "?days=1.5".into(),
                "days-plus" => c.query = "?days=%2B5".into(),
                "days-padded" => c.query = "?days=003".into(),
                "days-huge" => c.query = "?days=99999999999999999999".into(),
                "days-empty" => c.query = "?days=".into(),
                "days-space" => c.query = "?days=%205".into(),
                "days-repeated" => c.query = "?days=2&days=3".into(),
                "ignored-query" => c.query = "?x=%zz&days=2&y=%00".into(),
                _ => return None,
            }
        }
        _ => return None,
    }
    Some(c)
}

fn volume(sizes: &Value, mailboxes: [i64; 2], sent: i64) -> Result<Value, BoxError> {
    let sizes = sizes.as_object().ok_or("missing volume snapshot")?;
    for mailbox in mailboxes {
        if sizes.get(&mailbox.to_string()) != Some(&json!([10, 10])) {
            return Err("unexpected monitor fixture messages".into());
        }
    }
    let mut received = 0;
    let mut bytes = 0i64;
    for mailbox in sizes.values() {
        let messages = mailbox.as_array().ok_or("invalid mailbox sizes")?;
        received += messages.len();
        for size in messages {
            bytes = bytes
                .checked_add(size.as_i64().ok_or("invalid message size")?)
                .ok_or("volume overflow")?;
        }
    }
    Ok(json!({"received24h":received,"sent24h":sent,"bytes24h":bytes}))
}

#[test]
fn volume_counts_other_mail_without_masking_missing_fixture_mail() -> Result<(), BoxError> {
    let mut sizes = json!({"1":[10,10],"2":[10,10],"3":[17]});
    assert_eq!(
        volume(&sizes, [1, 2], 4)?,
        json!({"received24h":5,"sent24h":4,"bytes24h":57})
    );
    sizes["2"] = json!([20]);
    assert!(volume(&sizes, [1, 2], 4).is_err());
    Ok(())
}

impl RequestCheck<'_> {
    pub(super) async fn monitor(&self) -> Result<(), BoxError> {
        match self.label {
            "failed-domain-policy" | "failed-queue" | "failed-rule-names" => {
                return self.fail(500, "database error")
            }
            "days-91" | "days-0" | "days-negative" | "days-bad" | "days-float" | "days-plus"
            | "days-huge" | "days-empty" | "days-space" | "days-repeated" => {
                return self.fail(400, "days must be a single integer from 1 to 90")
            }
            "sections-substring" | "sections-unknown" | "sections-case" | "sections-repeated" => {
                return self.fail(400, "invalid monitor sections")
            }
            _ => {}
        }
        if self.action == "monitor-live" {
            return self.dashboard().await;
        }
        let days = match self.label {
            "days-1" => 1,
            "days-2" => 2,
            "days-3" | "days-padded" => 3,
            "days-90" => 90,
            _ => 7,
        };
        if self.label == "empty" {
            return self.reply.expect(
                200,
                &json!({"period":"7","totalSent":0,"totalReceived":0,"totalBounced":0,"spamCount":0,
         "daily":[],"topSenders":[],"topRecipients":[],"ruleTriggers":[]}),
            );
        }
        let mut daily = vec![];
        for (hours, index, sent, received, bounced, spam) in [
            (200, 20, 1, 0, 0, 0),
            (79, 19, 0, 1, 0, 0),
            (53, 18, 0, 0, 1, 0),
            (27, 16, 1, 1, 0, 0),
            (1, 0, 4, 7, 1, 1),
        ] {
            if hours < days * 24 {
                let id = format!("plat5-{index}");
                let date: String = self
                    .window
                    .db
                    .query_one(
                        "SELECT occurred_at::date::text FROM message_trace WHERE message_id=$1",
                        &[&id],
                    )
                    .await?
                    .get(0);
                daily.push(json!({"date":date,"sent":sent,"received":received,"bounced":bounced,"spam":spam}));
            }
        }
        let second = i32::from(days >= 2);
        let third = i32::from(days >= 3);
        let fourth = i32::from(days >= 4);
        let ninth = i32::from(days >= 9);
        let mut rules = vec![];
        if ninth == 1 {
            rules.push(json!({"ruleName":"old-rule","count":3}));
        }
        rules.push(json!({"ruleName":"tag-it","count":2}));
        rules.push(json!({"ruleName":"unknown","count":1}));
        self.reply.expect(200,&json!({"period":days.to_string(),
      "totalSent":4+second+ninth,"totalReceived":7+second+fourth,"totalBounced":1+third,
      "spamCount":1,"daily":daily,
      "topSenders":[{"email":"alice@x.test","count":7+second+fourth},{"email":"bob@y.test","count":3+second+ninth},{"email":"carol@y.test","count":1}],
      "topRecipients":[{"email":"bob@y.test","count":5+second},{"email":"alice@x.test","count":3+second+ninth},{"email":"carol@y.test","count":2+fourth},{"email":"dave@z.test","count":1}],
      "ruleTriggers":rules}))
    }
    async fn dashboard(&self) -> Result<(), BoxError> {
        let body = self.reply.json()?;
        let mut expected = json!({"timestamp":self.window.timestamp(&body["timestamp"]).await?});
        let names = match self.label {
            "sections-two" => vec!["queue", "volume"],
            x if x.starts_with("sections-") && x != "sections-empty" => vec![&x[9..]],
            _ => vec![
                "dmarc",
                "queue",
                "quarantine",
                "volume",
                "threats",
                "system",
            ],
        };
        let empty = self.label == "empty-db";
        for section in names {
            expected[section] = match section {
                "dmarc" if empty => {
                    json!({"pass":0,"fail":0,"none":0,"temperror":0,"byDomain":null})
                }
                "dmarc" => json!({"pass":9,"fail":10,"none":3,"temperror":4,"byDomain":[
            {"domain":"plat5-known.test","pass":9,"fail":3,"policy":"reject"},
            {"domain":"plat5-unknown.test","pass":0,"fail":7,"policy":""}]}),
                "queue" if empty => json!({"pending":0,"deferred":0,"bounced":0}),
                "queue" => json!({"pending":2,"deferred":1,"bounced":2}),
                "quarantine" if empty => json!({"active":0,"today":0,"released":0}),
                "quarantine" => json!({"active":3,"today":1,"released":1}),
                "volume" => volume(
                    &self.after[0]["sizes"],
                    [self.actor.a_mailbox, self.actor.b_mailbox],
                    if empty { 0 } else { 4 },
                )?,
                "threats" if empty => json!({"authFailures":0,"rblBlocks":0,"topVirusNames":null}),
                "threats" => {
                    json!({"authFailures":0,"rblBlocks":0,"topVirusNames":[{"name":"EICAR","count":2},{"name":"Worm.A","count":1}]})
                }
                "system" => {
                    let tasks = body["system"]["goroutines"]
                        .as_u64()
                        .filter(|v| *v > 0)
                        .ok_or("missing runtime count")?;
                    json!({"goroutines":tasks})
                }
                _ => return Err("unexpected monitor selector".into()),
            };
        }
        self.reply.expect(200, &expected)
    }
}
