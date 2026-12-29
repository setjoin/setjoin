//! V036 reservation and Create accounting for authenticated SMTP.
//! SQL owns authorization, recursive route discovery and all prelocks through
//! routing. Only a verified reservation can enter the shared EWS lock path.
use crate::delivery::{
    append_ews_write_in_tx, current_writer, lock_ews_targets, surviving_messages, EwsTarget,
    Failure, LockedFence,
};
use crate::{DataResult, EwsApproverKeys};
use setjoin_contracts::json::{parse_json, Object};
use setjoin_pg::{Type, WorkerTx};
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct SubmissionScope<'a> {
    pub actor: i64,
    pub primary: i64,
    pub mailbox: i64,
    pub selector: &'a str,
    pub mode: &'a str,
    pub envelope: &'a str,
    pub raw_ref: &'a str,
}

#[derive(serde::Deserialize)]
struct Plan {
    authority: Object<Authority>,
    targets: Vec<Object<EwsTarget>>,
}

#[derive(serde::Deserialize)]
struct Authority {
    actor_user_id: i64,
    submission_mailbox_id: i64,
    personal_mailbox_id: i64,
    mode: String,
}

pub(super) struct Reservation {
    plan: String,
    targets: BTreeMap<i64, EwsTarget>,
    fences: BTreeMap<i64, LockedFence>,
}

impl SubmissionScope<'_> {
    // Compare the complete deterministic JSONB representation, including
    // authority, recipient ordinals and policy inputs opaque to the MSA.
    async fn plan(&self, tx: &mut WorkerTx, reserve: bool) -> Result<String, Failure> {
        let params: &[setjoin_pg::Param<'_>] = &[
            (&self.actor, Type::INT8),
            (&self.mailbox, Type::INT8),
            (&self.selector, Type::TEXT),
            (&self.mode, Type::TEXT),
            (&self.envelope, Type::TEXT),
            (&self.raw_ref, Type::TEXT),
        ];
        let rows = if reserve {
            tx.query(
                "SELECT public.smtp_submission_reserve($1,$2,$3,$4,$5::jsonb,$6)::text",
                params,
            )
            .await
        } else {
            tx.query(
                "SELECT public.smtp_submission_plan($1,$2,$3,$4,$5::jsonb)::text",
                &params[..5],
            )
            .await
        }
        .map_err(reservation_error)?;
        let [row] = rows.as_slice() else {
            return Err(Failure::Fence);
        };
        row.try_get(0).map_err(|_| Failure::Fence)
    }

    fn targets(&self, plan: &str) -> Result<BTreeMap<i64, EwsTarget>, Failure> {
        let Object(plan) =
            parse_json::<Object<Plan>>(plan.as_bytes()).map_err(|_| Failure::Fence)?;
        let Object(authority) = plan.authority;
        if authority.actor_user_id != self.actor
            || authority.submission_mailbox_id != self.mailbox
            || authority.personal_mailbox_id != self.primary
            || authority.mode != self.mode
        {
            return Err(Failure::Fence);
        }
        let mut targets = BTreeMap::new();
        for Object(target) in plan.targets {
            if target.mailbox_id <= 0
                || target.tenant_id <= 0
                || target.user_id.is_some_and(|id| id <= 0)
                || targets.insert(target.mailbox_id, target).is_some()
            {
                return Err(Failure::Fence);
            }
        }
        let sender = targets.get(&self.mailbox).ok_or(Failure::Fence)?;
        if !matches!(self.mode, "owner" | "send_as" | "send_on_behalf")
            || targets.get(&self.primary).and_then(|t| t.user_id) != Some(self.actor)
            || (self.mode == "owner") != (sender.user_id == Some(self.actor))
        {
            return Err(Failure::Fence);
        }
        Ok(targets)
    }

    pub async fn reserve(
        &self,
        tx: &mut WorkerTx,
        keys: Option<&dyn EwsApproverKeys>,
    ) -> Result<Reservation, Failure> {
        let plan = self.plan(tx, false).await?;
        // The reducer locks the raw blob first, then sorted advisory hash
        // values, users, the full mailbox set and routing rows, and replans.
        if self.plan(tx, true).await? != plan {
            return Err(Failure::Changed);
        }
        let targets = self.targets(&plan)?;
        let ids: Vec<_> = targets.keys().copied().collect();
        let rows = tx
            .query(
                "SELECT m.id,m.domain_id,m.user_id,m.is_primary,
                        public.smtp_submission_assert_target(m.domain_id,m.id)
                   FROM public.mailboxes m WHERE m.id=ANY($1) ORDER BY m.id",
                &[(&ids, Type::INT8_ARRAY)],
            )
            .await
            .map_err(reservation_error)?;
        if rows.len() != targets.len() {
            return Err(Failure::Changed);
        }
        for (row, target) in rows.iter().zip(targets.values()) {
            if row.try_get::<_, i64>(0).ok() != Some(target.mailbox_id)
                || row.try_get::<_, i64>(1).ok() != Some(target.tenant_id)
                || row.try_get::<_, Option<i64>>(2).ok() != Some(target.user_id)
                || (target.mailbox_id == self.primary
                    && row.try_get::<_, bool>(3).ok() != Some(true))
            {
                return Err(Failure::Changed);
            }
        }
        let fences = lock_ews_targets(tx, &targets, keys).await?;
        if !fences.is_empty() {
            // Never echo a plan or untrusted database digest. The verifier
            // restores every latest signed head before any handoff is made.
            let mut versions = BTreeMap::new();
            for (&mailbox, locked) in &fences {
                let version = locked.submission_version()?;
                let digest = crate::submission::hex(&version.sha256);
                if version.scope.mailbox_id != mailbox
                    || versions.insert(version.scope.run_id, digest).is_some()
                {
                    return Err(Failure::Fence);
                }
            }
            let verified = serde_json::to_string(&versions).map_err(|_| Failure::Fence)?;
            tx.set_smtp_submission_verified(&verified)
                .await
                .map_err(Failure::FenceDatabase)?;
        }
        Ok(Reservation {
            plan,
            targets,
            fences,
        })
    }
}

fn reservation_error(error: setjoin_pg::StatementFailure) -> Failure {
    match error.sqlstate.as_deref() {
        Some("40001") => Failure::Changed,
        Some(code) if code.starts_with("BZ") => Failure::Database(error),
        _ => Failure::FenceDatabase(error),
    }
}

// SQL records each surviving Create at its origin, including both delegated
// destinations and nested vacation sends. Unknown operations cannot be encoded
// as SMTP Creates. Compare instants, independent of the session time zone.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    mailbox_id: i64,
    message_id: i64,
    received_at: String,
}

type Locator = (i64, i64, jiff::Timestamp);

fn locator(mailbox: i64, message: i64, at: &str) -> Result<Locator, Failure> {
    let parts = setjoin_contracts::rfc3339::parse_strict(at).ok_or(Failure::Fence)?;
    if mailbox <= 0 || message <= 0 || parts.nanosecond % 1000 != 0 {
        return Err(Failure::Fence);
    }
    Ok((mailbox, message, at.parse().map_err(|_| Failure::Fence)?))
}

impl Reservation {
    fn reconcile(&self, raw: &str, survivors: &[(i64, i64, &str)]) -> Result<(), Failure> {
        let creates =
            parse_json::<Vec<Object<Create>>>(raw.as_bytes()).map_err(|_| Failure::Fence)?;
        if creates.len() != survivors.len() {
            return Err(Failure::Fence);
        }
        let mut pending = BTreeSet::new();
        for Object(c) in creates {
            if !self.targets.contains_key(&c.mailbox_id)
                || !pending.insert(locator(c.mailbox_id, c.message_id, &c.received_at)?)
            {
                return Err(Failure::Fence);
            }
        }
        for &(mailbox, id, at) in survivors {
            if !pending.remove(&locator(mailbox, id, at)?) {
                return Err(Failure::Fence);
            }
        }
        Ok(())
    }

    pub async fn finish(
        mut self,
        tx: &mut WorkerTx,
        scope: &SubmissionScope<'_>,
        result: &DataResult,
    ) -> Result<(), Failure> {
        if scope.plan(tx, false).await? != self.plan {
            return Err(Failure::Changed);
        }
        let rows = tx
            .query(
                "SELECT pg_catalog.current_setting('app.smtp_submission_creates',true)
                 WHERE NULLIF(pg_catalog.current_setting('app.smtp_submission_verified',true),'') IS NULL
                   AND NULLIF(pg_catalog.current_setting('app.smtp_submission_transfer',true),'') IS NULL
                   AND NULLIF(pg_catalog.current_setting('app.smtp_submission_reservation',true),'') IS NULL",
                &[],
            )
            .await
            .map_err(Failure::FenceDatabase)?;
        let [row] = rows.as_slice() else {
            return Err(Failure::Fence);
        };
        let captured: &str = row.try_get(0).map_err(|_| Failure::Fence)?;
        let ids: Vec<_> = self.targets.keys().copied().collect();
        let survivors = surviving_messages(tx, &ids)
            .await
            .map_err(Failure::FenceDatabase)?;
        let mut ordered = Vec::with_capacity(survivors.len());
        for row in &survivors {
            let mailbox = row.try_get(0).map_err(|_| Failure::Fence)?;
            let id = row.try_get(1).map_err(|_| Failure::Fence)?;
            let at = row.try_get(2).map_err(|_| Failure::Fence)?;
            ordered.push((mailbox, id, at));
        }
        self.reconcile(captured, &ordered)?;
        self.outcome(scope, result, &ordered)?
            .verify(tx, scope)
            .await?;
        for (mailbox, id, at) in ordered {
            if let Some(locked) = self.fences.get_mut(&mailbox) {
                append_ews_write_in_tx(tx, locked, id, at).await?;
            }
        }
        Ok(())
    }

    fn outcome(
        &self,
        scope: &SubmissionScope<'_>,
        result: &DataResult,
        ordered: &[(i64, i64, &str)],
    ) -> Result<Outcome, Failure> {
        let Some(sent) = result.message else {
            // DataResult only permits NULL, NULL, NULL, false for a hold.
            return ordered
                .is_empty()
                .then_some(Outcome::Held)
                .ok_or(Failure::Fence);
        };
        if result.subject_mailbox.is_none() && scope.mode == "owner" {
            // Outbound rules can remove the provisional owner Sent copy.
            if ordered.iter().any(|&(_, id, _)| id == sent) {
                return Err(Failure::Fence);
            }
            return Ok(Outcome::Discarded(sent));
        }
        let sender = self.targets.get(&scope.mailbox).ok_or(Failure::Fence)?;
        if result.subject_mailbox != Some(scope.mailbox)
            || result.subject_user != sender.user_id
            || !ordered.iter().any(|&(mailbox, id, _)| {
                id == sent
                    && (mailbox == scope.mailbox
                        || (scope.mode != "owner" && mailbox == scope.primary))
            })
        {
            return Err(Failure::Fence);
        }
        Ok(Outcome::Sent)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Sent,
    Held,
    Discarded(i64),
}

impl Outcome {
    // Missing copies alone prove neither a hold nor a discard.
    async fn verify(self, tx: &mut WorkerTx, scope: &SubmissionScope<'_>) -> Result<(), Failure> {
        let rows = match self {
            Self::Sent => return Ok(()),
            Self::Held => {
                tx.query(
                    concat!(
                        "SELECT a.id FROM public.approval_requests a
                     WHERE a.requester_user_id=$1 AND a.consumer_type='mail.external_send'
                       AND a.status='pending' AND a.created_at=pg_catalog.transaction_timestamp()
                       AND a.payload->>'p_mailbox_id'=$2::text
                       AND a.payload->>'p_raw_ref'=$3
                       AND a.payload->>'p_webhook_origin'='smtp_submission'
                       AND a.payload->'p_webhook_envelope_rcpts'=$4::jsonb
                       AND ",
                        current_writer!("a.xmin")
                    ),
                    &[
                        (&scope.actor, Type::INT8),
                        (&scope.mailbox, Type::INT8),
                        (&scope.raw_ref, Type::TEXT),
                        (&scope.envelope, Type::TEXT),
                    ],
                )
                .await
            }
            Self::Discarded(sent) => {
                tx.query(
                    concat!(
                        "SELECT c.entity_id FROM public.jmap_changes_journal c
                     WHERE c.mailbox_id=$1 AND c.entity_id=$2 AND c.datatype='email'
                       AND c.op='destroyed' AND c.created_at=pg_catalog.transaction_timestamp()
                       AND ",
                        current_writer!("c.xmin")
                    ),
                    &[(&scope.mailbox, Type::INT8), (&sent, Type::INT8)],
                )
                .await
            }
        }
        .map_err(Failure::FenceDatabase)?;
        (rows.len() == 1).then_some(()).ok_or(Failure::Fence)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const AT: &str = "2026-01-02T03:04:05.123456Z";
    const PLAN: &str = r#"{"authority":{
        "actor_user_id":7,"submission_mailbox_id":21,"personal_mailbox_id":11,"mode":"send_as"
    },"targets":[
        {"mailbox_id":11,"tenant_id":3,"user_id":7},
        {"mailbox_id":21,"tenant_id":3,"user_id":null},
        {"mailbox_id":31,"tenant_id":4,"user_id":8}
    ]}"#;

    fn scope() -> SubmissionScope<'static> {
        SubmissionScope {
            actor: 7,
            primary: 11,
            mailbox: 21,
            selector: "shared@example.test",
            mode: "send_as",
            envelope: r#"["local@example.test"]"#,
            raw_ref: "fixture",
        }
    }

    fn reservation() -> Reservation {
        Reservation {
            plan: PLAN.into(),
            targets: scope().targets(PLAN).unwrap(),
            fences: BTreeMap::new(),
        }
    }

    #[test]
    fn reservation_requires_distinct_bindings_and_the_authenticated_primary() {
        let scope = scope();
        assert!(scope.targets(PLAN).is_ok());
        for invalid in [
            PLAN.replace("send_as", "owner"),
            PLAN.replace("actor_user_id", "actor"),
            PLAN.replace("personal_mailbox_id\":11", "personal_mailbox_id\":31"),
            PLAN.replace("submission_mailbox_id\":21", "submission_mailbox_id\":31"),
            PLAN.replace("21,", "11,"),
            PLAN.replace("21,", "22,"),
            PLAN.replace("11,", "12,"),
            PLAN.replace(":7}", ":9}"),
            PLAN.replace(":4,", ":0,"),
            PLAN.replace(",\"user_id\":null", ""),
            PLAN.replace(":null", ":7"),
        ] {
            assert!(scope.targets(&invalid).is_err());
        }
    }

    #[test]
    fn both_sent_copies_local_and_vacation_require_exact_partition_locators() {
        let reservation = reservation();
        let survivors = [(11, 42, AT), (11, 44, AT), (21, 41, AT), (31, 43, AT)];
        let mut copies: Vec<_> = survivors
            .iter()
            .rev()
            .map(
                |&(mailbox, id, at)| json!({"mailbox_id":mailbox,"message_id":id,"received_at":at}),
            )
            .collect();
        copies[0]["received_at"] = json!("2026-01-02T04:04:05.123456+01:00");
        let raw = json!(copies).to_string();
        assert!(reservation.reconcile(&raw, &survivors).is_ok());
        assert!(reservation.reconcile(&raw, &survivors[1..]).is_err());
        assert!(reservation.reconcile("[]", &survivors).is_err());
        for invalid in [
            raw.replace("123456", "123457"),
            raw.replace("123456", "1234561"),
            raw.replace("\"mailbox_id\":31", "\"mailbox_id\":99"),
            raw.replace("\"message_id\":44", "\"message_id\":42"),
            raw.replace("\"message_id\":44", "\"message_id\":44,\"kind\":\"update\""),
            raw.replace("\"message_id\":44", "\"message_id\":44,\"message_id\":44"),
        ] {
            assert!(reservation.reconcile(&invalid, &survivors).is_err());
        }
        let out_of_plan = [(99, 45, AT)];
        let raw = json!([{"mailbox_id":99,"message_id":45,"received_at":AT}]);
        assert!(reservation
            .reconcile(&raw.to_string(), &out_of_plan)
            .is_err());
    }

    #[test]
    fn delegate_only_sent_keeps_shared_subject_and_missing_sent_is_never_a_hold() {
        let reservation = reservation();
        let mut scope = scope();
        let mut result = DataResult {
            message: Some(41),
            subject_user: None,
            subject_mailbox: Some(21),
            enrolled: false,
        };
        let personal = [(11, 41, AT)];
        let recipient = [(31, 41, AT)];
        assert_eq!(
            reservation.outcome(&scope, &result, &personal).unwrap(),
            Outcome::Sent
        );
        assert!(reservation.outcome(&scope, &result, &recipient).is_err());
        assert!(reservation.outcome(&scope, &result, &[]).is_err());
        result.subject_mailbox = None;
        assert!(reservation.outcome(&scope, &result, &[]).is_err());
        scope.mailbox = 11;
        scope.mode = "owner";
        assert_eq!(
            reservation.outcome(&scope, &result, &[]).unwrap(),
            Outcome::Discarded(41)
        );
        assert!(reservation.outcome(&scope, &result, &personal).is_err());
        result.message = None;
        assert_eq!(
            reservation.outcome(&scope, &result, &[]).unwrap(),
            Outcome::Held
        );
        assert!(reservation.outcome(&scope, &result, &personal).is_err());
    }
}
