//! V1 checks in the audited reducer's pre-commit callback. Never rewrite a
//! projection after the reducer has digested it.
use super::{invalid, Decision, StatementFailure};
use serde::Deserialize;
use setjoin_http_wire::input::{parse_json, time::rfc3339};
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Deserialize)]
struct Registry {
    capabilities: Vec<Capability>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Capability {
    id: String,
    mapping_maximum: String,
    claim_maximum: String,
}

// Use the same V1 capability ceilings for both commands. Neither the request
// nor the proposed claim can supply its own maximum.
static REGISTRY: LazyLock<Option<Registry>> = LazyLock::new(|| {
    parse_json(include_bytes!(
        "../../../../../config/exchange-replacement/registry-v1.json"
    ))
    .ok()
});

fn capability(id: &str) -> Option<&'static Capability> {
    REGISTRY.as_ref()?.capabilities.iter().find(|c| c.id == id)
}

fn now_micros() -> Result<i64, StatementFailure> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid())?;
    i64::try_from(elapsed.as_micros()).map_err(|_| invalid())
}

fn future(expiry: Option<&str>, now: i64) -> bool {
    expiry
        .and_then(rfc3339)
        .is_some_and(|at| at.as_microsecond() > now)
}

impl Capability {
    fn allows_mapping(&self, mapping: &str) -> bool {
        let rank = |value: &str| {
            ["none", "alternative", "transformed", "native"]
                .iter()
                .position(|&name| name == value)
        };
        matches!((rank(mapping), rank(&self.mapping_maximum)), (Some(actual), Some(max)) if actual <= max)
    }

    fn allows_claim(&self, row: &ClaimRow, now: i64) -> bool {
        if !self.allows_mapping(&row.mapping) {
            return false;
        }
        let state = row.claim_state.as_str();
        let ceiling = self.claim_maximum.as_str();
        let within_ceiling = match ceiling {
            "excluded" | "unsupported" | "unassessed" => state == ceiling,
            "experimental" => state == "experimental",
            "provisional" => matches!(state, "experimental" | "provisional"),
            "supported" => matches!(state, "experimental" | "provisional" | "supported"),
            _ => return false,
        };
        let no_claim = matches!(state, "unassessed" | "stale");
        let expiry = row.waiver_expires_at.as_deref();
        match row.decision.as_str() {
            "pending" | "rejected" => no_claim && expiry.is_none(),
            "accepted" => (no_claim || within_ceiling) && expiry.is_none(),
            // V1 currently omits expiry from the snapshot. A waiver cannot
            // justify a positive claim without proof that it is still live.
            "waived" if no_claim => expiry.is_none() || future(expiry, now),
            "waived" => within_ceiling && state == "experimental" && future(expiry, now),
            _ => false,
        }
    }
}

#[derive(Deserialize)]
struct SavedDecision {
    decided_at: String,
    waiver_expires_at: Option<String>,
}

pub(super) fn validate_decision(d: &Decision<'_>, raw: &str) -> Result<(), StatementFailure> {
    let saved: SavedDecision = parse_json(raw.as_bytes()).map_err(|_| invalid())?;
    let valid_expiry = match d.decision {
        "waived" => {
            let decided = rfc3339(&saved.decided_at)
                .ok_or_else(invalid)?
                .as_microsecond();
            let now = now_micros()?.max(decided);
            future(d.expires, now) && future(saved.waiver_expires_at.as_deref(), now)
        }
        "pending" | "accepted" | "rejected" => {
            d.expires.is_none() && saved.waiver_expires_at.is_none()
        }
        _ => false,
    };
    if valid_expiry && capability(d.capability).is_some_and(|c| c.allows_mapping(d.mapping)) {
        Ok(())
    } else {
        Err(StatementFailure {
            sqlstate: Some("BZ316".into()),
            message: "Invalid Exchange assessment decision".into(),
            hint: None,
        })
    }
}

#[derive(Deserialize)]
struct Snapshot {
    projection: Projection,
}

#[derive(Deserialize)]
struct Projection {
    rows: Vec<ClaimRow>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClaimRow {
    capability_id: String,
    mapping: String,
    decision: String,
    claim_state: String,
    waiver_expires_at: Option<String>,
}

pub(super) fn validate_snapshot(raw: &str) -> Result<(), StatementFailure> {
    let snapshot: Snapshot = parse_json(raw.as_bytes()).map_err(|_| invalid())?;
    let now = now_micros()?;
    let rows = &snapshot.projection.rows;
    if rows.is_empty()
        || !rows
            .iter()
            .all(|row| capability(&row.capability_id).is_some_and(|c| c.allows_claim(row, now)))
    {
        return Err(StatementFailure {
            sqlstate: Some("BZ320".into()),
            message: "Invalid Exchange assessment claim".into(),
            hint: None,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn waived() -> ClaimRow {
        ClaimRow {
            capability_id: "EX-MAILBOX-DELEGATION".into(),
            mapping: "transformed".into(),
            decision: "waived".into(),
            claim_state: "experimental".into(),
            waiver_expires_at: Some("1970-01-01T00:00:00.000001Z".into()),
        }
    }

    #[test]
    fn waiver_expiry_is_strict_and_compares_instants() {
        let mut row = waived();
        let limits = capability(&row.capability_id).unwrap();
        assert!(limits.allows_claim(&row, 0));
        assert!(!limits.allows_claim(&row, 1));
        assert!(!limits.allows_claim(&row, 2));
        for expiry in [None, Some("infinity"), Some("1970-01-01T01:00:00+01:00")] {
            row.waiver_expires_at = expiry.map(String::from);
            assert!(!limits.allows_claim(&row, 0));
        }
    }

    #[test]
    fn both_decisions_obey_mapping_and_claim_maxima() {
        let mut row = waived();
        let limits = capability(&row.capability_id).unwrap();
        for decision in ["waived", "accepted"] {
            row.decision = decision.into();
            if decision == "accepted" {
                row.waiver_expires_at = None;
            }
            row.claim_state = "experimental".into();
            for mapping in ["none", "alternative", "transformed", "native", "unknown"] {
                row.mapping = mapping.into();
                assert_eq!(
                    limits.allows_claim(&row, 0),
                    matches!(mapping, "none" | "alternative" | "transformed")
                );
            }
            row.mapping = "transformed".into();
            for state in ["provisional", "supported", "unknown"] {
                row.claim_state = state.into();
                assert!(!limits.allows_claim(&row, 0));
            }
        }
    }

    #[test]
    fn waiver_cannot_override_restrictive_or_invalid_maxima() {
        let row = waived();
        let mut limits = Capability {
            id: row.capability_id.clone(),
            mapping_maximum: "transformed".into(),
            claim_maximum: "experimental".into(),
        };
        for max in ["excluded", "unsupported", "unassessed", "unknown"] {
            limits.claim_maximum = max.into();
            assert!(!limits.allows_claim(&row, 0));
        }
        limits.claim_maximum = "experimental".into();
        for max in ["none", "alternative", "unknown"] {
            limits.mapping_maximum = max.into();
            assert!(!limits.allows_claim(&row, 0));
        }
    }

    #[test]
    fn decision_rejects_expired_waiver_and_excess_mapping() {
        let mut d = Decision {
            run: 1,
            generation: 1,
            capability: "EX-MAILBOX-DELEGATION",
            mapping: "transformed",
            decision: "waived",
            reason: "reviewed",
            expires: Some("1970-01-01T00:00:00Z"),
        };
        let expired =
            r#"{"decided_at":"1970-01-01T00:00:00Z","waiver_expires_at":"1970-01-01T00:00:00Z"}"#;
        assert_eq!(
            validate_decision(&d, expired)
                .unwrap_err()
                .sqlstate
                .as_deref(),
            Some("BZ316")
        );
        d.decision = "accepted";
        d.expires = None;
        let accepted = r#"{"decided_at":"1970-01-01T00:00:00Z","waiver_expires_at":null}"#;
        assert!(validate_decision(&d, accepted).is_ok());
        d.mapping = "native";
        assert!(validate_decision(&d, accepted).is_err());
    }

    #[test]
    fn snapshot_rejects_a_positive_waiver_without_expiry() {
        let mut snapshot = serde_json::json!({"projection":{"rows":[{
            "capabilityId":"EX-ROOM-LISTS","mapping":"none","decision":"pending","claimState":"unassessed"
        }]}});
        assert!(validate_snapshot(&snapshot.to_string()).is_ok());
        snapshot["projection"]["rows"][0] = serde_json::json!({
            "capabilityId":"EX-ROOM-LISTS","mapping":"alternative","decision":"waived","claimState":"experimental"
        });
        assert_eq!(
            validate_snapshot(&snapshot.to_string())
                .unwrap_err()
                .sqlstate
                .as_deref(),
            Some("BZ320")
        );
    }
}
