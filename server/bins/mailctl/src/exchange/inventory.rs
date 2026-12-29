//! Independent aggregate counts for a local V1A report. This file is supplied
//! separately by the operator. Collector facts and A0 receipts cannot attest
//! to their own completeness. Nothing here authorizes an import or a claim.
use super::{Bundle, Probe};
use crate::{client::Failure, offline};
use serde_json::Value;
use setjoin_contracts::json::{parse_json, Object};
use std::collections::BTreeMap;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CrossCheck {
    schema_version: String,
    origin_digest: String,
    // Include only successful independent counts. Omission is unknown.
    counts: BTreeMap<String, u64>,
}

pub(super) struct Inventory {
    pub(super) digest: String,
    counts: BTreeMap<String, u64>,
}

impl Inventory {
    pub(super) fn read(path: &str, bundle: &Bundle) -> Result<Self, Failure> {
        let bytes = offline::bounded(path, 16 << 10)
            .map_err(|_| Failure::from("COLLECT-004: cannot read independent inventory").exit(5))?;
        Self::parse(&bytes, bundle)
    }

    fn parse(bytes: &[u8], bundle: &Bundle) -> Result<Self, Failure> {
        let Object(check) = parse_json::<Object<CrossCheck>>(bytes)
            .map_err(|_| Failure::from("COLLECT-004: invalid independent inventory").exit(5))?;
        if check.schema_version != "setjoin.exchange.inventory-check/v1" {
            return Err(Failure::from("COLLECT-004: unsupported inventory schema").exit(7));
        }
        // The verified origin digest binds the collection time, support cell,
        // registry, catalog and all original probe states and facts.
        let probes = bundle.probes.as_deref().unwrap_or_default();
        if check.origin_digest != bundle.origin_digest
            || check.counts.is_empty()
            || check
                .counts
                .keys()
                .any(|id| !probes.iter().any(|p| &p.capability_id == id))
        {
            return Err(Failure::from("COLLECT-004: inventory does not match bundle").exit(5));
        }
        Ok(Self {
            digest: offline::digest(bytes),
            counts: check.counts,
        })
    }
}

impl Probe {
    /// Return the report state and diagnostic without rewriting the source.
    pub(super) fn assessment(&self, inventory: Option<&Inventory>) -> (&str, &str) {
        if !matches!(self.state.as_str(), "complete" | "complete_zero") {
            return (&self.state, &self.diagnostic_id);
        }
        let count = self
            .safe_facts
            .as_ref()
            .and_then(|facts| facts.get("count"))
            .and_then(Value::as_u64);
        let independent = inventory
            .and_then(|i| i.counts.get(&self.capability_id))
            .copied();
        // The fixed V1 collector also emits "complete" for an empty read.
        // Comparing the numeric fact prevents that spelling from skipping proof.
        if self.state == "complete_zero" || count == Some(0) {
            if count == Some(0) && independent == Some(0) {
                return ("complete_zero", &self.diagnostic_id);
            }
            return ("unassessed", "COLLECT-004");
        }
        if count.is_none() || (independent.is_some() && independent != count) {
            return ("partial", "COLLECT-003");
        }
        (&self.state, &self.diagnostic_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ID: &str = "EX-PUBLIC-FOLDERS";

    fn probe(state: &str, count: Value) -> Probe {
        Probe {
            capability_id: ID.into(),
            state: state.into(),
            diagnostic_id: "ORIGINAL".into(),
            safe_facts: Some(BTreeMap::from([("count".into(), count)])),
        }
    }

    // docs/design/exchange-replacement-contract.md, discovery catalog, and
    // docs/guides/exchange-replacement/troubleshooting.md, COLLECT-004.
    #[test]
    fn absence_needs_two_matching_observations_for_the_same_capability() {
        let mut verification = Inventory {
            digest: String::new(),
            counts: BTreeMap::from([("EX-ROOM-LISTS".into(), 0)]),
        };
        for state in ["complete", "complete_zero"] {
            let zero = probe(state, json!(0));
            let unknown = ("unassessed", "COLLECT-004");
            assert_eq!(zero.assessment(None), unknown);
            assert_eq!(zero.assessment(Some(&verification)), unknown);
            verification.counts.insert(ID.into(), 1);
            assert_eq!(zero.assessment(Some(&verification)), unknown);
            verification.counts.insert(ID.into(), 0);
            assert_eq!(
                zero.assessment(Some(&verification)),
                ("complete_zero", "ORIGINAL")
            );
            assert_eq!(zero.assessment(None), unknown);
            verification.counts.remove(ID);
        }
    }

    #[test]
    fn incomplete_and_conflicting_inputs_cannot_be_promoted() {
        let zero = Inventory {
            digest: String::new(),
            counts: BTreeMap::from([(ID.into(), 0)]),
        };
        for state in ["partial", "failed", "unassessed"] {
            assert_eq!(
                probe(state, json!(0)).assessment(Some(&zero)),
                (state, "ORIGINAL")
            );
        }
        let positive = probe("complete", json!(1));
        assert_eq!(positive.assessment(None), ("complete", "ORIGINAL"));
        assert_eq!(positive.assessment(Some(&zero)), ("partial", "COLLECT-003"));
        for count in [json!(null), json!("0"), json!(false), json!(-1), json!(0.5)] {
            assert_eq!(
                probe("complete", count.clone()).assessment(Some(&zero)),
                ("partial", "COLLECT-003")
            );
            assert_eq!(
                probe("complete_zero", count).assessment(Some(&zero)),
                ("unassessed", "COLLECT-004")
            );
        }
        for count in [
            None,
            Some(BTreeMap::new()),
            Some(BTreeMap::from([("count".into(), json!(1))])),
        ] {
            let mut p = probe("complete_zero", json!(0));
            p.safe_facts = count;
            assert_eq!(p.assessment(Some(&zero)), ("unassessed", "COLLECT-004"));
        }
    }

    #[test]
    fn inventory_is_one_strict_document_for_this_collection() {
        let bundle = Bundle {
            origin_digest: "a".repeat(64),
            probes: Some(vec![probe("complete_zero", json!(0))]),
            ..Bundle::default()
        };
        let valid = json!({
            "schemaVersion":"setjoin.exchange.inventory-check/v1",
            "originDigest":bundle.origin_digest, "counts":{(ID):0}
        });
        let raw = valid.to_string();
        assert!(Inventory::parse(raw.as_bytes(), &bundle).is_ok());
        for (field, value) in [
            ("schemaVersion", json!("setjoin.exchange.a0.receipt/v0")),
            ("originDigest", json!("b".repeat(64))),
            ("counts", json!({})),
            ("counts", json!({"EX-ROOM-LISTS":0})),
            ("counts", json!({(ID):"0"})),
            ("counts", json!({(ID):false})),
            ("counts", json!({(ID):-1})),
            ("counts", json!({(ID):0.1})),
            ("counts", json!({(ID):null})),
            ("extra", json!(true)),
        ] {
            let mut invalid = valid.clone();
            invalid[field] = value;
            assert!(Inventory::parse(invalid.to_string().as_bytes(), &bundle).is_err());
        }
        for invalid in [
            format!("{raw} null"),
            raw.replace(
                r#""EX-PUBLIC-FOLDERS":0"#,
                r#""EX-PUBLIC-FOLDERS":1,"EX-PUBLIC-FOLDER\u0053":0"#,
            ),
            json!([
                valid["schemaVersion"],
                valid["originDigest"],
                valid["counts"]
            ])
            .to_string(),
        ] {
            assert!(Inventory::parse(invalid.as_bytes(), &bundle).is_err());
        }
    }
}
