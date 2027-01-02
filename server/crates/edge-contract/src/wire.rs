use std::collections::BTreeMap;

// Derived struct visitors accept sequences too. Forward only maps, keeping
// Serde's field handling and duplicate detection on the original input.
macro_rules! wire_object {
    (
        $(#[doc = $doc:literal])*
        #[derive($($derive:ident),+)]
        $(#[$attr:meta])*
        pub struct $name:ident $fields:tt
    ) => {
        $(#[doc = $doc])*
        #[derive($($derive),+)]
        $(#[$attr])*
        pub struct $name $fields

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                use serde::de::{value::MapAccessDeserializer, MapAccess, Visitor};

                struct ObjectVisitor;

                impl<'de> Visitor<'de> for ObjectVisitor {
                    type Value = $name;

                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str(concat!("a JSON object for ", stringify!($name)))
                    }

                    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<$name, A::Error> {
                        type Dto = $name;
                        #[derive(Deserialize)]
                        #[serde(remote = "Dto")]
                        $(#[$attr])*
                        struct Fields $fields

                        Fields::deserialize(MapAccessDeserializer::new(map))
                    }
                }

                deserializer.deserialize_map(ObjectVisitor)
            }
        }
    };
}

// Serde also accepts {"variant":null} for a unit variant. Keep its generated
// name matching, but only pass it strings from the JSON decoder.
macro_rules! wire_string_enum {
    (
        $(#[doc = $doc:literal])*
        #[derive($($derive:ident),+)]
        pub enum $name:ident {
            $($(#[$attr:meta])* $variant:ident,)+
        }
    ) => {
        $(#[doc = $doc])*
        #[derive($($derive),+)]
        pub enum $name {
            $($(#[$attr])* $variant,)+
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                use serde::de::{value::StrDeserializer, Visitor};

                type Dto = $name;
                #[derive(Deserialize)]
                #[serde(remote = "Dto")]
                enum Variants {
                    $($(#[$attr])* $variant,)+
                }

                if !deserializer.is_human_readable() {
                    return Variants::deserialize(deserializer);
                }

                struct StringVisitor;

                impl<'de> Visitor<'de> for StringVisitor {
                    type Value = $name;

                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str(concat!("a string for ", stringify!($name)))
                    }

                    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<$name, E> {
                        Variants::deserialize(StrDeserializer::<E>::new(value))
                    }
                }

                deserializer.deserialize_str(StringVisitor)
            }
        }
    };
}

impl TryFrom<String> for crate::ReadyVerdict {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "ok" => Ok(Self::Ok),
            _ => Err("expected readiness verdict \"ok\""),
        }
    }
}

pub(crate) fn finite_float<T, S>(value: &T, serializer: S) -> Result<S::Ok, S::Error>
where
    T: Copy + serde::Serialize,
    f64: From<T>,
    S: serde::Serializer,
{
    if !f64::from(*value).is_finite() {
        return Err(serde::ser::Error::custom("expected a finite rule value"));
    }
    value.serialize(serializer)
}

// A duplicate forwarding field must not succeed on the template bindings
// branch of AdminRuleCreateBody. BTreeMap normally keeps the last value.
pub(crate) fn unique_rule_map<'de, D, V>(deserializer: D) -> Result<BTreeMap<String, V>, D::Error>
where
    D: serde::Deserializer<'de>,
    V: serde::Deserialize<'de>,
{
    use serde::de::{MapAccess, Visitor};
    use std::marker::PhantomData;

    struct RuleMap<V>(PhantomData<V>);

    impl<'de, V: serde::Deserialize<'de>> Visitor<'de> for RuleMap<V> {
        type Value = BTreeMap<String, V>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an object with unique keys")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut fields = BTreeMap::new();
            while let Some((key, value)) = map.next_entry()? {
                if fields.insert(key, value).is_some() {
                    return Err(serde::de::Error::custom("duplicate object key"));
                }
            }
            Ok(fields)
        }
    }

    deserializer.deserialize_map(RuleMap(PhantomData))
}

pub(crate) fn rule_params<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<BTreeMap<String, String>>, D::Error> {
    unique_rule_map(deserializer).map(Some)
}

pub(crate) fn preference_extras<S: serde::Serializer>(
    extra: &BTreeMap<String, serde_json::Value>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    for &field in crate::generated::TYPED_PREFERENCE_FIELDS {
        if extra.contains_key(field) {
            return Err(serde::ser::Error::custom("reserved view preference key"));
        }
    }
    serde::Serialize::serialize(extra, serializer)
}

#[cfg(test)]
mod tests {
    use crate::generated::*;
    use serde_json::json;

    const EXPECTED_PREFERENCE_FIELDS: [&str; 7] = [
        "defaultView",
        "readingPane",
        "senderImages",
        "extSenderWarning",
        "smartMute",
        "undoSendDelay",
        "offlineWindow",
    ];

    #[test]
    fn float32_rejects_nonfinite_values_and_preserves_precision() -> Result<(), serde_json::Error> {
        #[derive(serde::Serialize)]
        #[serde(untagged)]
        enum Scalar {
            Float32(#[serde(serialize_with = "super::finite_float")] f32),
        }

        for number in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            let value = Scalar::Float32(number);
            assert!(serde_json::to_string(&value).is_err());
            assert!(serde_json::to_value(&value).is_err());
        }
        for number in [f32::MIN, -0.0, 0.1, f32::MAX] {
            assert_eq!(
                serde_json::to_string(&Scalar::Float32(number))?,
                serde_json::to_string(&number)?
            );
        }
        Ok(())
    }

    #[test]
    fn reserved_keys_match_generated_view_preferences() -> Result<(), serde_json::Error> {
        let prefs = ViewPreferences {
            default_view: Some(None),
            reading_pane: Some(None),
            sender_images: Some(None),
            ext_sender_warning: Some(None),
            smart_mute: Some(None),
            undo_send_delay: Some(None),
            offline_window: Some(None),
            extra: Default::default(),
        };
        let reserved = EXPECTED_PREFERENCE_FIELDS.map(|key| (key, serde_json::Value::Null));
        let expected = super::BTreeMap::from(reserved);
        assert_eq!(expected.len(), 7);
        assert_eq!(TYPED_PREFERENCE_FIELDS.len(), expected.len());
        for key in expected.keys() {
            assert!(TYPED_PREFERENCE_FIELDS.contains(key), "{key}");
        }
        assert_eq!(
            serde_json::to_value(prefs)?,
            serde_json::to_value(expected)?
        );
        Ok(())
    }

    #[test]
    fn preference_extras_cannot_shadow_typed_fields() -> Result<(), serde_json::Error> {
        let valid = json!({"senderImages":false,"defaultView":null,"custom":null});
        let mut prefs: ViewPreferences = serde_json::from_value(valid.clone())?;
        assert_eq!(serde_json::to_value(&prefs)?, valid);
        for key in EXPECTED_PREFERENCE_FIELDS {
            prefs.extra.insert(key.to_owned(), json!(true));
            assert!(serde_json::to_string(&prefs).is_err(), "{key}");
            assert!(serde_json::to_value(&prefs).is_err(), "{key}");
            prefs.extra.remove(key);
        }
        Ok(())
    }

    #[test]
    fn preference_extras_reject_duplicate_decoded_keys() {
        let wire = r#"{"custom":null,"c\u0075stom":true}"#;
        assert!(serde_json::from_str::<ViewPreferences>(wire).is_err());
    }

    #[test]
    fn guest_entitlements_reject_duplicate_app_keys() -> Result<(), serde_json::Error> {
        let wire = r#"{
            "id":1,"displayName":"Guest","invitedEmail":"guest@example.test",
            "status":"active","effectiveStatus":"active","expiresAt":null,
            "sponsorUserId":2,"sponsorDisplayName":"Sponsor","sponsorNeedsReview":false,
            "profileId":null,"profileName":null,"channelGrantCount":0,
            "createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z",
            "invitedBy":null,"invitedByEmail":null,"pendingInvite":null,
            "inviteHistory":[],"inviteHistoryHasMore":false,"channelGrants":[],
            "appEntitlements":{"drive":false,"chat":true}
        }"#;
        let guest: GuestDetail = serde_json::from_str(wire)?;
        assert_eq!(guest.app_entitlements.get("drive"), Some(&false));
        assert_eq!(guest.app_entitlements.get("chat"), Some(&true));
        for duplicate in ["drive", r#"dr\u0069ve"#] {
            let invalid = wire.replace("chat", duplicate);
            assert!(serde_json::from_str::<GuestDetail>(&invalid).is_err());
        }
        Ok(())
    }

    #[test]
    fn duplicate_forwarding_fields_cannot_fall_back_to_bindings() -> Result<(), serde_json::Error> {
        for wire in [
            r#"{"address":"first","address":"second"}"#,
            r#"{"address":"first","\u0061ddress":"second"}"#,
            r#"{"label":null,"label":"second"}"#,
        ] {
            assert!(serde_json::from_str::<TemplateBindings>(wire).is_err());
            assert!(serde_json::from_str::<AdminRuleCreateBody>(wire).is_err());
        }
        assert!(matches!(
            serde_json::from_str::<AdminRuleCreateBody>(r#"{"address":"first"}"#)?,
            AdminRuleCreateBody::ForwardingCreate(_)
        ));
        let valid = json!({"label":null,"other":"value"});
        let body: AdminRuleCreateBody = serde_json::from_value(valid.clone())?;
        assert_eq!(serde_json::to_value(body)?, valid);
        Ok(())
    }

    #[test]
    fn rule_action_params_require_unique_keys_when_present() -> Result<(), serde_json::Error> {
        for params in [r#"{"tag":"first","t\u0061g":"second"}"#, "null", "[]"] {
            let wire = format!(r#"{{"actions":[{{"type":"tag","params":{params}}}]}}"#);
            assert!(serde_json::from_str::<RuleUpdateInput>(&wire).is_err());
        }
        let valid = json!({"actions":[{"type":"tag","params":{"tag":"first"}},{"type":"stop"}]});
        let patch: RuleUpdateInput = serde_json::from_value(valid.clone())?;
        assert_eq!(serde_json::to_value(patch)?, valid);
        Ok(())
    }

    #[test]
    fn string_enums_preserve_exact_wire_names() -> Result<(), serde_json::Error> {
        fn check<T>(variant: T, name: &str) -> Result<(), serde_json::Error>
        where
            T: serde::Serialize + serde::de::DeserializeOwned + std::fmt::Debug + PartialEq,
        {
            let wire = serde_json::to_string(name)?;
            assert_eq!(serde_json::to_string(&variant)?, wire);
            assert_eq!(serde_json::from_str::<T>(&wire)?, variant);
            assert_eq!(serde_json::from_value::<T>(json!(name))?, variant);
            let object = json!({(name): null});
            assert!(serde_json::from_str::<T>(&object.to_string()).is_err());
            assert!(serde_json::from_value::<T>(object).is_err());
            Ok(())
        }

        assert_eq!(
            ReadyVerdict::try_from("ok".to_owned()),
            Ok(ReadyVerdict::Ok)
        );
        assert!(ReadyVerdict::try_from("OK".to_owned()).is_err());
        check(ReadyVerdict::Ok, "ok")?;
        check(DriveAclGrantScope::SelfValue, "self")?;
        check(MfaReauthOperation::TotpEnroll, "totp.enroll")?;
        check(RetroWindowInput::Empty, "")?;
        check(OfflineWindow::V7d, "7d")?;
        check(RuleConditionOperator::And, "AND")?;
        check(RuleConditionOperator::Or, "OR")?;
        check(RuleConditionOperator::Not, "NOT")?;
        for invalid in ["And", "or", "Not"] {
            assert!(serde_json::from_value::<RuleConditionOperator>(json!(invalid)).is_err());
        }
        check(SwitchSidecarName::FunASR, "FunASR")
    }

    #[test]
    fn nested_string_enums_reject_non_string_decisions() -> Result<(), serde_json::Error> {
        let request: AccessReviewBulkDecideRequest =
            serde_json::from_str(r#"{"itemIds":[1],"decision":"rev\u006fke"}"#)?;
        assert_eq!(request.decision, AccessReviewWriteDecision::Revoke);
        for decision in [
            r#"{"revoke":null}"#,
            r#"["revoke"]"#,
            r#""Revoke""#,
            "null",
            "false",
            "0",
        ] {
            let wire = format!(r#"{{"itemIds":[1],"decision":{decision}}}"#);
            assert!(
                serde_json::from_str::<AccessReviewBulkDecideRequest>(&wire).is_err(),
                "{wire}"
            );
        }
        let group = json!({"operator":{"AND":null},"conditions":[]});
        assert!(serde_json::from_value::<RuleConditionProgram>(group).is_err());
        Ok(())
    }
}
