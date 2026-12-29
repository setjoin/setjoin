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

pub(crate) fn finite_float<S: serde::Serializer>(
    value: &f64,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    if !value.is_finite() {
        return Err(serde::ser::Error::custom("expected a finite rule value"));
    }
    serializer.serialize_f64(*value)
}

#[cfg(test)]
mod tests {
    use crate::generated::*;
    use serde_json::json;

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

        check(DriveAclGrantScope::SelfValue, "self")?;
        check(MfaReauthOperation::TotpEnroll, "totp.enroll")?;
        check(RetroWindowInput::Empty, "")?;
        check(OfflineWindow::V7d, "7d")?;
        check(RuleConditionOperator::AND, "AND")?;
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
