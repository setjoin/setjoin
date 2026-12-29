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
