//! Strict decoding for a single JSON document across transports.

use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use std::collections::HashSet;

// RawValue, ignored properties and maps can otherwise skip malformed Unicode
// or silently discard duplicate keys. Check the entire document before a DTO
// can consume it. Retain only the keys of the objects currently being read.
/// Deserialize a complete JSON value, validating ignored fields and duplicate keys.
/// Use this with a streaming decoder to check for trailing bytes separately.
pub struct Document;
impl<'de> Deserialize<'de> for Document {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        decoder.deserialize_any(Document)
    }
}

impl<'de> Visitor<'de> for Document {
    type Value = Document;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("one JSON document with unique object keys")
    }
    fn visit_unit<E>(self) -> Result<Document, E> {
        Ok(self)
    }
    fn visit_bool<E>(self, _: bool) -> Result<Document, E> {
        Ok(self)
    }
    fn visit_i64<E>(self, _: i64) -> Result<Document, E> {
        Ok(self)
    }
    fn visit_u64<E>(self, _: u64) -> Result<Document, E> {
        Ok(self)
    }
    fn visit_f64<E>(self, _: f64) -> Result<Document, E> {
        Ok(self)
    }
    fn visit_str<E>(self, _: &str) -> Result<Document, E> {
        Ok(self)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Document, A::Error> {
        while seq.next_element::<Document>()?.is_some() {}
        Ok(self)
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Document, A::Error> {
        let mut keys = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !keys.insert(key) {
                return Err(A::Error::custom("duplicate object key"));
            }
            map.next_value::<Document>()?;
        }
        Ok(self)
    }
}

/// Validate all text, including keys, ignored fields and embedded raw values.
pub fn json_text(input: &[u8]) -> serde_json::Result<&str> {
    let text =
        std::str::from_utf8(input).map_err(|_| serde_json::Error::custom("invalid UTF-8"))?;
    serde_json::from_str::<Document>(text)?;
    Ok(text)
}

/// Decode a single request document without rewriting string or numeric literals.
pub fn parse_json<'de, T: Deserialize<'de>>(input: &'de [u8]) -> serde_json::Result<T> {
    serde_json::from_str(json_text(input)?)
}

/// Require named object fields. Derived structs otherwise accept a positional
/// JSON array as well, even for commands with required named properties.
#[derive(Default)]
pub struct Object<T>(pub T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct Named<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for Named<T> {
            type Value = Object<T>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<M: MapAccess<'de>>(self, fields: M) -> Result<Self::Value, M::Error> {
                T::deserialize(serde::de::value::MapAccessDeserializer::new(fields)).map(Object)
            }
        }
        decoder.deserialize_map(Named(std::marker::PhantomData))
    }
}
