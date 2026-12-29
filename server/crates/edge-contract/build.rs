use std::{env, fs, io, path::PathBuf};

fn replace_once(source: &mut String, declaration: &str, replacement: &str) -> io::Result<()> {
    let mut matches = source.match_indices(declaration);
    let (Some((start, _)), None) = (matches.next(), matches.next()) else {
        return Err(io::Error::other(format!(
            "expected exactly one {declaration}"
        )));
    };
    source.replace_range(start..start + declaration.len(), replacement);
    Ok(())
}

fn main() -> io::Result<()> {
    println!("cargo:rerun-if-changed=src/generated.rs");
    // Keep the checked-in TypeSpec output byte-identical. The generator separates
    // declarations with blank lines. Wire checks apply to nested DTOs as well.
    let mut source = include_str!("src/generated.rs").replace("\r\n", "\n");
    replace_once(
        &mut source,
        "pub enum ReadyVerdict {",
        "#[serde(try_from = \"String\")]\npub enum ReadyVerdict {",
    )?;
    replace_once(
        &mut source,
        "Float64(f64)",
        "Float64(#[serde(serialize_with = \"crate::wire::finite_float\")] f64)",
    )?;
    for field in [
        "pub window: Option<RetroWindowInput>",
        "pub required: Option<bool>",
    ] {
        replace_once(
            &mut source,
            field,
            &format!("#[serde(deserialize_with = \"deserialize_optional_non_null\")]\n    {field}"),
        )?;
    }
    for field in [
        "pub extra: BTreeMap<String, Option<String>>",
        "pub app_entitlements: BTreeMap<String, bool>",
    ] {
        replace_once(
            &mut source,
            field,
            &format!("#[serde(deserialize_with = \"crate::wire::unique_rule_map\")]\n    {field}"),
        )?;
    }
    let preferences = "pub extra: BTreeMap<String, serde_json::Value>";
    replace_once(
        &mut source,
        preferences,
        &format!(
            "#[serde(deserialize_with = \"crate::wire::unique_rule_map\", \
             serialize_with = \"crate::wire::preference_extras\")]\n    {preferences}"
        ),
    )?;
    replace_once(
        &mut source,
        "deserialize_with = \"deserialize_optional_non_null\"\n    )]\n    pub params:",
        "deserialize_with = \"crate::wire::rule_params\"\n    )]\n    pub params:",
    )?;
    let mut output = String::from("pub mod generated {\n");
    for item in source.split("\n\n") {
        let wrapper = if item.contains("pub struct ") {
            "wire_object! {\n"
        } else if item.contains("pub enum ")
            && !item.contains("#[serde(untagged)]")
            && !item.contains("pub enum ReadyVerdict {")
        {
            "wire_string_enum! {\n"
        } else {
            output.push_str(item);
            output.push('\n');
            continue;
        };
        output.push_str(wrapper);
        output.push_str(&item.replacen(", Deserialize)]", ")]", 1));
        output.push_str("\n}\n");
    }
    output.push_str("}\n");
    let dir = env::var_os("OUT_DIR").ok_or_else(|| io::Error::other("missing OUT_DIR"))?;
    fs::write(PathBuf::from(dir).join("wire.rs"), output)
}
