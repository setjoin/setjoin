//! File-based synthetic handoff demo for the B01 (#993) narrow DOCX slice.
//!
//! Usage:
//! `cargo run --locked --offline -p setjoin-office-docx --example b01_roundtrip -- <input.docx> <authored.docx> <colleague.docx>`
//!
//! The input must be a synthetic DOCX inside the supported subset (six
//! paragraphs in the fixture shape used by the evidence script). Both
//! destinations must not exist; Save As refuses to overwrite them. No network,
//! database or real document is touched.

use std::path::Path;

use setjoin_office_docx::{Document, RunStyle};

fn main() {
    if let Err(error) = run() {
        eprintln!("b01_roundtrip: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [input_path, authored_path, colleague_path] = args.as_slice() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "usage: b01_roundtrip <input.docx> <authored.docx> <colleague.docx>",
        )
        .into());
    };

    let input = std::fs::read(input_path)?;
    let mut author = Document::open(&input)?;
    summarize("input", &author)?;
    if !author.is_editable() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "input is read-only; this example edits only supported synthetic contracts",
        )
        .into());
    }

    author.set_run_text(0, 1, "Agreement — 协议（作者）")?;
    author.set_paragraph_text(
        1,
        "双方同意于 2024 年 7 月 15 日前交付 “星河” Phase 2；\t签字：Party A & Party B\n  ",
    )?;
    let written = author.save_as_new_file(Path::new(authored_path))?;
    println!("authored: wrote {written} bytes to {authored_path}");

    let authored_bytes = std::fs::read(authored_path)?;
    let mut colleague = Document::open(&authored_bytes)?;
    summarize("authored", &colleague)?;
    colleague.set_run_text(
        2,
        0,
        "第二段（同事修订）：交付日期顺延至 2024 年 7 月 30 日。",
    )?;
    colleague.set_paragraph_text(4, "English closing paragraph — colleague.")?;
    let written = colleague.save_as_new_file(Path::new(colleague_path))?;
    println!("colleague: wrote {written} bytes to {colleague_path}");

    let handed_back = Document::open(&std::fs::read(colleague_path)?)?;
    summarize("colleague", &handed_back)?;
    Ok(())
}

fn summarize(label: &str, document: &Document) -> Result<(), Box<dyn std::error::Error>> {
    let paragraphs = document.paragraphs().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "{label}: document is read-only: {:?}",
                document.read_only_reasons()
            ),
        )
    })?;
    println!("{label}: {} paragraphs", paragraphs.len());
    for (index, paragraph) in paragraphs.iter().enumerate() {
        let styles: Vec<String> = paragraph
            .runs()
            .iter()
            .map(|run| describe_style(run.style()))
            .collect();
        println!(
            "  p{index} style={:?} runs={} styles={styles:?} text={:?}",
            paragraph.style_id(),
            paragraph.runs().len(),
            paragraph.text(),
        );
    }
    Ok(())
}

fn describe_style(style: &RunStyle) -> String {
    let mut flags = Vec::new();
    if style.bold {
        flags.push("bold");
    }
    if style.italic {
        flags.push("italic");
    }
    if style.underline {
        flags.push("underline");
    }
    if style.strike {
        flags.push("strike");
    }
    let color = style.color.as_deref().unwrap_or("-");
    let size = style
        .size_half_points
        .map(|value| value.to_string())
        .unwrap_or_else(|| "-".to_string());
    format!(
        "{}/{} rStyle={} color={color} sz={size}",
        flags.join("+"),
        style.fonts.ascii.as_deref().unwrap_or("-"),
        style.run_style.as_deref().unwrap_or("-"),
    )
}
