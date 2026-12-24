//! File-based synthetic structural-editing demo for the B01 (#993)
//! continuation slice: paragraph/run insertion and deletion, mixed-run
//! rewriting, and a two-author Save As handoff.
//!
//! Usage:
//! `cargo run --locked --offline -p setjoin-office-docx --example b01_structural_roundtrip -- <input.docx> <authored.docx> <colleague.docx>`
//!
//! The input must be a synthetic DOCX in the supported subset. Both
//! destinations must not exist; Save As refuses to overwrite them. No network,
//! database or real document is touched.

use std::path::Path;

use setjoin_office_docx::{Document, ParagraphFormat, RunDraft, RunStyle};

fn main() {
    if let Err(error) = run() {
        eprintln!("b01_structural_roundtrip: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [input_path, authored_path, colleague_path] = args.as_slice() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "usage: b01_structural_roundtrip <input.docx> <authored.docx> <colleague.docx>",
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

    // Author: insert a styled clause before paragraph 2, extend the mixed
    // first paragraph with a kept-format run and a plain run, delete the
    // English closing paragraph, rewrite paragraph 2 with kept + styled runs,
    // and clear the last whitespace-only run.
    let new_clause = "新增条款：交付地点为北京。";
    author.insert_paragraph(
        2,
        &[RunDraft::styled(
            new_clause,
            RunStyle {
                bold: true,
                color: Some("1F3864".to_string()),
                ..RunStyle::default()
            },
        )],
        &ParagraphFormat::styled("ContractBody"),
    )?;
    author.insert_run(0, 1, &RunDraft::keep("（补充）", 0))?;
    author.insert_run(0, 3, &RunDraft::plain(" — 作者增补"))?;
    author.delete_paragraph(5)?;
    author.set_paragraph_runs(
        3,
        &[
            RunDraft::keep("第一段：交付日期为 2027 年 3 月 31 日。", 0),
            RunDraft::styled(
                "（以正式签署页为准）",
                RunStyle {
                    italic: true,
                    ..RunStyle::default()
                },
            ),
        ],
    )?;
    author.delete_run(5, 0)?;
    let written = author.save_as_new_file(Path::new(authored_path))?;
    println!("authored: wrote {written} bytes to {authored_path}");

    // Colleague: reopen the authored copy, edit a plain run, fill the empty
    // paragraph with a styled run, append a paragraph, and Save As again.
    let authored_bytes = std::fs::read(authored_path)?;
    let mut colleague = Document::open(&authored_bytes)?;
    summarize("authored", &colleague)?;
    if !colleague.is_editable() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "authored copy is unexpectedly read-only",
        )
        .into());
    }
    colleague.set_run_text(0, 3, " — 同事确认")?;
    colleague.insert_run(
        4,
        0,
        &RunDraft::styled(
            "同事填写的空段。",
            RunStyle {
                italic: true,
                ..RunStyle::default()
            },
        ),
    )?;
    colleague.insert_paragraph(
        6,
        &[RunDraft::plain("同事补充：本协议一式两份。")],
        &ParagraphFormat::styled("ContractBody"),
    )?;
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
