//! C15 (#1031) synthetic comparison plan for Windows Excel.
//! A build identifies a target, never a native result or an editing grant.
//! No workbook, formula dispatch, feature flags or services are changed here.

#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Classification {
    LtscBaseline,
    AddedIn365,
    /// Only the sampled behavior changes. The name also has an LTSC row.
    ChangedBehavior,
    /// Excluded from the release inventory pending separate preview evidence.
    PreviewOnly,
}

use Classification::{AddedIn365, ChangedBehavior, LtscBaseline, PreviewOnly};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Requirements {
    pub license: &'static str,
    /// Additional condition within the named build or a separate preview track.
    pub availability: &'static str,
    /// None for local worksheet calculation.
    pub service: Option<&'static str>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Entry {
    pub name: &'static str,
    pub aliases: &'static [&'static str],
    pub class: Classification,
    pub requires: Requirements,
    /// Independent sheet per sample, A1=2, A2=4, formula at D1.
    pub formula: &'static str,
    /// What to compare, including limitations of the current Setjoin evaluator.
    pub boundary: &'static str,
}

impl Entry {
    /// The sample key is (catalog build, canonical name). Digest the exact
    /// UTF-8 formula, independent of catalog order and of workbook packaging.
    pub fn formula_sha256(&self) -> String {
        crate::receipt::sha256(self.formula.as_bytes())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Catalog {
    pub build: &'static str,
    /// The 365 report contains only differences and separately marked previews.
    pub entries: &'static [Entry],
}

impl Catalog {
    /// Match registered worksheet and OOXML spellings only. Absence means
    /// unlisted, including for names outside this deliberately narrow sample.
    pub fn lookup(&self, name: &str) -> Option<&'static Entry> {
        self.entries.iter().find(|entry| {
            entry.name.eq_ignore_ascii_case(name)
                || entry.aliases.iter().any(|s| s.eq_ignore_ascii_case(name))
        })
    }

    pub fn by_class(&self, class: Classification) -> impl Iterator<Item = &'static Entry> {
        self.entries
            .iter()
            .filter(move |entry| entry.class == class)
    }
}

/// Exact target selection. Never substitute a newer build or a preview.
pub fn load(build: &str) -> Option<&'static Catalog> {
    [&LTSC_2024, &MICROSOFT_365]
        .into_iter()
        .find(|catalog| catalog.build == build)
}

const fn entry(
    name: &'static str,
    aliases: &'static [&'static str],
    class: Classification,
    requires: Requirements,
    formula: &'static str,
    boundary: &'static str,
) -> Entry {
    Entry {
        name,
        aliases,
        class,
        requires,
        formula,
        boundary,
    }
}

const fn baseline(
    name: &'static str,
    aliases: &'static [&'static str],
    formula: &'static str,
    boundary: &'static str,
) -> Entry {
    let requires = Requirements {
        license: "Office LTSC 2024",
        availability: "Windows perpetual release 2408",
        service: None,
    };
    entry(name, aliases, LtscBaseline, requires, formula, boundary)
}

// Positive, frozen controls. Never derive these from the evaluator registry
// or by removing known 365 names from a combined list.
pub static LTSC_2024: Catalog = Catalog {
    build: "Excel LTSC 2024 Windows 2408",
    entries: &[
        baseline(
            "FIELDVALUE",
            &["_xlfn.FIELDVALUE"],
            r#"FIELDVALUE(B1,"Name")"#,
            "Windows LTSC 2024 16.0.17932 returned #FIELD! (COM -2146826239). Linked data requires authorized Microsoft 365 service access or returns #BLOCKED!.",
        ),
        baseline(
            "SEQUENCE",
            &["_xlfn.SEQUENCE"],
            "SEQUENCE(A1)",
            "Dynamic spill with obstruction and resize handling.",
        ),
        baseline(
            "FILTER",
            &["_xlfn.FILTER", "_xlfn._xlws.FILTER"],
            "FILTER(A1:A2,A1:A2>0)",
            "No rows and no fallback gives #CALC! locally.",
        ),
        baseline(
            "SORT",
            &["_xlfn.SORT", "_xlfn._xlws.SORT"],
            "SORT(A1:A2,1,-1)",
            "Descending column with stable ties.",
        ),
        baseline(
            "UNIQUE",
            &["_xlfn.UNIQUE"],
            "UNIQUE(A1:A2)",
            "First occurrence order with a resizing spill.",
        ),
        baseline(
            "TAKE",
            &["_xlfn.TAKE"],
            "TAKE(A1:A2,-1)",
            "Negative count selects from the end.",
        ),
        baseline(
            "HSTACK",
            &["_xlfn.HSTACK"],
            "HSTACK(A1:A2,A1)",
            "Short columns are padded with #N/A.",
        ),
        baseline(
            "VSTACK",
            &["_xlfn.VSTACK"],
            "VSTACK(A2,A1)",
            "Stacking rows needs no 365 aggregation callback.",
        ),
        baseline(
            "LET",
            &["_xlfn.LET"],
            "LET(x,A1,x+x)",
            "Local lexical binding.",
        ),
        baseline(
            "LAMBDA",
            &["_xlfn.LAMBDA"],
            "LAMBDA(x,x+1)(A1)",
            "Immediate invocation. An unapplied closure gives #CALC! locally.",
        ),
        baseline(
            "MAP",
            &["_xlfn.MAP"],
            "MAP(A1:A2,LAMBDA(x,x+1))",
            "One scalar per callback. Nested arrays give #CALC! locally.",
        ),
        baseline(
            "BYROW",
            &["_xlfn.BYROW"],
            "BYROW(A1:A2,LAMBDA(x,SUM(x)))",
            "Explicit single-parameter callback per row.",
        ),
        baseline(
            "TEXTBEFORE",
            &["_xlfn.TEXTBEFORE"],
            r#"TEXTBEFORE("a:b",":")"#,
            "Missing delimiter defaults to #N/A.",
        ),
        baseline(
            "TEXTAFTER",
            &["_xlfn.TEXTAFTER"],
            r#"TEXTAFTER("a:b",":")"#,
            "Negative instance searches from the end.",
        ),
        baseline(
            "TEXTSPLIT",
            &["_xlfn.TEXTSPLIT"],
            r#"TEXTSPLIT("a:b",":")"#,
            "Delimiter split spills across columns without a regex.",
        ),
        baseline(
            "XLOOKUP",
            &["_xlfn.XLOOKUP"],
            "XLOOKUP(4,A1:A2,A1:A2)",
            "Default exact match.",
        ),
        baseline(
            "XMATCH",
            &["_xlfn.XMATCH"],
            "XMATCH(4,A1:A2)",
            "One-based exact position.",
        ),
        baseline("LEN", &[], r#"LEN("ab")"#, "Two BMP characters."),
        baseline("MID", &[], r#"MID("ab",2,1)"#, "Second BMP character."),
        baseline("FIND", &[], r#"FIND("b","ab")"#, "Match case."),
        baseline("SEARCH", &[], r#"SEARCH("B","ab")"#, "Ignore case."),
        baseline(
            "REPLACE",
            &[],
            r#"REPLACE("ab",2,1,"x")"#,
            "Replace one BMP character.",
        ),
    ],
};

const DESKTOP: Requirements = Requirements {
    license: "Microsoft 365 with desktop Excel",
    availability: "Current Channel 2508, subject to feature rollout",
    service: None,
};
const TRANSLATOR: Requirements = Requirements {
    service: Some("Microsoft Translator, connected experiences allowed, quota available"),
    ..DESKTOP
};
const REGEX_LOOKUP: Requirements = Requirements {
    availability: "Current Channel with regex match mode 3 enabled",
    ..DESKTOP
};
const UNICODE_V2: Requirements = Requirements {
    availability: "Build supporting workbook Compatibility Version 2, with version 2 selected",
    ..DESKTOP
};

pub static MICROSOFT_365: Catalog = Catalog {
    build: "Excel Microsoft 365 Windows Current Channel 2508 (19127.20264)",
    entries: &[
        entry(
            "TRIMRANGE",
            &["_xlfn.TRIMRANGE"],
            AddedIn365,
            DESKTOP,
            "TRIMRANGE(A1:A3)",
            "Trim blank edges only. An all-blank result gives #CALC! locally.",
        ),
        entry(
            "GROUPBY",
            &["_xlfn.GROUPBY"],
            AddedIn365,
            DESKTOP,
            "GROUPBY(A1:A2,A1:A2,LAMBDA(x,SUM(x)),0,0)",
            "One scalar aggregate per group. Multiple callbacks are outside X31.",
        ),
        entry(
            "PIVOTBY",
            &["_xlfn.PIVOTBY"],
            AddedIn365,
            DESKTOP,
            "PIVOTBY(A1:A2,A1:A2,A1:A2,SUM,0,0,1,0)",
            "X31 supports one column field and one measure.",
        ),
        entry(
            "PERCENTOF",
            &["_xlfn.PERCENTOF"],
            AddedIn365,
            DESKTOP,
            "PERCENTOF(A1,A2)",
            "Ratio of sums. A zero denominator gives #DIV/0!",
        ),
        entry(
            "REGEXTEST",
            &["_xlfn.REGEXTEST"],
            AddedIn365,
            DESKTOP,
            r#"REGEXTEST("Ab12","^ab\d+$",1)"#,
            "Compare Excel PCRE2 with Rust regex. Lookaround gives #VALUE! locally.",
        ),
        entry(
            "REGEXEXTRACT",
            &["_xlfn.REGEXEXTRACT"],
            AddedIn365,
            DESKTOP,
            r#"REGEXEXTRACT("a1b2","\d",1)"#,
            "All matches spill horizontally in X31. A miss gives #N/A.",
        ),
        entry(
            "REGEXREPLACE",
            &["_xlfn.REGEXREPLACE"],
            AddedIn365,
            DESKTOP,
            r#"REGEXREPLACE("a1","([a-z])(\d)","$2$1")"#,
            "Numeric replacement captures work. Pattern backreferences give #VALUE! locally.",
        ),
        entry(
            "DETECTLANGUAGE",
            &["_xlfn.DETECTLANGUAGE"],
            AddedIn365,
            TRANSLATOR,
            r#"DETECTLANGUAGE("hello")"#,
            "Offline #BLOCKED! even for valid text. Fixtures cannot verify detection.",
        ),
        entry(
            "TRANSLATE",
            &["_xlfn.TRANSLATE"],
            AddedIn365,
            TRANSLATOR,
            r#"TRANSLATE("hello","en","fr")"#,
            "Offline #BLOCKED! even with explicit source and target languages.",
        ),
        entry(
            "STOCKHISTORY",
            &["_xlfn.STOCKHISTORY"],
            AddedIn365,
            Requirements {
                license: "Microsoft 365 plan eligible for historical financial data",
                service: Some("Connected stock data provider with market coverage"),
                ..DESKTOP
            },
            r#"STOCKHISTORY("SYNTH",43000)"#,
            "X28 blocks the request with #BLOCKED! without resolving the symbol.",
        ),
        entry(
            "XLOOKUP",
            &["_xlfn.XLOOKUP"],
            ChangedBehavior,
            REGEX_LOOKUP,
            r#"XLOOKUP("^a",{"ab";"cd"},A1:A2,0,3)"#,
            "Regex key should select A1. X06 rejects mode 3 with #VALUE!",
        ),
        entry(
            "XMATCH",
            &["_xlfn.XMATCH"],
            ChangedBehavior,
            REGEX_LOOKUP,
            r#"XMATCH("^c",{"ab";"cd"},3)"#,
            "Regex key should select position 2. X06 rejects mode 3 with #VALUE!",
        ),
        entry(
            "LEN",
            &[],
            ChangedBehavior,
            UNICODE_V2,
            r#"LEN("😀")"#,
            "Compare one surrogate pair with X11's two UTF-16 units.",
        ),
        entry(
            "MID",
            &[],
            ChangedBehavior,
            UNICODE_V2,
            r#"MID("😀x",1,1)"#,
            "Compare a complete character with X11's #VALUE! on a split pair.",
        ),
        entry(
            "FIND",
            &[],
            ChangedBehavior,
            UNICODE_V2,
            r#"FIND("x","😀x")"#,
            "Compare character position 2 with X11's UTF-16 position 3.",
        ),
        entry(
            "SEARCH",
            &[],
            ChangedBehavior,
            UNICODE_V2,
            r#"SEARCH("X","😀x")"#,
            "Compare case-insensitive position 2 with X11's UTF-16 position 3.",
        ),
        entry(
            "REPLACE",
            &[],
            ChangedBehavior,
            UNICODE_V2,
            r#"REPLACE("😀x",1,1,"y")"#,
            "X12 already replaces a Unicode scalar. Verify the workbook version separately.",
        ),
        entry(
            "FORMATNUMBER",
            &["_xlfn.FORMATNUMBER"],
            PreviewOnly,
            Requirements {
                availability: "Separate Insider build with FORMATNUMBER enabled",
                ..DESKTOP
            },
            r#"FORMATNUMBER(A1,"0.0","en-US")"#,
            "Preview probe only. X31 implements bounded en-US decimal masks.",
        ),
    ],
};
