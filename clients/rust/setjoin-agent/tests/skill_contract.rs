use std::collections::HashSet;
use std::path::PathBuf;
use std::process::Command;
use tempfile::TempDir;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_setjoin-agent")
}

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn bundled_skill_md_meets_line_budget_and_reference_depth_and_required_sections() {
    let skill_path = crate_dir().join("SKILL.md");
    let raw = std::fs::read_to_string(&skill_path)
        .expect("SKILL.md must exist")
        .replace("\r\n", "\n");
    let line_count = raw.lines().count();
    assert!(
        line_count > 20 && line_count < 500,
        "SKILL.md must be < 500 lines (got {line_count})"
    );
    assert!(
        raw.starts_with("---\n") && raw.contains("\nname: setjoin-agent\n"),
        "SKILL.md must have YAML frontmatter with name: setjoin-agent"
    );

    for needle in [
        "mail",
        "calendar",
        "drive",
        "chat",
        "action-status",
        "agent_action_status",
        "untrusted_content: true",
        "[EXTERNAL FEDERATED]",
        "/agent/confirm/",
        "confirmation_required",
        "mcp-stdio",
        "sja_",
    ] {
        assert!(
            raw.contains(needle),
            "SKILL.md missing required guidance token: {needle}"
        );
    }

    // Verify all markdown links are strictly <= 1 level under references/ and exist on disk.
    let mut linked_refs = HashSet::new();
    let mut rest = raw.as_str();
    while let Some(idx) = rest.find("](") {
        let after = &rest[idx + 2..];
        let Some(end) = after.find(')') else {
            break;
        };
        let target = after[..end].trim();
        rest = &after[end + 1..];

        if target.starts_with("http://")
            || target.starts_with("https://")
            || target.starts_with('#')
        {
            continue;
        }
        let file_part = target.split('#').next().unwrap_or("");
        assert!(
            !file_part.contains(".."),
            "SKILL.md link must not escape crate dir: {target}"
        );
        let rel = file_part.strip_prefix("references/").unwrap_or_else(|| {
            panic!("SKILL.md relative link must live under references/: {target}")
        });
        assert!(
            !rel.is_empty() && !rel.contains('/'),
            "SKILL.md references/ link must be strictly 1-level deep: {target}"
        );
        let target_path = crate_dir().join("references").join(rel);
        assert!(
            target_path.is_file(),
            "linked reference file does not exist: {}",
            target_path.display()
        );
        linked_refs.insert(rel.to_owned());
    }
    assert!(
        !linked_refs.is_empty(),
        "expected at least one 1-level references/ link in SKILL.md"
    );
}

#[test]
fn skill_subcommand_prints_and_installs_bundled_skill_and_references() {
    let expected_skill = std::fs::read_to_string(crate_dir().join("SKILL.md")).unwrap();

    let print_out = Command::new(bin_path()).args(["skill"]).output().unwrap();
    assert!(
        print_out.status.success(),
        "skill print failed: {}",
        String::from_utf8_lossy(&print_out.stderr)
    );
    assert_eq!(String::from_utf8(print_out.stdout).unwrap(), expected_skill);

    let tmp = TempDir::new().unwrap();
    let install_dir = tmp.path().join("setjoin-agent");
    let inst_out = Command::new(bin_path())
        .args([
            "skill",
            "install",
            "--dir",
            install_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        inst_out.status.success(),
        "skill install failed: {}",
        String::from_utf8_lossy(&inst_out.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(install_dir.join("SKILL.md")).unwrap(),
        expected_skill
    );
    assert!(
        install_dir.join("references/tools.md").is_file(),
        "installed skill must include 1-level references/tools.md"
    );
}
