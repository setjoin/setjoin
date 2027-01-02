use crate::error::CliError;
use serde_json::json;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const BUNDLED_SKILL_MD: &str = include_str!("../SKILL.md");
pub const BUNDLED_TOOLS_MD: &str = include_str!("../references/tools.md");

pub fn handle_skill(args: &[String], json_mode: bool) -> Result<i32, CliError> {
    if args.is_empty() || args[0] == "print" {
        if args.len() > 1 {
            return Err(CliError::InvalidArgs(format!(
                "unexpected argument '{}' for `skill print`",
                args[1]
            )));
        }
        let mut out = std::io::stdout().lock();
        out.write_all(BUNDLED_SKILL_MD.as_bytes())?;
        out.flush()?;
        return Ok(0);
    }

    if args[0] == "install" {
        let mut dir: Option<PathBuf> = None;
        let mut i = 1;
        while i < args.len() {
            match args[i].as_str() {
                "--dir" | "--target" => {
                    let val = crate::cli::flag_value(args.get(i + 1)).ok_or_else(|| {
                        CliError::InvalidArgs("--dir requires a directory path".into())
                    })?;
                    dir = Some(PathBuf::from(val));
                    i += 2;
                }
                other => {
                    return Err(CliError::InvalidArgs(format!(
                        "unexpected `skill install` argument '{other}'"
                    )))
                }
            }
        }
        let target_dir = match dir {
            Some(d) => d,
            None => default_skill_install_dir()?,
        };
        install_skill_to(&target_dir)?;
        let result = json!({
            "installed": true,
            "dir": target_dir.display().to_string(),
            "files": ["SKILL.md", "references/tools.md"],
        });
        let mut out = std::io::stdout().lock();
        if json_mode {
            serde_json::to_writer_pretty(&mut out, &result)?;
            writeln!(out)?;
        } else {
            writeln!(
                out,
                "Installed setjoin-agent skill to {}",
                target_dir.display()
            )?;
        }
        out.flush()?;
        return Ok(0);
    }

    Err(CliError::InvalidArgs(format!(
        "unknown skill subcommand '{}' (expected print or install)",
        args[0]
    )))
}

pub fn install_skill_to(dir: &Path) -> Result<(), CliError> {
    let refs_dir = dir.join("references");
    fs::create_dir_all(&refs_dir)?;
    fs::write(dir.join("SKILL.md"), BUNDLED_SKILL_MD.as_bytes())?;
    fs::write(refs_dir.join("tools.md"), BUNDLED_TOOLS_MD.as_bytes())?;
    Ok(())
}

fn default_skill_install_dir() -> Result<PathBuf, CliError> {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map_err(|_| {
            CliError::Config(
                "cannot determine HOME/USERPROFILE for skill install; pass --dir".into(),
            )
        })?;
    Ok(PathBuf::from(home)
        .join(".agents")
        .join("skills")
        .join("setjoin-agent"))
}
