//! ARCH-037 selects subsystems by flag, then environment, then all.

use crate::host_fixture as common;

use std::process::Command;

use setjoin_boot::Subsystems;
use setjoind::{parse_cli, CliAction, EXIT_USAGE};

#[test]
fn version_flags_succeed_with_setjoind_prefix() {
    for flag in ["--version", "-V"] {
        let out = Command::new(common::setjoind_bin())
            .env_clear()
            .envs(setjoin_conformance::coverage_env())
            .arg(flag)
            .output()
            .expect("run setjoind --version");
        assert!(out.status.success(), "{flag} failed: {out:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout == concat!("setjoind ", env!("CARGO_PKG_VERSION"), "\n"),
            "{flag} stdout mismatch: {stdout:?}"
        );
    }
}

#[test]
fn invalid_duplicate_and_conflicting_flags_fail_closed_with_exit_2() {
    let cases: &[(&[&str], Option<&str>, &str)] = &[
        (
            &["--subsystems=http", "--subsystems=auth"],
            None,
            "duplicate",
        ),
        (
            &["--subsystems=http", "--subsystems", "http"],
            None,
            "duplicate",
        ),
        (&["--subsystems"], None, "requires a value"),
        (&["--subsystems="], None, "empty"),
        (&["--subsystems=bogus"], None, "unknown subsystem"),
        (&["--subsystems=all,http"], None, "cannot be combined"),
        (&["--subsystems=http,"], None, "empty"),
        (&["--unknown-flag"], None, "unknown argument"),
        (&["--version", "-V"], None, "duplicate"),
        (&["-V", "-V"], None, "duplicate"),
        (
            &["--version", "--subsystems=all"],
            None,
            "cannot be combined",
        ),
        (&[], Some("invalid_name"), "unknown subsystem"),
    ];

    for (args, env_val, needle) in cases {
        let mut cmd = Command::new(common::setjoind_bin());
        cmd.env_clear()
            .envs(setjoin_conformance::coverage_env())
            .args(*args);
        if let Some(val) = env_val {
            cmd.env("SETJOIND_SUBSYSTEMS", val);
        }
        let out = cmd.output().expect("spawn setjoind for invalid flag");
        assert_eq!(
            out.status.code(),
            Some(i32::from(EXIT_USAGE)),
            "args={args:?} env={env_val:?} expected exit 2, got {:?}\nstderr: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(needle),
            "args={args:?} env={env_val:?} stderr missing {needle:?}: {stderr}"
        );
    }
}

#[cfg(unix)]
#[test]
fn non_unicode_executable_name_does_not_affect_command_selection() {
    use std::{
        ffi::OsStr,
        os::unix::{ffi::OsStrExt, process::CommandExt},
    };
    let out = Command::new(common::setjoind_bin())
        .arg0(OsStr::from_bytes(b"\xff"))
        .env_clear()
        .envs(setjoin_conformance::coverage_env())
        .arg("--version")
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        out.stdout,
        concat!("setjoind ", env!("CARGO_PKG_VERSION"), "\n").as_bytes()
    );
}

#[cfg(unix)]
#[tokio::test]
async fn non_unicode_environment_is_refused_without_echoing_input() {
    use crate::common::boot::CommandBootExt;
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let key = OsStr::new("GATEWAY_MAX_CONNECTIONS");
    let selector = OsStr::new("SETJOIND_SUBSYSTEMS");
    let invalid = OsStr::from_bytes(b"invalid-marker-\xff");
    for (name, value) in [
        (key, invalid),
        (invalid, key),
        (selector, invalid),
        (OsStr::new("NOTIFY_SOCKET"), invalid),
        (OsStr::new("LISTEN_PID"), invalid),
        (OsStr::new("LISTEN_FDS"), invalid),
        (OsStr::new("LISTEN_FDNAMES"), invalid),
    ] {
        let mut child = Command::new(common::setjoind_bin())
            .args((name != selector).then_some("--subsystems=http"))
            .env_clear()
            .env(name, value)
            .stderr(std::process::Stdio::piped())
            .spawn_boot()
            .unwrap();
        let error = child
            .expect_refusal("environment names and values must be UTF-8")
            .await
            .unwrap();
        assert!(!error.contains("invalid-marker"), "{error}");
    }
}

#[test]
fn unknown_options_cannot_replace_the_compiled_router() {
    for flag in ["--routes=external.json", "--proxy-all"] {
        let out = Command::new(common::setjoind_bin())
            .env_clear()
            .envs(setjoin_conformance::coverage_env())
            .args(["--subsystems=http", flag])
            .output()
            .expect("spawn setjoind");
        assert_eq!(out.status.code(), Some(i32::from(EXIT_USAGE)));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("unknown argument") && stderr.contains(flag),
            "{stderr}"
        );
    }
}

#[test]
fn subsystem_selection_is_independent_of_the_executable_name() {
    for argv0 in [
        "/usr/bin/setjoind",
        "/usr/bin/setjoin-server",
        "/usr/bin/setjoin-gateway",
        "/usr/bin/setjoin-auth",
        "custom-name",
    ] {
        assert_eq!(
            parse_cli([argv0], None).unwrap(),
            CliAction::Run(Subsystems::ALL)
        );
        assert_eq!(
            parse_cli([argv0], Some("  ")).unwrap(),
            CliAction::Run(Subsystems::ALL)
        );
        assert_eq!(
            parse_cli([argv0], Some("workers")).unwrap(),
            CliAction::Run(Subsystems {
                workers: true,
                ..Subsystems::NONE
            })
        );
        for args in [
            vec![argv0, "--subsystems=http"],
            vec![argv0, "--subsystems", "http"],
        ] {
            assert_eq!(
                parse_cli(args, Some("workers")).unwrap(),
                CliAction::Run(Subsystems {
                    http: true,
                    ..Subsystems::NONE
                })
            );
        }
    }
}

#[test]
fn retired_listener_aliases_cannot_select_a_subsystem() {
    for slot in ["setjoin-server", "setjoin-auth", "setjoin-gateway"] {
        for name in [slot.to_owned(), format!("{slot}.socket")] {
            let error = setjoind::activation::plan(1, Some(&name)).unwrap_err();
            assert!(error.contains("unknown descriptor"), "{name}: {error}");
        }
    }
}
