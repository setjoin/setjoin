use crate::auth::{
    login_with_oauth, login_with_token, refresh_session, AuthedClient, OAuthLoginParams,
};
use crate::config::{
    delete_session, load_session, normalize_server_url, resolve_config_path, AuthKind,
    SessionConfig,
};
use crate::domains::dispatch_domain;
use crate::error::CliError;
use crate::http::HttpClient;
use crate::mcp_stdio::run_stdio_bridge;
use crate::skill::handle_skill;
use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};

pub fn run_from_env() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match dispatch(&args) {
        Ok(code) => code,
        Err(err) => {
            let _ = writeln!(std::io::stderr(), "error: {err}");
            1
        }
    }
}

pub fn dispatch(args: &[String]) -> Result<i32, CliError> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_help();
        return Ok(0);
    }

    let (globals, rest) = extract_global_flags(args)?;
    if rest.is_empty() {
        print_help();
        return Ok(0);
    }
    if rest.len() > 1 && matches!(rest[0].as_str(), "logout" | "whoami" | "refresh") {
        return Err(CliError::InvalidArgs(format!(
            "unexpected {} argument",
            rest[0]
        )));
    }

    let cfg_path = resolve_config_path(globals.config.as_deref())?;
    let http = HttpClient::new()?;

    match rest[0].as_str() {
        "login" => {
            let out = cmd_login(&http, &cfg_path, &globals, &rest[1..])?;
            print_value(&out, globals.json)?;
            Ok(0)
        }
        "logout" => {
            let removed = delete_session(&cfg_path)?;
            print_value(
                &json!({ "logged_out": true, "removed": removed, "config_path": cfg_path.display().to_string() }),
                globals.json,
            )?;
            Ok(0)
        }
        "whoami" => {
            let mut client = build_client(http, &cfg_path, &globals)?;
            let resp = client.request(
                "GET",
                "/api/v1/agent/me",
                &[("Accept", "application/json")],
                None,
            )?;
            if resp.status != 200 {
                return Err(CliError::Api {
                    status: resp.status,
                    body: String::from_utf8_lossy(&resp.body).into_owned(),
                });
            }
            let val: Value = serde_json::from_slice(&resp.body)?;
            print_value(&val, globals.json)?;
            Ok(0)
        }
        "refresh" => {
            let mut session = load_session(&cfg_path)?;
            refresh_session(&http, Some(&cfg_path), &mut session)?;
            print_value(
                &json!({
                    "refreshed": true,
                    "expires_at_epoch_secs": session.expires_at_epoch_secs,
                    "scopes": session.scopes,
                }),
                globals.json,
            )?;
            Ok(0)
        }
        domain @ ("mail" | "calendar" | "drive" | "chat" | "action-status") => {
            let mut client = build_client(http, &cfg_path, &globals)?;
            let out = dispatch_domain(&mut client, domain, &rest[1..])?;
            print_value(&out, globals.json)?;
            Ok(0)
        }
        "mcp-stdio" => {
            if !rest[1..].is_empty() {
                return Err(CliError::InvalidArgs(format!(
                    "unexpected mcp-stdio argument '{}'",
                    rest[1]
                )));
            }
            let mut client = build_client(http, &cfg_path, &globals)?;
            let stdin = std::io::stdin().lock();
            let stdout = std::io::stdout().lock();
            run_stdio_bridge(&mut client, stdin, stdout)?;
            Ok(0)
        }
        "skill" => handle_skill(&rest[1..], globals.json),
        other => Err(CliError::InvalidArgs(format!("unknown command '{other}'"))),
    }
}

struct GlobalFlags {
    config: Option<PathBuf>,
    server: Option<String>,
    token: Option<String>,
    json: bool,
}

pub(crate) fn flag_value(value: Option<&String>) -> Option<&String> {
    value.filter(|v| !v.trim().is_empty() && !v.starts_with("--") && *v != "-h" && *v != "-q")
}

fn extract_global_flags(args: &[String]) -> Result<(GlobalFlags, Vec<String>), CliError> {
    let mut globals = GlobalFlags {
        config: None,
        server: std::env::var("SETJOIN_AGENT_SERVER")
            .ok()
            .filter(|s| !s.trim().is_empty()),
        token: std::env::var("SETJOIN_AGENT_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty()),
        json: false,
    };
    let mut rest = Vec::with_capacity(args.len());
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => {
                globals.json = true;
                i += 1;
            }
            "--config" => {
                let v = flag_value(args.get(i + 1))
                    .ok_or_else(|| CliError::InvalidArgs("--config requires a path".into()))?;
                globals.config = Some(PathBuf::from(v));
                i += 2;
            }
            "--server" => {
                let v = flag_value(args.get(i + 1))
                    .ok_or_else(|| CliError::InvalidArgs("--server requires a URL".into()))?;
                globals.server = Some(v.clone());
                i += 2;
            }
            "--token" => {
                let v = flag_value(args.get(i + 1))
                    .ok_or_else(|| CliError::InvalidArgs("--token requires a value".into()))?;
                globals.token = Some(v.clone());
                i += 2;
            }
            _ => {
                rest.push(args[i].clone());
                i += 1;
            }
        }
    }
    Ok((globals, rest))
}

fn build_client(
    http: HttpClient,
    cfg_path: &Path,
    globals: &GlobalFlags,
) -> Result<AuthedClient, CliError> {
    if let Some(tok) = globals.token.as_deref() {
        let server_raw = globals.server.as_deref().ok_or_else(|| {
            CliError::InvalidArgs("--server is required when using --token directly".into())
        })?;
        let base = normalize_server_url(server_raw)?;
        return Ok(AuthedClient {
            http,
            session: SessionConfig {
                server_url: base,
                auth_kind: AuthKind::Token,
                access_token: tok.trim().to_owned(),
                refresh_token: None,
                client_id: None,
                resource: None,
                token_endpoint: None,
                expires_at_epoch_secs: None,
                scopes: Vec::new(),
            },
            cfg_path: None,
        });
    }

    let mut session = load_session(cfg_path)?;
    if let Some(srv) = globals.server.as_deref() {
        session.server_url = normalize_server_url(srv)?;
    }
    Ok(AuthedClient {
        http,
        session,
        cfg_path: Some(cfg_path.to_path_buf()),
    })
}

fn cmd_login(
    http: &HttpClient,
    cfg_path: &Path,
    globals: &GlobalFlags,
    args: &[String],
) -> Result<Value, CliError> {
    let mut client_id: Option<String> = None;
    let mut scope: Option<String> = None;
    let mut no_browser = false;
    let mut redirect_port: u16 = 0;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--client-id" => {
                client_id = Some(
                    flag_value(args.get(i + 1))
                        .ok_or_else(|| {
                            CliError::InvalidArgs("--client-id requires a value".into())
                        })?
                        .clone(),
                );
                i += 2;
            }
            "--scope" => {
                scope = Some(
                    flag_value(args.get(i + 1))
                        .ok_or_else(|| CliError::InvalidArgs("--scope requires a value".into()))?
                        .clone(),
                );
                i += 2;
            }
            "--no-browser" => {
                no_browser = true;
                i += 1;
            }
            "--redirect-port" => {
                let raw = args.get(i + 1).ok_or_else(|| {
                    CliError::InvalidArgs("--redirect-port requires a port number".into())
                })?;
                redirect_port = raw
                    .parse::<u16>()
                    .map_err(|_| CliError::InvalidArgs(format!("invalid port '{raw}'")))?;
                i += 2;
            }
            other => {
                return Err(CliError::InvalidArgs(format!(
                    "unexpected login flag '{other}'"
                )))
            }
        }
    }

    let server = globals
        .server
        .as_deref()
        .ok_or_else(|| CliError::InvalidArgs("login requires --server <url>".into()))?;

    if let Some(tok) = globals.token.as_deref() {
        if !args.is_empty() {
            return Err(CliError::InvalidArgs(
                "personal token login cannot use OAuth flags".into(),
            ));
        }
        return login_with_token(http, Some(cfg_path), server, tok);
    }

    login_with_oauth(
        http,
        Some(cfg_path),
        OAuthLoginParams {
            server,
            client_id: client_id.as_deref(),
            scope: scope.as_deref(),
            no_browser,
            redirect_port,
        },
    )
}

fn print_value(val: &Value, _json_mode: bool) -> Result<(), CliError> {
    let mut out = std::io::stdout().lock();
    serde_json::to_writer_pretty(&mut out, val)?;
    writeln!(out)?;
    out.flush()?;
    Ok(())
}

fn print_help() {
    println!(
        "setjoin-agent — Setjoin Agent Access CLI & mcp-stdio bridge\n\n\
         USAGE:\n  \
           setjoin-agent login --server <url> [--token <sja_...> | --client-id <id> --scope <scopes>]\n  \
           setjoin-agent whoami [--json]\n  \
           setjoin-agent refresh [--json]\n  \
           setjoin-agent logout [--json]\n  \
           setjoin-agent mail <search|thread|upsert-draft|organize|send|trash> [flags] [--json]\n  \
           setjoin-agent calendar <list|get|freebusy|propose-mutate> [flags] [--json]\n  \
           setjoin-agent drive <search|read-text|write-draft|share|delete> [flags] [--json]\n  \
           setjoin-agent chat <channels|messages|post-message> [flags] [--json]\n  \
           setjoin-agent action-status <actionId> [--json]\n  \
           setjoin-agent mcp-stdio\n  \
           setjoin-agent skill [print | install --dir <path>]"
    );
}
