use std::error::Error;
use std::path::PathBuf;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand};
use tracing_subscriber::EnvFilter;

use gramcp::accounts::AccountRegistry;
use gramcp::backend::TelegramBackend;
use gramcp::backend::grammers::GrammersBackend;
use gramcp::cli::{
    AccountDoctorReport, ChatsAction, DoctorReport, run_chats_action, run_doctor_all,
    run_doctor_for_account, run_login_for_account,
};
use gramcp::config::{Config, TransportMode};
use gramcp::mcp::{serve_http_multi, serve_stdio_registry};
use gramcp::oauth;
use gramcp::settings;
use gramcp::storage::Storage;

/// CLI entrypoint for the gramcp Telegram MTProto MCP server.
#[derive(Debug, Parser)]
#[command(
    name = "gramcp",
    version,
    about = "Security-first Telegram MTProto MCP server"
)]
struct Cli {
    /// Path to TOML configuration file.
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,

    /// Target account alias for `login`, `doctor`, and `chats`.
    #[arg(long, global = true, value_name = "ALIAS")]
    account: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Start the MCP server over stdio or authenticated HTTP.
    Serve(ServeArgs),
    /// Authenticate an interactive Telegram MTProto user session.
    Login,
    /// Check local configuration, storage permissions, and environment health.
    Doctor,
    /// List dialogs and manage local chat whitelist/blacklist pins and kill-switch.
    Chats(ChatsArgs),
}

#[derive(Debug, Args)]
struct ServeArgs {
    /// Serve MCP over stdio (default transport).
    #[arg(long, conflicts_with = "http")]
    stdio: bool,

    /// Serve MCP over HTTP bound to `<ADDR>` (requires `bearer_token` >= 32 chars).
    #[arg(long, value_name = "ADDR")]
    http: Option<String>,
}

#[derive(Debug, Args)]
struct ChatsArgs {
    #[command(subcommand)]
    action: Option<ChatsAction>,
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}

fn resolve_serve_config(cfg: &mut Config, args: ServeArgs) {
    if let Some(addr) = args.http {
        cfg.transport = TransportMode::Http;
        cfg.http_bind = addr;
    } else if args.stdio {
        cfg.transport = TransportMode::Stdio;
    }
}

fn format_doctor_report(report: &DoctorReport) -> (String, bool) {
    let mut lines = vec![format!(
        "doctor: config_ok={} state_db_ok={} session_db_exists={} session_db_perms_ok={} whitelisted={} blacklisted={} sending_paused={} drifts={}",
        report.config_ok,
        report.state_db_ok,
        report.session_db_exists,
        report.session_db_perms_ok,
        report.whitelist_count,
        report.blacklist_count,
        report.sending_paused,
        report.username_drifts.len(),
    )];
    for drift in &report.username_drifts {
        lines.push(format!("username_drift: {drift}"));
    }
    for warning in &report.warnings {
        lines.push(format!("warning: {warning}"));
    }
    let ok = report.config_ok
        && report.state_db_ok
        && report.session_db_perms_ok
        && report.username_drifts.is_empty();
    (lines.join("\n"), ok)
}

fn format_account_doctor_report(item: &AccountDoctorReport) -> (String, bool) {
    let (summary, ok) = format_doctor_report(&item.report);
    let prefixed = summary.replacen("doctor:", &format!("doctor[{}]:", item.account), 1);
    (prefixed, ok)
}

fn doctor_failure_reason(reports: &[&DoctorReport]) -> &'static str {
    let config_bad = reports.iter().any(|r| !r.config_ok);
    let perms_bad = reports
        .iter()
        .any(|r| !r.state_db_ok || !r.session_db_perms_ok);
    let drift_bad = reports.iter().any(|r| !r.username_drifts.is_empty());
    match (config_bad, perms_bad, drift_bad) {
        (true, true, _) => "configuration validation and database permissions checks failed",
        (true, false, true) => "configuration validation failed and pinned username drift detected",
        (true, false, false) => "configuration validation failed",
        (false, true, true) => {
            "database permissions check failed and pinned username drift detected"
        }
        (false, true, false) => "database permissions check failed (expected 0600 on Unix)",
        (false, false, true) => "pinned username drift detected",
        (false, false, false) => "doctor check failed",
    }
}

fn validate_serve_account(account: Option<&str>) -> Result<(), &'static str> {
    if account.is_some() {
        return Err(
            "--account is only supported for login, doctor, and chats; serve exposes all configured accounts",
        );
    }
    Ok(())
}

fn build_http_routers_registry<B: TelegramBackend + 'static>(
    cfg: Config,
    storage: Arc<Storage>,
    registry: Arc<AccountRegistry<B>>,
) -> (axum::Router, Option<axum::Router>) {
    let auth = settings::build_auth(&cfg, Arc::clone(&storage));
    let qr_provider: Arc<dyn settings::QrLoginProvider> =
        Arc::new(settings::LiveQrLoginProvider::new());
    let settings_router =
        settings::router_with_registry_and_qr(registry, Arc::clone(&auth), qr_provider);
    let oauth_router = oauth::router_with_auth(cfg, storage, auth);
    (settings_router, oauth_router)
}

async fn run_serve(mut cfg: Config, args: ServeArgs) -> Result<(), Box<dyn Error + Send + Sync>> {
    resolve_serve_config(&mut cfg, args);
    cfg.validate()?;

    for warning in cfg.proxy_trust_warnings() {
        tracing::warn!("{warning}");
    }

    let _serve_lock = gramcp::cli::acquire_serve_lock(&cfg.state_db_path)?;
    let storage = Arc::new(Storage::open(&cfg.state_db_path)?);
    let registry = Arc::new(
        AccountRegistry::from_config_with_factory(
            cfg.clone(),
            Arc::clone(&storage),
            |_id, acct_cfg| Ok(Arc::new(GrammersBackend::connect(acct_cfg)?)),
        )?
        .with_disconnect_hook(|backend: &GrammersBackend| backend.disconnect()),
    );

    let account_ids = registry.account_ids();
    let aliases: Vec<&str> = account_ids.iter().map(|id| id.as_str()).collect();
    tracing::info!(
        transport = ?cfg.transport,
        http_bind = %cfg.http_bind,
        default_account = %registry.default_account(),
        account_count = registry.len(),
        accounts = ?aliases,
        "gramcp server initialized"
    );

    let serve_result = match cfg.transport {
        TransportMode::Stdio => serve_stdio_registry(Arc::clone(&registry)).await,
        TransportMode::Http => {
            let (settings_router, oauth_router) =
                build_http_routers_registry(cfg, storage, Arc::clone(&registry));
            serve_http_multi(Arc::clone(&registry), Some(settings_router), oauth_router).await
        }
    };

    for entry in registry.entries() {
        entry.policy.backend().disconnect();
    }
    serve_result
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();
    let cli = Cli::parse();
    let cfg = Config::load_unvalidated(cli.config.as_deref())?;

    match cli.command {
        Command::Serve(args) => {
            validate_serve_account(cli.account.as_deref())?;
            run_serve(cfg, args).await?;
        }
        Command::Login => {
            cfg.validate_for_local_cli()?;
            run_login_for_account(&cfg, cli.account.as_deref()).await?;
        }
        Command::Doctor => {
            if cli.account.is_some() {
                let item = run_doctor_for_account(&cfg, cli.account.as_deref()).await?;
                let (summary, ok) = format_account_doctor_report(&item);
                println!("{summary}");
                if !ok {
                    return Err(doctor_failure_reason(&[&item.report]).into());
                }
            } else {
                let reports = run_doctor_all(&cfg).await?;
                if reports.len() == 1 {
                    let (summary, ok) = format_doctor_report(&reports[0].report);
                    println!("{summary}");
                    if !ok {
                        return Err(doctor_failure_reason(&[&reports[0].report]).into());
                    }
                } else {
                    let mut all_ok = true;
                    for item in &reports {
                        let (summary, ok) = format_account_doctor_report(item);
                        println!("{summary}");
                        all_ok &= ok;
                    }
                    if !all_ok {
                        let refs: Vec<&DoctorReport> = reports.iter().map(|i| &i.report).collect();
                        return Err(doctor_failure_reason(&refs).into());
                    }
                }
            }
        }
        Command::Chats(args) => {
            cfg.validate_for_local_cli()?;
            let storage = Storage::open(&cfg.state_db_path)?;
            let resolved = gramcp::accounts::resolve_account_with_storage(
                &cfg,
                &storage,
                cli.account.as_deref(),
            )?;
            let output = run_chats_action(
                &storage.for_account(resolved.id),
                args.action.unwrap_or(ChatsAction::List),
            )?;
            println!("{output}");
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_all_subcommands() {
        let stdio = Cli::try_parse_from(["gramcp", "serve", "--stdio"]).unwrap();
        assert!(matches!(
            stdio.command,
            Command::Serve(ServeArgs {
                stdio: true,
                http: None
            })
        ));

        let http = Cli::try_parse_from([
            "gramcp",
            "--config",
            "config.toml",
            "serve",
            "--http",
            "127.0.0.1:9090",
        ])
        .unwrap();
        assert_eq!(http.config, Some(PathBuf::from("config.toml")));
        assert!(matches!(
            http.command,
            Command::Serve(ServeArgs {
                stdio: false,
                http: Some(_)
            })
        ));

        assert!(
            Cli::try_parse_from(["gramcp", "serve", "--stdio", "--http", "127.0.0.1:9090"])
                .is_err()
        );
        assert!(matches!(
            Cli::try_parse_from(["gramcp", "login"]).unwrap().command,
            Command::Login
        ));
        assert!(matches!(
            Cli::try_parse_from(["gramcp", "doctor"]).unwrap().command,
            Command::Doctor
        ));
        assert!(matches!(
            Cli::try_parse_from(["gramcp", "chats"]).unwrap().command,
            Command::Chats(_)
        ));
        assert!(matches!(
            Cli::try_parse_from(["gramcp", "chats", "list"])
                .unwrap()
                .command,
            Command::Chats(ChatsArgs {
                action: Some(ChatsAction::List)
            })
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "gramcp",
                "chats",
                "allow",
                "12345",
                "--username",
                "@alice",
                "--label",
                "Friend",
            ])
            .unwrap()
            .command,
            Command::Chats(ChatsArgs {
                action: Some(ChatsAction::Allow { .. })
            })
        ));
        assert!(matches!(
            Cli::try_parse_from(["gramcp", "chats", "disallow", "12345"])
                .unwrap()
                .command,
            Command::Chats(ChatsArgs {
                action: Some(ChatsAction::Disallow { .. })
            })
        ));
        assert!(matches!(
            Cli::try_parse_from(["gramcp", "chats", "block", "-100123", "--label", "Noise"])
                .unwrap()
                .command,
            Command::Chats(ChatsArgs {
                action: Some(ChatsAction::Block { .. })
            })
        ));
        assert!(matches!(
            Cli::try_parse_from(["gramcp", "chats", "unblock", "-100123"])
                .unwrap()
                .command,
            Command::Chats(ChatsArgs {
                action: Some(ChatsAction::Unblock { .. })
            })
        ));
        assert!(matches!(
            Cli::try_parse_from(["gramcp", "chats", "pause"])
                .unwrap()
                .command,
            Command::Chats(ChatsArgs {
                action: Some(ChatsAction::Pause)
            })
        ));
        assert!(matches!(
            Cli::try_parse_from(["gramcp", "chats", "resume"])
                .unwrap()
                .command,
            Command::Chats(ChatsArgs {
                action: Some(ChatsAction::Resume)
            })
        ));

        let login_acct = Cli::try_parse_from(["gramcp", "--account", "work", "login"]).unwrap();
        assert_eq!(login_acct.account.as_deref(), Some("work"));
        assert!(matches!(login_acct.command, Command::Login));

        let doctor_acct =
            Cli::try_parse_from(["gramcp", "doctor", "--account", "personal"]).unwrap();
        assert_eq!(doctor_acct.account.as_deref(), Some("personal"));
        assert!(matches!(doctor_acct.command, Command::Doctor));

        let chats_acct = Cli::try_parse_from([
            "gramcp",
            "--account",
            "work",
            "chats",
            "allow",
            "12345",
            "--label",
            "Work",
        ])
        .unwrap();
        assert_eq!(chats_acct.account.as_deref(), Some("work"));
        assert!(matches!(
            chats_acct.command,
            Command::Chats(ChatsArgs {
                action: Some(ChatsAction::Allow { .. })
            })
        ));

        let serve_acct =
            Cli::try_parse_from(["gramcp", "--account", "work", "serve", "--stdio"]).unwrap();
        assert_eq!(serve_acct.account.as_deref(), Some("work"));
        assert!(matches!(serve_acct.command, Command::Serve(_)));
        assert!(validate_serve_account(serve_acct.account.as_deref()).is_err());
        assert!(validate_serve_account(None).is_ok());
    }

    #[test]
    fn resolve_serve_config_applies_cli_transport_overrides() {
        let mut cfg = Config::default();
        resolve_serve_config(
            &mut cfg,
            ServeArgs {
                stdio: false,
                http: Some("127.0.0.1:9191".to_string()),
            },
        );
        assert_eq!(cfg.transport, TransportMode::Http);
        assert_eq!(cfg.http_bind, "127.0.0.1:9191");

        resolve_serve_config(
            &mut cfg,
            ServeArgs {
                stdio: true,
                http: None,
            },
        );
        assert_eq!(cfg.transport, TransportMode::Stdio);
        assert_eq!(cfg.http_bind, "127.0.0.1:9191");

        // Unvalidated HTTP container config without bearer_token must validate cleanly once overridden to --stdio.
        let mut container_cfg = Config::load_with_unvalidated(None, |key| match key {
            "GRAMCP_TRANSPORT" => Some("http".to_string()),
            "GRAMCP_HTTP_BIND" => Some("0.0.0.0:8020".to_string()),
            _ => None,
        })
        .unwrap();
        assert!(container_cfg.validate().is_err());
        resolve_serve_config(
            &mut container_cfg,
            ServeArgs {
                stdio: true,
                http: None,
            },
        );
        container_cfg.validate().unwrap();
    }

    #[test]
    fn evaluate_doctor_report_flags_bad_permissions_and_formats_drifts() {
        let clean = gramcp::cli::DoctorReport {
            config_ok: true,
            state_db_ok: true,
            session_db_exists: false,
            session_db_perms_ok: true,
            whitelist_count: 1,
            blacklist_count: 0,
            sending_paused: false,
            username_drifts: Vec::new(),
            warnings: Vec::new(),
        };
        let (summary, ok) = format_doctor_report(&clean);
        assert!(ok);
        assert!(summary.contains("state_db_ok=true"));

        let bad_perms = gramcp::cli::DoctorReport {
            config_ok: true,
            state_db_ok: true,
            session_db_exists: true,
            session_db_perms_ok: false,
            whitelist_count: 1,
            blacklist_count: 0,
            sending_paused: true,
            username_drifts: vec!["peer 42 pinned to @alice, live @bob".to_string()],
            warnings: vec!["shared lockout bucket".to_string()],
        };
        let (bad_summary, bad_ok) = format_doctor_report(&bad_perms);
        assert!(!bad_ok);
        assert!(bad_summary.contains("username_drift: peer 42 pinned to @alice, live @bob"));
        assert!(bad_summary.contains("warning: shared lockout bucket"));

        let scoped = AccountDoctorReport {
            account: "work".to_string(),
            report: bad_perms,
        };
        let (acct_summary, acct_ok) = format_account_doctor_report(&scoped);
        assert!(!acct_ok);
        assert!(acct_summary.starts_with("doctor[work]: config_ok=true"));
        assert!(acct_summary.contains("username_drift: peer 42 pinned to @alice, live @bob"));

        let drift_only = gramcp::cli::DoctorReport {
            config_ok: true,
            state_db_ok: true,
            session_db_exists: true,
            session_db_perms_ok: true,
            whitelist_count: 1,
            blacklist_count: 0,
            sending_paused: false,
            username_drifts: vec!["peer 42 pinned to @alice, live @mallory".to_string()],
            warnings: Vec::new(),
        };
        let (drift_summary, drift_ok) = format_doctor_report(&drift_only);
        assert!(!drift_ok);
        assert!(drift_summary.contains("drifts=1"));
        assert!(doctor_failure_reason(&[&drift_only]).contains("drift"));
    }

    #[tokio::test]
    async fn build_http_routers_registry_wires_multi_account_settings_and_oauth() {
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use gramcp::backend::mock::MockBackend;
        use tower::ServiceExt;

        let multi_toml = r#"
            default_account = "work"

            [accounts.personal]
            label = "Personal"

            [accounts.work]
            label = "Work"
        "#;

        let disabled = Config::from_toml_str(multi_toml).unwrap();
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let registry_disabled = Arc::new(
            AccountRegistry::from_config_with_factory(
                disabled.clone(),
                Arc::clone(&storage),
                |_, _| Ok(Arc::new(MockBackend::new())),
            )
            .unwrap(),
        );
        assert_eq!(registry_disabled.len(), 2);
        let (settings_none, oauth_none) =
            build_http_routers_registry(disabled, Arc::clone(&storage), registry_disabled);
        assert!(oauth_none.is_none());
        let unconfigured_resp = settings_none
            .oneshot(
                Request::builder()
                    .uri("/settings")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unconfigured_resp.status(), StatusCode::NOT_FOUND);

        let mut enabled = Config::from_toml_str(multi_toml).unwrap();
        enabled.oauth.enabled = true;
        enabled.oauth.issuer = Some("https://mcp.example.com".to_string());
        enabled.settings_auth.admin_password = Some("owner-secret".to_string());
        let registry_enabled = Arc::new(
            AccountRegistry::from_config_with_factory(
                enabled.clone(),
                Arc::clone(&storage),
                |_, _| Ok(Arc::new(MockBackend::new())),
            )
            .unwrap(),
        );
        let (settings_some, oauth_some) =
            build_http_routers_registry(enabled, storage, registry_enabled);

        let login_resp = settings_some
            .oneshot(
                Request::builder()
                    .uri("/settings/login")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_resp.status(), StatusCode::OK);

        let oauth_router = oauth_some.expect("oauth router should be mounted when enabled");
        let meta_resp = oauth_router
            .oneshot(
                Request::builder()
                    .uri("/.well-known/oauth-authorization-server")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(meta_resp.status(), StatusCode::OK);
    }
}
