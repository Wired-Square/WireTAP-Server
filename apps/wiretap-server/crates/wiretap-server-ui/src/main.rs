//! The capture daemon's web UI. It reaches `wiretap-server` only through the
//! daemon's control socket, so the daemon stays headless.
//!
//! One binary, two backends, picked at start as the chassis picks: with
//! `WIRETAP_SERVER_UI_APP_SOCKET` and `_CONSOLE_UID` set it serves behind an
//! ApplianceOS console (`wslib-appliance-proxied`), and without them its own
//! HTTPS and accounts (`wslib-appliance-https`). Given a gateway's socket, it
//! also serves that gateway's API.

mod daemon;
mod gateway;
mod routes;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::error::Error;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use wslib_appliance_config::{ApplianceArgs, Resolver, ServingArgs};
use wslib_appliance_proxied::{AppSocket, Logs, Mount, Notice, Severity};
use wslib_appliance_store::Store;
use wslib_appliance_types::Branding;
use wslib_appliance_types::branding::ThemeTokens;
use wslib_error::Chain;
use wslib_telemetry::{Telemetry, foreign_error};

use crate::daemon::Daemon;
use crate::gateway::Gateway;

const NAME: &str = "wiretap-server-ui";
const ENV_PREFIX: &str = "WIRETAP_SERVER_UI";
const LOGGED: &[&str] = &["wiretap_server_ui"];
const VERSION: &str = concat!(env!("WIRETAP_VERSION"), " (", env!("WSLIB_BUILD_ID"), ")");
const KEEP_AUDIT: Duration = Duration::from_secs(90 * 24 * 60 * 60);
const LOGO: &[u8] =
    include_bytes!("../../../../../crates/wiretap-backend/admin-ui/public/logo.svg");

#[derive(Debug, Parser)]
#[command(name = NAME, version = VERSION)]
#[command(about = "The capture daemon's web UI, on its control socket.", long_about = None)]
struct Args {
    #[command(flatten)]
    appliance: ApplianceArgs,

    #[command(flatten)]
    serving: ServingArgs,

    /// The capture daemon's control socket.
    #[arg(
        long,
        value_name = "PATH",
        env = "WIRETAP_SERVER_UI_DAEMON_SOCKET",
        default_value = daemon::DEFAULT_SOCKET
    )]
    daemon_socket: PathBuf,

    /// The app socket of a gateway bundled with this UI.
    #[arg(long, value_name = "PATH", env = "WIRETAP_SERVER_UI_GATEWAY_SOCKET")]
    gateway_socket: Option<PathBuf>,
}

fn main() -> ExitCode {
    let args = Args::parse();
    install_crypto_provider();
    let logs = wslib_appliance_proxied::logs(LOGGED);
    logs.feed(Telemetry::new("info").journald()).init();
    match wslib_appliance_proxied::daemon(NAME, log_notice).run(|stop| run(args, logs, stop)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            eprintln!("{NAME}: {}", Chain::new(&failure));
            ExitCode::FAILURE
        }
    }
}

fn log_notice(notice: Notice) {
    log_told(notice.severity(), &notice);
}

fn log_told(severity: Severity, told: &dyn Error) {
    let cause = told.source().map(|cause| foreign_error(&Chain::new(cause)));
    match severity {
        Severity::Error => tracing::error!(cause, "{told}"),
        Severity::Warning => tracing::warn!(cause, "{told}"),
        Severity::Info => tracing::info!(cause, "{told}"),
    }
}

async fn run(
    args: Args,
    logs: Logs,
    stop: impl Future<Output = ()>,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let (bootstrap, warnings) = Resolver::new(NAME, ENV_PREFIX)
        .serving(&args.serving)
        .resolve(&args.appliance);
    for warning in &warnings {
        log_told(warning.severity(), warning);
    }
    let bootstrap = bootstrap?;
    let daemon = Daemon::new(args.daemon_socket);
    let gateway = args.gateway_socket.map(Gateway::new);
    tracing::info!(
        version = VERSION,
        config = %bootstrap.config_path.display(),
        db = %bootstrap.db.display(),
        daemon = %daemon.socket().display(),
        gateway = ?gateway.as_ref().map(Gateway::socket),
        "starting"
    );
    let branding = branding(gateway.is_some());
    let mounts = api(daemon, gateway);
    let store = Store::open(&bootstrap.db, None).await?;
    for file in store.unrestricted() {
        log_told(Severity::Warning, file);
    }
    let sweep = |stop| {
        wslib_appliance_proxied::spawn_sweeper(
            store.clone(),
            (),
            Duration::from_secs(60 * 60),
            KEEP_AUDIT,
            stop,
            |_store, _at| async {},
            |event| log_told(event.severity(), &event),
        )
    };

    let (sweeping, served) = match &bootstrap.proxied {
        Some(console) => {
            let server = wslib_appliance_proxied::Server::new(
                store.clone(),
                branding,
                VERSION,
                logs,
                log_notice,
            );
            let sweeping = sweep(server.shutdown());
            let mut socket = AppSocket::new(console.app_socket.clone(), console.console_uid);
            if let Some(hooks) = &console.hooks_socket {
                socket = socket.hooks(hooks.clone());
            }
            let server = server.logo(LOGO, "image/svg+xml").ui(bootstrap.ui.clone());
            let served = mounts
                .into_iter()
                .fold(server, |server, mount| server.api(mount))
                .serve(&bootstrap, socket, stop)
                .await;
            (sweeping, served)
        }
        None => {
            if store.user_count().await? == 0 {
                let how = if bootstrap.browser_onboarding {
                    "the first person to reach it in a browser makes one, or create it over the control socket"
                } else {
                    "create the first over the control socket"
                };
                tracing::warn!(socket = %bootstrap.socket.display(), "no accounts yet: {how}");
            }
            let server = wslib_appliance_https::Server::new(
                store.clone(),
                branding,
                VERSION,
                logs,
                log_notice,
            );
            let sweeping = sweep(server.shutdown());
            let server = server.logo(LOGO, "image/svg+xml").ui(bootstrap.ui.clone());
            let served = mounts
                .into_iter()
                .fold(server, |server, mount| server.api(mount))
                .users_routes()
                .serve(&bootstrap, stop)
                .await;
            (sweeping, served)
        }
    };

    sweeping.await?;
    Ok(served?)
}

fn api(daemon: Daemon, gateway: Option<Gateway>) -> Vec<Mount> {
    let mut mounts = vec![routes::routes(daemon)];
    mounts.extend(gateway.map(gateway::routes));
    mounts
}

fn install_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

fn branding(with_gateway: bool) -> Branding {
    let mut branding = Branding::unbranded();
    branding.app_name = if with_gateway {
        "WireTAP Gateway"
    } else {
        "WireTAP Capture"
    }
    .to_string();
    branding.manufacturer = "Wired Square".to_string();
    // The same accents as frontend/src/theme.css, so the page does not repaint
    // when the branding request lands.
    let accent = |colour: &str| {
        ThemeTokens::new(BTreeMap::from([(
            "--app-accent".to_string(),
            colour.to_string(),
        )]))
        .expect("the compiled-in theme tokens are legal")
    };
    branding.tokens = accent("#c2410c");
    branding.tokens_dark = accent("#fb923c");
    branding
}
