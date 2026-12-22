//! Command-line surface.
//!
//! Every flag the Python accepted is still accepted, including the ones for
//! the retired PostgreSQL sink: a deployed unit file may pass them, and
//! failing to parse a flag is a worse first impression than explaining why it
//! no longer does anything. The retired ones are hidden from `--help` and
//! rejected by [`crate::settings`] if they would change behaviour.
//!
//! Defaults here are the Python's `build_parser()` defaults, which differ in
//! places from the values in the shipped `wiretap-server.toml`.

use clap::parser::ValueSource;
use clap::{CommandFactory, FromArgMatches, Parser};

#[derive(Debug, Clone, Parser)]
#[command(
    name = "wiretap-server",
    about = "SocketCAN to TCP bridge over GVRET and FrameLink, forwarding captures to a WireTAP gateway",
    version = crate::VERSION
)]
pub struct Cli {
    /// CAN interface(s), comma-separated. Empty for a deployment with no CAN
    /// hardware. With no -i, and no device in the config file or the UI's
    /// settings, `can0`.
    #[arg(short, long)]
    pub iface: Option<String>,

    /// Serve captured CAN frames over GVRET, to SavvyCAN and the WireTAP desktop.
    #[arg(long)]
    pub gvret_enable: bool,

    /// Serve the CAN buses as a FrameLink device's interfaces.
    #[arg(long)]
    pub framelink_enable: bool,

    /// FrameLink listen port. 120 needs CAP_NET_BIND_SERVICE.
    #[arg(long, default_value_t = 120)]
    pub framelink_port: u16,

    /// GVRET and FrameLink listen address.
    #[arg(long, default_value = "0.0.0.0")]
    pub host: String,

    /// GVRET listen port. 23 needs CAP_NET_BIND_SERVICE.
    #[arg(short, long, default_value_t = 23)]
    pub port: u16,

    /// Networks allowed to connect to GVRET and FrameLink, as comma-separated CIDR ranges.
    /// Default: loopback only.
    #[arg(long)]
    pub allowed_clients: Option<String>,

    /// GVRET bus number offset; the first interface becomes bus N.
    #[arg(long, default_value_t = 0)]
    pub bus_offset: u8,

    /// Echo frames to the console in candump format.
    #[arg(short, long)]
    pub echo_console: bool,

    /// Highlight printable ASCII in console echo.
    #[arg(short, long)]
    pub colour: bool,

    /// Direction tag recorded for captured frames.
    #[arg(long, default_value = "rx")]
    pub default_dir: String,

    /// Enable CAN FD (64-byte payloads).
    #[arg(long)]
    pub can_fd: bool,

    #[arg(long, default_value = "INFO", value_parser = ["DEBUG", "INFO", "WARNING", "ERROR"])]
    pub log_level: String,

    /// Seconds between periodic stats logs; 0 disables.
    #[arg(long, default_value_t = 10.0)]
    pub stats_interval: f64,

    // --- Test Pattern responder (link validation) ---
    // The only thing here that transmits on its own initiative, which is why it
    // has an enable flag of its own rather than following --can-fd or the
    // presence of a peer.
    /// Answer Test Pattern link-validation runs. Transmits on the bus.
    #[arg(long)]
    pub test_pattern_enable: bool,
    /// Interfaces that answer, comma-separated. Default: all of them.
    #[arg(long, default_value = "")]
    pub test_pattern_ifaces: String,

    // --- binary ingest listener (microcontroller clients) ---
    /// Enable the binary TCP ingest listener.
    #[arg(long)]
    pub ingest_enable: bool,
    #[arg(long, default_value = "0.0.0.0")]
    pub ingest_host: String,
    #[arg(long, default_value_t = 9323)]
    pub ingest_port: u16,
    /// Shared auth token, or `WIRETAP_INGEST_TOKEN`. Empty disables auth.
    #[arg(long)]
    pub ingest_token: Option<String>,
    /// Expected client keepalive; clients silent for 3x this are dropped.
    #[arg(long, default_value_t = 30.0)]
    pub ingest_keepalive_secs: f64,
    #[arg(long, default_value_t = 256)]
    pub ingest_max_batch_frames: usize,

    // --- forward to a gateway ---
    /// Forward captured frames to a WireTAP backend gateway.
    #[arg(long)]
    pub forward_enable: bool,
    #[arg(long, default_value = "127.0.0.1")]
    pub forward_host: String,
    #[arg(long, default_value_t = 9323)]
    pub forward_port: u16,
    /// Gateway API key, or `WIRETAP_FORWARD_TOKEN`.
    #[arg(long)]
    pub forward_api_key: Option<String>,
    /// Target capture database; empty uses the gateway's default.
    #[arg(long, default_value = "")]
    pub forward_database: String,

    // --- batching and the disk cache ---
    //
    // The `--pg-` names are a compatibility surface rather than a description.
    // The Python's forward sink subclassed its PostgreSQL writer and inherited
    // its queue, so `main` handed these to a forward deployment too; a unit
    // file in the field passes them, and they configure machinery that has not
    // gone anywhere.
    /// Frames per batch forwarded to the gateway.
    #[arg(long, default_value_t = 500)]
    pub pg_batch_size: usize,
    /// Seconds to wait for a batch to fill before sending it short.
    #[arg(long, default_value_t = 0.5)]
    pub pg_flush_interval: f64,
    /// Frames held in memory before the queue starts dropping.
    #[arg(long, default_value_t = 50_000)]
    pub pg_queue_size: usize,
    /// Direction tag for captured frames. Overrides --default-dir.
    #[arg(long)]
    pub pg_dir: Option<String>,
    /// Disk cache used through a gateway outage.
    /// Default: $STATE_DIRECTORY/cache.db, else ~/.wiretap-server-cache.db.
    #[arg(long)]
    pub pg_cache_path: Option<String>,
    /// Cache size limit in MB; frames are dropped once it is reached.
    #[arg(long, default_value_t = 1000)]
    pub pg_cache_max_mb: u64,
    /// Queue occupancy at which frames move to disk pre-emptively.
    #[arg(long, default_value_t = 50)]
    pub pg_queue_flush_pct: u8,

    // --- retired: the direct-to-PostgreSQL sink ---
    /// Retired. The gateway owns the database; use --forward-enable.
    #[arg(long, hide = true)]
    pub pg_enable: bool,
    #[arg(long, hide = true)]
    pub pg_dsn: Option<String>,
    #[arg(long, hide = true)]
    pub pg_func: Option<String>,
    #[arg(long, hide = true)]
    pub pg_write_mode: Option<String>,

    /// TOML config file, optional. Note: values in the file OVERRIDE these
    /// flags.
    #[arg(short = 'C', long)]
    pub config: Option<String>,

    /// Parse the configuration, print what it resolves to, and exit.
    #[arg(long)]
    pub check_config: bool,

    /// The settings a UI has written, beneath the config file and these
    /// flags. Default: $STATE_DIRECTORY/ui.toml, else none.
    #[arg(long)]
    pub ui_config: Option<String>,

    /// The local control socket a UI talks to. Default:
    /// $RUNTIME_DIRECTORY/control.sock, else none. Empty disables it.
    #[arg(long)]
    pub control_socket: Option<String>,

    /// The flags given on the command line, by field name.
    #[arg(skip)]
    given: Vec<String>,
}

impl Cli {
    /// Parse `args` as [`Parser::parse_from`] does, remembering which flags
    /// were given, so a setting can say whether a flag pinned it.
    pub fn parse_args<I, T>(args: I) -> Self
    where
        I: IntoIterator<Item = T>,
        T: Into<std::ffi::OsString> + Clone,
    {
        let matches = Self::command().get_matches_from(args);
        let mut cli = Self::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
        cli.given = matches
            .ids()
            .filter(|id| matches.value_source(id.as_str()) == Some(ValueSource::CommandLine))
            .map(|id| id.to_string())
            .collect();
        cli
    }

    /// Whether the flag behind `field` was given on the command line.
    pub fn given(&self, field: &str) -> bool {
        self.given.iter().any(|g| g == field)
    }

    /// Retired `--pg-*` flags the caller actually passed, for warning about.
    ///
    /// Only three of them are retired. The rest name the *batcher*, which the
    /// Python's `ForwardSink` inherited from `PostgresWriter` — `main` passes
    /// `--pg-batch-size`, `--pg-queue-size`, `--pg-cache-path` and their
    /// siblings into a forward deployment too — so they survive the sink they
    /// are named after. `--pg-enable` is handled separately: it is refused,
    /// not warned.
    pub fn retired_flags_used(&self) -> Vec<&'static str> {
        [
            ("--pg-dsn", self.pg_dsn.is_some()),
            ("--pg-func", self.pg_func.is_some()),
            ("--pg-write-mode", self.pg_write_mode.is_some()),
        ]
        .into_iter()
        .filter_map(|(name, used)| used.then_some(name))
        .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    /// The defaults are a compatibility surface: a unit file that passes no
    /// flags must behave as the Python did.
    #[test]
    fn defaults_match_the_python() {
        let c = Cli::parse_from(["wiretap-server"]);
        // The Python's `can0` default is applied by `Settings::resolve`, and
        // only when no layer names a device.
        assert_eq!(c.iface, None);
        assert_eq!(c.host, "0.0.0.0");
        assert_eq!(c.port, 23);
        assert!(
            !c.gvret_enable,
            "the one departure: the Python always served"
        );
        assert!(!c.framelink_enable);
        assert_eq!(c.framelink_port, 120);
        assert_eq!(c.bus_offset, 0);
        assert_eq!(c.default_dir, "rx");
        assert!(!c.can_fd);
        assert_eq!(c.log_level, "INFO");
        assert_eq!(c.stats_interval, 10.0);
        assert_eq!(c.ingest_port, 9323);
        assert_eq!(c.ingest_keepalive_secs, 30.0);
        assert_eq!(c.ingest_max_batch_frames, 256);
        assert_eq!(c.forward_host, "127.0.0.1");
        assert_eq!(c.forward_port, 9323);
        assert_eq!(c.forward_database, "");
        assert_eq!(c.pg_batch_size, 500);
        assert_eq!(c.pg_flush_interval, 0.5);
        assert_eq!(c.pg_queue_size, 50_000);
        assert_eq!(c.pg_cache_max_mb, 1000);
        assert_eq!(c.pg_queue_flush_pct, 50);
        assert_eq!(c.pg_cache_path, None, "resolved against the environment");
    }

    /// Short forms the Python had; a deployed command line may use them.
    #[test]
    fn short_flags_are_preserved() {
        let c = Cli::parse_from(["wiretap-server", "-i", "can1", "-p", "2323", "-e", "-c"]);
        assert_eq!(c.iface.as_deref(), Some("can1"));
        assert_eq!(c.port, 2323);
        assert!(c.echo_console);
        assert!(c.colour);

        let c = Cli::parse_from(["wiretap-server", "-C", "/etc/wiretap-server/x.toml"]);
        assert_eq!(c.config.as_deref(), Some("/etc/wiretap-server/x.toml"));
    }

    /// A unit file passing retired flags must still parse — refusing at the
    /// argument parser would give an operator no way to read the explanation.
    #[test]
    fn retired_flags_still_parse_and_are_reported() {
        let c = Cli::parse_from([
            "wiretap-server",
            "--pg-enable",
            "--pg-dsn",
            "postgresql://x/y",
            "--pg-batch-size",
            "500",
        ]);
        assert!(c.pg_enable);
        assert_eq!(
            c.retired_flags_used(),
            vec!["--pg-dsn"],
            "the DSN went with the sink; the batch size did not"
        );
        assert_eq!(c.pg_batch_size, 500);
    }

    #[test]
    fn a_flag_is_given_only_when_it_is_on_the_command_line() {
        let c = Cli::parse_args([
            "wiretap-server",
            "--forward-port",
            "9323",
            "--forward-enable",
        ]);
        assert!(
            c.given("forward_port"),
            "given, though equal to its default"
        );
        assert!(c.given("forward_enable"));
        assert!(!c.given("forward_host"), "defaulted");
        assert!(!c.given("iface"));
    }

    #[test]
    fn an_unknown_log_level_is_rejected() {
        assert!(Cli::try_parse_from(["wiretap-server", "--log-level", "TRACE"]).is_err());
        // Python's spelling, not Rust's.
        assert!(Cli::try_parse_from(["wiretap-server", "--log-level", "WARNING"]).is_ok());
    }
}
