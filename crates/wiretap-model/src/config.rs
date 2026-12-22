//! The `wiretap-server.toml` schema.
//!
//! Two properties govern the shape here. **Every field is optional**, so
//! "absent" stays distinguishable from "set to the default" — the
//! config-over-CLI merge depends on telling those apart. And **an unknown key
//! never fails the parse**: deployed files carry stale and commented-out keys,
//! and refusing to start on one would turn a package upgrade into an outage.
//!
//! Unknown keys are collected by `#[serde(flatten)]` rather than checked
//! against a hand-maintained list of field names, so the two cannot drift.

use serde::Deserialize;

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct FileConfig {
    pub server: ServerSection,
    pub gvret: GvretSection,
    pub framelink: FramelinkSection,
    pub postgres: PostgresSection,
    pub ingest: IngestSection,
    pub test_pattern: TestPatternSection,
    pub forward: ForwardSection,
    pub logging: LoggingSection,
    /// `[[device]]` tables, in file order.
    pub device: Vec<DeviceSection>,
    /// Top-level tables this schema does not define.
    #[serde(flatten)]
    pub unknown: toml::Table,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct ServerSection {
    /// Comma-separated CAN interface list, e.g. `can0,can1` — sugar for one
    /// `[[device]]` of `kind = "can"` each, ahead of any written out. Empty
    /// means no CAN capture.
    pub iface: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub allowed_clients: Option<Vec<String>>,
    pub bus_offset: Option<u8>,
    pub echo_console: Option<bool>,
    pub colour: Option<bool>,
    pub default_dir: Option<String>,
    pub can_fd: Option<bool>,
    #[serde(flatten)]
    pub unknown: toml::Table,
}

/// The GVRET listener's switch. Its address and who may connect stay in
/// `[server]`, where deployed files have them.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct GvretSection {
    pub enable: Option<bool>,
    #[serde(flatten)]
    pub unknown: toml::Table,
}

/// The FrameLink listener's switch and port. Its host and who may connect are
/// GVRET's, in `[server]`.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct FramelinkSection {
    pub enable: Option<bool>,
    pub port: Option<u16>,
    #[serde(flatten)]
    pub unknown: toml::Table,
}

/// The retired direct-to-PostgreSQL sink.
///
/// Only `enable` is modelled, and only so the server can refuse to start.
/// The remaining ten keys a migrated file still carries are swept into
/// `unknown` and deliberately not reported — the whole section is retired, so
/// warning key-by-key would be noise. Deleting this section later is deleting
/// one struct and one branch.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct PostgresSection {
    pub enable: Option<bool>,
    #[serde(flatten)]
    pub unknown: toml::Table,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct IngestSection {
    pub enable: Option<bool>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub token: Option<String>,
    pub keepalive_secs: Option<f64>,
    pub max_batch_frames: Option<usize>,
    #[serde(flatten)]
    pub unknown: toml::Table,
}

/// The Test Pattern responder: which buses answer a link validation run.
///
/// CAN FD is not a key here. Whether the responder can answer an FD sweep is
/// decided by `[server] can_fd`: the socket is a CAN FD socket either way, and
/// that setting is what decides whether an FD frame is *reported* rather than
/// skipped. A second switch here could only disagree with it.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct TestPatternSection {
    pub enable: Option<bool>,
    /// Comma-separated, e.g. `can1`. Absent or empty arms every interface.
    pub ifaces: Option<String>,
    #[serde(flatten)]
    pub unknown: toml::Table,
}

/// Forwarding to a gateway: where to send, and how to batch and cache on the
/// way.
///
/// The batching half is new here. In the Python those six settings lived under
/// `[postgres]`, because the forward sink subclassed the PostgreSQL writer and
/// inherited its queue — but `apply_config_overrides` only read that section
/// when `enable = true`, which is exactly the case this server refuses to
/// start on. Under `[postgres]` they could therefore never take effect. A
/// migrated file's copies stay where they are and stay ignored, as they were.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct ForwardSection {
    pub enable: Option<bool>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub api_key: Option<String>,
    pub database: Option<String>,
    /// What this daemon is called to the gateway, which keys its catalogue
    /// assignments by it. Absent means the host's short name.
    pub daemon_id: Option<String>,
    /// Frames per batch sent to the gateway.
    pub batch_size: Option<usize>,
    /// Seconds to wait for a batch to fill before sending it short.
    pub flush_interval: Option<f64>,
    /// Frames held in memory before the queue starts dropping.
    pub queue_size: Option<usize>,
    /// Where the disk cache lives through a gateway outage.
    pub cache_path: Option<String>,
    pub cache_max_mb: Option<u64>,
    /// Queue occupancy, as a percentage, at which frames are moved to disk
    /// pre-emptively rather than waiting for it to fill.
    pub queue_flush_pct: Option<u8>,
    #[serde(flatten)]
    pub unknown: toml::Table,
}

/// One thing the server captures from: a CAN interface, or a serial line
/// with a framing. `kind` and `interface` are always required; which of the
/// rest apply — and which of those are required — depends on the kind, and
/// the resolver says so.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct DeviceSection {
    /// `can` | `serial`.
    pub kind: Option<String>,
    /// `can0`, or `/dev/ttyUSB0`.
    pub interface: Option<String>,
    /// `active` | `passive`; see the resolved `Mode`.
    pub mode: Option<String>,
    /// The gateway database this device's frames land in. Absent means
    /// `[forward].database`.
    pub database: Option<String>,
    /// CAN: report FD frames. Absent means `[server].can_fd`.
    pub fd: Option<bool>,
    /// Serial: required.
    pub baud: Option<u32>,
    pub data_bits: Option<u8>,
    /// `none` | `even` | `odd`.
    pub parity: Option<String>,
    pub stop_bits: Option<u8>,
    /// Serial: `modbus-rtu`. Required unless `capture = "raw"`.
    pub framing: Option<String>,
    /// `modbus-rtu`: the absolute path of a catalogue declaring the line's
    /// vendor function codes.
    pub catalog: Option<String>,
    /// Serial: `framed` | `raw` | `both`. Absent means `framed`.
    pub capture: Option<String>,
    /// Serial: the gateway database raw chunks land in. Absent means
    /// `database`.
    pub raw_database: Option<String>,
    #[serde(flatten)]
    pub unknown: toml::Table,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct LoggingSection {
    /// `DEBUG` | `INFO` | `WARNING` | `ERROR`. Note `WARNING`, not `WARN` —
    /// it is Python's spelling and deployed files use it.
    pub level: Option<String>,
    pub stats_interval: Option<f64>,
    #[serde(flatten)]
    pub unknown: toml::Table,
}

impl FileConfig {
    pub fn parse(text: &str) -> Result<Self, String> {
        toml::from_str(text).map_err(|e| format!("config parse failed: {e}"))
    }

    /// Keys the schema does not define, as `section.key`, for warning about.
    ///
    /// `[postgres]` is skipped: the section is retired wholesale, so
    /// [`Self::retired_postgres_sink`] is the thing worth saying about it.
    pub fn unknown_keys(&self) -> Vec<String> {
        let sections: [(&str, &toml::Table); 7] = [
            ("server", &self.server.unknown),
            ("gvret", &self.gvret.unknown),
            ("framelink", &self.framelink.unknown),
            ("ingest", &self.ingest.unknown),
            ("test_pattern", &self.test_pattern.unknown),
            ("forward", &self.forward.unknown),
            ("logging", &self.logging.unknown),
        ];
        let mut out: Vec<String> = self.unknown.keys().cloned().collect();
        for (name, unknown) in sections {
            out.extend(unknown.keys().map(|k| format!("{name}.{k}")));
        }
        for (i, d) in self.device.iter().enumerate() {
            out.extend(d.unknown.keys().map(|k| format!("device[{i}].{k}")));
        }
        out.sort();
        out
    }

    /// `true` when the file enables the retired direct-PostgreSQL sink.
    ///
    /// The server refuses to start in that case: it cannot honour the setting
    /// — the gateway owns the database now — and carrying on without a sink
    /// would present a working capture that archives nothing.
    pub fn retired_postgres_sink(&self) -> bool {
        self.postgres.enable == Some(true)
    }
}

/// Split a comma-separated interface list, discarding blanks and whitespace.
/// `""` means no local capture, which is a valid ingest-only deployment.
pub fn parse_ifaces(spec: &str) -> Vec<String> {
    spec.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A configuration file as the retired Python server wrote it — the shape a
    /// deployment upgrading from it still has on disk, `[postgres]` and all.
    /// If this stops parsing, that upgrade breaks in the field rather than here.
    ///
    /// It is *not* the file shipped today; see [`SHIPPED`].
    const LEGACY: &str = include_str!("../../../tools/fixtures/legacy-python-config.toml");

    /// The config actually shipped to every deployment, and installed by the
    /// `.deb`. Nothing parsed it until 2026-09-10 — the tests below reached for
    /// the Python server's file instead, which is a different document.
    const SHIPPED: &str = include_str!("../../../packaging/wiretap-server.toml");

    /// The file the package installs must parse and set nothing: every key in
    /// it is commented out, so it pins nothing a UI could otherwise change.
    #[test]
    fn the_shipped_config_parses_and_sets_nothing() {
        let cfg = FileConfig::parse(SHIPPED).expect("shipped config parses");
        assert_eq!(cfg, FileConfig::default());
    }

    /// Each commented key, uncommented, is one this schema knows.
    #[test]
    fn the_shipped_configs_commented_keys_are_all_known() {
        let uncommented: String = SHIPPED
            .lines()
            .map(|l| match l.strip_prefix("# ") {
                Some(t) if t == "[[device]]" => t,
                Some(kv)
                    if kv.split_once(" = ").is_some_and(|(k, _)| {
                        !k.is_empty() && k.chars().all(|c| c.is_ascii_lowercase() || c == '_')
                    }) =>
                {
                    kv
                }
                _ => l,
            })
            .map(|l| l.to_owned() + "\n")
            .collect();
        let cfg = FileConfig::parse(&uncommented).expect("uncommented, it parses");
        assert_eq!(cfg.unknown_keys(), Vec::<String>::new());
        assert_eq!(cfg.server.iface.as_deref(), Some("can0"));
    }

    #[test]
    fn a_legacy_python_config_still_parses() {
        let cfg = FileConfig::parse(LEGACY).expect("legacy config parses");
        assert_eq!(cfg.server.iface.as_deref(), Some("can0"));
        assert_eq!(cfg.server.port, Some(23));
        assert_eq!(cfg.server.can_fd, Some(false));
        assert_eq!(cfg.ingest.port, Some(9323));
        assert_eq!(cfg.forward.host.as_deref(), Some("backend.local"));
        assert_eq!(cfg.logging.level.as_deref(), Some("INFO"));
    }

    /// A migrated file still carries the retired sink's ten other keys. They
    /// must not produce warnings — the section as a whole is the message.
    #[test]
    fn a_legacy_python_config_reports_no_unknown_keys() {
        let cfg = FileConfig::parse(LEGACY).unwrap();
        assert_eq!(cfg.unknown_keys(), Vec::<String>::new());
        assert!(
            !cfg.postgres.unknown.is_empty(),
            "its other keys are swept up, not reported"
        );
    }

    /// The property the config-over-CLI merge depends on: a key the file does
    /// not mention must arrive as `None`, not as a default that the merge
    /// would then treat as an explicit setting. Tested on a minimal file
    /// because the shipped reference deliberately sets nearly everything.
    #[test]
    fn absent_is_distinguishable_from_defaulted() {
        let cfg = FileConfig::parse("[server]\niface = \"can0\"\n").unwrap();
        assert_eq!(cfg.server.iface.as_deref(), Some("can0"), "present");
        assert_eq!(cfg.server.port, None, "absent, not 0");
        assert_eq!(cfg.server.can_fd, None, "absent, not false");
        assert_eq!(
            cfg.logging.stats_interval, None,
            "absent section stays empty"
        );

        // And a value that *is* set arrives as set, including a falsey one.
        let cfg = FileConfig::parse("[server]\ncan_fd = false\nport = 0\n").unwrap();
        assert_eq!(cfg.server.can_fd, Some(false));
        assert_eq!(cfg.server.port, Some(0));
    }

    #[test]
    fn unknown_keys_are_reported_not_rejected() {
        // Every section this schema defines, because the list in `unknown_keys`
        // is hand-maintained: a section added to `FileConfig` and forgotten
        // there swallows an operator's typo in silence.
        let text = "[server]\niface = \"can0\"\nnonsense = 1\n[gvret]\nport = 1\n\
                    [framelink]\nhost = 1\n\
                    [ingest]\nnope = 1\n[test_pattern]\ncan_fd = true\n\
                    [forward]\nnope = 1\n[logging]\nnope = 1\n\n[bogus]\nx = 2\n\
                    [[device]]\nkind = \"serial\"\n[[device]]\nkind = \"can\"\nport = \"can1\"\n";
        let cfg = FileConfig::parse(text).expect("still parses");
        assert_eq!(cfg.server.iface.as_deref(), Some("can0"));
        assert_eq!(
            cfg.unknown_keys(),
            vec![
                "bogus",
                // The key this table deliberately does not use, to match CAN.
                "device[1].port",
                "forward.nope",
                "framelink.host",
                "gvret.port",
                "ingest.nope",
                "logging.nope",
                "server.nonsense",
                // The key an operator most plausibly invents for this section,
                // and the one the section's own doc says not to write.
                "test_pattern.can_fd",
            ]
        );
    }

    #[test]
    fn a_serial_device_table_parses() {
        let cfg = FileConfig::parse(
            "[[device]]\nkind = \"serial\"\ninterface = \"/dev/ttyUSB0\"\n\
             baud = 9600\nframing = \"modbus-rtu\"\ndatabase = \"sungrow_rs485\"\n\
             catalog = \"/etc/wiretap-server/sungrow-rs485.catalog.toml\"\n",
        )
        .unwrap();
        let d = &cfg.device[0];
        assert_eq!(d.kind.as_deref(), Some("serial"));
        assert_eq!(d.interface.as_deref(), Some("/dev/ttyUSB0"));
        assert_eq!(d.baud, Some(9600));
        assert_eq!(d.framing.as_deref(), Some("modbus-rtu"));
        assert_eq!(d.database.as_deref(), Some("sungrow_rs485"));
        assert_eq!(
            d.catalog.as_deref(),
            Some("/etc/wiretap-server/sungrow-rs485.catalog.toml")
        );
        assert!(
            d.mode.is_none() && d.parity.is_none(),
            "absent, not defaulted"
        );
        assert_eq!((d.data_bits, d.stop_bits, d.fd), (None, None, None));
        assert_eq!((&d.capture, &d.raw_database), (&None, &None));
        assert!(cfg.unknown_keys().is_empty());
    }

    #[test]
    fn a_raw_capture_table_parses() {
        let cfg = FileConfig::parse(
            "[[device]]\nkind = \"serial\"\ninterface = \"/dev/ttyUSB0\"\nbaud = 9600\n\
             capture = \"both\"\nraw_database = \"line_raw\"\n",
        )
        .unwrap();
        let d = &cfg.device[0];
        assert_eq!(d.capture.as_deref(), Some("both"));
        assert_eq!(d.raw_database.as_deref(), Some("line_raw"));
        assert!(cfg.unknown_keys().is_empty());
    }

    /// Typed fields must keep their coercions with `flatten` in play — a TOML
    /// integer still has to satisfy an `f64` field.
    #[test]
    fn flatten_does_not_disturb_typed_fields() {
        let cfg = FileConfig::parse("[logging]\nstats_interval = 5\n").unwrap();
        assert_eq!(cfg.logging.stats_interval, Some(5.0));
        assert!(cfg.logging.unknown.is_empty());

        assert!(
            FileConfig::parse("[server]\nport = 99999\n").is_err(),
            "still range-checked"
        );
        assert!(
            FileConfig::parse("[server]\nport = \"x\"\n").is_err(),
            "still type-checked"
        );
    }

    #[test]
    fn the_retired_sink_is_detected() {
        assert!(FileConfig::parse("[postgres]\nenable = true\n")
            .unwrap()
            .retired_postgres_sink());

        // Present but off is what every migrated file looks like.
        let off = FileConfig::parse("[postgres]\nenable = false\ndsn = \"x\"\n").unwrap();
        assert!(!off.retired_postgres_sink());

        let absent = FileConfig::parse("[server]\niface = \"can0\"\n").unwrap();
        assert!(!absent.retired_postgres_sink());
    }

    #[test]
    fn ifaces_split_and_tolerate_whitespace_and_blanks() {
        assert_eq!(parse_ifaces("can0"), ["can0"]);
        assert_eq!(parse_ifaces("can0,can1"), ["can0", "can1"]);
        assert_eq!(parse_ifaces(" can0 , can1 "), ["can0", "can1"]);
        assert_eq!(parse_ifaces("can0,,can1,"), ["can0", "can1"]);
        assert!(parse_ifaces("").is_empty());
        assert!(parse_ifaces("  ").is_empty());
    }
}
