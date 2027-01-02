# Changelog

All notable changes to this project are documented here. Entries go under
`[Unreleased]` until a release is cut.

## [Unreleased]

### Added

- **The capture daemon can serve its CAN buses as a FrameLink device.** Off by
  default: `[framelink] enable = true`, `--framelink-enable` or the web UI's
  "Serve FrameLink" turns it on, on tcp 120 (`[framelink] port`,
  `--framelink-port`), with GVRET's host and `allowed_clients`. A host streams
  each bus, with its filters applied and the capture's own timestamps, and
  transmits on active ones. Interfaces count from 0 whatever `bus_offset` is.
  Protocol 5 only. `/v1/status` gains `framelink`, and both apps' manifests
  declare it, off.
- **Reads take a bus.** `inventory` takes `?bus=`, and `payloads` and every
  `/query/*` body take `"bus"`, reading only that bus's frames, and each answer
  echoes the bus back (a query's in its `stats`). Without it every answer is
  unchanged.
- **The app's name is drawn with "TAP" in the accent orange**, in the
  masthead and on the sign-in page, light and dark.
- **The app build scripts read `.env.local` and `.env`** at the repository
  root, bare `KEY=value` lines that never override the environment;
  `.env.example` lists the names.
- **The gateway app captures.** Its image runs the capture daemon beside the
  gateway and Postgres, forwarding over loopback into the `capture` database
  with an ingest key generated in `/data/secrets/ingest-key`. The app now asks
  for host networking, `NET_RAW` and `NET_BIND_SERVICE`, so it installs only
  from a signed source, and declares GVRET on tcp 23: it cannot share a box
  with the server app. The gateway honours that key through
  `WIRETAP_INGEST_KEY` or `WIRETAP_INGEST_KEY_FILE`, an ingest key beside the
  stored ones.
- **The gateway app serves the ApplianceOS console through `wiretap-server-ui`.**
  Given `WIRETAP_SERVER_UI_GATEWAY_SOCKET`, the UI passes `/api/gateway/v1/…`
  to the gateway's `/v1/…`, naming the signed-in caller in
  `Appliance-Identity`, and About lists the gateway. The gateway app's image
  runs the UI on `/run/appliance/app.sock`; the gateway itself now listens on a
  private socket in the 0700 runtime directory and believes only the app's own
  uid there. Its React admin UI stays on 8423.
- **The gateway app's console has the gateway's screens.** Where the UI is
  bundled with a gateway, a Gateway tab holds Databases, Keys, Ingest,
  Daemons, Activity, Log and Health, ported from the React admin UI onto the
  appliance-ui kit; the console signs the caller in. Someone the gateway gives
  only read sees Databases and Health, without their actions. An export streams
  to disk from its one-time link, an import shows its upload's progress, and
  the Log is the gateway's in-memory log, read every 3 s.
- **The web UI offers a light, dark or system colour scheme** beside the
  account in the header and on the sign-in screen, kept per browser. The dark
  scheme's accent is `#fb923c`.
- **Both app images carry a shell's tools**: `bash`, `can-utils` (`candump`,
  `cansend`…), `curl`, `iproute2`, `less`, `procps` and `strace`, for checking
  a bus or a process from a shell in the container.

### Changed

- **Three wslib crates are taken under their new names**, with no change in
  behaviour: `wslib-auth-session` (was `wslib-auth`),
  `wslib-wiretap-gateway-api` (was `wslib-wiretap-gateway`) and
  `wslib-appliance-proxied` (was `wslib-appliance-server`), each 0.1.0. CI
  takes `wslib-appliance-xtask` 0.2.17.
- **The server app's TLS runs on aws-lc-rs** instead of ring, whose rustls
  provider is being deprecated. TLS 1.3 clients that offer the post-quantum
  X25519MLKEM768 key exchange now get it.
- **GVRET is off by default.** The daemon always served it; now it is turned on
  by `[gvret] enable = true`, `--gvret-enable`, or the web UI's "Serve GVRET"
  under Capture, Settings. **After upgrading, SavvyCAN and the WireTAP desktop
  cannot connect until it is on**: add `[gvret]` and `enable = true` to
  `/etc/wiretap-server/wiretap-server.toml`, or turn it on in the UI. Its
  address and `allowed_clients` stay in `[server]`, and both apps' manifests
  declare it off. With it off the daemon captures, forwards and takes device
  push as before; with no gateway either, it starts and warns that frames go
  nowhere.
- **The Capture and Gateway screens share one layout.** A field or an empty
  list standing alone in a section keeps the same space below it as one in a
  form, a note under a table is as wide as a section's blurb, and a Capture
  device's fields, CAN FD tick and Remove line up along the row, its database
  saying "the gateway's" when empty. A catalogue the gateway refuses keeps its
  lines, so a TOML error's caret points at the fault.
- **The Capture screen is split into views**, a pill strip like the Gateway
  tab's (`#capture/<view>`): Overview (the daemon, a line each on devices and
  forwarding linking to their views, and the listeners' clients), Devices,
  Forwarding and Settings. The settings stay one form, saved with one restart;
  the applying notice and the daemon's warnings show above every view.
- **The server, gateway and server app take the wslib releases of the error
  convention**: `wslib-can`, `-can-gvret`, `-file-atomic` 0.2.0,
  `-can-socketcan`, `-serial`, `-service` 0.2.1, `-modbus` 0.3.1,
  `-wiretap-protocol`, `-wiretap-gateway` 0.3.0, `-wiretap-catalogue` 0.6.3,
  `-appliance-server`, `-appliance-https` 0.2.3, `-appliance-config`,
  `-appliance-store` 0.2.0 and `wslib-appliance-xtask` 0.2.12. No wire or
  stored format changes.
- **The server app takes `wslib-appliance-server` and `-https` 0.5.0, `-config`
  0.4.0 and `-store` 0.3.0**, and with the gateway `wslib-appliance-types`
  0.2.0. Everything the web UI logs now comes from `wiretap_server_ui`, so a
  `RUST_LOG` naming a `wslib_…` target misses it. A refused sign-in is in the
  audit log only, no longer in the journal or on the Logs screen. Connections
  closed at shutdown are logged with the listener they were on.
- **A daemon or web UI that cannot run prints why on stderr**, as one line
  with every cause (`wiretap-server: the service ended in error: …`), and
  exits 1; it was a log record. The server takes `wslib-service` 0.3.0, and CI
  `wslib-appliance-xtask` 0.2.15. The lines saying the service is serving or
  stopping are gone.
- **A transmit the CAN bus does not take within a second fails**, and is
  logged as `write failed: timed out`, where it waited for ever and capture on
  that interface stopped with it. The frame is dropped, the interface is not.
- **A serial line another process has open is refused**, whether or not that
  process took it exclusively: at start the daemon exits, saying it is held,
  and after a loss it tries again.
- **The gateway checks an assigned catalogue more strictly**: a serial frame's
  signals, every checksum table, tunnels, UDS frames and a Modbus byte order it
  cannot read are now findings, so a catalogue it took before may be refused.
  One already assigned stays, and the daemon frames as before.
- **Error lines name each cause in turn.** The hint for a refused open or
  listen now comes before the system's reason, as in `cannot open
  /dev/ttyUSB0 (add the user to dialout; …): Permission denied`, a catalogue
  that is not TOML says so before the line at fault, and an unreadable secret
  file is `cannot read <file>: …`.
- **The server and gateway take the latest wslib patch releases**, among them
  `wslib-wiretap-protocol` 0.2.2, `wslib-wiretap-gateway` 0.2.1,
  `wslib-appliance-types` 0.1.7, `wslib-can` 0.1.2 and `wslib-serial` 0.1.3.
- **The server app takes the latest wslib patch releases**,
  `wslib-appliance-server` and `wslib-appliance-https` 0.1.6 and
  `wslib-appliance-xtask` 0.2.7. A gateway export now comes through the
  console plain, holding none of the chassis's encoders while it streams.
- **The registry mirror needs no token.** The gateway image builds without a
  BuildKit secret, `docker compose up --build` without exporting one, and the
  server app's `npm ci` without an `~/.npmrc` entry for the mirror; the
  script that found the token is gone. Forgejo itself still takes
  `CARGO_REGISTRIES_WIRED_SQUARE_TOKEN`.
- **The gateway reads a console's `Appliance-Identity` with
  `wslib-appliance-types`**, the chassis's own parser, in place of its copy,
  and takes the five-minute window for a recently confirmed password from
  `wslib-auth`. A field holding a Unicode format or line-separator character,
  such as a zero-width space, is now refused with a 400, as the chassis refuses
  it.
- **Wrong API keys and ingest tokens are limited per address**, to five in
  fifteen minutes, by `wslib-auth`'s `Attempts`. Past that the gateway answers a
  wrong key with 429 and `Retry-After` on its HTTP API, and refuses and logs it
  as a bad token on its ingest, but a right key always gets in and leaves the
  count alone: behind Docker's proxy every client shares one address. The
  gateway counts its API and its ingest together, in memory, so a restart
  forgets them. The daemon's ingest refuses even the right token past the
  limit, and a right one clears its address's count, so clients behind one NAT
  address can lock each other out for up to 15 minutes.
- **CI and the release build pin `wslib-appliance-xtask` 0.2.5.**
- **The server app is on `wslib-appliance-https` and `-server` 0.1.4,
  `-types` 0.1.7 and `-store` 0.1.3, and in the browser on `appliance-ui`
  0.10.1 and `kit` 0.4.1.** Disabling, enabling or deleting an account on the
  Users screen now asks for the administrator's own password, or a code or a
  passkey while their TOTP is on; a page loaded from an older UI has those
  refused until it reloads. **Upgrading migrates the UI's database one way**:
  an older image refuses it afterwards, so going back needs a copy of `/data`
  (or `/var/lib/wiretap-server-ui`) taken before the upgrade, as ApplianceOS's
  upgrade snapshot is.

- **The server app's browser half is on `appliance-ui` 0.11.0 and `kit`
  0.4.3.** A screen that re-reads itself on a timer stops while its tab is
  hidden, and reads once when it is shown again.
- **The server app's browser half is on `appliance-ui` 0.14.0.** An action
  that needs the administrator's password, a code or a passkey asks for it in
  a dialog.
- **The web UI is set in Ubuntu**, served from the UI itself (regular,
  italic, medium and bold, Latin only) with the Ubuntu Font Licence beside the
  files; monospace is unchanged.

### Fixed

- **Opening the gateway app from the ApplianceOS console shows its admin
  pages.** The console opens `/apps/wiretap-gateway/`, which answered an
  empty 404 that Chrome showed as its own error page; the gateway's base, with
  or without the slash, now redirects to `admin/` under it, as `/` does on
  `:8423`.
- **The server UI's About lists the capture daemon under Subsystems**, with
  the control socket it answers on or why it does not; the card was empty.
- **The gateway app's browser tab says "WireTAP Gateway"**, following the
  branding, where it said "WireTAP Capture".
- **About shows the product's version**, the root workspace's that the
  release tags and the images carry, in place of the UI crate's own 0.1.0.
- **About's Subsystems say the capture daemon and the gateway are running**,
  beside the socket each answers on; one that does not answer still reads
  "Not running" with why.
- **The gateway logs its app socket at the root as "under /"**, where the
  base path was left blank.
- **The web UI's tab and view follow the address's `#<tab>/<view>`** for the
  page's whole life: a typed hash, a link or Back and Forward switch them, and
  choosing one adds a history entry. Only the hash on first load was read. The
  hash always names the view shown: a tab alone, an unknown tab or view, or a
  tab the role is not offered is rewritten in place, so Back never steps
  between two addresses for one screen.
- **The gateway keeps a database's own error text out of its 5xx answers.** A
  503 or 500 now says what could not be done, as in `{"error":"could not query
  the database"}`, where it could name tables or hosts. The cause goes to the
  gateway's log, as the `cause` field of the request's line, without the
  database's `DETAIL`, which can quote the row it refused. Statuses are
  unchanged, a query refused for what it asked still says why, and a database
  that is migrating or being imported still says so. A database password
  that was changed but not saved is answered as `could not save the new
  database password, which is already in force`, with the details in the log.

## [0.1.14] — 2026-10-31

### Changed

- **GVRET accepts clients from loopback only by default.** Anyone who could
  reach port 23 could put frames on every active bus, and GVRET has no
  authentication. A client outside `[server] allowed_clients` (or
  `--allowed-clients`), a list of CIDR ranges, is closed at connect and
  logged once per address. **SavvyCAN or the WireTAP desktop on another
  machine is refused after upgrading until its network is added**, e.g.
  `allowed_clients = ["127.0.0.0/8", "::1/128", "192.168.1.0/24"]`. It can be
  set only in the config file or on the command line, not from the UI, and
  `--check-config` shows it as `gvret clients`. A range with host bits set
  (`192.168.1.5/24`) is refused at start.
- **The WireTAP crates come from the `wired-square` registry**, in place of
  wslib-wiretap-rs `v0.10.2`'s git tag: `wslib-wiretap-protocol`,
  `wslib-wiretap-catalogue`, `wslib-wiretap-gateway`, `wslib-can`,
  `wslib-can-gvret`, `wslib-can-socketcan`, `wslib-serial`, `wslib-modbus` and
  `wslib-checksum`. No wire bytes change. A lost serial line or CAN interface
  is reopened after 1 s, doubling to at most 30 s, where it was every second;
  a new catalogue no longer stamps a Modbus message earlier than one already
  sent; and catalogue errors say "Catalogue".
- **`wiretap-server` runs as a service through `wslib-service`**, which takes
  over its runtime, its signals and what it tells systemd. A stop now has 25 s
  to flush, and a daemon still flushing after that exits non-zero.
  `STOPPING=1` now arrives with `EXTEND_TIMEOUT_USEC` of 30 s. A panic is
  logged with where it happened. Applying the UI's settings still re-executes
  on the same PID and tells systemd nothing.
- **Building the root workspace needs the private `wired-square` Cargo
  registry**, which the `wslib-*` crates come from, and its read token
  (`CARGO_REGISTRIES_WIRED_SQUARE_TOKEN`, or `~/.cargo/credentials.toml`). A
  fork can no longer build it. The gateway image reads the registry's mirror,
  with its token as the BuildKit secret `cargo-mirror-token` (`docker build
  --secret id=cargo-mirror-token,env=CARGO_REGISTRIES_WIRED_SQUARE_MIRROR_TOKEN`);
  `scripts/cargo-mirror-token.sh` finds it, and the compose file passes it.
- **`wiretap-server-ui` is on the `wslib-appliance-*` crates** 0.1.1, from
  chassis v0.12.0, so building `apps/wiretap-server/` needs the `wired-square`
  registry too, and its browser half the registry's npm mirror, for
  `@wired-square/kit` and `@wired-square/appliance-ui`. Its packaging is
  rendered by `wslib-appliance-xtask` 0.2.0. Its TLS and redirect listeners
  are `wslib-http-server`'s, and their log lines read under the target
  `wslib_http_server`, where they were `appliance_https`; the chassis's own
  read under `wslib_appliance_*`. Upgrading signs everybody out once, and a
  password over 1024 bytes is refused. A stop has 22 s to drain, and the
  compose file gives the container 50 s for the UI and the daemon in turn.
- **The build id comes from `wslib-build-id`**, which replaces
  `wiretap-build-id`. Its variable is now `WSLIB_BUILD_ID`, in place of
  `WIRETAP_BUILD_ID`, for the image build arguments too, and a value it is given
  now wins over the checkout's own commit.
  `wiretap-server-ui` takes its build id from `wslib-build-id` too, so its
  variable is `WSLIB_BUILD_ID`, in place of `APPLIANCE_BUILD_ID`.
- **Secrets come from `wslib-secret`**, which replaces the server's own type.
- **The archive's reconnect delay comes from `wslib-backoff`**, on the same
  schedule: 0.5 s doubling to 10 s, restarting once the gateway connects.
- **The gateway's logging comes from `wslib-telemetry`, and
  `GET /v1/admin/logs` answers its `LogSnapshot`**: `{started_at, records:
  [{seq, at, level: "info", target, message, fields: [["database", "x"]]}],
  log_file}`, oldest first with `seq` from 1, where it was `{records: [{seq,
  ts, level: "INFO", target, message, fields: "database=x"}], capacity}`,
  newest first with `seq` from 0. `?level=` (in either case) and `?limit=`
  still apply. The ring holds the last 1000 records from the gateway's own
  crates, and `WIRETAP_LOG_BUFFER` is gone. Stdout is coloured only on a
  terminal, and a `RUST_LOG` that does not parse is now warned about rather
  than silently replaced by the default.
- **The gateway logs `tokio_postgres`'s records when `RUST_LOG` asks for
  them** (`RUST_LOG=tokio_postgres=debug,wiretap_backend=info`), through
  `wslib-telemetry` 0.1.9's `log` bridge; they were dropped. The ring still
  keeps only the gateway's own.
- **`wiretap-server-ui`'s logging comes from `wslib-telemetry`**, through the
  chassis, so a `RUST_LOG` that does not parse is warned about too.
- **The capture daemon's logging comes from `wslib-telemetry`**, without its
  regex engine. Its stderr lines no longer carry colour escape codes, which the
  journal stored literally. A `RUST_LOG` of target and level directives
  (`wiretap_server::archive=debug,info`) now replaces `--log-level` and
  `[logging] level` for that run; one that does not parse is warned about, and
  the configured level applies.
- **The minimum Rust is 1.88**, from 1.85.
- **The capture daemon's unit is `Type=notify`, with `WatchdogSec=30s`.**
  `systemctl start` now returns once the archives, the devices and the
  listeners are up, and fails when the daemon refuses to start. The daemon
  pings the watchdog every 15 s and is restarted if it misses 30 s of pings.
  A device it is still waiting for does not hold the start.
- **The capture daemon's catalogue cache is written durably and owner-only.**
  `<state dir>/catalogs/<sha>.toml` and `assignments.json` are synced, with
  their directory, before they replace what was there, and are `0600`, where
  they were `0644`.
- **Both workspaces' dependency versions are the lowest they build and pass
  their tests with**, raised where `wslib-*` needs more or an older release
  falls short: `wslib-secret` 0.1.1, for example, is the first that keeps a
  secret out of a config type error. `scripts/ci-local.sh minimal-versions`
  checks them with `cargo +nightly update -Z direct-minimal-versions`, on a
  copy of the tree.

### Removed

- **The Raspberry Pi card image and `wiretap-appliance`**, the `appliance/`
  workspace, with its CI jobs. A Pi runs `wiretap-server` from the `.deb`, or
  as the ApplianceOS app.

### Fixed

- **On Debian 12 a daemon that fails to start retries every 15 s, not every
  5 s.** bookworm's systemd 252 ignores `RestartSteps` and
  `RestartMaxDelaySec`, so the unit's first delay is now 15 s; systemd 254 and
  later still back off to 60 s from there.

## [0.1.13] — 2026-10-16

Export and import a capture database, rotate the gateway's secrets, and keep
the gateway's own database free of captures. **Every capture server must name
its database before the gateway is upgraded.**

### Added

- **Export a capture database**, whole or a window `[from, to)`, as an archive
  (`.wtar`, [docs/archive.md](docs/archive.md)): a magic and format version,
  then a gzip stream of a JSON manifest and each table's rows as PostgreSQL
  binary COPY, read from one `REPEATABLE READ` snapshot while ingest carries
  on. `GET /v1/databases/{db}/export/estimate` gives the database's bounds and
  an estimate of a window; `POST /v1/databases/{db}/export` answers a
  single-use link, good for 60 s, that the browser downloads from without a
  key. A million frames export in under a second to 7.5 MB.
- **Import an archive** as a new database (`POST /v1/databases/{db}/import`),
  or in place of one (`?replace=true`, which behind a console needs a recently
  confirmed password). It loads into a staging database, checks it, rebuilds
  its rollup and compresses its older chunks, then renames it into place or
  swaps it with the old one in one transaction. A failed import changes
  nothing. During a replace the database refuses reads and holds its ingest,
  which lands in the new one after the swap; a windowed archive leaves only its
  window. A gateway stopped partway drops `__import_*` and `__old_*` databases
  at its next start. Only an archive at the gateway's own capture schema is
  taken.
- **Behind an ApplianceOS console, issuing or destroying a credential needs a
  recent password.** Creating, rotating or revoking a key, and rotating either
  secret, is refused (403, `this needs the password confirmed in the last 5
  minutes`) unless the console's `reauth=` is within its five-minute window.
  Keys on :8423 are not asked.
- **Rotate the database password and the admin key** from the admin UI's Keys
  tab (Secrets), `POST /v1/admin/secrets/{db-password|admin-key}/rotate`, or
  `wiretap-backend rotate db-password|admin-key`, which asks the running gateway
  over its own listener. The new value is shown once, in full. The password is
  set with `ALTER ROLE CURRENT_USER` from a SCRAM verifier computed by the
  gateway, so no superuser is needed and the plaintext never reaches the
  server's log; open connections stay up, and ingest carries on. The gateway app
  image saves both in `/data/secrets`, through the new `WIRETAP_PG_PASSWORD_FILE`
  and `WIRETAP_ADMIN_KEY_FILE`, and a crash between the change and the save is
  put right at the next start. A compose deploy keeps them in its env, so a new
  password must be copied into `.env` before the next restart. A new admin key
  is kept across restarts in `wiretap_meta.bootstrap_keys`, and the old one
  stays dead even if the gateway restarts with it; until `.env` has the new one,
  the gateway warns at start and the Secrets section says so. A
  `WIRETAP_ADMIN_KEY` the gateway has never seen is a break-glass reset.
- **Each API key has a ⋮ menu**: Edit… (its name and database pin, through
  `PATCH /v1/admin/keys/{id}`; the role stays), Rotate… (`POST
  /v1/admin/keys/{id}/rotate`: a new value for the same key, shown once), Disable
  or Enable, and Revoke….
- **Confirmations are an in-page dialog**, not the browser's `confirm()`: the
  button names the act, and a refusal stays in the dialog. The ⋮ menu opens in
  the top layer (no longer clipped by a table), flips above near the bottom of
  the window, takes Home and End, and says why an item is unavailable.
- **Each database has a ⋮ menu** on the Databases tab: Export… (whole, the last
  24 hours, 7 or 30 days, a calendar day or month, or a custom range, all within
  the database's own bounds, with an estimate before it starts), Import
  (replace)… and Delete…. **Import…** beside Create makes a new database from an
  archive. An upload shows its progress, the dialog shows what the archive
  holds before it is sent, and replacing with a windowed archive says the
  database will hold only that window.

### Changed

- **`WIRETAP_DEFAULT_DB` (`wiretap`) is the gateway's own database, and takes
  no captures.** It holds the keys and catalogues only: it is not listed, every
  route naming a database refuses it (403), and so do create, delete, migrate,
  export, import and ingest. A fresh install creates it without the capture
  schema. **An ingest client must name its database** unless its key is pinned
  to one: a HELLO naming none was taken into `wiretap` and is now refused as a
  bad database (status 3), and the capture server's log says why. Capture rows
  an older gateway put in `wiretap` are left alone and no longer served; each
  start logs how many. Before upgrading, count them and set every daemon's
  `[forward] database` (see the gateway README). `/v1/health`'s `schema` is
  `unknown` until a capture database exists.
- **Deleting a database behind a console needs a recently confirmed password**,
  as issuing or destroying a credential does.
- **Revoke and Restore are now Disable and Enable**, at
  `/v1/admin/keys/{id}/disable` and `/enable`, and a key's `revoked` is now
  `disabled`; the column is renamed in place on start. **Revoke** now deletes a
  key for good, as Delete did.
- **The Logging tab redacts the credentials it can recognise.** A field named
  like one (`password`, `secret`, `token`, `*_key`, `*_hash`, …) is captured as
  `[redacted]`, and a URL's `user:password@` as `redacted@`. stdout is
  unchanged.
- **The capture daemon's UI is on chassis v0.12.0**, from v0.8.0. Standalone,
  an account can add TOTP with recovery codes and passkeys, and a password
  sign-in with TOTP on asks for a code next. Accounts is now Users, offered to
  every role: Passkeys, Password and 2FA for your own account, and Accounts for
  an administrator, whose changes to an account ask for their own password, or
  a code or a passkey, again. A password reset clears the account's second
  factors. The masthead's change-password button is gone; Password on Users
  replaces it.

## [0.1.12] — 2026-10-15

Fixes v0.1.11's Migrate now to v5 on a large Modbus archive. The capture server
is unchanged.

### Fixed

- **Migrate now to v5 no longer stops at TimescaleDB's decompression limit.**
  On v0.1.11 it failed on an archive whose compressed chunks held more than
  100 000 Modbus rows each. Re-running it now resumes where it stopped.

## [0.1.11] — 2026-10-15

Modbus RTU rows are stored as `modbus_rtu`, the WireTAP desktop's own tag, in
schema v5, on wslib-wiretap-rs `v0.10.2`. **Every archive waits for Migrate now
to v5**, which rewrites only its Modbus rows. The gateway serves under a base
path with a real health check, the capture daemon takes settings from a UI
beneath its own, and **a config file that names no device at all now captures
`can0`**. The ApplianceOS apps are built by a release but not yet published.

### Added

- **The gateway serves under a base path.** `WIRETAP_BASE_PATH` (e.g.
  `/apps/wiretap-gateway`) moves every HTTP route under it, the admin UI
  included; unset, nothing moves. The admin UI now finds the API from its own
  address. `GET /healthz` answers 200 only while Postgres is reachable.
- **The gateway as an ApplianceOS app.** `apps/wiretap-gateway/make-image.sh`
  builds one image per architecture holding the gateway and its own Postgres 16
  with TimescaleDB 2.29.2, kept under the app's `/data` volume. It runs as any
  uid in group 0 with no capabilities, generates its Postgres password and
  admin key on first start, and stops the gateway before the database. It
  declares `sockets.app` and serves the console on `/run/appliance/app.sock`
  under `/apps/wiretap-gateway`, so the admin UI opens from the console with
  no key.
- **The capture daemon as an ApplianceOS app and a Docker image.**
  `apps/wiretap-server/make-image.sh` builds one image per architecture with
  `wiretap-server` and `wiretap-server-ui` under one supervisor: if either
  exits the container exits 1, and a stop takes the UI down first. It runs as
  any uid in group 0 on host networking, the daemon binding port 23 through
  file capabilities (`NET_RAW`, `NET_BIND_SERVICE`; `no-new-privileges` must
  be off). Its state is under `/data`, and the control sockets are in a
  directory only the running uid may enter. With ApplianceOS's socket
  directory mounted the UI serves the console on `app.sock` under
  `/apps/wiretap-server/`, and otherwise its own HTTPS on 8443. The manifest
  declares GVRET on tcp 23, on, and the device-push listener on tcp 9324, off,
  clear of the gateway app's 9323; the image's config file pins that port.
- **A signed source for the ApplianceOS apps.** `apps/make-source.sh pack`
  writes the archive an ApplianceOS console installs from: an `index.json`
  listing both apps on both architectures, each manifest pinned to the digest
  the box loads its image as, and the images. `sign` adds the index's detached
  CMS signature from a Code Signing certificate and key passed in, and
  `test-keys` makes a throwaway root and leaf. The source is named `wiretap`.
- **The gateway answers an ApplianceOS console.** With `WIRETAP_APP_SOCKET`
  set it also serves on that Unix socket, under `WIRETAP_APP_BASE_PATH`, and a
  request there from `WIRETAP_CONSOLE_UID` (0 by default) is the user the
  console's `Appliance-Identity` header names: a console admin is a gateway
  admin, and a viewer or operator reads. The admin UI asks the new
  `GET /v1/whoami` and, behind the console, asks for no key. The access log
  names a console user as `user=` where it names a key as `key=`. The TCP
  listeners, their base path and their keys are unchanged.
- **A compose file for the capture daemon on Docker**,
  `apps/wiretap-server/docker-compose.yml`: host networking, `NET_RAW` and
  `NET_BIND_SERVICE` over `cap_drop: [ALL]`, a named volume on `/data`, and the
  standalone UI with browser onboarding.
- **`apps/check-source.sh` checks a source with ApplianceOS's own code.** It
  signs the archive with throwaway keys and runs a test inside a copy of an
  ApplianceOS checkout's console that reads, verifies, uploads, installs and
  fetches it, and refuses a tampered index, another root and a leaf not for
  code signing.
- **The capture daemon takes settings from a UI, beneath the admin's.** A
  UI's settings live in `$STATE_DIRECTORY/ui.toml` (or `--ui-config`), below
  the config file and the flags, and an environment variable's secret beats
  them too. Only the devices (CAN, always passive), the gateway and its key,
  database and batching, the ingest listener's enable, port and token, and the
  log level can be set there. `--check-config` lists each of these with its
  source (`default`, `ui`, `file`, `env` or `flag`). A `ui.toml` that cannot
  be read, or that would stop the start, is ignored with a warning.
- **A control socket for that UI.** HTTP/JSON on
  `$RUNTIME_DIRECTORY/control.sock` (or `--control-socket`), 0660 in the
  daemon's group, with no other authentication. `GET /v1/status` reports the
  devices, the forward link, the ingest and GVRET clients, and whether a
  change is being applied;
  `GET /v1/settings` each setting a UI may change, its source and whether it is
  pinned, never a secret; `PUT /v1/settings` refuses an empty change,
  validates one as a start would, writes `ui.toml`, shuts down as on
  `SIGTERM` and executes the daemon again on the same PID, or exits 75 for the
  supervisor if it cannot. The packaged unit adds `RuntimeDirectory=` and
  `SuccessExitStatus=75`.
- **A web UI for the capture daemon, `wiretap-server-ui`**, in its own
  workspace, `apps/wiretap-server/`, on the private chassis v0.8.0. It shows
  the devices, the forward link and its cache, and the device-push and GVRET
  clients, and changes the settings a UI may change, each pinned one shown as
  fixed with where. It reaches the daemon only through the control socket
  (`--daemon-socket`, `/run/wiretap-server/control.sock` by default). One
  binary serves its own HTTPS and accounts, or, with
  `WIRETAP_SERVER_UI_APP_SOCKET` and `_CONSOLE_UID` set, an ApplianceOS
  console's proxy. Anyone signed in reads; only an admin changes, and a
  change is answered once the daemon has restarted on it.
- **`wiretap-server-ui` as a package**, depending on `wiretap-server`, which
  is unchanged. The chassis renders it from `apps/wiretap-server/appliance.toml`.
  It runs as its own user in its own group, with the daemon's group added by
  its unit alone, so its control socket is root's; it serves HTTPS on 8443 and
  keeps its accounts in `/var/lib/wiretap-server-ui` until a purge.
  `apps/wiretap-server/tests/deb-lifecycle.sh` installs, upgrades, removes and
  purges the pair.
- **A release builds the ApplianceOS apps**: both apps' tarballs for both
  architectures, and the unsigned source archive with its `index.json` and
  checksums, as workflow artefacts. Signing stays a maintainer's step
  (`apps/README.md`).

### Changed

- **The capture daemon's config file is optional, and the shipped one sets
  nothing.** A `-C` naming a missing file starts on the defaults and says so;
  an unreadable or invalid one still stops the start. With no device named by
  the file, `-i` or the UI, `can0` is captured, where a file naming none used
  to capture nothing: a file that wants no CAN says `iface = ""`. The
  installed `wiretap-server.toml` has every key commented out, so a fresh
  install pins nothing. An existing `/etc` file is left as it is.
- **The gateway image's health check asks `/healthz`** under
  `WIRETAP_BASE_PATH`, so the container is unhealthy while Postgres is
  unreachable. It asked `/v1/health` at the root, which answers 200 regardless.
- **A migration's progress is easier to read.** Time taken shows as `2h 33m
  20s`, the time left as a badge beside it, and the chunk count beside the
  phase. The banner counts the databases waiting and offers one Fix button.
- **A card also answers on `wiretap.local`, and its console login screen shows
  how to reach it**, from the appliance chassis `v0.1.4`.
- **The card image installs `wiretap-server` through the chassis's `extra_debs`**
  instead of a substage of its own. `scripts/stage-wiretap-server.sh` now copies
  the package to `appliance/target/debian/extra/`.
- **wslib-wiretap-rs moves from `v0.1.2` to `v0.10.2`.** `/frames` rows carry
  `crc_valid` for Modbus. `/inventory` answers `truncated: false` and does not
  honour `limit` yet. Assigning a catalogue now refuses the `cobs` and
  `length_prefixed` encodings, and a serial header field that sets both `mask`
  and `start_byte`.
- **Modbus RTU rows are stored as `modbus_rtu`**, the desktop's own capture
  store's tag, in schema v5. The API still takes `?protocol=modbus`. **Every
  archive needs Migrate now to v5**; it rewrites only the Modbus rows and
  relabels the rollup in place.

## [0.1.10] — 2026-10-06

CAN remote frames, BRS and ESI are archived and served, in schema v4, which
packs a frame's flags into one column. **A gateway no longer migrates on
start**: each archive waits, buffering its capture servers' ingest and refusing
reads, until it is migrated from the Databases page, with progress. On a large
archive that takes hours. The Raspberry Pi appliance arrives, and the package
brings CAN adapters up and waits for a missing device. **Upgrade every gateway
before any desktop that sends the new import body.**

### Added

- **The card image carries a local gateway, switched off.** Docker, and
  `wiretap-gateway.service` running `wiretap-backend` and TimescaleDB from a
  compose file with pinned images, pulled on first start. It refuses to start
  until storage is mounted at `/srv/wiretap-gateway`, and dockerd stays out of
  the boot until it is used. `appliance/README.md` has the steps to enable it.
- **The package brings CAN interfaces up.** `wiretap-can@<interface>.service`
  configures one from `/etc/wiretap-server/can.d/<interface>.conf`: bitrate,
  CAN FD's data bitrate, a 65536-frame transmit queue and bus-off recovery,
  ahead of the daemon. A candleLight or CANable adapter with a conf comes up
  when plugged in; a HAT is enabled once. Nothing comes up without a conf. It
  replaces the `can-interface.service` example, and a unit made from that is
  left alone.
- **`wiretap-appliance`, the Raspberry Pi appliance's web daemon.** A cargo
  workspace of its own under `appliance/`, built on the private Wired Square
  appliance chassis: HTTPS with its own certificate, first-account
  onboarding, accounts, the host, network, SSH, certificate, backup and log
  screens, and an About page naming the installed `wiretap-server`'s version.
  A backup carries `/etc/wiretap-server/`, and a factory reset removes its
  gateway token and CAN settings and puts the packaged configuration back. It
  packages as `wiretap-appliance_*_arm64.deb`, and its scaffold builds the
  card image. The root workspace, its release and a fork build without the
  chassis.
- **The card image installs `wiretap-server`** and `can-utils`, through the
  image's own `10-wiretap` substage. `appliance/scripts/stage-wiretap-server.sh`
  copies the arm64 package in before a build. The image's build now fails if
  the daemon is not installed and enabled, is marked for autoremoval, ships
  with a CAN interface configured or a CAN HAT overlay in `config.txt`, or a
  radio's driver is blacklisted.
- **CAN remote frames are archived**, with the length code they request as
  `dlc` and no data, where the daemon used to drop them. A GVRET client and the
  Test Pattern responder still never see one, and `--echo-console` tags it `R`.
- **Migrate a database when you choose.** The Databases page's **Migrate
  now**, or `POST /v1/databases/{db}/migrate`, migrates one database in the
  background while the others serve, and a banner names every database
  waiting. The page
  shows the phase, chunks done of the total, rows converted, the chunk it is
  on, the time so far and an estimate of what is left; a failed run shows its
  error and the chunk it stopped at, and resumes from there. A database
  migrated by hand is served on its next request, without a restart.
- **Ingest is buffered while a database migrates.** A batch for a database
  behind or migrating is acknowledged into `capture_frame_pending` and moved
  into `capture_frame` before the database serves again, after a crash too.
  Only reads are refused meanwhile, and a capture import, which answers 409
  until the database is migrated. Databases migrate independently, and one
  cannot be deleted while it migrates.
- **The archive keeps a CAN FD frame's BRS and ESI.** `/frames` serves
  `is_rtr`, `is_brs` and `is_esi` beside `is_fd`. The analytical queries,
  `payloads`, `inventory` and the hourly rollup leave remote frames out.

### Changed

- **A gateway no longer migrates archives on start; each database behind waits
  for Migrate now.** It refuses reads and buffers ingest until then.
  `WIRETAP_AUTO_MIGRATE` now defaults to `false`; set it to `true` for the old
  behaviour. A new database is still created at the current schema.
- **A capture import's body is versioned, and keeps RTR, BRS and ESI.** It
  starts with a `WTIM` header and version 2, and its records carry the CAN
  flags, stored as ingest stores them. An older desktop's body is refused
  with a 400 saying so. **Upgrade every gateway before a desktop that sends
  version 2**: an older gateway misreads it silently.
- **Schema v4: a frame's flags are one `flags` column.** `extended`, `is_fd`
  and `dir` are packed into it and dropped; `can_frame` and its byte views
  still serve them by name. Migrating an archive rewrites every chunk and
  rebuilds the rollup, and the archive refuses reads while it runs: time it on
  a copy first. A plain INSERT through `can_frame` no longer works;
  `ingest_can_frame` does.
- **Built on `wslib-wiretap-rs` v0.1.2**, the WireTAP libraries' new home
  (`v0.1.0`, restarted from `wiretap-lib-rs` v0.25.1, then the ingest
  protocol's server close, waiting for a missing device, CAN's RTR, BRS
  and ESI flags, and the versioned import body).
- **Clearing an unassigned interface answers 204, not 404.** `DELETE
  /v1/admin/assignments` is idempotent; a clear whose `expected` no longer
  matches still answers 409 with `current` null.
- **`wiretap-appliance` is built on chassis `v0.1.1`**, from its new home
  `wslib-appliance-rs` (the old `v0.16.1`, then a patch: a refused radio
  switch puts its tickbox back, and the fallback errors no longer say "the
  appliance"). `appliance.toml` declares the card's package as
  `[targets.image]`, the package builds with
  `make-deb.sh --target image` into `target/debian/image/`, and a daemon run
  by hand needs `WIRETAP_APPLIANCE_PRIVILEGE=host-admin` and
  `WIRETAP_APPLIANCE_ONBOARDING=browser` for the host screens and the
  first-account screen.

### Fixed

- **`--check-config` run without `STATE_DIRECTORY` says where it looked for
  the gateway's catalogue assignments.** It read them from a directory the
  packaged unit never uses and reported the `/etc` catalogue without saying
  so; each line's catalogue row now names the directory and that the unit
  sets `STATE_DIRECTORY` instead, as the disk cache row already did.
- **A CAN interface or serial device missing at startup is waited for.** The
  daemon logs one WARN, "waiting for can0", runs its other devices, and opens
  the missing one when it appears, telling GVRET clients its bitrate. It used
  to exit, and the unit restarted it every five seconds; a start that still
  fails now restarts once a minute.
- **`wiretap-can@` brings up a gs_usb adapter**, such as a candleLight
  CANable, that cannot restart from bus-off. When the kernel refuses
  `restart-ms`, `can-up` says so and sets the interface up without it.
- **A catalogue reassignment is no longer logged on the daemon as an
  outage.** The gateway closes the session with a `CLOSE` naming the
  reassignment, and the daemon logs it at INFO and reconnects at once, where
  it logged a write error and "database unavailable" and backed off. A batch
  the gateway had not acknowledged is cached and sent first.

## [0.1.9] — 2026-10-03

A catalogue can be assigned to a capture daemon's serial line at the gateway,
from the admin UI's Daemons tab or its admin API. The daemon pulls it, checks
it, caches it and frames with it live, and reports back what each line is
framing with, so nothing needs copying onto the appliance. **Upgrade the
gateway first**: its first start adds tables to `wiretap_meta` in the default
database. No capture schema change.

### Added

- **The daemon names itself to the gateway.** `[forward] daemon_id`, the
  host's short name lowercased when absent, is sent in a v3 `HELLO` on every
  forward, with the devices whose records that database carries. An id the
  gateway would refuse stops the server from starting, naming the key, and
  `--check-config` shows it. A gateway that refuses v3 naming v2 is spoken to
  with v2 from then on, logged once, except by a database that takes raw
  chunks, which keeps failing until the gateway is upgraded. The forwarder no
  longer chooses v2 or v3 by whether raw serial is forwarded.

- **The gateway assigns catalogues.** Catalogue blobs, assignments by daemon
  id and interface, their history, and the devices each daemon last named
  live in `wiretap_meta` in the default database, created at startup. A named
  v3 `HELLO` records its devices and is answered with their assignments, and
  `CATALOG_GET` serves a blob exactly as assigned, named by its Git blob
  SHA-1. A failure of the meta database at `HELLO` costs the daemon its
  assignments, not its session. An assignment is checked as the daemon checks
  a catalogue in `/etc`. Changing one closes that daemon's sessions whose
  `HELLO` named the interface, so they reconnect to it. The admin API below
  assigns them.

- **The daemon frames with the gateway's catalogue.** Before a forward's first
  batch, it fetches each catalogue assigned to the serial lines that database
  frames, checks the blob against its SHA-1, and keeps it in
  `<state dir>/catalogs/`, with the assignments in
  `<state dir>/assignments.json`. The line's tap switches to it at the next
  read, logging the change. A line frames with the gateway's catalogue, else
  the `catalog` in `/etc`, else none, and a restart with the gateway down
  frames from what was kept. A catalogue that cannot be fetched, checked or
  parsed is logged and the line keeps what it had. `--check-config` shows each
  line's catalogue and where it came from.

- **The daemon reports what each device frames with.** After its pulls, and
  again ahead of the next batch or `PING` whenever a line's catalogue or
  refusal changes, a v3 forward sends a `CATALOG_STATUS`: every bus its
  `HELLO` named, as the gateway's catalogue, the `/etc` one or none, by Git
  blob SHA-1, with the assigned blob it last refused for that line and why.
  The gateway keeps the latest per daemon and interface in
  `wiretap_meta.daemon_active`, whose `since` moves only when the catalogue
  does. A v2 session sends none.

- **The admin API assigns catalogues.** `GET /v1/admin/daemons` lists each
  daemon's devices, with what is assigned and what the daemon reports it
  frames with, including interfaces assigned but never seen.
  `PUT /v1/admin/assignments` stores a catalogue byte for byte and answers 400
  with the findings of `wiretap_catalog::validate` or of the daemon's own
  check; `DELETE` clears one, 404 when there is nothing to clear. Both take
  `expected`, and answer 409 naming what is assigned now when it does not
  match. `GET /v1/admin/catalogs/{sha}` serves a stored catalogue. Admin role.

- **The admin UI has a Daemons tab.** Each daemon's devices, with their bus,
  database and when last seen, the catalogue assigned and whether it is
  applied, pending or refused. A `.toml` file is uploaded as it is on disk;
  a refusal shows its findings, and a concurrent change shows what won.

### Changed

- **Built on `wiretap-lib-rs` v0.25.0**, which adds `CATALOG_STATUS` to the
  ingest protocol and the admin API's types to `wiretap-gateway`.

## [0.1.8] — 2026-10-03

A serial line can be captured raw, framed, or both, and the raw stream can land
in a database of its own. Framed stays the default, so nothing changes until a
device opts in. No schema change. **Upgrade the gateway first**: a `0.1.7`
gateway takes the v3 session but refuses its raw chunks.

### Added

- **A serial line can be captured raw.** A serial `[[device]]` takes
  `capture = "framed"`, `"raw"` or `"both"`, `"framed"` when absent, and
  `raw_database`, which defaults to the device's `database`. `framing` is
  required unless the capture is raw only. The server refuses to start on a
  `raw_database` without raw capture, a `catalog` with raw capture only, either
  key on a CAN device, or a `raw_database` name the gateway would refuse.
  `--check-config` shows each of a serial device's streams with its database.
- **The raw tap.** Each read off a line is archived as it came, in chunks of
  up to 256 bytes, each stamped when its last byte arrived: the read's clock
  less the wire time of the bytes after it. Every chunk of a read carries the
  read's number, counted from each open of the line. A raw-only line frames
  nothing. Raw chunks go to the pipeline of their own database. The forwarder
  speaks ingest v3 only to a database some device's raw chunks land in, and v2
  everywhere else, so enabling the ingest listener changes no protocol version.
  `--echo-console` shows a chunk as `#<read> R [<length>] <bytes>`.

### Changed

- **The daemon's listener relays raw serial and its cache keeps it.** A raw
  serial record from a pusher is relayed when a device here sends raw serial to
  the default database, which the listener feeds. Otherwise the batch is still
  refused as malformed, with a warning saying why. The disk cache holds raw
  chunks through a gateway outage.
- **The gateway stores raw serial.** A raw serial record becomes a
  `capture_frame` row with `protocol = 'serial'`, `id = 0`, `dlc` the chunk's
  length, and the CAN and Modbus columns NULL, where the batch was refused as
  malformed. No schema change.

## [0.1.7] — 2026-10-03

The gateway and the capture daemon's listener speak ingest protocol v3, the
groundwork for assigning catalogues to devices and for raw serial capture, and
the gateway no longer takes v1. A GVRET transmit waits for room on the bus
rather than being refused. No schema change; upgrade the gateway first.

### Changed

- **Ingest protocol v3 is accepted, and v1 is refused.** Built on
  `wiretap-lib-rs` v0.24.0. The gateway and the daemon's listener take versions
  2 and 3. The gateway's one-release tolerance of v1 is over, so a v1 client is
  refused, naming v3. A v3 `HELLO` gets no catalogue assignments, a
  `CATALOG_GET` is answered unknown, and a batch holding a raw serial record is
  refused as malformed, until catalogue assignment and raw capture are built.
  The daemon still forwards with v2, so it keeps working against a gateway that
  has not been upgraded.
- **A catalogue whose `meta.name` is not a string is refused as such**, rather
  than as an empty name.

### Fixed

- **A GVRET transmit waits for room in the interface's send queue** instead of
  being refused while it is full, and a CAN frame ready to be read now goes
  ahead of the next send, so a run of transmits no longer holds back capture.
- **A forwarding key too long for a `HELLO` fails to connect**, naming the
  length, rather than being sent with its length byte wrapped.

## [0.1.6] — 2026-09-29

The capture daemon reads a line's catalogue for its Modbus RTU rules alone,
about 290 KB smaller, and no longer answers an extended frame as a Test Pattern
request. No gateway or schema change.

### Changed

- **Built on `wiretap-lib-rs` v0.20.2**, which takes the id width when
  recognising a Test Pattern frame and leaves the wire format alone.
- **A line's catalogue is read for its Modbus RTU rules and name only**, which
  makes the musl binary about 290 KB smaller. A catalogue's other sections,
  such as its frames, `meta.version` and endianness, are no longer checked at
  startup.

### Fixed

- **An extended frame whose id falls in the Test Pattern range is no longer
  answered.** A 29-bit frame numerically inside the 11-bit ranges, such as
  extended `0x7E5`, was taken for a Test Pattern frame, and during a run was
  echoed as a sweep request. The 11-bit ids are now matched on standard frames
  only.
- **A catalogue with an empty `meta.name` is refused at startup**, as one
  with no name at all already was, rather than listed nameless.

## [0.1.5] — 2026-09-29

A batch the gateway refuses for its contents is set aside rather than resent
for ever; a batch half-delivered is not stored twice; and the gateway tells
"not yet" from "never" at HELLO, retries a database that failed its schema
check, and gives up on a PostgreSQL that never answers. No schema change.

### Added

- **The admin UI's Ingest tab shows each device's protocol version**, from
  `protocol_version` on each entry of `GET /v1/admin/ingest-sessions`: the
  version the device's HELLO spoke.

### Changed

- **A serial device's `parity` is read in any case**, so `"Even"` is taken
  where only `"even"` was. Anything but none, even or odd is still refused.
- **A query that fails in the database answers 503, not 400.** `time-bounds`,
  `inventory`, `frames`, `payloads`, `events`, the `query/*` endpoints and
  `activity` now return 503 when PostgreSQL fails, as they already did when no
  connection could be had. The message is unchanged. A value PostgreSQL
  cannot take, such as an unparseable `start`, is still 400, as are a
  cancelled query and a backend the key may not signal.
- **A capture import that fails in the database answers 503, not 400.** Rows
  PostgreSQL refuses with a data exception or integrity violation (SQLSTATE
  class 22 or 23) are still 400.
- **Built on `wiretap-lib-rs` v0.19.12**, which adds ingest and import helpers
  and leaves the wire format alone. The ingest spec in the .deb names them.
  The HTTP API's types now come from its `wiretap-gateway`: responses carry
  the same fields and values, though some list their keys in another order.
- **`smoke_test.sh` takes all four arguments or none of its checks run.** It
  no longer falls back to the dev stack's addresses, and prints its usage
  instead.
- **A HELLO the gateway cannot serve yet answers "unavailable", not "bad
  database".** A PostgreSQL outage, or a schema check or migration in
  progress, now refuses the HELLO with status 4, which a client backs off and
  retries. Status 3 is left for an invalid database name, or a database that
  does not exist while auto-create is off. The capture server's log says the
  gateway's database is not available yet.

### Fixed

- **The capture server checks that an ACK is for the batch it sent.** One
  carrying another batch's sequence number was taken as this batch's answer;
  it now fails the exchange, and the batch is cached and retried. A
  "malformed" answer for sequence 0, which the gateway gives a batch it
  cannot read one from, is handled as before.
- **The Ingest view no longer lists sessions that have gone.** A device that
  sent a second HELLO, or whose connection failed mid-reply, left its entry
  behind until the gateway restarted.
- **`GET /v1/databases` no longer holds a connection open to every capture
  database.** Its rollup probe left one idle for as long as the gateway ran;
  it now connects for the probe and closes the connection after it.
- **A connection to a PostgreSQL that never answers gives up after 10
  seconds.** A server that accepted the connection but stayed silent, or an
  address that dropped packets, held a request, a HELLO or the schema sweep
  for as long as it lasted, and a database showed `migrating` all the while.
- **A database that failed its schema check is tried again.** One that failed
  while PostgreSQL was down, as when the gateway starts first after a reboot,
  refused reads and writes until a restart. With `WIRETAP_AUTO_MIGRATE` on, a
  request now retries it once 30 seconds have passed since the failure.
- **A batch PostgreSQL refuses no longer blocks the forward link.** The
  gateway answered every failed write "overloaded", so a batch refused for
  its contents, such as a timestamp out of range, was cached and resent for
  ever, and nothing behind it got through. The gateway now answers
  "malformed" to a data exception or integrity violation (SQLSTATE class 22
  or 23), and the capture server keeps such a batch beside its disk cache
  (`cache.dead-letter.db` by default), in the cache's own format, and carries
  on. If that file cannot be written, the batch is cached and retried as
  before.
- **A forwarded batch the gateway took only part of is not stored twice.** A
  batch sent in several pieces that failed partway, from the queue or from the
  disk cache, was cached and resent whole, so the gateway stored the pieces it
  had already acknowledged a second time. Only the pieces it did not take are
  now kept to send again.
- **A pool is no longer kept for a database whose migration has just
  started.** One cached in that moment kept serving reads and ingest through
  the migration.

## [0.1.4] — 2026-09-29

The capture daemon reads CAN and serial lines through `wiretap-lib-rs`, frames
a Modbus line the same whatever its reads return, and loses nothing at
shutdown; the gateway refuses an engine too old to migrate on. No schema
change.

### Added

- **The gateway serves a CAN payload's length in bytes beside its `dlc`**:
  `len` on each frame from `frames`, and `max_len` beside `max_dlc` on each
  `inventory` entry. `dlc` is unchanged: for CAN it is the length code, so a
  12-byte FD frame is 9, and for Modbus the byte count. `max_len` is read
  from `max_dlc` through the FD table, so the schema needs no migration.
- **A `modbus-rtu` serial device takes an optional `catalog`**: the path of a
  catalogue whose `[meta.modbus.function_code.<code>]` tables declare the
  line's vendor codes and their lengths. Those messages are framed at the
  declared length, where the CRC search could stop short; other codes are
  still searched. The package ships `sungrow-rs485.catalog.toml` as an
  example: on the trial line's capture it cuts no message of its three codes
  short, and frames 99.995% of the bytes, up from 99.975%. The file is
  validated and read once, at startup, and a finding stops the server,
  naming the key. The path must be absolute, with no `.` or `..`, and outside
  `/home`, `/root`, `/run/user`, `/tmp` and `/var/tmp`, which the unit hides.
  `--check-config` and the startup log name each device's catalogue.

### Changed

- **The serial tap is `wiretap-lib-rs`'s `RtuTap`**, which the
  server's own tap moved into. Stamps are unchanged, except after a reopen
  that follows a backward clock step mid-message: they now hold the newest
  clock of any earlier read, not the last read's.
- **The tap frames a line the same whatever its reads return.** A read
  response and the broadcast behind it could pass their CRC as one request
  asking for more registers than Modbus allows, depending on where a read
  ended, and the broadcast was lost. The framer now refuses such a request:
  66 more messages in 1.39 million on the trial line's 34 MB capture.
- **The serial line is read through v0.19.6's `wiretap-io`**, in place of
  the server's own reader. It is still opened read-only with flow control
  off, reopened a second after it goes away, and a loss is logged as before.
  The open is now exclusive (`TIOCEXCL`): while the server holds the line, a
  second reader such as a debugging `cat` is refused with `EBUSY` instead of
  taking bytes from the tap. Root is not refused.
- **CAN is read and written through v0.19.6's `wiretap-io`**, in place of
  the server's own SocketCAN reader. Kernel stamps, FD and remote-frame
  handling, the bitrate fallback, and refusing to start without the
  interface are unchanged. An interface that goes away is now reopened by
  name, so an adapter unplugged and plugged back is read again without a
  restart; a downed one is reported as it goes down, where the old reader
  may have heard of it only from the next frame; and a loss is logged once,
  with `reopened` or `reading again` on its return, not once a second.
- **The server's own transmits are archived as the kernel hands them back.**
  A GVRET client's frame and a Test Pattern reply are still archived as
  `tx`, and still reach no GVRET client or console, but each is stamped by
  the kernel when it was sent rather than with the time the write returned.
- **A CAN interface that won't open no longer sends the operator after
  `CAP_NET_RAW`**, which an `AF_CAN` socket never needed. A missing
  interface points at `ip link show`, and a refused address family at the
  `can_raw` module and the unit's `RestrictAddressFamilies=`.
- **A GVRET transmit that declares more than 8 bytes is refused**, and
  logged with the client, bus, id and declared length. It used to be sent
  cut to its first 8 bytes, which on a live bus is a different message from
  the one the client sent. The connection carries on, and its next transmit
  goes out as usual.
- **The ingest codec is `wiretap-protocol`'s `ingest` module**, which the
  server's own `wiretap-ingest-proto` crate moved into, with its wire output
  unchanged byte for byte. Both listeners take a `TIME_RELATIVE` batch's base
  from it, so the gateway and the capture daemon stamp such a batch by one
  rule. The spec moved with it: `docs/ingest-protocol.md` now points to it and
  keeps only the `[ingest]` settings, and the .deb installs the spec itself.
- **A schema migration refuses TimescaleDB older than 2.28.1 before it
  changes anything.** 0.1.3 ran `0003`'s CHECK on such an engine anyway,
  where it fails at random (see 0.1.3's Notes) and leaves the database
  *failed* with `events` already dropped. Each migration now opens with the
  check, under the gateway and under psql alike, so the database stays at
  its old version, and the admin UI's *failed* badge names the engine version
  it found. A fresh database is still created on an older engine.

### Fixed

- **A frame read during shutdown is no longer lost as `queue FULL: size=0`.**
  The CAN readers and serial taps are now stopped before the archive closes,
  so every frame they have read is flushed. A frame that still arrives after
  the close is not counted in `dropped` or logged as `queue FULL`; it is
  logged once as `frame arrived after shutdown began, not archived`. An
  ingest batch that arrives after the close is refused with status 3, which
  a device answers by resending it later.

## [0.1.3] — 2026-09-20

The gateway gains per-database events and a schema that says which columns
belong to which protocol; the capture daemon is unchanged.

### Added

- **Events: a user's annotations on a capture database.** A moment or a span
  with a note — `ts_us`, `duration_us`, `note` — kept in the database it
  describes, protocol-agnostic, and reached through
  `GET|POST /v1/db/{db}/events` and `PATCH|DELETE /v1/db/{db}/events/{id}`.
  Any key that may read a database may annotate it; a pinned key annotates
  only its own. This is what the desktop's Bookmarks become for a backend
  source.

### Changed

- **Schema version 3, in two migrations the gateway applies on start as it
  did `0001`.** `0002_events_annotations.sql` reshapes `public.events` — an
  unused sketch from the schema's first version, empty on every deployment —
  in place, and refuses to run if the table holds a row.
  `0003_capture_frame_protocol_columns.sql` ties `capture_frame`'s
  per-protocol columns to `protocol` with one CHECK — a CAN row carries
  `extended` and `is_fd` and none of `unit`/`func`/`crc_valid`, a Modbus row
  carries those three — and drops NOT NULL from the two CAN columns, which a
  Modbus row has no honest value for: a Modbus row written from now on stores
  NULL there, rows written before keep the `false` the old NOT NULL demanded,
  and the read API says `false` for both, so nothing a client parses changes.
  `init_schema.sql` refuses either old shape by name rather than stepping
  over it. Measured on a copy of a real archive: the NOT NULL drop is
  catalogue-only, and the CHECK validates compressed chunks in place at
  roughly 18 M rows/s — expect seconds per 100 M rows of refused traffic,
  about two minutes on the largest deployed archive. **Needs TimescaleDB
  2.28.1 or later** — see Notes.

- **A migration rebuilds the hourly rollup only when it has to.** The rebuild
  after a migration now runs only if the rollup no longer covers the archive
  from its first frame — `0001` recreates the aggregate empty and so needs it;
  `0002` leaves it alone. Without this, bringing the largest deployed archive
  to v2 would have refused its traffic for the twenty-odd minutes the previous
  migration's rebuild took, for a change that never touched the aggregate.

### Notes

- **Schema v3 needs TimescaleDB 2.28.1 or later.** `ALTER TABLE … ADD
  CONSTRAINT` on a compressed hypertable has a use-after-free before that
  ([timescale/timescaledb#10094](https://github.com/timescale/timescaledb/pull/10094))
  which fails the migration at random with `unrecognized node type`, leaving
  the database half-migrated and marked *failed*. Found on a deployment
  running 2.27.2 by probing a throwaway database before the archives; the
  engine was moved to 2.29.2 first. Check
  `SELECT extversion FROM pg_extension WHERE extname = 'timescaledb'` before
  upgrading a gateway to this release; the README says how to move the
  engine. The shipped compose files now pin `timescale/timescaledb:2.29.2-pg16`.

## [0.1.2] — 2026-09-12

### Changed

- **A serial tap stamps every message when its last byte arrived**, including
  the ones released together when the framer first syncs after an open or a
  reopen — those used to share the clock of the read that released them, up
  to 256 bytes of line time late. The tap remembers the clock of each read
  and stamps by the read that delivered the message's last byte, less the
  wire time of the bytes after it in that read — never reaching behind a read
  the tap has already seen return, so a line's stamps never go backwards.
  Built on `wiretap-lib-rs` v0.16.5, whose framer now reports where each
  message ended and takes `frame_any_function()` in place of a declaration of
  all 256 codes.

### Notes

- Where a single-register read response is followed by a broadcast, the
  framer can take a one-byte-longer reading that also passes its CRC and
  swallows the broadcast's address byte — the broadcast is then lost. Which
  reading wins depends on where the serial read happened to end. Measured at
  one response in 67 on the Sungrow line, every one a dispatch or write
  broadcast. The framer is `wiretap-lib-rs`'s and the fix belongs there;
  until it lands a tap's archive may hold fewer broadcasts than the line
  carried.

## [0.1.1] — 2026-09-12

The capture server taps a Modbus RTU line as well as CAN, and the gateway
migrates its own databases. The `.deb` files are on the releases page and the
gateway image is public at `ghcr.io/wired-square/wiretap-backend`.

### Added

- **A passive Modbus RTU tap.** A `[[device]]` of `kind = "serial"` opens the
  line read-only — `O_RDONLY`, and the packaged unit allows the adapter with `r`
  alone — and frames what it reads with `wiretap-catalog`'s `ModbusRtuStream`,
  every function code searchable and broadcast allowed, so a line full of a
  vendor's own codes is captured without knowing them first. Messages are stored
  whole, CRC included, keyed by `unit << 8 | func`. The line is reopened when it
  goes away.

- **Configuration per device.** `[[device]]` tables name a kind, an interface,
  a mode and the gateway database the device's frames land in, and the daemon
  runs one archive pipeline — its own queue, cache file and gateway session —
  per database. `[server] iface` stays as shorthand for CAN devices, so deployed
  files are untouched. `mode = "passive"` on a CAN device refuses GVRET
  transmits on that bus and never arms the responder there.

- **Ingest protocol v2.** The `BATCH` record names its kind and carries up to
  256 bytes, so a Modbus message crosses the wire whole; a CAN record's id word
  is bit-identical to v1's. The gateway accepts v1 sessions **for this release
  only**, so a capture daemon still on v1 keeps flowing while the gateway is
  upgraded first — upgrade in that order. The daemon's own listener speaks v2
  only. `docs/ingest-protocol.md` is rewritten for it.

- **Reading the archive by protocol.** `inventory`, `time-bounds` and `frames`
  take `?protocol=`, defaulting to `can` so every deployed desktop sees exactly
  what it did; a misspelt protocol is a 400 rather than an empty result.

- **The gateway migrates its own databases.** Each capture database carries a
  `schema_version`, and on start the gateway brings any that are behind up to
  the current one — the default database inline, the rest in a background sweep
  once it is already serving. A database being migrated refuses reads and writes;
  a capture server refused that way treats it as an outage, caches to disk and
  drains when it clears, so nothing is lost.

  It only touches databases that already carry the capture schema. A cluster can
  hold databases nothing to do with this gateway, and creating hypertables in
  them would be vandalism rather than migration.

  The admin UI shows a schema version per database with a badge while one is
  migrating, and Health answers the deployment-wide question — `v1 — all 3
  databases`, expanding to name the odd ones out when they disagree.
  `/v1/health` carries a one-word `schema` consensus for external monitors,
  without database names, since it is the one endpoint that needs no API key.

  `WIRETAP_AUTO_MIGRATE=false` turns it off, for an operator who would rather
  snapshot a large archive first and run
  `schema/migrations/0001_capture_frame.sql` by hand.

  **Migrating rebuilds the hourly rollup, and has to.** The migration recreates
  the aggregate empty; its maintenance policy then materialises only a recent
  window and advances the watermark past it, and a real-time aggregate serves
  buckets *below* the watermark from the materialisation table alone — it does
  not recompute the gaps, it omits them. Measured: a 5 760-frame archive reported
  **121** after one policy run. So the migration backfills before returning. That
  is 16 s per 88 M compressed rows and minutes on a very large archive, spent
  while the database is already refusing traffic. The admin UI keeps a Rebuild
  button for repairing one by hand.

  On an idle archive the policy writes nothing and the fault never appears, which
  is why it survives testing and waits for a live capture.

  As a safety net the startup sweep also repairs any rollup that does not reach
  back to its archive's first frame — a restored backup, one migrated by an older
  build, or one the policy has already holed. A rollup merely *behind* the present
  is left alone: that is the policy doing its job.

  It asks whether the *earliest* stored bucket reaches the earliest frame,
  because the obvious measures cannot see the fault. A count of materialised
  chunks is non-zero the moment the policy writes its first window, and the lag
  to the newest frame is small for the same reason — so a rollup missing four
  days of history reports healthy on both.

  The migration itself is 5.3 s for 87.8 M compressed rows and decompresses
  nothing.

- **An access log, and the Logging tab that reads it.** Every request is logged
  with its method, path, status, duration and peer — and its key's *name*, never
  the key. Until now a request that was served, refused or never arrived left no
  trace at all, and the difference between those three had to be established by
  replaying the query by hand on the host.

  The level follows the outcome: 5xx at ERROR, 4xx at WARN, the rest at INFO. The
  traffic nobody asks about — the 15-second container healthcheck, the admin
  bundle, every route the admin tabs poll — goes to DEBUG on success, because
  at INFO it would evict everything worth reading within minutes. Which routes
  those are is declared on the route table, so the next polled endpoint cannot
  be forgotten by a list somewhere else. `RUST_LOG` still governs.

  The same records fill a bounded in-memory ring that `/v1/admin/logs` serves to
  the admin UI, so the recent log is readable without a shell on the host. It is
  a tail, not an archive: `WIRETAP_LOG_BUFFER` records (2000 by default), lost on
  restart, with the container's stdout still the durable copy.

### Changed

- A config file's device set is exactly what it names. A file with no
  `[server] iface` and no `[[device]]` used to capture `can0` by default; it now
  captures nothing and says so. A hand run with no config file still captures
  `can0`. Every shipped and deployed file names `iface`, so none is affected.

- `tools/test_ingest_client.py --conformance` takes `--daemon` when the listener
  is a capture daemon's, which refuses a v1 HELLO where a gateway still accepts
  one.

### Notes

- A serial tap is read-only by construction: the descriptor cannot be written,
  and the packaged unit grants the adapter read-only. `tx_packets` on the CAN
  interfaces remains the proof there.
- Verified on a live 9600 8N1 RS-485 line to Sungrow inverters: every message
  framed CRC-valid, seven conversations found without a register map, nothing
  dropped on either pipeline.

## [0.1.0] — 2026-09-10

First release. Two programs: a capture server that reads CAN buses and forwards
what it sees, and a gateway that stores it and answers queries.
`packaging/make-deb.sh` builds the `.deb`, and the gateway builds from source
through its own Compose stack.

### Added

- **CAN capture over SocketCAN.** Several interfaces at once, classic and CAN FD,
  with bit rates read from the kernel over netlink rather than assumed. The
  capture path is Linux-only; everything else builds and runs anywhere.

- **A GVRET-compatible TCP server**, so a WireTAP desktop connects to this the way
  it connects to a serial adapter. Binary and text modes, the capability and
  bit-rate replies, and per-interface bus numbering.

- **Archiving to a gateway over a binary ingest protocol.** Batches of up to 256
  records, acknowledged only once the gateway has written them — so a slow
  archive is felt as a failed write rather than accepted and lost. Transmitted
  frames are archived too, tagged `tx`, so a request this server made can be told
  from the traffic it was answering. The wire format is
  [docs/ingest-protocol.md](docs/ingest-protocol.md).

- **A disk cache that carries an outage.** When the gateway is unreachable frames
  go to SQLite and drain in order when it returns, oldest first. A cache left by
  an older install is adopted at startup and then removed, before any frame is
  enqueued, so an upgrade during an outage keeps what the outage captured.

- **An ingest listener**, so a device too small to hold a connection to the
  gateway pushes batches here instead. They join the same queue the CAN readers
  feed, so a pushed frame is cached and drained exactly like a captured one.
  Every acknowledgement carries how full that queue is, and a batch arriving at a
  99%-full queue is refused rather than dropped silently — at-least-once delivery
  is the device's to complete, and it can only do that if a refusal is visible.

- **A Test Pattern responder.** A WireTAP desktop on the same bus runs a link
  validation and this answers it, proving the transport carries what it claims
  to. It is the only part of this server that transmits, so it is **off unless
  armed**, says `ARMED` at WARN naming the interfaces, and a config
  `enable = false` beats the command-line flag.

- **The gateway** — `crates/wiretap-backend/`: an HTTP query API, the ingest
  listener's server half, an admin SPA, and a Docker Compose stack with
  TimescaleDB.

- **A multi-protocol capture schema.** One `capture_frame` hypertable
  discriminated by `protocol`, so CAN, Modbus and serial share a table, with
  hourly continuous-aggregate rollups and compression. The CAN-only names it used
  before are kept as filtered views. `schema/migrations/0001_capture_frame.sql`
  migrates an existing archive in one command.

- **Debian packaging.** A `.deb` for amd64 and arm64, a hardened systemd unit,
  and maintainer scripts that handle upgrading from a pre-packaging deployment —
  the old unit is moved aside and the daemon deliberately left stopped so
  settings can be carried across first. `packaging/tests/deb-lifecycle.sh` runs
  install, reinstall, upgrade, remove, purge and a chroot against a real systemd.

- **Every artefact names the commit it was built from.** `wiretap-server
  --version`, the daemon's first journal line, the package version, the gateway's
  `/v1/health` and the image's `org.opencontainers.image.revision`. A `0.1.0`
  on its own identifies nothing.

### Notes

- The capture server is a **read-only tap** except for the Test Pattern
  responder, which is disabled by default. `tx_packets` on the interface is the
  proof, and it is worth checking after any session on a live bus.
- Verified on a real Debian 13 host reading two live 250 kbit/s buses for 3 days
  20 hours: 83.7 M frames, nothing dropped, no restarts, and a byte-identical
  comparison against the Python implementation this replaces.

[Unreleased]: https://github.com/Wired-Square/WireTAP-Server/compare/v0.1.14...HEAD
[0.1.14]: https://github.com/Wired-Square/WireTAP-Server/compare/v0.1.13...v0.1.14
[0.1.13]: https://github.com/Wired-Square/WireTAP-Server/compare/v0.1.12...v0.1.13
[0.1.12]: https://github.com/Wired-Square/WireTAP-Server/compare/v0.1.11...v0.1.12
[0.1.11]: https://github.com/Wired-Square/WireTAP-Server/compare/v0.1.10...v0.1.11
[0.1.10]: https://github.com/Wired-Square/WireTAP-Server/compare/v0.1.9...v0.1.10
[0.1.9]: https://github.com/Wired-Square/WireTAP-Server/compare/v0.1.8...v0.1.9
[0.1.8]: https://github.com/Wired-Square/WireTAP-Server/compare/v0.1.7...v0.1.8
[0.1.7]: https://github.com/Wired-Square/WireTAP-Server/compare/v0.1.6...v0.1.7
[0.1.6]: https://github.com/Wired-Square/WireTAP-Server/compare/v0.1.5...v0.1.6
[0.1.5]: https://github.com/Wired-Square/WireTAP-Server/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/Wired-Square/WireTAP-Server/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/Wired-Square/WireTAP-Server/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/Wired-Square/WireTAP-Server/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/Wired-Square/WireTAP-Server/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/Wired-Square/WireTAP-Server/releases/tag/v0.1.0
