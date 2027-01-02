//! HTTP API: query surface (ports of the desktop dbquery commands), admin
//! (keys, databases, ingest sessions, activity, daemons and their catalogues),
//! capture import, health.
//! Auth is `Authorization: Bearer <api-key>`; roles read|ingest|admin. On the
//! app socket it is the console's `Appliance-Identity` instead.

mod console;

pub use console::{bind as bind_app_socket, SocketPeer};

use std::error::Error;
use std::sync::Arc;
use std::time::Instant;

use axum::body::Body;
use axum::extract::{ConnectInfo, Path, Query, RawPathParams, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{delete, get, patch, post, put, MethodRouter};
use axum::{Extension, Json, Router};
use futures_util::TryStreamExt;
use serde::{Deserialize, Serialize};
use serde_json::json;
use wslib_error::Chain;
use wslib_http_error::ApiError;
use wslib_telemetry::{foreign_error, LogLevel, LogRecord, LogSnapshot};
use wslib_wiretap_gateway_api::{
    AssignCatalogue, AssignedCatalogue, AssignmentConflict, CatalogueRejected, DaemonList,
    StoredCatalogue, UnassignParams,
};
use wslib_wiretap_protocol::import::{parse_header, parse_record, BODY_HEADER};
use wslib_wiretap_protocol::ingest::RecordKind;

use crate::archive::{self, ImportError};
use crate::catalogs::AssignError;
use crate::config::{AppSocket, Config};
use crate::db;
use crate::events;
use crate::ingest::writer::FrameRow;
use crate::keys::{KeyInfo, KeyRotation, Role};
use crate::running;
use crate::schema;
use crate::sql;
use crate::state::AppState;
use crate::types::{
    DatabaseInfo, Event, EventPatch, EventsQuery, EventsResponse, FramesQuery, Health,
    ImportResult, InventoryResponse, NewEvent, PayloadsParams, PayloadsResponse, ProtocolQuery,
    SignalResponse, TimeRangeQuery,
};

type St = Arc<AppState>;

impl From<sql::QueryError> for ApiError {
    fn from(e: sql::QueryError) -> Self {
        match e {
            sql::QueryError::BadRequest(msg) => ApiError::bad_request(msg),
            sql::QueryError::Database(e) => ApiError::unavailable("query the database", e),
        }
    }
}

impl From<db::DbError> for ApiError {
    fn from(e: db::DbError) -> Self {
        match e {
            db::DbError::Refused(m) => ApiError::not_found(m),
            db::DbError::NotReady(m) => ApiError::new(StatusCode::SERVICE_UNAVAILABLE, m),
            db::DbError::Unavailable(e) => ApiError::unavailable("reach the database", e),
        }
    }
}

pub fn router(state: St, config: &Config) -> Router {
    let routes = under(&config.base_path, routes(&state, config));
    logged(routes, state)
}

/// The routes under the app's base path, where a request from `console_uid`
/// is authenticated as the caller the console asserts.
pub fn app_socket_router(state: St, config: &Config, socket: &AppSocket) -> Router {
    let console_uid = socket.console_uid;
    let routes = under(&socket.base_path, routes(&state, config)).layer(middleware::map_request(
        move |mut req: Request| async move {
            let uid = req
                .extensions()
                .get::<ConnectInfo<SocketPeer>>()
                .and_then(|ConnectInfo(peer)| peer.uid);
            req.extensions_mut().insert(OnAppSocket {
                from_console: uid == Some(console_uid),
            });
            req
        },
    ));
    logged(routes, state)
}

/// Outermost, so the access log wraps `auth_mw` and sees the 401s too.
fn logged(routes: Router<St>, state: St) -> Router {
    routes
        .layer(middleware::from_fn(access_log_mw))
        .with_state(state)
}

#[derive(Clone, Copy)]
struct OnAppSocket {
    from_console: bool,
}

fn under(base_path: &str, routes: Router<St>) -> Router<St> {
    let admin = format!("{base_path}/admin/");
    let to_admin = get(move || async move { Redirect::to(&admin) });
    if base_path.is_empty() {
        routes.route("/", to_admin)
    } else {
        Router::new()
            .route(base_path, to_admin.clone())
            .route(&format!("{base_path}/"), to_admin)
            .nest(base_path, routes)
    }
}

fn routes(state: &St, config: &Config) -> Router<St> {
    let authed = Router::new()
        .route("/v1/whoami", get(whoami))
        // databases
        .route(
            "/v1/databases",
            polled(get(list_databases)).merge(post(create_database)),
        )
        .route("/v1/databases/{db}", delete(delete_database))
        .route("/v1/databases/{db}/export", post(export_start))
        .route("/v1/databases/{db}/export/estimate", get(export_estimate))
        .route("/v1/databases/{db}/import", post(import_archive))
        .route("/v1/databases/{db}/migrate", post(migrate_database))
        .route("/v1/databases/{db}/rollup/refresh", post(refresh_rollup))
        .route("/v1/db/{db}/time-bounds", get(time_bounds))
        .route("/v1/db/{db}/inventory", get(inventory))
        .route("/v1/db/{db}/frames", get(frames))
        .route("/v1/db/{db}/payloads", post(payloads))
        // events: a user's annotations on one database
        .route("/v1/db/{db}/events", get(events_list).post(events_create))
        .route(
            "/v1/db/{db}/events/{id}",
            patch(events_update).delete(events_delete),
        )
        // analytical queries
        .route("/v1/db/{db}/query/byte-changes", post(q_byte_changes))
        .route("/v1/db/{db}/query/frame-changes", post(q_frame_changes))
        .route(
            "/v1/db/{db}/query/mirror-validation",
            post(q_mirror_validation),
        )
        .route("/v1/db/{db}/query/mux-statistics", post(q_mux_statistics))
        .route("/v1/db/{db}/query/first-last", post(q_first_last))
        .route("/v1/db/{db}/query/frequency", post(q_frequency))
        .route("/v1/db/{db}/query/distribution", post(q_distribution))
        .route("/v1/db/{db}/query/gap-analysis", post(q_gap_analysis))
        .route("/v1/db/{db}/query/pattern-search", post(q_pattern_search))
        .route("/v1/queries/{id}", delete(cancel_query))
        // activity (admin)
        .route("/v1/db/{db}/activity", polled(get(activity)))
        .route("/v1/db/{db}/activity/{pid}/cancel", post(activity_cancel))
        .route("/v1/db/{db}/activity/{pid}", delete(activity_terminate))
        // capture import
        .route("/v1/db/{db}/import", post(import_capture))
        // admin
        .route("/v1/admin/keys", get(keys_list).post(keys_create))
        .route("/v1/admin/keys/{id}", delete(keys_delete).patch(keys_edit))
        .route("/v1/admin/keys/{id}/disable", post(keys_disable))
        .route("/v1/admin/keys/{id}/enable", post(keys_enable))
        .route("/v1/admin/keys/{id}/rotate", post(keys_rotate))
        .route("/v1/admin/secrets", get(secrets_list))
        .route(
            "/v1/admin/secrets/db-password/rotate",
            post(rotate_db_password),
        )
        .route("/v1/admin/secrets/admin-key/rotate", post(rotate_admin_key))
        .route("/v1/admin/ingest-sessions", polled(get(ingest_sessions)))
        .route("/v1/admin/daemons", polled(get(daemons)))
        .route(
            "/v1/admin/assignments",
            put(assignments_put).delete(assignments_delete),
        )
        .route("/v1/admin/catalogs/{sha}", get(catalog_get))
        .route("/v1/admin/logs", polled(get(logs)))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            refuse_gateway_database_mw,
        ))
        .layer(middleware::from_fn_with_state(state.clone(), auth_mw));

    // Admin SPA: static files with index.html fallback (client-side tabs).
    // Auth happens on its API calls, by key or by the console — the static
    // assets themselves are not secret.
    let admin_dir = &config.admin_dir;
    // Directories fall back to index.html rather than redirect: ServeDir builds
    // its redirect from the path with the prefix already stripped.
    let admin = tower_http::services::ServeDir::new(admin_dir)
        .append_index_html_on_directories(false)
        .fallback(tower_http::services::ServeFile::new(
            admin_dir.join("index.html"),
        ));

    // The bundle is polled too: every SPA load pulls it. The SPA loads its
    // assets relative to `admin/`, so `admin` itself redirects there.
    let admin = Router::new()
        .route("/admin", get(|| async { Redirect::permanent("admin/") }))
        .nest_service("/admin/", admin)
        .layer(middleware::from_fn(mark_routine));

    Router::new()
        .route("/healthz", polled(get(healthz)))
        .route("/v1/health", polled(get(health)))
        // The link is the credential: a browser cannot put a key on a download.
        .route("/v1/exports/{token}", get(export_download))
        .merge(authed)
        .merge(admin)
}

/// Polled rather than requested — a healthcheck, a tab refreshing itself — so
/// a success is logged at DEBUG. Declared on the route, because which routes
/// are polled is the route table's to know.
#[derive(Clone, Copy)]
struct Routine;

async fn mark_routine(req: Request, next: Next) -> Response {
    let mut response = next.run(req).await;
    response.extensions_mut().insert(Routine);
    response
}

fn polled(routes: MethodRouter<St>) -> MethodRouter<St> {
    routes.layer(middleware::from_fn(mark_routine))
}

/// Method, path, status, duration, peer, key *name* or console user, and what
/// a 5xx withheld from the caller. Never a header.
async fn access_log_mw(req: Request, next: Next) -> Response {
    let peer = match req.extensions().get::<ConnectInfo<std::net::SocketAddr>>() {
        Some(ConnectInfo(addr)) => addr.to_string(),
        None => req
            .extensions()
            .get::<ConnectInfo<SocketPeer>>()
            .map_or("-".into(), |ConnectInfo(peer)| peer.to_string()),
    };
    let method = req.method().clone();
    let uri = req.uri().clone();
    let started = Instant::now();

    let mut response = next.run(req).await;

    let withheld = response.extensions_mut().remove::<ApiError>();
    let what = withheld.as_ref().and_then(ApiError::what);
    let cause = withheld
        .as_ref()
        .and_then(Error::source)
        .map(|cause| foreign_error(&Chain::new(cause)));
    let status = response.status().as_u16();
    let ms = started.elapsed().as_millis();
    let who = match response.extensions().get::<KeyInfo>() {
        Some(KeyInfo {
            console: Some(user),
            ..
        }) => format!("user={}", user.username),
        Some(key) => format!("key={}", key.name),
        None => "key=-".into(),
    };
    let routine = response.extensions().get::<Routine>().is_some();
    if status >= 500 {
        tracing::error!(
            what,
            cause,
            "{method} {uri} {status} {ms}ms peer={peer} {who}"
        );
    } else if status >= 400 {
        tracing::warn!("{method} {uri} {status} {ms}ms peer={peer} {who}");
    } else if routine {
        tracing::debug!("{method} {uri} {status} {ms}ms peer={peer} {who}");
    } else {
        tracing::info!("{method} {uri} {status} {ms}ms peer={peer} {who}");
    }
    response
}

async fn auth_mw(
    State(state): State<St>,
    mut req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let info = match req.extensions().get::<OnAppSocket>() {
        Some(&OnAppSocket { from_console }) => console_caller(from_console, req.headers())?,
        None => {
            let peer = req
                .extensions()
                .get::<ConnectInfo<std::net::SocketAddr>>()
                .map_or(
                    std::net::Ipv6Addr::UNSPECIFIED.into(),
                    |ConnectInfo(addr)| addr.ip(),
                );
            key_caller(&state, peer, req.headers()).await?
        }
    };
    req.extensions_mut().insert(info.clone());
    let mut response = next.run(req).await;
    // Also on the response: `access_log_mw` wraps this one, so by the time it
    // logs, the request it could have read this from is gone.
    response.extensions_mut().insert(info);
    Ok(response)
}

async fn key_caller(
    state: &St,
    peer: std::net::IpAddr,
    headers: &axum::http::HeaderMap,
) -> Result<KeyInfo, ApiError> {
    let key = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(|| ApiError::unauthorised("missing bearer token"))?;
    state
        .keys
        .validate_from(peer, key)
        .await
        .map_err(|refusal| ApiError::too_many_requests(refusal.to_string(), refusal.retry_after))?
        .ok_or_else(|| ApiError::unauthorised("invalid API key"))
}

/// Only the console's assertion counts on the app socket: anybody else there is
/// nobody, and a bearer key is not read.
fn console_caller(
    from_console: bool,
    headers: &axum::http::HeaderMap,
) -> Result<KeyInfo, ApiError> {
    if !from_console {
        return Err(ApiError::unauthorised(
            "only the console may call this on the app socket",
        ));
    }
    let identity = console::asserted(headers)
        .map_err(ApiError::bad_request)?
        .ok_or_else(|| ApiError::unauthorised("missing Appliance-Identity"))?;
    Ok(KeyInfo {
        id: 0,
        name: format!("console:{}", identity.username),
        role: console::gateway_role(identity.role),
        database_pin: None,
        console: Some(identity),
    })
}

/// Every route that names a `{db}` refuses the gateway's own database.
async fn refuse_gateway_database_mw(
    State(state): State<St>,
    params: RawPathParams,
    req: Request,
    next: Next,
) -> Response {
    match params.iter().find(|(name, _)| *name == "db") {
        Some((_, db)) if state.dbs.is_gateway_database(db) => {
            read_refused_upload(req.into_body()).await;
            ApiError::forbidden(db::protected(db)).into_response()
        }
        _ => next.run(req).await,
    }
}

/// Of an upload refused before it is read: an answer sent over unread bytes
/// resets the connection, and the client never sees it. A caller with no right
/// to upload must not get to stream gigabytes, so past this it is reset.
const REFUSED_UPLOAD_READ: usize = 4 << 20;

async fn read_refused_upload(body: Body) {
    let mut body = body.into_data_stream();
    let mut read = 0;
    while read < REFUSED_UPLOAD_READ {
        match body.try_next().await {
            Ok(Some(chunk)) => read += chunk.len(),
            _ => break,
        }
    }
}

/// Who the caller is and by what, so the admin UI knows whether to ask for a key.
async fn whoami(Extension(key): Extension<KeyInfo>) -> Json<serde_json::Value> {
    Json(match key.console {
        Some(user) => json!({ "via": "console", "name": user.username, "role": key.role }),
        None => json!({ "via": "key", "name": key.name, "role": key.role }),
    })
}

/// Database access for read-style endpoints: role must allow reads and a
/// pinned key may only see its own database.
fn check_read(key: &KeyInfo, db: &str) -> Result<(), ApiError> {
    if !key.role.allows_read() {
        return Err(ApiError::forbidden("key role does not allow reads"));
    }
    if let Some(pin) = &key.database_pin {
        if pin != db {
            return Err(ApiError::forbidden("key is pinned to another database"));
        }
    }
    Ok(())
}

fn check_admin(key: &KeyInfo) -> Result<(), ApiError> {
    if !key.role.allows_admin() {
        return Err(ApiError::forbidden("admin role required"));
    }
    Ok(())
}

/// For issuing or destroying a credential. Behind a console the caller must
/// also have proved their password recently, as the chassis asks of its own
/// such routes; a bearer key has no password to prove.
fn check_admin_reauthenticated(key: &KeyInfo) -> Result<(), ApiError> {
    check_admin(key)?;
    match &key.console {
        Some(user)
            if !user
                .reauthenticated_within(console::REAUTHENTICATION_WINDOW, chrono::Utc::now()) =>
        {
            tracing::warn!(
                user = %user.username,
                "re-authentication refused: the password was not confirmed recently"
            );
            Err(ApiError::forbidden(format!(
                "{} in the last {} minutes",
                console::STALE_PROOF,
                console::REAUTHENTICATION_WINDOW.num_minutes()
            )))
        }
        _ => Ok(()),
    }
}

async fn client_for(state: &St, db: &str) -> Result<deadpool_postgres::Object, ApiError> {
    let pool = state.dbs.pool(db).await.map_err(ApiError::not_found)?;
    pool.get()
        .await
        .map_err(|e| ApiError::unavailable("reach the database", e))
}

// ---------------------------------------------------------------------------
// Health / databases
// ---------------------------------------------------------------------------

/// Unauthenticated — the compose healthcheck curls it with no key — so this
/// carries a consensus word only, never a database name. Names are for
/// `/v1/databases`, which at least requires a read-role key.
async fn health(State(state): State<St>) -> Json<Health> {
    let db_ok = state.dbs.connect_raw("postgres").await.is_ok();
    Json(Health {
        status: if db_ok { "ok" } else { "degraded" }.into(),
        version: crate::VERSION.into(),
        db_ok,
        schema: schema_consensus(&state.dbs.schema_states().await),
    })
}

/// For a supervisor's probe: 2xx only while Postgres answers.
async fn healthz(State(state): State<St>) -> StatusCode {
    match state.dbs.connect_raw("postgres").await {
        Ok(_) => StatusCode::OK,
        Err(_) => StatusCode::SERVICE_UNAVAILABLE,
    }
}

/// One word for how the whole deployment stands: the shared version when every
/// database agrees, else the most urgent thing happening.
///
/// For external monitoring — this is the only schema signal available without an
/// API key, so a check can alert on a half-migrated deployment. The admin UI
/// does not use it; it holds a key and draws the detail from `/v1/databases`.
fn schema_consensus(states: &std::collections::HashMap<String, db::DbSchemaState>) -> String {
    use db::DbSchemaState::*;
    if states.is_empty() {
        return "unknown".into();
    }
    if states.values().any(|s| matches!(s, Failed { .. })) {
        return "failed".into();
    }
    if states.values().any(|s| matches!(s, Migrating { .. })) {
        return "migrating".into();
    }
    // Before the version fold: a database that is behind and *not* being
    // migrated still refuses reads, and folding it in would report a tidy
    // consensus while nothing could be read.
    if states.values().any(|s| matches!(s, Pending { .. })) {
        return "behind".into();
    }
    let mut versions: Vec<i32> = states.values().filter_map(|s| s.version()).collect();
    versions.sort_unstable();
    versions.dedup();
    match versions.as_slice() {
        [v] => format!("v{v}"),
        _ => "mixed".into(),
    }
}

/// The rollup's state for one database, as the admin UI shows it.
///
/// Delegates to [`schema::rollup_status`] rather than asking its own question:
/// an earlier version measured only the newest stored bucket, which reports a
/// rollup with a hole underneath as healthy — the exact state worth showing.
async fn rollup_state(dbs: &db::Databases, name: &str) -> Option<(&'static str, Option<i64>)> {
    // Not pooled: a pool keeps its idle connection for good, so probing every
    // database through one left a backend open per database for days. A
    // connect per poll costs little, as the UI polls only while something is busy.
    let client = dbs.connect_raw(name).await.ok()?;
    match schema::rollup_status(&client).await.ok()? {
        schema::RollupState::Empty => Some(("empty", None)),
        schema::RollupState::Incomplete => Some(("incomplete", None)),
        schema::RollupState::Covered { lag_secs } => Some(("covered", Some(lag_secs))),
    }
}

/// Not pooled, for the reason `rollup_state` gives.
async fn migration_progress(dbs: &db::Databases, name: &str) -> Option<schema::MigrationProgress> {
    let client = dbs.connect_raw(name).await.ok()?;
    schema::migration_progress(&client).await.ok()?
}

/// Materialise the hourly rollup. Returns as soon as it has started — it is
/// minutes on a large archive — and the state is read back from
/// `GET /v1/databases`.
async fn refresh_rollup(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
    Path(db): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    check_admin(&key)?;
    // Server-side, not just the button's `disabled`: rebuilding the rollup of a
    // database that has not migrated would run against a schema that has no
    // capture_frame_hourly to refresh.
    if !matches!(
        state.dbs.schema_states().await.get(&db),
        Some(db::DbSchemaState::Current { .. })
    ) {
        return Err(ApiError::conflict(format!(
            "database '{db}' is not at the current schema"
        )));
    }
    let dbs = state.dbs.clone();
    let name = db.clone();
    tokio::spawn(async move {
        let _ = dbs.refresh_rollup(&name).await;
    });
    Ok(Json(json!({ "status": "started", "database": db })))
}

/// Migrate one database to the current schema. Returns as soon as it has
/// started; the state, and the chunks done of a long one, are read back from
/// `GET /v1/databases`.
async fn migrate_database(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
    Path(db): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    check_admin(&key)?;
    state.dbs.start_migration(&db).await.map_err(|e| match e {
        db::MigrateRefusal::NotFound(m) => ApiError::not_found(m),
        db::MigrateRefusal::Conflict(m) => ApiError::conflict(m),
        db::MigrateRefusal::Unavailable(e) => ApiError::unavailable("start the migration", e),
    })?;
    Ok(Json(json!({ "status": "started" })))
}

/// [`DatabaseInfo`] with a migration's progress and the ingest buffered
/// meanwhile, until the shared type carries them. The desktop's parser ignores
/// fields it does not know.
#[derive(Serialize)]
struct DatabaseRow {
    #[serde(flatten)]
    info: DatabaseInfo,
    migration: Option<schema::MigrationProgress>,
    buffered_rows: Option<u64>,
    /// Seconds an archive import into it has been running.
    import_busy_secs: Option<u64>,
}

#[derive(Serialize)]
struct DatabaseRows {
    databases: Vec<DatabaseRow>,
    schema_version: i32,
    /// Whether a database behind is migrated without being asked.
    auto_migrate: bool,
}

async fn list_databases(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
) -> Result<Json<DatabaseRows>, ApiError> {
    if !key.role.allows_read() {
        return Err(ApiError::forbidden("key role does not allow reads"));
    }
    let client = state
        .dbs
        .connect_raw("postgres")
        .await
        .map_err(ApiError::bad_request)?;
    let rows = client
        .query(
            "SELECT datname, pg_database_size(datname) AS size_bytes FROM pg_database \
             WHERE NOT datistemplate AND datname <> 'postgres' ORDER BY datname",
            &[],
        )
        .await
        .map_err(|e| ApiError::bad_request(format!("database list failed: {e}")))?;
    let states = state.dbs.schema_states().await;
    let rebuilding = state.dbs.rollup_rebuilds().await;
    let buffered = state.dbs.buffered_rows().await;
    let importing = state.dbs.import_busy().await;
    let mut databases = Vec::new();
    for r in &rows {
        let name: String = r.get("datname");
        // NULL for a database dropped since the list was read.
        let Some(size_bytes) = r.get("size_bytes") else {
            continue;
        };
        // Same filter the sweep uses: a name this gateway would never manage is
        // not a capture database, and listing it as "unknown" would report the
        // deployment as mixed forever.
        if !db::valid_database_name(&name) || state.dbs.is_gateway_database(&name) {
            continue;
        }
        if key.database_pin.as_ref().is_some_and(|pin| *pin != name) {
            continue;
        }
        let schema = states.get(&name);
        // Only worth asking a database that is actually usable; one mid-migration
        // would refuse the connection anyway.
        let (rollup, migration) = match schema {
            Some(db::DbSchemaState::Current { .. }) => {
                (rollup_state(&state.dbs, &name).await, None)
            }
            Some(_) => (None, migration_progress(&state.dbs, &name).await),
            None => (None, None),
        };
        let info = DatabaseInfo {
            size_bytes,
            schema_state: schema.map_or("unknown", |s| s.label()).into(),
            schema_version: schema.and_then(|s| s.version()),
            busy_secs: schema.and_then(|s| s.busy_secs()),
            schema_error: match schema {
                Some(db::DbSchemaState::Failed { error, .. }) => Some(error.clone()),
                _ => None,
            },
            rollup_state: rollup.map(|(st, _)| st.into()),
            rollup_lag_secs: rollup.and_then(|(_, lag)| lag),
            rollup_busy_secs: rebuilding.get(&name).copied(),
            name,
        };
        databases.push(DatabaseRow {
            buffered_rows: buffered.get(&info.name).copied(),
            import_busy_secs: importing.get(&info.name).copied(),
            info,
            migration,
        });
    }
    // The version they are all headed for, so the UI can render "v0 → v1"
    // without hardcoding what current means.
    Ok(Json(DatabaseRows {
        databases,
        schema_version: crate::schema::SCHEMA_VERSION,
        auto_migrate: state.dbs.auto_migrate(),
    }))
}

#[derive(Deserialize)]
struct CreateDatabaseBody {
    name: String,
}

async fn create_database(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
    Json(body): Json<CreateDatabaseBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    check_admin(&key)?;
    if state.dbs.is_gateway_database(&body.name) {
        return Err(ApiError::forbidden(db::protected(&body.name)));
    }
    state
        .dbs
        .create_database(&body.name)
        .await
        .map_err(ApiError::bad_request)?;
    Ok(Json(json!({ "created": body.name })))
}

async fn delete_database(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
    Path(db): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    check_admin_reauthenticated(&key)?;
    // Refuse while a device is actively ingesting into this database.
    if state.sessions.list().await.iter().any(|s| s.database == db) {
        return Err(ApiError::conflict(format!(
            "database '{db}' is being ingested — stop the device first"
        )));
    }
    if matches!(
        state.dbs.schema_states().await.get(&db),
        Some(db::DbSchemaState::Migrating { .. })
    ) {
        return Err(ApiError::conflict(format!("database '{db}' is migrating")));
    }
    if state.dbs.import_busy().await.contains_key(&db) {
        return Err(ApiError::conflict(format!(
            "database '{db}' is being imported from an archive"
        )));
    }
    state
        .dbs
        .delete_database(&db)
        .await
        .map_err(ApiError::bad_request)?;
    Ok(Json(json!({ "deleted": db })))
}

// ---------------------------------------------------------------------------
// Read endpoints
// ---------------------------------------------------------------------------

async fn time_bounds(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
    Path(db): Path<String>,
    Query(q): Query<ProtocolQuery>,
) -> Result<Json<crate::types::TimeBounds>, ApiError> {
    check_read(&key, &db)?;
    let client = client_for(&state, &db).await?;
    Ok(Json(sql::time_bounds(&client, q.protocol).await?))
}

async fn inventory(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
    Path(db): Path<String>,
    Query(range): Query<TimeRangeQuery>,
) -> Result<Json<InventoryResponse>, ApiError> {
    check_read(&key, &db)?;
    let client = client_for(&state, &db).await?;
    let entries = sql::inventory(&client, &range).await?;
    Ok(Json(InventoryResponse {
        entries,
        truncated: false,
        bus: range.bus,
    }))
}

async fn frames(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
    Path(db): Path<String>,
    Query(q): Query<FramesQuery>,
) -> Result<Json<crate::types::FrameBatch>, ApiError> {
    check_read(&key, &db)?;
    let limit = q.limit.unwrap_or(1000).min(5000);
    let client = client_for(&state, &db).await?;
    Ok(Json(
        sql::frames_batch(
            &client,
            q.start,
            q.end,
            q.after.as_deref(),
            limit,
            q.protocol,
        )
        .await?,
    ))
}

async fn payloads(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
    Path(db): Path<String>,
    Json(p): Json<PayloadsParams>,
) -> Result<Json<PayloadsResponse>, ApiError> {
    check_read(&key, &db)?;
    let client = client_for(&state, &db).await?;
    let payloads = sql::payloads(&client, &p).await?;
    Ok(Json(PayloadsResponse {
        payloads,
        bus: p.filter.bus,
    }))
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------
// Gated by `check_read`, writes included: annotating an archive is a user's
// act, users hold read keys, and the alternative is handing every desktop an
// admin key. A pinned read key annotates only its own database, as it reads
// only that.

async fn events_list(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
    Path(db): Path<String>,
    Query(q): Query<EventsQuery>,
) -> Result<Json<EventsResponse>, ApiError> {
    check_read(&key, &db)?;
    let client = client_for(&state, &db).await?;
    // Uncapped, unlike `frames`: there is no cursor here, so a cap would
    // override the client's limit in silence.
    let events = events::list(&client, q.start, q.end, q.limit.unwrap_or(1000)).await?;
    Ok(Json(EventsResponse { events }))
}

async fn events_create(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
    Path(db): Path<String>,
    Json(new): Json<NewEvent>,
) -> Result<(StatusCode, Json<Event>), ApiError> {
    check_read(&key, &db)?;
    let client = client_for(&state, &db).await?;
    Ok((
        StatusCode::CREATED,
        Json(events::create(&client, &new).await?),
    ))
}

async fn events_update(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
    Path((db, id)): Path<(String, i64)>,
    Json(patch): Json<EventPatch>,
) -> Result<Json<Event>, ApiError> {
    check_read(&key, &db)?;
    let client = client_for(&state, &db).await?;
    events::update(&client, id, &patch)
        .await?
        .map(Json)
        .ok_or_else(|| ApiError::not_found("event not found"))
}

async fn events_delete(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
    Path((db, id)): Path<(String, i64)>,
) -> Result<StatusCode, ApiError> {
    check_read(&key, &db)?;
    let client = client_for(&state, &db).await?;
    if events::delete(&client, id).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found("event not found"))
    }
}

// ---------------------------------------------------------------------------
// Analytical queries — one handler per type, sharing the guard pattern
// ---------------------------------------------------------------------------

/// Run a query with cancellation registered under its query_id.
macro_rules! query_handler {
    ($name:ident, $params:ty, $result:ty, $sql_fn:path, $($bus:ident).+) => {
        async fn $name(
            State(state): State<St>,
            Extension(key): Extension<KeyInfo>,
            Path(db): Path<String>,
            Json(p): Json<$params>,
        ) -> Result<Json<$result>, ApiError> {
            check_read(&key, &db)?;
            let client = client_for(&state, &db).await?;
            let query_id = p.query_id.clone().unwrap_or_else(|| {
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                format!("{}_{}", stringify!($name), nanos)
            });
            let _guard = running::QueryGuard::new(query_id, client.cancel_token()).await;
            let mut result = $sql_fn(&client, &p).await?;
            result.stats.bus = p.$($bus).+;
            Ok(Json(result))
        }
    };
}

query_handler!(
    q_byte_changes,
    crate::types::ByteChangesParams,
    crate::types::ByteChangeQueryResult,
    sql::byte_changes,
    filter.bus
);
query_handler!(
    q_frame_changes,
    crate::types::FrameChangesParams,
    crate::types::FrameChangeQueryResult,
    sql::frame_changes,
    filter.bus
);
query_handler!(
    q_mirror_validation,
    crate::types::MirrorValidationParams,
    crate::types::MirrorValidationQueryResult,
    sql::mirror_validation,
    bus
);
query_handler!(
    q_mux_statistics,
    crate::types::MuxStatisticsParams,
    crate::types::MuxStatisticsQueryResult,
    sql::mux_statistics,
    filter.bus
);
query_handler!(
    q_first_last,
    crate::types::FirstLastParams,
    crate::types::FirstLastQueryResult,
    sql::first_last,
    filter.bus
);
query_handler!(
    q_frequency,
    crate::types::FrequencyParams,
    crate::types::FrequencyQueryResult,
    sql::frequency,
    filter.bus
);
query_handler!(
    q_distribution,
    crate::types::DistributionParams,
    crate::types::DistributionQueryResult,
    sql::distribution,
    filter.bus
);
query_handler!(
    q_gap_analysis,
    crate::types::GapAnalysisParams,
    crate::types::GapAnalysisQueryResult,
    sql::gap_analysis,
    filter.bus
);
query_handler!(
    q_pattern_search,
    crate::types::PatternSearchParams,
    crate::types::PatternSearchQueryResult,
    sql::pattern_search,
    bus
);

async fn cancel_query(
    Extension(key): Extension<KeyInfo>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !key.role.allows_read() {
        return Err(ApiError::forbidden("key role does not allow reads"));
    }
    let cancelled = running::cancel(&id).await.map_err(ApiError::bad_request)?;
    if cancelled {
        Ok(Json(json!({ "cancelled": id })))
    } else {
        Err(ApiError::not_found(format!("query not found: {id}")))
    }
}

// ---------------------------------------------------------------------------
// Activity (admin)
// ---------------------------------------------------------------------------

async fn activity(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
    Path(db): Path<String>,
) -> Result<Json<crate::types::DatabaseActivityResult>, ApiError> {
    check_admin(&key)?;
    let client = client_for(&state, &db).await?;
    Ok(Json(sql::activity(&client, &db).await?))
}

async fn activity_cancel(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
    Path((db, pid)): Path<(String, i32)>,
) -> Result<Json<SignalResponse>, ApiError> {
    check_admin(&key)?;
    let client = client_for(&state, &db).await?;
    Ok(Json(SignalResponse {
        ok: sql::signal_backend(&client, pid, false).await?,
    }))
}

async fn activity_terminate(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
    Path((db, pid)): Path<(String, i32)>,
) -> Result<Json<SignalResponse>, ApiError> {
    check_admin(&key)?;
    let client = client_for(&state, &db).await?;
    Ok(Json(SignalResponse {
        ok: sql::signal_backend(&client, pid, true).await?,
    }))
}

// ---------------------------------------------------------------------------
// Capture import
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ImportQuery {
    #[serde(default)]
    create: bool,
}

const IMPORT_CHUNK_ROWS: usize = 8192;

/// Streaming capture import: the body is a `wslib_wiretap_protocol::import` header
/// then records, COPYed in chunks as it streams.
async fn import_capture(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
    Path(db): Path<String>,
    Query(q): Query<ImportQuery>,
    req: Request<Body>,
) -> Result<Json<ImportResult>, ApiError> {
    if !(key.role.allows_ingest() || key.role.allows_admin()) {
        return Err(ApiError::forbidden("ingest or admin role required"));
    }
    if let Some(pin) = &key.database_pin {
        if pin != &db {
            return Err(ApiError::forbidden("key is pinned to another database"));
        }
    }
    let t0 = Instant::now();
    let mut stream = req.into_body().into_data_stream();
    let mut next_chunk = async || {
        stream
            .try_next()
            .await
            .map_err(|e| ApiError::bad_request(format!("body read failed: {e}")))
    };
    let mut pending: Vec<u8> = Vec::new();
    let header = loop {
        if let Some(n) = parse_header(&pending).map_err(ApiError::bad_request)? {
            break n;
        }
        let Some(bytes) = next_chunk().await? else {
            return Err(ApiError::bad_request(format!(
                "import body ends before its {BODY_HEADER}-byte header"
            )));
        };
        pending.extend_from_slice(&bytes);
    };
    pending.drain(..header);
    state
        .dbs
        .ensure_database(&db, q.create)
        .await
        .map_err(ApiError::not_found)?;
    let pool = match state.dbs.pool(&db).await {
        Ok(pool) => pool,
        Err(e) => return Err(refused_import(&state.dbs, &db, e).await),
    };

    let mut rows: Vec<FrameRow> = Vec::with_capacity(IMPORT_CHUNK_ROWS);
    let mut imported: u64 = 0;
    loop {
        let read = import_rows(&pending, &mut rows).map_err(ApiError::bad_request)?;
        pending.drain(..read);
        let chunk = next_chunk().await?;
        if rows.len() >= IMPORT_CHUNK_ROWS || (chunk.is_none() && !rows.is_empty()) {
            crate::ingest::writer::copy_rows(&pool, &rows)
                .await
                .map_err(sql::QueryError::from)?;
            imported += rows.len() as u64;
            rows.clear();
        }
        let Some(bytes) = chunk else { break };
        pending.extend_from_slice(&bytes);
    }
    if !pending.is_empty() {
        return Err(ApiError::bad_request(format!(
            "truncated record: {} trailing bytes",
            pending.len()
        )));
    }

    Ok(Json(ImportResult {
        imported,
        elapsed_ms: t0.elapsed().as_millis() as u64,
    }))
}

/// An import is not buffered: unlike a capture server, its client is a person
/// who can migrate the database first.
async fn refused_import(dbs: &db::Databases, name: &str, e: db::DbError) -> ApiError {
    use db::DbSchemaState::*;
    match dbs.schema_states().await.get(name) {
        Some(Migrating { .. }) => ApiError::conflict(format!("database '{name}' is migrating")),
        Some(Pending { .. } | Failed { .. }) => ApiError::conflict(format!(
            "database '{name}' is waiting for migration; migrate it first"
        )),
        _ => e.into(),
    }
}

fn import_rows(buf: &[u8], rows: &mut Vec<FrameRow>) -> Result<usize, String> {
    let mut read = 0;
    while let Some((r, consumed)) = parse_record(&buf[read..])? {
        read += consumed;
        rows.push(FrameRow::new(
            r.ts_us,
            RecordKind::Can,
            r.id_flags,
            r.flags,
            r.bus,
            r.payload,
        ));
    }
    Ok(read)
}

// ---------------------------------------------------------------------------
// Database archives: export and import
// ---------------------------------------------------------------------------

/// The whole database, or `[from_us, to_us)`.
#[derive(Deserialize)]
struct WindowQuery {
    from_us: Option<i64>,
    to_us: Option<i64>,
}

impl WindowQuery {
    fn window(&self) -> Result<Option<archive::Window>, ApiError> {
        match (self.from_us, self.to_us) {
            (None, None) => Ok(None),
            (Some(from_us), Some(to_us)) if from_us < to_us => {
                Ok(Some(archive::Window { from_us, to_us }))
            }
            (Some(_), Some(_)) => Err(ApiError::bad_request(
                "the window's from_us must be before its to_us",
            )),
            _ => Err(ApiError::bad_request(
                "a window needs both from_us and to_us",
            )),
        }
    }
}

/// The database's bounds, and roughly what an export of the window would hold.
async fn export_estimate(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
    Path(db): Path<String>,
    Query(q): Query<WindowQuery>,
) -> Result<Json<archive::Estimate>, ApiError> {
    check_admin(&key)?;
    let window = q.window()?;
    let client = client_for(&state, &db).await?;
    Ok(Json(archive::estimate(&client, window).await.map_err(
        |e| ApiError::unavailable("estimate the export", e),
    )?))
}

/// A single-use link the browser then navigates to, for a minute.
async fn export_start(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
    Path(db): Path<String>,
    Json(q): Json<WindowQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    check_admin(&key)?;
    let window = q.window()?;
    let client = client_for(&state, &db).await?;
    let estimate = archive::estimate(&client, window)
        .await
        .map_err(|e| ApiError::unavailable("estimate the export", e))?;
    if estimate.empty {
        return Err(ApiError::bad_request(format!(
            "database '{db}' holds nothing in that window to export"
        )));
    }
    let token = state.exports.issue(&db, window);
    Ok(Json(json!({ "url": format!("/v1/exports/{token}") })))
}

async fn export_download(
    State(state): State<St>,
    Path(token): Path<String>,
) -> Result<Response, ApiError> {
    let link = state
        .exports
        .redeem(&token)
        .ok_or_else(|| ApiError::not_found("this export link is unknown, used or expired"))?;
    let client = state.dbs.connect_current(&link.database).await?;
    let (out, chunks) = tokio::sync::mpsc::channel(4);
    tokio::spawn(archive::export(
        client,
        link.database.clone(),
        link.window,
        out,
    ));
    let body = futures_util::stream::unfold(chunks, |mut chunks| async move {
        chunks.recv().await.map(|chunk| (chunk, chunks))
    });
    let disposition = format!(
        "attachment; filename=\"{}\"",
        archive::file_name(&link.database, link.window)
    );
    Ok((
        [
            (header::CONTENT_TYPE, archive::CONTENT_TYPE.to_string()),
            (header::CONTENT_DISPOSITION, disposition),
        ],
        Body::from_stream(body),
    )
        .into_response())
}

#[derive(Deserialize)]
struct ArchiveImportQuery {
    #[serde(default)]
    replace: bool,
}

/// An archive into a new database, or in place of an existing one.
async fn import_archive(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
    Path(db): Path<String>,
    Query(q): Query<ArchiveImportQuery>,
    req: Request<Body>,
) -> Result<Json<archive::Imported>, ApiError> {
    if let Err(e) = check_admin(&key) {
        read_refused_upload(req.into_body()).await;
        return Err(e);
    }
    let mut reader = archive::Reader::new(req.into_body().into_data_stream());
    let proved = if q.replace {
        check_admin_reauthenticated(&key)
    } else {
        Ok(())
    };
    // Read whole: an admin may upload this much anyway, as a new database.
    if let Err(e) = proved {
        reader.discard().await;
        return Err(e);
    }
    // Owned by the process: a client gone partway must still leave the import
    // finished or undone, never between.
    let imported = tokio::spawn(archive::import(state.dbs.clone(), db, q.replace, reader))
        .await
        .map_err(|e| ApiError::internal("finish the import", e))?;
    imported.map(Json).map_err(|e| match e {
        ImportError::BadRequest(m) => ApiError::bad_request(m),
        ImportError::NotFound(m) => ApiError::not_found(m),
        ImportError::Conflict(m) => ApiError::conflict(m),
        ImportError::Unavailable(e) => ApiError::unavailable("import the archive", e),
    })
}

// ---------------------------------------------------------------------------
// Admin: keys + ingest sessions
// ---------------------------------------------------------------------------

async fn keys_list(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
) -> Result<Json<serde_json::Value>, ApiError> {
    check_admin(&key)?;
    Ok(Json(
        json!({ "keys": state.keys.list().await.map_err(ApiError::bad_request)? }),
    ))
}

#[derive(Deserialize)]
struct CreateKeyBody {
    name: String,
    role: String,
    database_pin: Option<String>,
}

async fn keys_create(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
    Json(body): Json<CreateKeyBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    check_admin_reauthenticated(&key)?;
    let role = Role::parse(&body.role)
        .ok_or_else(|| ApiError::bad_request(format!("unknown role '{}'", body.role)))?;
    let (id, plaintext) = state
        .keys
        .create(&body.name, role, body.database_pin.as_deref())
        .await
        .map_err(ApiError::bad_request)?;
    // Plaintext is returned ONCE and never stored
    Ok(Json(json!({ "id": id, "key": plaintext })))
}

async fn keys_disable(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    check_admin(&key)?;
    if state
        .keys
        .set_disabled(id, true)
        .await
        .map_err(ApiError::bad_request)?
    {
        Ok(Json(json!({ "disabled": id })))
    } else {
        Err(ApiError::not_found(format!(
            "key not found or already disabled: {id}"
        )))
    }
}

async fn keys_enable(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    check_admin(&key)?;
    if state
        .keys
        .set_disabled(id, false)
        .await
        .map_err(ApiError::bad_request)?
    {
        Ok(Json(json!({ "enabled": id })))
    } else {
        Err(ApiError::not_found(format!(
            "key not found or not disabled: {id}"
        )))
    }
}

async fn keys_rotate(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    check_admin_reauthenticated(&key)?;
    match state.keys.rotate(id).await.map_err(ApiError::bad_request)? {
        KeyRotation::Rotated(plaintext) => Ok(Json(json!({ "id": id, "key": plaintext }))),
        KeyRotation::NotFound => Err(ApiError::not_found(format!("key not found: {id}"))),
        KeyRotation::Disabled => Err(ApiError::conflict(format!(
            "key {id} is disabled; enable it before rotating it"
        ))),
    }
}

/// Absent leaves a field alone; `"database_pin": null` clears the pin.
#[derive(Deserialize)]
struct EditKeyBody {
    name: Option<String>,
    #[serde(default, deserialize_with = "present")]
    database_pin: Option<Option<String>>,
}

fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Option<String>>, D::Error> {
    Option::deserialize(d).map(Some)
}

async fn keys_edit(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
    Path(id): Path<i64>,
    Json(body): Json<EditKeyBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    check_admin(&key)?;
    let pin = body.database_pin.as_ref().map(Option::as_deref);
    if state
        .keys
        .edit(id, body.name.as_deref(), pin)
        .await
        .map_err(ApiError::bad_request)?
    {
        Ok(Json(json!({ "edited": id })))
    } else {
        Err(ApiError::not_found(format!("key not found: {id}")))
    }
}

async fn keys_delete(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    check_admin_reauthenticated(&key)?;
    if state.keys.delete(id).await.map_err(ApiError::bad_request)? {
        Ok(Json(json!({ "deleted": id })))
    } else {
        Err(ApiError::not_found(format!("key not found: {id}")))
    }
}

/// Whether each secret is saved in a file the gateway owns, or comes from the
/// environment and so must be copied there by hand after a rotation; and
/// whether the configured admin key is one a rotation retired.
async fn secrets_list(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
) -> Result<Json<serde_json::Value>, ApiError> {
    check_admin(&key)?;
    let files = &state.secret_files;
    Ok(Json(json!({
        "db_password": { "persisted": files.pg_password.is_some() },
        "admin_key": {
            "configured": state.keys.bootstrap_configured(),
            "persisted": files.admin_key.is_some(),
            "stale_config": state.keys.stale_config(),
        },
    })))
}

/// The new secret in full, once, and what the operator must do with it.
#[derive(Serialize)]
struct Rotated {
    secret: String,
    persisted: bool,
    note: &'static str,
}

async fn rotate_db_password(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
) -> Result<Json<Rotated>, ApiError> {
    check_admin_reauthenticated(&key)?;
    let _rotation = state.rotation.lock().await;
    let file = state.secret_files.pg_password.as_deref();
    let password = state
        .dbs
        .rotate_pg_password(file)
        .await
        .map_err(|e| match e {
            db::RotationError::Failed(e) => ApiError::internal("rotate the database password", e),
            db::RotationError::Unsaved(e) => ApiError::internal(
                "save the new database password, which is already in force",
                e,
            ),
        })?;
    tracing::warn!("{} rotated the database password", key.name);
    Ok(Json(Rotated {
        secret: password.expose().into(),
        persisted: file.is_some(),
        note: if file.is_some() {
            "Saved in the gateway's password file. Nothing more to do."
        } else {
            "Not saved: put it in the deployment's env as POSTGRES_PASSWORD, for both the \
             backend and the timescaledb services, before the gateway next restarts. Until \
             then a restarted gateway cannot reach the database. Anything else that logs in \
             as this role, such as a backup job or a migration DSN, needs it too."
        },
    }))
}

async fn rotate_admin_key(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
) -> Result<Json<Rotated>, ApiError> {
    check_admin_reauthenticated(&key)?;
    let _rotation = state.rotation.lock().await;
    let file = state.secret_files.admin_key.as_deref();
    let admin_key = state
        .keys
        .rotate_bootstrap_key(file)
        .await
        .map_err(|e| ApiError::internal("rotate the admin key", e))?
        .ok_or_else(|| {
            ApiError::conflict(
                "no admin key is configured (WIRETAP_ADMIN_KEY or WIRETAP_ADMIN_KEY_FILE) \
                 for a new one to replace",
            )
        })?;
    tracing::warn!("{} rotated the admin key", key.name);
    Ok(Json(Rotated {
        secret: admin_key,
        persisted: file.is_some(),
        note: if file.is_some() {
            "Saved in the gateway's admin key file. The old key no longer works."
        } else {
            "Kept across restarts, and the old key stays dead even if the gateway restarts \
             with it. Put the new one in the deployment's env as WIRETAP_ADMIN_KEY too, so \
             the env matches."
        },
    }))
}

async fn ingest_sessions(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
) -> Result<Json<serde_json::Value>, ApiError> {
    check_admin(&key)?;
    Ok(Json(json!({ "sessions": state.sessions.list().await })))
}

// ---------------------------------------------------------------------------
// Admin: daemons and their catalogues
// ---------------------------------------------------------------------------

impl IntoResponse for AssignError {
    fn into_response(self) -> Response {
        match self {
            AssignError::Rejected(findings) => {
                let error = findings
                    .iter()
                    .map(|f| format!("{}: {}", f.field, f.message))
                    .collect::<Vec<_>>()
                    .join("; ");
                let body = CatalogueRejected { error, findings };
                (StatusCode::BAD_REQUEST, Json(body)).into_response()
            }
            AssignError::Conflict(current) => {
                let error = "the assignment changed since it was read".into();
                let body = AssignmentConflict { error, current };
                (StatusCode::CONFLICT, Json(body)).into_response()
            }
            AssignError::Database(e) => {
                ApiError::unavailable("change the assignment", e).into_response()
            }
        }
    }
}

async fn daemons(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
) -> Result<Json<DaemonList>, ApiError> {
    check_admin(&key)?;
    Ok(Json(state.catalogs.daemons().await.map_err(|e| {
        ApiError::unavailable("read the daemons", e)
    })?))
}

async fn assignments_put(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
    Json(body): Json<AssignCatalogue>,
) -> Response {
    if let Err(e) = check_admin(&key) {
        return e.into_response();
    }
    match state.catalogs.assign(&body, &key.name).await {
        Ok(assignment) => Json(AssignedCatalogue {
            daemon_id: body.daemon_id,
            interface: body.interface,
            assignment,
            warnings: Vec::new(),
        })
        .into_response(),
        Err(e) => e.into_response(),
    }
}

async fn assignments_delete(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
    Query(params): Query<UnassignParams>,
) -> Response {
    if let Err(e) = check_admin(&key) {
        return e.into_response();
    }
    match state.catalogs.clear(&params, &key.name).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => e.into_response(),
    }
}

async fn catalog_get(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
    Path(sha): Path<String>,
) -> Result<Json<StoredCatalogue>, ApiError> {
    check_admin(&key)?;
    let blob_sha = hex::decode(&sha)
        .ok()
        .and_then(|b| <[u8; 20]>::try_from(b).ok())
        .ok_or_else(|| ApiError::bad_request(format!("{sha:?} is not a SHA-1")))?;
    let stored = state
        .catalogs
        .stored(&blob_sha)
        .await
        .map_err(|e| ApiError::unavailable("read the catalogue", e))?;
    stored
        .map(Json)
        .ok_or_else(|| ApiError::not_found(format!("no catalogue {sha}")))
}

#[derive(Deserialize)]
struct LogsQuery {
    level: Option<String>,
    limit: Option<usize>,
}

/// The ring's newest `limit` records (200 by default) at `level` or louder,
/// oldest first.
async fn logs(
    State(state): State<St>,
    Extension(key): Extension<KeyInfo>,
    Query(q): Query<LogsQuery>,
) -> Result<Json<LogSnapshot>, ApiError> {
    check_admin(&key)?;
    let level = q
        .level
        .as_deref()
        .map(log_level)
        .transpose()
        .map_err(ApiError::bad_request)?;
    let mut snapshot = state.logs.snapshot();
    keep_newest(&mut snapshot.records, level, q.limit.unwrap_or(200));
    Ok(Json(snapshot))
}

fn log_level(name: &str) -> Result<LogLevel, String> {
    LogLevel::LADDER
        .into_iter()
        .find(|level| level.as_str().eq_ignore_ascii_case(name))
        .ok_or_else(|| format!("unknown level '{name}'"))
}

/// The limit applies after the filter, or the last two errors in a busy INFO
/// stream would be none.
fn keep_newest(records: &mut Vec<Arc<LogRecord>>, min: Option<LogLevel>, limit: usize) {
    records.retain(|r| min.is_none_or(|min| r.level >= min));
    records.drain(..records.len().saturating_sub(limit));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::failure::Failure;
    use bytes::Bytes;
    use std::collections::HashMap;
    use std::time::Instant;
    use wslib_can::CanFrame;
    use wslib_wiretap_gateway_api::ErrorBody;
    use wslib_wiretap_protocol::import;
    use wslib_wiretap_protocol::ingest::RecordFields;

    fn states(pairs: &[(&str, db::DbSchemaState)]) -> HashMap<String, db::DbSchemaState> {
        pairs
            .iter()
            .map(|(n, s)| (n.to_string(), s.clone()))
            .collect()
    }

    /// This is what an external monitor alerts on, and it is the only schema
    /// signal available without an API key.
    #[test]
    fn the_consensus_reports_the_shared_version_when_they_agree() {
        let s = states(&[
            ("a", db::DbSchemaState::Current { version: 1 }),
            ("b", db::DbSchemaState::Current { version: 1 }),
        ]);
        assert_eq!(schema_consensus(&s), "v1");
    }

    /// A database behind and *not* being migrated still refuses reads. Folding
    /// it into the version tally reported a tidy "v0" while nothing could be
    /// read — which is what an operator running with automatic migration off
    /// would have seen.
    #[test]
    fn a_database_left_behind_is_not_a_clean_consensus() {
        let s = states(&[
            ("a", db::DbSchemaState::Current { version: 1 }),
            ("b", db::DbSchemaState::Pending { version: 0 }),
        ]);
        assert_eq!(schema_consensus(&s), "behind");

        let all_behind = states(&[("a", db::DbSchemaState::Pending { version: 0 })]);
        assert_eq!(schema_consensus(&all_behind), "behind");
    }

    /// Most urgent first: a failure outranks a migration in progress, which
    /// outranks a version disagreement.
    #[test]
    fn the_consensus_reports_the_most_urgent_state() {
        let s = states(&[
            ("a", db::DbSchemaState::Current { version: 1 }),
            (
                "b",
                db::DbSchemaState::Migrating {
                    since: Instant::now(),
                },
            ),
        ]);
        assert_eq!(schema_consensus(&s), "migrating");

        let s = states(&[
            (
                "a",
                db::DbSchemaState::Migrating {
                    since: Instant::now(),
                },
            ),
            (
                "b",
                db::DbSchemaState::Failed {
                    version: 0,
                    error: "boom".into(),
                    since: Instant::now(),
                },
            ),
        ]);
        assert_eq!(schema_consensus(&s), "failed");
    }

    /// Never a database name: this endpoint is unauthenticated.
    #[test]
    fn the_consensus_never_leaks_a_database_name() {
        let s = states(&[(
            "site_a_can",
            db::DbSchemaState::Failed {
                version: 0,
                error: "connection to site_a_can refused".into(),
                since: Instant::now(),
            },
        )]);
        assert!(!schema_consensus(&s).contains("site_a_can"));
    }

    async fn answered(e: impl Into<ApiError>) -> (u16, String) {
        let response = e.into().into_response();
        let status = response.status().as_u16();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await;
        (status, String::from_utf8(body.unwrap().to_vec()).unwrap())
    }

    #[tokio::test]
    async fn a_query_blames_the_client_only_for_its_request() {
        assert_eq!(
            answered(sql::QueryError::BadRequest("bad cursor".into())).await,
            (400, r#"{"error":"bad cursor"}"#.into())
        );
        let failed = Failure::from("Query failed: db error".to_string());
        assert_eq!(
            answered(sql::QueryError::Database(failed)).await,
            (503, r#"{"error":"could not query the database"}"#.into())
        );
    }

    #[tokio::test]
    async fn a_database_not_ready_says_so_and_an_outage_keeps_its_cause_back() {
        assert_eq!(
            answered(db::DbError::NotReady("'archive' is migrating".into())).await,
            (503, r#"{"error":"'archive' is migrating"}"#.into())
        );
        let outage = Failure::from("connect to 'archive' failed".to_string());
        assert_eq!(
            answered(db::DbError::Unavailable(outage)).await,
            (503, r#"{"error":"could not reach the database"}"#.into())
        );
    }

    #[tokio::test]
    async fn a_database_failure_reaches_the_log_and_not_the_caller_on_either_listener() {
        let logs = wslib_telemetry::Logs::new(&["wiretap_backend"]);
        let _logging = tracing::subscriber::set_default(logs.subscriber());
        let (socket, tcp) = gateway_on_app_socket("withheld", 0).await;

        let (status, _, by_key) = exchange(
            tcp,
            "GET",
            "/v1/admin/daemons",
            Some("bootstrap"),
            "text/plain",
            b"",
        )
        .await;
        assert_eq!(status, 503);
        let path = format!("{BASE}/v1/admin/daemons");
        let (status, by_console) = over_socket(&socket, &path, &asserting("admin")).await;
        assert_eq!(status, 503);
        for body in [by_key, by_console] {
            assert_eq!(body, r#"{"error":"could not read the daemons"}"#);
        }

        let causes: Vec<String> = logs
            .snapshot()
            .records
            .iter()
            .filter(|r| r.message.contains("/v1/admin/daemons 503"))
            .flat_map(|r| r.fields.clone())
            .filter_map(|(name, cause)| (name == "cause").then_some(cause))
            .collect();
        assert_eq!(causes.len(), 2, "{causes:?}");
        for cause in causes {
            let connecting = "connect to 'wiretap' failed: error connecting to server: ";
            assert!(cause.starts_with(connecting), "{cause}");
        }
    }

    #[tokio::test]
    #[ignore = "needs TimescaleDB; see live_databases"]
    async fn a_query_postgres_fails_is_logged_in_its_words_and_one_it_refuses_is_answered() {
        let logs = wslib_telemetry::Logs::new(&["wiretap_backend"]);
        let _logging = tracing::subscriber::set_default(logs.subscriber());
        let name = db::tests::fresh_database("p_withheld", "").await;
        let dbs = db::tests::live_databases(true);
        dbs.migrate_one(&name).await.unwrap();
        db::tests::run(&name, "DROP TABLE events").await;
        let at = gateway(dbs).await;
        let events = format!("/v1/db/{name}/events");
        let key = Some("bootstrap");

        let (status, body) = request_to(at, "GET", &events, key, None).await;
        assert_eq!(
            (status, body),
            (503, json!({ "error": "could not query the database" }))
        );
        let records = logs.snapshot().records;
        let cause = records
            .iter()
            .flat_map(|r| &r.fields)
            .find_map(|(name, cause)| (name == "cause").then_some(cause))
            .unwrap();
        assert_eq!(
            cause,
            "event list failed: ERROR: relation \"public.events\" does not exist"
        );

        let frames = format!("/v1/db/{name}/frames?start=yesterdayish");
        let (status, body) = request_to(at, "GET", &frames, key, None).await;
        assert_eq!(
            (status, body),
            (400, json!({ "error": "Frame query failed: db error" }))
        );
    }

    #[test]
    fn an_empty_cluster_is_unknown_not_a_version() {
        assert_eq!(schema_consensus(&HashMap::new()), "unknown");
    }

    fn logged(levels: &[LogLevel]) -> Vec<Arc<LogRecord>> {
        let logs = wslib_telemetry::Logs::new(&["wiretap_backend"]);
        tracing::subscriber::with_default(logs.subscriber(), || {
            for (i, level) in levels.iter().enumerate() {
                match level {
                    LogLevel::Error => tracing::error!("{i}"),
                    LogLevel::Warn => tracing::warn!("{i}"),
                    LogLevel::Info => tracing::info!("{i}"),
                    _ => tracing::debug!("{i}"),
                }
            }
        });
        logs.snapshot().records
    }

    fn messages(records: &[Arc<LogRecord>]) -> Vec<&str> {
        records.iter().map(|r| r.message.as_str()).collect()
    }

    #[test]
    fn a_level_filter_keeps_everything_at_least_that_severe_oldest_first() {
        use LogLevel::*;
        let mut records = logged(&[Error, Warn, Info, Debug, Warn]);
        keep_newest(&mut records, Some(Warn), 10);
        assert_eq!(messages(&records), ["0", "1", "4"]);
    }

    #[test]
    fn the_limit_keeps_the_newest_after_the_filter() {
        use LogLevel::*;
        let mut records = logged(&[Error, Info, Info, Info, Error, Info]);
        keep_newest(&mut records, Some(Error), 2);
        assert_eq!(messages(&records), ["0", "4"]);
        let mut records = logged(&[Error, Info, Info]);
        keep_newest(&mut records, None, 2);
        assert_eq!(messages(&records), ["1", "2"]);
    }

    #[test]
    fn a_level_is_named_in_either_case() {
        assert_eq!(log_level("WARN"), Ok(LogLevel::Warn));
        assert_eq!(log_level("info"), Ok(LogLevel::Info));
        assert!(log_level("loud").is_err());
    }

    /// The router over `dbs`, taking the key `bootstrap` as admin.
    async fn gateway(dbs: db::Databases) -> std::net::SocketAddr {
        gateway_with(dbs, &db::tests::config_at(0, false)).await
    }

    fn state_over(dbs: db::Databases, secret_files: crate::secrets::SecretFiles) -> St {
        let sessions = crate::ingest::Sessions::default();
        Arc::new(AppState {
            keys: crate::keys::KeyStore::new(dbs.clone(), Some("bootstrap")),
            catalogs: crate::catalogs::Catalogs::new(dbs.clone(), sessions.clone()),
            dbs,
            sessions,
            logs: wslib_telemetry::Logs::new(&[]),
            secret_files,
            rotation: Default::default(),
            exports: Default::default(),
        })
    }

    async fn gateway_with(dbs: db::Databases, config: &Config) -> std::net::SocketAddr {
        let state = state_over(dbs, config.secret_files.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app =
            router(state, config).into_make_service_with_connect_info::<std::net::SocketAddr>();
        tokio::spawn(async move { axum::serve(listener, app).await });
        addr
    }

    async fn request(
        method: &str,
        path: &str,
        key: Option<&str>,
        body: Option<serde_json::Value>,
    ) -> (u16, serde_json::Value) {
        let at = gateway(db::tests::unreachable_databases(true)).await;
        request_to(at, method, path, key, body).await
    }

    async fn request_to(
        at: std::net::SocketAddr,
        method: &str,
        path: &str,
        key: Option<&str>,
        body: Option<serde_json::Value>,
    ) -> (u16, serde_json::Value) {
        let body = body.map(|b| b.to_string()).unwrap_or_default();
        send_to(at, method, path, key, "application/json", body.as_bytes()).await
    }

    async fn send(
        method: &str,
        path: &str,
        key: Option<&str>,
        content_type: &str,
        body: &[u8],
    ) -> (u16, serde_json::Value) {
        let at = gateway(db::tests::unreachable_databases(true)).await;
        send_to(at, method, path, key, content_type, body).await
    }

    /// The status, and the body as JSON (`null` when it is not).
    async fn send_to(
        at: std::net::SocketAddr,
        method: &str,
        path: &str,
        key: Option<&str>,
        content_type: &str,
        body: &[u8],
    ) -> (u16, serde_json::Value) {
        let (status, _, body) = exchange(at, method, path, key, content_type, body).await;
        (status, serde_json::from_str(&body).unwrap_or_default())
    }

    /// The status, the head and the body.
    async fn exchange(
        at: std::net::SocketAddr,
        method: &str,
        path: &str,
        key: Option<&str>,
        content_type: &str,
        body: &[u8],
    ) -> (u16, String, String) {
        let stream = tokio::net::TcpStream::connect(at).await.unwrap();
        let auth = key.map_or(String::new(), |k| format!("Authorization: Bearer {k}\r\n"));
        exchange_over(stream, method, path, &auth, content_type, body).await
    }

    /// `headers` is whole lines, each ending in CRLF.
    async fn exchange_over(
        mut stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
        method: &str,
        path: &str,
        headers: &str,
        content_type: &str,
        body: &[u8],
    ) -> (u16, String, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let head = format!(
            "{method} {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n{headers}\
             Content-Type: {content_type}\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(body).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        (status, head.to_string(), body.to_string())
    }

    /// A gateway under `base_path` with an admin bundle of one `index.html`
    /// and one asset, and an unreachable database.
    async fn gateway_under(base_path: &str) -> std::net::SocketAddr {
        let mut config = config_with_admin_bundle();
        config.base_path = base_path.into();
        gateway_with(db::tests::unreachable_databases(false), &config).await
    }

    fn scratch_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("wiretap-{}-{tag}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Each bundle gets its own directory: `fs::write` truncates first, so a
    /// test reading a bundle another test is rewriting serves it empty.
    fn config_with_admin_bundle() -> Config {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let admin_dir = scratch_dir(&format!("admin-{n}"));
        std::fs::create_dir_all(admin_dir.join("assets")).unwrap();
        std::fs::write(admin_dir.join("index.html"), "the admin index").unwrap();
        std::fs::write(admin_dir.join("assets/app.js"), "the admin script").unwrap();
        let mut config = db::tests::config_at(0, false);
        config.admin_dir = admin_dir;
        config
    }

    /// A gateway on an app socket under [`BASE`], also on TCP at the root,
    /// taking the key `bootstrap` as admin. The console is this test's uid,
    /// moved by `console_offset`.
    async fn gateway_on_app_socket(
        tag: &str,
        console_offset: u32,
    ) -> (std::path::PathBuf, std::net::SocketAddr) {
        use std::os::unix::fs::MetadataExt;
        let dir = scratch_dir(&format!("socket-{tag}"));
        let config = config_with_admin_bundle();
        let socket = AppSocket {
            path: dir.join("app.sock"),
            console_uid: std::fs::metadata(&dir).unwrap().uid() + console_offset,
            base_path: BASE.into(),
        };
        let dbs = db::tests::unreachable_databases(false);
        let listener = bind_app_socket(&socket.path).unwrap();
        let app = app_socket_router(
            state_over(dbs.clone(), Default::default()),
            &config,
            &socket,
        )
        .into_make_service_with_connect_info::<SocketPeer>();
        tokio::spawn(async move { axum::serve(listener, app).await });
        (socket.path, gateway_with(dbs, &config).await)
    }

    async fn over_socket(socket: &std::path::Path, path: &str, headers: &str) -> (u16, String) {
        let stream = tokio::net::UnixStream::connect(socket).await.unwrap();
        let (status, _, body) =
            exchange_over(stream, "GET", path, headers, "text/plain", b"").await;
        (status, body)
    }

    fn asserting(role: &str) -> String {
        format!("Appliance-Identity: v1; id=a1; user=Zo%C3%AB; role={role}\r\n")
    }

    async fn get(at: std::net::SocketAddr, path: &str) -> (u16, String, String) {
        exchange(at, "GET", path, None, "text/plain", b"").await
    }

    const BASE: &str = "/apps/wiretap-gateway";

    #[tokio::test]
    async fn without_a_base_path_the_routes_are_at_the_root() {
        let at = gateway_under("").await;
        assert_eq!(get(at, "/v1/health").await.0, 200);
        assert_eq!(get(at, "/v1/databases").await.0, 401);
        assert_eq!(get(at, "/admin/").await.2, "the admin index");
        assert_eq!(get(at, &format!("{BASE}/v1/health")).await.0, 404);
    }

    #[tokio::test]
    async fn with_a_base_path_every_route_moves_under_it() {
        let at = gateway_under(BASE).await;
        assert_eq!(get(at, &format!("{BASE}/v1/health")).await.0, 200);
        assert_eq!(get(at, &format!("{BASE}/v1/databases")).await.0, 401);
        assert_eq!(get(at, &format!("{BASE}/healthz")).await.0, 503);
        for path in ["/", "/v1/health", "/v1/databases", "/healthz", "/admin/"] {
            assert_eq!(get(at, path).await.0, 404, "{path} outside the base");
        }
    }

    #[tokio::test]
    async fn the_admin_bundle_is_served_under_the_base() {
        let at = gateway_under(BASE).await;
        let admin = format!("{BASE}/admin");
        assert_eq!(get(at, &format!("{admin}/")).await.2, "the admin index");
        assert_eq!(
            get(at, &format!("{admin}/assets/app.js")).await.2,
            "the admin script"
        );
        assert_eq!(
            get(at, &format!("{admin}/no-such-tab")).await.2,
            "the admin index"
        );
        assert_eq!(
            get(at, &format!("{admin}/assets")).await.2,
            "the admin index"
        );

        let (status, head, _) = get(at, &admin).await;
        assert_eq!(status, 308);
        assert!(
            head.to_ascii_lowercase()
                .contains("\r\nlocation: admin/\r\n"),
            "{head}"
        );
    }

    #[tokio::test]
    async fn the_base_where_the_console_opens_the_app_goes_to_the_admin_bundle() {
        for (base, paths) in [("", vec!["/"]), (BASE, vec![BASE, &format!("{BASE}/")])] {
            let at = gateway_under(base).await;
            for path in paths {
                let (status, head, _) = get(at, path).await;
                assert_eq!(status, 303, "{path}");
                assert!(
                    head.to_ascii_lowercase()
                        .contains(&format!("\r\nlocation: {base}/admin/\r\n")),
                    "{head}"
                );
            }
        }
    }

    #[tokio::test]
    async fn the_console_is_answered_on_the_socket_under_the_app_base() {
        let (socket, _) = gateway_on_app_socket("console", 0).await;
        let at = |path: &str| format!("{BASE}{path}");
        let whoami = at("/v1/whoami");

        let (status, body) = over_socket(&socket, &whoami, &asserting("hostadmin")).await;
        assert_eq!(status, 200);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap(),
            json!({ "via": "console", "name": "Zoë", "role": "admin" })
        );
        let (status, body) = over_socket(&socket, &whoami, &asserting("viewer")).await;
        assert_eq!((status, body.contains(r#""role":"read""#)), (200, true));
        assert_eq!(
            over_socket(&socket, &at("/v1/admin/keys"), &asserting("viewer"))
                .await
                .0,
            403
        );

        assert_eq!(over_socket(&socket, &whoami, "").await.0, 401);
        let bearer = "Authorization: Bearer bootstrap\r\n";
        assert_eq!(over_socket(&socket, &whoami, bearer).await.0, 401);
        let malformed = "Appliance-Identity: v1; id=a1; user=ops; role=root\r\n";
        assert_eq!(over_socket(&socket, &whoami, malformed).await.0, 400);

        assert_eq!(over_socket(&socket, &at("/healthz"), "").await.0, 503);
        assert_eq!(
            over_socket(&socket, &at("/admin/"), "").await.1,
            "the admin index"
        );
        assert_eq!(over_socket(&socket, "/healthz", "").await.0, 404);
    }

    /// Every route that names a database.
    const DATABASE_ROUTES: [(&str, &str); 28] = [
        ("DELETE", "/v1/databases/{db}"),
        ("POST", "/v1/databases/{db}/export"),
        ("GET", "/v1/databases/{db}/export/estimate"),
        ("POST", "/v1/databases/{db}/import"),
        ("POST", "/v1/databases/{db}/import?replace=true"),
        ("POST", "/v1/databases/{db}/migrate"),
        ("POST", "/v1/databases/{db}/rollup/refresh"),
        ("GET", "/v1/db/{db}/time-bounds"),
        ("GET", "/v1/db/{db}/inventory"),
        ("GET", "/v1/db/{db}/frames"),
        ("POST", "/v1/db/{db}/payloads"),
        ("GET", "/v1/db/{db}/events"),
        ("POST", "/v1/db/{db}/events"),
        ("PATCH", "/v1/db/{db}/events/1"),
        ("DELETE", "/v1/db/{db}/events/1"),
        ("POST", "/v1/db/{db}/query/byte-changes"),
        ("POST", "/v1/db/{db}/query/frame-changes"),
        ("POST", "/v1/db/{db}/query/mirror-validation"),
        ("POST", "/v1/db/{db}/query/mux-statistics"),
        ("POST", "/v1/db/{db}/query/first-last"),
        ("POST", "/v1/db/{db}/query/frequency"),
        ("POST", "/v1/db/{db}/query/distribution"),
        ("POST", "/v1/db/{db}/query/gap-analysis"),
        ("POST", "/v1/db/{db}/query/pattern-search"),
        ("GET", "/v1/db/{db}/activity"),
        ("POST", "/v1/db/{db}/activity/1/cancel"),
        ("DELETE", "/v1/db/{db}/activity/1"),
        ("POST", "/v1/db/{db}/import"),
    ];

    #[tokio::test]
    async fn the_gateways_own_database_is_refused_wherever_a_database_is_named() {
        let at = gateway(db::tests::unreachable_databases(true)).await;
        let refusal = json!({ "error": db::protected("wiretap") });
        let upload = vec![b'x'; 1 << 20];
        for (method, path) in DATABASE_ROUTES {
            let path = path.replace("{db}", "wiretap");
            let answer = send_to(at, method, &path, Some("bootstrap"), "text/plain", &upload).await;
            assert_eq!(answer, (403, refusal.clone()), "{method} {path}");
            let other = path.replace("wiretap", "archive");
            let (status, _) =
                send_to(at, method, &other, Some("bootstrap"), "text/plain", b"").await;
            assert_ne!(status, 403, "{method} {other}");
        }
        let create = json!({ "name": "wiretap" });
        let answer = request_to(at, "POST", "/v1/databases", Some("bootstrap"), Some(create)).await;
        assert_eq!(answer, (403, refusal));
    }

    #[tokio::test]
    async fn a_refused_upload_is_read_only_so_far() {
        let endless = futures_util::stream::repeat_with(|| {
            Ok::<_, std::io::Error>(Bytes::from(vec![0; 1 << 16]))
        });
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            read_refused_upload(Body::from_stream(endless)),
        )
        .await
        .unwrap();
    }

    /// Refused before PostgreSQL is asked anything, and after the whole body
    /// is read, so the client sees why.
    #[tokio::test]
    async fn an_upload_that_is_not_an_archive_is_a_400_saying_why() {
        let (status, err) = send(
            "POST",
            "/v1/databases/archive/import",
            Some("bootstrap"),
            archive::CONTENT_TYPE,
            &[b'x'; 1 << 20],
        )
        .await;
        assert_eq!(status, 400, "{err}");
        assert_eq!(err["error"], "this is not a WireTAP archive");
    }

    /// A body only where the handler reads one: a server that answers without
    /// reading the body closes on unread bytes, which resets the connection
    /// before the client has read the answer.
    const REAUTHENTICATED_ROUTES: [(&str, &str, &[u8]); 7] = [
        (
            "POST",
            "/v1/admin/keys",
            br#"{"name":"probe","role":"read"}"#,
        ),
        ("POST", "/v1/admin/keys/1/rotate", b""),
        ("DELETE", "/v1/admin/keys/1", b""),
        ("POST", "/v1/admin/secrets/db-password/rotate", b""),
        ("POST", "/v1/admin/secrets/admin-key/rotate", b""),
        ("DELETE", "/v1/databases/archive", b""),
        ("POST", "/v1/databases/archive/import?replace=true", b""),
    ];

    /// The database is unreachable, so an allowed request fails further in,
    /// and only the gate answers 403.
    #[tokio::test]
    async fn behind_the_console_a_credential_or_a_database_needs_a_recent_password() {
        let (socket, tcp) = gateway_on_app_socket("reauth", 0).await;
        // Both on both listeners: the socket must not read the key, and TCP
        // must not read the assertion.
        let headers = |reauth: Option<i64>| {
            let proof = reauth.map_or(String::new(), |at| format!("; reauth={at}"));
            format!(
                "Authorization: Bearer bootstrap\r\n\
                 Appliance-Identity: v1; id=a1; user=ops; role=admin{proof}\r\n"
            )
        };
        let ask =
            |method: &'static str, path: &'static str, body: &'static [u8], reauth: Option<i64>| {
                let socket = socket.clone();
                let headers = headers(reauth);
                async move {
                    let stream = tokio::net::UnixStream::connect(socket).await.unwrap();
                    let path = format!("{BASE}{path}");
                    let (status, _, body) =
                        exchange_over(stream, method, &path, &headers, "application/json", body)
                            .await;
                    (status, body)
                }
            };
        let now = chrono::Utc::now().timestamp();
        let stale = now - console::REAUTHENTICATION_WINDOW.num_seconds() - 1;

        for (method, path, body) in REAUTHENTICATED_ROUTES {
            for reauth in [None, Some(stale), Some(now + 60)] {
                let (status, answer) = ask(method, path, body, reauth).await;
                assert_eq!(status, 403, "{method} {path} {reauth:?}: {answer}");
                let error: ErrorBody = serde_json::from_str(&answer).unwrap();
                assert_eq!(
                    error.error,
                    format!("{} in the last 5 minutes", console::STALE_PROOF)
                );
            }
            let (status, answer) = ask(method, path, body, Some(now)).await;
            assert_ne!(status, 403, "{method} {path} fresh: {answer}");
            for malformed in [-5, i64::MAX] {
                let (status, answer) = ask(method, path, b"", Some(malformed)).await;
                assert_eq!(status, 400, "{method} {path} {malformed}: {answer}");
            }

            let stream = tokio::net::TcpStream::connect(tcp).await.unwrap();
            let stale_headers = headers(Some(stale));
            let (status, _, answer) = exchange_over(
                stream,
                method,
                path,
                &stale_headers,
                "application/json",
                body,
            )
            .await;
            assert_ne!(status, 403, "{method} {path} by key: {answer}");
        }

        for (method, path, body) in [
            ("POST", "/v1/admin/keys/1/disable", b"" as &[u8]),
            ("POST", "/v1/admin/keys/1/enable", b""),
            ("PATCH", "/v1/admin/keys/1", br#"{"name":"probe"}"#),
            ("GET", "/v1/admin/keys", b""),
            ("POST", "/v1/databases/archive/import", b""),
        ] {
            let (status, answer) = ask(method, path, body, Some(stale)).await;
            assert_ne!(status, 403, "{method} {path}: {answer}");
        }
    }

    #[tokio::test]
    async fn anybody_but_the_console_is_nobody_on_the_socket() {
        let (socket, _) = gateway_on_app_socket("other", 1).await;
        let whoami = format!("{BASE}/v1/whoami");
        assert_eq!(
            over_socket(&socket, &whoami, &asserting("admin")).await.0,
            401
        );
        let malformed = "Appliance-Identity: v2\r\n";
        assert_eq!(over_socket(&socket, &whoami, malformed).await.0, 401);
        assert_eq!(
            over_socket(&socket, &format!("{BASE}/healthz"), "").await.0,
            503
        );
    }

    #[tokio::test]
    async fn tcp_ignores_the_identity_header_and_stays_at_its_own_base() {
        let (_, tcp) = gateway_on_app_socket("tcp", 0).await;
        let ask = |headers: String| async move {
            let stream = tokio::net::TcpStream::connect(tcp).await.unwrap();
            let (status, _, body) =
                exchange_over(stream, "GET", "/v1/whoami", &headers, "text/plain", b"").await;
            (status, body)
        };
        assert_eq!(ask(asserting("admin")).await.0, 401);
        let (status, body) = ask(format!(
            "Authorization: Bearer bootstrap\r\n{}",
            asserting("viewer")
        ))
        .await;
        assert_eq!(status, 200);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap(),
            json!({ "via": "key", "name": "bootstrap-admin", "role": "admin" })
        );
        assert_eq!(get(tcp, "/healthz").await.0, 503);
        assert_eq!(get(tcp, &format!("{BASE}/healthz")).await.0, 404);
    }

    /// Unreachable here; the 200 side needs a live Postgres.
    #[tokio::test]
    async fn healthz_fails_while_the_database_is_unreachable() {
        assert_eq!(get(gateway_under("").await, "/healthz").await.0, 503);
    }

    #[tokio::test]
    #[ignore = "needs TimescaleDB; see db::tests::live_databases"]
    async fn healthz_passes_while_the_database_answers() {
        let mut config = db::tests::config_at(0, false);
        config.base_path = BASE.into();
        let at = gateway_with(db::tests::live_databases(false), &config).await;
        assert_eq!(get(at, &format!("{BASE}/healthz")).await.0, 200);
    }

    #[tokio::test]
    #[ignore = "needs TimescaleDB; see db::tests::live_databases"]
    async fn migrate_starts_one_behind_database_and_leaves_the_others_behind() {
        use db::tests::{archived, buffer_exists, frames, until_label, version_on_disk};
        let chosen = db::tests::behind_database("chosen").await;
        let other = db::tests::behind_database("other").await;
        let dbs = db::tests::live_databases(false);
        db::tests::sweep(&dbs).await;
        for name in [&chosen, &other] {
            dbs.write_rows(name, &frames(0x7D0, 1_700_000_000_000_000, 3))
                .await
                .unwrap();
        }
        let at = gateway(dbs.clone()).await;
        let migrate = |name: &str| {
            let path = format!("/v1/databases/{name}/migrate");
            async move { request_to(at, "POST", &path, Some("bootstrap"), None).await }
        };

        let (status, body) = migrate(&chosen).await;
        assert_eq!((status, &body), (200, &json!({ "status": "started" })));
        let (status, _) = migrate(&chosen).await;
        assert_eq!(status, 409, "a second start while it runs");

        until_label(&dbs, &chosen, "current").await;
        assert_eq!(
            version_on_disk(&dbs, &chosen).await,
            Some(schema::SCHEMA_VERSION)
        );
        assert_eq!(archived(&chosen, 0x7D0).await, (3, 3));
        assert_eq!(db::tests::state_of(&dbs, &other).await.label(), "pending");
        assert_eq!(
            version_on_disk(&dbs, &other).await,
            Some(schema::SCHEMA_VERSION - 1)
        );
        assert!(
            buffer_exists(&other).await,
            "the other's buffer was drained"
        );

        let (status, _) = migrate(&chosen).await;
        assert_eq!(status, 409, "a start on a current database");
        let (status, _) = migrate("no_such_database").await;
        assert_eq!(status, 404);

        for name in [&chosen, &other] {
            dbs.delete_database(name).await.unwrap();
        }
    }

    #[tokio::test]
    #[ignore = "needs TimescaleDB; see db::tests::live_databases"]
    async fn the_databases_list_shows_a_migration_advancing_chunk_by_chunk() {
        let name = db::tests::seeded_v4_database("progress", 40, 2880).await;
        let dbs = db::tests::live_databases(false);
        db::tests::sweep(&dbs).await;
        let at = gateway(dbs.clone()).await;
        let path = format!("/v1/databases/{name}/migrate");
        let (status, _) = request_to(at, "POST", &path, Some("bootstrap"), None).await;
        assert_eq!(status, 200);

        // Read as the list reads it, but without a connection to every other
        // database in the cluster between samples.
        let client = dbs.connect_raw(&name).await.unwrap();
        let mut seen = Vec::new();
        let mut listed = serde_json::Value::Null;
        tokio::time::timeout(std::time::Duration::from_secs(120), async {
            while db::tests::state_of(&dbs, &name).await.label() != "current" {
                let now = schema::migration_progress(&client).await.unwrap();
                let done = now.as_ref().and_then(|p| p.chunks_done);
                if done.is_some() && seen.last() != done.as_ref() {
                    seen.extend(done);
                }
                if listed.is_null() && now.is_some_and(|p| p.phase != "backfill") {
                    let (_, list) =
                        request_to(at, "GET", "/v1/databases", Some("bootstrap"), None).await;
                    listed = list["databases"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .find(|d| d["name"] == name.as_str())
                        .unwrap()["migration"]
                        .clone();
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the migration never finished");

        let total = listed["chunks_total"].as_i64().unwrap();
        assert!(total >= 40, "{listed}");
        assert!(seen.len() > 2, "chunks_done never advanced: {seen:?}");
        assert!(seen.windows(2).all(|w| w[0] < w[1]), "{seen:?}");
        assert_eq!(seen.last().copied(), Some(total as i32));
        assert_eq!(listed["chunks_done"], total, "{listed}");
        assert_eq!(
            listed["rows_done"],
            40 * 2880 / 3,
            "every Modbus row: {listed}"
        );
        for field in [
            "current_chunk_start",
            "compressed_left",
            "uncompressed_left",
            "avg_s_compressed",
            "avg_s_uncompressed",
            "last_error",
            "updated_at",
        ] {
            assert!(listed.get(field).is_some(), "no {field}: {listed}");
        }
        dbs.delete_database(&name).await.unwrap();
    }

    #[tokio::test]
    #[ignore = "needs TimescaleDB; see db::tests::live_databases"]
    async fn a_read_for_one_bus_sees_only_its_frames_and_says_so() {
        let name = db::tests::fresh_database(
            "inventory_bus",
            "INSERT INTO public.capture_frame (ts, protocol, id, flags, dlc, data_bytes, bus)
               SELECT to_timestamp(1700000000 + s), 'can', id, 0, 8, '\\x01', bus
                 FROM (VALUES (1, 256, 0), (2, 256, 0), (3, 256, 1), (4, 512, 1)) f(s, id, bus)",
        )
        .await;
        let dbs = db::tests::live_databases(false);
        dbs.migrate_one(&name).await.unwrap();
        dbs.refresh_rollup(&name).await.unwrap();
        let at = gateway(dbs.clone()).await;
        let inventory = |query: &str| {
            let path = format!("/v1/db/{name}/inventory?{query}");
            async move {
                let (status, body) = request_to(at, "GET", &path, Some("bootstrap"), None).await;
                assert_eq!(status, 200, "{body}");
                let bus = body["bus"].as_i64();
                let entries = body["entries"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|e| {
                        assert_eq!(e["bus"].as_i64(), bus, "{body}");
                        (
                            e["frame_id"].as_i64().unwrap(),
                            e["count"].as_i64().unwrap(),
                        )
                    })
                    .collect::<Vec<_>>();
                (entries, bus)
            }
        };
        let post = |what: &str, body: serde_json::Value| {
            let path = format!("/v1/db/{name}/{what}");
            async move {
                let (status, body) =
                    request_to(at, "POST", &path, Some("bootstrap"), Some(body)).await;
                assert_eq!(status, 200, "{body}");
                body
            }
        };

        assert_eq!(inventory("").await, (vec![(256, 3), (512, 1)], None));
        assert_eq!(
            inventory("bus=1").await,
            (vec![(256, 1), (512, 1)], Some(1))
        );
        assert_eq!(
            inventory("start=2023-01-01T00:00:00Z&bus=0").await,
            (vec![(256, 2)], Some(0))
        );

        let every = post("payloads", serde_json::json!({ "frame_id": 256 })).await;
        assert_eq!(every["payloads"].as_array().unwrap().len(), 3, "{every}");
        assert!(every.get("bus").is_none(), "{every}");
        let one = post("payloads", serde_json::json!({ "frame_id": 256, "bus": 1 })).await;
        assert_eq!(one["payloads"].as_array().unwrap().len(), 1, "{one}");
        assert_eq!(one["bus"], 1, "{one}");

        let found = post(
            "query/pattern-search",
            serde_json::json!({ "pattern": [1], "pattern_mask": [255], "bus": 0 }),
        )
        .await;
        assert_eq!(found["results"].as_array().unwrap().len(), 2, "{found}");
        assert_eq!(found["stats"]["bus"], 0, "{found}");
        let unfiltered = post("query/first-last", serde_json::json!({ "frame_id": 256 })).await;
        assert!(unfiltered["stats"].get("bus").is_none(), "{unfiltered}");
        dbs.delete_database(&name).await.unwrap();
    }

    #[tokio::test]
    #[ignore = "needs TimescaleDB; see db::tests::live_databases"]
    async fn a_modbus_read_finds_the_rows_stored_as_modbus_rtu() {
        let name = db::tests::seeded_v4_database("modbus_reads", 2, 30).await;
        let dbs = db::tests::live_databases(false);
        db::tests::sweep(&dbs).await;
        dbs.start_migration(&name).await.unwrap();
        db::tests::until_label(&dbs, &name, "current").await;
        let at = gateway(dbs.clone()).await;
        let get = |what: &str| {
            let path = format!("/v1/db/{name}/{what}protocol=modbus");
            async move { request_to(at, "GET", &path, Some("bootstrap"), None).await }
        };

        let (status, inventory) = get("inventory?").await;
        assert_eq!(status, 200, "{inventory}");
        let entries = inventory["entries"].as_array().unwrap();
        assert_eq!(
            entries
                .iter()
                .map(|e| (e["frame_id"].as_i64(), e["count"].as_i64()))
                .collect::<Vec<_>>(),
            [(Some(0x0103), Some(20))]
        );

        let (status, bounds) = get("time-bounds?").await;
        assert_eq!(status, 200, "{bounds}");
        assert!(
            bounds["min_ts_us"].as_i64() < bounds["max_ts_us"].as_i64(),
            "{bounds}"
        );

        let (status, batch) = get("frames?limit=100&").await;
        assert_eq!(status, 200, "{batch}");
        let frames = batch["frames"].as_array().unwrap();
        assert_eq!(frames.len(), 20, "{batch}");
        assert!(
            frames
                .iter()
                .all(|f| f["id"] == 0x0103 && f["crc_valid"] == true),
            "{batch}"
        );
        dbs.delete_database(&name).await.unwrap();
    }

    #[tokio::test]
    #[ignore = "needs TimescaleDB; see db::tests::live_databases"]
    async fn an_import_into_a_database_behind_or_migrating_is_refused() {
        let name = db::tests::behind_database("import_waits").await;
        let dbs = db::tests::live_databases(false);
        db::tests::sweep(&dbs).await;
        let at = gateway(dbs.clone()).await;
        let body = import_body(&[(
            CanFrame::data(0, 0x123, false, false, false, vec![1]),
            false,
        )]);
        let path = format!("/v1/db/{name}/import");
        let import = || {
            send_to(
                at,
                "POST",
                &path,
                Some("bootstrap"),
                "application/x-wiretap-frames",
                &body,
            )
        };

        let (status, err) = import().await;
        assert_eq!(status, 409, "{err}");
        assert_eq!(
            err["error"],
            format!("database '{name}' is waiting for migration; migrate it first")
        );
        db::tests::mark_migrating(&dbs, &name).await;
        let (status, err) = import().await;
        assert_eq!(status, 409, "{err}");
        assert_eq!(err["error"], format!("database '{name}' is migrating"));
        assert!(
            !db::tests::buffer_exists(&name).await,
            "the import was buffered"
        );
        dbs.delete_database(&name).await.unwrap();
    }

    #[tokio::test]
    async fn a_database_is_not_deleted_while_it_migrates() {
        let dbs = db::tests::unreachable_databases(true);
        db::tests::mark_migrating(&dbs, "archive").await;
        let at = gateway(dbs).await;
        let (status, body) = request_to(
            at,
            "DELETE",
            "/v1/databases/archive",
            Some("bootstrap"),
            None,
        )
        .await;
        assert_eq!(status, 409, "{body}");
        assert_eq!(body["error"], "database 'archive' is migrating");
    }

    fn assign(content: &str, provenance: serde_json::Value) -> serde_json::Value {
        json!({
            "daemon_id": "bench",
            "interface": "/dev/ttyUSB0",
            "content": content,
            "provenance": provenance,
        })
    }

    #[tokio::test]
    async fn the_admin_catalogue_routes_need_a_key() {
        for (method, path) in [
            ("GET", "/v1/admin/daemons"),
            ("PUT", "/v1/admin/assignments"),
            (
                "DELETE",
                "/v1/admin/assignments?daemon_id=bench&interface=can0",
            ),
            ("GET", "/v1/admin/catalogs/00"),
        ] {
            assert_eq!(request(method, path, None, None).await.0, 401, "{path}");
        }
    }

    #[tokio::test]
    async fn after_five_wrong_keys_a_wrong_one_is_told_when_to_retry_and_the_right_one_gets_in() {
        let at = gateway(db::tests::unreachable_databases(false)).await;
        let whoami = |key| exchange(at, "GET", "/v1/whoami", Some(key), "text/plain", b"");
        for _ in 0..5 {
            assert_eq!(whoami("wrong").await.0, 401);
        }
        assert_eq!(whoami("bootstrap").await.0, 200);
        let (status, head, body) = whoami("wrong").await;
        assert_eq!(status, 429, "{body}");
        assert!(body.starts_with(r#"{"error":""#), "{body}");
        let retry_after: u64 = head
            .lines()
            .find_map(|line| line.strip_prefix("retry-after: "))
            .and_then(|seconds| seconds.parse().ok())
            .expect(&head);
        assert!((14 * 60..=15 * 60).contains(&retry_after), "{head}");
    }

    #[tokio::test]
    async fn a_catalogue_that_does_not_validate_is_a_400_with_its_findings() {
        let body = assign("[meta]\nversion = 0\n", json!({}));
        let (status, rejected) = request(
            "PUT",
            "/v1/admin/assignments",
            Some("bootstrap"),
            Some(body),
        )
        .await;
        assert_eq!(status, 400);
        let rejected: CatalogueRejected = serde_json::from_value(rejected).unwrap();
        let fields: Vec<&str> = rejected.findings.iter().map(|f| f.field.as_str()).collect();
        assert_eq!(fields, ["meta.name", "meta.version"]);
        assert!(
            rejected.error.starts_with("meta.name: "),
            "{}",
            rejected.error
        );
    }

    #[tokio::test]
    async fn a_provenance_sha_the_content_does_not_hash_to_is_a_400() {
        let wrong = json!({ "blob_sha": "00".repeat(20) });
        let body = assign("[meta]\nname = \"bench\"\n", wrong);
        let (status, rejected) = request(
            "PUT",
            "/v1/admin/assignments",
            Some("bootstrap"),
            Some(body),
        )
        .await;
        assert_eq!(status, 400);
        assert_eq!(rejected["findings"][0]["field"], "provenance.blob_sha");
    }

    #[tokio::test]
    async fn a_catalogue_that_passes_is_taken_to_the_database() {
        let body = assign("[meta]\nname = \"bench\"\n", json!({}));
        let (status, _) = request(
            "PUT",
            "/v1/admin/assignments",
            Some("bootstrap"),
            Some(body),
        )
        .await;
        assert_eq!(status, 503, "PostgreSQL is not there");
    }

    #[tokio::test]
    async fn a_malformed_admin_request_is_a_client_error() {
        let key = Some("bootstrap");
        let (status, _) = request("GET", "/v1/admin/catalogs/xyz", key, None).await;
        assert_eq!(status, 400, "not a SHA");
        let no_interface = "/v1/admin/assignments?daemon_id=bench";
        assert_eq!(request("DELETE", no_interface, key, None).await.0, 400);
        let no_content = json!({ "daemon_id": "bench", "interface": "can0", "provenance": {} });
        let (status, _) = request("PUT", "/v1/admin/assignments", key, Some(no_content)).await;
        assert_eq!(status, 422);
    }

    #[tokio::test]
    async fn the_log_is_the_chassis_snapshot() {
        let key = Some("bootstrap");
        let (status, body) = request("GET", "/v1/admin/logs?level=info&limit=5", key, None).await;
        assert_eq!(status, 200);
        assert!(body["started_at"].is_string(), "{body}");
        assert!(body["records"].is_array(), "{body}");
        assert!(body["log_file"].is_null(), "{body}");
        let (status, _) = request("GET", "/v1/admin/logs?level=loud", key, None).await;
        assert_eq!(status, 400);
    }

    #[tokio::test]
    async fn a_conflict_is_a_409_naming_what_is_assigned_now() {
        let now = "ab".repeat(20);
        let response = AssignError::Conflict(Some(now.clone())).into_response();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let conflict: AssignmentConflict = serde_json::from_slice(&body).unwrap();
        assert_eq!(conflict.current, Some(now));
    }

    fn import_body(frames: &[(CanFrame, bool)]) -> Vec<u8> {
        let mut body = Vec::new();
        import::encode_header_into(&mut body);
        for (ts_us, (frame, transmitted)) in (0..).zip(frames) {
            import::encode_record_into(&mut body, ts_us, frame, *transmitted);
        }
        body
    }

    /// An import is stored as ingest stores the same frames: RTR, BRS and ESI
    /// in `flags`, and a remote frame's requested code as `dlc` with no data.
    #[test]
    fn an_import_stores_its_frames_as_ingest_does() {
        let mut fd = CanFrame::data(2, 0x18DA_F110, true, true, true, vec![0xAA; 12]);
        fd.esi = true;
        let frames = [
            (CanFrame::remote(0, 0x7F1, false, 8), false),
            (CanFrame::remote(1, 0x7F1, false, 2), true),
            (fd, false),
        ];
        let body = import_body(&frames);
        let mut imported = Vec::new();
        let records = &body[import::BODY_HEADER..];
        assert_eq!(import_rows(records, &mut imported), Ok(records.len()));

        let columns = |r: &FrameRow| (r.ts_us, r.id, r.flags, r.dlc, r.data.clone(), r.bus);
        let ingested: Vec<_> = (0..)
            .zip(&frames)
            .map(|(ts_us, (frame, transmitted))| {
                let (id_flags, flags) = RecordFields::from_can(frame, *transmitted).to_wire();
                let row = FrameRow::new(
                    ts_us,
                    RecordKind::Can,
                    id_flags,
                    flags,
                    frame.bus,
                    frame.data.clone(),
                );
                columns(&row)
            })
            .collect();
        assert_eq!(imported.iter().map(columns).collect::<Vec<_>>(), ingested);
    }

    /// The desktop shows the message; an older one sends a body without the
    /// header, which would otherwise be misread as records.
    #[tokio::test]
    async fn an_import_body_this_gateway_does_not_take_is_a_400_with_a_message() {
        let v2 = import_body(&[(
            CanFrame::data(0, 0x123, false, false, false, vec![1]),
            false,
        )]);
        let v1 = v2[import::BODY_HEADER..].to_vec();
        let v3 = [&b"WTIM\x03"[..], &v1].concat();
        for (body, says) in [
            (v1, "magic"),
            (v3, "version 3"),
            (b"WTI".to_vec(), "header"),
        ] {
            let (status, err) = send(
                "POST",
                "/v1/db/capture/import",
                Some("bootstrap"),
                "application/x-wiretap-frames",
                &body,
            )
            .await;
            assert_eq!(status, 400, "{says}: {err}");
            let msg = err["error"].as_str().unwrap_or_default();
            assert!(msg.contains(says), "{says}: {msg}");
        }
    }

    const T0: i64 = 1_700_000_000_000_000;

    /// A capture database seeded as ingest seeds one: two runs of CAN frames
    /// 200 s apart, a Modbus row and two events between.
    async fn seeded(prefix: &str) -> (db::Databases, String) {
        let name = db::tests::fresh_database(
            prefix,
            "INSERT INTO public.events (ts, duration_us, note)
               VALUES (to_timestamp(1700000000), 0, 'start'),
                      (to_timestamp(1700000100), 5000000, 'run');
             INSERT INTO public.capture_frame
               (ts, protocol, id, flags, dlc, data_bytes, bus, unit, func, crc_valid)
               VALUES (to_timestamp(1700000050), 'modbus_rtu', 259, 0, 2, '\\x0103', 1, 1, 3, true)",
        )
        .await;
        let dbs = db::tests::live_databases(false);
        dbs.migrate_one(&name).await.unwrap();
        for from in [T0, T0 + 200_000_000] {
            dbs.write_rows(&name, &db::tests::frames(0x100, from, 1000))
                .await
                .unwrap();
        }
        (dbs, name)
    }

    /// Each table's rows and a digest of them, in or outside a window.
    async fn fingerprint(name: &str, filter: &str) -> Vec<(i64, String)> {
        let client = db::tests::live_databases(false)
            .connect_raw(name)
            .await
            .unwrap();
        let mut out = Vec::new();
        for (table, columns) in [
            (
                "capture_frame",
                "ts, ingest_ts, protocol, id, dlc, data_bytes, bus, flags, unit, func, crc_valid",
            ),
            (
                "events",
                "id, ts, duration_us, note, created_at, updated_at",
            ),
        ] {
            let row = client
                .query_one(
                    &format!(
                        "SELECT count(*), coalesce(md5(string_agg(r::text, ',' \
                           ORDER BY (r::text) COLLATE \"C\")), '') \
                           FROM (SELECT {columns} FROM public.{table} {filter}) r"
                    ),
                    &[],
                )
                .await
                .unwrap();
            out.push((row.get(0), row.get(1)));
        }
        out
    }

    /// Status, head and body bytes through a real client: an archive is
    /// binary, and its download chunked.
    async fn fetch(
        at: std::net::SocketAddr,
        method: &str,
        path: &str,
        body: Vec<u8>,
    ) -> (u16, axum::http::HeaderMap, Bytes) {
        use http_body_util::{BodyExt, Full};
        let stream = tokio::net::TcpStream::connect(at).await.unwrap();
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .unwrap();
        tokio::spawn(connection);
        let request = hyper::Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, "test")
            .header(header::AUTHORIZATION, "Bearer bootstrap")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap();
        let response = sender.send_request(request).await.unwrap();
        let (head, body) = response.into_parts();
        let body = body.collect().await.unwrap().to_bytes();
        (head.status.as_u16(), head.headers, body)
    }

    /// Through `POST …/export` and the link it returns.
    async fn exported(at: std::net::SocketAddr, name: &str, window: serde_json::Value) -> Bytes {
        let path = format!("/v1/databases/{name}/export");
        let (status, link) = request_to(at, "POST", &path, Some("bootstrap"), Some(window)).await;
        assert_eq!(status, 200, "{link}");
        let url = link["url"].as_str().unwrap();
        let (status, head, archive) = fetch(at, "GET", url, Vec::new()).await;
        assert_eq!(status, 200);
        assert_eq!(head[header::CONTENT_TYPE], archive::CONTENT_TYPE);
        assert_eq!(fetch(at, "GET", url, Vec::new()).await.0, 404, "used twice");
        archive
    }

    async fn imported(
        at: std::net::SocketAddr,
        name: &str,
        query: &str,
        archive: &Bytes,
    ) -> (u16, serde_json::Value) {
        let path = format!("/v1/databases/{name}/import{query}");
        let (status, _, body) = fetch(at, "POST", &path, archive.to_vec()).await;
        (status, serde_json::from_slice(&body).unwrap())
    }

    #[tokio::test]
    #[ignore = "needs TimescaleDB; see db::tests::live_databases"]
    async fn a_whole_export_imports_as_a_new_database_holding_every_row() {
        let (dbs, source) = seeded("p11_whole").await;
        let at = gateway(dbs.clone()).await;
        let archive = exported(at, &source, json!({})).await;

        let copy = format!("{source}_copy");
        let (status, done) = {
            let _cluster = db::tests::CLUSTER.lock().await;
            let truncated = archive.slice(..archive.len() - 8);
            let (status, refused) = imported(at, &copy, "", &truncated).await;
            assert_eq!(status, 400, "{refused}");
            assert!(!dbs.database_exists(&copy).await.unwrap());
            imported(at, &copy, "", &archive).await
        };
        assert_eq!(status, 200, "{done}");
        assert_eq!(done["rows"], json!({ "capture_frame": 2001, "events": 2 }));
        assert_eq!(done["source"], source.as_str());
        assert_eq!(fingerprint(&copy, "").await, fingerprint(&source, "").await);
        assert_eq!(db::tests::state_of(&dbs, &copy).await.label(), "current");
        let note = json!({ "ts_us": T0, "note": "after" });
        let path = format!("/v1/db/{copy}/events");
        let (status, event) = request_to(at, "POST", &path, Some("bootstrap"), Some(note)).await;
        assert_eq!((status, &event["id"]), (201, &json!(3)), "{event}");
        let client = dbs.connect_raw(&copy).await.unwrap();
        assert!(matches!(
            schema::rollup_status(&client).await.unwrap(),
            schema::RollupState::Covered { .. }
        ));

        let (status, again) = imported(at, &copy, "", &archive).await;
        assert_eq!(status, 409, "{again}");
        let (status, missing) =
            imported(at, &format!("{source}_none"), "?replace=true", &archive).await;
        assert_eq!(status, 404, "{missing}");
        for name in [&source, &copy] {
            dbs.delete_database(name).await.unwrap();
        }
    }

    #[tokio::test]
    #[ignore = "needs TimescaleDB; see db::tests::live_databases"]
    async fn a_windowed_export_carries_only_its_window_and_a_replace_keeps_only_that() {
        let (dbs, name) = seeded("p11_window").await;
        let at = gateway(dbs.clone()).await;
        let estimate = |query: String| {
            let path = format!("/v1/databases/{name}/export/estimate{query}");
            async move {
                request_to(at, "GET", &path, Some("bootstrap"), None)
                    .await
                    .1
            }
        };
        let whole = estimate(String::new()).await;
        assert_eq!(whole["min_ts_us"], T0);
        assert_eq!(whole["max_ts_us"], T0 + 200_000_000 + 999_000);
        assert_eq!(
            (whole["events"].as_i64(), whole["empty"].as_bool()),
            (Some(2), Some(false))
        );
        let (from_us, to_us) = (T0 + 150_000_000, T0 + 300_000_000);
        let window = estimate(format!("?from_us={from_us}&to_us={to_us}")).await;
        // Frames to the hour, and all of them are in one.
        assert_eq!(
            (window["frames"].as_i64(), window["events"].as_i64()),
            (Some(2001), Some(0))
        );
        let empty = estimate(format!("?from_us={to_us}&to_us={}", to_us + 1)).await;
        assert_eq!(empty["empty"], true);
        let path = format!("/v1/databases/{name}/export");
        let nothing = json!({ "from_us": to_us, "to_us": to_us + 1 });
        let (status, _) = request_to(at, "POST", &path, Some("bootstrap"), Some(nothing)).await;
        assert_eq!(status, 400);

        let archive = exported(at, &name, json!({ "from_us": from_us, "to_us": to_us })).await;
        let within = format!(
            "WHERE ts >= to_timestamp({}) AND ts < to_timestamp({})",
            from_us / 1_000_000,
            to_us / 1_000_000
        );
        let expected = fingerprint(&name, &within).await;
        let (status, done) = {
            let _cluster = db::tests::CLUSTER.lock().await;
            imported(at, &name, "?replace=true", &archive).await
        };
        assert_eq!(status, 200, "{done}");
        assert_eq!(
            done["window"],
            json!({ "from_us": from_us, "to_us": to_us })
        );
        assert_eq!(fingerprint(&name, "").await, expected);
        assert_eq!(expected[0].0, 1000);
        dbs.delete_database(&name).await.unwrap();
    }

    /// Ingest runs throughout, sent again when refused as a capture server
    /// does. Every batch acknowledged once the replace began is in the
    /// database after it; one sent before it began is replaced with the rest.
    #[tokio::test]
    #[ignore = "needs TimescaleDB; see db::tests::live_databases"]
    async fn ingest_across_a_replace_lands_in_the_new_database_and_none_is_lost() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (dbs, name) = seeded("p11_swap").await;
        let at = gateway(dbs.clone()).await;
        let archive = exported(at, &name, json!({})).await;
        let before = fingerprint(&name, "").await;

        let stop = Arc::new(AtomicBool::new(false));
        let writer = tokio::spawn({
            let (dbs, name, stop) = (dbs.clone(), name.clone(), stop.clone());
            async move {
                // Before the replace, while it runs, after it.
                let mut sent = [0i64; 3];
                let mut phase = 0;
                while !stop.load(Ordering::Relaxed) {
                    let busy = dbs.import_busy().await.contains_key(&name);
                    phase = match (phase, busy) {
                        (_, true) => 1,
                        (0, false) => 0,
                        _ => 2,
                    };
                    let id = 0x7B0 + phase as u32;
                    let rows = db::tests::frames(id, T0 + 500_000_000 + sent[phase] * 1000, 10);
                    if dbs.write_rows(&name, &rows).await.is_ok() {
                        sent[phase] += 10;
                    }
                }
                sent
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        // Slowly, so ingest is held for a while before the swap.
        let parts: Vec<Result<Bytes, String>> = archive
            .chunks(archive.len() / 16 + 1)
            .map(|c| Ok(Bytes::copy_from_slice(c)))
            .collect();
        let slow = futures_util::StreamExt::then(futures_util::stream::iter(parts), |part| async {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            part
        });
        let done = {
            let _cluster = db::tests::CLUSTER.lock().await;
            archive::import(
                dbs.clone(),
                name.clone(),
                true,
                archive::Reader::new(Box::pin(slow)),
            )
            .await
            .unwrap()
        };
        assert!(done.replaced);
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        stop.store(true, Ordering::Relaxed);
        let [_, held, after] = writer.await.unwrap();

        assert!(held > 0, "nothing was held, so this proved nothing");
        assert!(after > 0, "nothing was sent after the swap");
        assert_eq!(db::tests::archived(&name, 0x7B1).await, (held, held));
        assert_eq!(db::tests::archived(&name, 0x7B2).await, (after, after));
        // At most the batch in flight as it began.
        assert!(db::tests::archived(&name, 0x7B0).await.0 <= 10);
        let original = format!("WHERE id NOT IN ({}, {}, {})", 0x7B0, 0x7B1, 0x7B2);
        assert_eq!(fingerprint(&name, &original).await[0], before[0]);
        assert!(!db::tests::buffer_exists(&name).await);
        assert_eq!(db::tests::state_of(&dbs, &name).await.label(), "current");
        dbs.delete_database(&name).await.unwrap();
    }

    async fn rotate(at: std::net::SocketAddr, secret: &str, key: &str) -> serde_json::Value {
        let path = format!("/v1/admin/secrets/{secret}/rotate");
        let (status, body) = request_to(at, "POST", &path, Some(key), None).await;
        assert_eq!(status, 200, "{body}");
        body
    }

    /// Over a key store of its own, taking the key `bootstrap` as admin.
    async fn live_gateway_with(prefix: &str, config: &Config) -> std::net::SocketAddr {
        let dbs = crate::keys::tests::own_key_database(prefix).await;
        crate::keys::KeyStore::new(dbs.clone(), None)
            .bootstrap()
            .await
            .unwrap();
        gateway_with(dbs, config).await
    }

    #[tokio::test]
    #[ignore = "needs TimescaleDB; see live_databases"]
    async fn a_rotated_admin_key_from_the_environment_replaces_the_old_one() {
        let at = live_gateway_with("p10_admin_env", &db::tests::config_at(0, false)).await;
        let (_, sources) =
            request_to(at, "GET", "/v1/admin/secrets", Some("bootstrap"), None).await;
        assert_eq!(sources["admin_key"]["configured"], true);
        assert_eq!(sources["admin_key"]["persisted"], false);
        assert_eq!(sources["admin_key"]["stale_config"], false);

        let rotated = rotate(at, "admin-key", "bootstrap").await;
        assert_eq!(rotated["persisted"], false);
        assert!(rotated["note"]
            .as_str()
            .unwrap()
            .contains("WIRETAP_ADMIN_KEY"));
        let new_key = rotated["secret"].as_str().unwrap();
        assert!(
            new_key.starts_with("wt_") && new_key.len() == 67,
            "{new_key}"
        );
        assert_eq!(
            request_to(at, "GET", "/v1/whoami", Some("bootstrap"), None)
                .await
                .0,
            401
        );
        let (_, sources) = request_to(at, "GET", "/v1/admin/secrets", Some(new_key), None).await;
        assert_eq!(sources["admin_key"]["stale_config"], true);
    }

    #[tokio::test]
    #[ignore = "needs TimescaleDB; see live_databases"]
    async fn a_rotated_admin_key_with_a_file_is_saved_there() {
        let dir = std::env::temp_dir().join(format!("wiretap-admin-key-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = db::tests::config_at(0, false);
        config.secret_files.admin_key = Some(dir.join("admin-key"));
        let at = live_gateway_with("p10_admin_file", &config).await;

        let rotated = rotate(at, "admin-key", "bootstrap").await;
        assert_eq!(rotated["persisted"], true);
        let saved = std::fs::read_to_string(dir.join("admin-key")).unwrap();
        assert_eq!(rotated["secret"].as_str(), Some(saved.as_str()));
        let (_, sources) = request_to(at, "GET", "/v1/admin/secrets", Some(&saved), None).await;
        assert_eq!(sources["admin_key"]["stale_config"], false);
    }

    #[tokio::test]
    async fn an_admin_key_rotation_the_database_cannot_record_changes_nothing() {
        let dir = std::env::temp_dir().join(format!("wiretap-admin-norot-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = db::tests::config_at(0, false);
        config.secret_files.admin_key = Some(dir.join("admin-key"));
        let at = gateway_with(db::tests::unreachable_databases(true), &config).await;

        let path = "/v1/admin/secrets/admin-key/rotate";
        assert_eq!(
            request_to(at, "POST", path, Some("bootstrap"), None)
                .await
                .0,
            500
        );
        assert!(!dir.join("admin-key").exists());
        assert_eq!(
            request_to(at, "GET", "/v1/whoami", Some("bootstrap"), None)
                .await
                .0,
            200
        );
    }

    #[tokio::test]
    async fn only_an_admin_may_rotate_a_secret() {
        let at = gateway(db::tests::unreachable_databases(true)).await;
        assert_eq!(
            request_to(at, "POST", "/v1/admin/secrets/admin-key/rotate", None, None)
                .await
                .0,
            401
        );
    }

    #[tokio::test]
    #[ignore = "needs TimescaleDB; see live_databases"]
    async fn the_cli_rotates_through_the_running_gateway() {
        let at = live_gateway_with("p10_admin_cli", &db::tests::config_at(0, false)).await;
        let mut config = db::tests::config_at(0, false);
        config.http_listen = format!("0.0.0.0:{}", at.port());
        config.bootstrap_admin_key = Some(wslib_secret::Secret::new("bootstrap"));
        crate::secrets::rotate_command(&config, "admin-key")
            .await
            .unwrap();
        assert_eq!(
            request_to(at, "GET", "/v1/whoami", Some("bootstrap"), None)
                .await
                .0,
            401
        );

        let refused = crate::secrets::rotate_command(&config, "admin-key").await;
        assert!(refused.unwrap_err().contains("401"));
        assert!(crate::secrets::rotate_command(&config, "nonsense")
            .await
            .is_err());
    }

    #[tokio::test]
    #[ignore = "needs TimescaleDB; see live_databases"]
    async fn a_key_edited_to_another_pin_is_refused_outside_it_on_its_next_request() {
        let at = live_gateway_with("p10_pins", &db::tests::config_at(0, false)).await;
        let admin = Some("bootstrap");
        let body = json!({ "name": "pinned", "role": "read", "database_pin": "a" });
        let (_, made) = request_to(at, "POST", "/v1/admin/keys", admin, Some(body)).await;
        let (id, key) = (made["id"].as_i64().unwrap(), made["key"].as_str().unwrap());
        let edit = |body: serde_json::Value| async move {
            let path = format!("/v1/admin/keys/{id}");
            assert_eq!(
                request_to(at, "PATCH", &path, admin, Some(body)).await.0,
                200
            );
        };
        let pinned_out_of = |db: &'static str| async move {
            let path = format!("/v1/db/{db}/time-bounds");
            request_to(at, "GET", &path, Some(key), None).await.0 == 403
        };
        let listed = || async move {
            let (_, keys) = request_to(at, "GET", "/v1/admin/keys", admin, None).await;
            keys["keys"][0].clone()
        };

        assert!(pinned_out_of("b").await && !pinned_out_of("a").await);
        edit(json!({ "database_pin": "b" })).await;
        assert!(pinned_out_of("a").await && !pinned_out_of("b").await);
        edit(json!({ "name": "renamed" })).await;
        assert_eq!(listed().await["database_pin"], "b");
        assert_eq!(listed().await["name"], "renamed");
        edit(json!({ "database_pin": null })).await;
        assert!(!pinned_out_of("a").await && !pinned_out_of("b").await);
        assert_eq!(listed().await["role"], "read");

        let disable = format!("/v1/admin/keys/{id}/disable");
        assert_eq!(request_to(at, "POST", &disable, admin, None).await.0, 200);
        edit(json!({ "database_pin": "a" })).await;
        assert_eq!(listed().await["database_pin"], "a");
    }

    #[tokio::test]
    #[ignore = "needs TimescaleDB; see live_databases"]
    async fn a_rotated_key_keeps_its_row_and_only_the_new_plaintext_works() {
        let at = live_gateway_with("p10_key_rotate", &db::tests::config_at(0, false)).await;
        let admin = Some("bootstrap");
        let body = json!({ "name": "k", "role": "read", "database_pin": "a" });
        let (_, made) = request_to(at, "POST", "/v1/admin/keys", admin, Some(body)).await;
        let (id, old) = (made["id"].as_i64().unwrap(), made["key"].as_str().unwrap());

        let rotate = format!("/v1/admin/keys/{id}/rotate");
        let (status, rotated) = request_to(at, "POST", &rotate, admin, None).await;
        assert_eq!(status, 200);
        let new = rotated["key"].as_str().unwrap();
        assert_eq!(
            request_to(at, "GET", "/v1/whoami", Some(old), None).await.0,
            401
        );
        assert_eq!(
            request_to(at, "GET", "/v1/whoami", Some(new), None).await.0,
            200
        );
        let (_, keys) = request_to(at, "GET", "/v1/admin/keys", admin, None).await;
        assert_eq!(keys["keys"][0]["id"], id);
        assert_eq!(keys["keys"][0]["database_pin"], "a");

        let disable = format!("/v1/admin/keys/{id}/disable");
        assert_eq!(request_to(at, "POST", &disable, admin, None).await.0, 200);
        assert_eq!(request_to(at, "POST", &rotate, admin, None).await.0, 409);
        let missing = "/v1/admin/keys/999999/rotate";
        assert_eq!(request_to(at, "POST", missing, admin, None).await.0, 404);
    }
}
