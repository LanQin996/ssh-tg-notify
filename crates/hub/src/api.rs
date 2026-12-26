use crate::{bootstrap, database::Db, nodes};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode, header},
    routing::{get, post},
};
use ssh_tg_common::{
    Ack, Enroll, Event, Grant, Host, NodeHealth, QUEUE_LIMIT, RETENTION, hex_id, now, sha256,
};

type ApiResult<T> = Result<Json<T>, StatusCode>;

pub fn router(db: Db) -> Router {
    Router::new()
        .route(
            "/health",
            get(|| async { Json(serde_json::json!({"ok":true})) }),
        )
        .route(
            "/api/v1/enroll",
            post(enroll)
                .get(bootstrap::download)
                .layer(axum::Extension(bootstrap::Assets::installed())),
        )
        .route("/api/v1/heartbeat", post(heartbeat))
        .route("/api/v1/events", post(event))
        .merge(crate::apps::routes())
        .merge(crate::node_files::routes())
        .layer(DefaultBodyLimit::max(8192))
        .with_state(db)
}

pub(crate) fn digest(headers: &HeaderMap) -> Result<String, StatusCode> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .filter(|s| hex_id(s))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    Ok(sha256(token))
}

fn failed(err: anyhow::Error) -> StatusCode {
    eprintln!("数据库请求失败: {err}");
    StatusCode::SERVICE_UNAVAILABLE
}

async fn enroll(State(db): State<Db>, Json(req): Json<Enroll>) -> ApiResult<Grant> {
    if !hex_id(&req.code) || !req.host.valid() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let grant = db
        .run(move |conn| nodes::enroll(conn, &req.code, &req.host))
        .await
        .map_err(failed)?;
    grant.map(Json).ok_or(StatusCode::UNAUTHORIZED)
}

async fn heartbeat(
    State(db): State<Db>,
    headers: HeaderMap,
    Json(host): Json<Host>,
) -> ApiResult<Ack> {
    let digest = digest(&headers)?;
    if !host.valid() {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let notify = db.telegram_enabled || db.extra;
    let version = headers
        .get("x-agent-version")
        .and_then(|h| h.to_str().ok())
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 32
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b))
        })
        .map(str::to_owned);
    // Optional and bounded: an older Agent or a proxy dropping the header
    // must not break heartbeat acknowledgement or leave stale health displayed.
    let health = headers
        .get("x-agent-health")
        .filter(|v| v.len() <= 512)
        .and_then(|v| serde_json::from_slice::<NodeHealth>(v.as_bytes()).ok())
        .filter(|h| usize::from(h.queued) <= QUEUE_LIMIT)
        .and_then(|h| serde_json::to_string(&h).ok());
    if !db
        .run(move |conn| {
            let accepted = nodes::heartbeat(conn, &digest, &host, notify)?;
            if accepted {
                conn.execute(
                    "INSERT INTO node_observation(node,version,health)
                     SELECT id,?1,?2 FROM nodes WHERE secret_hash=?3 AND revoked=0
                     ON CONFLICT(node) DO UPDATE SET
                       previous=CASE WHEN version IS NOT excluded.version THEN version ELSE previous END,
                       changed=CASE WHEN version IS excluded.version THEN changed
                                    WHEN version IS NOT NULL AND excluded.version IS NOT NULL THEN ?4 END,
                       version=excluded.version,health=excluded.health
                     WHERE version IS NOT excluded.version OR health IS NOT excluded.health",
                    rusqlite::params![version, health, digest, now()],
                )?;
            }
            Ok(accepted)
        })
        .await
        .map_err(failed)?
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if notify {
        db.ready.notify_one();
    }
    Ok(Json(Ack { accepted: true }))
}

async fn event(
    State(db): State<Db>,
    headers: HeaderMap,
    Json(event): Json<Event>,
) -> ApiResult<Ack> {
    let digest = digest(&headers)?;
    if !event.valid() {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    if event.occurred_at < now() - RETENTION {
        return Err(StatusCode::GONE);
    }
    if event.occurred_at > now() + 300 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let notify = db.telegram_enabled;
    match db
        .run(move |conn| nodes::ingest(conn, &digest, &event, notify))
        .await
        .map_err(failed)?
    {
        None => return Err(StatusCode::UNAUTHORIZED),
        Some(true) if notify => db.ready.notify_one(),
        Some(_) => (),
    }
    Ok(Json(Ack { accepted: true }))
}
