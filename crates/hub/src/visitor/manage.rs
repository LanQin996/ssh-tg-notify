//! Dedicated Telegram administrator Mini App. No panel cookies, unsigned URL
//! parameters or client-supplied visitor IDs participate in authorization.
use super::*;
use serde_json::Value;
use ssh_tg_common::{RETENTION, label};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestBody {
    init_data: String,
    action: String,
    minutes: Option<i64>,
    note: Option<String>,
    tag: Option<String>,
}

fn error(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({"error":msg}))).into_response()
}

pub(super) async fn handle(gate: &Gate, body: Value) -> Response {
    let Ok(request) = serde_json::from_value::<RequestBody>(body) else {
        return error(StatusCode::BAD_REQUEST, "管理请求格式错误");
    };
    let Some((admin, Some(launch))) = gate.launch(&request.init_data, now()) else {
        return error(
            StatusCode::UNAUTHORIZED,
            "请返回 Telegram，从访客消息的 TGID 重新打开。链接打开后 5 分钟内有效。",
        );
    };
    if admin != gate.admin || !hex_id(&launch) {
        return error(StatusCode::FORBIDDEN, "仅限当前机器人的管理员操作。");
    }
    let RequestBody {
        action,
        minutes,
        note,
        tag,
        ..
    } = request;
    let valid = match action.as_str() {
        "view" | "block" | "clear" | "reverify" | "mute_1h" | "mute_24h" | "mute_7d" => true,
        "mute" => minutes.is_some_and(|v| (1..=43200).contains(&v)),
        "save" => {
            note.as_deref()
                .is_some_and(|v| v.is_empty() || label(v, 512))
                && tag.as_deref().is_some_and(|v| v.is_empty() || label(v, 64))
        }
        _ => false,
    };
    if !valid {
        return error(StatusCode::BAD_REQUEST, "请检查操作、禁言时长或备注长度。");
    }
    let scope = gate.scope.clone();
    let result = gate
        .db
        .run(move |db| {
            if !settings::load(db)?.display.mini_app {
                return Ok(None);
            }
            let since = now() - RETENTION;
            let profile = db
                .query_row(
                    "SELECT v.visitor,v.nickname,v.username,v.note,v.tag FROM visitor_cards v
             JOIN routes r USING(scope,mid,visitor)
             WHERE v.scope=? AND v.launch=? AND r.created>=?",
                    params![scope, launch, since],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, Option<String>>(1)?,
                            r.get::<_, Option<String>>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, String>(4)?,
                        ))
                    },
                )
                .optional()?;
            let Some((uid, name, handle, mut memo, mut group)) = profile else {
                return Ok(None);
            };
            if uid <= 0 || uid == admin {
                return Ok(None);
            }
            match action.as_str() {
                "view" => (),
                "save" => {
                    memo = note.unwrap_or_default();
                    group = tag.unwrap_or_default();
                    let tx = db.transaction()?;
                    tx.execute(
                        "UPDATE visitor_cards SET note=?,tag=? WHERE scope=? AND visitor=?",
                        params![memo, group, scope, uid],
                    )?;
                    crate::control::audit(&tx, "更新访客备注与标签", None)?;
                    tx.commit()?;
                }
                "mute" => settings::apply_limit(
                    db,
                    &scope,
                    admin,
                    uid,
                    "mute",
                    minutes.unwrap_or_default() * 60,
                )?,
                "reverify" => settings::apply_limit(db, &scope, admin, uid, "reverify", 0)?,
                _ => settings::moderate(db, &scope, admin, uid, &action)?,
            }
            let mut data = settings::visitor_status(db, &scope, uid)?;
            let (first, last) = db.query_row(
                "SELECT min(created), max(created) FROM routes
             WHERE scope=? AND visitor=? AND created>=?",
                params![scope, uid, since],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
            )?;
            let mut stmt = db.prepare(
                "SELECT at,action,seconds FROM visitor_actions
             WHERE scope=? AND visitor=? AND at>=? ORDER BY at DESC,rowid DESC LIMIT 10",
            )?;
            let history=stmt.query_map(params![scope,uid,since],|r|Ok(json!({
            "at":r.get::<_,i64>(0)?,"action":r.get::<_,String>(1)?,"seconds":r.get::<_,i64>(2)?
        })))?.collect::<rusqlite::Result<Vec<_>>>()?;
            data["name"] = json!(name);
            data["username"] = json!(handle);
            data["note"] = json!(memo);
            data["tag"] = json!(group);
            data["first"] = json!(first);
            data["last"] = json!(last);
            data["history"] = json!(history);
            Ok(Some(data))
        })
        .await;
    match result {
        Ok(Some(data)) => Json(data).into_response(),
        Ok(None) => error(
            StatusCode::GONE,
            "此管理入口已失效，请使用最新消息或回复 /manage。",
        ),
        Err(e) if e.downcast_ref::<rusqlite::Error>().is_none() => error(
            StatusCode::CONFLICT,
            "操作未完成。已拉黑的访客请先解除限制。",
        ),
        Err(_) => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "暂时无法读取访客信息，请稍后重试。",
        ),
    }
}
