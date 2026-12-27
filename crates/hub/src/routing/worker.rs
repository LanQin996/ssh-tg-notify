use super::*;

const MAX_INSTANT: i64 = 5;
const MAX_OVERDUE: i64 = 120;

#[derive(Debug)]
struct Event {
    kind: String,
    key: String,
    node: Option<i64>,
    received: i64,
    attempts: u32,
    name: String,
    detail: String,
    stamp: i64,
    reason: String,
}
impl Event {
    fn read(r: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            kind: r.get(0)?,
            key: r.get(1)?,
            node: r.get(2)?,
            received: r.get(3)?,
            attempts: r.get(5)?,
            name: r.get(6)?,
            detail: r.get(7)?,
            stamp: r.get(8)?,
            reason: r.get(9)?,
        })
    }
    fn label(&self) -> &'static str {
        match self.kind.as_str() {
            "login" | "risk" => "登录",
            "offline" | "recovery" => "上下线",
            "domain" => "域名",
            _ => "证书",
        }
    }
    fn line(&self, offset: i32) -> String {
        let when = timestamp(self.stamp, offset * 60);
        match self.kind.as_str() {
            "login" => format!("{} · {}", self.name, self.detail),
            "risk" => format!("{} · {} · {} · {when}", self.name, self.detail, self.reason),
            "offline" | "recovery" => format!("{} · {when}", self.name),
            "domain" => format!(
                "{} · {} · {}",
                self.detail,
                timestamp(self.stamp, 0)
                    .split_whitespace()
                    .next()
                    .unwrap_or("-"),
                match self.reason.as_str() {
                    "0" => "已过期",
                    "7" => "7 天内到期",
                    _ => "30 天内到期",
                }
            ),
            "deployed" | "expiry" => format!(
                "{} · {}",
                self.name,
                if self.detail.is_empty() {
                    "未提供域名"
                } else {
                    &self.detail
                }
            ),
            _ => format!(
                "{} · {} {}",
                self.name,
                apps::title(&self.reason).unwrap_or("证书状态"),
                self.detail
            ),
        }
    }
    // Mark only the original still-pending row; cancellation wins over an in-flight response.
    fn ack(&self, c: &Connection, retry: Option<u64>, skipped: bool, at: i64) -> Result<bool> {
        let (table, id, where_pending, done) = match self.kind.as_str() {
            "login" | "risk" => (
                "logins",
                "seq",
                "sent IS NULL",
                if skipped { 0 } else { at },
            ),
            "offline" | "recovery" => ("presence_outbox", "seq", "1", 0),
            "domain" => ("tg_domains", "id", "sent=0", 1),
            _ => ("cert_queue", "id", "sent=0", 1),
        };
        let guard = format!("{id}=?1 AND attempts=?2 AND {where_pending}");
        let count = if let Some(delay) = retry {
            c.execute(
                &format!("UPDATE {table} SET attempts=attempts+1,due=?3 WHERE {guard}"),
                params![self.key, self.attempts, at + delay as i64],
            )?
        } else if table == "presence_outbox" {
            c.execute(
                &format!("DELETE FROM {table} WHERE {guard}"),
                params![self.key, self.attempts],
            )?
        } else {
            c.execute(
                &format!("UPDATE {table} SET sent=?3 WHERE {guard}"),
                params![self.key, self.attempts, done],
            )?
        };
        Ok(count == 1)
    }
}

pub(super) struct Job {
    pub body: Value,
    generation: i64,
    batch: bool,
    items: Vec<Event>, // empty only for scheduled reports
    next_report: i64,
}
fn title(k: &str) -> &'static str {
    KINDS
        .iter()
        .find(|(key, _)| *key == k)
        .map_or("运维通知", |v| v.1)
}

fn report(c: &Connection, p: &Policy, at: i64) -> Result<Value> {
    let (total, online): (i64, i64) = c.query_row(
        "SELECT count(*),count(CASE WHEN seen>=? THEN 1 END) FROM nodes
         WHERE revoked=0 AND secret_hash IS NOT NULL",
        [at - 180],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let mut text = format!(
        "📊 蓝钦运维日报\n{}\n服务器在线：{online} / {total}\n\n本期通知事件",
        timestamp(at, p.offset * 60)
    );
    let mut q = c.prepare(
        "SELECT kind,amount FROM tg_plan WHERE mode NOT IN ('record','off') ORDER BY rowid",
    )?;
    let mut rows = q.query([])?;
    while let Some(r) = rows.next()? {
        text.push_str(&format!(
            "\n{}：{}",
            title(&r.get::<_, String>(0)?),
            r.get::<_, i64>(1)?
        ));
    }
    if p.rules["expiry"].mode != "off" && p.rules["expiry"].mode != "record" {
        let (sites, expiring): (i64, i64) = c.query_row(
            "SELECT coalesce(sum(total),0),coalesce(sum(expiring),0) FROM cert_scope WHERE updated>=?",
            [at-DAY], |r| Ok((r.get(0)?,r.get(1)?)),
        )?;
        text.push_str(&format!(
            "\n\n近 24 小时同步的证书站点：{sites} · 临期：{expiring}"
        ));
    }
    Ok(payload(&p.group, p.report_topic, p.report_silent, &text))
}

pub(super) fn next(c: &mut Connection, group: &str, at: i64) -> Result<Option<Job>> {
    let Some((generation, raw, deadline, retry, streak)) = c
        .query_row(
            "SELECT generation,body,deadline,retry,streak FROM tg_policy CROSS JOIN tg_dispatch
         WHERE body IS NOT NULL AND (SELECT tg FROM runtime_flags)=1 AND limited_until<=?",
            [at],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            },
        )
        .optional()?
    else {
        return Ok(None);
    };
    let p: Policy = serde_json::from_str(&raw)?;
    if group != p.group || !p.enabled {
        return Ok(None);
    }
    let tx = c.transaction()?;
    // Consume muted rows without generating fake successful Telegram attempts.
    let muted = tx
        .prepare_cached(
            "SELECT e.* FROM tg_pending e JOIN tg_plan p USING(kind)
         WHERE p.mode IN ('daily','record','off') AND e.due<=? LIMIT 512",
        )?
        .query_map([at], Event::read)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for e in muted {
        if e.ack(&tx, None, true, at)? && p.rules[&e.kind].mode != "off" {
            tx.execute("UPDATE tg_plan SET amount=amount+1 WHERE kind=?", [e.kind])?;
        }
    }
    // Reserve one slot after five instant sends. A batch overdue by two
    // minutes can take the next slot, but never two in a row over instant.
    let first = tx
        .query_row(
            "SELECT e.* FROM tg_pending e JOIN tg_plan p USING(kind)
         WHERE p.mode IN ('instant','batch') AND e.due<=?1
           AND (p.mode='instant' OR e.attempts>0 OR e.received<=?1-?2)
         ORDER BY CASE WHEN p.mode='instant' THEN 1
                       WHEN ?3 OR (?4 AND e.received<=?1-?2-?5) THEN 0
                       ELSE 2 END,e.received,e.item LIMIT 1",
            params![
                at,
                p.window,
                streak >= MAX_INSTANT,
                streak != 0,
                MAX_OVERDUE
            ],
            Event::read,
        )
        .optional()?;
    if p.report
        && deadline <= at
        && retry <= at
        && (at - deadline >= 60
            || first
                .as_ref()
                .is_none_or(|e| p.rules[&e.kind].mode != "instant"))
    {
        let body = report(&tx, &p, at)?;
        tx.commit()?;
        return Ok(Some(Job {
            body,
            generation,
            batch: false,
            items: vec![],
            next_report: p.next(at),
        }));
    }
    let Some(first) = first else {
        tx.commit()?;
        return Ok(None);
    };
    let rule = &p.rules[&first.kind];
    let mut entries = if rule.mode == "batch" {
        tx.prepare_cached("SELECT * FROM tg_pending WHERE kind=? AND due<=? AND received<? ORDER BY received,item LIMIT 150")?
            .query_map(params![first.kind,at,first.received+p.window],Event::read)?.collect::<rusqlite::Result<Vec<_>>>()?
    } else {
        vec![first]
    };
    tx.commit()?;
    let mut lines = BTreeMap::<String, usize>::new();
    let mut size = 0;
    let mut n = 0;
    for event in &entries {
        let line = event.line(p.offset);
        if !lines.contains_key(&line) {
            size += line.encode_utf16().count() + 12;
        }
        if size > 3800 {
            break;
        }
        *lines.entry(line).or_default() += 1;
        n += 1;
    }
    entries.truncate(n);
    ensure!(n > 0, "empty Telegram batch");
    let start = entries[0].received;
    let end = entries[n - 1].received;
    let mut text = format!(
        "【蓝钦运维】{} · {} 条\n{}",
        title(&entries[0].kind),
        n,
        timestamp(start, p.offset * 60)
    );
    if end > start {
        text.push_str(&format!(" 至 {}", timestamp(end, p.offset * 60)));
    }
    for (line, count) in lines {
        text.push('\n');
        text.push_str(&line);
        if count > 1 {
            text.push_str(&format!(" × {count}"));
        }
    }
    Ok(Some(Job {
        body: payload(group, rule.topic, rule.silent, &text),
        generation,
        batch: rule.mode == "batch",
        items: entries,
        next_report: 0,
    }))
}

pub(super) fn finish(
    c: &mut Connection,
    job: Job,
    code: u16,
    retry: Option<u64>,
    at: i64,
) -> Result<()> {
    let tx = c.transaction()?;
    if !tx
        .prepare("SELECT 1 FROM tg_policy WHERE generation=?")?
        .exists([job.generation])?
    {
        return Ok(());
    }
    if code == 429 {
        tx.execute(
            "UPDATE tg_dispatch SET limited_until=max(limited_until,?)",
            [at + retry.unwrap_or(5) as i64],
        )?;
    }
    if let Some(first) = job.items.first() {
        let node = first
            .node
            .filter(|_| job.items.iter().all(|e| e.node == first.node));
        let id = control::history(&tx, "Telegram", first.label(), code, retry, node, None)?;
        tx.execute(
            "UPDATE tg_dispatch SET streak=CASE WHEN ? THEN 0 ELSE max(0,streak)+1 END",
            [job.batch],
        )?;
        let mut record = tx.prepare_cached(
            "INSERT INTO tg_member(history,item,kind,node,received,generation,attempt,batch,retry_due)
             VALUES(?,?,?,?,?,?,?,?,?)",
        )?;
        for e in &job.items {
            let current = e.ack(&tx, retry, false, at)?;
            if current && retry.is_none() {
                tx.execute("UPDATE tg_plan SET amount=amount+1 WHERE kind=?", [&e.kind])?;
            }
            record.execute(params![
                id,
                e.key,
                e.kind,
                e.node,
                e.received,
                job.generation,
                e.attempts + 1,
                job.batch,
                retry.filter(|_| current).map(|s| at + s as i64)
            ])?;
        }
    } else {
        if let Some(secs) = retry {
            tx.execute("UPDATE tg_policy SET retry=?", [at + secs as i64])?;
        } else {
            tx.execute("UPDATE tg_policy SET deadline=?,retry=0", [job.next_report])?;
            tx.execute("UPDATE tg_plan SET amount=0 WHERE mode<>'record'", [])?;
        }
        control::history(&tx, "Telegram", "日报", code, retry, None, None)?;
    }
    control::track(&tx, "send", code)?;
    tx.commit()?;
    Ok(())
}
