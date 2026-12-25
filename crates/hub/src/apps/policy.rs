//! An authenticated request only makes a node visible for pairing. The DNS
//! administrator must still accept it before summaries or alerts can be sent.
use super::{Claim, PairRequest, now};
use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;

#[derive(Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Mode {
    #[default]
    Manual,
    Auto,
    Teams,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Policy {
    mode: Mode,
    teams: BTreeSet<String>,
    blocked: BTreeSet<i64>,
}

pub(super) fn init(c: &Connection) -> Result<()> {
    // The old requests table referenced cert_scope. Pending requests must
    // instead survive without a grant, but never outlive the app or node.
    let tx = c.unchecked_transaction()?;
    let migrate = tx
        .prepare("SELECT 1 FROM pragma_table_info('cert_requests') WHERE name='node'")?
        .exists([])?
        && !tx
            .prepare("SELECT 1 FROM pragma_table_info('cert_requests') WHERE name='associate'")?
            .exists([])?;
    if migrate {
        tx.execute_batch("ALTER TABLE cert_requests RENAME TO cert_requests_old;")?;
    }
    tx.execute_batch("
        CREATE TABLE IF NOT EXISTS cert_policy(
          app TEXT PRIMARY KEY REFERENCES cert_app(id) ON DELETE CASCADE,
          mode TEXT NOT NULL CHECK(mode IN ('auto','teams','manual')));
        CREATE TABLE IF NOT EXISTS cert_teams(
          team TEXT PRIMARY KEY, app TEXT NOT NULL REFERENCES cert_policy(app) ON DELETE CASCADE);
        CREATE TABLE IF NOT EXISTS cert_blocked(
          node INTEGER PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
          app TEXT NOT NULL REFERENCES cert_policy(app) ON DELETE CASCADE);
        CREATE TABLE IF NOT EXISTS cert_requests(
          node INTEGER PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
          app TEXT NOT NULL REFERENCES cert_app(id) ON DELETE CASCADE,
          challenge TEXT NOT NULL UNIQUE, expires INTEGER NOT NULL, associate INTEGER NOT NULL DEFAULT 0);
        CREATE TRIGGER IF NOT EXISTS cert_revoke AFTER UPDATE OF revoked,secret_hash ON nodes
          WHEN NEW.revoked OR NEW.secret_hash IS NOT OLD.secret_hash BEGIN
            DELETE FROM cert_scope WHERE node=NEW.id;
            DELETE FROM cert_requests WHERE node=NEW.id;
            DELETE FROM cert_blocked WHERE node=NEW.id AND NEW.revoked;
          END;
        CREATE TRIGGER IF NOT EXISTS cert_team_change AFTER UPDATE OF team ON node_policy
          WHEN EXISTS(SELECT 1 FROM cert_policy WHERE mode='teams')
          AND NOT EXISTS(SELECT 1 FROM cert_teams WHERE team=NEW.team) BEGIN
            DELETE FROM cert_scope WHERE node=NEW.node;
            DELETE FROM cert_requests WHERE node=NEW.node;
          END;
        CREATE TRIGGER IF NOT EXISTS cert_team_delete AFTER DELETE ON node_policy
          WHEN EXISTS(SELECT 1 FROM cert_policy WHERE mode='teams') BEGIN
            DELETE FROM cert_scope WHERE node=OLD.node;
            DELETE FROM cert_requests WHERE node=OLD.node;
          END;
        DELETE FROM cert_scope WHERE node IN (SELECT id FROM nodes WHERE revoked OR secret_hash IS NULL);")?;
    if migrate {
        tx.execute_batch(
            "INSERT INTO cert_requests(node,app,challenge,expires)
          SELECT r.node,a.id,r.challenge,r.expires FROM cert_requests_old r
          JOIN cert_scope s ON s.node=r.node CROSS JOIN cert_app a;
          DROP TABLE cert_requests_old;",
        )?;
    }
    tx.commit()?;
    Ok(())
}

pub(super) fn read(c: &Connection) -> Result<Policy> {
    let mode = c
        .query_row("SELECT mode FROM cert_policy", [], |r| {
            r.get::<_, String>(0)
        })
        .optional()?;
    let teams = c
        .prepare("SELECT team FROM cert_teams")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let blocked = c
        .prepare("SELECT node FROM cert_blocked")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Policy {
        mode: match mode.as_deref() {
            Some("auto") => Mode::Auto,
            Some("teams") => Mode::Teams,
            _ => Mode::Manual,
        },
        teams,
        blocked,
    })
}

// Do not allow a stale tab to undo an exclusion, revoke a newly paired node
// or mutate a replacement application. Summary updates are not scope changes.
pub(super) fn revision(c: &Connection) -> Result<String> {
    let app = c
        .query_row("SELECT id,origin FROM cert_app", [], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })
        .optional()?;
    let nodes = c
        .prepare("SELECT node FROM cert_scope ORDER BY node")?
        .query_map([], |r| r.get::<_, i64>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(ssh_tg_common::sha256(serde_json::to_vec(&(
        app,
        nodes,
        read(c)?,
    ))?))
}

impl Policy {
    fn permits(&self, c: &Connection, node: i64) -> Result<bool> {
        if self.blocked.contains(&node) {
            return Ok(false);
        }
        let team: Option<String> = c
            .query_row(
                "SELECT coalesce(p.team,'') FROM nodes n LEFT JOIN node_policy p ON p.node=n.id
             WHERE n.id=? AND NOT n.revoked AND n.secret_hash IS NOT NULL",
                [node],
                |r| r.get(0),
            )
            .optional()?;
        let Some(team) = team else { return Ok(false) };
        Ok(match self.mode {
            Mode::Manual => c
                .prepare_cached("SELECT 1 FROM cert_scope WHERE node=?")?
                .exists([node])?,
            Mode::Teams => self.teams.contains(&team),
            Mode::Auto => true,
        })
    }
}

pub(super) fn apply(c: &Connection, nodes: &[i64], input: Option<Policy>) -> Result<()> {
    // Do not let an old console accidentally erase a configured exclusion list.
    if input.is_none() {
        let old = read(c)?;
        ensure!(
            old.mode == Mode::Manual && old.blocked.is_empty(),
            "upgrade console"
        );
    }
    let p = input.unwrap_or_default();
    ensure!(
        p.blocked.len() <= 500
            && p.teams.len() <= 500
            && (p.mode == Mode::Teams) != p.teams.is_empty(),
        "policy"
    );
    let mode = match p.mode {
        Mode::Manual => "manual",
        Mode::Teams => "teams",
        Mode::Auto => "auto",
    };
    c.execute("DELETE FROM cert_policy", [])?;
    c.execute("INSERT INTO cert_policy SELECT id,? FROM cert_app", [mode])?;
    for team in &p.teams {
        ensure!(
            ssh_tg_common::label(team, 64) && !team.is_empty() && team.trim() == team,
            "team"
        );
        c.execute(
            "INSERT INTO cert_teams SELECT ?,app FROM cert_policy",
            [team],
        )?;
    }
    for &node in &p.blocked {
        ensure!(
            c.execute(
                "INSERT INTO cert_blocked SELECT id,app FROM nodes CROSS JOIN cert_policy
            WHERE id=? AND revoked=0 AND secret_hash IS NOT NULL",
                [node]
            )? == 1,
            "blocked node"
        );
    }
    let manual: BTreeSet<i64> = nodes.iter().copied().collect();
    if p.mode == Mode::Manual {
        ensure!(
            manual.len() == nodes.len() && manual.is_disjoint(&p.blocked),
            "manual scope"
        );
        for &node in &manual {
            ensure!(
                c.prepare_cached(
                    "SELECT 1 FROM nodes WHERE id=? AND revoked=0 AND secret_hash IS NOT NULL"
                )?
                .exists([node])?,
                "node"
            );
            c.execute("INSERT OR IGNORE INTO cert_scope(node) VALUES(?)", [node])?;
        }
    }
    // Automatic modes retain eligible grants, never pre-authorize the fleet.
    let existing = c
        .prepare("SELECT node FROM cert_scope UNION SELECT node FROM cert_requests")?
        .query_map([], |r| r.get::<_, i64>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for node in existing {
        if (p.mode == Mode::Manual && !manual.contains(&node)) || !p.permits(c, node)? {
            c.execute("DELETE FROM cert_scope WHERE node=?", [node])?;
            c.execute("DELETE FROM cert_requests WHERE node=?", [node])?;
        }
    }
    Ok(())
}

pub(super) fn request(c: &mut Connection, hash: String, req: PairRequest) -> Result<Value> {
    let t = c.transaction()?;
    let (node, app, url): (i64, String, String) = t.query_row(
        "SELECT n.id,a.id,a.origin FROM nodes n CROSS JOIN cert_app a WHERE n.secret_hash=? AND n.revoked=0",
        [hash], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    ensure!(read(&t)?.permits(&t, node)?, "scope");
    t.execute("DELETE FROM cert_requests WHERE expires<=?", [now()])?;
    t.execute("INSERT INTO cert_requests(node,app,challenge,expires,associate) VALUES(?,?,?,?,?)
        ON CONFLICT(node) DO UPDATE SET challenge=excluded.challenge,expires=excluded.expires,associate=excluded.associate",
        params![node, app, req.challenge, now()+600, req.associate])?;
    let count: i64 = t.query_row(
        "SELECT count(*) FROM (SELECT node FROM cert_scope UNION SELECT node FROM cert_requests)",
        [],
        |r| r.get(0),
    )?;
    ensure!(count <= 500, "scope limit");
    t.commit()?;
    Ok(json!({"node":node,"url":url}))
}

pub(super) fn claim(c: &mut Connection, id: String, q: Claim) -> Result<Value> {
    let t = c.transaction()?;
    ensure!(id == q.app && read(&t)?.permits(&t, q.node)?, "scope");
    ensure!(
        t.execute(
            "DELETE FROM cert_requests WHERE node=? AND challenge=? AND expires>? AND associate=?
        AND app=? AND EXISTS(SELECT 1 FROM cert_app WHERE origin=?)",
            params![q.node, q.challenge, now(), q.associate, id, q.origin]
        )? == 1,
        "invalid or expired request"
    );
    if t.execute("INSERT OR IGNORE INTO cert_scope(node) VALUES(?)", [q.node])? == 1 {
        crate::control::audit(&t, "自动关联证书分机", Some(q.node))?;
    }
    t.commit()?;
    Ok(json!({"accepted":true}))
}
