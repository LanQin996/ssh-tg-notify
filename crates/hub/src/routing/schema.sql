CREATE TABLE IF NOT EXISTS tg_policy(
    id INTEGER PRIMARY KEY CHECK(id=1), generation INTEGER NOT NULL DEFAULT 0,
    target TEXT NOT NULL DEFAULT '', body TEXT, deadline INTEGER NOT NULL DEFAULT 0,
    retry INTEGER NOT NULL DEFAULT 0);
INSERT OR IGNORE INTO tg_policy(id) VALUES(1);
CREATE TABLE IF NOT EXISTS tg_dispatch(
    id INTEGER PRIMARY KEY CHECK(id=1), streak INTEGER NOT NULL DEFAULT -1,
    limited_until INTEGER NOT NULL DEFAULT 0);
INSERT OR IGNORE INTO tg_dispatch(id) VALUES(1);
CREATE TRIGGER IF NOT EXISTS tg_reset_streak AFTER UPDATE OF generation ON tg_policy
    BEGIN UPDATE tg_dispatch SET streak=-1; END;
-- History IDs identify individual sends, even when a retry is regrouped.
-- No message text, destination or second outbox; retention follows history.
CREATE TABLE IF NOT EXISTS tg_member(
    history INTEGER NOT NULL REFERENCES delivery_history(seq) ON DELETE CASCADE,
    item TEXT NOT NULL, kind TEXT NOT NULL, node INTEGER, received INTEGER NOT NULL,
    generation INTEGER NOT NULL, attempt INTEGER NOT NULL, batch INTEGER NOT NULL,
    retry_due INTEGER, PRIMARY KEY(history,item)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS tg_member_node ON tg_member(node,history);
CREATE TABLE IF NOT EXISTS tg_plan(kind TEXT PRIMARY KEY, mode TEXT NOT NULL, amount INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS tg_domains(
    id TEXT PRIMARY KEY, app TEXT NOT NULL REFERENCES cert_app(id) ON DELETE CASCADE,
    site TEXT NOT NULL, expires INTEGER NOT NULL, stage INTEGER NOT NULL, created INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0, due INTEGER NOT NULL DEFAULT 0, sent INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS domain_due ON tg_domains(sent,due);
-- Use Hub receipt time rather than the SSH machine's clock for batch boundaries.
CREATE TABLE IF NOT EXISTS tg_received(seq INTEGER PRIMARY KEY REFERENCES logins(seq) ON DELETE CASCADE, at INTEGER NOT NULL);
CREATE TRIGGER IF NOT EXISTS tg_stamp AFTER INSERT ON logins
    WHEN NEW.sent IS NULL AND (SELECT body IS NOT NULL FROM tg_policy)
    BEGIN INSERT INTO tg_received VALUES(NEW.seq,unixepoch()); END;
CREATE TRIGGER IF NOT EXISTS tg_unstamp AFTER UPDATE OF sent ON logins WHEN NEW.sent IS NOT NULL
    BEGIN DELETE FROM tg_received WHERE seq=NEW.seq; END;

-- Never copy notification bodies into a secondary queue. Permissions, cancellation,
-- retention and retries remain attached to the original rows.
CREATE TEMP VIEW IF NOT EXISTS tg_outbox(kind,item,node,received,due,attempts,name,detail,stamp,reason) AS
 SELECT CASE WHEN coalesce(b.reason,'')='' THEN 'login' ELSE 'risk' END,
    CAST(l.seq AS TEXT),l.node,coalesce(t.at,l.occurred),l.due,l.attempts,s.name,
    l.username||' · '||l.ip||' · '||l.method,l.occurred,coalesce(b.reason,'')
 FROM logins l JOIN nodes s ON s.id=l.node LEFT JOIN login_notes b ON b.seq=l.seq LEFT JOIN tg_received t ON t.seq=l.seq
 WHERE l.sent IS NULL AND s.revoked=0 AND s.secret_hash IS NOT NULL AND l.occurred>=unixepoch()-2592000
 UNION ALL
 SELECT CASE WHEN o.recovered THEN 'recovery' ELSE 'offline' END,
    CAST(o.seq AS TEXT),o.node,o.occurred,o.due,o.attempts,s.name,'',o.occurred,''
 FROM presence_outbox o JOIN nodes s ON s.id=o.node
 WHERE s.revoked=0 AND s.secret_hash IS NOT NULL AND o.occurred>=unixepoch()-2592000
 UNION ALL
 SELECT CASE WHEN q.kind='deployed' THEN 'deployed' WHEN q.kind='expiring' THEN 'expiry'
             WHEN q.kind IN ('connected','recovered') THEN 'component' ELSE 'failure' END,
    q.id,q.node,q.created,q.due,q.attempts,s.name,coalesce(q.site,''),q.created,q.kind
 FROM cert_queue q JOIN nodes s ON s.id=q.node JOIN cert_scope a ON a.node=q.node
 WHERE q.sent=0 AND s.revoked=0 AND s.secret_hash IS NOT NULL AND q.created>unixepoch()-86400
 UNION ALL
 SELECT 'domain',id,NULL,created,due,attempts,'',site,expires,CAST(stage AS TEXT)
 FROM tg_domains WHERE sent=0 AND created>unixepoch()-86400;

-- Include blocked transitions in queue depth, not in the scheduler.
CREATE TEMP VIEW IF NOT EXISTS tg_pending AS
 SELECT * FROM tg_outbox o WHERE o.kind NOT IN ('offline','recovery')
 OR NOT EXISTS(SELECT 1 FROM presence_outbox p WHERE p.node=o.node
               AND p.seq<CAST(o.item AS INTEGER) AND p.occurred>=unixepoch()-2592000);
