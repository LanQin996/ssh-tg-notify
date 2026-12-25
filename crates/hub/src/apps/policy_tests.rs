use super::*;
use std::path::Path;

const DNS: &str = "https://dns.example.test";

fn config(action: &str, nodes: &[i64], mode: &str, teams: &[&str], blocked: &[i64]) -> Change {
    serde_json::from_value(json!({
        "code":"", "origin":DNS, "action": action, "nodes":nodes,
        "policy":{"mode":mode,"teams":teams,"blocked":blocked}
    }))
    .unwrap()
}
fn fixture() -> Result<Connection> {
    let c = crate::database::open(Path::new(":memory:"))?;
    c.execute_batch(
        "INSERT INTO nodes(id,name,secret_hash) VALUES(1,'A','a'),(2,'B','b'),(3,'C','c');
        INSERT INTO node_policy(node,team) VALUES(1,'prod'),(2,'prod'),(3,'dev');",
    )?;
    Ok(c)
}
fn ask(c: &mut Connection, hash: &str, associate: bool) -> Result<Value> {
    policy::request(
        c,
        hash.into(),
        PairRequest {
            challenge: sha256(hash),
            associate,
        },
    )
}
fn accept(c: &mut Connection, node: i64, hash: &str, associate: bool) -> Result<Value> {
    let id: String = c.query_row("SELECT id FROM cert_app", [], |r| r.get(0))?;
    policy::claim(
        c,
        id.clone(),
        Claim {
            app: id,
            origin: DNS.into(),
            node,
            challenge: sha256(hash),
            associate,
        },
    )
}

#[tokio::test]
async fn automatic_scope_begins_only_after_matching_claim() -> Result<()> {
    let mut c = fixture()?;
    let grant = change(&mut c, config("create", &[], "auto", &[], &[2]))?;
    assert!(ask(&mut c, "b", false).is_err());
    assert!(ask(&mut c, "unknown", false).is_err());
    ask(&mut c, "a", true)?;
    assert_eq!(status(&c)?["nodes"], json!([]));
    assert_eq!(status(&c)?["pending"], 1);
    let mut h = HeaderMap::new();
    h.insert(
        "authorization",
        format!("Bearer {}", grant["token"].as_str().unwrap()).parse()?,
    );
    let db = Db::new(c);
    let pending = nodes(State(db.clone()), h.clone()).await.unwrap().0;
    assert_eq!(pending[0]["pending"], true);
    assert_eq!(pending[0]["associate"], true);
    let report = || {
        summary(
            State(db.clone()),
            h.clone(),
            Json(Summary {
                node: 1,
                total: 1,
                expiring: 0,
                failed: 0,
                seen: now(),
            }),
        )
    };
    assert!(report().await.is_err());
    db.run(|c| {
        assert!(accept(c, 1, "a", false).is_err());
        accept(c, 1, "a", true)?;
        assert!(accept(c, 1, "a", true).is_err());
        Ok(())
    })
    .await?;
    assert!(report().await.is_ok());
    assert_eq!(
        nodes(State(db), h).await.unwrap().0[0]["pending"],
        Value::Null
    );
    Ok(())
}

#[test]
fn group_changes_and_denials_cancel_grants_and_requests() -> Result<()> {
    let mut c = fixture()?;
    change(&mut c, config("create", &[], "teams", &["prod"], &[]))?;
    assert!(ask(&mut c, "c", false).is_err());
    ask(&mut c, "a", false)?;
    accept(&mut c, 1, "a", false)?;
    ask(&mut c, "b", false)?;
    c.execute("UPDATE node_policy SET team='dev' WHERE node IN (1,2)", [])?;
    assert_eq!(status(&c)?["nodes"], json!([]));
    assert_eq!(status(&c)?["pending"], 0);
    c.execute("UPDATE node_policy SET team='prod'", [])?;
    assert!(accept(&mut c, 2, "b", false).is_err());
    let mut stale = config("scope", &[], "auto", &[], &[]);
    stale.expected = Some(policy::revision(&c)?);
    ask(&mut c, "b", false)?;
    change(&mut c, config("scope", &[], "auto", &[], &[2]))?;
    assert!(change(&mut c, stale).is_err());
    assert!(accept(&mut c, 2, "b", false).is_err());
    assert!(ask(&mut c, "b", false).is_err());
    assert!(change(&mut c, config("scope", &[], "teams", &[], &[])).is_err());
    assert!(change(&mut c, config("scope", &[2], "manual", &[], &[2])).is_err());
    assert!(ask(&mut c, "b", false).is_err());
    ask(&mut c, "a", false)?;
    change(&mut c, config("revoke", &[], "manual", &[], &[]))?;
    assert_eq!(status(&c)?["pending"], 0);
    assert_eq!(status(&c)?["policy"]["mode"], "manual");
    Ok(())
}

#[test]
fn manual_deltas_preserve_other_reports_alerts_and_pending_pairings() -> Result<()> {
    let mut c = fixture()?;
    change(&mut c, config("create", &[1, 2], "manual", &[], &[]))?;
    c.execute_batch("UPDATE cert_scope SET total=7;
        INSERT INTO cert_queue(id,node,kind,created,due) VALUES('one',1,'expired',1,1),('two',2,'expired',1,1);")?;
    ask(&mut c, "a", false)?;
    ask(&mut c, "b", false)?;
    change(&mut c, config("scope", &[1, 3], "manual", &[], &[]))?;
    let s = status(&c)?;
    assert_eq!(s["nodes"][0]["total"], 7);
    assert!(s["nodes"][1]["total"].is_null());
    assert_eq!(
        c.query_row("SELECT group_concat(id) FROM cert_queue", [], |r| r
            .get::<_, String>(0))?,
        "one"
    );
    assert!(accept(&mut c, 2, "b", false).is_err());
    accept(&mut c, 1, "a", false)?;
    Ok(())
}

#[test]
fn upgraded_app_stays_manual_and_preserves_outstanding_request() -> Result<()> {
    let mut c = fixture()?;
    c.execute_batch("DROP TABLE cert_requests;
        CREATE TABLE cert_requests(node INTEGER PRIMARY KEY REFERENCES cert_scope(node) ON DELETE CASCADE, challenge TEXT NOT NULL UNIQUE, expires INTEGER NOT NULL);
        INSERT INTO cert_app VALUES('app','digest','https://dns.example.test');
        INSERT INTO cert_scope(node,total) VALUES(1,3);")?;
    c.execute(
        "INSERT INTO cert_requests VALUES(1,?,?)",
        params![sha256("a"), now() + 600],
    )?;
    init(&c)?;
    init(&c)?;
    assert_eq!(status(&c)?["policy"]["mode"], "manual");
    assert!(ask(&mut c, "b", false).is_err());
    accept(&mut c, 1, "a", false)?;
    assert_eq!(status(&c)?["nodes"][0]["total"], 3);
    Ok(())
}
