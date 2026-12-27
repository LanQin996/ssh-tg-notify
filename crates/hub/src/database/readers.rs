//! Two reusable WAL readers shared by all Db clones, including across reloads.
use super::{Db, execute};
use anyhow::Result;
use rusqlite::{Connection, OpenFlags};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;

#[derive(Clone)]
pub(super) struct Readers([Arc<Mutex<Connection>>; 2]);

impl Readers {
    pub(super) fn open(primary: &Connection) -> Option<Self> {
        let path = primary.path().filter(|path| !path.is_empty())?;
        let open = || -> rusqlite::Result<_> {
            let c = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            c.busy_timeout(Duration::from_secs(5))?;
            c.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
            Ok(Arc::new(Mutex::new(c)))
        };
        let mode: String = primary
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .ok()?;
        if mode != "wal" {
            return None;
        }
        match open().and_then(|a| Ok(Self([a, open()?]))) {
            Ok(readers) => Some(readers),
            Err(_) => {
                eprintln!("SQLite 只读连接不可用，使用主连接。");
                None
            }
        }
    }
}

impl Db {
    /// Opt in only for persistent tables. Keep runtime_flags, active_channels,
    /// presence_start, tg_pending and all mutations on run(), never mirror TEMP.
    pub async fn read_main<T, F>(&self, op: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    {
        let Some(Readers([a, b])) = &self.readers else {
            return self.run(op).await;
        };
        // Queue before spawn_blocking. The guard stays with the worker even
        // if the HTTP request is cancelled during the query.
        let start = Instant::now();
        let conn = tokio::select! {
            guard = a.clone().lock_owned() => guard,
            guard = b.clone().lock_owned() => guard,
        };
        execute("reader", start, conn, op).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::open;
    use std::path::Path;
    use tokio::time::timeout;

    #[tokio::test]
    async fn wal_readers_are_bounded_read_only_and_see_commits() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = Db::new(open(&dir.path().join("hub.db"))?);
        let Readers([a, b]) = db.readers.as_ref().unwrap();
        let first = a.lock().await;
        let second = b.lock().await;
        let clone = db.clone();
        let mut read = std::pin::pin!(clone.read_main(|c| {
            assert!(c.query_row("PRAGMA query_only", [], |r| r.get::<_, bool>(0))?);
            assert!(c.execute("DELETE FROM nodes", []).is_err());
            Ok(c.query_row("SELECT seen FROM nodes", [], |r| r.get::<_, i64>(0))?)
        }));
        // An exhausted pool must not spill work onto the primary connection.
        assert!(timeout(Duration::from_millis(25), &mut read).await.is_err());
        db.run(|c| {
            c.execute("INSERT INTO nodes(name,seen) VALUES('web',42)", [])?;
            Ok(())
        })
        .await?;
        let writer = db.inner.lock().await;
        drop(first);
        assert_eq!(timeout(Duration::from_secs(5), read).await??, 42);
        drop(second);
        drop(writer);
        Ok(())
    }

    #[tokio::test]
    async fn memory_and_runtime_state_stay_on_the_primary() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let memory = Db::new(open(Path::new(":memory:"))?);
        assert!(memory.readers.is_none());
        assert_eq!(memory.read_main(|c| crate::control::days(c)).await?, 30);
        for db in [memory, Db::new(open(&dir.path().join("hub.db"))?)] {
            db.run(|c| {
                c.execute_batch(
                    "UPDATE runtime_flags SET tg=0;
                    INSERT INTO active_channels VALUES('Bark');",
                )?;
                Ok(())
            })
            .await?;
            db.run(|c| {
                let state: (bool, String, i64) = c.query_row(
                    "SELECT tg,channel,(SELECT count(*) FROM tg_pending)
                     FROM runtime_flags CROSS JOIN active_channels",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )?;
                assert_eq!(state, (false, "Bark".to_owned(), 0));
                Ok(())
            })
            .await?;
        }
        Ok(())
    }
}
