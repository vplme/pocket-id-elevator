use std::{collections::HashMap, sync::Mutex};
use time::OffsetDateTime;
use tower_sessions::{
    SessionStore,
    session::{Id, Record},
    session_store::{Error, Result},
};

// One instance. Keep login verifiers out of persistent storage and backups.
#[derive(Default, Clone)]
pub struct Sessions(std::sync::Arc<Mutex<HashMap<Id, Record>>>);
impl std::fmt::Debug for Sessions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sessions")
    }
}
#[async_trait::async_trait]
impl SessionStore for Sessions {
    async fn create(&self, record: &mut Record) -> Result<()> {
        let mut records = self.0.lock().unwrap();
        let now = OffsetDateTime::now_utc();
        records.retain(|_, r| r.expiry_date > now);
        if records.len() >= 4096 {
            return Err(Error::Backend("Session capacity reached".into()));
        }
        while records.contains_key(&record.id) {
            record.id = Id::default();
        }
        records.insert(record.id, record.clone());
        Ok(())
    }
    async fn save(&self, record: &Record) -> Result<()> {
        let mut records = self.0.lock().unwrap();
        let current = records
            .get_mut(&record.id)
            .filter(|r| r.expiry_date > OffsetDateTime::now_utc())
            .ok_or_else(|| Error::Backend("Session ended".into()))?;
        *current = record.clone();
        Ok(())
    }
    async fn load(&self, id: &Id) -> Result<Option<Record>> {
        let mut records = self.0.lock().unwrap();
        if records
            .get(id)
            .is_some_and(|r| r.expiry_date <= OffsetDateTime::now_utc())
        {
            records.remove(id);
        }
        Ok(records.get(id).cloned())
    }
    async fn delete(&self, id: &Id) -> Result<()> {
        self.0.lock().unwrap().remove(id);
        Ok(())
    }
}

#[tokio::test]
async fn stale_writes_do_not_revive_sessions() -> Result<()> {
    let store = Sessions::default();
    let mut record = Record {
        id: Id::default(),
        data: Default::default(),
        expiry_date: OffsetDateTime::now_utc() + time::Duration::minutes(1),
    };
    store.create(&mut record).await?;
    assert!(store.load(&record.id).await?.is_some());
    store.delete(&record.id).await?;
    assert!(store.save(&record).await.is_err());
    record.expiry_date = OffsetDateTime::UNIX_EPOCH;
    store.create(&mut record).await?;
    assert!(store.load(&record.id).await?.is_none());
    assert!(store.0.lock().unwrap().is_empty());
    Ok(())
}
