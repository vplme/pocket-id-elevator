use super::*;

#[tokio::test]
async fn migration_preserves_existing_admin_records() -> Result<()> {
    let db = connect_db("sqlite::memory:").await?;
    sqlx::raw_sql(include_str!("../../migrations/schema.sql"))
        .execute(&db)
        .await?;
    sqlx::raw_sql(
        "INSERT INTO grants VALUES('a',1,901,'work',NULL);
    INSERT INTO requests VALUES('ticket','b',30,'review',123,'Pending');",
    )
    .execute(&db)
    .await?;
    migrate(&db).await?;
    migrate(&db).await?;
    for table in ["grants", "requests"] {
        assert_eq!(
            sqlx::query_scalar::<_, String>(&format!("SELECT role FROM {table}"))
                .fetch_one(&db)
                .await?,
            ADMIN
        );
    }
    Ok(())
}

#[tokio::test]
async fn failed_migration_rolls_back_and_unknown_versions_are_rejected() -> Result<()> {
    let db = connect_db("sqlite::memory:").await?;
    sqlx::query("CREATE TABLE managed_groups(dummy TEXT)")
        .execute(&db)
        .await?;
    assert!(migrate(&db).await.is_err());
    assert_eq!(
        sqlx::query_scalar::<_, i64>("PRAGMA user_version")
            .fetch_one(&db)
            .await?,
        0
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM sqlite_schema WHERE name='grants'")
            .fetch_one(&db)
            .await?,
        0
    );
    sqlx::query("PRAGMA user_version=999").execute(&db).await?;
    assert!(
        migrate(&db)
            .await
            .unwrap_err()
            .to_string()
            .contains("unsupported database version")
    );
    Ok(())
}

#[tokio::test]
async fn migrate_v3_cutoffs() -> Result<()> {
    let db = connect_db("sqlite::memory:").await?;
    sqlx::raw_sql(concat!(
        include_str!("../../migrations/schema.sql"),
        include_str!("../../migrations/v3.sql"),
        "PRAGMA user_version=3;
         INSERT INTO audit VALUES(1,'a','End now','User requested'),(2,'a','End now','library'),
          (3,'a','Panic','All roles'),(4,'a','Panic','All roles'),(5,'a','Passkey reset','test');"
    ))
    .execute(&db)
    .await?;
    migrate(&db).await?;
    assert_eq!(
        sqlx::query_as::<_, (String, String, i64)>(
            "SELECT kind,role,at FROM invalidations WHERE uid='a' ORDER BY at"
        )
        .fetch_all(&db)
        .await?,
        [
            ("end".into(), ADMIN.into(), 1),
            ("end".into(), "library".into(), 2),
            ("panic".into(), "".into(), 4),
            ("reset".into(), "".into(), 5)
        ]
    );
    Ok(())
}

#[tokio::test]
async fn upgrade_preserves_votes_keys_and_audit_without_replaying_triggers() -> Result<()> {
    let db = connect_db("sqlite::memory:").await?;
    sqlx::raw_sql(concat!(
        include_str!("../../migrations/schema.sql"),
        include_str!("../../migrations/v3.sql"),
        "PRAGMA user_version=3;
         INSERT INTO grants VALUES('a',1,901,'work',NULL,'library');
         INSERT INTO requests VALUES('r','b',15,'work',900,'Approved','library');
         INSERT INTO votes VALUES('r','c');
         INSERT INTO passkeys VALUES('k','b','key','credential','data');
         INSERT INTO resets VALUES('b',42);
         INSERT INTO managed_groups VALUES('library','g','readers');"
    ))
    .execute(&db)
    .await?;
    migrate(&db).await?;
    migrate(&db).await?;
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit")
            .fetch_one(&db)
            .await?,
        2
    );
    for query in [
        "SELECT 1 FROM grants WHERE role='library' AND ends=901 AND revoked IS NULL",
        "SELECT 1 FROM requests JOIN votes ON votes.request=requests.id WHERE state='Approved' AND voter='c'",
        "SELECT 1 FROM passkeys WHERE uid='b' AND credential='credential' AND data='data'",
        "SELECT 1 FROM resets WHERE uid='b' AND requested=42",
        "SELECT 1 FROM managed_groups WHERE role='library' AND id='g'",
    ] {
        assert!(
            sqlx::query(query).fetch_optional(&db).await?.is_some(),
            "{query}"
        );
    }
    for invalid in [
        "UPDATE grants SET ends=started",
        "UPDATE requests SET state='Unknown'",
        "UPDATE requests SET minutes=0",
        "INSERT INTO votes VALUES('missing','v')",
        "UPDATE passkeys SET id=NULL",
        "UPDATE resets SET uid=NULL",
        "UPDATE managed_groups SET role=NULL",
    ] {
        assert!(
            sqlx::query(invalid).execute(&db).await.is_err(),
            "{invalid}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn pool_configures_each_file_connection() -> Result<()> {
    let path = env::temp_dir().join(format!("{}.db", random()));
    let url = format!("sqlite://{}?mode=rwc", path.display());
    let db = connect_db(&url).await?;
    migrate(&db).await?;
    let first = db.acquire().await?;
    let second = db.acquire().await?;
    for mut conn in [first, second] {
        for (pragma, expected) in [
            ("PRAGMA foreign_keys", 1),
            ("PRAGMA synchronous", 2),
            ("PRAGMA busy_timeout", 5000),
        ] {
            assert_eq!(
                sqlx::query_scalar::<_, i64>(pragma)
                    .fetch_one(&mut *conn)
                    .await?,
                expected
            );
        }
    }
    db.close().await;
    let db = connect_db(&url).await?;
    migrate(&db).await?;
    assert_eq!(
        sqlx::query_scalar::<_, String>("PRAGMA integrity_check")
            .fetch_one(&db)
            .await?,
        "ok"
    );
    assert!(
        sqlx::query("PRAGMA foreign_key_check")
            .fetch_optional(&db)
            .await?
            .is_none()
    );
    db.close().await;
    std::fs::remove_file(path)?;
    Ok(())
}
