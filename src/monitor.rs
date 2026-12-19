//! One-shot check with its own read-only service client and observation store.
use super::*;

pub async fn check(policy: &Policy, issuer: &str) -> Result<()> {
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()?;
    let token = admin::token(
        &http,
        issuer,
        &required("MONITOR_ID")?,
        &required("MONITOR_SECRET")?,
    )
    .await?;
    let users = admin::users(&http, issuer, policy, &token).await?;
    let db = SqlitePool::connect(&required("MONITOR_DATABASE_URL")?).await?;
    let ids = users
        .iter()
        .filter(|u| u.is_admin && !policy.permanent_admins.contains(&u.id))
        .map(|u| u.id.as_str())
        .collect::<Vec<_>>();
    let overdue = observe(
        &db,
        issuer,
        &ids,
        now(),
        policy.roles.admin.duration.max.as_secs() as i64,
    )
    .await?;
    for id in &overdue {
        tracing::error!(user_id=%id,"temporary admin exceeded maximum duration");
    }
    ensure!(overdue.is_empty(), "overdue temporary admins");
    tracing::info!(temporary_admins = ids.len(), "admin check passed");
    Ok(())
}

async fn observe(
    db: &SqlitePool,
    issuer: &str,
    ids: &[&str],
    at: i64,
    max: i64,
) -> Result<Vec<String>> {
    let mut tx = db.begin().await?;
    sqlx::query("CREATE TABLE IF NOT EXISTS observations(issuer TEXT, uid TEXT, since INTEGER, PRIMARY KEY(issuer,uid))").execute(&mut *tx).await?;
    let previous =
        sqlx::query_as::<_, (String, i64)>("SELECT uid,since FROM observations WHERE issuer=?")
            .bind(issuer)
            .fetch_all(&mut *tx)
            .await?;
    sqlx::query("DELETE FROM observations WHERE issuer=?")
        .bind(issuer)
        .execute(&mut *tx)
        .await?;
    let mut overdue = Vec::new();
    for &id in ids {
        let since = previous
            .iter()
            .find(|(uid, _)| uid == id)
            .map_or(at, |(_, start)| *start);
        ensure!(since <= at, "monitor clock moved backwards");
        sqlx::query("INSERT INTO observations(issuer,uid,since) VALUES(?,?,?)")
            .bind(issuer)
            .bind(id)
            .bind(since)
            .execute(&mut *tx)
            .await?;
        if at - since > max {
            overdue.push(id.to_owned());
        }
    }
    tx.commit().await?;
    Ok(overdue)
}

#[tokio::test]
async fn continuous_observations_only() -> Result<()> {
    let db = SqlitePool::connect("sqlite::memory:").await?;
    for (at, users, expected) in [
        (0, vec!["a"], vec![]),
        (60, vec!["a", "b"], vec![]),
        (61, vec!["a", "b"], vec!["a"]),
        (62, vec![], vec![]),
        (100, vec!["a"], vec![]),
    ] {
        assert_eq!(observe(&db, "issuer", &users, at, 60).await?, expected);
    }
    Ok(())
}
