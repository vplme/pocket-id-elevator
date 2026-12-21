use super::*;

#[tokio::test]
#[ignore = "requires the disposable instance created by test-pocket-id.py"]
async fn pocket_id_live() -> Result<()> {
    let issuer = "http://localhost:19411".to_string();
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let provider =
        CoreProviderMetadata::discover_async(IssuerUrl::new(issuer.clone())?, &http).await?;
    let path = env::temp_dir().join(format!("{}.db", random()));
    let url = format!("sqlite://{}?mode=rwc", path.display());
    let db = connect_db(&url).await?;
    migrate(&db).await?;
    let mut policy: Policy = yaml_serde::from_str(CONFIG)?;
    policy.permanent_admins = vec![required("TEST_ROOT")?];
    policy.validate()?;
    let mut a = App {
        db,
        issuer,
        policy,
        provider,
        http,
        callback: RedirectUrl::new("https://localhost/callback".into())?,
        service: "elevator".into(),
        secret: required("TEST_SECRET")?,
        client: random(),
        password: random(),
        lock: Default::default(),
        client_header: None,
        cache: Default::default(),
        rates: Default::default(),
        last: AtomicI64::new(0),
    };
    let r = Request {
        uid: required("TEST_DAILY")?,
        minutes: 15,
        reason: "live test".into(),
    };
    let token = a.token().await?;
    async fn read(a: &App, token: &str, uid: &str) -> Result<bool> {
        let users = a.users(token).await?;
        ensure!(
            users.len() == 2
                && users.iter().any(|u| u.id == uid
                    && u.username == "daily"
                    && a.policy.roles.admin.allows(u))
        );
        Ok::<_, anyhow::Error>(users.into_iter().find(|u| u.id == uid).unwrap().is_admin)
    }
    assert!(!read(&a, &token, &r.uid).await?);
    assert!(grant(&mut *a.db.acquire().await?, ADMIN, &r, now()).await?);
    a.reconcile().await?;
    assert!(read(&a, &token, &r.uid).await?);
    monitor::check(&a.policy, &a.issuer).await?;
    sqlx::query("UPDATE grants SET started=unixepoch()-901,ends=unixepoch()-1")
        .execute(&a.db)
        .await?;
    a.db.close().await;
    a.db = connect_db(&url).await?;
    a.reconcile().await?;
    a.reconcile().await?;
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit WHERE event='Expired'")
            .fetch_one(&a.db)
            .await?,
        1
    );
    assert!(!read(&a, &token, &r.uid).await?);
    a.policy.roles.groups = yaml_serde::from_str::<Policy>(
        &format!("{CONFIG}{GROUP_ROLE}").replace("readers", "elevate-pocket-id-admin"),
    )?
    .roles
    .groups;
    a.policy.validate()?;
    crate::groups::configure(&a).await?;
    sqlx::query(
        "INSERT INTO grants(uid,started,ends,reason,revoked,role) VALUES(?,unixepoch(),unixepoch()+1800,'group test',NULL,'library')",
    )
    .bind(&r.uid)
    .execute(&a.db)
    .await?;
    a.reconcile().await?;
    async fn member(a: &App, t: &str) -> Result<bool> {
        Ok(a.users(t).await?.iter().any(|u| {
            u.username == "daily"
                && u.user_groups
                    .iter()
                    .flatten()
                    .any(|g| g.name == "librarians")
        }))
    }
    assert!(member(&a, &token).await?);
    assert!(!read(&a, &token, &r.uid).await?);
    crate::groups::configure(&a).await?;
    sqlx::query(
        "UPDATE grants SET started=unixepoch()-901,ends=unixepoch()-1 WHERE role='library'",
    )
    .execute(&a.db)
    .await?;
    a.reconcile().await?;
    assert!(!member(&a, &token).await?);
    let id: String = sqlx::query_scalar("SELECT id FROM managed_groups WHERE role='library'")
        .fetch_one(&a.db)
        .await?;
    let endpoint = format!("{}/api/admin/user-groups/{id}/users", a.issuer);
    a.http
        .put(&endpoint)
        .bearer_auth(&token)
        .json(&serde_json::json!({"userIds":[r.uid]}))
        .send()
        .await?
        .error_for_status()?;
    assert!(member(&a, &token).await?);
    // A new installation must refuse to acquire a nonempty group.
    sqlx::query("DELETE FROM managed_groups")
        .execute(&a.db)
        .await?;
    let err = crate::groups::configure(&a).await.unwrap_err();
    assert!(err.to_string().contains("nonempty"));
    assert!(member(&a, &token).await?);
    sqlx::query("INSERT INTO managed_groups VALUES('library',?,'librarians')")
        .bind(&id)
        .execute(&a.db)
        .await?;
    a.reconcile().await?;
    assert!(!member(&a, &token).await?);
    // Retirement clears the old target and cannot transfer the grant.
    sqlx::query(
        "INSERT INTO grants(uid,started,ends,reason,revoked,role) VALUES(?,unixepoch(),unixepoch()+1800,'retire',NULL,'library')",
    )
    .bind(&r.uid)
    .execute(&a.db)
    .await?;
    a.reconcile().await?;
    assert!(member(&a, &token).await?);
    a.policy.roles.groups.clear();
    crate::groups::configure(&a).await?;
    assert!(!member(&a, &token).await?);
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM grants WHERE role='library' AND revoked IS NULL"
        )
        .fetch_one(&a.db)
        .await?,
        0
    );
    let response = a
        .http
        .delete(format!("{}/{}/sessions", a.users_url(), r.uid))
        .bearer_auth(token)
        .send()
        .await?;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    a.db.close().await;
    std::fs::remove_file(path)?;
    Ok(())
}

#[tokio::test]
#[ignore = "loopback browser fixture"]
async fn browser_fixture() -> Result<()> {
    let mut config = CONFIG.to_string();
    if env::var("BROWSER_TEST").as_deref() == Ok("v2") {
        config = config.replace("pocket-id-passkey", "separate-passkey");
        config.push_str(&format!("    approval:\n      approvers: {{users: [{}]}}\n      quorum: 1\n      timeout: 15m\n",required("TEST_ROOT")?));
    }
    config.push_str(
        &GROUP_ROLE
            .replace("readers", "elevate-pocket-id-admin")
            .replace("pocket-id-passkey", "separate-passkey"),
    );
    let mut policy: Policy = yaml_serde::from_str(&config)?;
    policy.permanent_admins = vec![required("TEST_ROOT")?];
    policy.validate()?;
    serve(
        policy,
        "http://localhost:19411".into(),
        "http://localhost:19412".into(),
    )
    .await
}
