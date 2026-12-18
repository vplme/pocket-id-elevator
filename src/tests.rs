use super::*;
const CONFIG: &str = include_str!("../policy.example.yaml");
#[test]
fn strict_policy() {
    let p: Policy = yaml_serde::from_str(CONFIG).unwrap();
    p.validate().unwrap();
    assert_eq!(p.roles.admin.minutes().collect::<Vec<_>>(), [15, 30, 60]);
    for bad in [
        CONFIG.replace("60m", "2h"),
        CONFIG.replace("5m }", "0s }"),
        CONFIG.replace("pocket-id-passkey", "totp"),
        CONFIG.replace("users: []", "approval: {}"),
        CONFIG.replace("\"11111111-1111-4111-8111-111111111111\"", ""),
    ] {
        assert!(yaml_serde::from_str::<Policy>(&bad).map_or(true, |p| p.validate().is_err()));
    }
}
#[test]
fn fresh_login_only() {
    assert!(fresh(101, 100, 150, 60));
    assert!(!fresh(99, 100, 150, 60));
    assert!(!fresh(101, 100, 162, 60));
    assert!(!fresh(151, 100, 150, 60));
}
#[tokio::test]
async fn lifecycle() -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let issuer = format!("http://{}", listener.local_addr()?);
    let changes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let record = changes.clone();
    let routes=Router::new()
.route("/api/oidc/token",axum::routing::post(||async{([("content-type","application/json")],r#"{"access_token":"test"}"#)}))
.route("/api/admin/users",get(||async{r#"{"data":[
{"id":"11111111-1111-4111-8111-111111111111","username":"breakglass","isAdmin":true,"disabled":false},
{"id":"daily","username":"daily","isAdmin":false,"disabled":false,"userGroups":[{"name":"elevate-pocket-id-admin"}]},
{"id":"other","username":"other","isAdmin":true,"disabled":false},
{"id":"expired","username":"expired","isAdmin":true,"disabled":false,"userGroups":[{"name":"elevate-pocket-id-admin"}]}
],"pagination":{"totalPages":1}}"#}))
.route("/api/admin/users/{id}",axum::routing::patch(move|axum::extract::Path(id):axum::extract::Path<String>,body:String|async move{record.lock().unwrap().push((id,body));StatusCode::NO_CONTENT}));
    tokio::spawn(axum::serve(listener, routes).into_future());
    let db = SqlitePool::connect("sqlite::memory:").await?;
    sqlx::raw_sql(include_str!("schema.sql"))
        .execute(&db)
        .await?;
    let mut a = App {
        db,
        issuer: issuer.clone(),
        policy: yaml_serde::from_str(CONFIG)?,
        provider: CoreProviderMetadata::new(
            IssuerUrl::new(issuer.clone())?,
            AuthUrl::new(issuer.clone())?,
            JsonWebKeySetUrl::new(issuer.clone())?,
            vec![],
            vec![],
            vec![],
            EmptyAdditionalProviderMetadata {},
        ),
        http: reqwest::Client::new(),
        callback: RedirectUrl::new(issuer)?,
        service: random(),
        secret: random(),
        client: random(),
        password: random(),
        lock: Default::default(),
        rates: Default::default(),
        last: AtomicI64::new(0),
    };
    let r = Request {
        uid: "daily".into(),
        minutes: 15,
        reason: "maintenance".into(),
    };
    assert!(grant(&a.db, &r, now()).await?);
    assert!(!grant(&a.db, &r, now()).await?);
    sqlx::query("INSERT INTO grants VALUES('expired',0,1,'test',NULL)")
        .execute(&a.db)
        .await?;
    a.reconcile().await?;
    assert_eq!(
        *changes.lock().unwrap(),
        [
            ("other".into(), r#"{"isAdmin":false}"#.into()),
            ("expired".into(), r#"{"isAdmin":false}"#.into()),
            ("daily".into(), r#"{"isAdmin":true}"#.into())
        ]
    );
    a.policy.permanent_admins = vec![random()];
    assert!(a.reconcile().await.is_err());
    assert_eq!(changes.lock().unwrap().len(), 3);
    Ok(())
}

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
    let db = SqlitePool::connect(&url).await?;
    sqlx::raw_sql(include_str!("schema.sql"))
        .execute(&db)
        .await?;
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
    assert!(grant(&a.db, &r, now()).await?);
    a.reconcile().await?;
    assert!(read(&a, &token, &r.uid).await?);
    monitor::check(&a.policy, &a.issuer).await?;
    sqlx::query("UPDATE grants SET ends=unixepoch()-1")
        .execute(&a.db)
        .await?;
    a.db.close().await;
    a.db = SqlitePool::connect(&url).await?;
    a.reconcile().await?;
    a.reconcile().await?;
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit WHERE event='Expired'")
            .fetch_one(&a.db)
            .await?,
        1
    );
    assert!(!read(&a, &token, &r.uid).await?);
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
    let mut policy: Policy = yaml_serde::from_str(CONFIG)?;
    policy.permanent_admins = vec![required("TEST_ROOT")?];
    policy.validate()?;
    serve(
        policy,
        "http://localhost:19411".into(),
        "http://localhost:19412".into(),
    )
    .await
}

#[test]
fn policy_reports_unresolved_references() -> Result<()> {
    let mut policy: Policy = yaml_serde::from_str(CONFIG)?;
    policy.roles.admin.eligible.users.push(random());
    let summary = policy.summary(&[], false);
    assert_eq!(summary.warnings.len(), 2);
    assert!(summary.permanent.is_empty());
    assert_eq!(summary.groups, ["elevate-pocket-id-admin"]);
    Ok(())
}
