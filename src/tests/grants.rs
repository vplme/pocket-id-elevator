use super::*;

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
],"pagination":{"totalPages":1,"totalItems":4}}"#}))
.route("/api/admin/users/{id}",axum::routing::patch(move|axum::extract::Path(id):axum::extract::Path<String>,body:String|async move{record.lock().unwrap().push((id,body));StatusCode::NO_CONTENT}));
    tokio::spawn(axum::serve(listener, routes).into_future());
    let mut a = mock_app(issuer).await?;
    let r = Request {
        uid: "daily".into(),
        minutes: 15,
        reason: "maintenance".into(),
    };
    assert!(grant(&mut *a.db.acquire().await?, ADMIN, &r, now()).await?);
    assert!(!grant(&mut *a.db.acquire().await?, ADMIN, &r, now()).await?);
    sqlx::query(
        "INSERT INTO grants(uid,started,ends,reason,revoked) VALUES('expired',0,1,'test',NULL)",
    )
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
    a.policy = yaml_serde::from_str(CONFIG)?;
    let app = Arc::new(a);
    for (id, visible) in [("other", false), ("daily", true)] {
        let response = home(
            ConnectInfo("127.0.0.1:42".parse()?),
            HeaderMap::new(),
            State(app.clone()),
            signed_in(id).await?,
            Query(Selection { role: None }),
        )
        .await
        .map_err(|e| e.0)?;
        let html = String::from_utf8(
            axum::body::to_bytes(response.into_body(), usize::MAX)
                .await?
                .to_vec(),
        )?;
        assert_eq!(html.contains("Effective policy"), visible);
        assert_eq!(html.contains("elevate-pocket-id-admin"), visible);
        assert_eq!(
            html.contains("This account cannot request temporary access."),
            !visible
        );
    }

    Ok(())
}

#[tokio::test]
async fn end_is_role_scoped_and_panic_survives_audit_cleanup() -> Result<()> {
    let db = connect_db("sqlite::memory:").await?;
    migrate(&db).await?;
    let mut policy: Policy = yaml_serde::from_str(&format!("{CONFIG}{GROUP_ROLE}"))?;
    let users = [User {
        id: random(),
        username: random(),
        is_admin: false,
        disabled: false,
        user_groups: None,
    }];
    let uid = &users[0].id;
    policy.roles.admin.eligible.users.push(uid.clone());
    policy
        .roles
        .groups
        .get_mut("library")
        .unwrap()
        .eligible
        .users
        .push(uid.clone());
    let started = now();
    let request = |name: &'static str| {
        approval::apply(
            &db,
            &policy,
            name,
            &users,
            Intent::Request(Request {
                uid: uid.clone(),
                minutes: 30,
                reason: "test".into(),
            }),
            started,
        )
    };
    end_access(&db, uid, "library", false).await?;
    assert!(!request("library").await?);
    assert!(request(ADMIN).await?);
    end_access(&db, uid, "library", true).await?;
    sqlx::query("DELETE FROM audit").execute(&db).await?;
    assert!(!request(ADMIN).await?);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM grants WHERE revoked IS NULL")
            .fetch_one(&db)
            .await?,
        0
    );
    Ok(())
}

#[tokio::test]
async fn audit_visibility_and_order() -> Result<()> {
    let db = connect_db("sqlite::memory:").await?;
    migrate(&db).await?;
    end_access(&db, "a", ADMIN, false).await?;
    end_access(&db, "b", "library", false).await?;
    let personal = recent_events(&db, "a", false).await?;
    assert_eq!(personal.len(), 1);
    assert_eq!(personal[0].1, "a");
    let all = recent_events(&db, "admin", true).await?;
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].1, "b");
    assert_eq!(all[1], personal[0]);
    Ok(())
}

#[tokio::test]
async fn dashboard_cache() -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let a = mock_app(format!("http://{}", listener.local_addr()?)).await?;
    let tokens = Arc::new(AtomicI64::new(0));
    let calls = tokens.clone();
    let reads = Arc::new(AtomicI64::new(0));
    let count = reads.clone();
    let routes=Router::new()
 .route("/api/oidc/token",axum::routing::post(move||async move{calls.fetch_add(1,Ordering::Relaxed);axum::Json(serde_json::json!({"access_token":"test","expires_in":300}))}))
 .route("/api/admin/users",get(move||async move{count.fetch_add(1,Ordering::Relaxed);r#"{"data":[{"id":"11111111-1111-4111-8111-111111111111","username":"breakglass","isAdmin":true,"disabled":false}],"pagination":{"totalPages":1,"totalItems":1}}"#}));
    tokio::spawn(axum::serve(listener, routes).into_future());
    for _ in 0..2 {
        a.dashboard_users().await?;
    }
    a.reconcile().await?;
    assert_eq!(tokens.load(Ordering::Relaxed), 1);
    assert_eq!(reads.load(Ordering::Relaxed), 2);
    Ok(())
}
#[tokio::test]
async fn incomplete_directory() -> Result<()> {
    for null in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let a = mock_app(format!("http://{}", listener.local_addr()?)).await?;
        let routes=Router::new().route("/api/admin/users",get(move|uri:axum::http::Uri|async move{
 let first=uri.query().unwrap().contains("page%5D=1");
 let data=if first && null {serde_json::Value::Null} else {serde_json::json!([{"id":if first {"other"}else{"11111111-1111-4111-8111-111111111111"},"username":"user","isAdmin":true,"disabled":false}])};
 axum::Json(serde_json::json!({"data":data,"pagination":{"totalPages":2,"totalItems":if null {1}else if first{3}else{2}}}))
 }));
        tokio::spawn(axum::serve(listener, routes).into_future());
        assert!(a.users("test").await.is_err());
    }
    Ok(())
}
#[tokio::test]
async fn panic_token_failure() -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let a = Arc::new(mock_app(format!("http://{}", listener.local_addr()?)).await?);
    tokio::spawn(axum::serve(listener, Router::new()).into_future());
    let other = signed_in("daily").await?;
    assert_eq!(
        post_action(a.clone(), other.clone(), "wrong")
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    assert!(a.identity(&other).await?.is_some());
    let response = post_action(a.clone(), signed_in("daily").await?, "csrf").await?;
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert!(a.identity(&other).await?.is_none());
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM audit WHERE kind='sessions' AND event='Change failed'"
        )
        .fetch_one(&a.db)
        .await?,
        1
    );
    Ok(())
}
#[tokio::test]
async fn failed_patch_preserves_health() -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let a = mock_app(format!("http://{}", listener.local_addr()?)).await?;
    let routes=Router::new()
 .route("/api/oidc/token",axum::routing::post(||async{axum::Json(serde_json::json!({"access_token":"test"}))}))
 .route("/api/admin/users",get(||async{r#"{"data":[{"id":"11111111-1111-4111-8111-111111111111","username":"breakglass","isAdmin":true,"disabled":false},{"id":"daily","username":"daily","isAdmin":true,"disabled":false}],"pagination":{"totalPages":1,"totalItems":2}}"#}))
 .route("/api/admin/users/{id}",axum::routing::patch(||async{StatusCode::BAD_GATEWAY}));
    tokio::spawn(axum::serve(listener, routes).into_future());
    a.last.store(42, Ordering::Relaxed);
    assert!(a.reconcile().await.is_err());
    assert_eq!(a.last.load(Ordering::Relaxed), 42);
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM audit WHERE event='Change failed' AND kind='admin'"
        )
        .fetch_one(&a.db)
        .await?,
        1
    );
    Ok(())
}
