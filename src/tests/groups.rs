use super::*;

#[test]
fn group_role_isolation() -> Result<()> {
    let config = format!("{CONFIG}{GROUP_ROLE}");
    let p: Policy = yaml_serde::from_str(&config)?;
    p.validate()?;
    assert_eq!(p.roles.get("library").unwrap().minutes().last(), Some(180));
    for bad in [
        config.replace("readers", "librarians"),
        config.replace("elevate-pocket-id-admin", "librarians"),
        format!("{config}{}", GROUP_ROLE.replace("library:", "other:")),
        format!(
            "{config}    approval: {{approvers: {{groups: [librarians]}}, quorum: 1, timeout: 1m}}"
        ),
        config.replace("kind: group, group: librarians", "kind: pocket-id-admin"),
    ] {
        assert!(yaml_serde::from_str::<Policy>(&bad).map_or(true, |p| p.validate().is_err()));
    }
    Ok(())
}

#[tokio::test]
async fn renamed_group() -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let mut a = mock_app(format!("http://{}", listener.local_addr()?)).await?;
    let id = "11111111-1111-4111-8111-111111111111";
    let group = serde_json::json!({"id":id,"name":"librarians","users":[{"id":"daily"}]});
    let list = serde_json::json!({"data":[group],"pagination":{"totalPages":1}});
    let (send, mut recv) = tokio::sync::mpsc::channel(4);
    let routes = Router::new()
        .route(
            "/api/oidc/token",
            axum::routing::post(|| async {
                axum::Json(serde_json::json!({"access_token":"test"}))
            }),
        )
        .route(
            "/api/admin/user-groups",
            get(move || async { axum::Json(list) }),
        )
        .route(
            "/api/admin/user-groups/{id}",
            get(move || async { axum::Json(group) }),
        )
        .route(
            "/api/admin/user-groups/{id}/users",
            axum::routing::put(
                move |axum::Json(body): axum::Json<serde_json::Value>| async move {
                    send.send(body).await.unwrap()
                },
            ),
        );
    tokio::spawn(axum::serve(listener, routes).into_future());
    a.policy =
        yaml_serde::from_str(&format!("{CONFIG}{GROUP_ROLE}").replace("library:", "books:"))?;
    assert!(crate::groups::configure(&a).await.is_err());
    sqlx::query("INSERT INTO managed_groups(role,id,name) VALUES('library',?,'librarians')")
        .bind(id)
        .execute(&a.db)
        .await?;
    sqlx::query("INSERT INTO grants(role,uid,started,ends,reason) VALUES('library','daily',unixepoch(),unixepoch()+900,'test')").execute(&a.db).await?;
    crate::groups::configure(&a).await?;
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM audit WHERE role='library' AND kind='policy_revocation'"
        )
        .fetch_one(&a.db)
        .await?,
        1
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM grants WHERE revoked IS NULL")
            .fetch_one(&a.db)
            .await?,
        0
    );
    crate::groups::sync(&a, "test").await?;
    assert_eq!(recv.try_recv()?, serde_json::json!({"userIds":[]}));
    assert!(recv.try_recv().is_err());
    Ok(())
}
