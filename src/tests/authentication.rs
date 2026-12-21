use super::*;

#[test]
fn fresh_login_only() {
    assert!(fresh(101, 100, 150, 60));
    assert!(!fresh(99, 100, 150, 60));
    assert!(!fresh(101, 100, 162, 60));
    assert!(!fresh(151, 100, 150, 60));
}
#[tokio::test]
async fn client_limits() -> Result<()> {
    let mut a = mock_app("http://localhost".into()).await?;
    a.client_header = Some(HeaderName::from_static("x-forwarded-for"));
    let mut headers = HeaderMap::new();
    headers.append("x-forwarded-for", "192.0.2.3".parse()?);
    headers.append("x-forwarded-for", "192.0.2.4, 192.0.2.1".parse()?);
    let first = "192.0.2.1".parse()?;
    assert_eq!(a.address("127.0.0.1:42".parse()?, &headers), first);
    for _ in 0..60 {
        assert!(!a.limited(first, true));
    }
    assert!(a.limited(first, true));
    assert!(!a.limited(first, false));
    assert!(!a.limited("192.0.2.2".parse()?, true));
    Ok(())
}
#[tokio::test]
async fn callback_checks() -> Result<()> {
    use serde_json::json;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let issuer = format!("http://{}", listener.local_addr()?);
    let mut app = mock_app(issuer.clone()).await?;
    app.provider = app
        .provider
        .set_token_endpoint(Some(TokenUrl::new(format!("{issuer}/token"))?))
        .set_id_token_signing_alg_values_supported(vec![CoreJwsSigningAlgorithm::HmacSha256]);
    let client = app.client.clone();
    let secret = app.password.clone();
    let routes=Router::new().route("/token",axum::routing::post(move|Form(fields):Form<std::collections::HashMap<String,String>>|async move{
 let code=fields["code"].as_str();
 let at=now();
 let claims:CoreIdTokenClaims=serde_json::from_value(json!({"iss":issuer,"aud":[client],"sub":if code=="other"{"other"}else{"daily"},"iat":at,"exp":at+300,"auth_time":at+match code{"old"=>-600,"future"=>600,_=>0},"picture":"https://id.example.org/new.png","nonce":if code=="nonce"{"wrong"}else{"nonce"}})).unwrap();
 let token=CoreIdToken::new(claims,&CoreHmacKey::new(secret),CoreJwsSigningAlgorithm::HmacSha256,None,None).unwrap();
 axum::Json(json!({"access_token":"test","token_type":"Bearer","id_token":token.to_string()}))
 }));
    tokio::spawn(axum::serve(listener, routes).into_future());
    let a = Arc::new(app);
    for code in ["state", "nonce", "other", "old", "future", "valid"] {
        let s = signed_in("daily").await?;
        s.insert(
            "flow",
            Flow {
                role: ADMIN.into(),
                state: "state".into(),
                nonce: "nonce".into(),
                verifier: random(),
                started: now(),
                request: (code == "other").then(|| {
                    Intent::Request(Request {
                        uid: "daily".into(),
                        minutes: 15,
                        reason: "test".into(),
                    })
                }),
            },
        )
        .await?;
        let run = || {
            callback(
                State(a.clone()),
                s.clone(),
                Query(Callback {
                    state: if code == "state" { "wrong" } else { "state" }.into(),
                    code: code.into(),
                }),
            )
        };
        let result = run().await.map_err(|e| e.0);
        if code == "nonce" {
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .to_lowercase()
                    .contains("nonce")
            );
            continue;
        }
        let status = result?.status();
        if code == "valid" {
            assert!(status.is_redirection());
            let identity = s.get::<Identity>("identity").await?.unwrap();
            assert_eq!(
                identity.picture.as_deref(),
                Some("https://id.example.org/new.png")
            );
            assert_eq!(
                run().await.map_err(|e| e.0)?.status(),
                StatusCode::FORBIDDEN
            );
        } else {
            assert_eq!(status, StatusCode::FORBIDDEN, "{code}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn protected_actions_bind_the_intent_before_step_up() -> Result<()> {
    let a = Arc::new(mock_app("https://id.example.org".into()).await?);
    for operation in ["request", "approve", "reject", "activate"] {
        for valid in [false, true] {
            let session = signed_in(DAILY).await?;
            let response = action(
                ConnectInfo("127.0.0.1:42".parse()?),
                HeaderMap::new(),
                State(a.clone()),
                session.clone(),
                Query(Selection { role: None }),
                Form(Action {
                    csrf: "csrf".into(),
                    action: operation.into(),
                    ticket: valid.then(|| "ticket".into()),
                    minutes: Some(if valid { 15 } else { 61 }),
                    reason: Some("  maintenance  ".into()),
                }),
            )
            .await
            .map_err(|e| e.0)?;
            let flow = session.get::<Flow>("flow").await?;
            if !valid {
                assert_eq!(response.status(), StatusCode::FORBIDDEN);
                assert!(flow.is_none());
                continue;
            }
            assert_eq!(response.status(), StatusCode::SEE_OTHER);
            let flow = flow.unwrap();
            assert_eq!(flow.role, ADMIN);
            let intent = flow.request.unwrap();
            assert_eq!(intent.uid(), DAILY);
            match intent {
                Intent::Request(r) => {
                    assert_eq!(operation, "request");
                    assert_eq!(r.minutes, 15);
                    assert_eq!(r.reason, "maintenance");
                }
                Intent::Vote {
                    approve, ticket, ..
                } => {
                    assert_eq!(operation, if approve { "approve" } else { "reject" });
                    assert_eq!(ticket, "ticket");
                }
                Intent::Activate { ticket, .. } => {
                    assert_eq!(operation, "activate");
                    assert_eq!(ticket, "ticket");
                }
            }
        }
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM grants")
            .fetch_one(&a.db)
            .await?,
        0
    );
    Ok(())
}
