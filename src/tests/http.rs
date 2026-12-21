use super::*;

#[test]
fn internal_listener() {
    assert_eq!(internal_bind(None, false), "127.0.0.1:9090");
    assert_eq!(internal_bind(Some("0.0.0.0:9090"), false), "0.0.0.0:9090");
    assert_eq!(internal_bind(Some("0.0.0.0:9090"), true), "127.0.0.1:0");
}

pub(super) async fn listen(router: Router) -> Result<String> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    tokio::spawn(
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .into_future(),
    );
    Ok(origin)
}

#[tokio::test]
async fn login_requires_fresh_authentication_and_a_bound_callback() -> Result<()> {
    let a = Arc::new(mock_app("https://id.example.org".into()).await?);
    let (web, _) = routers(a)?;
    let url = listen(web).await?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let login = client.get(&url).send().await?;
    assert_eq!(login.status(), StatusCode::SEE_OTHER);
    let target = reqwest::Url::parse(login.headers()["location"].to_str()?)?;
    assert_eq!(
        target.origin().ascii_serialization(),
        "https://id.example.org"
    );
    let params = target
        .query_pairs()
        .collect::<std::collections::HashMap<_, _>>();
    assert_eq!(params["prompt"], "login");
    assert_eq!(params["max_age"], "300");
    assert_eq!(params["scope"], "openid profile");
    assert!(
        login.headers()["content-security-policy"]
            .to_str()?
            .contains("img-src 'self' https://id.example.org;")
    );
    assert_eq!(params["code_challenge_method"], "S256");
    for key in ["state", "nonce", "code_challenge"] {
        assert!(!params[key].is_empty());
    }
    let cookie = login.headers()["set-cookie"].to_str()?;
    for flag in ["__Host-elevator=", "HttpOnly", "Secure", "SameSite=Lax"] {
        assert!(cookie.contains(flag));
    }
    let mismatch = client
        .get(format!("{url}/callback?state=wrong&code=x"))
        .header("cookie", cookie.split(';').next().unwrap())
        .send()
        .await?;
    assert_eq!(mismatch.status(), StatusCode::FORBIDDEN);
    for path in ["/?role=unknown", "/callback?state=x&code=y"] {
        assert_eq!(
            client.get(format!("{url}{path}")).send().await?.status(),
            StatusCode::FORBIDDEN
        );
    }
    let post = client
        .post(&url)
        .form(&[("action", "panic"), ("csrf", "x")])
        .send()
        .await?;
    assert_eq!(post.status(), StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
async fn public_assets_and_internal_health_are_isolated() -> Result<()> {
    let a = Arc::new(mock_app("https://id.example.org".into()).await?);
    let (web, internal) = routers(a.clone())?;
    let public = listen(web).await?;
    let local = listen(internal).await?;
    let client = reqwest::Client::builder().no_proxy().build()?;
    for path in [
        "launch",
        "draft.js",
        "passkey.js",
        "style.css",
        "site.webmanifest",
        "elevate.svg",
        "favicon.ico",
        "apple-touch-icon.png",
        "elevate-192.png",
        "elevate-512.png",
    ] {
        let response = client.get(format!("{public}/{path}")).send().await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["cache-control"], "no-store");
        assert!(
            response.headers()["content-security-policy"]
                .to_str()?
                .contains("frame-ancestors 'none'")
        );
        assert!(!response.bytes().await?.is_empty());
    }
    for path in ["health", "metrics"] {
        assert_eq!(
            client
                .get(format!("{public}/{path}"))
                .send()
                .await?
                .status(),
            StatusCode::NOT_FOUND
        );
    }
    let health = format!("{local}/health");
    assert_eq!(
        client.get(&health).send().await?.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    let at = now();
    a.last.store(at, Ordering::Relaxed);
    assert_eq!(client.get(&health).send().await?.status(), StatusCode::OK);
    assert_eq!(
        client
            .get(format!("{local}/metrics"))
            .send()
            .await?
            .text()
            .await?,
        format!("elevator_last_success_seconds {at}\n")
    );
    a.last.store(at - 120, Ordering::Relaxed);
    assert_eq!(
        client.get(&health).send().await?.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    Ok(())
}

#[tokio::test]
async fn dashboard_limits_policy_details_to_permanent_admins() -> Result<()> {
    let a = Arc::new(directory_app().await?);
    for uid in [DAILY, "11111111-1111-4111-8111-111111111111", "absent"] {
        let response = home(
            ConnectInfo("127.0.0.1:42".parse()?),
            HeaderMap::new(),
            State(a.clone()),
            signed_in(uid).await?,
            Query(Selection { role: None }),
        )
        .await
        .map_err(|e| e.0)?;
        if uid == "absent" {
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            continue;
        }
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 65536).await?;
        let html = std::str::from_utf8(&body)?;
        assert!(html.contains("Effective policy"));
        assert!(html.contains(&format!("<img src=\"{PICTURE}\"")));
        assert_eq!(html.contains("Permanent administrators"), uid != DAILY);
        assert_eq!(html.contains("Request temporary access"), uid == DAILY);
    }
    Ok(())
}
