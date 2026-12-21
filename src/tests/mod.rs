use super::*;
const CONFIG: &str = include_str!("../../policy.example.yaml");
const PICTURE: &str = "https://id.example.org/avatar.png";
const GROUP_ROLE: &str = "  library:
    target: { kind: group, group: librarians }
    eligible: { groups: [readers] }
    duration: { default: 30m, max: 3h }
    step_up: { method: pocket-id-passkey, max_age: 5m }
";
async fn mock_app(issuer: String) -> Result<App> {
    let db = connect_db("sqlite::memory:").await?;
    migrate(&db).await?;
    let a = App {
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
        client_header: None,
        cache: Default::default(),
        rates: Default::default(),
        last: AtomicI64::new(0),
    };
    Ok(a)
}
async fn signed_in(id: &str) -> Result<Session> {
    let s = Session::new(None, Arc::new(sessions::Sessions::default()), None);
    s.insert(
        "identity",
        Identity {
            id: id.into(),
            csrf: "csrf".into(),
            issued: now(),
            picture: Some(PICTURE.into()),
        },
    )
    .await?;
    Ok(s)
}
async fn post_action(a: Shared, s: Session, csrf: &str) -> Result<Response> {
    action(
        ConnectInfo("127.0.0.1:42".parse()?),
        HeaderMap::new(),
        State(a),
        s,
        Query(Selection { role: None }),
        Form(Action {
            action: "panic".into(),
            csrf: csrf.into(),
            ticket: None,
            minutes: None,
            reason: None,
        }),
    )
    .await
    .map_err(|e| e.0)
}

mod approvals;
mod authentication;
mod grants;
mod groups;
mod http;
mod integration;
mod migrations;
mod passkeys;
mod policy;

const DAILY: &str = "22222222-2222-4222-8222-222222222222";

async fn directory_app() -> Result<App> {
    use serde_json::json;
    let directory = Router::new()
        .route("/api/oidc/token", axum::routing::post(|| async {
            axum::Json(json!({"access_token":"test"}))
        }))
        .route("/api/admin/users", get(|| async {
            axum::Json(json!({
                "data":[
                    {"id":"11111111-1111-4111-8111-111111111111","username":"breakglass","isAdmin":true,"disabled":false},
                    {"id":DAILY,"username":"daily","isAdmin":false,"disabled":false,"userGroups":[{"name":"elevate-pocket-id-admin"}]}
                ],"pagination":{"totalItems":2,"totalPages":1}
            }))
        }));
    mock_app(http::listen(directory).await?).await
}
