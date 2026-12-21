use axum::{
    extract::ConnectInfo,
    http::{HeaderMap, HeaderName},
};
use clap::Parser;
use std::net::{IpAddr, SocketAddr};
#[derive(Default)]
struct Rates {
    minute: i64,
    total: [u16; 2],
    clients: std::collections::HashMap<IpAddr, [u16; 2]>,
}
use anyhow::{Context, Result, ensure};
use askama::Template;
use axum::{
    Form, Router,
    extract::{Query, State},
    http::{HeaderValue, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    routing::get,
};
use openidconnect::{core::*, *};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use std::{
    env,
    sync::{
        Arc,
        atomic::{AtomicI64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tower_sessions::{Expiry, Session, SessionManagerLayer, cookie::SameSite};
mod admin;
mod approval;
use approval::Intent;
mod groups;
mod keys;
use policy::ADMIN;
mod monitor;
mod policy;
mod sessions;
use admin::User;
use policy::Policy;
type Shared = Arc<App>;
struct App {
    policy: Policy,
    db: SqlitePool,
    http: reqwest::Client,
    issuer: String,
    service: String,
    secret: String,
    provider: CoreProviderMetadata,
    client: String,
    password: String,
    callback: RedirectUrl,
    lock: tokio::sync::Mutex<()>,
    last: AtomicI64,
    cache: admin::Cache,
    rates: std::sync::Mutex<Rates>,
    client_header: Option<HeaderName>,
}
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}
fn random() -> String {
    uuid::Uuid::new_v4().to_string()
}
struct Error(anyhow::Error);
impl<E: Into<anyhow::Error>> From<E> for Error {
    fn from(e: E) -> Self {
        Self(e.into())
    }
}
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        tracing::warn!(category=%self.0.chain().count(),"request failed");
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "Operation could not be confirmed. Check your grants and Pocket ID.",
        )
            .into_response()
    }
}
type Web = Result<Response, Error>;
fn denied() -> Web {
    Ok((
        StatusCode::FORBIDDEN,
        "Request denied or expired. Return to the home page and retry.",
    )
        .into_response())
}
#[derive(Serialize, Deserialize)]
struct Identity {
    id: String,
    csrf: String,
    issued: i64,
}
#[derive(Serialize, Deserialize)]
struct Request {
    uid: String,
    minutes: u64,
    reason: String,
}
#[derive(Serialize, Deserialize)]
struct Flow {
    role: String,
    state: String,
    nonce: String,
    verifier: String,
    started: i64,
    request: Option<Intent>,
}
impl App {
    fn address(&self, peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
        self.client_header
            .as_ref()
            .and_then(|name| {
                headers
                    .get_all(name)
                    .iter()
                    .next_back()?
                    .to_str()
                    .ok()?
                    .rsplit(',')
                    .next()?
                    .trim()
                    .parse()
                    .ok()
            })
            .unwrap_or(peer.ip())
    }
    fn limited(&self, ip: IpAddr, login: bool) -> bool {
        let mut rates = self.rates.lock().unwrap();
        let minute = now() / 60;
        if rates.minute != minute {
            *rates = Rates {
                minute,
                ..Default::default()
            };
        }
        let bucket = usize::from(login);
        // Only accepted starts consume global capacity, bounding the map at 1200 entries.
        if rates.total[bucket] >= 600 {
            return true;
        }
        let count = &mut rates.clients.entry(ip).or_default()[bucket];
        if *count >= 60 {
            return true;
        }
        *count += 1;
        rates.total[bucket] += 1;
        false
    }
    fn oidc(
        &self,
    ) -> CoreClient<
        EndpointSet,
        EndpointNotSet,
        EndpointNotSet,
        EndpointNotSet,
        EndpointMaybeSet,
        EndpointMaybeSet,
    > {
        CoreClient::from_provider_metadata(
            self.provider.clone(),
            ClientId::new(self.client.clone()),
            Some(ClientSecret::new(self.password.clone())),
        )
        .set_redirect_uri(self.callback.clone())
    }
    async fn identity(&self, s: &Session) -> Result<Option<Identity>> {
        let Some(i) = s.get::<Identity>("identity").await? else {
            return Ok(None);
        };
        let invalid: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM invalidations WHERE uid=? AND kind='panic' AND at>=?)",
        )
        .bind(&i.id)
        .bind(i.issued)
        .fetch_one(&self.db)
        .await?;
        Ok((!invalid).then_some(i))
    }
    async fn start(&self, s: Session, name: &str, request: Option<Intent>) -> Web {
        let Some(role) = self.policy.roles.get(name) else {
            return denied();
        };
        if request.is_some() && role.separate() {
            let Some(i) = self.identity(&s).await? else {
                return denied();
            };
            return keys::begin(self, name, &s, &i, request, None, false).await;
        }
        let (challenge, v) = PkceCodeChallenge::new_random_sha256();
        let (url, state, nonce) = self
            .oidc()
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                CsrfToken::new_random,
                Nonce::new_random,
            )
            .add_prompt(CoreAuthPrompt::Login)
            .set_max_age(role.step_up.max_age)
            .set_pkce_challenge(challenge)
            .url();
        s.insert(
            "flow",
            Flow {
                role: name.to_owned(),
                state: state.secret().clone(),
                nonce: nonce.secret().clone(),
                verifier: v.secret().clone(),
                started: now(),
                request,
            },
        )
        .await?;
        Ok(Redirect::to(url.as_str()).into_response())
    }
}
#[derive(Deserialize)]
struct Callback {
    state: String,
    code: String,
}
fn fresh(auth: i64, start: i64, current: i64, max: i64) -> bool {
    auth >= start && auth <= current && current - auth <= max && current - start <= 300
}
async fn callback(State(a): State<Shared>, s: Session, Query(c): Query<Callback>) -> Web {
    let Some(f) = s.get::<Flow>("flow").await? else {
        return denied();
    };
    if c.state != f.state || now() - f.started > 300 {
        return denied();
    }
    s.remove::<Flow>("flow").await?;
    let client = a.oidc();
    let tokens = client
        .exchange_code(AuthorizationCode::new(c.code))?
        .set_pkce_verifier(PkceCodeVerifier::new(f.verifier))
        .request_async(&a.http)
        .await
        .map_err(|_| anyhow::anyhow!("exchange"))?;
    let claims = tokens
        .id_token()
        .context("missing token")?
        .claims(&client.id_token_verifier(), &Nonce::new(f.nonce))?;
    let id = claims.subject().as_str().to_owned();
    let auth = claims
        .auth_time()
        .context("auth_time required")?
        .timestamp();
    let Some(role) = a.policy.roles.get(&f.role) else {
        return denied();
    };
    if !fresh(
        auth,
        f.started,
        now(),
        role.step_up.max_age.as_secs() as i64,
    ) {
        return denied();
    }
    if let Some(r) = f.request {
        if role.separate() || r.uid() != id || !a.identity(&s).await?.is_some_and(|i| i.id == id) {
            return denied();
        }
        {
            let _guard = a.lock.lock().await;
            let users = a.users(&a.token().await?).await?;
            if !fresh(
                auth,
                f.started,
                now(),
                role.step_up.max_age.as_secs() as i64,
            ) || !approval::apply(&a.db, &a.policy, &f.role, &users, r, f.started).await?
            {
                return denied();
            }
        }
        a.reconcile().await?;
    }
    s.cycle_id().await?;
    s.insert(
        "identity",
        Identity {
            id,
            csrf: random(),
            issued: f.started,
        },
    )
    .await?;
    back(&f.role)
}
fn back(name: &str) -> Web {
    Ok(Redirect::to(&format!("/?role={name}")).into_response())
}
async fn invalidate(
    db: &mut sqlx::SqliteConnection,
    uid: &str,
    kind: &str,
    role: &str,
    at: i64,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO invalidations(uid,kind,role,at) VALUES(?,?,?,?)
        ON CONFLICT(uid,kind,role) DO UPDATE SET at=max(at,excluded.at)",
    )
    .bind(uid)
    .bind(kind)
    .bind(role)
    .bind(at)
    .execute(db)
    .await?;
    Ok(())
}

async fn end_access(db: &SqlitePool, uid: &str, name: &str, panic: bool) -> Result<()> {
    let mut tx = db.begin().await?;
    sqlx::query("UPDATE requests SET state='Cancelled' WHERE (? OR role=?) AND uid=? AND state IN ('Pending','Approved')").bind(panic).bind(name).bind(uid).execute(&mut *tx).await?;
    sqlx::query("UPDATE grants SET revoked=unixepoch() WHERE (? OR role=?) AND uid=? AND revoked IS NULL AND ends>unixepoch()").bind(panic).bind(name).bind(uid).execute(&mut *tx).await?;
    let at = now();
    invalidate(
        &mut tx,
        uid,
        if panic { "panic" } else { "end" },
        if panic { "" } else { name },
        at,
    )
    .await?;
    sqlx::query("INSERT INTO audit(at,uid,event,reason,kind,role) VALUES(?,?,?,?,?,?)")
        .bind(at)
        .bind(uid)
        .bind(if panic { "Panic" } else { "End now" })
        .bind(if panic { "All roles" } else { name })
        .bind(if panic { "panic" } else { "end" })
        .bind((!panic).then_some(name))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

async fn grant(
    db: &mut sqlx::SqliteConnection,
    name: &str,
    r: &Request,
    started: i64,
) -> Result<bool> {
    Ok(sqlx::query("INSERT INTO grants(role,uid,started,ends,reason,revoked)
        SELECT ?,?,unixepoch(),unixepoch()+?,?,NULL
        WHERE NOT EXISTS(SELECT 1 FROM grants WHERE role=? AND uid=? AND revoked IS NULL AND ends>unixepoch())
        AND NOT EXISTS(SELECT 1 FROM invalidations WHERE uid=? AND role IN ('',?) AND at>=?)")
        .bind(name).bind(&r.uid).bind((r.minutes*60)as i64).bind(&r.reason)
        .bind(name).bind(&r.uid).bind(&r.uid).bind(name).bind(started)
        .execute(db).await?.rows_affected()==1)
}
#[derive(Deserialize)]
struct Selection {
    role: Option<String>,
}
#[derive(Deserialize)]
struct Action {
    csrf: String,
    action: String,
    ticket: Option<String>,
    minutes: Option<u64>,
    reason: Option<String>,
}
async fn action(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(a): State<Shared>,
    s: Session,
    Query(q): Query<Selection>,
    Form(f): Form<Action>,
) -> Web {
    let Some(i) = a.identity(&s).await? else {
        return denied();
    };
    if i.csrf != f.csrf {
        return denied();
    }
    let name = q.role.as_deref().unwrap_or(ADMIN);
    let Some(role) = a.policy.roles.get(name) else {
        return denied();
    };
    if !matches!(f.action.as_str(), "panic" | "logout" | "end")
        && a.limited(a.address(peer, &headers), false)
    {
        return Ok(StatusCode::TOO_MANY_REQUESTS.into_response());
    }
    match f.action.as_str() {
        "request" => {
            let minutes = f.minutes.unwrap_or_default();
            let reason = f.reason.unwrap_or_default().trim().to_owned();
            if !role.minutes().any(|m| m == minutes) || reason.is_empty() || reason.len() > 500 {
                return denied();
            }
            return a
                .start(
                    s,
                    name,
                    Some(Intent::Request(Request {
                        uid: i.id,
                        minutes,
                        reason,
                    })),
                )
                .await;
        }
        "approve" | "reject" | "activate" => {
            let Some(ticket) = f.ticket else {
                return denied();
            };
            let intent = if f.action == "activate" {
                Intent::Activate { uid: i.id, ticket }
            } else {
                Intent::Vote {
                    uid: i.id,
                    ticket,
                    approve: f.action == "approve",
                }
            };
            return a.start(s, name, Some(intent)).await;
        }
        "add-key" | "add-hardware" | "remove-key" => {
            if f.action == "remove-key" && f.ticket.is_none() {
                return denied();
            }
            return keys::begin(&a, name, &s, &i, None, f.ticket, f.action == "add-hardware").await;
        }
        "logout" => s.flush().await?,
        "end" | "panic" => {
            let panic = f.action == "panic";
            {
                let _guard = a.lock.lock().await;
                end_access(&a.db, &i.id, name, panic).await?;
            }
            let sync = a.reconcile().await;
            if panic {
                s.flush().await?;
                let result: Result<reqwest::Response> = async {
                    Ok(a.http
                        .delete(format!("{}/{}/sessions", a.users_url(), i.id))
                        .bearer_auth(a.token().await?)
                        .send()
                        .await?)
                }
                .await;
                if !result.is_ok_and(|response| response.status().is_success()) {
                    a.audit(&i.id, "sessions", None, "Change failed", "Panic")
                        .await?;
                    return Ok((
                        StatusCode::BAD_GATEWAY,
                        "Global sign-out failed. Revoke sessions in Pocket ID.",
                    )
                        .into_response());
                }
                a.audit(&i.id, "sessions", None, "Sessions revoked", "Panic")
                    .await?;
                sync?;
                return Ok(Html(Revoked.render()?).into_response());
            }
            sync?;
        }
        _ => return denied(),
    }
    back(name)
}
#[derive(Template)]
#[template(path = "launch.html")]
struct Launch;

#[derive(Template)]
#[template(path = "revoked.html")]
struct Revoked;

#[derive(Template)]
#[template(path = "home.html")]
struct Home<'a> {
    roles: Vec<(&'a str, &'a str)>,
    selected_label: &'a str,
    selected: &'a str,
    group: &'a str,
    member: bool,
    name: &'a str,
    csrf: String,
    allowed: bool,
    active: String,
    minutes: Vec<u64>,
    default: u64,
    age: u64,
    show_policy: bool,
    policy: policy::Summary,
    maximum: u64,
    admin: bool,
    events: Vec<(String, String, String, String)>,
    grants: Vec<(String, String, String, String)>,
    separate: bool,
    keys: Vec<(String, String)>,
    healthy: bool,
    quorum: usize,
    timeout: i64,
    approvers: String,
    tickets: Vec<approval::Ticket>,
    waiting: bool,
    reachable: bool,
}
async fn home(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(a): State<Shared>,
    s: Session,
    Query(q): Query<Selection>,
) -> Web {
    let name = q.role.as_deref().unwrap_or(ADMIN);
    let Some(r) = a.policy.roles.get(name) else {
        return denied();
    };
    let Some(i) = a.identity(&s).await? else {
        if a.limited(a.address(peer, &headers), true) {
            return Ok(StatusCode::TOO_MANY_REQUESTS.into_response());
        }
        return a.start(s, name, None).await;
    };
    let users = a.dashboard_users().await?;
    let Some(u) = users.iter().find(|u| u.id == i.id && !u.disabled) else {
        return denied();
    };

    let permanent = a.policy.permanent_admins.contains(&i.id);
    let grants=sqlx::query_as("SELECT datetime(started,'unixepoch'),datetime(ends,'unixepoch'),reason,CASE WHEN revoked IS NOT NULL AND revoked<ends THEN 'Revoked' WHEN ends<=unixepoch() THEN 'Expired' ELSE 'Active' END FROM grants WHERE role=? AND uid=? ORDER BY started DESC LIMIT 50").bind(name).bind(&i.id).fetch_all(&a.db).await?;
    let active=sqlx::query_scalar("SELECT datetime(ends,'unixepoch') FROM grants WHERE role=? AND uid=? AND ends>unixepoch() AND revoked IS NULL").bind(name).bind(&i.id).fetch_optional(&a.db).await?.unwrap_or_default();
    let events = recent_events(&a.db, &i.id, permanent).await?;
    let rules = r.rules(&users);
    let tickets = approval::tickets(&a.db, name, &rules, &users, &i.id).await?;
    Ok(Html(
        Home {
            selected: name,
            selected_label: r.label(name),
            roles: a
                .policy
                .roles
                .iter()
                .map(|(key, role)| (key, role.label(key)))
                .collect(),
            group: r.group().unwrap_or_default(),
            member: u
                .user_groups
                .iter()
                .flatten()
                .any(|g| Some(g.name.as_str()) == r.group()),
            waiting: tickets.iter().any(|t| t.mine),
            tickets,
            quorum: rules.quorum,
            timeout: rules.timeout,
            reachable: rules.reachable(&i.id),
            approvers: users
                .iter()
                .filter(|u| rules.voters.contains(&u.id.as_str()))
                .map(|u| u.username.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            name: &u.username,
            csrf: i.csrf,
            allowed: r.allows(u) && (name != ADMIN || !permanent),
            active,
            minutes: r.minutes().collect(),
            default: r.duration.default.as_secs() / 60,
            age: r.step_up.max_age.as_secs(),
            show_policy: permanent || r.allows(u) || rules.voters.contains(&i.id.as_str()),
            policy: a.policy.summary(r, &users, permanent),
            maximum: r.duration.max.as_secs() / 60,
            admin: u.is_admin,
            events,
            grants,
            separate: r.separate(),
            keys: sqlx::query_as("SELECT id,label FROM passkeys WHERE uid=? ORDER BY rowid")
                .bind(&i.id)
                .fetch_all(&a.db)
                .await?,
            healthy: now() - a.last.load(Ordering::Relaxed) < 120,
        }
        .render()?,
    )
    .into_response())
}
async fn health(State(a): State<Shared>) -> StatusCode {
    if now() - a.last.load(Ordering::Relaxed) < 120 {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}
async fn metrics(State(a): State<Shared>) -> String {
    format!(
        "elevator_last_success_seconds {}\n",
        a.last.load(Ordering::Relaxed)
    )
}
fn required(key: &str) -> Result<String> {
    env::var(key)
        .ok()
        .filter(|v| !v.is_empty())
        .with_context(|| format!("missing {key}"))
}
/// Start the Pocket ID Elevator server.
#[derive(Parser)]
#[command(version = env!("APP_VERSION"))]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(clap::Subcommand)]
enum Command {
    /// Check administrators against the policy and exit.
    CheckAdmins,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    tracing_subscriber::fmt().json().init();
    tracing::info!(version = env!("APP_VERSION"), "starting");
    let policy: Policy = yaml_serde::from_str(&std::fs::read_to_string(
        env::var("POLICY").unwrap_or("policy.yaml".into()),
    )?)?;
    policy.validate()?;
    let issuer = required("ISSUER")?;
    if let Some(Command::CheckAdmins) = cli.command {
        validate_origin(&issuer)?;
        return monitor::check(&policy, &issuer).await;
    }
    let origin = required("ORIGIN")?;
    validate_origin(&issuer)?;
    validate_origin(&origin)?;
    if policy.roles.iter().any(|(_, r)| r.separate()) {
        ensure!(
            reqwest::Url::parse(&origin)?.host_str() != reqwest::Url::parse(&issuer)?.host_str(),
            "Use a dedicated elevator hostname for separate passkeys"
        );
    }
    serve(policy, issuer, origin).await
}
fn validate_origin(url: &str) -> Result<()> {
    ensure!(
        url.starts_with("https://")
            && reqwest::Url::parse(url)?.origin().ascii_serialization() == url,
        "HTTPS origin without trailing slash required"
    );
    Ok(())
}

async fn recent_events(
    db: &SqlitePool,
    uid: &str,
    permanent: bool,
) -> Result<Vec<(String, String, String, String)>> {
    let query = if permanent {
        sqlx::query_as(
            "SELECT datetime(at,'unixepoch'),uid,event,reason FROM audit ORDER BY id DESC LIMIT 100",
        )
    } else {
        sqlx::query_as("SELECT datetime(at,'unixepoch'),uid,event,reason FROM audit WHERE uid=? ORDER BY id DESC LIMIT 100").bind(uid)
    };
    Ok(query.fetch_all(db).await?)
}

async fn connect_db(url: &str) -> Result<SqlitePool> {
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions, SqliteSynchronous};
    let options = url
        .parse::<SqliteConnectOptions>()?
        .foreign_keys(true)
        .synchronous(SqliteSynchronous::Full)
        .busy_timeout(Duration::from_secs(5));
    Ok(SqlitePoolOptions::new()
        .max_connections(4)
        .connect_with(options)
        .await?)
}

async fn migrate(db: &SqlitePool) -> Result<()> {
    let mut tx = db.begin().await?;
    // Roll back before returning, not on drop, so the lock is released
    // before the caller's next query.
    if let Err(e) = apply_migrations(&mut tx).await {
        tx.rollback().await?;
        return Err(e);
    }
    tx.commit().await?;
    Ok(())
}

async fn apply_migrations(tx: &mut sqlx::SqliteConnection) -> Result<()> {
    const MIGRATIONS: &[(i64, &str)] = &[
        (
            3,
            concat!(
                include_str!("../migrations/schema.sql"),
                "\n",
                include_str!("../migrations/v3.sql")
            ),
        ),
        (4, include_str!("../migrations/v4.sql")),
        (5, include_str!("../migrations/v5.sql")),
        (6, include_str!("../migrations/v6.sql")),
        (7, include_str!("../migrations/v7.sql")),
        (8, include_str!("../migrations/v8.sql")),
    ];
    let version = sqlx::query_scalar::<_, i64>("PRAGMA user_version")
        .fetch_one(&mut *tx)
        .await?;
    ensure!(
        version == 0 || MIGRATIONS.iter().any(|&(v, _)| v == version),
        "unsupported database version {version}"
    );
    for &(target, sql) in MIGRATIONS {
        if target > version {
            sqlx::raw_sql(sql)
                .execute(&mut *tx)
                .await
                .with_context(|| format!("migrating database to version {target}"))?;
            sqlx::query(&format!("PRAGMA user_version={target}"))
                .execute(&mut *tx)
                .await?;
        }
    }
    Ok(())
}

fn asset(mime: &'static str, data: &'static [u8]) -> axum::routing::MethodRouter<Shared> {
    get(move || async move { ([("content-type", mime)], data) })
}

fn internal_bind(value: Option<&str>, test: bool) -> &str {
    if test {
        "127.0.0.1:0"
    } else {
        value.unwrap_or("127.0.0.1:9090")
    }
}
async fn serve(policy: Policy, issuer: String, origin: String) -> Result<()> {
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()?;
    let provider =
        CoreProviderMetadata::discover_async(IssuerUrl::new(issuer.clone())?, &http).await?;
    let db =
        connect_db(&env::var("DATABASE_URL").unwrap_or("sqlite://elevator.db?mode=rwc".into()))
            .await?;
    migrate(&db).await?;
    let a = Arc::new(App {
        policy,
        db,
        http,
        issuer,
        provider,
        service: required("SERVICE_ID")?,
        secret: required("SERVICE_SECRET")?,
        client: required("CLIENT_ID")?,
        password: required("CLIENT_SECRET")?,
        callback: RedirectUrl::new(format!("{origin}/callback"))?,
        last: AtomicI64::new(0),
        lock: Default::default(),
        client_header: env::var("TRUSTED_CLIENT_IP_HEADER")
            .ok()
            .map(|h| h.parse())
            .transpose()?,
        cache: Default::default(),
        rates: Default::default(),
    });
    if a.policy.roles.iter().any(|(_, r)| r.approval.is_some()) {
        a.policy
            .check_directory(&a.users(&a.token().await?).await?)?;
    }
    groups::configure(&a).await?;
    approval::sync_policy(&a.db, &a.policy).await?;
    keys::resets(&a.db, &a.policy, now()).await?;
    let worker = a.clone();
    tokio::spawn(async move {
        let mut timer = tokio::time::interval(Duration::from_secs(60));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            timer.tick().await;
            if let Err(e) = worker.reconcile().await {
                tracing::error!(error=%e,"reconciliation failed")
            }
        }
    });
    let (web, internal) = routers(a)?;
    let public =
        tokio::net::TcpListener::bind(env::var("BIND").unwrap_or("127.0.0.1:8080".into())).await?;
    let local = tokio::net::TcpListener::bind(internal_bind(
        env::var("INTERNAL_BIND").ok().as_deref(),
        cfg!(test),
    ))
    .await?;
    tokio::try_join!(
        axum::serve(
            public,
            web.into_make_service_with_connect_info::<SocketAddr>()
        )
        .into_future(),
        axum::serve(local, internal).into_future()
    )?;
    Ok(())
}

fn routers(a: Shared) -> Result<(Router, Router)> {
    let sessions = SessionManagerLayer::new(sessions::Sessions::default())
        .with_name("__Host-elevator")
        .with_secure(true)
        .with_http_only(true)
        .with_same_site(SameSite::Lax)
        .with_expiry(Expiry::OnInactivity(time::Duration::minutes(10)));
    let mut web = Router::new()
        .route("/", get(home).post(action))
        .route(
            "/launch",
            get(|| async { Launch.render().map(Html).map_err(Error::from) }),
        )
        .route(
            "/draft.js",
            get(|| async {
                (
                    [("content-type", "text/javascript")],
                    include_str!("draft.js"),
                )
            }),
        )
        .route("/passkey", axum::routing::post(keys::finish))
        .route(
            "/passkey.js",
            get(|| async {
                (
                    [("content-type", "text/javascript")],
                    include_str!("passkey.js"),
                )
            }),
        )
        .route("/callback", get(callback))
        .route(
            "/style.css",
            get(|| async { ([("content-type", "text/css")], include_str!("style.css")) }),
        )
        .layer(sessions)
        .route(
            "/elevate.svg",
            asset("image/svg+xml", include_bytes!("../design/elevate.svg")),
        )
        .route(
            "/site.webmanifest",
            asset(
                "application/manifest+json",
                include_bytes!("site.webmanifest"),
            ),
        )
        .route(
            "/favicon.ico",
            asset(
                "image/x-icon",
                include_bytes!("../design/icons/favicon.ico"),
            ),
        )
        .route(
            "/apple-touch-icon.png",
            asset(
                "image/png",
                include_bytes!("../design/icons/apple-touch-icon.png"),
            ),
        )
        .route(
            "/elevate-192.png",
            asset(
                "image/png",
                include_bytes!("../design/icons/elevate-192.png"),
            ),
        )
        .route(
            "/elevate-512.png",
            asset(
                "image/png",
                include_bytes!("../design/icons/elevate-512.png"),
            ),
        )
        .layer(tower_http::limit::RequestBodyLimitLayer::new(16384))
        .with_state(a.clone());
    let csp = format!(
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; manifest-src 'self'; form-action 'self' {}; frame-ancestors 'none'; base-uri 'none'",
        a.issuer
    );
    for (key, value) in [
        ("content-security-policy", csp.as_str()),
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        ("x-content-type-options", "nosniff"),
    ] {
        web = web.layer(tower_http::set_header::SetResponseHeaderLayer::overriding(
            axum::http::HeaderName::from_static(key),
            HeaderValue::from_str(value)?,
        ));
    }
    let internal = Router::new()
        .route("/health", get(health))
        .route("/metrics", get(metrics))
        .with_state(a);
    Ok((web, internal))
}

#[cfg(test)]
mod tests;
