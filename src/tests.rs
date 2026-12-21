use super::*;
const CONFIG: &str = include_str!("../policy.example.yaml");
#[test]
fn role_labels_are_presentation_only() -> Result<()> {
    let p: Policy = yaml_serde::from_str(CONFIG)?;
    let plain: Policy =
        yaml_serde::from_str(&CONFIG.replace("    display_name: Pocket ID Admin\n", ""))?;
    assert_eq!(p.roles.admin.label(ADMIN), "Pocket ID Admin");
    assert_eq!(plain.roles.admin.label(ADMIN), ADMIN);
    assert_eq!(
        serde_json::to_string(&p.roles)?,
        serde_json::to_string(&plain.roles)?
    );
    Ok(())
}

#[test]
fn strict_policy() {
    let p: Policy = yaml_serde::from_str(CONFIG).unwrap();
    p.validate().unwrap();
    assert_eq!(p.roles.admin.minutes().collect::<Vec<_>>(), [15, 30, 60]);
    for bad in [
        CONFIG.replace("60m", "2h"),
        CONFIG.replace("max_age: 5m", "max_age: 0s"),
        CONFIG.replace("pocket-id-passkey", "totp"),
        CONFIG.replace("eligible:", "eligible:\n      approval: {}"),
        CONFIG.replace("  - \"11111111-1111-4111-8111-111111111111\"", "  []"),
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
    groups::configure(&a).await?;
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
    groups::configure(&a).await?;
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
    let err = groups::configure(&a).await.unwrap_err();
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
    groups::configure(&a).await?;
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

#[test]
fn policy_reports_unresolved_references() -> Result<()> {
    let mut policy: Policy = yaml_serde::from_str(CONFIG)?;
    policy.roles.admin.eligible.users.push(random());
    let summary = policy.summary(&policy.roles.admin, &[], false);
    assert_eq!(summary.warnings.len(), 2);
    assert!(summary.permanent.is_empty());
    assert_eq!(summary.groups, ["elevate-pocket-id-admin"]);
    Ok(())
}

#[tokio::test]
async fn approval_lifecycle() -> Result<()> {
    let db = connect_db("sqlite::memory:").await?;
    migrate(&db).await?;
    let users: Vec<_> = (0..3)
        .map(|_| User {
            id: random(),
            username: random(),
            is_admin: false,
            disabled: false,
            user_groups: None,
        })
        .collect();
    let owner = &users[0].id;
    let mut p: Policy = yaml_serde::from_str(&format!(
        "{CONFIG}    approval:\n      approvers: {{users: [{}, {}, {}]}}\n      quorum: 2\n      timeout: 15m\n",
        owner, users[1].id, users[2].id
    ))?;
    p.roles.admin.eligible.users.push(owner.clone());
    p.validate()?;
    p.check_directory(&users)?;
    let submit = || {
        Intent::Request(Request {
            uid: owner.clone(),
            reason: "rotate key".into(),
            minutes: 30,
        })
    };
    let run = |intent| approval::apply(&db, &p, ADMIN, &users, intent, now());
    for end in ["Rejected", "Timed out", "Activated"] {
        assert!(run(submit()).await?);
        assert!(!run(submit()).await?);
        let ticket: String = sqlx::query_scalar("SELECT id FROM requests WHERE state='Pending'")
            .fetch_one(&db)
            .await?;
        let vote = |n: usize, approve| Intent::Vote {
            uid: users[n].id.clone(),
            ticket: ticket.clone(),
            approve,
        };
        let activate = || Intent::Activate {
            uid: owner.clone(),
            ticket: ticket.clone(),
        };
        let rules = p.roles.admin.rules(&users);
        let tickets = || approval::tickets(&db, ADMIN, &rules, &users, &users[1].id);
        let before = tickets().await?;
        assert_eq!(before.len(), 1);
        assert!(before[0].vote && before[0].count == 0);
        assert!(!run(vote(0, true)).await?);
        assert!(run(vote(1, true)).await?);
        let after = tickets().await?;
        assert!(!after[0].vote && after[0].count == 1);
        assert!(!run(vote(1, true)).await?);
        assert!(!run(activate()).await?);
        match end {
            "Rejected" => assert!(run(vote(2, false)).await?),
            "Timed out" => {
                sqlx::query("UPDATE requests SET deadline=0 WHERE id=?")
                    .bind(&ticket)
                    .execute(&db)
                    .await?;
            }
            _ => {
                assert!(run(vote(2, true)).await?);
                let approved = tickets().await?;
                assert_eq!(approved.len(), 1);
                assert_eq!(approved[0].count, 2);
                assert!(run(activate()).await?);
            }
        }
        assert!(!run(activate()).await?);
        assert_eq!(
            sqlx::query_scalar::<_, String>("SELECT state FROM requests WHERE id=?")
                .bind(ticket)
                .fetch_one(&db)
                .await?,
            end
        );
    }
    assert_eq!(
        sqlx::query_as::<_, (i64, String)>("SELECT ends-started,reason FROM grants")
            .fetch_all(&db)
            .await?,
        [(1800, "rotate key".into())]
    );
    let a = p.roles.admin.approval.as_mut().unwrap();
    a.approvers.users.truncate(2);
    p.check_directory(&users)?;
    let a = p.roles.admin.approval.as_mut().unwrap();
    a.approvers.users.truncate(1);
    a.quorum = 1;
    sqlx::query("DELETE FROM grants").execute(&db).await?;
    assert!(!approval::apply(&db, &p, ADMIN, &users, submit(), now()).await?);
    Ok(())
}

#[tokio::test]
async fn passkey_reset_is_scoped_recent_and_once_only() -> Result<()> {
    let db = connect_db("sqlite::memory:").await?;
    migrate(&db).await?;
    let uid = random();
    let config = format!(
        "{}\npasskey_resets:\n  - user: {uid}\n    requested: 2026-12-18T10:00:00Z\n",
        CONFIG.replace("pocket-id-passkey", "separate-passkey")
    );
    let policy: Policy = yaml_serde::from_str(&config)?;
    policy.validate()?;
    let at = policy.passkey_resets[0].timestamp()?;
    let add = || {
        sqlx::query("INSERT INTO passkeys VALUES('key',?,'label','credential','data')")
            .bind(&uid)
            .execute(&db)
    };
    let count = || sqlx::query_scalar::<_, i64>("SELECT count(*) FROM passkeys").fetch_one(&db);
    add().await?;
    sqlx::query("INSERT INTO grants(uid,started,ends,reason,revoked) VALUES(?,unixepoch(),unixepoch()+900,'test',NULL)")
        .bind(&uid)
        .execute(&db)
        .await?;
    for stale in [at - 1, at + 86400] {
        keys::resets(&db, &policy, stale).await?;
        assert_eq!(count().await?, 1);
    }
    keys::resets(&db, &policy, at + 5).await?;
    assert_eq!(count().await?, 0);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM grants WHERE revoked IS NULL")
            .fetch_one(&db)
            .await?,
        0
    );
    add().await?;
    keys::resets(&db, &policy, at + 10).await?;
    assert_eq!(count().await?, 1);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit WHERE event='Passkey reset'")
            .fetch_one(&db)
            .await?,
        1
    );
    Ok(())
}

#[tokio::test]
async fn changed_rules_invalidate_open_votes() -> Result<()> {
    let db = connect_db("sqlite::memory:").await?;
    migrate(&db).await?;
    let p: Policy = yaml_serde::from_str(CONFIG)?;
    approval::sync_policy(&db, &p).await?;
    sqlx::query(
        "INSERT INTO requests(id,uid,minutes,reason,deadline,state) VALUES('ticket','daily',15,'test',unixepoch()+900,'Approved')",
    )
    .execute(&db)
    .await?;
    let state = || sqlx::query_scalar::<_, String>("SELECT state FROM requests").fetch_one(&db);
    approval::sync_policy(&db, &p).await?;
    assert_eq!(state().await?, "Approved");
    let changed: Policy =
        yaml_serde::from_str(&CONFIG.replace("pocket-id-passkey", "separate-passkey"))?;
    approval::sync_policy(&db, &changed).await?;
    assert_eq!(state().await?, "Policy changed");
    Ok(())
}

const GROUP_ROLE: &str = "  library:
    target: { kind: group, group: librarians }
    eligible: { groups: [readers] }
    duration: { default: 30m, max: 3h }
    step_up: { method: pocket-id-passkey, max_age: 5m }
";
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
async fn migration_preserves_existing_admin_records() -> Result<()> {
    let db = connect_db("sqlite::memory:").await?;
    sqlx::raw_sql(include_str!("schema.sql"))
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
async fn approvals_cannot_cross_role_boundaries() -> Result<()> {
    let db = connect_db("sqlite::memory:").await?;
    migrate(&db).await?;
    let owner = random();
    let reviewer = random();
    let users: Vec<_> = [&owner, &reviewer]
        .into_iter()
        .map(|id| User {
            id: id.clone(),
            username: random(),
            is_admin: false,
            disabled: false,
            user_groups: None,
        })
        .collect();
    let approval =
        format!("    approval: {{approvers: {{users: [{reviewer}]}}, quorum: 1, timeout: 15m}}\n");
    let config = format!("{CONFIG}{approval}{GROUP_ROLE}{approval}");
    let mut policy: Policy = yaml_serde::from_str(&config)?;
    policy.roles.admin.eligible.users.push(owner.clone());
    policy
        .roles
        .groups
        .get_mut("library")
        .unwrap()
        .eligible
        .users
        .push(owner.clone());
    policy.validate()?;
    let run =
        |role: &'static str, intent| approval::apply(&db, &policy, role, &users, intent, now());
    for name in [ADMIN, "library"] {
        assert!(
            run(
                name,
                Intent::Request(Request {
                    uid: owner.clone(),
                    minutes: 30,
                    reason: "same reason".into()
                })
            )
            .await?
        );
    }
    let ticket: String = sqlx::query_scalar("SELECT id FROM requests WHERE role='library'")
        .fetch_one(&db)
        .await?;
    let vote = || Intent::Vote {
        uid: reviewer.clone(),
        ticket: ticket.clone(),
        approve: true,
    };
    let activate = || Intent::Activate {
        uid: owner.clone(),
        ticket: ticket.clone(),
    };
    assert!(!run(ADMIN, vote()).await?);
    assert!(run("library", vote()).await?);
    assert!(!run(ADMIN, activate()).await?);
    assert!(run("library", activate()).await?);
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(*) FROM audit WHERE role='library' AND kind IN ('request','request_state','vote','grant')").fetch_one(&db).await?,5);
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT role FROM grants")
            .fetch_all(&db)
            .await?,
        ["library"]
    );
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
async fn migrate_v3_cutoffs() -> Result<()> {
    let db = connect_db("sqlite::memory:").await?;
    sqlx::raw_sql(concat!(
        include_str!("schema.sql"),
        include_str!("v3.sql"),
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
        include_str!("schema.sql"),
        include_str!("v3.sql"),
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
    assert!(groups::configure(&a).await.is_err());
    sqlx::query("INSERT INTO managed_groups(role,id,name) VALUES('library',?,'librarians')")
        .bind(id)
        .execute(&a.db)
        .await?;
    sqlx::query("INSERT INTO grants(role,uid,started,ends,reason) VALUES('library','daily',unixepoch(),unixepoch()+900,'test')").execute(&a.db).await?;
    groups::configure(&a).await?;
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
    groups::sync(&a, "test").await?;
    assert_eq!(recv.try_recv()?, serde_json::json!({"userIds":[]}));
    assert!(recv.try_recv().is_err());
    Ok(())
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
async fn signed_in(id: &str) -> Result<Session> {
    let s = Session::new(None, Arc::new(sessions::Sessions::default()), None);
    s.insert(
        "identity",
        Identity {
            id: id.into(),
            csrf: "csrf".into(),
            issued: now(),
        },
    )
    .await?;
    Ok(s)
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
#[test]
fn internal_listener() {
    assert_eq!(internal_bind(None, false), "127.0.0.1:9090");
    assert_eq!(internal_bind(Some("0.0.0.0:9090"), false), "0.0.0.0:9090");
    assert_eq!(internal_bind(Some("0.0.0.0:9090"), true), "127.0.0.1:0");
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
 let claims:CoreIdTokenClaims=serde_json::from_value(json!({"iss":issuer,"aud":[client],"sub":if code=="other"{"other"}else{"daily"},"iat":at,"exp":at+300,"auth_time":at+match code{"old"=>-600,"future"=>600,_=>0},"nonce":if code=="nonce"{"wrong"}else{"nonce"}})).unwrap();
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

#[tokio::test]
async fn passkey_finish_checks() -> Result<()> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as b64};
    use openssl::{
        bn::BigNumContext,
        ec::{EcGroup, EcKey, PointConversionForm},
        hash::MessageDigest,
        nid::Nid,
        pkey::PKey,
        sha::sha256,
        sign::Signer,
    };
    use serde_json::json;
    let mut app = mock_app("https://elevator.example.org".into()).await?;
    app.policy = yaml_serde::from_str(&CONFIG.replace("pocket-id-passkey", "separate-passkey"))?;
    let a = Arc::new(app);
    let s = signed_in("daily").await?;
    let i = a.identity(&s).await?.unwrap();
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let key = EcKey::generate(&group)?;
    let mut ctx = BigNumContext::new()?;
    let point = key
        .public_key()
        .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut ctx)?;
    let signing_key = PKey::from_ec_key(key)?;
    let data = json!({"cred":{"cred_id":"AQID","cred":{"type_":"ES256","key":{"EC_EC2":{"curve":"SECP256R1","x":point[1..33],"y":point[33..]}}},"counter":0,"user_verified":true,"backup_eligible":false,"backup_state":false,"registration_policy":"required","extensions":{},"attestation":{"data":"None","metadata":"None"},"attestation_format":"None"}});
    sqlx::query(
        "INSERT INTO passkeys(id,uid,label,credential,data) VALUES('one','daily','Test','first',?)",
    )
    .bind(data.to_string())
    .execute(&a.db)
    .await?;
    for changed in [true, false] {
        let prompt = keys::begin(&a, ADMIN, &s, &i, None, Some("one".into()), false)
            .await
            .map_err(|e| e.0)?;
        assert_eq!(prompt.status(), StatusCode::OK);
        let ceremony = s.get::<serde_json::Value>("ceremony").await?.unwrap();
        let challenge = &ceremony["step"]["Verify"][0]["ast"]["challenge"];
        assert!(challenge.is_string());
        let client=json!({"type":"webauthn.get","origin":"https://elevator.example.org","challenge":challenge}).to_string();
        let mut auth = sha256(b"elevator.example.org").to_vec();
        auth.extend([5, 0, 0, 0, 1]);
        let mut signer = Signer::new(MessageDigest::sha256(), &signing_key)?;
        signer.update(&auth)?;
        signer.update(&sha256(client.as_bytes()))?;
        let response=json!({"id":"AQID","rawId":"AQID","type":"public-key","response":{"authenticatorData":b64.encode(auth),"clientDataJSON":b64.encode(client),"signature":b64.encode(signer.sign_to_vec()?)}}).to_string();
        let finish = |csrf: &str| {
            keys::finish(
                State(a.clone()),
                s.clone(),
                Form(serde_json::from_value(json!({"csrf":csrf,"response":response})).unwrap()),
            )
        };
        assert_eq!(
            finish("wrong").await.map_err(|e| e.0)?.status(),
            StatusCode::FORBIDDEN
        );
        assert!(s.get::<serde_json::Value>("ceremony").await?.is_some());
        if changed {
            let mut second = data.clone();
            second["cred"]["cred_id"] = json!("BAUG");
            sqlx::query("INSERT INTO passkeys(id,uid,label,credential,data) VALUES('two','daily','Test2','second',?)").bind(second.to_string()).execute(&a.db).await?;
        }
        assert_eq!(
            finish("csrf").await.map_err(|e| e.0)?.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM challenges")
                .fetch_one(&a.db)
                .await?,
            0
        );
        // Match the current key set on replay so only the consumed challenge blocks it.
        let mut replay = ceremony;
        if changed {
            replay["ids"] = json!(["one", "two"]);
        }
        s.insert("ceremony", replay).await?;
        assert_eq!(
            finish("csrf").await.map_err(|e| e.0)?.status(),
            StatusCode::FORBIDDEN
        );
        sqlx::query("DELETE FROM passkeys WHERE id='two'")
            .execute(&a.db)
            .await?;
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM passkeys")
                .fetch_one(&a.db)
                .await?,
            1
        );
    }
    Ok(())
}
