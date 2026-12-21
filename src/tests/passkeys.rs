use super::*;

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

#[tokio::test]
async fn first_key_requires_eligibility_and_recent_login() -> Result<()> {
    use serde_json::json;
    let uid = DAILY;
    let mut app = directory_app().await?;
    app.callback = RedirectUrl::new("https://elevator.example.org/callback".into())?;
    app.policy = yaml_serde::from_str(&CONFIG.replace("pocket-id-passkey", "separate-passkey"))?;
    let a = Arc::new(app);
    for (id, age) in [("unknown", 0), (uid, 300), (uid, 0)] {
        let session = signed_in(id).await?;
        let mut identity = a.identity(&session).await?.unwrap();
        identity.issued -= age;
        session.insert("identity", &identity).await?;
        let response = keys::begin(&a, ADMIN, &session, &identity, None, None, true)
            .await
            .map_err(|e| e.0)?;
        let ceremony = session.get::<serde_json::Value>("ceremony").await?;
        if id != uid || age != 0 {
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            assert!(ceremony.is_none());
            continue;
        }
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 65536).await?;
        assert!(std::str::from_utf8(&body)?.contains("cross-platform"));
        let nonce = ceremony.unwrap()["nonce"].as_str().unwrap().to_owned();
        sqlx::query("UPDATE challenges SET expires=unixepoch() WHERE id=?")
            .bind(nonce)
            .execute(&a.db)
            .await?;
        let answer = serde_json::from_value(json!({"csrf":"csrf","response":"{}"}))?;
        let denied = keys::finish(State(a.clone()), session, Form(answer))
            .await
            .map_err(|e| e.0)?;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM passkeys")
                .fetch_one(&a.db)
                .await?,
            0
        );
    }
    Ok(())
}
