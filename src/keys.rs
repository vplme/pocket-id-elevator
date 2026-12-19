use super::*;
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PasskeyRegistration, Webauthn, WebauthnBuilder,
};

pub async fn resets(db: &SqlitePool, policy: &Policy, at: i64) -> Result<()> {
    for reset in &policy.passkey_resets {
        let ts = reset.timestamp()?;
        if !(0..86400).contains(&(at - ts)) {
            continue;
        }
        let mut tx = db.begin().await?;
        let uid = &reset.user;
        if sqlx::query("INSERT OR IGNORE INTO resets(uid,requested) VALUES(?,?)")
            .bind(uid)
            .bind(ts)
            .execute(&mut *tx)
            .await?
            .rows_affected()
            == 0
        {
            continue;
        }
        sqlx::query("DELETE FROM passkeys WHERE uid=?")
            .bind(uid)
            .execute(&mut *tx)
            .await?;
        for (name, _) in policy.roles.iter().filter(|(_, r)| r.separate()) {
            sqlx::query("UPDATE grants SET revoked=unixepoch() WHERE role=? AND uid=? AND revoked IS NULL AND ends>unixepoch()").bind(name).bind(uid).execute(&mut *tx).await?;
            sqlx::query("UPDATE requests SET state='Cancelled' WHERE role=? AND state IN ('Pending','Approved') AND (uid=? OR id IN (SELECT request FROM votes WHERE voter=?))").bind(name).bind(uid).bind(uid).execute(&mut *tx).await?;
        }
        let applied = now();
        invalidate(&mut tx, uid, "reset", "", applied).await?;
        sqlx::query(
            "INSERT INTO audit(at,uid,event,reason,kind) VALUES(?,?,'Passkey reset',?,'reset')",
        )
        .bind(applied)
        .bind(uid)
        .bind(&reset.requested)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
enum Purpose {
    Add(bool),
    Remove(String),
    Confirm(Intent),
}
#[derive(Serialize, Deserialize)]
enum Step {
    Create(PasskeyRegistration, bool),
    Verify(PasskeyAuthentication, Purpose),
}
#[derive(Serialize, Deserialize)]
struct Ceremony {
    role: String,
    uid: String,
    started: i64,
    nonce: String,
    ids: Vec<String>,
    step: Step,
}
#[derive(Template)]
#[template(path = "key.html")]
struct Prompt<'a> {
    csrf: &'a str,
    options: String,
    register: bool,
}
#[derive(Deserialize)]
pub struct Answer {
    csrf: String,
    response: String,
}
type Keys = Vec<(String, Passkey)>;

fn rp(a: &App) -> Result<Webauthn> {
    let url = reqwest::Url::parse(a.callback.as_str())?;
    Ok(
        WebauthnBuilder::new(url.host_str().context("missing hostname")?, &url)?
            .rp_name("Pocket ID Elevator")
            .build()?,
    )
}
async fn load(db: &SqlitePool, uid: &str) -> Result<Keys> {
    let rows = sqlx::query_as::<_, (String, String)>(
        "SELECT id,data FROM passkeys WHERE uid=? ORDER BY id",
    )
    .bind(uid)
    .fetch_all(db)
    .await?;
    rows.into_iter()
        .map(|(id, data)| Ok((id, serde_json::from_str(&data)?)))
        .collect()
}
fn ids(keys: &Keys) -> Vec<String> {
    keys.iter().map(|k| k.0.clone()).collect()
}

async fn prompt(
    a: &App,
    s: &Session,
    i: &Identity,
    keys: &Keys,
    name: &str,
    (purpose, register): (Purpose, bool),
    started: i64,
) -> Web {
    let Some(role) = a.policy.roles.get(name) else {
        return denied();
    };
    let web = rp(a)?;
    let (options, step) = if register {
        let Purpose::Add(hardware) = purpose else {
            return denied();
        };
        let exclude = keys.iter().map(|k| k.1.cred_id().clone()).collect();
        let (options, state) = web.start_passkey_registration(
            uuid::Uuid::parse_str(&i.id)?,
            &i.id,
            "Elevator",
            Some(exclude),
        )?;
        let mut json = serde_json::to_value(options)?;
        if hardware {
            json["publicKey"]["authenticatorSelection"]["authenticatorAttachment"] =
                "cross-platform".into();
        }
        (json, Step::Create(state, hardware))
    } else {
        if keys.is_empty() {
            return Ok(
                (StatusCode::FORBIDDEN, "Set up your separate passkey first.").into_response(),
            );
        }
        let creds: Vec<_> = keys.iter().map(|k| k.1.clone()).collect();
        let (options, state) = web.start_passkey_authentication(&creds)?;
        (serde_json::to_value(options)?, Step::Verify(state, purpose))
    };
    let nonce = random();
    sqlx::query("DELETE FROM challenges WHERE expires<=unixepoch()")
        .execute(&a.db)
        .await?;
    sqlx::query("INSERT INTO challenges(id,expires) VALUES(?,?)")
        .bind(&nonce)
        .bind(started + role.step_up.max_age.as_secs() as i64)
        .execute(&a.db)
        .await?;
    s.insert(
        "ceremony",
        Ceremony {
            role: name.into(),
            uid: i.id.clone(),
            started,
            nonce,
            ids: ids(keys),
            step,
        },
    )
    .await?;
    Ok(Html(
        Prompt {
            csrf: &i.csrf,
            options: options.to_string(),
            register,
        }
        .render()?,
    )
    .into_response())
}

pub async fn begin(
    a: &App,
    name: &str,
    s: &Session,
    i: &Identity,
    intent: Option<Intent>,
    remove: Option<String>,
    hardware: bool,
) -> Web {
    let Some(role) = a.policy.roles.get(name) else {
        return denied();
    };
    if !role.separate() || a.limited(false) {
        return denied();
    }
    let keys = load(&a.db, &i.id).await?;
    let purpose = if let Some(intent) = intent {
        Purpose::Confirm(intent)
    } else if let Some(id) = remove {
        Purpose::Remove(id)
    } else {
        Purpose::Add(hardware)
    };
    let first = keys.is_empty() && matches!(purpose, Purpose::Add(_));
    if first {
        let users = a.users(&a.token().await?).await?;
        if !users.iter().any(|u| u.id == i.id && role.allows(u))
            && !role.rules(&users).voters.contains(&i.id.as_str())
        {
            return denied();
        }
        if now() - i.issued >= role.step_up.max_age.as_secs() as i64 {
            return Ok((
                StatusCode::FORBIDDEN,
                "Sign out and sign in again before enrolling your first passkey.",
            )
                .into_response());
        }
    }
    prompt(
        a,
        s,
        i,
        &keys,
        name,
        (purpose, first),
        if first { i.issued } else { now() },
    )
    .await
}

pub async fn finish(State(a): State<Shared>, s: Session, Form(f): Form<Answer>) -> Web {
    let Some(i) = a.identity(&s).await? else {
        return denied();
    };
    if f.csrf != i.csrf {
        return denied();
    }
    let Some(c) = s.remove::<Ceremony>("ceremony").await? else {
        return denied();
    };
    let Some(role) = a.policy.roles.get(&c.role) else {
        return denied();
    };
    let guard = a.lock.lock().await;
    if c.uid != i.id
        || sqlx::query("DELETE FROM challenges WHERE id=? AND expires>unixepoch()")
            .bind(c.nonce)
            .execute(&a.db)
            .await?
            .rows_affected()
            != 1
    {
        return denied();
    }
    let mut keys = load(&a.db, &i.id).await?;
    if c.ids != ids(&keys) {
        return denied();
    }
    let web = rp(&a)?;
    let mut tx = a.db.begin().await?;
    let (event, label) = match c.step {
        Step::Create(state, hardware) => {
            let key =
                web.finish_passkey_registration(&serde_json::from_str(&f.response)?, &state)?;
            let id = random();
            let label = format!(
                "{} · {}",
                if hardware { "Security key" } else { "Passkey" },
                &id[..8]
            );
            sqlx::query("INSERT INTO passkeys(id,uid,label,credential,data) VALUES(?,?,?,?,?)")
                .bind(id)
                .bind(&i.id)
                .bind(&label)
                .bind(serde_json::to_string(key.cred_id())?)
                .bind(serde_json::to_string(&key)?)
                .execute(&mut *tx)
                .await?;
            (
                if keys.is_empty() {
                    "First passkey"
                } else {
                    "Added passkey"
                },
                label,
            )
        }
        Step::Verify(state, purpose) => {
            let result =
                web.finish_passkey_authentication(&serde_json::from_str(&f.response)?, &state)?;
            let Some((id, key)) = keys.iter_mut().find(|k| k.1.cred_id() == result.cred_id())
            else {
                return denied();
            };
            key.update_credential(&result);
            sqlx::query("UPDATE passkeys SET data=? WHERE id=?")
                .bind(serde_json::to_string(key)?)
                .bind(&*id)
                .execute(&mut *tx)
                .await?;
            match purpose {
                Purpose::Remove(id) => {
                    if keys.len() < 2 {
                        return denied();
                    }
                    let Some(label) = sqlx::query_scalar::<_, String>(
                        "DELETE FROM passkeys WHERE uid=? AND id=? RETURNING label",
                    )
                    .bind(&i.id)
                    .bind(id)
                    .fetch_optional(&mut *tx)
                    .await?
                    else {
                        return denied();
                    };
                    ("Removed passkey", label)
                }
                Purpose::Add(_) => {
                    tx.commit().await?;
                    return prompt(&a, &s, &i, &keys, &c.role, (purpose, true), c.started).await;
                }
                Purpose::Confirm(intent) => {
                    tx.commit().await?;
                    let users = a.users(&a.token().await?).await?;
                    if intent.uid() != i.id
                        || now() - c.started >= role.step_up.max_age.as_secs() as i64
                        || !approval::apply(&a.db, &a.policy, &c.role, &users, intent, c.started)
                            .await?
                    {
                        return denied();
                    }
                    drop(guard);
                    a.reconcile().await?;
                    return back(&c.role);
                }
            }
        }
    };
    sqlx::query("INSERT INTO audit(at,uid,event,reason,kind) VALUES(unixepoch(),?,?,?,'passkey')")
        .bind(i.id)
        .bind(event)
        .bind(label)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    back(&c.role)
}
