use super::*;
#[derive(Deserialize)]
pub struct Group {
    #[serde(rename = "friendlyName", default)]
    pub friendly_name: Option<String>,
    pub name: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct User {
    pub id: String,
    pub username: String,
    pub is_admin: bool,
    pub disabled: bool,
    pub user_groups: Option<Vec<Group>>,
}
#[derive(Deserialize)]
pub struct Token {
    #[serde(default)]
    expires_in: u64,
    pub access_token: String,
}
#[derive(Deserialize)]
struct Page {
    data: Option<Vec<User>>,
    pagination: Pages,
}
#[derive(Deserialize)]
struct Pages {
    #[serde(rename = "totalItems")]
    items: usize,
    #[serde(rename = "totalPages")]
    total: i64,
}

pub async fn token(
    http: &reqwest::Client,
    issuer: &str,
    service: &str,
    secret: &str,
) -> Result<Token> {
    let resource = format!("{}/api", issuer);
    http.post(format!("{resource}/oidc/token"))
        .basic_auth(service, Some(secret))
        .form(&[
            ("grant_type", "client_credentials"),
            ("resource", resource.as_str()),
        ])
        .send()
        .await?
        .error_for_status()?
        .json::<Token>()
        .await
        .map_err(Into::into)
}
pub fn users_url(issuer: &str) -> String {
    format!("{}/api/admin/users", issuer)
}
pub async fn users(
    http: &reqwest::Client,
    issuer: &str,
    policy: &Policy,
    t: &str,
) -> Result<Vec<User>> {
    let mut users = vec![];
    let mut totals = None;
    let mut ids = std::collections::HashSet::new();
    for n in 1..=10000 {
        let p = http
            .get(users_url(issuer))
            .bearer_auth(t)
            .query(&[("pagination[page]", n), ("pagination[limit]", 100)])
            .query(&[("sort[column]", "username"), ("sort[direction]", "asc")])
            .send()
            .await?
            .error_for_status()?
            .json::<Page>()
            .await?;
        let counts = (p.pagination.total, p.pagination.items);
        ensure!(
            *totals.get_or_insert(counts) == counts,
            "directory totals changed"
        );
        ensure!(
            p.data.is_some() || n >= p.pagination.total,
            "missing directory page"
        );
        ensure!(
            p.data.iter().flatten().all(|u| ids.insert(u.id.clone())),
            "duplicate directory user"
        );
        users.extend(p.data.unwrap_or_default());
        if n >= p.pagination.total {
            ensure!(users.len() == p.pagination.items, "incomplete directory");
            ensure!(
                policy.permanent_admins.iter().all(|id| users
                    .iter()
                    .any(|u| u.id == *id && u.is_admin && !u.disabled)),
                "missing active permanent admin"
            );
            return Ok(users);
        }
    }
    anyhow::bail!("pagination limit")
}

#[derive(Default)]
pub struct Cache {
    token: tokio::sync::Mutex<Option<(std::time::Instant, Token)>>,
    dashboard: tokio::sync::Mutex<Option<(std::time::Instant, Arc<Vec<User>>)>>,
}
impl App {
    pub async fn dashboard_users(&self) -> Result<Arc<Vec<User>>> {
        let mut cache = self.cache.dashboard.lock().await;
        if let Some((at, users)) = &*cache
            && at.elapsed() < Duration::from_secs(5)
        {
            return Ok(users.clone());
        }
        let at = std::time::Instant::now();
        let users = Arc::new(self.users(&self.token().await?).await?);
        *cache = Some((at, users.clone()));
        Ok(users)
    }

    pub async fn token(&self) -> Result<String> {
        let mut cache = self.cache.token.lock().await;
        if let Some((at, t)) = &*cache
            && at.elapsed().as_secs() < t.expires_in.saturating_sub(30)
        {
            return Ok(t.access_token.clone());
        }
        let at = std::time::Instant::now();
        let t = token(&self.http, &self.issuer, &self.service, &self.secret).await?;
        let value = t.access_token.clone();
        *cache = Some((at, t));
        Ok(value)
    }
    pub fn users_url(&self) -> String {
        users_url(&self.issuer)
    }
    pub async fn users(&self, t: &str) -> Result<Vec<User>> {
        users(&self.http, &self.issuer, &self.policy, t).await
    }
    pub async fn reconcile(&self) -> Result<()> {
        let _guard = self.lock.lock().await;
        let t = self.token().await?;
        let mut users = self.users(&t).await?;
        approval::expire(&self.db).await?;
        // Persist policy changes so restoring membership cannot revive a grant.
        let mut tx = self.db.begin().await?;
        let mut admins = std::collections::HashMap::<String, (i64, String)>::new();
        for (id, uid, started, ends, reason, name) in
            sqlx::query_as::<_, (i64, String, i64, i64, String, String)>(
                "SELECT id,uid,started,ends,reason,role FROM grants WHERE revoked IS NULL",
            )
            .fetch_all(&mut *tx)
            .await?
        {
            let at = now();
            let (event, cutoff) = if ends <= at {
                ("Expired", ends)
            } else if !self.policy.roles.get(&name).is_some_and(|role| {
                (name != ADMIN || !self.policy.permanent_admins.contains(&uid))
                    && users.iter().any(|u| u.id == uid && role.allows(u))
                    && ends - started <= role.duration.max.as_secs() as i64
            }) {
                ("Policy revoked", at)
            } else {
                if name == ADMIN && admins.get(&uid).is_none_or(|(end, _)| ends > *end) {
                    admins.insert(uid, (ends, reason));
                }
                continue;
            };
            sqlx::query("UPDATE grants SET revoked=? WHERE id=? AND revoked IS NULL")
                .bind(cutoff)
                .bind(id)
                .execute(&mut *tx)
                .await?;
            sqlx::query("INSERT INTO audit(at,uid,event,reason,kind,role) VALUES(?,?,?,?,?,?)")
                .bind(cutoff)
                .bind(uid)
                .bind(if name == ADMIN {
                    event.to_string()
                } else {
                    format!("{name} · {event}")
                })
                .bind(reason)
                .bind(if ends <= at {
                    "expiry"
                } else {
                    "policy_revocation"
                })
                .bind(&name)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        users.sort_by_key(|u| !u.is_admin);
        let mut failed = false;
        for u in users {
            if self.policy.permanent_admins.contains(&u.id) {
                continue;
            }
            let grant = admins.remove(&u.id);
            let desired =
                self.policy.roles.admin.allows(&u) && grant.as_ref().is_some_and(|g| g.0 > now());
            if desired == u.is_admin {
                continue;
            }
            let reason = if desired {
                grant.unwrap().1
            } else {
                "No active eligible grant".into()
            };
            let event = if desired { "Promote" } else { "Demote" };
            self.audit(
                &u.id,
                "admin",
                Some(ADMIN),
                &format!("{event} requested"),
                &reason,
            )
            .await?;
            let result = self
                .http
                .patch(format!("{}/{}", self.users_url(), u.id))
                .bearer_auth(&t)
                .json(&std::collections::HashMap::from([("isAdmin", desired)]))
                .send()
                .await
                .and_then(|r| r.error_for_status());
            if !result.is_ok_and(|r| r.status().is_success()) {
                failed = true;
                self.audit(&u.id, "admin", Some(ADMIN), "Change failed", &reason)
                    .await?;
            } else {
                self.audit(&u.id, "admin", Some(ADMIN), event, &reason)
                    .await?;
            }
        }
        groups::sync(self, &t).await?;
        ensure!(!failed, "admin change failed");
        self.last.store(now(), Ordering::Relaxed);
        Ok(())
    }
    pub async fn audit(
        &self,
        id: &str,
        kind: &str,
        role: Option<&str>,
        event: &str,
        reason: &str,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO audit(at,uid,event,reason,kind,role) VALUES(unixepoch(),?,?,?,?,?)",
        )
        .bind(id)
        .bind(event)
        .bind(reason)
        .bind(kind)
        .bind(role)
        .execute(&self.db)
        .await?;
        Ok(())
    }
}
