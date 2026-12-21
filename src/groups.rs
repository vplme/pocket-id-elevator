use super::*;
use std::collections::BTreeSet;

#[derive(Deserialize)]
struct Directory {
    data: Option<Vec<Entry>>,
    pagination: Pagination,
}
#[derive(Deserialize)]
struct Pagination {
    #[serde(rename = "totalPages")]
    total: i64,
}
#[derive(Deserialize)]
struct Entry {
    id: String,
    name: String,
    #[serde(rename = "ldapId")]
    ldap: Option<String>,
    users: Option<Vec<Member>>,
}
#[derive(Deserialize)]
struct Member {
    id: String,
}

impl Entry {
    fn members(&self) -> BTreeSet<String> {
        self.users.iter().flatten().map(|m| m.id.clone()).collect()
    }
}
async fn detail(a: &App, t: &str, id: &str, name: &str) -> Result<Entry> {
    let id = uuid::Uuid::parse_str(id)?;
    let group = a
        .http
        .get(format!("{}/api/admin/user-groups/{id}", a.issuer))
        .bearer_auth(t)
        .send()
        .await?
        .error_for_status()?
        .json::<Entry>()
        .await?;
    ensure!(
        group.id == id.to_string() && group.name == name && group.ldap.is_none(),
        "managed group {name} changed identity or is LDAP managed"
    );
    Ok(group)
}

async fn replace(a: &App, t: &str, role: &str, g: &Entry, wanted: BTreeSet<String>) -> Result<()> {
    let current = g.members();
    if current == wanted {
        return Ok(());
    }
    let changes = current
        .symmetric_difference(&wanted)
        .map(|id| {
            let action = if wanted.contains(id) {
                "Add to"
            } else {
                "Remove from"
            };
            (id, format!("{role} · {action} {}", g.name))
        })
        .collect::<Vec<_>>();
    for (id, event) in &changes {
        a.audit(
            id,
            "group",
            Some(role),
            &format!("{event} requested"),
            "Reconcile group grants",
        )
        .await?;
    }
    let response = a
        .http
        .put(format!("{}/api/admin/user-groups/{}/users", a.issuer, g.id))
        .bearer_auth(t)
        .json(&serde_json::json!({"userIds":wanted}))
        .send()
        .await?;
    ensure!(
        response.status().is_success(),
        "group {role} update failed: {}",
        response.status()
    );
    for (id, event) in changes {
        a.audit(id, "group", Some(role), &event, "Reconcile group grants")
            .await?;
    }
    Ok(())
}

// Only take ownership of empty groups. Keep the prior binding until cleanup
// succeeds so a restart can retry a failed retirement.
pub async fn configure(a: &App) -> Result<()> {
    let previous =
        sqlx::query_as::<_, (String, String, String)>("SELECT role,id,name FROM managed_groups")
            .fetch_all(&a.db)
            .await?;
    if previous.is_empty() && a.policy.roles.groups.is_empty() {
        return Ok(());
    }
    let token = a.token().await?;
    let mut directory = vec![];
    for page in 1..=10000 {
        let result = a
            .http
            .get(format!("{}/api/admin/user-groups", a.issuer))
            .bearer_auth(&token)
            .query(&[("pagination[page]", page)])
            .send()
            .await?
            .error_for_status()?
            .json::<Directory>()
            .await?;
        directory.extend(result.data.unwrap_or_default());
        if page >= result.pagination.total {
            break;
        }
        ensure!(page < 10000, "group directory pagination limit");
    }
    let mut bindings = vec![];
    for (role, r) in &a.policy.roles.groups {
        let name = r.group().context("missing group target")?;
        let mut matches = directory.iter().filter(|g| g.name == name);
        let id = &matches
            .next()
            .with_context(|| format!("unknown target group {name}"))?
            .id;
        ensure!(matches.next().is_none(), "ambiguous group {name}");
        let group = detail(a, &token, id, name).await?;
        if !previous.iter().any(|(_, old, _)| old == id) {
            ensure!(
                group.members().is_empty(),
                "refusing to adopt nonempty group {name}"
            );
        }
        bindings.push((role.clone(), id.clone(), name.to_owned()));
    }
    for (role, id, name) in &previous {
        if bindings
            .iter()
            .any(|(key, new, _)| role == key && new == id)
        {
            continue;
        }
        if !bindings.iter().any(|(_, new, _)| new == id) && directory.iter().any(|g| g.id == *id) {
            let g = detail(a, &token, id, name).await?;
            replace(a, &token, role, &g, BTreeSet::new()).await?;
        }
        let mut tx = a.db.begin().await?;
        let at = now();
        let retired=sqlx::query_as::<_,(String,String)>("UPDATE grants SET revoked=? WHERE role=? AND revoked IS NULL AND ends>? RETURNING uid,reason")
 .bind(at).bind(role).bind(at).fetch_all(&mut *tx).await?;
        for (uid, reason) in retired {
            sqlx::query("INSERT INTO audit(at,uid,event,reason,kind,role) VALUES(?,?,?,?,'policy_revocation',?)")
 .bind(at).bind(uid).bind(format!("{role} · Policy revoked")).bind(reason).bind(role).execute(&mut *tx).await?;
        }
        tx.commit().await?;
    }
    let mut tx = a.db.begin().await?;
    sqlx::query("DELETE FROM managed_groups")
        .execute(&mut *tx)
        .await?;
    for (role, id, name) in bindings {
        sqlx::query("INSERT INTO managed_groups(role,id,name) VALUES(?,?,?)")
            .bind(role)
            .bind(id)
            .bind(name)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

pub async fn sync(a: &App, t: &str) -> Result<()> {
    let mut failed = false;
    for (role, id, name) in
        sqlx::query_as::<_, (String, String, String)>("SELECT role,id,name FROM managed_groups")
            .fetch_all(&a.db)
            .await?
    {
        let result: Result<()> = async {
            let g = detail(a, t, &id, &name).await?;
            let wanted = sqlx::query_scalar::<_, String>(
                "SELECT uid FROM grants WHERE role=? AND revoked IS NULL AND ends>unixepoch()",
            )
            .bind(&role)
            .fetch_all(&a.db)
            .await?
            .into_iter()
            .collect();
            replace(a, t, &role, &g, wanted).await
        }
        .await;
        if let Err(e) = result {
            failed = true;
            tracing::error!(role,error=%e,"group reconciliation failed");
        }
    }
    ensure!(!failed, "group reconciliation failed");
    Ok(())
}
