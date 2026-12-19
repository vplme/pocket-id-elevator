use super::*;

#[derive(Serialize, Deserialize)]
pub enum Intent {
    Request(Request),
    Vote {
        uid: String,
        ticket: String,
        approve: bool,
    },
    Activate {
        uid: String,
        ticket: String,
    },
}
impl Intent {
    pub fn uid(&self) -> &str {
        match self {
            Self::Request(r) => &r.uid,
            Self::Vote { uid, .. } | Self::Activate { uid, .. } => uid,
        }
    }
}

pub struct Rules<'a> {
    pub voters: Vec<&'a str>,
    pub quorum: usize,
    pub timeout: i64,
}
impl policy::Role {
    pub fn rules<'a>(&self, users: &'a [User]) -> Rules<'a> {
        let Some(a) = &self.approval else {
            return Rules {
                voters: vec![],
                quorum: 0,
                timeout: 0,
            };
        };
        let mut voters: Vec<_> = users
            .iter()
            .filter(|u| a.approvers.allows(u))
            .map(|u| u.id.as_str())
            .collect();
        voters.sort_unstable();
        voters.dedup();
        Rules {
            voters,
            quorum: a.quorum,
            timeout: a.timeout.as_secs() as i64,
        }
    }
}
impl Policy {
    pub fn check_directory(&self, users: &[User]) -> Result<()> {
        for (name, role) in self.roles.iter() {
            let rules = role.rules(users);
            ensure!(
                rules.voters.len() >= rules.quorum,
                "approval quorum unreachable"
            );
            for u in users.iter().filter(|u| {
                role.allows(u) && (name != ADMIN || !self.permanent_admins.contains(&u.id))
            }) {
                if rules.fallback(&u.id) {
                    tracing::warn!(user=%u.id,"sole approver uses step-up only");
                } else if rules.voters.contains(&u.id.as_str()) {
                    ensure!(
                        rules.voters.len() > rules.quorum,
                        "quorum unreachable without requester"
                    );
                }
            }
        }
        Ok(())
    }
}
impl Rules<'_> {
    pub fn fallback(&self, id: &str) -> bool {
        self.quorum == 1 && self.voters == [id]
    }
    pub fn can_vote(&self, id: &str, owner: &str) -> bool {
        id != owner && self.voters.contains(&id)
    }
}
pub async fn expire(db: &SqlitePool) -> Result<()> {
    sqlx::query("UPDATE requests SET state='Timed out' WHERE state IN ('Pending','Approved') AND deadline<=unixepoch()").execute(db).await?;
    Ok(())
}

pub async fn apply(
    db: &SqlitePool,
    policy: &Policy,
    name: &str,
    users: &[User],
    intent: Intent,
    started: i64,
) -> Result<bool> {
    expire(db).await?;
    let Some(role) = policy.roles.get(name) else {
        return Ok(false);
    };
    let rules = role.rules(users);
    let mut tx = db.begin().await?;
    let actor = intent.uid();
    if sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM invalidations WHERE uid=? AND role IN ('',?) AND at>=?)",
    )
    .bind(actor)
    .bind(name)
    .bind(started)
    .fetch_one(&mut *tx)
    .await?
    {
        return Ok(false);
    }
    let eligible = |id: &str| {
        users.iter().any(|u| {
            u.id == id
                && role.allows(u)
                && (name != ADMIN || !policy.permanent_admins.contains(&u.id))
        })
    };
    let grant_request = match intent {
        Intent::Request(r) => {
            if !eligible(&r.uid)
                || !role.minutes().any(|m| m == r.minutes)
                || r.reason.trim().is_empty()
                || r.reason.len() > 500
            {
                return Ok(false);
            }
            let busy:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM requests WHERE role=? AND uid=? AND state IN ('Pending','Approved') UNION ALL SELECT 1 FROM grants WHERE role=? AND uid=? AND revoked IS NULL AND ends>unixepoch())")
                .bind(name).bind(&r.uid).bind(name).bind(&r.uid).fetch_one(&mut *tx).await?;
            if busy {
                return Ok(false);
            }
            if rules.quorum == 0 || rules.fallback(&r.uid) {
                Some(r)
            } else {
                if rules.voters.iter().filter(|id| **id != r.uid).count() < rules.quorum {
                    return Ok(false);
                }
                sqlx::query("INSERT INTO requests(role,id,uid,minutes,reason,deadline,state) VALUES(?,?,?,?,?,unixepoch()+?,'Pending')")
                    .bind(name).bind(random())
                    .bind(r.uid)
                    .bind(r.minutes as i64)
                    .bind(r.reason)
                    .bind(rules.timeout)
                    .execute(&mut *tx)
                    .await?;
                None
            }
        }
        Intent::Vote { ref ticket, .. } | Intent::Activate { ref ticket, .. } => {
            let Some((owner,minutes,reason,state))=sqlx::query_as::<_,(String,i64,String,String)>(
                "SELECT uid,minutes,reason,state FROM requests WHERE role=? AND id=? AND deadline>unixepoch() AND state IN ('Pending','Approved')")
                .bind(name).bind(ticket).fetch_optional(&mut *tx).await? else{return Ok(false)};
            if !eligible(&owner)
                || rules.quorum == 0
                || !role.minutes().any(|m| m as i64 == minutes)
            {
                return Ok(false);
            }
            let votes = sqlx::query_scalar::<_, String>("SELECT voter FROM votes WHERE request=?")
                .bind(ticket)
                .fetch_all(&mut *tx)
                .await?;
            let count = votes.iter().filter(|v| rules.can_vote(v, &owner)).count();
            let (next, grant) = if let Intent::Vote { approve, .. } = intent {
                if !rules.can_vote(actor, &owner)
                    || votes.iter().any(|v| v == actor)
                    || count >= rules.quorum
                {
                    return Ok(false);
                }
                sqlx::query("INSERT INTO votes(request,voter) VALUES(?,?)")
                    .bind(ticket)
                    .bind(actor)
                    .execute(&mut *tx)
                    .await?;
                let verdict = if approve { "Approved" } else { "Rejected" };
                sqlx::query("INSERT INTO audit(at,uid,event,reason,kind,role) VALUES(unixepoch(),?,?,?,'vote',?)")
                    .bind(actor)
                    .bind(format!("{name} · {verdict} · {ticket}"))
                    .bind(&reason).bind(name)
                    .execute(&mut *tx)
                    .await?;
                (
                    if !approve {
                        "Rejected"
                    } else if count + 1 >= rules.quorum {
                        "Approved"
                    } else {
                        "Pending"
                    },
                    None,
                )
            } else {
                if actor != owner || count < rules.quorum || state != "Approved" {
                    return Ok(false);
                }
                (
                    "Activated",
                    Some(Request {
                        uid: owner,
                        minutes: minutes as u64,
                        reason,
                    }),
                )
            };
            if next != state {
                sqlx::query("UPDATE requests SET state=? WHERE id=?")
                    .bind(next)
                    .bind(ticket)
                    .execute(&mut *tx)
                    .await?;
            }
            grant
        }
    };
    if let Some(r) = grant_request
        && !grant(&mut tx, name, &r, started).await?
    {
        return Ok(false);
    }
    tx.commit().await?;
    Ok(true)
}

pub struct Ticket {
    pub id: String,
    pub name: String,
    pub reason: String,
    pub minutes: i64,
    pub deadline: String,
    pub state: String,
    pub count: usize,
    pub mine: bool,
    pub vote: bool,
}
pub async fn tickets(
    db: &SqlitePool,
    role_name: &str,
    rules: &Rules<'_>,
    users: &[User],
    actor: &str,
) -> Result<Vec<Ticket>> {
    let rows = sqlx::query_as::<_, (String, String, i64, String, String, String, Option<String>)>(
        "SELECT r.id,r.uid,r.minutes,r.reason,datetime(r.deadline,'unixepoch'),r.state,v.voter
         FROM requests r LEFT JOIN votes v ON v.request=r.id
         WHERE r.role=? AND r.state IN ('Pending','Approved') AND r.deadline>unixepoch()
         ORDER BY r.id",
    )
    .bind(role_name)
    .fetch_all(db)
    .await?;
    let mut list = vec![];
    for group in rows.chunk_by(|a, b| a.0 == b.0) {
        let (id, uid, minutes, reason, deadline, state, _) = &group[0];
        let mine = uid == actor;
        if !mine && !rules.can_vote(actor, uid) {
            continue;
        }
        let mut voters = group.iter().filter_map(|row| row.6.as_deref());
        let count = voters.clone().filter(|v| rules.can_vote(v, uid)).count();
        let vote = !mine && count < rules.quorum && !voters.any(|v| v == actor);
        let name = users
            .iter()
            .find(|u| u.id == *uid)
            .map_or(uid, |u| &u.username)
            .clone();
        list.push(Ticket {
            id: id.clone(),
            name,
            minutes: *minutes,
            reason: reason.clone(),
            deadline: deadline.clone(),
            state: state.clone(),
            count,
            mine,
            vote,
        });
    }
    Ok(list)
}

// A restart with identical rules preserves outstanding votes. A changed role
// must not inherit decisions made with the previous authentication method.
pub async fn sync_policy(db: &SqlitePool, policy: &Policy) -> Result<()> {
    let rules = serde_json::to_string(&(&policy.roles, &policy.permanent_admins))?;
    let mut tx = db.begin().await?;
    let changed = sqlx::query(
        "INSERT INTO approval_policy(singleton,rules) VALUES(1,?)
        ON CONFLICT(singleton) DO UPDATE SET rules=excluded.rules
        WHERE rules<>excluded.rules",
    )
    .bind(rules)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if changed > 0 {
        sqlx::query(
            "UPDATE requests SET state='Policy changed' WHERE state IN ('Pending','Approved')",
        )
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}
