use super::*;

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
