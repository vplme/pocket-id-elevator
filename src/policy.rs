use super::*;
macro_rules! config {
 ($name:ident {$($body:tt)*})=>{
 #[derive(Deserialize, Serialize)]
 #[serde(deny_unknown_fields)]
 pub struct $name {$($body)*}
 }
}
config!(Policy {pub permanent_admins:Vec<String>,pub roles:Roles,#[serde(default)] pub passkey_resets:Vec<Reset>});
config!(Reset {pub user:String,pub requested:String});
pub const ADMIN: &str = "pocket-id-admin";
#[derive(Deserialize, Serialize)]
pub struct Roles {
    #[serde(rename = "pocket-id-admin")]
    pub admin: Role,
    #[serde(flatten)]
    pub groups: std::collections::BTreeMap<String, Role>,
}
impl Roles {
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Role)> {
        std::iter::once((ADMIN, &self.admin))
            .chain(self.groups.iter().map(|(k, r)| (k.as_str(), r)))
    }
    pub fn get(&self, name: &str) -> Option<&Role> {
        if name == ADMIN {
            Some(&self.admin)
        } else {
            self.groups.get(name)
        }
    }
}
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(&c))
}
config!(Role {
    #[serde(skip_serializing)]
    display_name: Option<String>,
    target:Target,pub eligible:Eligible,pub duration:Limits,pub step_up:Step,pub approval:Option<Approval>});
config!(Approval {pub approvers:Eligible,pub quorum:usize,#[serde(with="humantime_serde")]pub timeout:Duration});

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum Target {
    #[serde(rename = "pocket-id-admin")]
    Admin {},
    #[serde(rename = "group")]
    Group { group: String },
}
config!(Eligible {#[serde(default)] pub users:Vec<String>,#[serde(default)] pub groups:Vec<String>});
config!(Limits {#[serde(with="humantime_serde")]pub default:Duration,#[serde(with="humantime_serde")]pub max:Duration});
config!(Step {method:Method,#[serde(with="humantime_serde")]pub max_age:Duration});
#[derive(Deserialize, Serialize)]
enum Method {
    #[serde(rename = "pocket-id-passkey")]
    Pocket,
    #[serde(rename = "separate-passkey")]
    Separate,
}
impl Policy {
    pub fn validate(&self) -> Result<()> {
        let mut targets = std::collections::HashSet::new();
        for (name, r) in self.roles.iter() {
            ensure!(valid_name(name), "invalid role name {name}");
            ensure!(
                (name == ADMIN) == r.group().is_none(),
                "only pocket-id-admin can target the admin flag"
            );
            if let Some(g) = r.group() {
                ensure!(
                    !g.trim().is_empty() && g.trim() == g && targets.insert(g.to_lowercase()),
                    "invalid or duplicate group target"
                );
            }
        }
        for reset in &self.passkey_resets {
            ensure!(
                uuid::Uuid::parse_str(&reset.user)?.to_string() == reset.user,
                "canonical reset ID required"
            );
            reset.timestamp()?;
        }
        ensure!(
            !self.permanent_admins.is_empty(),
            "permanent_admins required"
        );
        for (_, r) in self.roles.iter() {
            for name in r
                .eligible
                .groups
                .iter()
                .chain(r.approval.iter().flat_map(|a| &a.approvers.groups))
            {
                ensure!(
                    !targets.contains(&name.to_lowercase()),
                    "target group cannot grant eligibility or approval rights"
                );
            }
            for id in self.permanent_admins.iter().chain(&r.eligible.users) {
                ensure!(
                    uuid::Uuid::parse_str(id)?.to_string() == *id,
                    "canonical ID required"
                );
            }
            ensure!(
                (!r.eligible.groups.is_empty() || !r.eligible.users.is_empty())
                    && r.eligible.groups.iter().all(|g| !g.trim().is_empty()),
                "eligibility required"
            );
            ensure!(
                r.minutes()
                    .any(|m| Duration::from_secs(m * 60) == r.duration.default)
                    && r.duration.max.as_secs().is_multiple_of(60)
                    && r.duration.max.subsec_nanos() == 0
                    && (r.group().is_some() || r.duration.max <= Duration::from_secs(3600)),
                "invalid durations"
            );
            ensure!(
                (1..=300).contains(&r.step_up.max_age.as_secs())
                    && r.step_up.max_age.subsec_nanos() == 0,
                "invalid max_age"
            );
            if let Some(a) = &r.approval {
                ensure!(
                    a.quorum > 0
                        && a.timeout.as_secs() > 0
                        && a.timeout.as_secs() <= i64::MAX as u64 / 2,
                    "invalid approval rules"
                );
                for id in &a.approvers.users {
                    ensure!(
                        uuid::Uuid::parse_str(id)?.to_string() == *id,
                        "canonical approver ID required"
                    );
                }
                ensure!(
                    a.approvers.groups.iter().all(|g| !g.trim().is_empty()),
                    "empty approver group"
                );
                if a.approvers.groups.is_empty() {
                    ensure!(
                        a.approvers
                            .users
                            .iter()
                            .collect::<std::collections::HashSet<_>>()
                            .len()
                            >= a.quorum,
                        "unreachable quorum"
                    );
                }
            }
        }
        Ok(())
    }
}
impl Reset {
    pub fn timestamp(&self) -> Result<i64> {
        Ok(time::OffsetDateTime::parse(
            &self.requested,
            &time::format_description::well_known::Rfc3339,
        )?
        .unix_timestamp())
    }
}
impl Role {
    pub fn label<'a>(&'a self, key: &'a str) -> &'a str {
        self.display_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(key)
    }

    pub fn group(&self) -> Option<&str> {
        match &self.target {
            Target::Admin {} => None,
            Target::Group { group } => Some(group),
        }
    }
    pub fn separate(&self) -> bool {
        matches!(self.step_up.method, Method::Separate)
    }
    pub fn minutes(&self) -> impl Iterator<Item = u64> + '_ {
        let mut choices = vec![15, 30, 60];
        if self.group().is_some() {
            choices.extend([
                self.duration.default.as_secs() / 60,
                self.duration.max.as_secs() / 60,
            ]);
            choices.sort_unstable();
            choices.dedup();
        }
        choices
            .into_iter()
            .filter(|m| *m > 0)
            .filter(|m| Duration::from_secs(m * 60) <= self.duration.max)
    }
    pub fn allows(&self, u: &User) -> bool {
        self.eligible.allows(u)
    }
}
impl Eligible {
    pub fn allows(&self, u: &User) -> bool {
        !u.disabled
            && (self.users.contains(&u.id)
                || u.user_groups
                    .iter()
                    .flatten()
                    .any(|g| self.groups.contains(&g.name)))
    }
}

pub struct Summary {
    pub groups: Vec<String>,
    pub people: Vec<String>,
    pub permanent: Vec<String>,
    pub warnings: Vec<String>,
}

impl Policy {
    pub fn summary(&self, role: &Role, users: &[User], show_permanent: bool) -> Summary {
        let eligible = &role.eligible;
        let mut warnings = Vec::new();
        let groups = eligible
            .groups
            .iter()
            .map(|name| {
                let group = users
                    .iter()
                    .flat_map(|u| u.user_groups.iter().flatten())
                    .find(|g| g.name == *name);
                if group.is_none() {
                    warnings.push(format!(
                        "No members found for {name}. Check the group name and membership."
                    ));
                }
                match group
                    .and_then(|g| g.friendly_name.as_ref())
                    .filter(|label| !label.is_empty() && *label != name)
                {
                    Some(label) => format!("{label} ({name})"),
                    None => name.clone(),
                }
            })
            .collect();
        let mut resolve = |id: &String| match users.iter().find(|u| u.id == *id) {
            Some(u) => {
                if u.disabled {
                    warnings.push(format!("{} is disabled.", u.username));
                }
                u.username.clone()
            }
            None => {
                warnings.push(format!("Unknown Pocket ID user {id}."));
                id.clone()
            }
        };
        let people = eligible.users.iter().map(&mut resolve).collect();
        let permanent = if show_permanent {
            self.permanent_admins.iter().map(resolve).collect()
        } else {
            vec![]
        };
        Summary {
            groups,
            people,
            permanent,
            warnings,
        }
    }
}
