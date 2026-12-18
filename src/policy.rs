use super::*;
macro_rules! config {
 ($name:ident {$($body:tt)*})=>{
 #[derive(Deserialize)]
 #[serde(deny_unknown_fields)]
 pub struct $name {$($body)*}
 }
}
config!(Policy {pub permanent_admins:Vec<String>,pub roles:Roles});
config!(Roles {#[serde(rename="pocket-id-admin")] pub admin:Role});
config!(Role {target:Target,pub eligible:Eligible,pub duration:Limits,pub step_up:Step});
config!(Target { kind: Kind });
#[derive(Deserialize)]
enum Kind {
    #[serde(rename = "pocket-id-admin")]
    Admin,
}
config!(Eligible {#[serde(default)] pub users:Vec<String>,#[serde(default)] pub groups:Vec<String>});
config!(Limits {#[serde(with="humantime_serde")]pub default:Duration,#[serde(with="humantime_serde")]pub max:Duration});
config!(Step {method:Method,#[serde(with="humantime_serde")]pub max_age:Duration});
#[derive(Deserialize)]
enum Method {
    #[serde(rename = "pocket-id-passkey")]
    Pocket,
}
impl Policy {
    pub fn validate(&self) -> Result<()> {
        let r = &self.roles.admin;
        let (Kind::Admin, Method::Pocket) = (&r.target.kind, &r.step_up.method);
        ensure!(
            !self.permanent_admins.is_empty(),
            "permanent_admins required"
        );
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
                && r.duration.max <= Duration::from_secs(3600),
            "invalid durations"
        );
        ensure!(
            (1..=300).contains(&r.step_up.max_age.as_secs())
                && r.step_up.max_age.subsec_nanos() == 0,
            "invalid max_age"
        );
        Ok(())
    }
}
impl Role {
    pub fn minutes(&self) -> impl Iterator<Item = u64> + '_ {
        [15, 30, 60]
            .into_iter()
            .filter(|m| Duration::from_secs(m * 60) <= self.duration.max)
    }
    pub fn allows(&self, u: &User) -> bool {
        !u.disabled
            && (self.eligible.users.contains(&u.id)
                || u.user_groups
                    .iter()
                    .flatten()
                    .any(|g| self.eligible.groups.contains(&g.name)))
    }
}
