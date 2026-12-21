use super::*;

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
fn policy_reports_unresolved_references() -> Result<()> {
    let mut policy: Policy = yaml_serde::from_str(CONFIG)?;
    policy.roles.admin.eligible.users.push(random());
    let summary = policy.summary(&policy.roles.admin, &[], false);
    assert_eq!(summary.warnings.len(), 2);
    assert!(summary.permanent.is_empty());
    assert_eq!(summary.groups, ["elevate-pocket-id-admin"]);
    Ok(())
}
