//! Helpers for Azure resource ids such as
//! `/subscriptions/S/resourceGroups/RG/providers/Microsoft.Storage/storageAccounts/st1`.

fn segments(id: &str) -> Vec<&str> {
    id.split('/').filter(|s| !s.is_empty()).collect()
}

/// Resource type from an id: `Microsoft.Network/networkSecurityGroups/securityRules`.
/// Extension resources (e.g. role assignments on a storage account) resolve to the
/// last provider in the id.
pub fn arm_type(id: &str) -> Option<String> {
    let segs = segments(id);
    match segs.iter().rposition(|s| s.eq_ignore_ascii_case("providers")) {
        Some(i) if i + 1 < segs.len() => {
            let mut t = segs[i + 1].to_string();
            for ty in segs[i + 2..].iter().step_by(2) {
                t.push('/');
                t.push_str(ty);
            }
            Some(t)
        }
        Some(_) => None,
        None => match segs.len() {
            4 if segs[2].eq_ignore_ascii_case("resourceGroups") => Some("Microsoft.Resources/resourceGroups".into()),
            2 if segs[0].eq_ignore_ascii_case("subscriptions") => Some("Microsoft.Resources/subscriptions".into()),
            _ => None,
        },
    }
}

/// Readable address: `rg-app/Microsoft.Storage/storageAccounts/st1`,
/// `(subscription)/Microsoft.Authorization/roleAssignments/<guid>`.
pub fn short_address(id: &str) -> String {
    let segs = segments(id);
    let mut rest: &[&str] = &segs;
    let mut prefix = None;
    if rest.len() >= 2 && rest[0].eq_ignore_ascii_case("subscriptions") {
        rest = &rest[2..];
        if rest.len() >= 2 && rest[0].eq_ignore_ascii_case("resourceGroups") {
            if rest.len() == 2 {
                return format!("resourceGroups/{}", rest[1]);
            }
            prefix = Some(rest[1].to_string());
            rest = &rest[2..];
        } else {
            prefix = Some("(subscription)".to_string());
        }
    }
    let body: Vec<&str> = rest.iter().copied().filter(|s| !s.eq_ignore_ascii_case("providers")).collect();
    match prefix {
        Some(p) => format!("{p}/{}", body.join("/")),
        None => body.join("/"),
    }
}

/// Scope of a role assignment, derived from its id when the payload does not say.
pub fn role_assignment_scope(id: &str) -> Option<String> {
    let lower = id.to_ascii_lowercase();
    let idx = lower.rfind("/providers/microsoft.authorization/roleassignments/")?;
    Some(if idx == 0 { "/".to_string() } else { id[..idx].to_string() })
}

#[cfg(test)]
mod tests {
    use super::*;
    const RG: &str = "/subscriptions/0000/resourceGroups/rg-app";

    #[test]
    fn types_and_addresses() {
        let nsg_rule = format!("{RG}/providers/Microsoft.Network/networkSecurityGroups/nsg/securityRules/r1");
        assert_eq!(arm_type(&nsg_rule).unwrap(), "Microsoft.Network/networkSecurityGroups/securityRules");
        assert_eq!(short_address(&nsg_rule), "rg-app/Microsoft.Network/networkSecurityGroups/nsg/securityRules/r1");

        let ext = format!("{RG}/providers/Microsoft.Storage/storageAccounts/st/providers/Microsoft.Authorization/roleAssignments/g1");
        assert_eq!(arm_type(&ext).unwrap(), "Microsoft.Authorization/roleAssignments");
        assert_eq!(role_assignment_scope(&ext).unwrap(), format!("{RG}/providers/Microsoft.Storage/storageAccounts/st"));

        let sub_ra = "/subscriptions/0000/providers/Microsoft.Authorization/roleAssignments/g2";
        assert_eq!(short_address(sub_ra), "(subscription)/Microsoft.Authorization/roleAssignments/g2");
        assert_eq!(role_assignment_scope(sub_ra).unwrap(), "/subscriptions/0000");

        assert_eq!(arm_type(RG).unwrap(), "Microsoft.Resources/resourceGroups");
        assert_eq!(short_address(RG), "resourceGroups/rg-app");
    }
}
