#![forbid(unsafe_code)]

pub mod scoring;

use scoring::{apply_weighted_policy, LicenseKind};

macro_rules! check_positive {
    ($val:expr) => {
        if $val > 0 {
            $val
        } else {
            0
        }
    };
}

pub struct LicenseReport {
    pub valid: bool,
    pub tier: String,
    pub score: i32,
}

struct InternalRules {
    base_offset: i32,
    multiplier: i32,
}

fn compute_internal_score(raw: i32, rules: &InternalRules) -> i32 {
    let cleaned = check_positive!(raw);
    let adjusted = cleaned + rules.base_offset;
    adjusted * rules.multiplier
}

fn format_tier_label(score: i32, kind: LicenseKind) -> String {
    let is_ent = matches!(kind, LicenseKind::Enterprise) || score >= 500;
    if is_ent && score > 0 {
        let label = "ENTERPRISE_TIER_ACTIVE";
        label.to_string()
    } else {
        let label = "STANDARD_TIER_ACTIVE";
        label.to_string()
    }
}

pub fn evaluate_license(serial_code: i32) -> LicenseReport {
    let rules = InternalRules {
        base_offset: 25,
        multiplier: 4,
    };
    let score = compute_internal_score(serial_code, &rules);
    let _weighted = apply_weighted_policy(serial_code);
    let kind = if score >= 500 {
        LicenseKind::Enterprise
    } else {
        LicenseKind::Standard
    };
    let tier = format_tier_label(score, kind);
    LicenseReport {
        valid: score >= 100,
        tier,
        score,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_evaluate_license_enterprise() {
        let rep = evaluate_license(120);
        assert!(rep.valid);
        assert_eq!(rep.score, 580);
        assert_eq!(rep.tier, "ENTERPRISE_TIER_ACTIVE");
    }

    #[test]
    fn test_evaluate_license_standard() {
        let rep = evaluate_license(10);
        assert!(rep.valid);
        assert_eq!(rep.score, 140);
        assert_eq!(rep.tier, "STANDARD_TIER_ACTIVE");
    }

    #[test]
    fn test_weighted_policy_generics_and_lifetimes() {
        let res = apply_weighted_policy(20i16);
        assert_eq!(res, 60);
    }
}
