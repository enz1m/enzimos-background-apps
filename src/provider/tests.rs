use super::*;
use crate::model::{defaults, tests::manifest};

fn with(base: &Policy, key: &str, value: bool) -> Policy {
    let mut p = base.clone();
    p.insert(key.into(), value);
    p
}

#[test]
fn changed_actual_autostart_state_invalidates_saved_review() {
    let m = manifest(false);
    let previous = defaults(&m);
    let on = with(&previous, "autostart", true);
    assert_eq!(
        policy_change(
            &m,
            &previous,
            &on,
            false,
            false,
            Some("enabled"),
            &json!("disabled")
        )
        .unwrap_err()
        .0,
        "background-policy-review-stale"
    );
}
