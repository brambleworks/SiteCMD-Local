use super::*;
use serde_json::json;

#[test]
fn a_client_cannot_assert_a_verified_state() {
    for state in ["verified_fixed", "regressed"] {
        let parsed: Result<ClientGroupState, _> = serde_json::from_value(json!(state));
        assert!(
            parsed.is_err(),
            "{state} must not be a client-assertable state"
        );
    }
    for state in ["active", "dismissed", "claimed_fixed"] {
        let parsed: Result<ClientGroupState, _> = serde_json::from_value(json!(state));
        assert!(parsed.is_ok(), "{state} must be assertable");
    }
}

#[test]
fn dismissal_policies_serialize_with_their_kind_discriminator() {
    let cases = [
        (
            DismissalPolicy::Snoozed { until: 42 },
            json!({"kind": "snoozed", "until": 42}),
        ),
        (
            DismissalPolicy::Ignored {
                reopen_on_reobservation: true,
            },
            json!({"kind": "ignored", "reopen_on_reobservation": true}),
        ),
        (DismissalPolicy::Blocked {}, json!({"kind": "blocked"})),
    ];
    for (policy, expected) in cases {
        assert_eq!(serde_json::to_value(&policy).expect("serialize"), expected);
    }
}
