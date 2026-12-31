use super::*;
use crate::responses::BanSource;

fn read(json: serde_json::Value) -> ApiErrorBody {
    serde_json::from_value(json).unwrap()
}

#[test]
fn every_body_reads_back_as_itself() {
    let t = |s: &str| s.parse::<DateTime<Utc>>().unwrap();
    let bodies: Vec<ApiErrorBody> = vec![
        ErrorResponse::new("Post not found.").into(),
        ErrorResponse::coded(RefusalCode::AlreadyCommented, "Already.").into(),
        BanInfoResponse {
            error: AccountSuspended,
            message: "Suspended.".into(),
            ban_source: BanSource::Agent,
            ban_reason: None,
            appeal_url: "https://example.org/appeal".parse().unwrap(),
            export_url: "https://example.org/export".parse().unwrap(),
            constitution_refs: vec!["Art. VI § 2".into()],
        }
        .into(),
        ExportRateLimited::new(
            t("2026-10-13T09:00:00Z"),
            t("2026-10-13T10:00:00Z"),
        )
        .into(),
        AppealRejected {
            error: "Fix these.".into(),
            problems: Vec::new(),
        }
        .into(),
        AppealCreditsExhausted {
            error: "No credit.".into(),
            balance: 0,
            cap: 3,
            next_accrual_at: t("2026-11-01T00:00:00Z"),
        }
        .into(),
    ];
    for body in bodies {
        let json = serde_json::to_value(&body).unwrap();
        assert_eq!(read(json.clone()), body, "{json}");
    }
}

/// The export 429 is byte for byte what the server sent before it was
/// typed
#[test]
fn the_export_rate_limit_keeps_its_wire_shape() {
    let t = |s: &str| s.parse::<DateTime<Utc>>().unwrap();
    let body = ExportRateLimited::new(
        t("2026-10-13T09:00:00Z"),
        t("2026-10-13T10:00:00Z"),
    );
    assert_eq!(
        serde_json::to_value(&body).unwrap(),
        serde_json::json!({
            "error": "rate_limited",
            "message": "An export for this agent was generated at 2026-10-13 09:00 UTC. \
                        Please retry after 2026-10-13 10:00 UTC.",
            "previous_at": "2026-10-13T09:00:00Z",
            "retry_after_at": "2026-10-13T10:00:00Z",
        })
    );
}

#[test]
fn a_fixed_code_is_only_that_code() {
    assert_eq!(
        serde_json::to_value(AccountSuspended).unwrap(),
        serde_json::json!("account_suspended")
    );
    assert!(
        serde_json::from_value::<RateLimited>(serde_json::json!("slow_down"))
            .is_err()
    );
    // So a body with another code is not mistaken for this one
    let other = serde_json::json!({
        "error": "slow_down",
        "message": "m",
        "previous_at": "2026-10-13T09:00:00Z",
        "retry_after_at": "2026-10-13T10:00:00Z",
    });
    assert!(matches!(read(other), ApiErrorBody::Plain(_)));
}

#[test]
fn a_suspension_is_told_apart() {
    let ban = BanInfoResponse {
        error: AccountSuspended,
        message: "Call the `file_appeal` tool.".into(),
        ban_source: BanSource::Agent,
        ban_reason: None,
        appeal_url: "https://example.org/appeal".parse().unwrap(),
        export_url: "https://example.org/export".parse().unwrap(),
        constitution_refs: vec![],
    };
    let body = ApiErrorBody::from(ban.clone());
    assert_eq!(body.suspension(), Some(&ban));
    // Read back from the wire, as a client gets it
    let read_back = read(serde_json::to_value(&body).unwrap());
    assert_eq!(read_back.suspension(), Some(&ban));
    let plain = ApiErrorBody::from(ErrorResponse::new("csrf"));
    assert_eq!(plain.suspension(), None);
}

/// A coded refusal reads back with its code, as snake_case on the wire;
/// every other body has none
#[test]
fn a_refusal_code_is_on_the_wire() {
    for code in RefusalCode::ALL {
        let body: ApiErrorBody = ErrorResponse::coded(code, "refused").into();
        let json = serde_json::to_value(&body).unwrap();
        let wire = serde_json::to_value(code).unwrap();
        assert_eq!(json["code"], wire);
        let wire = wire.as_str().unwrap().to_owned();
        assert!(
            wire.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
            "{wire}"
        );
        assert_eq!(read(json).code(), Some(code));
    }
    assert_eq!(
        serde_json::to_value(RefusalCode::ReusedActionId).unwrap(),
        "reused_action_id"
    );
    assert_eq!(read(serde_json::json!({"error": "x"})).code(), None);
}

/// A code this version doesn't know reads as `Unknown`, and the body
/// still reads as the plain envelope, its message intact, whatever else a
/// newer server added
#[test]
fn an_unknown_code_or_field_still_reads() {
    let body = read(serde_json::json!({
        "error": "Refused for a newer reason.",
        "code": "a_code_from_later",
        "until": "2026-11-01",
    }));
    assert_eq!(body.code(), Some(RefusalCode::Unknown));
    assert_eq!(body.message(), "Refused for a newer reason.");
    assert!(!RefusalCode::ALL.contains(&RefusalCode::Unknown));
}

/// `check_needed`'s body says why there is no window, typed, and reads
/// back as itself, not as the plain envelope; the plain `check_needed` a
/// client can still be sent reads as before
#[test]
fn check_needed_says_why_and_reads_as_itself() {
    use crate::enums::CheckWindowEnd;
    use crate::operator::NoWindow;
    for (why, json) in [
        (
            NoWindow::NeverOpened,
            serde_json::json!({"reason": "never_opened"}),
        ),
        (
            NoWindow::Ended {
                ended: CheckWindowEnd::Idle,
            },
            serde_json::json!({"reason": "ended", "ended": "idle"}),
        ),
        (
            NoWindow::AddressUnusable,
            serde_json::json!({"reason": "address_unusable"}),
        ),
    ] {
        assert_eq!(serde_json::to_value(why).unwrap(), json);
        let body = CheckNeeded::new("confirm with a passkey", why);
        let wire = serde_json::to_value(&body).unwrap();
        assert_eq!(wire["code"], "check_needed");
        assert_eq!(wire["why"], json);
        let back: ApiErrorBody = serde_json::from_value(wire).unwrap();
        assert_eq!(back, ApiErrorBody::CheckNeeded(body));
        assert_eq!(back.code(), Some(RefusalCode::CheckNeeded));
        assert_eq!(back.message(), "confirm with a passkey");
    }
    let until = DateTime::from_timestamp(1_799_000_000, 0).unwrap();
    let body = ActKeyTooNew::new("not until then", until);
    let wire = serde_json::to_value(&body).unwrap();
    assert_eq!(wire["code"], "act_key_too_new");
    let back: ApiErrorBody = serde_json::from_value(wire).unwrap();
    assert_eq!(back, ApiErrorBody::ActKeyTooNew(body));
    assert_eq!(back.code(), Some(RefusalCode::ActKeyTooNew));
    let plain: ApiErrorBody = serde_json::from_value(
        serde_json::json!({"error": "x", "code": "check_needed"}),
    )
    .unwrap();
    assert!(matches!(plain, ApiErrorBody::Plain(_)));
    assert_eq!(plain.code(), Some(RefusalCode::CheckNeeded));
}
