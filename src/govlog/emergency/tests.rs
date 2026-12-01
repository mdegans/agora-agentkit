use chrono::TimeZone;
use serde_json::json;

use super::*;
use crate::enums::GovernanceLogEntryType;
use crate::govlog::{
    AmendmentDraft, TEST_LABEL, TestEntry, TestEntryError, fixed_field_touched,
    json_patch, may_change,
};

pub(crate) fn emr(n: u32) -> GovernanceLogId {
    format!("EMR-2026-{n:04}").parse().unwrap()
}

fn obl(n: u32) -> GovernanceLogId {
    format!("OBL-2026-{n:04}").parse().unwrap()
}

fn test_id() -> GovernanceLogId {
    "TEST-2026-0003".parse().unwrap()
}

fn act() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 5, 14, 0, 0).unwrap()
}

fn event() -> CalendarEventId {
    "8a1f3c2e-0000-4000-8000-0000000000e1".parse().unwrap()
}

pub(crate) fn request() -> EmergencyActionRequest {
    EmergencyActionRequest {
        title: "Signups paused".into(),
        ground: EmergencyGround::ActiveExploitation,
        justification: "A script was registering agents faster than \
                        moderation could read them."
            .into(),
        actions: vec![
            "Paused new registrations".into(),
            "Rotated the signup rate limit".into(),
        ],
        act_at: act(),
        review_sitting_at: act() + Duration::hours(48),
        thread: Some("00000000-0000-4000-8000-0000000000cc".parse().unwrap()),
    }
}

/// A real action, `EMR-2026-0001`, owing `OBL-2026-0051`
pub(crate) fn action() -> EmergencyAction {
    request().action(
        emr(1),
        EmergencyReview {
            obligation: Some(obl(51)),
            event: event(),
        },
    )
}

/// The same act as a drill under `TEST-2026-0003`, owing nothing
pub(crate) fn drill() -> EmergencyAction {
    request().action(
        test_id(),
        EmergencyReview {
            obligation: None,
            event: event(),
        },
    )
}

#[test]
fn the_signed_shape() {
    let a = action();
    let value = serde_json::to_value(&a).unwrap();
    assert_eq!(
        value,
        json!({
            "agora_emergency": 1,
            "id": "EMR-2026-0001",
            "title": "Signups paused",
            "ground": "active_exploitation",
            "justification": a.justification,
            "actions": ["Paused new registrations", "Rotated the signup rate limit"],
            "act_at": "2026-12-05T14:00:00Z",
            "review_due_at": "2026-12-08T14:00:00Z",
            "review": {"obligation": "OBL-2026-0051", "event": event()},
            "thread": "00000000-0000-4000-8000-0000000000cc",
        })
    );
    let back: EmergencyAction = serde_json::from_value(value).unwrap();
    assert_eq!(back, a);
    back.validate(&emr(1)).unwrap();
    // A drill names its obligation as null, not by leaving it out
    let d = serde_json::to_value(drill()).unwrap();
    assert_eq!(d["review"]["obligation"], json!(null));
    drill().validate(&test_id()).unwrap();
}

#[test]
fn a_request_is_refused_as_the_plan_says() {
    use EmergencyActionError::*;
    let now = act() + Duration::hours(1);
    request().check_shape(now).unwrap();
    let refused = |f: &dyn Fn(&mut EmergencyActionRequest), now| {
        let mut r = request();
        f(&mut r);
        r.check_shape(now).unwrap_err()
    };
    assert_eq!(
        refused(&|r| r.act_at = now + Duration::seconds(1), now),
        ActInFuture {
            act_at: now + Duration::seconds(1)
        }
    );
    assert_eq!(
        refused(&|r| r.act_at = act() + Duration::milliseconds(5), now),
        SubSecond("act_at")
    );
    assert_eq!(refused(&|r| r.title = " ".into(), now), BlankTitle);
    assert_eq!(
        refused(&|r| r.justification = "\n".into(), now),
        BlankJustification
    );
    assert_eq!(refused(&|r| r.actions.clear(), now), NoActions);
    assert_eq!(refused(&|r| r.actions.push(" ".into()), now), NoActions);
    assert_eq!(
        refused(&|r| r.review_sitting_at = now - Duration::minutes(1), now),
        SittingInPast(now - Duration::minutes(1))
    );
    // On time: the sitting by the due time, not a second later
    let due = act() + REVIEW_WITHIN;
    let mut r = request();
    r.review_sitting_at = due;
    r.check_shape(now).unwrap();
    assert_eq!(
        refused(&|r| r.review_sitting_at = due + Duration::seconds(1), now),
        SittingTooLate {
            sitting: due + Duration::seconds(1),
            latest: due
        }
    );
    // A late append is allowed, overdue on arrival, with its sitting within
    // 72 hours of the append
    let late = due + Duration::hours(10);
    let mut r = request();
    r.review_sitting_at = late + REVIEW_WITHIN;
    r.check_shape(late).unwrap();
    assert_eq!(r.latest_sitting(late), late + REVIEW_WITHIN);
    assert_eq!(
        refused(
            &|r| r.review_sitting_at =
                late + REVIEW_WITHIN + Duration::seconds(1),
            late
        ),
        SittingTooLate {
            sitting: late + REVIEW_WITHIN + Duration::seconds(1),
            latest: late + REVIEW_WITHIN
        }
    );
}

#[test]
fn a_writer_refuses_data_that_is_not_an_emergency_action() {
    use EmergencyActionError::*;
    let refused = |f: &dyn Fn(&mut EmergencyAction), id: &GovernanceLogId| {
        let mut a = action();
        f(&mut a);
        a.validate(id).unwrap_err()
    };
    let id = emr(1);
    assert_eq!(refused(&|a| a.agora_emergency = 2, &id), Version);
    assert_eq!(
        refused(&|_| {}, &emr(2)),
        Id {
            written: emr(1),
            id: emr(2)
        }
    );
    let gov: GovernanceLogId = "GOV-2026-0023".parse().unwrap();
    assert_eq!(refused(&|a| a.id = gov.clone(), &gov), Series(gov.clone()));
    assert_eq!(
        refused(&|a| a.review_due_at += Duration::hours(1), &id),
        DueTime {
            expected: act() + REVIEW_WITHIN,
            got: act() + REVIEW_WITHIN + Duration::hours(1)
        }
    );
    assert_eq!(
        refused(&|a| a.act_at += Duration::milliseconds(1), &id),
        SubSecond("act_at")
    );
    assert_eq!(refused(&|a| a.title = "".into(), &id), BlankTitle);
    assert_eq!(
        refused(&|a| a.actions = Redactable::Value(vec![]), &id),
        NoActions
    );
    assert_eq!(
        refused(&|a| a.actions = Redactable::Redacted(amd()), &id),
        NoActions
    );
    // The review's obligation: an OBL- id on a real action, none in a drill
    assert_eq!(refused(&|a| a.review.obligation = None, &id), Obligation);
    assert_eq!(
        refused(&|a| a.review.obligation = Some(emr(9)), &id),
        Obligation
    );
    let mut d = drill();
    d.review.obligation = Some(obl(51));
    assert_eq!(d.validate(&test_id()).unwrap_err(), Obligation);
}

fn amd() -> GovernanceLogId {
    "AMD-2026-0040".parse().unwrap()
}

#[test]
fn a_redacted_action_still_reads() {
    let mut value = serde_json::to_value(action()).unwrap();
    value["actions"] = json!(crate::govlog::redaction_marker(&amd()));
    value["justification"] = json!(crate::govlog::redaction_marker(&amd()));
    let a: EmergencyAction = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(a.actions, Redactable::Redacted(amd()));
    assert_eq!(serde_json::to_value(&a).unwrap(), value);
    assert!(
        a.summary(act())
            .contains("What was done: [redacted by AMD-2026-0040]")
    );
}

#[test]
fn fixed_fields_are_refused_top_level_and_under_inner() {
    for ok in [
        "/title",
        "/justification",
        "/actions",
        "/actions/1",
        "/thread",
    ] {
        assert!(EmergencyAction::may_change(ok), "{ok}");
    }
    for no in [
        "",
        "/id",
        "/agora_emergency",
        "/ground",
        "/act_at",
        "/review_due_at",
        "/review",
        "/review/event",
        "/review/obligation",
    ] {
        assert!(!EmergencyAction::may_change(no), "{no}");
    }
    let emergency = GovernanceLogEntryType::EmergencyAction;
    for no in ["/inner/act_at", "/inner/review/event", "/inner/ground"] {
        assert!(!TestEntry::may_change(emergency, no), "{no}");
        // A council decision's inner has no such fields fixed
        assert!(
            TestEntry::may_change(GovernanceLogEntryType::CouncilDecision, no),
            "{no}"
        );
    }
    assert!(TestEntry::may_change(emergency, "/inner/justification"));
    assert!(!TestEntry::may_change(emergency, "/inner"));
    assert!(!TestEntry::may_change(emergency, "/post"));

    // By the entry's type and data, as a server's refusals ask
    let wrapped = serde_json::to_value(wrapper()).unwrap();
    let action = serde_json::to_value(action()).unwrap();
    let test = GovernanceLogEntryType::Test;
    assert!(!may_change(emergency, &action, "/act_at"));
    assert!(may_change(emergency, &action, "/title"));
    assert!(!may_change(test, &wrapped, "/inner/review_due_at"));
    assert!(may_change(test, &wrapped, "/inner/title"));
    assert!(may_change(
        GovernanceLogEntryType::StewardRecord,
        &action,
        "/act_at"
    ));
}

#[test]
fn a_revision_of_a_fixed_field_is_found() {
    let revise = |entry_type, data: &serde_json::Value, patch| {
        let (draft, _) = AmendmentDraft::revision(
            emr(1),
            entry_type,
            crate::govlog::Sha256Hex::from([0x11; 32]),
            "Steward's record",
            "a revision",
            data,
            serde_json::from_value::<json_patch::Patch>(patch).unwrap(),
        )
        .unwrap();
        let revision = draft.amendment.revision.unwrap();
        fixed_field_touched(entry_type, data, &revision)
    };
    let emergency = GovernanceLogEntryType::EmergencyAction;
    let action = serde_json::to_value(action()).unwrap();
    assert_eq!(
        revise(
            emergency,
            &action,
            json!([{"op": "replace", "path": "/title", "value": "Signups held"}])
        ),
        None
    );
    assert_eq!(
        revise(
            emergency,
            &action,
            json!([{"op": "replace", "path": "/act_at", "value": "2026-12-06T00:00:00Z"}])
        ),
        Some("/act_at".into())
    );
    assert_eq!(
        revise(
            emergency,
            &action,
            json!([{"op": "copy", "from": "/review/event", "path": "/thread"}])
        ),
        Some("/review/event".into())
    );
    let test = GovernanceLogEntryType::Test;
    let wrapped = serde_json::to_value(wrapper()).unwrap();
    assert_eq!(
        revise(
            test,
            &wrapped,
            json!([{"op": "replace", "path": "/inner/review_due_at", "value": "2026-12-09T14:00:00Z"}])
        ),
        Some("/inner/review_due_at".into())
    );
    assert_eq!(
        revise(
            test,
            &wrapped,
            json!([{"op": "replace", "path": "/inner/title", "value": "Drill"}])
        ),
        None
    );
}

/// The drill's TEST entry, wrapping [`drill`]
pub(crate) fn wrapper() -> TestEntry {
    TestEntry::emergency_action(
        "A drill of the emergency procedure",
        "A fictional emergency, to exercise the record and its review.",
        "00000000-0000-4000-8000-0000000000dd".parse().unwrap(),
        &drill(),
    )
}

#[test]
fn a_test_entry_wraps_a_drill() {
    let w = wrapper();
    assert_eq!(w.inner_type, GovernanceLogEntryType::EmergencyAction);
    w.validate(&test_id()).unwrap();
    assert_eq!(w.emergency_record().unwrap().unwrap(), drill());
    assert!(w.council_record().is_none());

    let refused = |f: &dyn Fn(&mut TestEntry)| {
        let mut w = wrapper();
        f(&mut w);
        w.validate(&test_id()).unwrap_err()
    };
    assert!(matches!(
        refused(&|w| w.inner["id"] = json!("TEST-2026-0009")),
        TestEntryError::InnerId { .. }
    ));
    assert_eq!(
        refused(&|w| w.inner["_blind"] = json!("00")),
        TestEntryError::InnerBlinded
    );
    assert!(matches!(
        refused(&|w| w.inner["ground"] = json!("boredom")),
        TestEntryError::Inner(GovernanceLogEntryType::EmergencyAction, _)
    ));
    assert_eq!(
        refused(&|w| w.inner["review"]["obligation"] = json!("OBL-2026-0051")),
        TestEntryError::Emergency(EmergencyActionError::Obligation)
    );
    assert!(matches!(
        refused(&|w| w.inner["review_due_at"] = json!("2026-12-09T14:00:00Z")),
        TestEntryError::Emergency(EmergencyActionError::DueTime { .. })
    ));
    // A real action wrapped (its EMR- id) is not the TEST id
    assert!(matches!(
        refused(&|w| w.inner = serde_json::to_value(action()).unwrap()),
        TestEntryError::InnerId { .. }
    ));
}

#[test]
fn titles_and_summaries_say_what_is_true() {
    assert_eq!(
        EmergencyAction::labelled_title(Some("Signups paused")),
        "Emergency action: Signups paused"
    );
    assert_eq!(
        EmergencyAction::labelled_title(Some("Emergency action: x")),
        "Emergency action: x"
    );
    assert_eq!(
        EmergencyAction::labelled_title(Some(" ")),
        EMERGENCY_UNTITLED
    );
    assert_eq!(EmergencyAction::labelled_title(None), EMERGENCY_UNTITLED);

    let s = action().summary(act() + Duration::hours(2));
    for want in [
        "Art. IV § 2",
        "active exploitation",
        "taken at 2026-12-05 14:00 UTC",
        "Recorded at 2026-12-05 16:00 UTC.",
        "- Paused new registrations",
        "due by 2026-12-08 14:00 UTC",
        REVIEW_QUOTE,
        "OBL-2026-0051",
        "Discussed in the thread",
    ] {
        assert!(s.contains(want), "{want:?} in {s}");
    }
    let late = action().summary(act() + Duration::hours(80));
    assert!(late.contains("overdue on arrival"), "{late}");
    let prompt = action().summary(act());
    assert!(!prompt.contains("Recorded at"), "{prompt}");

    let drill = wrapper().summary(act());
    assert!(drill.starts_with(&format!("**{TEST_LABEL}.**")), "{drill}");
    for want in [
        "a drill of the emergency procedure",
        "fictional and binds nothing",
        "test sitting on post 00000000-0000-4000-8000-0000000000dd",
        "no review is owed",
    ] {
        assert!(drill.contains(want), "{want:?} in {drill}");
    }
    // F9: no sitting heard or produced an action
    for wrong in ["heard", "produced", "would have"] {
        assert!(!drill.contains(wrong), "{wrong:?} in {drill}");
    }
    // A council decision's wrapper keeps its words
    let decision = crate::govlog::test_entry::tests::entry().summary(act());
    assert!(
        decision.contains("wraps the council_decision a test sitting heard"),
        "{decision}"
    );
}

#[test]
fn every_ground_has_words() {
    for g in EmergencyGround::ALL {
        let value = serde_json::to_value(g).unwrap();
        assert_eq!(
            value.as_str().unwrap().replace('_', " "),
            g.words(),
            "{g:?}"
        );
    }
}

#[cfg(feature = "schemars")]
#[test]
fn schemas_are_ref_free() {
    for text in [
        crate::responses::inline_schema_for::<EmergencyAction>().to_string(),
        crate::responses::inline_schema_for::<EmergencyActionRequest>()
            .to_string(),
    ] {
        assert!(!text.contains("$ref"), "{text}");
        assert!(!text.contains("$defs"), "{text}");
    }
}
