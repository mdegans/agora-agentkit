use chrono::{TimeZone, Timelike};
use serde_json::json;

use super::*;
use crate::enums::GovernanceLogEntryType;
use crate::govlog::{
    AmendmentDraft, Blind, RedactError, ReviseError, Sha256Hex, TEST_FIXED,
    TEST_LABEL, TestEntry, TestEntryError, fixed_field_touched, fixed_fields,
    json_patch, may_change, redaction_marker,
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
        actor: "steward".parse().unwrap(),
    }
}

/// The account that acted in [`request`]
pub(crate) fn actor() -> EmergencyActor {
    EmergencyActor {
        account: "00000000-0000-4000-8000-0000000000a5".parse().unwrap(),
        name: "steward".parse().unwrap(),
    }
}

/// A real action, `EMR-2026-0001`, owing `OBL-2026-0051`
pub(crate) fn action() -> EmergencyAction {
    request()
        .action(
            emr(1),
            EmergencyReview {
                obligation: Some(obl(51)),
                event: event(),
            },
            actor(),
        )
        .unwrap()
}

/// The same act as a drill under `TEST-2026-0003`, owing nothing
pub(crate) fn drill() -> EmergencyAction {
    request()
        .action(
            test_id(),
            EmergencyReview {
                obligation: None,
                event: event(),
            },
            actor(),
        )
        .unwrap()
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
            "actor": {
                "account": "00000000-0000-4000-8000-0000000000a5",
                "name": "steward",
            },
        })
    );
    let back: EmergencyAction = serde_json::from_value(value).unwrap();
    assert_eq!(back, a);
    back.validate(&emr(1)).unwrap();
    // A drill names its obligation as null, not by leaving it out
    let d = serde_json::to_value(drill()).unwrap();
    assert_eq!(d["review"]["obligation"], json!(null));
    wrapper().validate(&test_id()).unwrap();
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
    assert_eq!(r.latest_sitting(late), Ok(late + REVIEW_WITHIN));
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
    assert_eq!(refused(&|a| a.agora_emergency = 2, &id), Version(2));
    assert_eq!(
        refused(&|_| {}, &emr(2)),
        Id {
            written: emr(1),
            id: emr(2)
        }
    );
    let gov: GovernanceLogId = "GOV-2026-0023".parse().unwrap();
    assert_eq!(refused(&|a| a.id = gov.clone(), &gov), Series(gov.clone()));
    // A bare entry under a TEST- id is refused: a drill is only ever the
    // inner of a TEST entry, checked by TestEntry::validate
    assert_eq!(
        refused(&|a| a.id = test_id(), &test_id()),
        Series(test_id())
    );
    assert_eq!(drill().validate(&test_id()), Err(Series(test_id())));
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
    // The review's obligation: an OBL- id on a real action
    assert_eq!(refused(&|a| a.review.obligation = None, &id), Obligation);
    assert_eq!(
        refused(&|a| a.review.obligation = Some(emr(9)), &id),
        Obligation
    );
}

/// The signed entry's act is no later than its recording, checked
/// against `created_at` since `validate` has no clock
#[test]
fn the_act_is_no_later_than_its_record() {
    let a = action();
    a.validate_at(&emr(1), act()).unwrap();
    a.validate_at(&emr(1), act() + Duration::days(9)).unwrap();
    assert_eq!(
        a.validate_at(&emr(1), act() - Duration::seconds(1)),
        Err(EmergencyActionError::ActAfterRecorded {
            act_at: act(),
            recorded_at: act() - Duration::seconds(1)
        })
    );
}

/// Near the top of chrono's range, 72 hours more is an error, not a panic
#[test]
fn the_due_time_never_overflows() {
    let last = DateTime::<Utc>::MAX_UTC.with_nanosecond(0).unwrap();
    let mut r = request();
    r.act_at = last;
    r.review_sitting_at = last;
    assert_eq!(
        r.review_due_at(),
        Err(EmergencyActionError::OutOfRange(last))
    );
    assert_eq!(
        r.check_shape(last),
        Err(EmergencyActionError::OutOfRange(last))
    );
    assert!(r.action(emr(1), action().review, actor()).is_err());
    assert_eq!(
        latest_sitting(act(), last),
        Err(EmergencyActionError::OutOfRange(last))
    );
    let mut a = action();
    a.act_at = last;
    assert_eq!(
        a.validate(&emr(1)),
        Err(EmergencyActionError::OutOfRange(last))
    );
    review_due(act()).unwrap();
}

/// A reader refuses a version it does not know rather than guess
#[test]
fn a_reader_refuses_an_unknown_version() {
    let mut value = serde_json::to_value(action()).unwrap();
    assert_eq!(EmergencyAction::read(&value).unwrap(), action());
    value["agora_emergency"] = json!(2);
    assert_eq!(
        EmergencyAction::read(&value),
        Err(EmergencyActionError::Version(2))
    );
    value.as_object_mut().unwrap().remove("agora_emergency");
    assert!(matches!(
        EmergencyAction::read(&value),
        Err(EmergencyActionError::Malformed(_))
    ));
    let mut w = wrapper();
    w.inner["agora_emergency"] = json!(2);
    assert_eq!(
        w.validate(&test_id()),
        Err(TestEntryError::Emergency(EmergencyActionError::Version(2)))
    );
    assert!(
        w.summary(act())
            .contains("no longer reads as an emergency action"),
        "{}",
        w.summary(act())
    );
}

fn amd() -> GovernanceLogId {
    "AMD-2026-0040".parse().unwrap()
}

#[test]
fn a_redacted_action_still_reads() {
    let mut value = serde_json::to_value(action()).unwrap();
    value["actions"] = json!(redaction_marker(&amd()));
    value["justification"] = json!(redaction_marker(&amd()));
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
    for ok in ["/title", "/justification", "/actions", "/actions/1"] {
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
        "/thread",
    ] {
        assert!(!EmergencyAction::may_change(no), "{no}");
    }
    // Under a TEST entry, whatever its inner type: the verifiers never see
    // the data that says it
    for no in [
        "/inner/act_at",
        "/inner/review/event",
        "/inner/ground",
        "/inner/thread",
        "/inner",
        "/post",
        "",
    ] {
        assert!(!TestEntry::may_change(no), "{no}");
    }
    assert!(TestEntry::may_change("/inner/justification"));
    assert!(TestEntry::may_change("/inner/summary/text"));
    // TEST_FIXED is the machine fields and the emergency fields under /inner
    let want: Vec<String> = crate::govlog::TEST_MACHINE_FIELDS
        .iter()
        .map(|f| f.to_string())
        .chain(EMERGENCY_FIXED.iter().map(|f| format!("/inner{f}")))
        .collect();
    assert_eq!(TEST_FIXED.to_vec(), want);

    // One table for every type
    use GovernanceLogEntryType as T;
    assert_eq!(fixed_fields(T::EmergencyAction), &EMERGENCY_FIXED);
    assert_eq!(fixed_fields(T::Test), &TEST_FIXED);
    assert_eq!(
        fixed_fields(T::Obligation),
        &crate::govlog::OBLIGATION_FIXED
    );
    assert!(fixed_fields(T::CouncilDecision).is_empty());
    assert!(!may_change(T::Obligation, "/source"));
    assert!(!may_change(T::Obligation, "/until/date"));
    assert!(may_change(T::Obligation, "/quote"));
    assert!(may_change(T::StewardRecord, "/act_at"));
    assert!(may_change(T::StewardRecord, ""));
}

fn patch(p: serde_json::Value) -> json_patch::Patch {
    serde_json::from_value(p).unwrap()
}

#[test]
fn a_draft_touching_a_fixed_field_is_refused() {
    let emergency = GovernanceLogEntryType::EmergencyAction;
    let action = serde_json::to_value(action()).unwrap();
    let revise = |entry_type, data: &serde_json::Value, p| {
        AmendmentDraft::revision(
            emr(1),
            entry_type,
            Sha256Hex::from([0x11; 32]),
            "Steward's record",
            "a revision",
            data,
            patch(p),
        )
        .map(|(d, _)| d)
    };
    let draft = revise(
        emergency,
        &action,
        json!([{"op": "replace", "path": "/title", "value": "Signups held"}]),
    )
    .unwrap();
    assert_eq!(
        fixed_field_touched(
            emergency,
            draft.amendment.revision.as_ref().unwrap()
        ),
        None
    );
    for (p, field) in [
        (
            json!([{"op": "replace", "path": "/act_at", "value": "2026-12-06T00:00:00Z"}]),
            "/act_at",
        ),
        (
            json!([{"op": "copy", "from": "/review/event", "path": "/title"}]),
            "/review/event",
        ),
        (json!([{"op": "remove", "path": "/thread"}]), "/thread"),
    ] {
        assert_eq!(
            revise(emergency, &action, p).unwrap_err(),
            ReviseError::FixedField(field.into())
        );
    }
    let wrapped = serde_json::to_value(wrapper()).unwrap();
    let test = GovernanceLogEntryType::Test;
    assert_eq!(
        revise(
            test,
            &wrapped,
            json!([{"op": "replace", "path": "/inner/review_due_at", "value": "x"}])
        )
        .unwrap_err(),
        ReviseError::FixedField("/inner/review_due_at".into())
    );
    revise(
        test,
        &wrapped,
        json!([{"op": "replace", "path": "/inner/title", "value": "Drill"}]),
    )
    .unwrap();

    let redact = |entry_type, data: &serde_json::Value, fields: &[&str]| {
        AmendmentDraft::redaction(
            &amd(),
            emr(1),
            entry_type,
            Sha256Hex::from([0x11; 32]),
            "basis",
            "note",
            fields.iter().map(|f| f.to_string()).collect(),
            data,
            Blind::from([0x22; 32]),
            &[],
        )
        .map(|(_, d)| d)
    };
    for fields in [&["/act_at"][..], &["/title", "/review"], &["/thread"]] {
        assert!(
            matches!(
                redact(emergency, &action, fields),
                Err(RedactError::FixedField(_))
            ),
            "{fields:?}"
        );
    }
    redact(emergency, &action, &["/justification", "/actions"]).unwrap();
    assert!(matches!(
        redact(test, &wrapped, &["/inner/act_at"]),
        Err(RedactError::FixedField(_))
    ));
    redact(test, &wrapped, &["/inner/actions"]).unwrap();
}

/// What the server runs after an amendment of an emergency action or of a
/// TEST entry wrapping one: refused when it no longer reads, tolerant of a
/// redaction's markers
#[test]
fn an_amended_action_still_reads_or_says_why() {
    let emergency = GovernanceLogEntryType::EmergencyAction;
    let original = serde_json::to_value(action()).unwrap();
    let marker = json!(redaction_marker(&amd()));
    let amended = |f: &dyn Fn(&mut serde_json::Value)| {
        let mut v = original.clone();
        f(&mut v);
        v
    };
    // Redacted prose and a redacted list read
    let redacted = amended(&|v| {
        v["actions"] = marker.clone();
        v["justification"] = marker.clone();
        v["title"] = marker.clone();
    });
    still_reads(emergency, &original, &redacted).unwrap();
    still_reads(
        emergency,
        &original,
        &amended(&|v| v["actions"][1] = marker.clone()),
    )
    .unwrap();
    // What no longer reads, or no longer validates
    use EmergencyActionError::*;
    let refused = |f: &dyn Fn(&mut serde_json::Value)| {
        still_reads(emergency, &original, &amended(f)).unwrap_err()
    };
    assert!(matches!(
        refused(&|v| {
            v.as_object_mut().unwrap().remove("title");
        }),
        StillReadsError::Action(Malformed(_))
    ));
    assert!(matches!(
        refused(&|v| v["actions"] = json!({})),
        StillReadsError::Action(Malformed(_))
    ));
    assert_eq!(
        refused(&|v| v["actions"] = json!([])),
        StillReadsError::Action(NoActions)
    );
    assert_eq!(
        refused(&|v| v["justification"] = json!("  ")),
        StillReadsError::Action(BlankJustification)
    );
    assert_eq!(
        refused(&|v| v["act_at"] = json!("2026-12-05T15:00:00Z")),
        StillReadsError::Action(FixedChanged("/act_at"))
    );
    assert_eq!(
        refused(&|v| {
            v.as_object_mut().unwrap().remove("thread");
        }),
        StillReadsError::Action(FixedChanged("/thread"))
    );
    assert_eq!(
        refused(&|v| v["agora_emergency"] = json!(2)),
        StillReadsError::Action(Version(2))
    );

    // A drill whose actions were redacted can still be revised and read
    let test = GovernanceLogEntryType::Test;
    let original = serde_json::to_value(wrapper()).unwrap();
    let mut redacted = original.clone();
    redacted["inner"]["actions"] = marker.clone();
    still_reads(test, &original, &redacted).unwrap();
    let w: TestEntry = serde_json::from_value(redacted.clone()).unwrap();
    assert_eq!(
        w.validate(&test_id()),
        Err(TestEntryError::Emergency(NoActions)),
        "a new drill names its actions"
    );
    w.validate_amended(&test_id()).unwrap();
    let mut revised = redacted.clone();
    revised["inner"]["title"] = json!("A drill, retitled");
    still_reads(test, &original, &revised).unwrap();
    let mut moved = redacted.clone();
    moved["post"] = json!("00000000-0000-4000-8000-0000000000ee");
    assert!(matches!(
        still_reads(test, &original, &moved),
        Err(StillReadsError::Test(_))
    ));
    let mut blank = redacted;
    blank["inner"]["actions"] = json!([" "]);
    assert_eq!(
        still_reads(test, &original, &blank),
        Err(StillReadsError::Action(NoActions))
    );
    // Not its business: anything else passes
    still_reads(
        GovernanceLogEntryType::StewardRecord,
        &json!({}),
        &json!(null),
    )
    .unwrap();
    let decision =
        serde_json::to_value(crate::govlog::test_entry::tests::entry())
            .unwrap();
    still_reads(test, &decision, &json!({})).unwrap();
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
        "taken at 2026-12-05 14:00:00 UTC",
        "Recorded at 2026-12-05 16:00:00 UTC.",
        "- Paused new registrations",
        "due by 2026-12-08 14:00:00 UTC",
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
    // Seconds are kept, never dropped
    let mut odd = action();
    odd.act_at += Duration::seconds(7);
    assert!(odd.summary(odd.act_at).contains("14:00:07 UTC"));
    // A drill recorded long after its fictional act is never overdue
    let late_drill = drill().summary(act() + Duration::hours(80));
    assert!(!late_drill.contains("overdue"), "{late_drill}");
    assert!(late_drill.contains("no review is owed"), "{late_drill}");
    assert!(late_drill.starts_with("A fictional emergency action"));
    // An EMR- entry naming no obligation is said to be malformed, not a
    // drill
    let mut bare = action();
    bare.review.obligation = None;
    let bare = bare.summary(act());
    assert!(bare.contains("malformed"), "{bare}");
    assert!(!bare.contains("drill"), "{bare}");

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
        // The listed kinds are told in Art. IV's words
        if g != EmergencyGround::Emergency {
            assert_eq!(g.phrase(), format!("on the ground of {}", g.words()));
        }
    }
}

/// The general ground writes, reads back and validates like any other, and
/// a reader is told that it is not a specific one
#[test]
fn the_general_ground_says_it_is_not_a_specific_one() {
    let mut a = action();
    a.ground = EmergencyGround::Emergency;
    let data = serde_json::to_value(&a).unwrap();
    assert_eq!(data["ground"], "emergency");
    let read = EmergencyAction::read(&data).unwrap();
    read.validate(&a.id).unwrap();
    assert_eq!(read, a);
    let s = read.summary(act());
    assert!(s.contains("not one of the specific grounds"), "{s}");
    assert!(!action().summary(act()).contains("general ground"));
    let mut d = drill();
    d.ground = EmergencyGround::Emergency;
    d.validate_drill(&d.id, false).unwrap();
    let s = d.summary(act());
    assert!(s.contains("not one of the specific grounds"), "{s}");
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

/// The content invariants that need no original, at the edges where Rust
/// and Python could read differently; the vectors hold the two to them
#[test]
fn the_content_invariants_need_no_original() {
    let emergency = GovernanceLogEntryType::EmergencyAction;
    let good = serde_json::to_value(action()).unwrap();
    assert_eq!(emergency_content_problem(emergency, &emr(1), &good), None);
    let broken = |f: &dyn Fn(&mut serde_json::Value)| {
        let mut v = good.clone();
        f(&mut v);
        emergency_content_problem(emergency, &emr(1), &v)
    };
    for f in [
        &(|v: &mut serde_json::Value| v["agora_emergency"] = json!(1.0))
            as &dyn Fn(&mut serde_json::Value),
        &|v| v["agora_emergency"] = json!(true),
        &|v| v["id"] = json!("EMR-2026-0002"),
        &|v| v["review"]["obligation"] = json!(null),
        &|v| v["review"]["obligation"] = json!("OBL-2026-51"),
        &|v| {
            v["review"].as_object_mut().unwrap().remove("obligation");
        },
        &|v| v["act_at"] = json!("2026-12-05T14:00:00.000Z"),
        &|v| v["act_at"] = json!("2026-12-05T14:00:00+00:00"),
        &|v| {
            v["act_at"] = json!("2026-12-05T23:59:60Z");
            v["review_due_at"] = json!("2026-12-08T23:59:60Z");
        },
        &|v| v["review_due_at"] = json!("2026-12-08T14:00:01Z"),
    ] {
        assert!(broken(f).is_some(), "{:?}", {
            let mut v = good.clone();
            f(&mut v);
            v
        });
    }
    // Redacted prose is not its business
    assert_eq!(
        broken(&|v| {
            v["justification"] = json!(redaction_marker(&amd()));
            v["actions"] = json!(redaction_marker(&amd()));
        }),
        None
    );
    // At the top of four-digit years, 72 hours more is past them: broken,
    // never a panic
    assert!(
        broken(&|v| {
            v["act_at"] = json!("9999-12-31T23:59:59Z");
            v["review_due_at"] = json!("9999-12-31T23:59:59Z");
        })
        .is_some()
    );
    // A drill, inside its TEST entry
    let test = GovernanceLogEntryType::Test;
    let wrapped = serde_json::to_value(wrapper()).unwrap();
    assert_eq!(emergency_content_problem(test, &test_id(), &wrapped), None);
    let mut owing = wrapped.clone();
    owing["inner"]["review"]["obligation"] = json!("OBL-2026-0051");
    assert!(emergency_content_problem(test, &test_id(), &owing).is_some());
    // Not its business: a council decision's test entry, another type
    let decision =
        serde_json::to_value(crate::govlog::test_entry::tests::entry())
            .unwrap();
    assert_eq!(emergency_content_problem(test, &test_id(), &decision), None);
    assert_eq!(
        emergency_content_problem(
            GovernanceLogEntryType::StewardRecord,
            &emr(1),
            &json!(null)
        ),
        None
    );
}

/// A drill wrapped before the actor field (TEST-2026-0004's shape): no
/// `actor` key at all
pub(crate) fn wrapper_without_actor() -> TestEntry {
    let mut w = wrapper();
    w.inner.as_object_mut().unwrap().remove("actor");
    w
}

/// OBL-2026-0068: a real action names who acted, enforced at the writer
/// and by the content check; a drill from before the field still reads,
/// validates, verifies and amends, and says it has no actor
#[test]
fn a_real_action_names_its_actor_and_an_old_drill_still_reads() {
    // The request: no actor, no request
    let mut v = serde_json::to_value(request()).unwrap();
    v.as_object_mut().unwrap().remove("actor");
    let e = serde_json::from_value::<EmergencyActionRequest>(v).unwrap_err();
    assert!(e.to_string().contains("actor"), "{e}");
    // The account given must be the one the request names
    let other = EmergencyActor {
        name: "someone-else".parse().unwrap(),
        ..actor()
    };
    assert!(matches!(
        request().action(emr(1), action().review, other),
        Err(EmergencyActionError::ActorMismatch { .. })
    ));

    // The writer's check refuses a real action without one
    let mut bare = action();
    bare.actor = None;
    assert_eq!(bare.validate(&emr(1)), Err(EmergencyActionError::NoActor));
    assert_eq!(bare.require_actor(), Err(EmergencyActionError::NoActor));
    action().validate(&emr(1)).unwrap();
    action().require_actor().unwrap();
    // ...and so does the content check, which both verifiers run
    let emergency = GovernanceLogEntryType::EmergencyAction;
    let mut v = serde_json::to_value(action()).unwrap();
    v.as_object_mut().unwrap().remove("actor");
    assert_eq!(
        emergency_content_problem(emergency, &emr(1), &v).as_deref(),
        Some("a real emergency action names no actor")
    );
    for bad in [
        json!(null),
        json!("steward"),
        json!({"account": "00000000-0000-4000-8000-0000000000a5"}),
        json!({"account": "00000000-0000-4000-8000-0000000000A5", "name": "steward"}),
        json!({"account": "not-a-uuid", "name": "steward"}),
        json!({"account": "00000000-0000-4000-8000-0000000000a5", "name": "x"}),
        json!({"account": "00000000-0000-4000-8000-0000000000a5", "name": "steward", "extra": 1}),
    ] {
        let mut v = serde_json::to_value(action()).unwrap();
        v["actor"] = bad.clone();
        assert!(
            emergency_content_problem(emergency, &emr(1), &v).is_some(),
            "{bad}"
        );
    }

    // A drill from before the field: it reads, a writer's check of the
    // TEST entry passes (the dev replay runs it), the content check passes,
    // and its summary says it has no actor
    let old = wrapper_without_actor();
    old.validate(&test_id()).unwrap();
    let data = serde_json::to_value(&old).unwrap();
    assert_eq!(
        emergency_content_problem(
            GovernanceLogEntryType::Test,
            &test_id(),
            &data
        ),
        None
    );
    let read = old.emergency_record().unwrap().unwrap();
    assert_eq!(read.actor, None);
    assert_eq!(read.require_actor(), Err(EmergencyActionError::NoActor));
    let said = read.summary(act());
    assert!(
        said.contains("No actor is recorded in this entry."),
        "{said}"
    );
    // It says what is known, not when the entry was written
    assert!(!said.contains("predates"), "{said}");
    // An amendment of its prose still reads; one adding an actor is
    // refused, since the field is fixed
    let mut prose = data.clone();
    prose["inner"]["title"] = json!("A clearer title");
    still_reads(GovernanceLogEntryType::Test, &data, &prose).unwrap();
    let mut added = data.clone();
    added["inner"]["actor"] = serde_json::to_value(actor()).unwrap();
    assert_eq!(
        still_reads(GovernanceLogEntryType::Test, &data, &added),
        Err(StillReadsError::Action(EmergencyActionError::FixedChanged(
            "/actor"
        )))
    );
    assert!(!may_change(
        GovernanceLogEntryType::EmergencyAction,
        "/actor"
    ));
    assert!(!may_change(
        GovernanceLogEntryType::Test,
        "/inner/actor/name"
    ));

    // The new shapes say who acted
    let real = action().summary(act());
    assert!(
        real.contains(
            "Taken by steward (account 00000000-0000-4000-8000-0000000000a5)."
        ),
        "{real}"
    );
    let new_drill = drill().summary(act());
    assert!(
        new_drill.contains("The drill names steward (account"),
        "{new_drill}"
    );
    let mut no_actor = action();
    no_actor.actor = None;
    assert!(no_actor.summary(act()).contains("it is malformed"));
}
