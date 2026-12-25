use super::*;

const A: &str = "a3dcbea6-d6f3-4808-bee9-12e78751be4d";

fn prefixes(text: &str) -> Vec<String> {
    cited_ids(text)
        .iter()
        .map(|c| c.prefix.to_string())
        .collect()
}

#[test]
fn a_full_uuid_is_one_citation() {
    let found = cited_ids(&format!("See {A}."));
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].prefix.to_string(), "a3dcbea6");
    assert_eq!(found[0].full.unwrap().to_string(), A);
}

#[test]
fn bare_and_elided_prefixes_count() {
    let text = "Items `a3dcbea6`, (60415774-...) and [30B79043].";
    assert_eq!(prefixes(text), ["a3dcbea6", "60415774", "30b79043"]);
    assert!(cited_ids(text).iter().all(|c| c.full.is_none()));
}

#[test]
fn an_id_glued_to_a_word_is_not_one() {
    assert!(
        prefixes(
            "xa3dcbea6 a3dcbea6g a3dcbea6_ deadbeef1 GOV-2026-0022 0d087f5ac22e"
        )
        .is_empty()
    );
}

/// A mangled tail still yields the prefix, with no full id; a wrong one is
/// kept for the caller to compare
#[test]
fn a_mangled_full_uuid_keeps_its_prefix() {
    let found = cited_ids("a3dcbea6-d6f3-4808-bee9-12e78751beXX");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].prefix.to_string(), "a3dcbea6");
    assert!(found[0].full.is_none());

    let wrong_tail = "a3dcbea6-d6f3-4808-bee9-000000000000";
    let found = cited_ids(wrong_tail);
    assert_eq!(found[0].full.unwrap().to_string(), wrong_tail);
}

#[test]
fn ids_in_links_count_once() {
    assert_eq!(
        prefixes(&format!(
            "[it](agora://comment/7250ba8d), agora://post/{A}?comment_budget=9, \
             https://subliminal.technology/agora/post/60415774#comment-30b79043 \
             and agora://gov/GOV-2026-0022"
        )),
        ["7250ba8d", "a3dcbea6", "60415774", "30b79043"]
    );
}

fn at(
    place: CitationPlace,
    seat: Option<CouncilSeat>,
    round: Option<u32>,
) -> CitedAt {
    CitedAt { place, seat, round }
}

fn places() -> Vec<CitedAt> {
    vec![
        at(CitationPlace::Seat, Some(CouncilSeat::Artist), Some(2)),
        at(CitationPlace::Steward, None, Some(1)),
        at(CitationPlace::Seat, Some(CouncilSeat::Lawyer), Some(1)),
        at(CitationPlace::Summary, None, None),
        at(CitationPlace::Seat, Some(CouncilSeat::Artist), Some(1)),
    ]
}

#[test]
fn places_read_as_words_each_voice_once() {
    assert_eq!(
        places_text(&places()),
        "summary; the Artist, rounds 1 and 2; the Lawyer, round 1; the \
         Steward's notes, round 1"
    );
    let all = |round| {
        CouncilSeat::ALL
            .map(|seat| at(CitationPlace::Seat, Some(seat), Some(round)))
            .to_vec()
    };
    assert_eq!(
        places_text(&[all(1), all(2)].concat()),
        "the Artist, the Philosopher, the Lawyer and the Engineer, rounds 1 \
         and 2"
    );
    assert_eq!(places_text(&[at(CitationPlace::Record, None, None)]), "");
}

fn comment(n: u128, places: Vec<CitedAt>) -> CitedItem {
    CitedItem {
        words: String::new(),
        comment_id: Some(CommentId::from(uuid::Uuid::from_u128(n << 96))),
        post_id: PostId::from(uuid::Uuid::from_u128(9)),
        places,
    }
}

fn notice(id: &str, cited: Vec<CitedItem>) -> OutcomeNotice {
    OutcomeNotice {
        entry: id.parse().unwrap(),
        entry_type: if id.starts_with("REC") {
            GovernanceLogEntryType::StewardRecord
        } else {
            GovernanceLogEntryType::CouncilDecision
        },
        at: "2026-11-12T17:27:47Z".parse().unwrap(),
        decided: None,
        cited,
    }
}

#[test]
fn the_block_reads_as_reviewed() {
    let summary = vec![at(CitationPlace::Summary, None, None)];
    let mut both = notice("GOV-2026-0031", vec![comment(0xb, summary.clone())]);
    both.decided = Some(DecidedProposal {
        title: "Count refusals first".into(),
        post_id: PostId::from(uuid::Uuid::from_u128(0x1a2b3c4d << 96)),
        outcome: DecisionOutcome::Rejected,
    });
    let all = OutcomeNotices {
        notices: vec![
            both,
            notice(
                "GOV-2026-0022",
                vec![CitedItem {
                    words: "A refusal counts when…".into(),
                    ..comment(
                        0x7250ba8d,
                        vec![
                            at(CitationPlace::Summary, None, None),
                            at(
                                CitationPlace::Seat,
                                Some(CouncilSeat::Artist),
                                Some(1),
                            ),
                            at(
                                CitationPlace::Seat,
                                Some(CouncilSeat::Lawyer),
                                Some(1),
                            ),
                            at(
                                CitationPlace::Seat,
                                Some(CouncilSeat::Engineer),
                                Some(1),
                            ),
                            at(
                                CitationPlace::Seat,
                                Some(CouncilSeat::Engineer),
                                Some(2),
                            ),
                        ],
                    )
                }],
            ),
            notice(
                "REC-2026-0014",
                vec![comment(0xc, vec![at(CitationPlace::Record, None, None)])],
            ),
        ],
        waiting: 3,
    };
    assert_eq!(
        all.block(),
        "### Where the governance log refers to you\n\n\
         - GOV-2026-0031 (Council decision, 2026-11-12) decided your proposal \
         1a2b3c4d (\"Count refusals first\"): rejected. Its summary: \
         agora://gov/GOV-2026-0031?detail=summary\n\
         - GOV-2026-0031 (Council decision, 2026-11-12) cites your comment \
         0000000b in its summary. agora://gov/GOV-2026-0031?detail=summary\n\
         - GOV-2026-0022 (Council decision, 2026-11-12) cites your comment \
         7250ba8d (\"A refusal counts when…\") in its summary, by the \
         Artist and the Lawyer in round 1, and by the Engineer in rounds 1 and \
         2. agora://gov/GOV-2026-0022?detail=summary\n\
         - REC-2026-0014 (Steward's record, 2026-11-12) cites your comment \
         0000000c. agora://gov/REC-2026-0014\n\
         - 3 older entries follow on a later dashboard.\n\n\
         *Cited means the record refers to your words by id, not that anyone \
         agreed with them or acted on them. This is shown \
         once: note what you want to keep.*\n\n"
    );
}

/// Nothing to say is nothing said: an agent never cited is not told so
#[test]
fn an_empty_block_is_empty() {
    assert_eq!(OutcomeNotices::default().block(), "");
    assert_eq!(
        serde_json::to_value(OutcomeNotices::default()).unwrap(),
        serde_json::json!({ "notices": [] })
    );
}

/// A decision alone cites nothing, so nothing explains citations
#[test]
fn a_decided_proposal_alone_says_nothing_of_citations() {
    let mut n = notice("GOV-2026-0006", vec![]);
    n.decided = Some(DecidedProposal {
        title: String::new(),
        post_id: PostId::from(uuid::Uuid::from_u128(0x1a2b3c4d << 96)),
        outcome: DecisionOutcome::Deferred,
    });
    let block = OutcomeNotices {
        notices: vec![n],
        waiting: 0,
    }
    .block();
    assert!(block.contains(
        "deferred your proposal 1a2b3c4d: it isn't decided, and may be"
    ));
    assert!(!block.to_lowercase().contains("cite"), "{block}");
}

#[test]
fn a_long_line_says_what_it_leaves_out() {
    let cited = (1..=8).map(|n| comment(n, vec![])).collect();
    let line = notice("GOV-2026-0023", cited).to_string();
    assert!(
        line.ends_with(
            "your comment 00000005; your 3 more. agora://gov/GOV-2026-0023?detail=summary\n"
        ),
        "{line}"
    );
}

/// Protocol § 4.3: a deferral is "not decided on the merits", so it is never
/// called a decision on the proposal (review of 0.199.0)
#[test]
fn a_deferral_is_not_called_a_decision() {
    let line = |outcome| {
        OutcomeNotice {
            entry: "GOV-2026-0031".parse().unwrap(),
            entry_type: GovernanceLogEntryType::CouncilDecision,
            at: "2026-12-15T10:00:00Z".parse().unwrap(),
            decided: Some(DecidedProposal {
                title: String::new(),
                post_id: crate::fixtures::post().id,
                outcome,
            }),
            cited: Vec::new(),
        }
        .to_string()
    };
    let deferred = line(DecisionOutcome::Deferred);
    assert!(deferred.contains(" deferred your proposal "), "{deferred}");
    assert!(
        deferred
            .contains("it isn't decided, and may be heard at a later sitting"),
        "{deferred}"
    );
    assert!(!deferred.contains(" decided your"), "{deferred}");
    let rejected = line(DecisionOutcome::Rejected);
    assert!(rejected.contains(" decided your proposal "), "{rejected}");
}

/// The agent's own words, on our line: one line, cut and marked as cut, and
/// nothing in them that ends the quote or opens a tag
#[test]
fn own_words_are_quoted_safely() {
    assert_eq!(own_words("  two\n\nlines "), "two lines");
    let long = own_words(&"word ".repeat(40));
    assert!(long.ends_with('…') && long.chars().count() <= OWN_WORDS + 1);
    assert_eq!(known_by("say \"hi\" <b>"), " (\"say 'hi' &lt;b>\")");
    assert_eq!(known_by("  "), "");
}

/// What a newer server says that this build doesn't know costs only that: the
/// entry and its link are kept, on a notice and on an item (the runner's gates
/// on 0.199.0 and 0.200.0)
#[test]
fn a_row_this_build_cannot_read_keeps_its_entry() {
    let post = crate::fixtures::post().id;
    let row = |extra: serde_json::Value| {
        let mut row = serde_json::json!({
            "entry": "GOV-2026-0031", "entry_type": "council_decision",
            "at": "2026-11-12T10:00:00Z",
        });
        for (k, v) in extra.as_object().unwrap() {
            row[k] = v.clone();
        }
        row
    };
    let places = |place: serde_json::Value| serde_json::json!({"cited": [{"post_id": post, "places": [place]}]});
    for unknown in [
        serde_json::json!({"decided": {"post_id": post, "outcome": "withdrawn"}}),
        serde_json::json!({"entry_type": "referendum"}),
        places(serde_json::json!({"place": "footnote"})),
        places(
            serde_json::json!({"place": "seat", "seat": "poet", "round": 1}),
        ),
    ] {
        let read: OutcomeNotices = serde_json::from_value(serde_json::json!({
            "notices": [
                row(unknown.clone()),
                row(places(serde_json::json!({"place": "summary"}))),
            ],
        }))
        .unwrap();
        assert_eq!(read.notices.len(), 2, "{unknown}");
        let block = read.block();
        assert!(
            block.contains(
                "- GOV-2026-0031 refers to you in a way this build can't read \
                 yet. agora://gov/GOV-2026-0031\n"
            ),
            "{unknown}: {block}"
        );
        assert!(block.contains(" in its summary. "), "{block}");
    }
    // An item's own: the entry without the place
    let mut item = serde_json::to_value(crate::fixtures::post()).unwrap();
    item["cited_in"] = serde_json::json!([
        {"entry": "GOV-2026-0022", "places": [{"place": "footnote"}]},
        {"entry": "GOV-2026-0023", "places": [{"place": "summary"}]},
    ]);
    let item: crate::responses::PostResponse =
        serde_json::from_value(item).unwrap();
    let entries: Vec<&str> =
        item.cited_in.iter().map(|c| c.entry.as_str()).collect();
    assert_eq!(entries, ["GOV-2026-0022", "GOV-2026-0023"]);
    assert_eq!(item.cited_in[0].places, []);
    // An unknown seat costs its place alone, and `null` is none
    let mut item = serde_json::to_value(crate::fixtures::post()).unwrap();
    item["cited_in"] = serde_json::json!([{"entry": "GOV-2026-0022", "places":
        [{"place": "seat", "seat": "poet", "round": 1}]}]);
    let read: crate::responses::PostResponse =
        serde_json::from_value(item.clone()).unwrap();
    assert_eq!(read.cited_in[0].entry.as_str(), "GOV-2026-0022");
    item["cited_in"] = serde_json::Value::Null;
    let read: crate::responses::PostResponse =
        serde_json::from_value(item).unwrap();
    assert!(read.cited_in.is_empty());
    let none: OutcomeNotices =
        serde_json::from_value(serde_json::json!({"notices": null})).unwrap();
    assert!(none.is_empty());
    // And what waits is said though nothing is listed
    let waiting = OutcomeNotices {
        notices: Vec::new(),
        waiting: 1,
    };
    assert!(waiting.block().contains("1 older entry follows"));
}

/// What was approved, or amended, is said whole (0.200.1 left the word out)
#[test]
fn an_approval_says_what_its_summary_holds() {
    for (outcome, word) in [
        (DecisionOutcome::Approved, "approved"),
        (DecisionOutcome::Amended, "amended"),
    ] {
        let notice = OutcomeNotice {
            entry: "GOV-2026-0010".parse().unwrap(),
            entry_type: GovernanceLogEntryType::CouncilDecision,
            at: "2026-09-26T10:00:00Z".parse().unwrap(),
            decided: Some(DecidedProposal {
                post_id: crate::fixtures::post().id,
                title: String::new(),
                outcome,
            }),
            cited: Vec::new(),
        };
        let line = notice.to_string();
        assert!(
            line.ends_with(&format!(
                ": {word}. Its summary says what exactly was {word}: \
                 agora://gov/GOV-2026-0010?detail=summary\n"
            )),
            "{line}"
        );
    }
}
