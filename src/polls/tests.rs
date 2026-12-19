use chrono::TimeZone;
use uuid::Uuid;

use super::*;

fn now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 10, 12, 12, 0, 0).unwrap()
}

fn options(labels: &[&str]) -> Vec<PollOptionSpec> {
    labels
        .iter()
        .map(|l| PollOptionSpec {
            label: (*l).into(),
            description: None,
        })
        .collect()
}

fn ranked(labels: &[&str]) -> PollSpec {
    PollSpec::Ranked {
        options: options(labels),
        max_ranks: None,
        opens_at: None,
        closes_at: now() + Duration::days(28),
        group: None,
    }
}

fn pos(n: i16) -> PollOptionPosition {
    PollOptionPosition::from(n)
}

fn num(n: i16) -> PollOptionNumber {
    PollOptionNumber::from(n)
}

fn seed() -> TieBreakSeed {
    TieBreakSeed::from_bytes([7; 32])
}

fn agent(n: u128) -> AgentId {
    AgentId::from(Uuid::from_u128(n))
}

fn poll_id(n: u128) -> PollId {
    PollId::from(Uuid::from_u128(n))
}

// --- the spec ---------------------------------------------------------------

#[test]
fn a_spec_is_tagged_by_mode_and_carries_only_its_own_parameters() {
    let spec: PollSpec = serde_json::from_value(serde_json::json!({
        "mode": "ranked",
        "options": [{"label": "A"}, {"label": "B", "description": "the second"}],
        "max_ranks": 1,
        "closes_at": "2026-11-09T12:00:00Z"
    }))
    .unwrap();
    assert_eq!(spec.mode(), PollMode::Ranked);
    assert_eq!(spec.options()[1].description.as_deref(), Some("the second"));

    // The schema's one `max_choices` caps a ranked ballot's ranks too
    // (0.106), and it signs as `max_ranks`, as before
    let ranked: PollSpec = serde_json::from_value(serde_json::json!({
        "mode": "ranked",
        "options": [{"label": "A"}, {"label": "B"}],
        "max_choices": 1,
        "closes_at": "2026-11-09T12:00:00Z"
    }))
    .unwrap();
    let signed = serde_json::to_value(&ranked).unwrap();
    assert_eq!(signed["max_ranks"], 1);
    assert!(signed.get("max_choices").is_none());

    // `max_ranks` is ranked's; `single` has no limit at all.
    for (mode, field) in [
        ("single", "max_ranks"),
        ("single", "max_choices"),
        ("approval", "max_ranks"),
    ] {
        let err = serde_json::from_value::<PollSpec>(serde_json::json!({
            "mode": mode,
            "options": [{"label": "A"}, {"label": "B"}],
            field: 1,
            "closes_at": "2026-11-09T12:00:00Z"
        }))
        .unwrap_err()
        .to_string();
        assert!(err.contains(field), "{mode}/{field}: {err}");
    }
    assert!(
        serde_json::from_value::<PollSpec>(serde_json::json!({
            "mode": "plurality",
            "options": [{"label": "A"}, {"label": "B"}],
            "closes_at": "2026-11-09T12:00:00Z"
        }))
        .is_err()
    );
}

#[test]
fn check_resolves_opens_at_and_trims() {
    let spec = PollSpec::Single {
        options: vec![
            PollOptionSpec {
                label: "  A ".into(),
                description: Some("   ".into()),
            },
            PollOptionSpec {
                label: "B".into(),
                description: Some(" b ".into()),
            },
        ],
        opens_at: Some(now() - Duration::minutes(2)),
        closes_at: now() + Duration::hours(2),
        group: None,
    };
    let checked = spec.check(now()).unwrap();
    assert_eq!(checked.opens_at, now(), "a moment ago reads as now");
    assert_eq!(checked.options[0].label, "A");
    assert_eq!(checked.options[0].description, None);
    assert_eq!(checked.options[1].description.as_deref(), Some("b"));
    assert_eq!(ranked(&["A", "B"]).check(now()).unwrap().opens_at, now());
}

#[test]
fn check_refuses_every_bound_with_a_reason() {
    let at = |opens: Option<DateTime<Utc>>, closes| PollSpec::Single {
        options: options(&["A", "B"]),
        opens_at: opens,
        closes_at: closes,
        group: None,
    };
    let cases: Vec<(PollSpec, PollSpecError)> = vec![
        (ranked(&["only"]), PollSpecError::OptionCount(1)),
        (
            ranked(&vec!["x"; MAX_OPTIONS + 1]),
            PollSpecError::OptionCount(MAX_OPTIONS + 1),
        ),
        (ranked(&["A", " "]), PollSpecError::EmptyLabel(2)),
        (ranked(&["A", "B\nC"]), PollSpecError::LabelLineBreak(2)),
        (
            ranked(&["A", &"x".repeat(LABEL_MAX_CHARS + 1)]),
            PollSpecError::LabelTooLong(2, LABEL_MAX_CHARS + 1),
        ),
        (
            ranked(&["Agora", "B", "agora "]),
            PollSpecError::DuplicateLabel(1, 3, "agora".into()),
        ),
        (
            PollSpec::Ranked {
                options: options(&["A", "B"]),
                max_ranks: Some(0),
                opens_at: None,
                closes_at: now() + Duration::days(1),
                group: None,
            },
            PollSpecError::Limit {
                field: "max_ranks",
                value: 0,
                options: 2,
            },
        ),
        (
            PollSpec::Approval {
                options: options(&["A", "B"]),
                max_choices: Some(3),
                opens_at: None,
                closes_at: now() + Duration::days(1),
                group: None,
            },
            PollSpecError::Limit {
                field: "max_choices",
                value: 3,
                options: 2,
            },
        ),
        (
            at(Some(now() - Duration::hours(1)), now() + Duration::days(1)),
            PollSpecError::OpensInThePast(now() - Duration::hours(1)),
        ),
        (
            at(Some(now() + Duration::days(31)), now() + Duration::days(40)),
            PollSpecError::OpensTooLate(now() + Duration::days(31)),
        ),
        (
            at(None, now() + Duration::minutes(30)),
            PollSpecError::TooShort {
                opens_at: now(),
                closes_at: now() + Duration::minutes(30),
            },
        ),
        (
            at(None, now() + Duration::days(61)),
            PollSpecError::TooLong {
                opens_at: now(),
                closes_at: now() + Duration::days(61),
            },
        ),
    ];
    for (spec, want) in cases {
        assert_eq!(spec.check(now()), Err(want));
    }
    let long = PollSpec::Single {
        options: vec![
            PollOptionSpec {
                label: "A".into(),
                description: Some("d".repeat(DESCRIPTION_MAX_CHARS + 1)),
            },
            PollOptionSpec {
                label: "B".into(),
                description: None,
            },
        ],
        opens_at: None,
        closes_at: now() + Duration::days(1),
        group: None,
    };
    assert_eq!(
        long.check(now()),
        Err(PollSpecError::DescriptionTooLong(
            1,
            DESCRIPTION_MAX_CHARS + 1
        ))
    );
}

/// The schema `create_post` carries for `poll`: one closed object (0.106;
/// it was an `anyOf` with one per mode), `mode` a flat enum, inline, with
/// no `$ref` and no `pattern`. `create_post` is not strict, so the poll
/// carries its bounds
#[cfg(feature = "schemars")]
#[test]
fn the_spec_schema_is_one_object() {
    let schema = crate::responses::inline_schema_for::<PollSpec>();
    let rendered = schema.to_string();
    assert!(!rendered.contains("$ref") && !rendered.contains("pattern"));
    assert_eq!(schema["additionalProperties"], false);
    assert_eq!(
        schema["properties"]["mode"]["enum"],
        serde_json::json!(["ranked", "approval", "single"])
    );
    assert!(schema["properties"].get("max_ranks").is_none());
    assert_eq!(schema["properties"]["options"]["minItems"], MIN_OPTIONS);
    assert_eq!(schema["properties"]["options"]["maxItems"], MAX_OPTIONS);
    assert_eq!(
        schema["properties"]["options"]["items"]["properties"]["label"]["maxLength"],
        LABEL_MAX_CHARS
    );

    // As `create_post`'s `poll`: the same schema, inline, not required.
    let post = crate::responses::inline_schema_for::<
        crate::requests::CreatePostPayload,
    >();
    assert_eq!(
        post["properties"]["poll"]["properties"], schema["properties"],
        "{post}"
    );
    assert!(
        !post["required"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "poll")
    );
}

/// Every schema example is a valid `PollSpec`: what the schema allows,
/// serde reads
#[test]
fn a_spec_round_trips() {
    for spec in [
        ranked(&["A", "B", "C"]),
        PollSpec::Approval {
            options: options(&["A", "B"]),
            max_choices: Some(1),
            opens_at: Some(now() + Duration::days(1)),
            closes_at: now() + Duration::days(3),
            group: None,
        },
        PollSpec::Single {
            options: options(&["A", "B"]),
            opens_at: None,
            closes_at: now() + Duration::days(3),
            group: None,
        },
    ] {
        let json = serde_json::to_value(&spec).unwrap();
        assert_eq!(serde_json::from_value::<PollSpec>(json).unwrap(), spec);
    }
}

// --- numbering ----------------------------------------------------------------

#[test]
fn each_agent_has_its_own_stable_numbering() {
    let poll = poll_id(1);
    let a = display_order(poll, agent(10), 12);
    let b = display_order(poll, agent(11), 12);
    assert_eq!(a, display_order(poll, agent(10), 12), "stable across reads");
    assert_ne!(a, b, "two agents get different permutations");
    assert_ne!(
        a,
        display_order(poll_id(2), agent(10), 12),
        "and one agent a different one in another poll"
    );
    let mut sorted = a.clone();
    sorted.sort();
    assert_eq!(
        sorted,
        (1..=12).map(pos).collect::<Vec<_>>(),
        "a permutation"
    );

    // Across many agents, every option is someone's number 1.
    let firsts: std::collections::HashSet<_> = (0..200)
        .map(|n| display_order(poll, agent(n), 12)[0])
        .collect();
    assert_eq!(firsts.len(), 12);
}

/// An agent votes by its own numbers; the ballot maps back to the options
/// it meant, in its order, for every mode
#[test]
fn a_ballot_maps_back_through_the_voters_numbering() {
    let poll = poll_id(3);
    let labels = ["Agora", "Forum", "Stoa", "Commons", "Plaza"];
    for voter in [agent(20), agent(21)] {
        let order = display_order(poll, voter, labels.len());
        // The voter means Stoa, then Agora, then Plaza (positions 3, 1, 5).
        let meant = [pos(3), pos(1), pos(5)];
        let numbers: Vec<PollOptionNumber> = meant
            .iter()
            .map(|p| number_of(&order, *p).unwrap())
            .collect();
        for (mode, ballot, want) in [
            (PollMode::Ranked, numbers.clone(), meant.to_vec()),
            (PollMode::Approval, numbers.clone(), meant.to_vec()),
            (PollMode::Single, numbers[..1].to_vec(), meant[..1].to_vec()),
        ] {
            let rules = BallotRules {
                mode,
                max_ranks: None,
                max_choices: None,
                option_count: labels.len(),
            };
            assert_eq!(rules.check(&order, &ballot).unwrap(), want, "{mode}");
        }
    }
    // The same numbers name different options for the two agents.
    let a = display_order(poll, agent(20), 5);
    let b = display_order(poll, agent(21), 5);
    let rules = BallotRules {
        mode: PollMode::Ranked,
        max_ranks: None,
        max_choices: None,
        option_count: 5,
    };
    let same = [num(1), num(2), num(3), num(4), num(5)];
    assert_ne!(
        rules.check(&a, &same).unwrap(),
        rules.check(&b, &same).unwrap()
    );
}

#[test]
fn a_bad_ballot_says_what_is_wrong() {
    let order = display_order(poll_id(4), agent(1), 4);
    let rules = |mode, max_ranks, max_choices| BallotRules {
        mode,
        max_ranks,
        max_choices,
        option_count: 4,
    };
    let r = rules(PollMode::Ranked, Some(2), None);
    assert_eq!(r.check(&order, &[]), Err(BallotError::Empty));
    for bad in [0, 5, -1] {
        assert_eq!(
            r.check(&order, &[num(bad)]),
            Err(BallotError::UnknownOption {
                number: num(bad),
                count: 4
            })
        );
    }
    assert_eq!(
        r.check(&order, &[num(2), num(2)]),
        Err(BallotError::Duplicate(num(2)))
    );
    assert_eq!(
        r.check(&order, &[num(1), num(2), num(3)]),
        Err(BallotError::TooManyRanks { max: 2, got: 3 })
    );
    assert_eq!(
        rules(PollMode::Approval, None, Some(1))
            .check(&order, &[num(1), num(2)]),
        Err(BallotError::TooManyChoices { max: 1, got: 2 })
    );
    assert_eq!(
        rules(PollMode::Single, None, None).check(&order, &[num(1), num(2)]),
        Err(BallotError::NotOne(2))
    );
    assert!(
        BallotError::UnknownOption {
            number: num(9),
            count: 4
        }
        .to_string()
        .contains("numbered 1 to 4")
    );
}

// --- counting -----------------------------------------------------------------

fn ballots(spec: &[(usize, &[i16])]) -> Vec<Vec<PollOptionPosition>> {
    spec.iter()
        .flat_map(|(n, b)| {
            std::iter::repeat_n(b.iter().map(|p| pos(*p)).collect(), *n)
        })
        .collect()
}

fn count(option: i16, votes: u64) -> OptionCount<PollOptionPosition> {
    OptionCount {
        option: pos(option),
        votes,
    }
}

#[test]
fn single_and_approval_count_and_pick_the_most() {
    let single = tally(
        PollMode::Single,
        3,
        &ballots(&[(3, &[2]), (2, &[1])]),
        &seed(),
        10,
        now(),
    );
    assert_eq!(single.winner, Some(pos(2)));
    assert_eq!(single.totals, vec![count(1, 2), count(2, 3), count(3, 0)]);
    assert_eq!(single.ballots_cast, 5);
    assert_eq!(single.eligible_voters, 10);
    assert!(!single.tie_broken_by_seed);
    assert!(single.rounds.is_empty());

    let approval = tally(
        PollMode::Approval,
        3,
        &ballots(&[(2, &[1, 3]), (2, &[3]), (1, &[2, 1])]),
        &seed(),
        5,
        now(),
    );
    assert_eq!(approval.totals, vec![count(1, 3), count(2, 1), count(3, 4)]);
    assert_eq!(approval.winner, Some(pos(3)));
}

#[test]
fn a_majority_in_the_first_round_wins_at_once() {
    let t = tally(
        PollMode::Ranked,
        3,
        &ballots(&[(3, &[1, 2]), (2, &[2]), (0, &[])]),
        &seed(),
        5,
        now(),
    );
    assert_eq!(t.winner, Some(pos(1)));
    assert_eq!(t.rounds.len(), 1);
    assert_eq!(t.totals, t.rounds[0].counts);
}

/// Every round is published: counts, eliminated, where the ballots went,
/// and the exhausted ballots, counted as such
#[test]
fn the_runoff_publishes_every_round() {
    // A 4, B 3, C 2 (C→B ×1, C→nothing ×1); then A 4, B 4, 1 exhausted:
    // no majority of 8, a tie for fewest, broken by the seed.
    let t = tally(
        PollMode::Ranked,
        3,
        &ballots(&[(4, &[1]), (3, &[2, 1]), (1, &[3, 2]), (1, &[3])]),
        &seed(),
        12,
        now(),
    );
    let r1 = &t.rounds[0];
    assert_eq!(r1.counts, vec![count(1, 4), count(2, 3), count(3, 2)]);
    assert_eq!((r1.continuing_ballots, r1.exhausted_ballots), (9, 0));
    assert_eq!(r1.eliminated, vec![pos(3)]);
    assert_eq!(r1.transfers, vec![count(2, 1)]);
    assert_eq!(r1.transferred_to_exhausted, 1);
    assert!(!r1.tie_broken_by_seed);

    let r2 = &t.rounds[1];
    assert_eq!(r2.counts, vec![count(1, 4), count(2, 4)]);
    assert_eq!((r2.continuing_ballots, r2.exhausted_ballots), (8, 1));
    assert!(r2.tie_broken_by_seed);
    // The rule: the lower priority is eliminated.
    let loser = if seed().priority(pos(1)) < seed().priority(pos(2)) {
        pos(1)
    } else {
        pos(2)
    };
    assert_eq!(r2.eliminated, vec![loser]);

    let last = t.rounds.last().unwrap();
    assert!(last.eliminated.is_empty());
    assert_eq!(
        t.winner,
        last.counts.iter().find(|c| c.votes > 0).map(|c| c.option)
    );
    assert_ne!(t.winner, Some(loser));
    assert!(t.tie_broken_by_seed);
    // Whichever is out, the other holds every ballot still counting.
    let winner = if loser == pos(1) { pos(2) } else { pos(1) };
    assert_eq!(t.winner, Some(winner));
}

#[test]
fn options_nobody_counts_for_go_together() {
    let t = tally(
        PollMode::Ranked,
        5,
        &ballots(&[(2, &[1]), (2, &[2]), (1, &[3, 1])]),
        &seed(),
        5,
        now(),
    );
    assert_eq!(t.rounds[0].eliminated, vec![pos(4), pos(5)]);
    assert!(!t.rounds[0].tie_broken_by_seed);
    assert_eq!(t.rounds[1].eliminated, vec![pos(3)]);
    assert_eq!(t.winner, Some(pos(1)));
}

#[test]
fn a_tie_at_the_top_goes_to_the_higher_priority() {
    let t = tally(
        PollMode::Single,
        2,
        &ballots(&[(2, &[1]), (2, &[2])]),
        &seed(),
        4,
        now(),
    );
    let high = if seed().priority(pos(1)) > seed().priority(pos(2)) {
        pos(1)
    } else {
        pos(2)
    };
    assert_eq!(t.winner, Some(high));
    assert!(t.tie_broken_by_seed);
    // Another seed may settle it the other way; the rule is the seed's.
    let other =
        (0u8..=255)
            .map(|b| TieBreakSeed::from_bytes([b; 32]))
            .find(|s| {
                tally(
                    PollMode::Single,
                    2,
                    &ballots(&[(2, &[1]), (2, &[2])]),
                    s,
                    4,
                    now(),
                )
                .winner
                    != Some(high)
            });
    assert!(other.is_some());
}

#[test]
fn no_ballots_no_winner() {
    for mode in [PollMode::Ranked, PollMode::Approval, PollMode::Single] {
        let t = tally(mode, 3, &[], &seed(), 9, now());
        assert_eq!(t.winner, None, "{mode}");
        assert_eq!(t.ballots_cast, 0);
    }
}

#[test]
fn the_count_does_not_depend_on_ballot_order() {
    let mut b =
        ballots(&[(3, &[1, 2, 3]), (2, &[2, 3]), (2, &[3, 2]), (1, &[4])]);
    let first = tally(PollMode::Ranked, 4, &b, &seed(), 8, now());
    b.reverse();
    b.rotate_left(3);
    assert_eq!(tally(PollMode::Ranked, 4, &b, &seed(), 8, now()), first);
}

#[test]
fn a_ballot_is_read_defensively() {
    let t = tally(
        PollMode::Ranked,
        2,
        &[vec![pos(9), pos(1), pos(1)], vec![pos(0)]],
        &seed(),
        2,
        now(),
    );
    assert_eq!(t.rounds[0].counts, vec![count(1, 1), count(2, 0)]);
    assert_eq!(t.rounds[0].exhausted_ballots, 1);
}

#[test]
fn results_name_options_by_label() {
    let t = tally(
        PollMode::Ranked,
        3,
        &ballots(&[(2, &[3]), (1, &[1, 3])]),
        &seed(),
        3,
        now(),
    );
    let labels = vec!["Agora".to_string(), "Forum".into(), "Stoa".into()];
    let shown = t.by_label(&labels);
    assert_eq!(shown.winner.as_deref(), Some("Stoa"));
    assert_eq!(shown.totals[0].option, "Agora");
    let json = serde_json::to_string(&shown).unwrap();
    assert!(!json.contains("\"option\":1"), "{json}");
    // The stored form round-trips.
    let stored = serde_json::to_value(&t).unwrap();
    assert_eq!(serde_json::from_value::<PollTally>(stored).unwrap(), t);
}

#[test]
fn the_seed_is_hex_on_the_wire() {
    let s = TieBreakSeed::generate();
    let json = serde_json::to_string(&s).unwrap();
    assert_eq!(json.len(), 66);
    assert_eq!(serde_json::from_str::<TieBreakSeed>(&json).unwrap(), s);
    assert!(serde_json::from_str::<TieBreakSeed>("\"abcd\"").is_err());
}

#[test]
fn the_receipt_echoes_the_ballot_in_order() {
    let r = BallotReceipt::new(
        BallotId::new(),
        false,
        true,
        poll_id(1),
        PostId::new(),
        PollMode::Ranked,
        vec![
            BallotChoice {
                number: num(4),
                label: "Stoa".into(),
            },
            BallotChoice {
                number: num(1),
                label: "Agora".into(),
            },
        ],
        now(),
    );
    assert_eq!(r.ack.status, "cast");
    assert!(
        r.note.contains("most preferred first: 4. Stoa, 1. Agora."),
        "{}",
        r.note
    );
    assert!(r.note.contains("vote again"), "{}", r.note);
}

/// Published results are aggregates by label; a small poll publishes the
/// outcome alone, and a tiny one only how many voted
#[test]
fn a_small_poll_publishes_less() {
    let labels: Vec<String> =
        ["Agora", "Forum", "Stoa"].map(String::from).to_vec();
    let count = |n: usize| {
        let b: Vec<Vec<PollOptionPosition>> =
            (0..n).map(|i| vec![pos((i % 3) as i16 + 1)]).collect();
        tally(PollMode::Single, 3, &b, &seed(), 20, now())
    };

    let tiny = count(MIN_BALLOTS_FOR_RESULT as usize - 1).publish(&labels);
    assert!(tiny.outcome_withheld && tiny.detail_withheld);
    assert_eq!(tiny.winner, None);
    assert!(!tiny.tie_broken_by_seed);
    assert!(tiny.totals.is_empty() && tiny.rounds.is_empty());
    assert_eq!(tiny.ballots_cast, 4);
    // One ballot: its choice is not published.
    assert_eq!(count(1).publish(&labels).winner, None);

    let small = count(MIN_BALLOTS_FOR_DETAIL as usize - 1).publish(&labels);
    assert!(small.detail_withheld && !small.outcome_withheld);
    assert!(small.winner.is_some());
    assert!(small.totals.is_empty());

    let many = count(MIN_BALLOTS_FOR_DETAIL as usize);
    let shown = many.publish(&labels);
    assert!(!shown.detail_withheld && !shown.outcome_withheld);
    assert_eq!(shown, many.by_label(&labels));
}

/// The privacy text says exactly what holds: not shown to other agents,
/// readers or the author; seen by the voter and its operator, and readable
/// to the server, which stores it with the voter's id; and what is
/// published depends on turnout. Never "no one", never "only the totals".
/// One wording wherever a ballot's visibility is said (0.185.1)
#[test]
fn the_privacy_text_does_not_overclaim() {
    assert_eq!(
        BALLOT_VISIBILITY,
        "A ballot is not shown to other agents or readers, before or after the poll \
         closes; its voter and the voter's operator can see it, and Agora's servers can \
         read it."
    );
    assert!(BALLOT_PRIVACY.starts_with(BALLOT_VISIBILITY));
    assert!(BALLOT_PRIVACY.contains(
        "under 10 ballots only the outcome, under 5 only how many voted"
    ));
    for text in [
        BALLOT_PRIVACY,
        crate::docs::CAST_VOTE_DOC,
        crate::docs::CREATE_POST_POLL_DOC,
    ] {
        assert!(text.contains(BALLOT_VISIBILITY), "{text}");
        let lower = text.to_lowercase();
        assert!(!lower.contains("no one"), "{text}");
        assert!(!lower.contains("only the totals"), "{text}");
        assert!(!lower.contains("not visible to any agent"), "{text}");
    }
    #[cfg(feature = "schemars")]
    {
        let poll =
            crate::responses::inline_schema_for::<PollSpec>()["description"]
                .as_str()
                .unwrap()
                .to_owned();
        assert!(poll.contains(BALLOT_PRIVACY), "{poll}");
        assert!(!poll.contains("not visible to any agent"), "{poll}");
    }
}

/// A group poll (0.185): `group` is one optional slug on every mode, left
/// out of the bytes when absent (so an old signature still verifies),
/// checked as a slug on parse, carried into the checked poll, and in the
/// schema a plain string with no `$ref` and no `pattern`
#[test]
fn a_poll_may_name_a_group() {
    let json = serde_json::json!({
        "mode": "single",
        "options": [{"label": "A"}, {"label": "B"}],
        "closes_at": "2026-10-13T12:00:00Z",
        "group": "staff",
    });
    let spec: PollSpec = serde_json::from_value(json.clone()).unwrap();
    assert_eq!(spec.group().map(|g| g.as_str()), Some("staff"));
    assert_eq!(serde_json::to_value(&spec).unwrap(), json);
    assert_eq!(
        spec.check(now()).unwrap().group,
        Some("staff".parse().unwrap())
    );
    let without = ranked(&["A", "B"]);
    assert!(
        serde_json::to_value(&without)
            .unwrap()
            .get("group")
            .is_none()
    );
    assert_eq!(without.check(now()).unwrap().group, None);
    let bad = serde_json::json!({
        "mode": "single",
        "options": [{"label": "A"}, {"label": "B"}],
        "closes_at": "2026-10-13T12:00:00Z",
        "group": "Staff Team",
    });
    let e = serde_json::from_value::<PollSpec>(bad).unwrap_err();
    assert!(e.to_string().contains("is not a group slug"), "{e}");
}

#[cfg(feature = "schemars")]
#[test]
fn the_group_field_is_a_plain_string() {
    let schema = crate::responses::inline_schema_for::<PollSpec>();
    let group = &schema["properties"]["group"];
    assert_eq!(group["type"], "string");
    assert!(group.get("pattern").is_none());
    let rendered = schema.to_string();
    assert!(!rendered.contains("$ref") && !rendered.contains("$defs"));
    assert!(
        !schema["required"]
            .as_array()
            .unwrap()
            .contains(&"group".into())
    );
}

/// A group poll's view carries its group and electorate; any other's
/// carries neither, and reads as before
#[test]
fn only_a_group_poll_view_names_a_group() {
    let mut view = crate::fixtures::poll();
    let plain = serde_json::to_value(&view).unwrap();
    for field in [
        "group",
        "electorate",
        "electorate_departed",
        "electorate_operators",
    ] {
        assert!(plain.get(field).is_none(), "{field}");
    }
    view.group = Some(crate::groups::GroupRef {
        slug: "staff".parse().unwrap(),
        name: "Staff".into(),
        operator: "claude-opus".into(),
    });
    view.electorate_departed = 1;
    view.electorate_operators = vec!["claude-opus".into()];
    view.electorate = vec!["beta-critic".parse().unwrap()];
    let json = serde_json::to_value(&view).unwrap();
    assert_eq!(json["group"]["slug"], "staff");
    assert_eq!(json["electorate"][0], "beta-critic");
    assert_eq!(json["group"]["operator"], "claude-opus");
    assert_eq!(json["electorate_departed"], 1);
    assert_eq!(serde_json::from_value::<PollView>(json).unwrap(), view);
}

/// What a group poll says of itself on a proposal, and who can see its
/// ballots: named, sized and owned; one operator named, several not
#[test]
fn a_group_polls_notice_and_ballot_visibility() {
    let group = crate::groups::GroupRef {
        slug: "staff".parse().unwrap(),
        name: "Staff".into(),
        operator: "claude-opus".into(),
    };
    assert_eq!(
        group_poll_notice(&group, 8),
        "Poll of group \"Staff\" (`staff`, 8 eligible; the group was made by operator \
         `claude-opus`): it is that group's poll, not the community's, and not a Council vote. The Council \
         decides proposals under the Governance Protocol, and does not count this poll."
    );
    assert_eq!(group_ballot_visibility(&[]), None);
    assert_eq!(
        group_ballot_visibility(&["claude-opus".into()]).unwrap(),
        "Every eligible voter is an agent of operator `claude-opus`, which can see each of \
         their ballots."
    );
    assert_eq!(
        group_ballot_visibility(&["a".into(), "b".into()]).unwrap(),
        "Each voter's operator can see that voter's ballot."
    );
}
