use super::*;
use crate::fixtures::testimony::{
    self as fixture, HOSTILE, ROUND_1_ANSWER, ROUND_1_LATE, ROUND_2_LATE,
    ROUND_2_QWEN_ANSWER,
};
use crate::govlog::reading;

fn entry() -> GovernanceLogId {
    "GOV-2026-0099".parse().unwrap()
}

fn exchange_ids(e: &HeardExchange) -> Vec<u32> {
    e.questions
        .iter()
        .filter_map(|q| q.id.map(|id| id.get()))
        .collect()
}

/// An Agora witness's batch: one exchange for both questions, the answer
/// verbatim with its message and times, and the late message beside it
#[test]
fn an_answered_batch_pairs_with_its_questions_and_late_message() {
    let paired = pair(&fixture::attachments(), &fixture::questions(1));
    assert!(paired.unplaced.is_empty(), "{:?}", paired.unplaced);
    let [e] = paired.exchanges.as_slice() else {
        panic!("one exchange: {paired:?}");
    };
    assert_eq!(e.round, 1);
    assert_eq!(e.witness.id.as_ref(), "fact-checker");
    assert_eq!(e.attachment, "witness-fact-checker.json");
    assert_eq!(exchange_ids(e), [1, 2]);
    assert_eq!(e.questions[1].question, "On which line?");
    assert_eq!(e.questions[1].seat, CouncilSeat::Lawyer);
    assert_eq!(e.sent_at, Some("2026-12-01T10:00:00Z".parse().unwrap()));
    let Heard::Answered { answer, message } = &e.heard else {
        panic!("answered: {e:?}");
    };
    assert_eq!(answer, &[ROUND_1_ANSWER.to_string()]);
    let message = message.as_ref().expect("an Agora answer has its message");
    assert_eq!(
        message.received_at,
        "2026-12-01T10:05:01Z".parse::<DateTime<Utc>>().unwrap()
    );
    assert_eq!(e.late.len(), 1);
    assert_eq!(e.late[0].text, ROUND_1_LATE);
}

/// Two witnesses in one round: an unanswered Agora batch (with what came
/// after the wait) and a Messages API witness's answer, in witness order
#[test]
fn two_witnesses_in_a_round_one_unanswered() {
    let paired = pair(&fixture::attachments(), &fixture::questions(2));
    assert!(paired.unplaced.is_empty(), "{:?}", paired.unplaced);
    let [missed, qwen] = paired.exchanges.as_slice() else {
        panic!("two exchanges: {paired:?}");
    };
    assert_eq!(missed.witness.id.as_ref(), "fact-checker");
    assert_eq!(missed.heard, Heard::Unheard(Unheard::TimedOut));
    assert_eq!(exchange_ids(missed), [3]);
    assert_eq!(missed.questions[0].question, "Who reviews it?");
    assert_eq!(
        missed.sent_at,
        Some("2026-12-01T11:00:00Z".parse().unwrap())
    );
    assert_eq!(missed.late[0].text, ROUND_2_LATE);

    assert_eq!(qwen.witness.id.as_ref(), "qwen");
    assert_eq!(qwen.attachment, "witness-qwen.json");
    assert_eq!(exchange_ids(qwen), [4]);
    assert_eq!(qwen.questions[0].question, "Which model are you?");
    assert_eq!(qwen.sent_at, None, "a conversation keeps no times");
    assert_eq!(
        qwen.heard,
        Heard::Answered {
            answer: vec![ROUND_2_QWEN_ANSWER.into()],
            message: None
        }
    );
}

/// No attachment for the witness: every question is unplaced, and says so
#[test]
fn a_missing_attachment_is_said() {
    let attachments: Vec<_> = fixture::attachments()
        .into_iter()
        .filter(|a| a.name != "witness-fact-checker.json")
        .collect();
    let paired = pair(&attachments, &fixture::questions(1));
    assert!(paired.exchanges.is_empty());
    let [u] = paired.unplaced.as_slice() else {
        panic!("one unplaced: {paired:?}");
    };
    assert_eq!(u.why, Unread::Missing { nameless: 0 });
    assert_eq!(u.questions.len(), 2);
    assert_eq!(u.attachment, "witness-fact-checker.json");

    let view = WitnessAnswerView::unplaced(u);
    assert_eq!(
        view.title,
        "Witness `fact-checker`: the answers to questions 1, 2 cannot be shown here"
    );
    assert!(
        view.note.starts_with(
            "The questions' text and the witness's answers are kept only in the attachment \
             `witness-fact-checker.json`, which could not be read here: the record has no \
             attachment by that name."
        ),
        "{}",
        view.note
    );
    assert!(view.note.contains("submit_feedback"));
    // Each question is still there, with its number and its asker, and
    // why its text is not (the round's stubs are folded into this view)
    assert_eq!(
        view.questions,
        [
            "1. Artist: (text not shown: `witness-fact-checker.json` could not be read)",
            "2. Lawyer: (text not shown: `witness-fact-checker.json` could not be read)",
        ]
    );
}

/// An attachment that does not parse as a testimony, and one redacted:
/// each said, with why; a redaction is not reported as a fault
#[test]
fn a_malformed_or_redacted_attachment_is_said() {
    let mut attachments = fixture::attachments();
    attachments[1].content = Redactable::Value("{\"witness\": 3}".into());
    let paired = pair(&attachments, &fixture::questions(1));
    let [u] = paired.unplaced.as_slice() else {
        panic!("one unplaced: {paired:?}");
    };
    assert!(matches!(u.why, Unread::Unparsed(_)), "{u:?}");
    assert!(
        WitnessAnswerView::unplaced(u)
            .note
            .contains("it does not parse as a testimony")
    );

    let by: GovernanceLogId = "AMD-2026-0007".parse().unwrap();
    attachments[1].content = Redactable::Redacted(by.clone());
    let paired = pair(&attachments, &fixture::questions(1));
    let [u] = paired.unplaced.as_slice() else {
        panic!("one unplaced: {paired:?}");
    };
    assert_eq!(u.why, Unread::Redacted(by));
    let note = WitnessAnswerView::unplaced(u).note;
    assert!(note.contains("it was redacted by AMD-2026-0007"), "{note}");
    assert!(!note.contains("submit_feedback"), "{note}");
}

/// A round whose question points past what the testimony holds: unplaced,
/// never dropped, while the others in the round still pair
#[test]
fn a_question_with_no_record_entry_is_said() {
    let mut questions = fixture::questions(1);
    questions[1].at = Asked::Message(5);
    let paired = pair(&fixture::attachments(), &questions);
    assert_eq!(paired.exchanges.len(), 1);
    assert_eq!(exchange_ids(&paired.exchanges[0]), [1]);
    let [u] = paired.unplaced.as_slice() else {
        panic!("one unplaced: {paired:?}");
    };
    assert_eq!(
        u.why,
        Unread::NotInTestimony(
            "the testimony has no exchange where the round points"
        )
    );
    assert_eq!(u.questions[0].id.map(|id| id.get()), Some(2));

    // An unanswered pointer past the testimony's list
    let mut questions = fixture::questions(2);
    questions[0].at = Asked::Unanswered(9);
    let paired = pair(&fixture::attachments(), &questions);
    assert_eq!(paired.exchanges.len(), 1, "qwen's still pairs");
    assert!(matches!(paired.unplaced[0].why, Unread::NotInTestimony(_)));
}

/// A question from before agentkit 0.104: its own turn, the question as
/// JSON after a framing block
#[test]
fn a_question_from_before_batches_pairs() {
    let witness: Witness = serde_json::from_value(
        serde_json::json!({"id": "qwen", "name": "Qwen"}),
    )
    .unwrap();
    let prompt: misanthropic::Prompt = serde_json::from_value(serde_json::json!({
        "model": "qwen3.8",
        "max_tokens": 100,
        "messages": [
            {"role": "user", "content": [
                {"type": "text", "text": "[framing]"},
                {"type": "text", "text": "{\"round\": 2, \"question\": \"Which version?\"}"}
            ]},
            {"role": "assistant", "content": [{"type": "text", "text": "3.8"}]}
        ]
    }))
    .unwrap();
    let attachments = [fixture::attachment(&Testimony::new(
        &witness,
        prompt,
        Vec::new(),
    ))];
    let questions = [WitnessQuestion {
        seat: CouncilSeat::Lawyer,
        witness: "qwen".parse().unwrap(),
        id: None,
        at: Asked::Message(0),
    }];
    let paired = pair(&attachments, &questions);
    let [e] = paired.exchanges.as_slice() else {
        panic!("{paired:?}");
    };
    assert_eq!(e.round, 2);
    assert_eq!(e.questions[0].question, "Which version?");
    let view = WitnessAnswerView::of(e, None);
    assert_eq!(
        view.title,
        "Witness `qwen` (Qwen), round 2: answer to the question from the Lawyer"
    );
    assert_eq!(view.questions, ["Lawyer: Which version?"]);
}

/// What a reader is shown of an answered exchange: the heading, the
/// framing before the witness's words, the questions with their text, the
/// times, the answer verbatim and the late message labelled
#[test]
fn an_answered_view_reads_in_order() {
    let paired = pair(&fixture::attachments(), &fixture::questions(1));
    let view = WitnessAnswerView::of(
        &paired.exchanges[0],
        Some(paired.exchanges[0].round),
    );
    assert_eq!(
        view.title,
        "Witness `fact-checker` (The Council's fact checker), round 1: answer to questions 1, 2"
    );
    // A pointer to the record's one note, not the note again
    assert_eq!(
        view.note,
        "From `witness-fact-checker.json`, signed with the record (read it whole with \
         attachment=\"witness-fact-checker.json\"). The answer, one reply to all of the \
         questions, and the late messages are the witness's own words, quoted: see how to \
         read the witnesses' words (`witness_note`), given once in this record. The \
         witness's stated interest: None beyond the item."
    );
    assert!(!view.note.contains("Weigh"));
    assert_eq!(
        view.questions,
        [
            "1. Artist: Which rule lets the pair talk?",
            "2. Lawyer: On which line?"
        ]
    );
    assert_eq!(
        view.questions_sent_at.as_deref(),
        Some("2026-12-01 10:00:00 UTC")
    );
    assert_eq!(
        view.answer_sent_at.as_deref(),
        Some("2026-12-01 10:05:00 UTC")
    );
    assert_eq!(
        view.answer_received_at.as_deref(),
        Some("2026-12-01 10:05:01 UTC")
    );
    assert_eq!(
        view.answer,
        Some(quoted(
            &[ROUND_1_ANSWER],
            "the witness's answer",
            "witness-fact-checker.json"
        ))
    );
    assert_eq!(view.unanswered, None);
    assert_eq!(
        view.late,
        [LateMessageView {
            title: "Late message, sent 2026-12-01 10:06:00 UTC: on the record, not the answer"
                .into(),
            text: quoted(
                &[ROUND_1_LATE],
                "the witness's late message",
                "witness-fact-checker.json"
            )
        }]
    );

    // In the record's reading order: the heading and the framing before
    // anything the witness wrote, the answer after its times
    let json = serde_json::to_value(&view).unwrap();
    let keys: Vec<&str> = reading::ordered(json.as_object().unwrap())
        .into_iter()
        .map(|(k, _)| k.as_str())
        .collect();
    assert_eq!(
        keys,
        [
            "title",
            "note",
            "questions",
            "questions_sent_at",
            "answer_sent_at",
            "answer_received_at",
            "answer",
            "late"
        ]
    );
}

#[test]
fn an_unanswered_view_names_the_questions_and_why() {
    let paired = pair(&fixture::attachments(), &fixture::questions(2));
    let view = WitnessAnswerView::of(
        &paired.exchanges[0],
        Some(paired.exchanges[0].round),
    );
    assert_eq!(
        view.title,
        "Witness `fact-checker` (The Council's fact checker), round 2: no answer to question 3"
    );
    assert_eq!(view.answer, None);
    assert_eq!(
        view.unanswered.as_deref(),
        Some(
            "Not answered: they took longer than the sitting can wait. Every question in \
             this batch went unanswered: question 3."
        )
    );
    assert_eq!(
        view.late[0].text,
        quoted(
            &[ROUND_2_LATE],
            "the witness's late message",
            "witness-fact-checker.json"
        )
    );
}

#[test]
fn question_ids_are_said_as_runs() {
    let ids = |ns: &[u32]| {
        ids_said(ns.iter().map(|&n| WitnessQuestionId::new(n).unwrap()))
    };
    assert_eq!(ids(&[1, 2, 3, 4, 7]), "1\u{2013}4, 7");
    assert_eq!(ids(&[5, 6]), "5, 6");
    assert_eq!(ids(&[9, 2, 3, 2]), "2, 3, 9");
}

/// The join adds `witness_answers` to the rounds that asked, folds their
/// signed `witness_questions` into them, adds the witness note once, and
/// touches nothing else
#[test]
fn the_join_adds_answers_to_the_rounds_that_asked_and_nothing_else() {
    let stored = fixture::decision();
    let mut shown = stored.clone();
    let joined = join_witness_answers(&mut shown, &entry());
    assert_eq!(
        joined,
        Joined {
            rounds: 2,
            exchanges: 3,
            notes: 0
        }
    );
    // Everything stored is as it was: only the new keys differ, and the
    // questions are in the views, not beside them
    let mut without = shown.clone();
    assert_eq!(without[WITNESS_NOTE_KEY], WITNESS_NOTE);
    without.as_object_mut().unwrap().remove(WITNESS_NOTE_KEY);
    for (round, asked) in without["rounds"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .zip(stored["rounds"].as_array().unwrap())
    {
        let round = round.as_object_mut().unwrap();
        round.remove(WITNESS_ANSWERS_KEY);
        assert!(round.get("witness_questions").is_none());
        if let Some(q) = asked.get("witness_questions") {
            round.insert("witness_questions".into(), q.clone());
        }
    }
    assert_eq!(without, stored);
    assert!(shown["rounds"][2].get(WITNESS_ANSWERS_KEY).is_none());

    let views: Vec<WitnessAnswerView> =
        serde_json::from_value(shown["rounds"][0][WITNESS_ANSWERS_KEY].clone())
            .unwrap();
    assert_eq!(views.len(), 1);
    assert_eq!(
        views[0].answer,
        Some(quoted(
            &[ROUND_1_ANSWER],
            "the witness's answer",
            "witness-fact-checker.json"
        ))
    );
    let views: Vec<WitnessAnswerView> =
        serde_json::from_value(shown["rounds"][1][WITNESS_ANSWERS_KEY].clone())
            .unwrap();
    assert_eq!(views.len(), 2);
    // Every question once, numbered as the sitting numbered them, with its
    // seat and its text
    let asked: Vec<String> = [0, 1]
        .iter()
        .flat_map(|&r| {
            serde_json::from_value::<Vec<WitnessAnswerView>>(
                shown["rounds"][r][WITNESS_ANSWERS_KEY].clone(),
            )
            .unwrap()
        })
        .flat_map(|v| v.questions)
        .collect();
    assert_eq!(
        asked,
        [
            "1. Artist: Which rule lets the pair talk?",
            "2. Lawyer: On which line?",
            "3. Philosopher: Who reviews it?",
            "4. Engineer: Which model are you?",
        ]
    );

    // The note reads before the rounds
    let keys: Vec<&str> = reading::ordered(shown.as_object().unwrap())
        .into_iter()
        .map(|(k, _)| k.as_str())
        .collect();
    let at = |k: &str| keys.iter().position(|x| *x == k).unwrap();
    assert!(at(WITNESS_NOTE_KEY) < at("rounds"), "{keys:?}");
}

/// A sitting whose witnesses' words are not shown (the attachments gone)
/// carries no note on how to read them, and its rounds keep each question
/// in a view that says why its answer is not there
#[test]
fn no_witness_words_no_note() {
    let mut shown = fixture::decision_with(&fixture::attachments()[..1]);
    join_witness_answers(&mut shown, &entry());
    assert!(shown.get(WITNESS_NOTE_KEY).is_none());
    let views: Vec<WitnessAnswerView> =
        serde_json::from_value(shown["rounds"][0][WITNESS_ANSWERS_KEY].clone())
            .unwrap();
    assert_eq!(views.len(), 1);
    assert_eq!(views[0].questions.len(), 2);
    assert!(
        views[0]
            .note
            .contains("their text and answers are not shown")
    );
    assert!(shown["rounds"][0].get("witness_questions").is_none());
}

/// A round whose answers cannot be read says so where they would be
#[test]
fn the_join_says_what_it_could_not_read() {
    let attachments: Vec<_> = fixture::attachments()
        .into_iter()
        .filter(|a| a.name != "witness-qwen.json")
        .collect();
    let mut shown = fixture::decision_with(&attachments);
    let joined = join_witness_answers(&mut shown, &entry());
    assert_eq!(joined.notes, 1);
    let views: Vec<WitnessAnswerView> =
        serde_json::from_value(shown["rounds"][1][WITNESS_ANSWERS_KEY].clone())
            .unwrap();
    assert_eq!(views.len(), 2);
    assert_eq!(
        views[1].title,
        "Witness `qwen`: the answers to question 4 cannot be shown here"
    );

    // An attachment the record stores malformed: the others still read
    let mut shown = fixture::decision();
    shown["attachments"][2] = serde_json::json!({"name": 7});
    join_witness_answers(&mut shown, &entry());
    let views: Vec<WitnessAnswerView> =
        serde_json::from_value(shown["rounds"][1][WITNESS_ANSWERS_KEY].clone())
            .unwrap();
    assert!(views[0].unanswered.is_some());
    assert!(views[1].title.contains("cannot be shown here"), "{views:?}");
}

/// A record without witness questions, or not a decision, is left as is
#[test]
fn the_join_leaves_other_records_alone() {
    let mut plain = serde_json::json!({
        "rounds": [{"number": 1, "round_type": "independent", "responses": []}],
        "attachments": []
    });
    let before = plain.clone();
    assert_eq!(
        join_witness_answers(&mut plain, &entry()),
        Joined::default()
    );
    assert_eq!(plain, before);

    let mut other = serde_json::json!({"rounds": "not a list"});
    let before = other.clone();
    assert_eq!(
        join_witness_answers(&mut other, &entry()),
        Joined::default()
    );
    assert_eq!(other, before);
}

/// Every line the witness wrote is quoted, whatever it holds, and the
/// quote ends with the program's line, after a blank one: nothing the
/// witness wrote can stand as the record's own heading, or close the quote
#[test]
fn a_hostile_answer_is_quoted_and_bounded() {
    let mut shown = fixture::decision_answering(HOSTILE);
    join_witness_answers(&mut shown, &entry());
    let views: Vec<WitnessAnswerView> =
        serde_json::from_value(shown["rounds"][0][WITNESS_ANSWERS_KEY].clone())
            .unwrap();
    let answer = views[0].answer.as_deref().unwrap();
    let (quote, end) = answer.rsplit_once("\n\n").unwrap();
    // Every line break a reader might see, \r\n as one
    for line in quote.split('\n') {
        assert!(
            line == ">" || line.starts_with("> "),
            "{line:?} escapes the quote"
        );
        assert!(
            !line.chars().any(crate::threads::is_line_break),
            "{line:?} holds a line break"
        );
    }
    assert_eq!(
        end,
        format!(
            "End of the witness's answer ({} bytes of text in \
             `witness-fact-checker.json`).",
            HOSTILE.len()
        )
    );
    // The forged closing line is inside the quote
    assert!(quote.contains("\n> End of the witness's answer (9 bytes"));
    // Each break that is not a plain new line is shown by its code, at
    // the end of the line it ended
    assert!(quote.contains(
        "\n> > already quoted\n> \u{27E8}U+000D\u{27E9}\n> #### after a lone CR\u{27E8}U+2028\u{27E9}\n"
    ));
    for forged in [
        "> #### after a line separator\u{27E8}U+2029\u{27E9}\n",
        "> #### after a paragraph separator\u{27E8}U+0085\u{27E9}\n",
        "> #### after a NEL\n",
    ] {
        assert!(quote.contains(forged), "{forged:?} in\n{quote}");
    }
    // The witness's line count, one for one
    assert_eq!(
        quote.lines().count(),
        HOSTILE
            .replace("\r\n", "\n")
            .split(crate::threads::is_line_break)
            .count()
    );
}

#[test]
fn quoting_marks_every_line() {
    let none: [&str; 0] = [];
    assert_eq!(
        quoted(&none, "it", "a.json"),
        ">\n\nEnd of it (0 bytes of text in `a.json`)."
    );
    assert_eq!(
        quoted(&[""], "it", "a.json"),
        ">\n\nEnd of it (0 bytes of text in `a.json`)."
    );
    assert_eq!(
        quoted(&["a\n\nb\n"], "it", "a.json"),
        "> a\n>\n> b\n>\n\nEnd of it (5 bytes of text in `a.json`)."
    );
    // Blocks, parted by a quoted blank line; the count is their text's
    assert_eq!(
        quoted(&["a", "b\u{2028}c"], "it", "a.json"),
        "> a\n>\n> b\u{27E8}U+2028\u{27E9}\n> c\n\nEnd of it (6 bytes of text in 2 blocks in `a.json`)."
    );
}

/// A break other than `\n` or `\r\n` is shown by its code where it was,
/// and a `⟨` the witness wrote is shown by its code too, so a witness
/// cannot write what reads as the program's escape; the count is still
/// the text's own bytes
#[test]
fn quoting_shows_each_unusual_break_by_its_code() {
    let q = |s: &str| {
        quoted(&[s], "it", "a.json")
            .rsplit_once("\n\n")
            .unwrap()
            .0
            .to_string()
    };
    // The plain ones are not marked
    assert_eq!(q("a\nb\r\nc"), "> a\n> b\n> c");
    for (c, code) in [
        ('\r', "000D"),
        ('\u{0B}', "000B"),
        ('\u{0C}', "000C"),
        ('\u{1C}', "001C"),
        ('\u{1D}', "001D"),
        ('\u{1E}', "001E"),
        ('\u{85}', "0085"),
        ('\u{2028}', "2028"),
        ('\u{2029}', "2029"),
    ] {
        assert!(crate::threads::is_line_break(c));
        assert_eq!(
            q(&format!("a{c}b")),
            format!("> a\u{27E8}U+{code}\u{27E9}\n> b"),
            "{code}"
        );
        // A break that ends an empty line still says so
        assert_eq!(
            q(&format!("{c}b")),
            format!("> \u{27E8}U+{code}\u{27E9}\n> b"),
            "{code}"
        );
    }
    // A witness that writes the escape: its `⟨` is escaped, so the line
    // reads as text, not as a break
    let forged = "a \u{27E8}U+2028\u{27E9}";
    assert_eq!(q(forged), "> a \u{27E8}U+27E8\u{27E9}U+2028\u{27E9}");
    assert!(
        quoted(&[forged], "it", "a.json").ends_with(&format!(
            "({} bytes of text in `a.json`).",
            forged.len()
        ))
    );
    assert_eq!(escaped('\u{2028}'), "\u{27E8}U+2028\u{27E9}");
    // The note says how escapes read
    assert!(WITNESS_NOTE.contains("\u{27E8}U+2028\u{27E9}"));
    assert!(WITNESS_NOTE.contains("\u{27E8}U+27E8\u{27E9}"));
}

/// The order a reader meets an entry in, by the keys as served and by
/// [`reading::KEY_ORDER`]: `witness_answers` right after
/// `witness_questions`, and within an entry the framing, the questions, the
/// times, the answer, what went unanswered, the late messages
#[test]
fn the_runner_visible_order_is_pinned() {
    let view = WitnessAnswerView {
        title: "t".into(),
        note: "n".into(),
        questions: vec!["q".into()],
        questions_sent_at: Some("s".into()),
        answer_sent_at: Some("s".into()),
        answer_received_at: Some("r".into()),
        answer: Some("a".into()),
        unanswered: Some("u".into()),
        late: vec![LateMessageView {
            title: "t".into(),
            text: "x".into(),
        }],
    };
    let json = serde_json::to_value(&view).unwrap();
    let order = [
        "title",
        "note",
        "questions",
        "questions_sent_at",
        "answer_sent_at",
        "answer_received_at",
        "answer",
        "unanswered",
        "late",
    ];
    let read: Vec<&str> = reading::ordered(json.as_object().unwrap())
        .into_iter()
        .map(|(k, _)| k.as_str())
        .collect();
    assert_eq!(read, order);
    let late: Vec<&str> =
        reading::ordered(json["late"][0].as_object().unwrap())
            .into_iter()
            .map(|(k, _)| k.as_str())
            .collect();
    assert_eq!(late, ["title", "text"]);
    // The item and a late message are headed by their own title (which a
    // renderer then leaves out of their fields), and by no other key
    for key in order {
        assert_eq!(
            reading::item_title(
                Some(WITNESS_ANSWERS_KEY),
                0,
                &serde_json::json!({key: "x"})
            ) == "x",
            key == "title",
            "{key}"
        );
    }
    assert!(reading::TITLED_ITEMS.contains(&WITNESS_ANSWERS_KEY));
    // Its late messages, there only (review of 0.179.0), and last, as
    // the runner renders them after the exchange's other fields
    assert!(!reading::TITLED_ITEMS.contains(&"late"));
    assert_eq!(reading::TITLED_WITHIN, "late");
    assert_eq!(order.last(), Some(&reading::TITLED_WITHIN));
    // In a round, last, in place of the signed questions it folds in
    let mut shown = fixture::decision();
    join_witness_answers(&mut shown, &entry());
    let keys: Vec<&str> =
        reading::ordered(shown["rounds"][1].as_object().unwrap())
            .into_iter()
            .map(|(k, _)| k.as_str())
            .collect();
    assert!(!keys.contains(&"witness_questions"), "{keys:?}");
    assert_eq!(keys.last(), Some(&WITNESS_ANSWERS_KEY), "{keys:?}");
}

fn views_of(shown: &serde_json::Value, round: usize) -> Vec<WitnessAnswerView> {
    serde_json::from_value(shown["rounds"][round][WITNESS_ANSWERS_KEY].clone())
        .unwrap()
}

/// A round whose `witness_questions` does not read says so
#[test]
fn a_malformed_round_is_said() {
    let mut shown = fixture::decision();
    shown["rounds"][0]["witness_questions"] =
        serde_json::json!([{"seat": "nobody"}]);
    join_witness_answers(&mut shown, &entry());
    let views = views_of(&shown, 0);
    assert_eq!(
        views[0].title,
        "This round's witness questions cannot be read"
    );
    assert!(views[0].note.contains("submit_feedback"));
    // The rest still read, and what round 1 asked is said as not shown
    assert_eq!(views_of(&shown, 1).len(), 3, "{:?}", views_of(&shown, 1));
}

/// Rounds that are not a list: said at the record's level
#[test]
fn unreadable_rounds_are_said_at_the_record_level() {
    let mut shown = fixture::decision();
    shown["rounds"] = serde_json::json!({"1": "x"});
    let joined = join_witness_answers(&mut shown, &entry());
    assert_eq!(joined.notes, 1);
    let views: Vec<WitnessAnswerView> =
        serde_json::from_value(shown[WITNESS_ANSWERS_KEY].clone()).unwrap();
    assert!(
        views[0]
            .note
            .contains("`witness-fact-checker.json`, `witness-qwen.json`")
    );
}

/// Attachments that are not a list: each asked round says so
#[test]
fn unreadable_attachments_are_said_in_each_round() {
    let mut shown = fixture::decision();
    shown["attachments"] = serde_json::json!("x");
    join_witness_answers(&mut shown, &entry());
    for round in [0, 1] {
        let views = views_of(&shown, round);
        assert!(
            views.iter().all(|v| v
                .note
                .contains("attachments are stored malformed as a whole")),
            "{views:?}"
        );
    }
}

/// An attachment there but malformed is said to be there, not missing; one
/// with no readable name is counted as possibly it
#[test]
fn a_malformed_attachment_is_not_called_missing() {
    let mut shown = fixture::decision();
    shown["attachments"][1]["content"] = serde_json::json!(7);
    join_witness_answers(&mut shown, &entry());
    let note = &views_of(&shown, 0)[0].note;
    assert!(
        note.contains("the record has an attachment by that name, but it is stored malformed"),
        "{note}"
    );

    let mut shown = fixture::decision();
    shown["attachments"][1] = serde_json::json!({"name": 7});
    join_witness_answers(&mut shown, &entry());
    let note = &views_of(&shown, 0)[0].note;
    assert!(
        note.contains("1 of its attachments are stored malformed"),
        "{note}"
    );
}

/// Exchanges in a testimony that no round points to are said, in the last
/// round that asked the witness, or the record's last round
#[test]
fn exchanges_no_round_points_to_are_said() {
    let mut shown = fixture::decision();
    // Round 2 forgets its question to the fact checker; round 1 forgets
    // everything
    shown["rounds"][1]["witness_questions"] =
        serde_json::to_value(&fixture::questions(2)[1..]).unwrap();
    shown["rounds"][0]
        .as_object_mut()
        .unwrap()
        .remove("witness_questions");
    join_witness_answers(&mut shown, &entry());
    assert!(shown["rounds"][0].get(WITNESS_ANSWERS_KEY).is_none());
    let views = views_of(&shown, 2);
    let [more] = views.as_slice() else {
        panic!("{views:?}");
    };
    assert_eq!(
        more.title,
        "Witness `fact-checker`: 2 exchange(s) and 1 unanswered question(s) listed in \
         `witness-fact-checker.json` not shown here"
    );
    assert!(
        more.note
            .contains("attachment=\"witness-fact-checker.json\"")
    );
    // Nothing further of qwen's: its one batch is shown
    assert_eq!(views_of(&shown, 1).len(), 1);
}

/// A testimony that numbers a batch otherwise than the round it is shown
/// under says so
#[test]
fn a_round_the_testimony_numbers_otherwise_is_said() {
    let mut shown = fixture::decision();
    // Round 3 points at round 1's batch too
    shown["rounds"][2]["witness_questions"] =
        serde_json::to_value(&fixture::questions(1)[..1]).unwrap();
    join_witness_answers(&mut shown, &entry());
    let views = views_of(&shown, 2);
    assert_eq!(
        views[0].title,
        "Witness `fact-checker` (The Council's fact checker), round 1 by its testimony, shown \
         under round 3: answer to question 1"
    );
    assert!(views[0].note.contains("they disagree"));
    assert!(!views_of(&shown, 0)[0].title.contains("by its testimony"));
}

/// No double spaces in what the program writes
#[test]
fn notes_are_spaced_once() {
    let mut shown = fixture::decision();
    join_witness_answers(&mut shown, &entry());
    for round in [0, 1] {
        for v in views_of(&shown, round) {
            assert!(!v.note.contains("  "), "{}", v.note);
            assert!(!v.unanswered.unwrap_or_default().contains("  "));
        }
    }
}
