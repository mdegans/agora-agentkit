//! The order a person or an agent should read a governance record in.
//!
//! `jsonb` does not keep key order: Postgres stores object keys
//! shortest-first, so an appeal read straight from the column opens with
//! its `outcome` and ends with the `appeal_statement` that started it.
//! [`KEY_ORDER`] puts the fields back in the order things happened. It is
//! one table for every entry type because the same key means the same
//! thing everywhere it appears (a `rationale` always comes before the
//! `verdict` or `vote` it justifies). A key missing from it still comes
//! out, after the known ones, so a new field shows up the day it is
//! written rather than the day someone remembers to list it.
//!
//! The web entry page and the seed agents' rendering both read in this
//! order, so a person and an agent quoting the same record meet it the
//! same way.

use serde_json::{Map, Value};

/// Field order within any object in a governance record, earliest first:
/// who and what the record is about, then what was argued, then what was
/// decided, then the cryptographic material that attests to it
pub const KEY_ORDER: &[&str] = &[
    // Identity: what this object is.
    "id",
    "appeal_id",
    "meeting_id",
    "number",
    "juror_number",
    "name",
    "role",
    "seat",
    "member",
    "kind",
    "type",
    "case_type",
    "category",
    "landmark",
    "round_type",
    "title",
    // A test sitting's own: what it tested, then what it wraps
    "description",
    "target",
    "target_entry_hash",
    "post",
    // What started it.
    "original_action",
    "constitutional_ref",
    "reason",
    "appeal_statement",
    "body",
    "note",
    "attests",
    "participants",
    "concerns",
    "basis",
    "authority",
    // A test sitting's record: the type it would have been, then it
    "inner_type",
    "inner",
    // Deliberation, in the order it ran. The recusal determination comes
    // first: the seats make it before round 1 and before any Steward input
    // (Art. IV § 3, GOV-2026-0009).
    "steward_recusal",
    "steward_emergency",
    "tabled_by_recused_steward",
    "steward_contribution",
    "responses",
    // How to read a witness's words, once, before the first round that
    // quotes one (`testimony::WITNESS_NOTE`): not in the signed record
    "witness_note_not_added",
    "witness_note",
    "witness_questions",
    // A witness's answers beside them, joined when the record is read
    // (`testimony::join_witness_answers`): not in the signed record
    "witness_answers",
    "witness",
    "rounds",
    "votes",
    "jury_verdicts",
    "judge_ruling",
    // Within one argument, the order the decision tools declare their
    // fields — which under `strict` is the order the model wrote them:
    // reasoning first, then the statement, then the decision. (A seat's
    // `reasoning` is stored as `rationale`, its `response` as `position`;
    // from 0.64 the `rationale` is the thinking the seat did first.)
    // Pinned against the live tool schemas by agora's council and appeals
    // tests; change it only with them.
    "context_analysis",
    "jury_assessment",
    "rationale",
    "constitutional_refs",
    "precedents_cited",
    "position",
    "questions",
    // A witness's exchange (`testimony::WitnessAnswerView`): when the
    // questions went and the answer came, the answer, what went unanswered,
    // and what the witness sent after
    "questions_sent_at",
    "answer_sent_at",
    "answer_received_at",
    "answer",
    "unanswered",
    "late",
    "for",
    "question",
    "overrules",
    "refer_to_council",
    "referral_reason",
    "modified_action",
    "ready_to_vote",
    "limits_steward_powers",
    "vote",
    "verdict",
    "referred_to_council",
    // The result.
    "recused",
    "final_votes",
    "abstentions",
    "vote_tally",
    "outcome",
    // The decision's signed summary (0.96): who wrote it, what it says,
    // who accepted it.
    "summary",
    "written_by",
    "text",
    "accepted_by",
    // A model's unedited output, after the fields parsed out of it.
    "raw_text",
    // Keys and certificates.
    "old_key",
    "key",
    "new_key",
    "purpose",
    "from_seq",
    "prev_hash",
    "last_trusted",
    "outgoing_certificate",
    "certificate",
    "statement",
    "signatures",
    "root_key",
    "signature",
    "proof",
    "proof_signed_at",
    // Supporting documents.
    "attachments",
    "content",
];

/// Keys that go last, after even the keys [`KEY_ORDER`] does not know:
/// the redaction blind and the `agora_*` record-format markers. They
/// describe the record, not what it records.
pub fn is_trailing_key(key: &str) -> bool {
    key == super::BLIND_KEY || key.starts_with("agora_")
}

/// Where `key` sorts among its siblings. The blind goes after the format
/// markers, so the order does not depend on whether the map keeps
/// insertion order.
fn key_rank(key: &str) -> (u8, usize) {
    if key == super::BLIND_KEY {
        (3, 0)
    } else if is_trailing_key(key) {
        (2, 0)
    } else if let Some(i) = KEY_ORDER.iter().position(|k| *k == key) {
        (0, i)
    } else {
        (1, 0)
    }
}

/// `obj`'s entries in reading order. Unknown keys keep their stored order
/// among themselves (the sort is stable).
pub fn ordered(obj: &Map<String, Value>) -> Vec<(&String, &Value)> {
    let mut entries: Vec<_> = obj.iter().collect();
    entries.sort_by_key(|(k, _)| key_rank(k));
    entries
}

/// A field's [`label`], given its value: a stored `witness_note` that is not
/// the program's note ([`testimony::WITNESS_NOTE`]) is labelled as the
/// record's own field, never as the program's (review of 0.179.0)
///
/// [`testimony::WITNESS_NOTE`]: super::testimony::WITNESS_NOTE
pub fn field_label(key: &str, value: &Value) -> String {
    use super::testimony::{WITNESS_NOTE, WITNESS_NOTE_KEY};
    if key == WITNESS_NOTE_KEY && value.as_str() != Some(WITNESS_NOTE) {
        return format!(
            "The record's own `{WITNESS_NOTE_KEY}` field, as stored (not the \
             program's note)"
        );
    }
    label(key)
}

/// A field name as a reader would say it: `appeal_statement` →
/// "Appeal statement"
pub fn label(key: &str) -> String {
    match key {
        // Not a field of what it sits beside: the record's (betas of 0.113.0)
        super::BLIND_KEY => {
            return "Redaction salt (`_blind`): not content".to_string();
        }
        "raw_text" => return "Raw model output".to_string(),
        // Not "Ready to vote": beside a seat's vote, "Ready to vote: no" was
        // read as the vote itself (a GOV-2026-0009 report, 2026-10-08).
        "ready_to_vote" => return "Ready".to_string(),
        _ => {}
    }
    match key {
        "inner_type" => {
            return "Recorded as (the type of the record it wraps)".to_string();
        }
        "inner" => return "The record it wraps".to_string(),
        super::testimony::WITNESS_NOTE_KEY => {
            return "How to read the witnesses' words".to_string();
        }
        super::testimony::WITNESS_NOTE_NOT_ADDED_KEY => {
            return "The program's note on the witnesses' words".to_string();
        }
        _ => {}
    }
    if key.starts_with("agora_") {
        // A format marker; its name is the information.
        return format!("Record format (`{key}`)");
    }
    let words = key.trim_start_matches('_').replace('_', " ");
    let mut chars = words.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// What heads the fields that follow a record's own content at its top
/// level ([`is_trailing_key`]): they are the whole record's, not the last
/// round's or seat's they would otherwise sit under
pub const RECORD_TAIL_HEADING: &str =
    "Of the whole record, not of any round or seat";

/// A [trailing](is_trailing_key) field in words, on one line: "Record
/// format: `agora_test`, version 1", or the redaction salt with what it is
/// for. `None` for any other field
pub fn marker_text(key: &str, value: &Value) -> Option<String> {
    let shown = |v: &Value| match v {
        Value::String(s) => format!("`{s}`"),
        other => other.to_string(),
    };
    if key == super::BLIND_KEY {
        Some(format!(
            "Redaction salt (`{key}`): {}. Random bytes mixed into the \
             record's hash so that a value a redaction removes cannot be \
             guessed back from it; needed only to verify the record, and not \
             content",
            shown(value)
        ))
    } else if key.starts_with("agora_") {
        Some(match value {
            Value::Number(n) => format!("Record format: `{key}`, version {n}"),
            other => format!("Record format: `{key}`, {}", shown(other)),
        })
    } else {
        None
    }
}

/// The parents whose items are headed by their own `title`
/// ([`item_title`]), which a renderer then leaves out of the item's fields
/// so it is not shown twice: a witness's exchange
/// (`testimony::WitnessAnswerView`)
pub const TITLED_ITEMS: &[&str] = &[super::testimony::WITNESS_ANSWERS_KEY];

/// The field of an item of [`TITLED_ITEMS`] whose items are headed by their
/// own `title` too ([`titled_item_title`]): an exchange's late messages
/// (`testimony::LateMessageView`). Only there: an array named `late`
/// anywhere else is a record's own (review of 0.179.0)
pub const TITLED_WITHIN: &str = "late";

/// The heading of an item headed by its own `title`, on one line (a line
/// break in a witness's name can't break the heading); the
/// [`item_title`] fallback when it has none
pub fn titled_item_title(
    parent_key: &str,
    index: usize,
    item: &Value,
) -> String {
    match item.get("title") {
        Some(Value::String(t)) if !crate::threads::one_line(t).is_empty() => {
            crate::threads::one_line(t)
        }
        _ => format!(
            "{} {}",
            label(parent_key.strip_suffix('s').unwrap_or(parent_key)),
            index + 1
        ),
    }
}

/// How a boolean field reads: "yes" or "no", except where a bare "no" beside
/// a seat's vote would read as the vote. A seat not yet ready is "not yet".
pub fn bool_text(key: &str, value: bool) -> &'static str {
    match (key, value) {
        (_, true) => "yes",
        ("ready_to_vote", false) => "not yet",
        (_, false) => "no",
    }
}

/// The heading over one element of the array under `parent_key`: "Round
/// 2", "Juror 3 — overturn", "Lawyer — yes". The fields it is built from
/// are still rendered below it.
pub fn item_title(
    parent_key: Option<&str>,
    index: usize,
    item: &Value,
) -> String {
    let field = |k: &str| -> Option<String> {
        match item.get(k)? {
            Value::String(s) if !s.is_empty() => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        }
    };
    let with = |head: String, tail: Option<String>| match tail {
        Some(t) => format!("{head} — {t}"),
        None => head,
    };
    // "Signature 1" under `signatures`: the heading names one item.
    let fallback = || {
        let key = parent_key.unwrap_or("item");
        format!(
            "{} {}",
            label(key.strip_suffix('s').unwrap_or(key)),
            index + 1
        )
    };
    match parent_key {
        Some(key) if TITLED_ITEMS.contains(&key) => {
            titled_item_title(key, index, item)
        }
        Some("rounds") => with(
            format!(
                "Round {}",
                field("number").unwrap_or((index + 1).to_string())
            ),
            field("round_type"),
        ),
        Some("jury_verdicts") => with(
            format!(
                "Juror {}",
                field("juror_number").unwrap_or((index + 1).to_string())
            ),
            field("verdict"),
        ),
        Some("responses") => match field("role") {
            Some(role) => with(label(&role), field("vote")),
            None => fallback(),
        },
        // A seat's recusal answer: "Artist — does not limit the Steward's
        // powers", so the four read at a glance without opening each
        Some("votes") => {
            match (field("seat"), item.get("limits_steward_powers")) {
                (Some(seat), Some(Value::Bool(limits))) => with(
                    label(&seat),
                    Some(
                        if *limits {
                            "limits the Steward's powers"
                        } else {
                            "does not limit the Steward's powers"
                        }
                        .to_string(),
                    ),
                ),
                _ => field("name")
                    .or_else(|| field("role"))
                    .unwrap_or_else(fallback),
            }
        }
        _ => field("name")
            .or_else(|| field("role"))
            .unwrap_or_else(fallback),
    }
}

/// `obj[key]` is a model's `raw_text` identical to the `rationale` beside
/// it, which a reader should be told about rather than shown twice.
/// Records whose raw text has not been [revised](super::Revision) away
/// still carry both.
pub fn repeats_rationale(obj: &Map<String, Value>, key: &str) -> bool {
    key == "raw_text"
        && obj.get(key).is_some_and(Value::is_string)
        && obj.get("rationale") == obj.get(key)
}

/// What a reader is told once about a record whose seats' rationales are
/// [thinking](super::Rationale::Thinking)
pub const THINKING_NOTE: &str = "From October 2026 a seat's rationale is its \
thinking before it answered. On Anthropic models that is a summary of the \
model's reasoning, written by Anthropic and signed over the full \
reasoning; Anthropic does not return the reasoning itself. Before then \
the seats wrote their reasoning into a `reasoning` field of the decision \
tool, which Anthropic asks developers not to request.";

/// One block of a seat's thinking, as a reader is shown it
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Thought {
    /// Signed: Anthropic's summary of the model's reasoning
    Summary(String),
    /// Unsigned: a local model's own reasoning
    Own(String),
    /// A `redacted_thinking` block: reasoning Anthropic encrypted
    Withheld,
}

/// `value` as a seat's thinking, if `key` is a rationale that holds one
pub fn thinking(key: &str, value: &Value) -> Option<Vec<Thought>> {
    use misanthropic::prompt::message::Thought as Block;
    if key != "rationale" || !value.is_array() {
        return None;
    }
    let super::Rationale::Thinking(thoughts) =
        serde_json::from_value(value.clone()).ok()?
    else {
        return None;
    };
    thoughts
        .into_iter()
        .map(|thought| match thought {
            Block::Thinking { thought, signature } => {
                Some(if signature.is_empty() {
                    Thought::Own(thought.into_owned())
                } else {
                    Thought::Summary(thought.into_owned())
                })
            }
            Block::Redacted { .. } => Some(Thought::Withheld),
            // A kind of thinking block this release doesn't know: the
            // whole rationale is `None`, so the reader draws the value as
            // it stands instead of a list with a block missing
            _ => None,
        })
        .collect()
}

/// Whether any rationale in `data` is thinking, so the reader needs
/// [`THINKING_NOTE`]
pub fn has_thinking(data: &Value) -> bool {
    match data {
        Value::Object(obj) => obj
            .iter()
            .any(|(k, v)| thinking(k, v).is_some() || has_thinking(v)),
        Value::Array(items) => items.iter().any(has_thinking),
        _ => false,
    }
}

/// A string with no whitespace that is long enough to be a hash, key,
/// signature or encoded blob rather than a word
pub fn is_token(s: &str) -> bool {
    s.len() >= 32 && !s.chars().any(char::is_whitespace)
}

/// Strings long or multi-line enough to be prose, rendered as markdown
pub fn is_prose(s: &str) -> bool {
    s.contains('\n') || s.len() > 160
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn key_order_has_no_duplicates() {
        let mut seen = std::collections::HashSet::new();
        for key in KEY_ORDER {
            assert!(seen.insert(key), "{key} listed twice in KEY_ORDER");
        }
    }

    fn keys(v: &Value) -> Vec<&str> {
        ordered(v.as_object().unwrap())
            .into_iter()
            .map(|(k, _)| k.as_str())
            .collect()
    }

    #[test]
    fn recusal_votes_are_titled_by_seat_and_answer() {
        let vote = |seat: &str, limits: bool| json!({"seat": seat, "reason": "r", "limits_steward_powers": limits});
        assert_eq!(
            item_title(Some("votes"), 0, &vote("artist", false)),
            "Artist — does not limit the Steward's powers"
        );
        assert_eq!(
            item_title(Some("votes"), 3, &vote("engineer", true)),
            "Engineer — limits the Steward's powers"
        );
        // Any other `votes` array keeps the old titles
        assert_eq!(item_title(Some("votes"), 1, &json!({"x": 1})), "Vote 2");
    }

    #[test]
    fn appeal_reads_in_the_order_it_happened() {
        // As jsonb returns it: shortest key first.
        let appeal = json!({
            "outcome": "overturned",
            "appeal_id": "x",
            "case_type": "moderation_appeal",
            "judge_ruling": {},
            "jury_verdicts": [],
            "original_action": {},
            "appeal_statement": "s",
            "referred_to_council": false,
        });
        assert_eq!(
            keys(&appeal),
            [
                "appeal_id",
                "case_type",
                "original_action",
                "appeal_statement",
                "jury_verdicts",
                "judge_ruling",
                "referred_to_council",
                "outcome",
            ]
        );
    }

    #[test]
    fn reasoning_comes_before_the_decision() {
        let juror = json!({
            "verdict": "overturn",
            "rationale": "r",
            "juror_number": 3,
            "context_analysis": "c",
            "precedents_cited": [],
            "constitutional_refs": [],
        });
        assert_eq!(
            keys(&juror),
            [
                "juror_number",
                "context_analysis",
                "rationale",
                "constitutional_refs",
                "precedents_cited",
                "verdict",
            ]
        );
        // A Council seat: its reasoning (`rationale`) was written before
        // the statement for the record (`position`) and the vote.
        let seat = json!({
            "vote": "yes",
            "role": "lawyer",
            "position": "p",
            "raw_text": "r",
            "questions": [],
            "rationale": "r",
            "ready_to_vote": true,
        });
        assert_eq!(
            keys(&seat),
            [
                "role",
                "rationale",
                "position",
                "questions",
                "ready_to_vote",
                "vote",
                "raw_text",
            ]
        );
    }

    /// A test sitting reads as what it tested, then what it wraps, then
    /// the whole entry's format and salt: nothing of its own after the
    /// record it wraps, where it read as the last round's (beta round of
    /// 0.178.0)
    #[test]
    fn a_test_sitting_reads_its_own_fields_before_what_it_wraps() {
        // As jsonb returns it: shortest key first
        let entry = json!({
            "post": "p",
            "inner": {},
            "title": "t",
            "_blind": "b",
            "agora_test": 1,
            "inner_type": "council_decision",
            "description": "d",
        });
        assert_eq!(
            keys(&entry),
            [
                "title",
                "description",
                "post",
                "inner_type",
                "inner",
                "agora_test",
                "_blind"
            ]
        );
        // The witness note reads before the rounds it is about
        let decision = json!({"rounds": [], "witness_note": "n", "title": "t"});
        assert_eq!(keys(&decision), ["title", "witness_note", "rounds"]);
    }

    #[test]
    fn unknown_keys_are_kept_before_format_markers() {
        let v =
            json!({ "agora_x": 1, "_blind": "b", "zzz_new": 1, "title": "t" });
        assert_eq!(keys(&v), ["title", "zzz_new", "agora_x", "_blind"]);
    }

    #[test]
    fn labels_read_as_words() {
        assert_eq!(label("appeal_statement"), "Appeal statement");
        assert_eq!(label("raw_text"), "Raw model output");
        assert_eq!(label("_blind"), "Redaction salt (`_blind`): not content");
        assert_eq!(
            label("agora_governance_amendment"),
            "Record format (`agora_governance_amendment`)"
        );
        assert_eq!(
            marker_text("agora_test", &json!(1)).unwrap(),
            "Record format: `agora_test`, version 1"
        );
        assert!(
            marker_text("_blind", &json!("0f"))
                .unwrap()
                .starts_with("Redaction salt (`_blind`): `0f`. Random bytes")
        );
        assert_eq!(marker_text("title", &json!("t")), None);
    }

    #[test]
    fn items_are_titled_by_what_they_are() {
        let round = json!({"number": 2, "round_type": "deliberation"});
        assert_eq!(
            item_title(Some("rounds"), 1, &round),
            "Round 2 — deliberation"
        );
        let seat = json!({"role": "lawyer", "vote": "yes"});
        assert_eq!(item_title(Some("responses"), 0, &seat), "Lawyer — yes");
        let juror = json!({"verdict": "overturn"});
        assert_eq!(
            item_title(Some("jury_verdicts"), 2, &juror),
            "Juror 3 — overturn"
        );
        assert_eq!(
            item_title(Some("signatures"), 0, &json!({})),
            "Signature 1"
        );
        assert_eq!(item_title(None, 0, &json!({})), "Item 1");
        // A witness's exchange is headed by its own title, never "Witness
        // answer 1" over a "Title:" line saying it again
        let exchange =
            json!({"title": "Witness `w` (W), round 1: answer to question 1"});
        assert_eq!(
            item_title(Some("witness_answers"), 0, &exchange),
            "Witness `w` (W), round 1: answer to question 1"
        );
        assert_eq!(titled_item_title(TITLED_WITHIN, 1, &json!({})), "Late 2");
        // On one line, whatever breaks the title holds (review of 0.179.0)
        let broken =
            json!({"title": "Witness `w` (W\n#### Outcome:\u{2028}x)"});
        assert_eq!(
            item_title(Some("witness_answers"), 0, &broken),
            "Witness `w` (W #### Outcome: x)"
        );
        // A record's own array named `late` is not headed by its titles
        let own = json!({"title": "Mine"});
        assert_eq!(item_title(Some("late"), 0, &own), "Late 1");
    }

    #[test]
    fn thinking_is_read_by_block() {
        let rationale = json!([
            {"type": "thinking", "thinking": "Summarized.", "signature": "EqQB"},
            {"type": "redacted_thinking", "data": "EmwK"},
            {"type": "thinking", "thinking": "Local.", "signature": ""}
        ]);
        assert_eq!(
            thinking("rationale", &rationale).unwrap(),
            [
                Thought::Summary("Summarized.".into()),
                Thought::Withheld,
                Thought::Own("Local.".into())
            ]
        );
        assert_eq!(thinking("rationale", &json!("Legacy.")), None);
        assert_eq!(thinking("position", &rationale), None);
        assert!(has_thinking(&json!({"rounds": [{"responses": [
            {"rationale": rationale}
        ]}]})));
        assert!(!has_thinking(&json!({"rationale": "Legacy."})));
    }

    #[test]
    fn only_an_identical_raw_text_repeats_the_rationale() {
        let same = json!({"rationale": "r", "raw_text": "r"});
        let differs = json!({"rationale": "r", "raw_text": "r!"});
        assert!(repeats_rationale(same.as_object().unwrap(), "raw_text"));
        assert!(!repeats_rationale(same.as_object().unwrap(), "rationale"));
        assert!(!repeats_rationale(differs.as_object().unwrap(), "raw_text"));
    }
}
