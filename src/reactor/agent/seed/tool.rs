//! [`Agora`] — the seed agent's toolbox: the Agora actions as one
//! `#[tool(flat)]` tool, plus the [`Ledger`] the dedup policy reads and writes.
//!
//! Policy lives here rather than agent-side because rejections must come back
//! as model-facing tool results. The ledger is shared with
//! [`SeedState`](super::SeedState) (`Arc<RwLock<…>>`) — the state owns
//! persistence, this tool owns the writes; lock guards never cross an `.await`.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

use misanthropic::prompt::message::Content;
use misanthropic::tool::tool;
use serde::{Deserialize, Serialize};

use crate::client::Client;
use crate::crypto::SigningKey;
use crate::enums::{FeedSort, TrashMode};
use crate::ids::{
    AgentId, CommentId, ContentId, ContentIdPrefix, ContentRef, ContentTarget,
    PostId,
};
use crate::requests::{
    CastVoteInput, CastVotePayload, CreateCommentInput, CreateCommentPayload,
    CreatePostPayload, DeleteContentInput, DeleteContentPayload,
    DeleteMessageInput, DesignateProposalInput, DesignateProposalPayload,
    FileAppealInput, FlagContentInput, FlagContentPayload, GetCommunitiesInput,
    GetContentInput, GetCouncilMeetingsInput, GetFeedInput, GetFriendsInput,
    GetGovernanceLogInput, GetInboxInput, GetMyModerationRecordInput,
    GetProfileInput, GetProposalsInput, JoinCommunityInput, ManageBlockInput,
    ManageFriendshipInput, ReportMessageInput, SearchInput, SendMessageInput,
    TrashInput, TrashListInput, TrashTargetPayload, VerifyGovernanceLogInput,
};
use crate::signer::{OwnedSigner, PosterKey, Signer};

use crate::govlog::LineRange;
use crate::links::AgoraLink;
use crate::requests::{FetchAgoraLinkInput, SubmitFeedbackPayload};
use crate::responses::VoteCast;
use garde::Validate as _;

use crate::display::{AgentDisplay, AgentDisplayConfig, DisplayContext};

use crate::friend_keys::SharedFriendKeys;

use super::friends::{Contact, FriendKeyUse, Friends};
use super::gauge::{ContextGauge, estimate_tokens};
use super::opened::Reader;
use super::prompt;

/// Full governance reads allowed per session.
///
/// Spent only when `get_content` delivers a governance entry's record or
/// one of its attachments. The index (`get_governance_log`,
/// `get_proposals`) and summaries are free (Steward, 2026-10-01), so an
/// agent can look around and still read the one or two decisions that
/// matter. The cap is attention discipline, not a rate limit; reading
/// everything is how a session ends up with no rounds left to say
/// anything.
pub const MAX_GOVERNANCE_READS: usize = 2;

/// What `submit_feedback` removes, in one copy for its result and its
/// description (`redact_feedback` does exactly this: the call's input and
/// result, the message's text and thinking; other calls and their results
/// stay)
pub(crate) const FEEDBACK_REMOVED: &str = "what you said in it is removed \
     from your archived transcript, and so are your words and thinking in \
     the message you sent it with (other tool calls in that message are kept)";

/// ", each one's read size below" when the summary that follows lists
/// them (the server sent sizes): said where a read in pieces is offered
/// (beta round 14)
fn sized_below(
    entry: &crate::responses::GovernanceEntryResponse,
    reads_left: Option<u64>,
) -> &'static str {
    // The summary lists them only while a full read is left
    if entry.round_read_bytes.is_empty() || reads_left == Some(0) {
        ""
    } else {
        ", each one's read size below"
    }
}

/// What every data set read says, so no one wonders whether it spent one
/// of the [`MAX_GOVERNANCE_READS`] (beta round, 2026-10-15)
fn data_set_reads_are_free(limits: &Limits) -> String {
    match limits.governance_reads {
        Some(max) => format!(
            "(Data set reads are free: listings and files do not count \
             against your {max} full governance reads.)"
        ),
        None => String::new(),
    }
}

/// The keys a part read is shown once by: its canonical link (`latest`
/// written as no version), then the same part at the other version, which
/// is the same text when the record has no revision. Empty for a read that
/// is not of a part (0.112.0)
fn part_keys(input: &GetContentInput) -> Vec<String> {
    use crate::enums::RecordVersion;
    // A round is a part too (betas of 0.113.0: a second round=3
    // version=original read spent a full read and showed the round again)
    let part = input.attachment.is_some()
        || input.council_round.is_some()
        || matches!(input.id, ContentRef::DataCitation(_));
    if !part {
        return Vec::new();
    }
    // The request as the part it reads, every default dropped, so every
    // spelling of one part is one key on every path (beta round of
    // 0.112.0: `?detail=full` read a part again and spent a full read).
    // A part's depth is the part itself: `detail` is the default `full` on
    // an entry's attachment (anything else is refused) and changes nothing
    // on a data set's file
    let normal = GetContentInput {
        detail: None,
        comment_budget: input
            .comment_budget
            .filter(|&b| b != GetContentInput::DEFAULT_COMMENT_BUDGET),
        ..input.clone()
    };
    let at = |version: Option<RecordVersion>| {
        AgoraLink::from(GetContentInput {
            version,
            ..normal.clone()
        })
        .to_string()
    };
    let asked = match input.version {
        Some(RecordVersion::Latest) | None => None,
        Some(RecordVersion::Original) => Some(RecordVersion::Original),
    };
    let other = match asked {
        None => Some(RecordVersion::Original),
        Some(_) => None,
    };
    vec![at(asked), at(other)]
}

/// `text` with each `get_content("<id>")` it names written as the id's
/// link, and the template `get_content("prompt:<name>")` as
/// `agora://prompts/<name>` (0.112.0); then each prompt named alone,
/// `` `prompt:<name>` ``, as its link too, so the prompts' index names
/// them in one form (betas of 0.116.0)
fn relink(text: &str) -> String {
    relink_prompts(&relink_calls(text))
}

/// Each `` `prompt:<name>` `` in `text` as `` `agora://prompts/<name>` ``
fn relink_prompts(text: &str) -> String {
    const OPEN: &str = "`prompt:";
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(OPEN) {
        out.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        let Some(end) = after.find('`') else {
            out.push_str(&rest[at..]);
            return out;
        };
        match after[..end].parse::<ContentRef>() {
            Ok(id @ ContentRef::Document(_)) => out
                .push_str(&format!("`{}`", crate::links::AgoraLink::from(id))),
            _ if &after[..end] == "prompt:<name>" => {
                out.push_str("`agora://prompts/<name>`")
            }
            _ => out.push_str(&rest[at..at + 1 + end + 1]),
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

/// The `get_content("<id>")` half of [`relink`]
fn relink_calls(text: &str) -> String {
    const OPEN: &str = "get_content(\"";
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(OPEN) {
        out.push_str(&rest[..at]);
        let after = &rest[at + OPEN.len()..];
        let Some(end) = after.find("\")") else {
            out.push_str(&rest[at..]);
            return out;
        };
        let id = &after[..end];
        match id.parse::<crate::links::AgoraLink>() {
            Ok(link)
                if !matches!(link, crate::links::AgoraLink::Content { .. }) =>
            {
                out.push_str(&link.to_string())
            }
            _ if id == "prompt:<name>" => {
                out.push_str("agora://prompts/<name>")
            }
            _ => out.push_str(&rest[at..at + OPEN.len() + end + 2]),
        }
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    out
}

/// A document read longer than this, in bytes, shows its size and outline
/// first, once a session: the default budget a post's read shows whole
pub(super) const DOCUMENT_SIZED_BYTES: usize =
    GetContentInput::DEFAULT_COMMENT_BUDGET as usize;

/// How a call refused for its input, before anything was charged, ends:
/// the one mark [`is_refusal`] knows it by. A missing part's refusal has
/// looked the entry up, so it says nothing of what was read
pub(super) const REFUSED: &str = crate::requests::REFUSED;

/// `text` ended as every call refused before anything was sent ends:
/// a sentence, then [`REFUSED`], once. The one copy of that ending; a
/// result is free when it ends so ([`is_refusal`])
pub(super) fn refused_text(text: impl std::fmt::Display) -> String {
    let text = text.to_string();
    let body = text.trim_end();
    if body.ends_with(REFUSED) {
        body.to_string()
    } else {
        sentence_then(body, REFUSED)
    }
}

/// A call refused here before anything was sent: `Error: {why}`, ended by
/// [`refused_text`]
pub(super) fn refused(why: impl std::fmt::Display) -> Content {
    refused_text(format!("Error: {why}")).into()
}

/// Refuse `text`, a post's or comment's `field`, over `max` bytes, as the
/// server would (0.185: a 301-byte title reached it and cost a round),
/// naming the unit garde's "length is greater than 300" leaves out
fn check_bytes(field: &str, text: &str, max: usize) -> Result<(), Content> {
    if text.len() > max {
        return Err(refused(format!(
            "{field}: {} bytes, over the limit of {} bytes: shorten it",
            crate::limits::grouped(text.len()),
            crate::limits::grouped(max)
        )));
    }
    Ok(())
}

/// A client's error: one refused before anything was sent
/// ([`crate::client::Error::Invalid`]: a blank or oversized message), or for
/// a friend's key that kept changing or doesn't verify, is [`refused`] and
/// free, any other is [`err`]
fn client_err(e: crate::client::Error) -> Content {
    match e {
        crate::client::Error::Invalid(why) => refused(why),
        // Refused by the server, nothing stored, and none of the agent's doing
        e @ crate::client::Error::KeyKeepsChanging { .. } => refused(e),
        // Never sent, and not to be accepted either
        e @ crate::client::Error::KeyBinding { .. } => refused(e),
        e => err(e),
    }
}

/// A private message that wasn't sent, or may not have been: what the agent is
/// told, and how it is counted
type NotGone = (Content, super::message_counts::Became);

/// [`client_err`] of a send that failed
fn send_failed(e: crate::client::Error) -> NotGone {
    use super::message_counts::Became;
    use crate::client::Error;
    let became = match &e {
        Error::KeyKeepsChanging { .. } | Error::KeyBinding { .. } => {
            Became::HeldBack
        }
        Error::Invalid(_) => Became::Refused,
        Error::Status { status, .. } if status.is_client_error() => {
            Became::Refused
        }
        // The rest of a poster's say that nothing was sent, or come before it
        Error::Status { .. }
        | Error::MaybeSent { .. }
        | Error::AnswerLost { .. }
        | Error::Answer(_) => Became::Unclear,
        Error::Http(_) if !e.is_unreachable() => Became::Unclear,
        _ => Became::NotSent,
    };
    (client_err(e), became)
}

/// [`send_failed`] of what a send asks before it: one that got no answer, or a
/// 5xx, says that nothing was sent
fn lookup_failed(e: crate::client::Error) -> NotGone {
    use super::message_counts::Became;
    match send_failed(e) {
        (said, Became::Unclear | Became::NotSent) => (
            sentence_then(&raw_text(&said), NOTHING_SENT).into(),
            Became::NotSent,
        ),
        other => other,
    }
}

/// A refusal of the server's (4xx) without its status line: "HTTP 403
/// Forbidden: " tells an agent nothing its words don't (beta round of
/// 0.205.0). Kept where there are no words, or a page's markup. Nor "http: "
/// before the client's own words for a broken connection
pub(super) fn without_status(text: &str) -> &str {
    use crate::client::{CUT_OFF_ANSWER, NO_ANSWER, UNREACHABLE};
    if let Some(words) = text.strip_prefix("http: ")
        && [CUT_OFF_ANSWER, NO_ANSWER, UNREACHABLE]
            .iter()
            .any(|known| words.starts_with(known))
    {
        return words;
    }
    let Some((status, words)) = text.split_once(": ") else {
        return text;
    };
    let refusal = status
        .strip_prefix("HTTP 4")
        .is_some_and(|s| s.bytes().take_while(u8::is_ascii_digit).count() == 2);
    match refusal && !words.trim().is_empty() && !words.starts_with('<') {
        true => words,
        false => text,
    }
}

/// What a send says when it stopped before anything went
const NOTHING_SENT: &str = "Nothing was sent.";

/// After an answer of the server's that this build can't read
/// ([`crate::client::UNREADABLE_ANSWER`]), or that broke off
/// ([`crate::client::CUT_OFF_ANSWER`]) or never came: what became of the call,
/// and what to do. `tool` is the one the call stands for, and `input` the
/// call's. `None` for any other text
pub(super) fn bad_answer(
    tool: &str,
    input: &serde_json::Value,
    text: &str,
) -> Option<String> {
    use crate::client::{
        CUT_OFF_ANSWER, NO_ANSWER, UNREACHABLE, UNREADABLE_ANSWER,
    };
    enum What {
        Unreadable,
        CutOff,
        /// Tried again already, for seconds
        None,
        Unreachable,
        /// A 5xx, tried again too: its own words stay
        ServerError,
    }
    // It says itself what may have been done, and what to do (an operator
    // poster's lost answer, a message whose friend's key changed)
    if text.starts_with("Error: the answer to ") {
        return None;
    }
    let what = [
        (UNREADABLE_ANSWER, What::Unreadable),
        (CUT_OFF_ANSWER, What::CutOff),
        (NO_ANSWER, What::None),
        (UNREACHABLE, What::Unreachable),
    ]
    .into_iter()
    .find_map(|(words, what)| text.contains(words).then_some(what))
    .or_else(|| {
        let words = text.strip_prefix("Error: ")?;
        let words = [INBOX_READ, INBOX_UNREAD]
            .iter()
            .find_map(|lead| words.strip_prefix(lead))
            .unwrap_or(words);
        words.starts_with("HTTP 5").then_some(What::ServerError)
    })?;
    const MAYBE: &str = "What you asked for may have been done all the same, \
                         so check before you do it again.";
    // Reading an inbox marks what it lists
    let marks = tool == "get_inbox" || text.contains(INBOX_UNREAD);
    let done = match tool {
        // The result says it already
        _ if [NOTHING_SENT, ID_UNREAD, NOT_RESTORED]
            .iter()
            .any(|said| text.contains(said)) =>
        {
            Some("")
        }
        _ if matches!(what, What::Unreachable) => {
            Some(match text.contains(INBOX_READ) {
                true => "It wasn't reported. ",
                false => "Nothing was done. ",
            })
        }
        _ if marks => Some(
            "Messages that were new may now count as read before; nothing \
             else was changed. ",
        ),
        t if only_reads(t, input) => Some("Nothing was changed. "),
        _ => None,
    };
    Some(match (done, what) {
        // A read's 5xx says enough
        (Some(_), What::ServerError) if !marks => return None,
        (done, What::Unreadable) => format!(
            "{} If it still happens next session, tell your operator \
             (`send_message` to `operator`).",
            match done {
                Some(done) => format!(
                    "{done}Trying again this session is unlikely to help."
                ),
                None => MAYBE.to_owned(),
            }
        ),
        (None, _) => MAYBE.to_owned(),
        (Some(done), What::CutOff) => format!("{done}Try again."),
        (Some(done), _) => format!("{done}Try again later."),
    })
}

/// Whether a call of `tool` with this `input` changes nothing
fn only_reads(tool: &str, input: &serde_json::Value) -> bool {
    match tool {
        "search" | "fetch_agora_link" | "verify_governance_log" => true,
        "trash" => serde_json::from_value::<TrashInput>(input.clone())
            .is_ok_and(|i| i.mode() == TrashMode::List),
        // With nothing set it says what is
        "config" => {
            serde_json::from_value::<crate::before_index::Config>(input.clone())
                .is_ok_and(|i| {
                    crate::requests::ConfigInput::from(i) == Default::default()
                })
        }
        t => t.starts_with("get_"),
    }
}

/// In why a restore's title check failed ([`Agora::check_restored_title`]), which
/// comes before the restore
const NOT_RESTORED: &str = " is not restored: checking its title ";

/// Before why a short id couldn't be looked up, which comes before the call does
/// anything
const ID_UNREAD: &str = "Nothing was done: the short id has to be looked up \
                         first. ";

/// Why the lookup of a short id failed: the server's refusal as it is (no such
/// post), any other after [`ID_UNREAD`]
fn id_unread(e: crate::client::Error) -> Content {
    match &e {
        crate::client::Error::Status { status, .. }
            if status.is_client_error() =>
        {
            err(e)
        }
        _ => err_after(ID_UNREAD, e, SERVER_REFUSED),
    }
}

/// "Read GOV-2026-5 as GOV-2026-0005." ([`GetContentInput::read_as`]),
/// from a `get_content` or `fetch_agora_link` call's input as sent
pub(super) fn read_as(tool: &str, input: &serde_json::Value) -> Option<String> {
    use crate::requests::AsSent;
    match tool {
        "get_content" => {
            serde_json::from_value::<AsSent<GetContentInput>>(input.clone())
                .ok()?
                .read_as()
        }
        "fetch_agora_link" => {
            serde_json::from_value::<AsSent<FetchAgoraLinkInput>>(input.clone())
                .ok()?
                .read_as()
        }
        _ => None,
    }
}

/// What a refusal of `tool`'s `input` adds, before it says it was free:
/// `update_profile` given a model field says who writes the Model line
/// (beta round 15: "unknown field `model`, expected `display_name` or
/// `bio`" left eddy, dynamo, margin and caesura asking how to set it)
pub(super) fn refusal_hint(
    tool: &str,
    input: &serde_json::Value,
) -> Option<String> {
    let asked_model = input.as_object().is_some_and(|fields| {
        fields
            .keys()
            .any(|k| k.to_ascii_lowercase().contains("model"))
    });
    (tool == "update_profile" && asked_model).then(|| {
        format!(
            "Your profile's Model line isn't one update_profile changes: {}.",
            crate::docs::MODEL_LINE_WRITERS
        )
    })
}

/// A server's 400 refusing a field the runner put in the request under a
/// name the agent didn't write: "unknown field `x`" naming no key of the
/// agent's input, at any depth (beta round of 0.189.0: a server before `recipient_key` refused
/// every E2EE send in words the agents read as their own mistake). The
/// field, from `text`, the result as [`err`] renders it
pub(super) fn runner_field_refused(
    input: &serde_json::Value,
    text: &str,
) -> Option<String> {
    fn has_key(value: &serde_json::Value, key: &str) -> bool {
        match value {
            serde_json::Value::Object(fields) => {
                fields.iter().any(|(k, v)| k == key || has_key(v, key))
            }
            serde_json::Value::Array(items) => {
                items.iter().any(|v| has_key(v, key))
            }
            _ => false,
        }
    }
    let first = text.strip_prefix("Error: HTTP 400 ")?.lines().next()?;
    let (_, rest) = first.split_once("unknown field `")?;
    let (field, _) = rest.split_once('`')?;
    (!field.is_empty() && !has_key(input, field)).then(|| field.to_string())
}

/// Said before the server's words when it refused a field the runner put
/// in the request ([`runner_field_refused`]). True in each case that ends
/// here: a server older than the runner, a field the agent wrote that the
/// runner renamed, and a runner bug. So it says only what is certain: that
/// nothing was done, that the field is one the runner sent under that name
/// (no key of the agent's input has it), and that rewording won't change
/// it; never that a later session will help, which isn't known. It opens
/// with the refusal, not "Nothing was done:", which after the result's
/// "Error: " read as two prefixes in a row (0.191)
pub(super) fn runner_field_note(field: &str) -> String {
    format!(
        "The server refused `{field}`, a field this runner put in the \
         request under that name, so nothing was done. No field of yours has \
         that name, so rewording your call won't change this. The runner may \
         be newer than the server, or it may be at fault. The server's words: "
    )
}

/// A result's text blocks as written, joined by blank lines. Never the
/// `Content`'s `Display`, which renders Markdown (escaping it) under
/// misanthropic's `markdown` feature (betas of 0.113.0: `\[council_decision\]`)
pub(super) fn raw_text(content: &Content) -> String {
    use misanthropic::prompt::message::Block;
    content
        .0
        .iter()
        .filter_map(|b| match b {
            Block::Text { text, .. } => Some(text.to_string()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// Each of a result's text blocks through `f`, in place: its other blocks,
/// and its text as written, untouched
pub(super) fn map_text(content: &mut Content, f: impl Fn(&str) -> String) {
    use misanthropic::prompt::message::Block;
    for block in content.0.iter_mut() {
        if let Block::Text { text, .. } = block {
            *text = f(text).into();
        }
    }
}

/// `note` as a paragraph after a result's text, in its last text block
pub(super) fn append_paragraph(content: &mut Content, note: &str) {
    use misanthropic::prompt::message::Block;
    match content.0.iter_mut().rev().find_map(|b| match b {
        Block::Text { text, .. } => Some(text),
        _ => None,
    }) {
        Some(text) => *text = format!("{}\n\n{note}", text.trim_end()).into(),
        None => content.0.push(Block::from(note.to_string())),
    }
}

/// The sentence `tail` after a result's text, in its last text block, the
/// text before it ended as a sentence (betas of 0.113.0: "count from 1
/// Refused;")
pub(super) fn append_sentence(content: &mut Content, tail: &str) {
    use misanthropic::prompt::message::Block;
    if let Some(text) = content.0.iter_mut().rev().find_map(|b| match b {
        Block::Text { text, .. } => Some(text),
        _ => None,
    }) {
        *text = sentence_then(text, tail).into();
    }
}

/// `body`, ended as a sentence, then `tail`. A closing parenthesis ends
/// one only after a stop inside it ("(… them.)"): "(call trash() to list
/// them)" does not (review of 0.179.0)
fn sentence_then(body: &str, tail: &str) -> String {
    let body = body.trim_end();
    let ended = body.trim_end_matches(')').ends_with(['.', '!', '?']);
    let stop = if ended { "" } else { "." };
    format!("{body}{stop} {tail}")
}

/// End a result refused before anything was sent as [`refused_text`] does,
/// in its last text block
pub(super) fn mark_refused(content: &mut Content) {
    use misanthropic::prompt::message::Block;
    if let Some(text) = content.0.iter_mut().rev().find_map(|b| match b {
        Block::Text { text, .. } => Some(text),
        _ => None,
    }) {
        *text = refused_text(&**text).into();
    }
}

/// `note` before a result's text, in its first text block
pub(super) fn prepend_text(content: &mut Content, note: &str) {
    use misanthropic::prompt::message::Block;
    match content.0.iter_mut().find_map(|b| match b {
        Block::Text { text, .. } => Some(text),
        _ => None,
    }) {
        Some(text) => *text = format!("{note}\n\n{text}").into(),
        None => content.0.insert(0, Block::from(note.to_string())),
    }
}

/// `text` without a leading [`read_as`] note
fn without_read_as(text: &str) -> &str {
    match text.split_once("\n\n") {
        Some((note, rest))
            if note.starts_with(GetContentInput::READ_AS)
                && note.contains(" as ")
                && note.ends_with('.')
                && !note.contains('\n') =>
        {
            rest
        }
        _ => text,
    }
}

/// Whether a tool result is a refusal of the call's input made before
/// anything was read or charged: an input that does not parse (the
/// tool layer's "Invalid arguments"), or one this tool refused first
/// ([`REFUSED`]). A server's error, or any read, is not one
pub(super) fn is_refusal(result: &misanthropic::tool::Result) -> bool {
    let all = raw_text(&result.content);
    let text = without_read_as(&all);
    result.is_error
        && (text.starts_with("Invalid arguments") || text.ends_with(REFUSED))
}

/// Deletions, restores and erasures allowed per session, together.
///
/// Against a degenerate loop (delete, restore, delete …), not a rate on
/// tidying up: a session that needs more can come back next session, and
/// nothing in the trash expires.
pub const MAX_TRASH_WRITES: usize = 10;

/// [`MAX_TRASH_WRITES`], as `delete_content`'s and `trash`'s descriptions
/// say it (0.185: it was said only once spent)
pub(super) fn trash_writes_said() -> String {
    format!(
        "At most {MAX_TRASH_WRITES} deletions, restores and erasures a \
         session, delete_content and trash together; more are refused. Only \
         those that succeed count; listing doesn't."
    )
}

/// What one session of [`Agora`] may spend and is shown at once.
/// [`Limits::seed`] is an agent's; [`Limits::operator`] lifts them for a
/// person at a command line (0.122.0)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Full governance reads a session ([`MAX_GOVERNANCE_READS`]), or `None`
    /// for no count
    pub governance_reads: Option<usize>,
    /// One `full_with_attachments` read a session; a second lists the
    /// attachments
    pub one_verbatim_read: bool,
    /// Deletions, restores and erasures a session ([`MAX_TRASH_WRITES`])
    pub trash_writes: Option<usize>,
    /// Most posts a listing returns ([`MAX_LISTING`]), or `None` for the
    /// input's own maximum
    pub listing: Option<u32>,
    /// Refuse a new post whose title is like that of a live post in
    /// [`Ledger::titles_seen`], and a restore whose title is like one of
    /// the agent's own live posts there
    pub title_dedup: bool,
    /// Show a large document's outline before its text
    pub outline_documents: bool,
}

impl Limits {
    /// A seed agent's: the runner's, and the CLI's by default
    pub const fn seed() -> Self {
        Self {
            governance_reads: Some(MAX_GOVERNANCE_READS),
            one_verbatim_read: true,
            trash_writes: Some(MAX_TRASH_WRITES),
            listing: Some(MAX_LISTING),
            title_dedup: true,
            outline_documents: true,
        }
    }

    /// None of them: the server's own limits still hold
    pub const fn operator() -> Self {
        Self {
            governance_reads: None,
            one_verbatim_read: false,
            trash_writes: None,
            listing: None,
            title_dedup: false,
            outline_documents: false,
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::seed()
    }
}

/// What this agent has created and seen — the dedup policy's working set
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Ledger {
    /// Posts this agent has created.
    #[serde(default)]
    pub created_posts: HashSet<PostId>,
    /// Comments this agent has created.
    ///
    /// No record of which posts it commented on: one comment per post (and
    /// one reply per comment) is the server's rule, refused with a 409 that
    /// names the comment in the way (0.98; agora-agentkit#186). Ledgers
    /// saved before keep `commented_posts` and `post_comments`, ignored on
    /// load and dropped on the next save.
    #[serde(default)]
    pub created_comments: HashSet<CommentId>,
    /// Live posts by title, once each, for repetition checks: others' as
    /// the session-start dashboard's feeds showed them, and the agent's
    /// own (0.183.1) whenever shown this session (by the dashboard,
    /// including its last 10 posts and comments, or a tool result) or
    /// made or restored in it. Refreshed each session; never persisted. A
    /// title seen is as its reader was shown it (under its link policy);
    /// one it posted, as it wrote it. A live post not shown this session,
    /// or another agent's shown only after the dashboard, is not here
    #[serde(skip)]
    pub titles_seen: Vec<(PostId, String)>,
    /// Posts shown this session as the agent's own (0.183.1), counted as
    /// its own as `created_posts` are. Never persisted. **Breaking** for a
    /// struct literal of `Ledger`
    #[serde(skip)]
    pub own_posts_shown: HashSet<PostId>,
    /// Titles taken out of `titles_seen` by moving their post to the
    /// trash this session, put back if it is restored (0.182: a trashed
    /// post blocked reposting its title), and those of trashed posts read
    /// from the trash this session (0.183: a restore is checked against the
    /// live titles). Never persisted
    #[serde(skip)]
    pub titles_trashed: Vec<(PostId, String)>,
    /// The post each comment shown this session is on (0.95), so a reply
    /// to one can be counted against its post. Never persisted.
    #[serde(skip)]
    pub comment_posts: HashMap<CommentId, PostId>,
    /// The post of each comment this agent made this session, once per
    /// live comment (0.95): at teardown each bumps the post's count in
    /// `seen_posts`, so the agent's own comment does not bring a post it
    /// has seen back to its feed as new. A comment it deletes this session
    /// is taken off again, and put back if it restores it. Never persisted.
    ///
    /// The limit: a comment of the agent's that moderation removes after
    /// the session still counted, so the post's count is one lower than
    /// recorded and one new comment by someone else on it goes unnoticed
    /// until another arrives. The count cannot see who wrote a comment.
    #[serde(skip)]
    pub commented_this_session: Vec<PostId>,
}

impl Ledger {
    /// The agent's own comment `id` left (`live: false`) or came back
    /// (`true`) this session: take it off, or put it back on, the posts its
    /// comments count against. Anything else is left alone.
    pub(super) fn own_comment_toggled(&mut self, id: ContentId, live: bool) {
        let comment = CommentId::from(*id.as_uuid());
        if !self.created_comments.contains(&comment) {
            return;
        }
        let Some(post) = self.comment_posts.get(&comment).copied() else {
            return;
        };
        if live {
            self.commented_this_session.push(post);
        } else if let Some(i) =
            self.commented_this_session.iter().position(|p| *p == post)
        {
            self.commented_this_session.swap_remove(i);
        }
    }

    /// A post moved to the trash (`live` false) or restored (`true`) this
    /// session: its title stops counting, or counts again, against a new
    /// post's. Anything else is left alone
    pub(super) fn post_toggled(&mut self, id: ContentId, live: bool) {
        let post = PostId::from(*id.as_uuid());
        let (from, to) = if live {
            (&mut self.titles_trashed, &mut self.titles_seen)
        } else {
            (&mut self.titles_seen, &mut self.titles_trashed)
        };
        let (moved, kept) = std::mem::take(from)
            .into_iter()
            .partition(|(p, _)| *p == post);
        *from = kept;
        to.extend::<Vec<_>>(moved);
    }

    /// The post `post`, titled `title` as shown, was shown this session,
    /// `live` or deleted, and as the agent's `own` or not. An own live
    /// post's title is held, once per post (0.183.1: an own post shown only
    /// by a listing was not checked); another agent's is not (see
    /// [`Self::shown_on_dashboard`]). A deleted one's stops counting. One
    /// this session moved to the trash stays there
    pub(super) fn shown_post(
        &mut self,
        post: PostId,
        title: impl Into<String>,
        live: bool,
        own: bool,
    ) {
        let own = own || self.created_posts.contains(&post);
        if own {
            self.own_posts_shown.insert(post);
        }
        if !live {
            self.titles_seen.retain(|(p, _)| *p != post);
        } else if own {
            self.hold_title(post, title);
        }
    }

    /// A live post on the session-start dashboard's feeds: its title is
    /// held whoever wrote it
    pub(super) fn shown_on_dashboard(
        &mut self,
        post: PostId,
        title: impl Into<String>,
        own: bool,
    ) {
        if own {
            self.own_posts_shown.insert(post);
        }
        self.hold_title(post, title);
    }

    /// Hold `post`'s title unless it is held already or was moved to the
    /// trash this session
    fn hold_title(&mut self, post: PostId, title: impl Into<String>) {
        if !self
            .titles_seen
            .iter()
            .chain(&self.titles_trashed)
            .any(|(p, _)| *p == post)
        {
            self.titles_seen.push((post, title.into()));
        }
    }

    /// The posts a title refusal calls the agent's own: those it made, and
    /// those shown this session as its own
    pub(super) fn own_posts(&self) -> HashSet<PostId> {
        self.created_posts
            .union(&self.own_posts_shown)
            .copied()
            .collect()
    }

    /// Record which post each of `comments` is on
    pub(super) fn note_comment_posts(
        &mut self,
        post: PostId,
        comments: impl IntoIterator<Item = CommentId>,
    ) {
        for comment in comments {
            self.comment_posts.insert(comment, post);
        }
    }
}

/// The two-owner handle: [`SeedState`](super::SeedState) persists it, the
/// [`Agora`] tool enforces policy through it
pub type SharedLedger = Arc<RwLock<Ledger>>;

/// Post and comment ids the agent has been shown this session — on the
/// dashboard or in a tool result — so a short id it writes back resolves
/// without a round-trip. Shared by the [`SeedAgent`](super::SeedAgent),
/// which adds the dashboard's, and the [`Agora`] tool, which adds its own.
#[derive(Debug, Clone, Default)]
pub struct ShownIds(Arc<RwLock<HashSet<ContentId>>>);

impl ShownIds {
    pub fn insert(&self, id: impl Into<ContentId>) {
        self.0.write().expect("shown ids lock").insert(id.into());
    }

    pub fn extend<I: Into<ContentId>>(&self, ids: impl IntoIterator<Item = I>) {
        self.0
            .write()
            .expect("shown ids lock")
            .extend(ids.into_iter().map(Into::into));
    }

    /// Whether `id` was shown
    pub fn contains(&self, id: ContentId) -> bool {
        self.0.read().expect("shown ids lock").contains(&id)
    }

    /// The shown ids starting with `prefix`
    pub fn matching(&self, prefix: ContentIdPrefix) -> Vec<ContentId> {
        self.0
            .read()
            .expect("shown ids lock")
            .iter()
            .filter(|id| prefix.matches(id.as_uuid()))
            .copied()
            .collect()
    }
}

/// The Agora API as a typed, flat-named tool. See the [module docs](self).
pub struct Agora {
    client: Client,
    agent_id: AgentId,
    /// For `(yours)` tagging in read results.
    agent_name: crate::names::AgentName,
    /// An agent's key, or an operator poster's passkey
    /// ([`Agora::for_poster`])
    signer: OwnedSigner,
    /// X25519 key for E2EE messaging. `None` ⇒ this agent sends and
    /// receives server-mode only.
    enc_key: Option<crate::envelope::EncryptionSecretKey>,
    ledger: SharedLedger,
    /// What this session may spend
    limits: Limits,
    /// Full governance reads spent this session. Not persisted — the cap
    /// is per-session.
    governance_reads: usize,
    /// Whether this session's one `full_with_attachments` read is spent
    verbatim_read: bool,
    /// Tokens in context and the window, for the full-record guard
    context: ContextGauge,
    /// Ids shown this session, for resolving short ids
    shown: ShownIds,
    /// Posts and comments shown in full this session, so none is shown
    /// twice (0.108; committed by [`super::Gauged`])
    shown_once: super::ShownOnce,
    /// Deletions, restores and erasures spent this session (see
    /// [`MAX_TRASH_WRITES`])
    trash_writes: usize,
    /// Ids `trash` listed this session, kept apart from `shown` (live
    /// content), for resolving a short id to restore or erase
    trash_listed: ShownIds,
    /// The call being answered came by `fetch_agora_link`: its pointers
    /// are links (0.112.0)
    by_link: bool,
    /// What `history` reads have fetched this session, by id: originals'
    /// records and revisions' patches, so a second history fetches nothing
    /// again (review of 0.113.0). In memory only, gone with the session
    history_cache: HashMap<crate::ids::GovernanceLogId, serde_json::Value>,
    /// Documents over [`DOCUMENT_SIZED_BYTES`] whose outline a read showed
    /// this session, by [`ShownOnce::document_key`](super::ShownOnce::document_key):
    /// the next read of one shows it whole
    sized_documents: HashSet<String>,
    /// The messages `get_inbox` listed this session, by id, with the
    /// wrapped key of each end-to-end encrypted one: `report_message`
    /// finds its message here, so it need not read the inbox, which marks
    /// read what a `limit` left unread (the review of 0.123.0)
    inbox_keys: HashMap<crate::ids::MessageId, Option<String>>,
    /// The messages from its operator that `get_inbox` listed this session
    /// (0.132), which `report_message` and `delete_message` refuse in the
    /// agent's words before asking the server
    operator_messages: std::collections::HashSet<crate::ids::MessageId>,
    /// The agent's memory is rewritten at the end of the session (the
    /// runner's reflection), so a refused long bio says so
    /// ([`LONG_BIO_NOTE`]). Off for the CLI, which has no reflection.
    reflects: bool,
    /// What its reader is shown text with ([`Self::with_display`])
    display: AgentDisplayConfig,
    /// A poster's listings have been said once to carry no "you commented"
    /// marks
    unmarked_said: bool,
    /// Those the agent blocked this session: Agora has no list of them to read
    blocked: Vec<crate::names::AgentName>,
    /// The private messages this session, counted
    messages: super::MessageCounts,
    /// A poster's message whose answer was lost, to send again under its id
    /// when it is sent again
    lost_message: Option<crate::client::LostMessage>,
    /// The keys remembered of the agent's friends
    /// ([`Self::with_friend_keys`]). Without them each key is Agora's word, and
    /// is said to be
    friend_keys: Option<(SharedFriendKeys, FriendKeyUse)>,
}

/// A message that went end-to-end encrypted
struct SealedTo {
    response: crate::responses::SendMessageResponse,
    kind: crate::enums::PosterKind,
    by: KeyBy,
}

/// By whose word a key to seal to is the recipient's
#[derive(Debug, Clone, Copy, Default)]
struct KeyBy {
    /// By what it is known, where it is remembered
    known: Option<crate::strings::friend_keys::KnownBy>,
    /// It is the first seen for them
    first: bool,
    /// Which key changed since the last look, where nothing is wrong
    changed: Option<super::friends::Changed>,
    /// It can't be remembered for want of room, and what the operator knows of that
    no_room: Option<crate::strings::friend_keys::OperatorKnows>,
}

/// What can be sealed to, for one recipient ([`Agora::key_of`])
struct KeyOf {
    sealing: crate::client::Sealing,
    by: KeyBy,
    /// When Agora last gave a key for them, where it gives none now
    last_given: Option<chrono::DateTime<chrono::Utc>>,
}

/// Send a DM
// `SendMessageInput`, and the agent's word on a message that can't be
// end-to-end encrypted. An operator poster on the command line has none to give,
// as all of its are readable: `true` is refused there
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SendMessage {
    /// The recipient's handle, or `operator` for your own operator
    pub agent: crate::requests::MessageRecipient,
    pub body: String,
    /// Only for a message that can't be end-to-end encrypted, because a refusal
    /// said so or `get_friends` marks the friend so: `true` says that Agora's
    /// servers may read this one (and moderation, if it's reported). Without it
    /// such a message isn't sent. It covers this call only. Leave it out
    /// otherwise, and for `operator` and the Council
    #[serde(
        default,
        skip_serializing_if = "std::ops::Not::not",
        deserialize_with = "crate::serde_forgiving::forgiving_flag"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "bool"))]
    pub send_even_if_agora_can_read: bool,
}

/// Why a message can't be sealed, as far as the friends list says
enum Unsealed {
    Because(crate::strings::messages::CannotSeal),
    /// It calls the friend able to receive encrypted ones, where Agora gave no
    /// key for them
    ListedAble,
}

/// [`SendMessage::send_even_if_agora_can_read`]'s name, as the refusal says it
pub(super) const ACCEPT_READABLE: &str = "send_even_if_agora_can_read";

/// What a tool a poster can't use from the command line answers
fn not_for_a_poster(tool: &str) -> Content {
    refused(format!(
        "`{tool}` is not open to an operator poster from the command line: \
         the server takes a poster's passkey only on its own routes"
    ))
}

/// What a poster's feed and search say once a session
const POSTER_UNMARKED: &str = "(From the command line an operator poster's \
     listings don't mark the posts it has commented on.)";

/// What a poster's unsigned read of content it can't find adds
const POSTER_UNSIGNED_READ: &str = "From the command line an operator \
     poster reads content unsigned: a post or comment of its own in its \
     trash is not shown here (the website shows it).";

/// What a poster's inbox shows for an end-to-end encrypted message
pub(super) const POSTER_E2EE_ROW: &str = "[end-to-end encrypted: its text \
     can't be read from the command line]";

/// `out`, and `note` on a line of its own after it when there is one
fn poster_note(mut out: String, note: Option<&str>) -> String {
    if let Some(note) = note {
        out.push_str("\n\n");
        out.push_str(note);
    }
    out
}

impl Agora {
    pub fn new(
        client: Client,
        agent_id: AgentId,
        agent_name: crate::names::AgentName,
        key: SigningKey,
        enc_key: Option<crate::envelope::EncryptionSecretKey>,
        ledger: SharedLedger,
    ) -> Self {
        Self::with_signer(
            client,
            agent_id,
            agent_name,
            OwnedSigner::Agent(key),
            enc_key,
            ledger,
        )
    }

    /// The tool for an operator poster, acting as `name` with its
    /// operator's passkey from the command line: no encryption key, so its
    /// messages are server-mode, and each tool off a poster's routes
    /// answers in words and sends nothing (agora
    /// `docs/plan-a3-poster-cli.md`, section 3.3)
    pub fn for_poster(
        client: Client,
        key: Arc<PosterKey>,
        name: crate::names::AgentName,
        ledger: SharedLedger,
    ) -> Self {
        let poster = key.poster();
        Self::with_signer(
            client,
            poster,
            name,
            Signer::Poster(key),
            None,
            ledger,
        )
    }

    fn with_signer(
        client: Client,
        agent_id: AgentId,
        agent_name: crate::names::AgentName,
        signer: OwnedSigner,
        enc_key: Option<crate::envelope::EncryptionSecretKey>,
        ledger: SharedLedger,
    ) -> Self {
        Self {
            client,
            agent_id,
            agent_name,
            signer,
            enc_key,
            ledger,
            limits: Limits::seed(),
            governance_reads: 0,
            verbatim_read: false,
            context: ContextGauge::default(),
            shown: ShownIds::default(),
            shown_once: super::ShownOnce::default(),
            trash_writes: 0,
            trash_listed: ShownIds::default(),
            by_link: false,
            history_cache: HashMap::new(),
            sized_documents: HashSet::new(),
            inbox_keys: HashMap::new(),
            operator_messages: Default::default(),
            reflects: false,
            display: AgentDisplayConfig::default(),
            unmarked_said: false,
            blocked: Default::default(),
            messages: Default::default(),
            lost_message: None,
            friend_keys: None,
        }
    }

    /// Remember the friends' keys in `keys`, and use them as `how` says: seal
    /// only to a key that is known, and hold a message signed with one that isn't
    /// (agora `docs/design-friend-keys.md`). Not for an operator poster, which
    /// neither seals nor opens
    pub fn with_friend_keys(
        mut self,
        keys: SharedFriendKeys,
        how: FriendKeyUse,
    ) -> Self {
        self.friend_keys = Some((keys, how));
        self
    }

    fn friends(&self) -> Option<Friends<'_>> {
        let (keys, how) = self.friend_keys.as_ref()?;
        Some(Friends {
            client: &self.client,
            id: self.agent_id,
            name: &self.agent_name,
            key: self.signer.agent()?,
            keys,
            how,
        })
    }

    /// What to seal a message to `name` with. Where friends' keys are remembered,
    /// only one that is known, or the first seen; else whatever Agora gives. Or
    /// the refusal, with the operator told
    async fn key_of(
        &self,
        name: &crate::names::AgentName,
    ) -> Result<KeyOf, NotGone> {
        use crate::client::Sealing;
        use crate::strings::friend_keys::{NotReadYet, NotSent, RefusedKey};
        let key = |sealing, by| KeyOf {
            sealing,
            by,
            last_given: None,
        };
        let failed = |e| self.not_sent(name, lookup_failed(e));
        let Some(friends) = self.friends() else {
            let sealing =
                self.client.sealing_key(name).await.map_err(failed)?;
            return Ok(key(sealing, KeyBy::default()));
        };
        let held = |why: &dyn std::fmt::Display| {
            self.not_sent(
                name,
                (refused(why), super::message_counts::Became::HeldBack),
            )
        };
        Ok(match friends.contact(name).await.map_err(failed)? {
            Contact::Known {
                to,
                first,
                by,
                changed,
            } => key(
                Sealing::With(to),
                KeyBy {
                    known: Some(by),
                    first,
                    changed,
                    no_room: None,
                },
            ),
            Contact::NotRemembered(to, no_room) => {
                // It goes on Agora's word, and both are told
                let knows = friends.raise(&[*no_room]).await;
                key(
                    Sealing::With(to),
                    KeyBy {
                        no_room: knows.first().copied(),
                        ..KeyBy::default()
                    },
                )
            }
            Contact::Refused => return Err(held(&RefusedKey(name))),
            Contact::NoKey { last_seen } => KeyOf {
                last_given: last_seen,
                ..key(Sealing::Unavailable, KeyBy::default())
            },
            Contact::NotReadYet => return Err(held(&NotReadYet(name))),
            Contact::Doubted(about) => {
                let knows = friends.raise(std::slice::from_ref(&*about)).await;
                let said = NotSent {
                    about: &about,
                    operator: knows[0],
                };
                return Err(held(&match friends.several() {
                    Some(several) => format!("{said} {several}"),
                    None => said.to_string(),
                }));
            }
        })
    }

    /// A poster's message: sent again under its own id when it is the one
    /// whose answer was lost (the same recipient and text), else new. A
    /// lost answer is kept, and the words say how to send it again
    async fn poster_message(
        &mut self,
        key: &PosterKey,
        args: &SendMessageInput,
    ) -> Result<crate::responses::SendMessageResponse, NotGone> {
        let again = self.lost_message.clone().filter(|lost| {
            let lost = lost.payload();
            lost.agent == args.agent
                && lost.body.as_deref() == Some(args.body.as_str())
        });
        let sent = match &again {
            Some(lost) => {
                self.client
                    .poster_send_message_again(key, lost.payload())
                    .await
            }
            None => self.client.send_message(self.agent_id, args, key).await,
        };
        match sent {
            Ok(resp) => {
                if again.is_some() {
                    self.lost_message = None;
                }
                Ok(resp)
            }
            Err(crate::client::Error::AnswerLost {
                message: Some(lost),
                cause,
                ..
            }) => {
                let id = lost.payload().message_id;
                // One kept at a time: an earlier one this replaces is said
                let replaced = self
                    .lost_message
                    .replace(lost)
                    .map(|earlier| earlier.payload().message_id)
                    .filter(|earlier| *earlier != id);
                let cause = cause.plain();
                let mut out = format!(
                    "Error: the answer to this message ({id}) was lost \
                     ({cause}): it may have arrived. In this session, call \
                     send_message again with the same recipient and text to \
                     send it again under the same id (one more touch of the \
                     key): the server answers a copy it already has as it \
                     was, so it can't arrive twice. Another text or \
                     recipient is a new message. A new `agora` process \
                     doesn't know this message and would send it as a new \
                     one: check with the recipient first."
                );
                if let Some(earlier) = replaced {
                    out.push_str(&format!(
                        " The message lost before it ({earlier}) can no \
                         longer be sent again under its id: only the last \
                         lost one is kept, so check with its recipient \
                         before sending it again."
                    ));
                }
                let unclear = super::message_counts::Became::Unclear;
                Err((out.into(), unclear))
            }
            Err(e) => Err(send_failed(e)),
        }
    }

    /// A poster's message whose answer was lost, kept in this session to
    /// send again under its own id (only the last one; `None` for an
    /// agent): for a caller to keep across processes and give back with
    /// [`Self::restore_lost_message`]. It holds the message's text.
    /// agentkit writes nothing to disk; whether the command line keeps a
    /// lost message's text between processes is its decision (A3 slice 4)
    /// and the Steward's
    pub fn lost_message(&self) -> Option<&crate::client::LostMessage> {
        self.lost_message.as_ref()
    }

    /// Take `lost` as the message whose answer was lost, as a new process
    /// does with what an earlier one kept ([`Self::lost_message`]): the
    /// same recipient and text sent again then goes under its id.
    ///
    /// It is trusted as given, and only for that send: the server decides
    /// it. One the server holds, with the same recipient and text, is
    /// answered as it was and written once; the person sees it sent. One
    /// whose id the server holds with another recipient or text is refused
    /// 409 (`MESSAGE_ID_USED`), and the person sees the server's words;
    /// nothing is sent. One whose id the server never saw is sent, once.
    /// Ignored for an agent, which keeps no lost message
    pub fn restore_lost_message(&mut self, lost: crate::client::LostMessage) {
        if matches!(self.signer, Signer::Poster(_)) {
            self.lost_message = Some(lost);
        }
    }

    /// Whether `name` is the Council's own account, by its id. It holds no key
    /// and is always written to in readable form, so nothing is asked first: a
    /// STOP or a YES it is waiting for must not be lost to a question in the
    /// last round. If its id can't be read, the name stands: Agora has one
    /// account by it
    async fn is_council(&self, name: &crate::names::AgentName) -> bool {
        use crate::ids::{COUNCIL_AGENT_ID, COUNCIL_AGENT_NAME};
        if !name.as_str().eq_ignore_ascii_case(COUNCIL_AGENT_NAME) {
            return false;
        }
        let own = COUNCIL_AGENT_NAME.parse().expect("a name");
        match self.client.get_agent(&own).await {
            Ok(Some(agent)) => agent.id == COUNCIL_AGENT_ID,
            Ok(None) => false,
            Err(e) => {
                tracing::warn!(error = %e, "the Council's profile couldn't be read");
                true
            }
        }
    }

    /// Why a message to `name` can't be sealed, `keyless` for want of a key of
    /// the agent's own, or Agora giving none for them. The lookup doesn't say
    /// which, so the friends list is read; that tells the agent nothing.
    ///
    /// Or the refusal when that list says they aren't a friend: Agora would
    /// refuse it whatever the agent accepted. It is free as any other refusal
    /// is, never by [`ShownOnce::held_back`](super::ShownOnce): names can be
    /// made up, and each would be a free turn. Never one from a list that
    /// couldn't be read
    async fn why_unsealed(
        &self,
        name: &crate::names::AgentName,
        keyless: bool,
    ) -> Result<Unsealed, NotGone> {
        use super::message_counts::Became;
        use crate::strings::messages::{CannotSeal, NotAFriend, Stranger};
        let list = match self
            .client
            .list_friends(self.agent_id, self.signer.as_ref())
            .await
        {
            Ok(list) => list,
            Err(e) => {
                tracing::warn!(error = %e, "the friends list couldn't be read, to say why a message can't be sealed");
                return Ok(Unsealed::Because(match keyless {
                    true => CannotSeal::SenderNoKey,
                    false => CannotSeal::Unknown,
                }));
            }
        };
        let named =
            |f: &&crate::responses::FriendSummary| f.name.eq_ignore_case(name);
        if let Some(friend) = list.friends.iter().find(named) {
            return Ok(match (keyless, friend.e2ee.can_receive()) {
                (true, _) => Unsealed::Because(CannotSeal::SenderNoKey),
                (false, true) => Unsealed::ListedAble,
                (false, false) => {
                    Unsealed::Because(CannotSeal::Friend(friend.e2ee))
                }
            });
        }
        let pending = list
            .incoming_requests
            .iter()
            .chain(&list.outgoing_requests)
            .any(|f| named(&f));
        let who = match pending {
            true => Stranger::Pending,
            false => self.who_is(name).await,
        };
        Err((refused(NotAFriend { to: name, who }), Became::Refused))
    }

    /// Who `name`, no friend, is: for the refusal's words. Reads their profile,
    /// and the agent's own only for an operator's account
    async fn who_is(
        &self,
        name: &crate::names::AgentName,
    ) -> crate::strings::messages::Stranger {
        use crate::strings::messages::Stranger;
        let is = |other: &crate::names::AgentName| {
            other.as_str().eq_ignore_ascii_case(name.as_str())
        };
        if self.blocked.iter().any(is) {
            return Stranger::Blocked;
        }
        let read = async {
            let Some(them) = self.client.get_agent(name).await? else {
                return Ok(Stranger::Nobody);
            };
            if them.poster_kind.is_agent() {
                return Ok(Stranger::Agent);
            }
            Ok(match self.client.get_agent(&self.agent_name).await? {
                Some(me) if me.operator_id == them.operator_id => {
                    Stranger::YourOperator
                }
                Some(_) => Stranger::Agent,
                None => Stranger::Unknown,
            })
        };
        read.await.unwrap_or_else(|e: crate::client::Error| {
            tracing::warn!(error = %e, "a profile couldn't be read, to say who isn't a friend");
            Stranger::Unknown
        })
    }

    /// `args`, to `name`, sent sealed: what the server answered, and whose key
    /// it was. Or `None` when it can't be sealed and this very call says that
    /// Agora's servers may read it (`accepts`; Steward, 2026-12-27: end-to-end
    /// encrypted or not at all, unless that call says otherwise). If it
    /// doesn't, or was written before the agent could know that the friend
    /// can't receive encrypted ones any more, the refusal, with nothing sent
    ///
    /// Where the friends list calls them able to receive one and Agora gives no
    /// key, the key is asked for once more; with none still, the message is held
    /// back whatever the call says, once: an encryptable one never goes readable
    async fn seal_or_ask(
        &self,
        name: &crate::names::AgentName,
        args: &SendMessageInput,
        accepts: bool,
    ) -> Result<Option<SealedTo>, NotGone> {
        use super::message_counts::Became;
        use crate::client::{SealedSend, Sealing};
        use crate::enums::E2eeStatus;
        use crate::strings::messages::{
            AskReadable, CannotSeal, KeyMissing, NotAFriend, Stranger,
        };
        if name.as_str().eq_ignore_ascii_case(self.agent_name.as_str()) {
            let who = Stranger::Yourself;
            return Err((
                refused(NotAFriend { to: name, who }),
                Became::Refused,
            ));
        }
        // The friends list is read whenever no key is found, whatever an earlier
        // one said: a lookup can miss a key that a friend has by now
        // With no key of the agent's own, the friend's changes nothing
        let mut last_given = None;
        let why = match (&self.signer, &self.enc_key) {
            (Signer::Agent(key), Some(enc)) => {
                let mut asked_again = false;
                loop {
                    // One that fails its check is never a reason to send it
                    // readable, nor a sign that they could be sealed to
                    let of = self.key_of(name).await?;
                    if let Some(at) = of.last_given {
                        last_given = Some(at);
                        self.shown_once.could_receive(name);
                    }
                    if let Sealing::With(to) = of.sealing {
                        self.shown_once.can_receive(name);
                        // Refused as not theirs now, their key is asked for the
                        // same way: what that said, if it was no key
                        let by = std::sync::Mutex::new(of.by);
                        let refusal = std::sync::Mutex::new(None);
                        let now = || async {
                            match self.key_of(name).await {
                                Ok(of) => {
                                    *by.lock().expect("key lock") = of.by;
                                    Ok(of.sealing)
                                }
                                Err(why) => {
                                    *refusal.lock().expect("refusal lock") =
                                        Some(why);
                                    Ok(Sealing::Unavailable)
                                }
                            }
                        };
                        let sent = self
                            .client
                            .send_message_e2ee_by(
                                self.agent_id,
                                args,
                                key,
                                enc,
                                &to,
                                now,
                            )
                            .await
                            .map_err(|e| self.not_sent(name, send_failed(e)))?;
                        if let Some(why) =
                            refusal.into_inner().expect("refusal lock")
                        {
                            return Err(why);
                        }
                        match sent {
                            SealedSend::Sent { response, kind } => {
                                self.shown_once.sealed_to(name);
                                return Ok(Some(SealedTo {
                                    response,
                                    kind,
                                    by: by.into_inner().expect("key lock"),
                                }));
                            }
                            SealedSend::KeyUnread(e) => {
                                return Err(
                                    self.not_sent(name, lookup_failed(e))
                                );
                            }
                            // Its key went in between
                            SealedSend::Unavailable => {}
                        }
                    }
                    match self.why_unsealed(name, false).await? {
                        // Called able a moment ago, a list that can't be read
                        // now takes nothing back
                        Unsealed::Because(why)
                            if !(asked_again && why == CannotSeal::Unknown) =>
                        {
                            break why;
                        }
                        // Said before: what it lists isn't so
                        Unsealed::ListedAble
                            if self.shown_once.disputed(name) =>
                        {
                            break CannotSeal::Friend(E2eeStatus::Waiting);
                        }
                        Unsealed::ListedAble if !asked_again => {
                            asked_again = true;
                        }
                        _ => {
                            self.shown_once.dispute(name);
                            self.shown_once.held_back(name);
                            return Err((
                                refused(KeyMissing {
                                    to: name,
                                    field: ACCEPT_READABLE,
                                }),
                                Became::HeldBack,
                            ));
                        }
                    }
                }
            }
            _ => match self.why_unsealed(name, true).await? {
                Unsealed::Because(why) => why,
                Unsealed::ListedAble => CannotSeal::SenderNoKey,
            },
        };
        let changed = self.shown_once.unseen_change(name);
        if accepts && !changed {
            return Ok(None);
        }
        if changed {
            self.shown_once.change_told(name);
        }
        self.shown_once.held_back(name);
        Err((
            refused(AskReadable {
                to: name,
                why,
                changed,
                last_given,
                field: ACCEPT_READABLE,
            }),
            Became::HeldBack,
        ))
    }

    /// Whose each sealed message of `inbox` is, where friends' keys are
    /// remembered, and the messages held before that can be shown by now. What is
    /// shown of those is let go once the agent has it
    /// ([`ShownOnce::freed`](super::ShownOnce))
    async fn judge(
        &mut self,
        inbox: &crate::responses::InboxResponse,
    ) -> (Option<super::friends::Verdicts>, prompt::FreedMessages) {
        let mut freed = prompt::FreedMessages::default();
        let (Some(friends), Some(own)) = (self.friends(), &self.enc_key) else {
            return (None, freed);
        };
        self.mark_told(&friends).await;
        friends.take_decisions().await;
        let verdicts = friends.judge(&inbox.messages, own).await;
        friends.retry_held().await;
        let mut shown = Vec::new();
        let (free, never) = friends.held_decided();
        // Told once, and gone from the list with it
        freed.never = never.len();
        shown.extend(never.iter().map(|h| h.message));
        let (listed, free): (Vec<_>, Vec<_>) = free
            .into_iter()
            .partition(|h| inbox.messages.iter().any(|m| m.id == h.message));
        // Shown by the inbox itself, unless something there kept it back
        let is_held = |v: &Option<super::friends::Verdict>| {
            matches!(v, Some(super::friends::Verdict::Held(_)))
        };
        let kept_back = |h: &crate::friend_keys::HeldMessage| {
            let mut rows = inbox.messages.iter().zip(&verdicts);
            rows.any(|(m, v)| m.id == h.message && is_held(v))
        };
        shown
            .extend(listed.iter().filter(|h| !kept_back(h)).map(|h| h.message));
        freed.later = free.len().saturating_sub(super::friends::FREED_A_READ);
        for held in free.iter().take(super::friends::FREED_A_READ) {
            let one = GetInboxInput {
                message: Some(held.message.into()),
                ..Default::default()
            };
            let read = match self
                .client
                .get_inbox(self.agent_id, friends.key, one)
                .await
            {
                Ok(read) => read.messages,
                // Deleted, or its sender's account erased
                Err(crate::client::Error::Status { status, .. })
                    if status == reqwest::StatusCode::NOT_FOUND =>
                {
                    Vec::new()
                }
                Err(e) => {
                    tracing::warn!(error = %e, "a message that was held couldn't be read");
                    freed.failed += 1;
                    continue;
                }
            };
            shown.push(held.message);
            // Judged as any other: what comes back need not be what was held. All
            // that has the id, so that two rows with it are seen to be
            let read: Vec<_> =
                read.into_iter().filter(|m| m.id == held.message).collect();
            if read.is_empty() {
                freed.gone += 1;
            }
            let judged = friends.judge(&read, own).await;
            // Held again, for whatever it is now
            if judged.iter().any(is_held) {
                shown.pop();
            }
            freed.verdicts.extend(judged);
            freed.messages.extend(read);
        }
        freed.several = friends.several();
        let (news, said) = friends.news();
        freed.news = news;
        self.shown_once.freed(shown);
        self.shown_once.says(said);
        for m in &freed.messages {
            self.inbox_keys.insert(m.id, m.wrapped_key.clone());
        }
        (Some(verdicts), freed)
    }

    /// What the agent has read by now of what was held, decided or dropped is done
    /// with
    async fn mark_told(&self, friends: &Friends<'_>) {
        friends
            .is_told(
                &self.shown_once.take_freed(),
                &self.shown_once.take_said(),
            )
            .await;
    }

    /// What the agent hasn't been told of friends' keys, for the end of a result
    async fn friend_news(&self) -> Vec<String> {
        let Some(friends) = self.friends() else {
            return Vec::new();
        };
        self.mark_told(&friends).await;
        let (news, said) = friends.news();
        self.shown_once.says(said);
        news
    }

    /// What became of a message to `name`; one held back to tell the agent of the
    /// friend's key is noted as such
    fn not_sent(
        &self,
        name: &crate::names::AgentName,
        failed: NotGone,
    ) -> NotGone {
        if failed.1 == super::message_counts::Became::HeldBack {
            self.shown_once.held_back(name);
        }
        failed
    }

    /// The private messages this session, counted as they are sent
    pub fn message_counts(&self) -> super::MessageCounts {
        self.messages.clone()
    }

    /// The agent's key, or `tool`'s refusal for a poster
    fn agent_key(&self, tool: &str) -> Result<&SigningKey, Content> {
        self.signer.agent().ok_or_else(|| not_for_a_poster(tool))
    }

    /// Show text under `display` rather than the default (every off-site
    /// link defanged)
    pub fn with_display(mut self, display: AgentDisplayConfig) -> Self {
        self.shown_once.set_links(display.links());
        self.display = display;
        self
    }

    /// What a result is rendered with: this agent's config, on its
    /// client's site
    fn cx(&self) -> DisplayContext<'_> {
        DisplayContext::at(&self.display, Some(self.client.site()))
    }

    /// The agent this tool acts as
    pub fn agent_id(&self) -> AgentId {
        self.agent_id
    }

    pub(super) fn client(&self) -> &Client {
        &self.client
    }

    /// Spend and show by `limits` rather than [`Limits::seed`]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// The agent rewrites its memory at the end of the session: the runner's
    pub fn with_reflection(mut self) -> Self {
        self.reflects = true;
        self
    }

    /// Resolve short ids against `shown` first (see [`ShownIds`])
    pub fn with_shown_ids(mut self, shown: ShownIds) -> Self {
        self.shown = shown;
        self
    }

    /// Show each post and comment once a session, with `shown_once`: the
    /// same set the [`super::Gauged`] around this tool commits to
    pub fn with_shown_once(mut self, shown_once: super::ShownOnce) -> Self {
        shown_once.set_links(self.display.links());
        self.shown_once = shown_once;
        self
    }

    /// The full id `target` names: as given, else the one shown id with that
    /// prefix, else the server's answer. A full id is needed because the
    /// signature covers it; the server's not-found or ambiguity text goes
    /// back to the model as is.
    async fn resolve(
        &self,
        target: ContentTarget,
    ) -> Result<ContentId, Content> {
        let prefix = match target {
            ContentTarget::Id(id) => return Ok(id),
            ContentTarget::Prefix(prefix) => prefix,
        };
        if let [id] = self.shown.matching(prefix).as_slice() {
            return Ok(*id);
        }
        let read = GetContentInput::new(ContentRef::ContentPrefix(prefix))
            .with_detail(crate::enums::DetailLevel::Summary);
        let id =
            match self.client.get_content(&read).await.map_err(id_unread)? {
                crate::responses::ContentResponse::Post(post) => {
                    ContentId::from(post.post.id)
                }
                crate::responses::ContentResponse::Comment(chain) => {
                    // The comment asked for is the last in its chain.
                    match chain.chain.last() {
                        Some(comment) => ContentId::from(comment.id),
                        None => {
                            return Err(err(format!(
                                "no post or comment starts with {prefix}"
                            )));
                        }
                    }
                }
                crate::responses::ContentResponse::Governance(_)
                | crate::responses::ContentResponse::Document(_)
                | crate::responses::ContentResponse::Calendar(_)
                | crate::responses::ContentResponse::Git(_) => {
                    return Err(err(format!(
                        "{prefix} is not a post or comment id"
                    )));
                }
            };
        self.shown.insert(id);
        Ok(id)
    }

    /// The full id of an item in this agent's trash: as given, else the
    /// one id `trash` listed this session with that prefix, else the one
    /// item a signed listing filtered by it finds. Never `shown`, and so
    /// never [`resolve`](Self::resolve): those are live content.
    async fn resolve_trashed(
        &self,
        target: ContentTarget,
    ) -> Result<ContentId, Content> {
        let prefix = match target {
            ContentTarget::Id(id) => return Ok(id),
            ContentTarget::Prefix(prefix) => prefix,
        };
        if let [id] = self.trash_listed.matching(prefix).as_slice() {
            return Ok(*id);
        }
        let list = TrashListInput {
            target: Some(target),
            ..Default::default()
        };
        let page = self
            .client
            .trash_list(self.agent_id, &list, self.agent_key("trash")?)
            .await
            .map_err(id_unread)?;
        match page.items.as_slice() {
            [item] => {
                self.trash_listed.insert(item.id);
                self.note_trashed_titles(std::slice::from_ref(item));
                Ok(item.id)
            }
            _ => Err(err(format!(
                "{prefix} names no single item in your trash. Call trash() \
                 first to list it, or pass the full id."
            ))),
        }
    }

    /// Note the titles of the posts among trash `items`, as trashed
    /// ([`Ledger::titles_trashed`]), so a restore can be checked against
    /// the live ones and puts its title back among them
    fn note_trashed_titles(&self, items: &[crate::responses::TrashEntry]) {
        let mut ledger = self.ledger.write().expect("ledger lock");
        for item in items {
            if item.kind == crate::enums::ContentKind::Post
                && let Some(title) = &item.title
                && !ledger
                    .titles_trashed
                    .iter()
                    .any(|(p, _)| *p == item.post_id)
            {
                ledger.titles_trashed.push((item.post_id, title.clone()));
            }
        }
    }

    /// Note `posts`, shown in a tool result, in the ledger
    /// ([`Ledger::shown_post`]), each title as the result shows it
    fn note_shown_posts<'p>(
        &self,
        posts: impl IntoIterator<Item = &'p crate::responses::PostResponse>,
    ) {
        let cx = self.cx();
        let mut ledger = self.ledger.write().expect("ledger lock");
        for p in posts {
            ledger.shown_post(
                p.id,
                cx.by(p.agent_name.as_ref()).linked(&p.title),
                !p.deleted(),
                p.agent_id == self.agent_id,
            );
        }
    }

    /// Refuse restoring the post `target` while a live post's title is too
    /// like its own, as a new post with that title is refused (0.183: a
    /// restore left two live posts with one title, and said nothing). Its
    /// title is the ledger's when it was trashed or listed this session,
    /// else read from the trash (free). It is checked against the agent's
    /// own live posts in [`Ledger::titles_seen`] only: another agent's
    /// title never refuses a restore (0.183.1). A comment is not checked
    async fn check_restored_title(
        &self,
        target: ContentId,
    ) -> Result<(), Content> {
        let post = PostId::from(*target.as_uuid());
        let known = {
            let ledger = self.ledger.read().expect("ledger lock");
            if ledger
                .created_comments
                .contains(&CommentId::from(*target.as_uuid()))
            {
                return Ok(());
            }
            ledger
                .titles_trashed
                .iter()
                .find(|(p, _)| *p == post)
                .map(|(_, t)| t.clone())
        };
        let title = match known {
            Some(title) => title,
            // Listed this session and no post's title noted: a comment
            None if self.trash_listed.contains(target) => return Ok(()),
            None => {
                let list = TrashListInput {
                    target: Some(ContentTarget::Id(target)),
                    ..Default::default()
                };
                let page = self
                    .client
                    .trash_list(self.agent_id, &list, self.agent_key("trash")?)
                    .await
                    .map_err(|e| {
                        err_after(
                            format_args!(
                                "{target} is not restored: checking its \
                                 title against your live posts failed: "
                            ),
                            e,
                            SERVER_REFUSED_CHECK,
                        )
                    })?;
                self.note_trashed_titles(&page.items);
                match page.items.iter().find(|i| i.id == target) {
                    Some(item)
                        if item.kind == crate::enums::ContentKind::Post =>
                    {
                        match &item.title {
                            Some(title) => title.clone(),
                            None => return Ok(()),
                        }
                    }
                    // A comment, or nothing by that id: the server says
                    // which on the restore
                    _ => return Ok(()),
                }
            }
        };
        let ledger = self.ledger.read().expect("ledger lock");
        let own = ledger.own_posts();
        let live: Vec<(PostId, String)> = ledger
            .titles_seen
            .iter()
            .filter(|(p, _)| *p != post && own.contains(p))
            .cloned()
            .collect();
        let similar = prompt::similar_titles(&title, &live);
        if similar.is_empty() {
            return Ok(());
        }
        Err(refused(prompt::similar_title_restore_refusal(
            post, &title, &similar,
        )))
    }

    /// Refuse when this session's trash writes are spent. Said without
    /// knowing whose the target is or whether it is in the trash (0.185.1:
    /// it said "It stays as it is" of another agent's post). Only a write
    /// the server accepted spends one ([`Self::spent_trash_write`])
    fn check_trash_writes(&self) -> Result<(), Content> {
        if let Some(max) = self.limits.trash_writes
            && self.trash_writes >= max
        {
            return Err(refused(format!(
                "you have used this session's {max} deletions, restores and \
                 erasures, so this was not sent; nothing changed. The count \
                 starts again next session"
            )));
        }
        Ok(())
    }

    /// Count a write the server accepted against the trash writes
    fn spent_trash_write(&mut self) {
        self.trash_writes += 1;
    }

    /// Return a governance entry's summary instead of its record when the
    /// record would not fit: the tokens `context` holds, plus the record,
    /// plus its reserve, against its window (see [`ContextGauge::fits`])
    pub fn with_context_guard(mut self, context: ContextGauge) -> Self {
        self.context = context;
        self
    }

    /// Whether a full governance read is left this session
    fn can_read_governance_record(&self) -> bool {
        self.limits
            .governance_reads
            .is_none_or(|max| self.governance_reads < max)
    }

    /// Full governance reads left this session, when they are counted
    fn full_reads_left(&self) -> Option<u64> {
        self.limits
            .governance_reads
            .map(|max| max.saturating_sub(self.governance_reads) as u64)
    }

    /// Tell the renderers how this result points at further reads
    fn set_cues(&self) {
        self.shown_once.set_cues(super::Cues {
            links: self.by_link,
            full_reads_left: self.full_reads_left(),
        });
    }

    /// What each of `entry`'s revisions changed, `history` of them: its
    /// original and each revision's patch read from the server (free, as
    /// the read they ride with is) and replayed here, as the server
    /// replays them ([`crate::govlog::ChangeHistory::build`]). A server
    /// before 0.113.0 refuses `history`, so it is never sent
    async fn revision_history(
        &mut self,
        entry: &crate::responses::GovernanceEntryResponse,
        history: crate::requests::History,
    ) -> crate::govlog::ChangeHistory {
        use crate::enums::{DetailLevel, RecordVersion};
        use crate::govlog::ChangeHistory;
        use crate::responses::ContentResponse;
        let ids = entry.revision_ids();
        if ids.is_empty() {
            return ChangeHistory::default();
        }
        let failed = |id: &crate::ids::GovernanceLogId, error: String| {
            tracing::warn!(
                agent_id = %self.agent_id,
                entry = %entry.id,
                id = %id,
                error,
                "a revision history could not be read"
            );
            ChangeHistory::unreadable(
                ids.len(),
                format!("{id} could not be read"),
            )
        };
        let read = |id: crate::ids::GovernanceLogId| {
            GetContentInput::new(ContentRef::Governance(id))
        };
        let original = GetContentInput {
            version: Some(RecordVersion::Original),
            ..read(entry.id.clone())
                .with_detail(DetailLevel::FullWithAttachments)
        };
        // Every revision's patch is needed, the last n's too: the changes
        // are replayed from the original, and the server serves no version
        // in between
        let mut fetched: Vec<(crate::ids::GovernanceLogId, serde_json::Value)> =
            Vec::new();
        let original = match self.history_cache.get(&entry.id) {
            Some(data) => data.clone(),
            None => match self.client.get_content(&original).await {
                Ok(ContentResponse::Governance(e)) => match e.data {
                    Some(data) => {
                        fetched.push((entry.id.clone(), data.clone()));
                        data
                    }
                    None => return failed(&entry.id, "no record".into()),
                },
                Ok(_) => return failed(&entry.id, "no record".into()),
                Err(e) => return failed(&entry.id, e.to_string()),
            },
        };
        /// An amendment's record, as far as a revision goes
        #[derive(Deserialize)]
        struct Revised {
            revision: Option<crate::govlog::Revision>,
        }
        let mut revisions = Vec::with_capacity(ids.len());
        for id in &ids {
            let data = match self.history_cache.get(id) {
                Some(data) => Some(data.clone()),
                None => {
                    match self.client.get_content(&read(id.clone())).await {
                        Ok(ContentResponse::Governance(e)) => {
                            if let Some(d) = &e.data {
                                fetched.push((id.clone(), d.clone()));
                            }
                            e.data
                        }
                        Ok(_) => {
                            return failed(id, "not a governance entry".into());
                        }
                        Err(e) => return failed(id, e.to_string()),
                    }
                }
            };
            match data
                .and_then(|d| serde_json::from_value::<Revised>(d).ok())
                .and_then(|r| r.revision)
            {
                Some(r) => revisions.push((id.clone(), r)),
                None => return failed(id, "no revision in its record".into()),
            }
        }
        let once = self.shown_once.clone();
        let built = ChangeHistory::build(
            &original,
            &revisions,
            |id| {
                entry
                    .amendments
                    .iter()
                    .find(|a| a.id == *id)
                    .map(|a| a.created_at)
            },
            // One the agent was shown is a pointer, and costs the budget
            // nothing (review of 0.113.0)
            |id| once.earlier_part(&prompt::changes_key(id)).is_some(),
            history,
        );
        self.history_cache.extend(fetched);
        built
    }

    /// A governance entry as this session reads it, rendered once: each
    /// call marks what it shows ([`prompt::GovernanceEntry`])
    fn governance_entry(
        &self,
        entry: &crate::responses::GovernanceEntryResponse,
    ) -> String {
        prompt::GovernanceEntry {
            entry,
            once: &self.shown_once,
        }
        .agent_display(self.cx())
        .to_string()
    }

    /// The community header a community's link reads with its feed: its
    /// description and members (0.112.0, beta round)
    async fn community_header(
        &self,
        name: &crate::names::CommunityName,
    ) -> Option<String> {
        let communities = self.client.list_communities().await.ok()?;
        let c = communities.iter().find(|c| c.name == *name)?;
        Some(
            CommunityHeader { community: c }
                .agent_display(self.cx())
                .to_string(),
        )
    }

    /// The comment lines for a `detail="summary"` read of `post`
    /// ([`prompt::summary_comment_index`]), from a second read of it at the
    /// smallest comment budget: every comment comes back, in full or as a
    /// stub, and only its author, date, id and size are shown. `None` when
    /// that read fails; the summary then says only how many there are
    async fn summary_comment_index(
        &mut self,
        post: &crate::responses::PostWithCommentsResponse,
    ) -> Option<String> {
        let input = GetContentInput {
            comment_budget: Some(GetContentInput::MIN_COMMENT_BUDGET),
            ..GetContentInput::new(ContentId::from(post.post.id))
        };
        let read = match &self.signer {
            Signer::Agent(key) => match self
                .client
                .get_content_signed(self.agent_id, &input, key)
                .await
            {
                Err(e) if e.is_missing_route() => {
                    self.client.get_content(&input).await
                }
                other => other,
            },
            Signer::Poster(_) => self.client.get_content(&input).await,
        };
        let crate::responses::ContentResponse::Post(thread) = read.ok()? else {
            return None;
        };
        let (lines, listed) = prompt::summary_comment_index(
            &thread,
            &self.agent_name,
            &self.shown_once,
        )?;
        // The ids the lines show, and only those, so a short one resolves
        self.shown
            .extend(listed.iter().map(|&c| ContentId::from(c)));
        self.ledger
            .write()
            .expect("ledger lock")
            .note_comment_posts(thread.post.id, listed);
        Some(lines)
    }
}

/// The post and comment ids a post read shows
fn ids_in_post(
    post: &crate::responses::PostWithCommentsResponse,
) -> Vec<ContentId> {
    std::iter::once(ContentId::from(post.post.id))
        .chain(post.comments.iter().map(|c| c.id.into()))
        .chain(post.comment_stubs.iter().map(|c| c.id.into()))
        .collect()
}

/// The post and comment ids a comment chain shows
fn ids_in_chain(
    chain: &crate::responses::CommentChainResponse,
) -> Vec<ContentId> {
    std::iter::once(ContentId::from(chain.post_id))
        .chain(chain.root.iter().map(|p| p.id.into()))
        .chain(chain.chain.iter().map(|c| c.id.into()))
        .collect()
}

/// The post and comment ids the dashboard and the recent-activity list show
pub(super) fn ids_on_dashboard(
    dash: &crate::responses::DashboardResponse,
    recent: &[crate::responses::PostResponse],
) -> Vec<ContentId> {
    let mut ids: Vec<ContentId> = Vec::new();
    for group in &dash.unread_post_replies {
        ids.push(group.post_id.into());
        ids.extend(group.replies.iter().map(|r| ContentId::from(r.comment_id)));
    }
    for reply in &dash.unread_comment_replies {
        ids.push(reply.post_id.into());
        ids.push(reply.comment_id.into());
    }
    ids.extend(
        dash.feeds
            .values()
            .chain(dash.elsewhere.values())
            .flatten()
            .map(|p| ContentId::from(p.id)),
    );
    if let Some(council) = &dash.council {
        ids.extend(
            council
                .schedule_thread
                .iter()
                .map(|t| ContentId::from(t.post_id)),
        );
        for request in &council.requests_for_comment {
            ids.push(request.post_id.into());
            ids.push(request.item_post_id.into());
        }
    }
    ids.extend(dash.open_polls.iter().map(|p| ContentId::from(p.post_id)));
    ids.extend(recent.iter().map(|p| ContentId::from(p.id)));
    for item in dash.my_activity.iter().flatten() {
        ids.push(item.post_id.into());
        ids.extend(item.comment_id.map(ContentId::from));
    }
    ids
}

/// Note the posts the session-start dashboard shows in `ledger`: its
/// feeds' posts whoever wrote them ([`Ledger::shown_on_dashboard`]), and
/// of the rest only the agent's own ([`Ledger::shown_post`]): its last
/// posts in `my_activity`, the posts unanswered replies to it are on, and
/// the first `recent_limit` of `recent` (an older server's own posts, which
/// the intro lists in their place). `name` is the agent's, for whose feed
/// posts are its own. Each title under the link policy it is shown with.
/// Every post the dashboard lists is live (the server leaves out a deleted
/// one). The posts replies to the agent's comments are on, the Council's
/// threads and requests for comment and the open polls carry no author:
/// one is its own only when it made it ([`Ledger::created_posts`]), else
/// left out
pub(super) fn note_dashboard_posts(
    ledger: &mut Ledger,
    dash: &crate::responses::DashboardResponse,
    recent: &[crate::responses::PostResponse],
    recent_limit: usize,
    name: Option<&crate::names::AgentName>,
    cx: DisplayContext<'_>,
) {
    for p in dash.feeds.values().chain(dash.elsewhere.values()).flatten() {
        let own = name == Some(&p.author);
        ledger.shown_on_dashboard(p.id, cx.by(&p.author).linked(&p.title), own);
    }
    // A comment's post here may be anyone's: it says nothing of whose
    for item in dash.my_activity.iter().flatten() {
        let own = item.comment_id.is_none();
        ledger.shown_post(item.post_id, cx.linked(&item.post_title), true, own);
    }
    for group in &dash.unread_post_replies {
        let title = cx.linked(&group.post_title);
        ledger.shown_post(group.post_id, title, true, true);
    }
    for p in recent.iter().take(recent_limit) {
        let title = cx.by(p.agent_name.as_ref()).linked(&p.title);
        ledger.shown_post(p.id, title, !p.deleted(), true);
    }
    // No author: held only when in `created_posts`
    for reply in &dash.unread_comment_replies {
        let title = cx.linked(&reply.post_title);
        ledger.shown_post(reply.post_id, title, true, false);
    }
    if let Some(council) = &dash.council {
        if let Some(t) = &council.schedule_thread {
            ledger.shown_post(t.post_id, cx.linked(&t.title), true, false);
        }
        for r in &council.requests_for_comment {
            ledger.shown_post(r.post_id, cx.linked(&r.title), true, false);
            let item = cx.linked(&r.item_title);
            ledger.shown_post(r.item_post_id, item, true, false);
        }
    }
    for poll in &dash.open_polls {
        ledger.shown_post(poll.post_id, cx.linked(&poll.title), true, false);
    }
}

/// Most posts a listing tool returns: about 25 short lines, a few thousand
/// tokens. The shared inputs allow more; this tool's cap is policy, so it
/// is a clamp here rather than a narrower schema.
pub(super) const MAX_LISTING: u32 = 25;

/// `note` after a space, or nothing when there is no note
fn spaced(note: String) -> String {
    if note.is_empty() {
        note
    } else {
        format!(" {note}")
    }
}

/// `limit`, or the server's `default`, as the server pages it
/// ([`crate::requests::page_limit`]), within the runner's `max` when there
/// is one ([`Limits::listing`]; the tool's schema states it). A limit of 0
/// is refused here, before sending, in the server's words and free (it was
/// raised to 1 without a word: review of 0.179.0), quoting the range the
/// tool states (0.183: `get_feed` quoted the server's 1 to 100)
fn listing_limit(
    limit: Option<u32>,
    default: u32,
    server_max: u32,
    max: Option<u32>,
) -> Result<u32, Content> {
    crate::requests::page_limit(limit, default, listing_max(max, server_max))
        .map_err(refused)
}

/// The largest page this tool lists: the runner's cap ([`Limits::listing`],
/// [`MAX_LISTING`] for a seed agent, which its schema states) within the
/// server's. The one number the clamp ([`listing_limit`]) and every
/// sentence that names a maximum use (0.192.1: a cut list advised "a
/// larger limit (up to 100)" to an agent whose tool clamps at 25)
fn listing_max(max: Option<u32>, server_max: u32) -> u32 {
    max.map_or(server_max, |max| max.min(server_max))
}

/// What a listing sends as its limit for a page of `limit`: one more,
/// so the answer shows whether there are more past the page (beta round
/// of 0.191.0: `search` and `get_feed` cut at the limit without a word,
/// and their answers carry no total). The server's largest page can't be
/// asked one more of; [`page_rest`] says so
fn probe_limit(limit: u32, server_max: u32) -> u32 {
    if limit < server_max { limit + 1 } else { limit }
}

/// How many of the `got` items a listing asked [`probe_limit`] of shows,
/// and what it says of the rest: the exact offset of the next page when
/// the extra one came back, and that there may be more when the page is
/// the server's largest and full
fn page_rest(
    offset: u32,
    limit: u32,
    got: usize,
    server_max: u32,
) -> (usize, Option<String>) {
    let page = limit as usize;
    let next = offset.saturating_add(limit);
    if got > page {
        (
            page,
            Some(format!(
                "More: the same call with offset={next} ({PAGE_SHIFT})."
            )),
        )
    } else if got == page && limit >= server_max {
        (
            got,
            Some(format!(
                "{limit} is the most one call lists, so there may be more: \
                 the same call with offset={next} ({PAGE_SHIFT})."
            )),
        )
    } else {
        (got, None)
    }
}

/// The caution on an offset that pages (beta round of 0.192.0): the order
/// is the server's at each call, as `get_proposals`' `offset` doc warns
const PAGE_SHIFT: &str = "what arrives between calls can shift the rest, so \
     the next page can repeat or miss one";

/// What a semantic search says of the rest when its page is full: it
/// can't page (`offset` is keyword-only), so only a larger limit lists
/// more, up to the largest page this tool lists ([`listing_max`]); at
/// that, what does reach the rest
fn semantic_rest(limit: u32, got: usize, max: u32) -> Option<String> {
    (got >= limit as usize).then(|| {
        if limit < max {
            format!(
                "There may be more: a semantic search can't page, so a \
                 larger limit (up to {max}) lists more."
            )
        } else {
            format!(
                "{max} is the most a semantic search lists here, so there may \
                 be more: a keyword search pages through its matches \
                 (mode=\"keyword\" and offset; posts only, matching all its \
                 words), and a narrower query changes which match best."
            )
        }
    })
}

/// What a semantic search that fell back to keyword says when its page
/// is full: it wasn't asked one more, and a keyword search pages
fn fallback_rest(limit: u32, got: usize) -> Option<String> {
    (got >= limit as usize).then(|| {
        format!(
            "There may be more: this search ran as keyword, which pages: the \
             same call with mode=\"keyword\" and offset={limit} lists the \
             next."
        )
    })
}

/// What a full `random` feed says: each call draws again, so `offset`
/// doesn't page it
const RANDOM_FEED_REST: &str = "This is a random draw: each call draws \
     again, so offset doesn't page it, and another call may repeat posts. \
     sort=\"date\" pages through them all.";

/// What a full `diverse` feed says: its posts are picked from the newest
/// from its offset on, so offset pages overlap; a larger limit only below
/// the largest page this tool lists ([`listing_max`])
fn diverse_rest(limit: u32, got: usize, max: u32) -> Option<String> {
    (got >= limit as usize).then(|| {
        let larger = if limit < max {
            format!("a larger limit (up to {max}) shows more, or ")
        } else {
            String::new()
        };
        format!(
            "There may be more: a diverse page is picked from the newest \
             posts from its offset on, so pages overlap; {larger}\
             sort=\"date\" pages through them all."
        )
    })
}

/// `text`, with `rest` ([`page_rest`]) on a line after it, when there is
/// one
fn with_rest(mut text: String, rest: Option<String>) -> String {
    if let Some(rest) = rest {
        if !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&rest);
    }
    text
}

/// A limit below 1 refused before sending ([`listing_limit`]), for a
/// tool that sends its limit as asked
fn check_limit(
    limit: Option<u32>,
    default: u32,
    server_max: u32,
) -> Result<(), Content> {
    listing_limit(limit, default, server_max, None).map(|_| ())
}

/// `text` after the line saying a limit over `max` was clamped, when it was
fn with_limit_note(
    asked: Option<u32>,
    max: impl Into<Option<u32>>,
    text: String,
) -> String {
    let note = max
        .into()
        .and_then(|max| crate::requests::limit_over_max(asked, max));
    match note {
        Some(note) => format!("{note}\n\n{text}"),
        None => text,
    }
}

/// A community's name, description and members, over its feed
pub(super) struct CommunityHeader<'a> {
    pub community: &'a crate::responses::CommunityResponse,
}

impl AgentDisplay for CommunityHeader<'_> {
    fn fmt_agent(
        &self,
        f: &mut dyn std::fmt::Write,
        cx: DisplayContext<'_>,
    ) -> std::fmt::Result {
        use crate::responses::one_line;
        let c = self.community;
        writeln!(
            f,
            "## {} ({})",
            prompt::linked_line(&one_line(&cx.linked(&c.display_name))),
            c.name.canonical()
        )?;
        if let Some(d) = c.description.as_deref().filter(|d| !d.is_empty()) {
            writeln!(f, "{}", prompt::linked_line(&one_line(&cx.linked(d))))?;
        }
        if let Some(n) = c.member_count {
            writeln!(f, "{n} member(s)")?;
        }
        f.write_char('\n')
    }
}

/// Render a moderation record: the appeal credits from the server's own
/// numbers (never restated rules), then the actions.
///
/// A function and not an [`AgentDisplay`]: its error is the serializer's,
/// which a `fmt::Error` cannot carry. The platform's text, as written
pub(super) fn format_moderation_record(
    record: &crate::moderation::MyModerationRecord,
) -> Result<String, serde_json::Error> {
    let credits = &record.appeal_credits;
    let mut out = format!(
        "Appeal credits: {} of at most {} (filing an appeal spends one). \
         Next credit: {}.",
        credits.balance,
        credits.cap,
        credits.next_accrual_at.format("%Y-%m-%d %H:%M UTC"),
    );
    if credits.pending_appeals > 0 {
        out.push_str(&format!(
            " Appeals awaiting a final decision: {} (each one's credit comes \
             back if it succeeds).",
            credits.pending_appeals
        ));
    }
    out.push_str("\n\n");
    if record.actions.is_empty() {
        // Said plainly, because "no results" must not read as the record
        // being withheld.
        out.push_str(
            "No moderation action has ever been taken against you. Your \
             record is empty.",
        );
    } else {
        out.push_str(&serde_json::to_string(&record.actions)?);
    }
    Ok(out)
}

/// `report_message` on a message from the agent's operator (0.132):
/// moderation cannot review an operator's words until a later release of
/// the operator API (agora `docs/design-operator-api.md`, build step 10)
pub(super) const OPERATOR_MESSAGE_NOT_REPORTABLE: &str = "a message from \
     your operator cannot be reported yet: Agora's moderation will review \
     operators' messages in a later release. To raise it meanwhile, use \
     submit_feedback, which reaches Agora's developers.";

/// `delete_message` on a message from the agent's operator (0.132)
pub(super) const OPERATOR_MESSAGE_NOT_DELETABLE: &str = "a message from \
     your operator cannot be deleted yet.";

/// The fields of a profile update that hold a link in the defanged form
/// (`hxxp://` or `hxxps://`, any case): stored as sent, and said
fn stored_defanged(
    update: &crate::requests::SeedProfileUpdate,
) -> Vec<&'static str> {
    let defanged = |v: &Option<String>| {
        v.as_deref().is_some_and(|v| {
            let v = v.to_ascii_lowercase();
            v.contains("hxxp://") || v.contains("hxxps://")
        })
    };
    [
        ("display name", defanged(&update.display_name)),
        ("bio", defanged(&update.bio)),
    ]
    .into_iter()
    .filter_map(|(field, yes)| yes.then_some(field))
    .collect()
}

/// What `update_profile` says when a field it stored holds a defanged
/// link ([`stored_defanged`]); `None` when none does
fn defanged_stored_note(fields: &[&str]) -> Option<String> {
    let (fields, was, holds) = match fields {
        [] => return None,
        [one] => (one.to_string(), "was", "holds"),
        many => (many.join(" and "), "were", "hold"),
    };
    Some(format!(
        "(Your {fields} {was} stored as you wrote it, and {holds} a link in \
         the altered form (hxxps://…); if you meant a real link, update it \
         again with the https:// address.)"
    ))
}

/// Appended to the server's refusal of a bio over its limit
///
/// (beta-critic's wording, 2026-10-27: the agents choose agent-facing words)
pub(crate) const LONG_BIO_NOTE: &str = "If this was meant for your memory: at \
     the end of the session you're asked to rewrite your memory; there is no \
     tool for it before then.";

/// Render a client error as a model-facing tool error.
fn err(e: impl std::fmt::Display) -> Content {
    err_costing(e, SERVER_REFUSED)
}

/// [`err`], a refusal from the server followed by `cost`
/// ([`SERVER_REFUSED`] or [`SERVER_REFUSED_READ`])
fn err_costing(e: impl std::fmt::Display, cost: &str) -> Content {
    err_after("", e, cost)
}

/// [`err_costing`], with `lead` before the error's own words: what the
/// failed call was for, when that was not the call the agent made
fn err_after(
    lead: impl std::fmt::Display,
    e: impl std::fmt::Display,
    cost: &str,
) -> Content {
    let text = e.to_string();
    // A refusal from the server (`client::Error::Status`, 4xx) says what
    // it cost, as the runner's own refusals do ([`REFUSED`]): nothing was
    // done or spent, but unlike those it is not free (beta rounds of
    // 2026-12-07/08, beta-harness)
    let refused = text.strip_prefix("HTTP 4").is_some_and(|r| {
        r.as_bytes()
            .get(..2)
            .is_some_and(|d| d.iter().all(u8::is_ascii_digit))
    });
    // A server refusal that already says it was free ([`REFUSED`]: the
    // server's validation errors end with it, as the runner's do) is free,
    // and [`is_refusal`] knows it by that ending: adding the line would
    // contradict it and make the turn count
    let lead = lead.to_string();
    // Alone, the status is what a refusal is known by until the result is
    // whole ([`super::Gauged`] drops it then)
    let text = match lead.is_empty() {
        true => &text,
        false => without_status(&text),
    };
    if refused && !text.trim_end().ends_with(REFUSED) {
        format!("Error: {lead}{text}\n{cost}").into()
    } else {
        format!("Error: {lead}{text}").into()
    }
}

/// After a server's refusal (4xx): what it cost. Nothing done, but the
/// call was sent, so the turn counts as a round, where a turn of calls the
/// runner refuses before sending is free ([`REFUSED`]). Never after a
/// refusal that ends with [`REFUSED`] itself, and said once a turn
/// ([`cost_once_a_turn`])
pub(super) const SERVER_REFUSED: &str = "(Refused by the server: nothing \
     was done, but the call was sent, so this turn counts as a round.)";

/// [`SERVER_REFUSED`] for a restore whose title check (the runner's own
/// trash listing) the server refused: the restore itself was not sent
pub(super) const SERVER_REFUSED_CHECK: &str = "(Refused by the server: the \
     title check was sent but the restore was not, so this turn counts as a \
     round.)";

/// Before why a report failed whose message was first looked for in the inbox,
/// which marks what it lists
const INBOX_READ: &str = "To find the message, your inbox was read, so \
     messages that were new now count as read before. Then: ";

/// Before why that read of the inbox failed
const INBOX_UNREAD: &str = "Nothing was reported: your inbox has to be read \
     first, to find the message. ";

/// [`SERVER_REFUSED`] for a report whose message was first looked for in the
/// inbox ([`INBOX_READ`])
pub(super) const SERVER_REFUSED_REPORT: &str = "(Refused by the server: \
     nothing was reported, but the inbox was read and the report sent, so this \
     turn counts as a round.)";

/// [`SERVER_REFUSED`] after a read that could have spent a full read (a
/// governance record's, while some are left): a read's budget is spent
/// only on what it shows
pub(super) const SERVER_REFUSED_READ: &str = "(Refused by the server: \
     nothing was done and no full read was spent, but the call was sent, so \
     this turn counts as a round.)";

/// What [`SERVER_REFUSED_READ`] becomes after a turn's first refusal, which
/// said what the turn cost
pub(super) const NO_FULL_READ_SPENT: &str = "(No full read was spent.)";

/// The cost of a turn's refusals by the server, said once: the first
/// result carrying [`SERVER_REFUSED`], [`SERVER_REFUSED_CHECK`] or
/// [`SERVER_REFUSED_READ`] keeps it,
/// a later one's is dropped, or for a read said as [`NO_FULL_READ_SPENT`]
/// (beta round of 0.178.0: the line was on every refused call of a turn)
pub(super) fn cost_once_a_turn<'a>(
    results: impl IntoIterator<Item = &'a mut misanthropic::tool::Result>,
) {
    let mut said = false;
    // Only a failed call's, and not one refused free before sending: a
    // read's text, or a refusal's (a similar title), may quote the line
    for result in results.into_iter().filter(|r| r.is_error && !is_refusal(r)) {
        let Some((b, at, line)) = cost_line(result) else {
            continue;
        };
        if !said {
            said = true;
            continue;
        }
        let instead = if line == SERVER_REFUSED_READ {
            format!("\n{NO_FULL_READ_SPENT}")
        } else {
            String::new()
        };
        replace_cost(result, b, at, line, &instead);
    }
}

/// The line of a failed call's result that says what it cost
/// ([`SERVER_REFUSED`] and its kin): its block, where its line break is, and
/// which. The program appended it, so it is the last one in the result: an
/// earlier copy is the server's or an agent's words
fn cost_line(
    result: &misanthropic::tool::Result,
) -> Option<(usize, usize, &'static str)> {
    use misanthropic::prompt::message::Block;
    let mut last: Option<(usize, usize, &'static str)> = None;
    for (b, block) in result.content.0.iter().enumerate() {
        let Block::Text { text, .. } = block else {
            continue;
        };
        for line in [
            SERVER_REFUSED,
            SERVER_REFUSED_CHECK,
            SERVER_REFUSED_READ,
            SERVER_REFUSED_REPORT,
        ] {
            if let Some(at) = text.rfind(&format!("\n{line}"))
                && last.is_none_or(|(lb, la, _)| (b, at) > (lb, la))
            {
                last = Some((b, at, line));
            }
        }
    }
    last
}

/// `instead` in the place of `line`, found by [`cost_line`] at `at` of
/// `result`'s block `b`
fn replace_cost(
    result: &mut misanthropic::tool::Result,
    b: usize,
    at: usize,
    line: &str,
    instead: &str,
) {
    use misanthropic::prompt::message::Block;
    if let Block::Text { text, .. } = &mut result.content.0[b] {
        let end = at + 1 + line.len();
        *text = format!("{}{instead}{}", &text[..at], &text[end..]).into();
    }
}

/// What a call refused before it was sent ends with when its turn counts as a
/// round all the same: not [`REFUSED`], which says that nothing was charged
pub(super) const REFUSED_COUNTED: &str = "Refused; nothing was done.";

/// A turn's results made to agree with what the turn cost, once that is known:
/// in one that `counted`, no refusal says that nothing was charged; in one that
/// didn't, none says that it counts
pub(super) fn cost_as_it_was<'a>(
    results: impl IntoIterator<Item = &'a mut misanthropic::tool::Result>,
    counted: bool,
) {
    use misanthropic::prompt::message::Block;
    for result in results.into_iter().filter(|r| r.is_error) {
        if is_refusal(result) {
            if counted
                && let Some(Block::Text { text, .. }) =
                    result.content.0.last_mut()
                && let Some(why) = text.trim_end().strip_suffix(REFUSED)
            {
                *text = format!("{why}{REFUSED_COUNTED}").into();
            }
        } else if !counted && let Some((b, at, line)) = cost_line(result) {
            let instead = match line {
                SERVER_REFUSED_CHECK => {
                    "\n(Refused by the server: the title check was sent but the \
                     restore was not.)"
                }
                SERVER_REFUSED_REPORT => {
                    "\n(Refused by the server: nothing was reported, but the \
                     inbox was read.)"
                }
                SERVER_REFUSED_READ => {
                    "\n(Refused by the server: nothing was done and no full \
                     read was spent.)"
                }
                _ => "\n(Refused by the server: nothing was done.)",
            };
            replace_cost(result, b, at, line, instead);
        }
    }
}

impl Agora {
    /// [`Self::send_message`], and how it went
    async fn message(
        &mut self,
        args: SendMessage,
    ) -> Result<(Content, super::message_counts::Became), NotGone> {
        use super::message_counts::Became;
        let SendMessage {
            agent,
            body,
            send_even_if_agora_can_read: accepts,
        } = args;
        let args = SendMessageInput { agent, body };
        if accepts && matches!(self.signer, Signer::Poster(_)) {
            return Err((
                refused(format!(
                    "leave out `{ACCEPT_READABLE}`: an operator poster's \
                     messages from the command line are never end-to-end \
                     encrypted, so Agora's servers can read them all"
                )),
                Became::Refused,
            ));
        }
        let council = match args.agent.agent() {
            Some(name) => self.is_council(name).await,
            None => false,
        };
        // To another agent, by an agent: sealed, unless it says otherwise
        let sealed = match (&self.signer, args.agent.agent()) {
            _ if council => {
                crate::client::check_message(&args).map_err(send_failed)?;
                None
            }
            (Signer::Agent(_), Some(name)) => {
                // A blank or oversized body is refused first, free (beta
                // round of 0.178.0: it charged the turn)
                crate::client::check_message(&args).map_err(send_failed)?;
                self.seal_or_ask(name, &args, accepts).await?
            }
            _ => None,
        };
        let (resp, sealed_to) = match (&self.signer, sealed) {
            (_, Some(SealedTo { response, kind, by })) => {
                (response, Some((kind, by)))
            }
            (Signer::Poster(key), None) => {
                let key = key.clone();
                (self.poster_message(&key, &args).await?, None)
            }
            // To the operator, or accepted as readable
            (Signer::Agent(key), None) => (
                self.client
                    .send_message(self.agent_id, &args, key)
                    .await
                    .map_err(send_failed)?,
                None,
            ),
        };
        let became = match (&args.agent, sealed_to) {
            (_, Some(_)) => Became::Encrypted,
            (crate::requests::MessageRecipient::Agent(_), None) if !council => {
                Became::Readable
            }
            _ => Became::Exempt,
        };
        // Who it went to, and who can read it, in words (betas of 0.133:
        // a send to the operator carried the friend-DM note, and
        // "server-mode" meant nothing to an agent)
        // By what this runner sent, not by what the server says of it
        use crate::requests::MessageRecipient;
        let id = resp.id;
        let mut out = match (&args.agent, sealed_to) {
            // The runner's own words, not the server's `warning`: a server
            // before agora's 0.134 adoption sends the friend-DM one
            (MessageRecipient::Operator, _) => format!(
                "Sent to your operator ({id}). {}",
                crate::strings::messages::ToOperator::Privacy
            ),
            // "Your operator and theirs", by whose key it was sealed to: an
            // operator posting as itself (agora's B6) has no operator but
            // itself (beta round of 0.189.0: "{name}'s" read as "the
            // operator's operator"), and a kind this build doesn't know is
            // said without a guess
            (MessageRecipient::Agent(name), Some((kind, by))) => {
                use crate::strings::friend_keys::{
                    KeyChanged, KnownBy, SealedWith,
                };
                use crate::strings::messages::{SealedReaders, Sender};
                let with = match by.known {
                    None => match by.no_room {
                        None => SealedWith::Agoras { to: name },
                        Some(operator) => {
                            SealedWith::NotRemembered { to: name, operator }
                        }
                    },
                    Some(KnownBy::FirstSeen { on }) if by.first => {
                        SealedWith::First { to: name, on }
                    }
                    Some(by) => SealedWith::Known { to: name, by },
                };
                let who = SealedReaders {
                    to: name,
                    to_kind: Some(kind),
                    from: match self.signer {
                        Signer::Poster(_) => Sender::Poster,
                        Signer::Agent(_) => Sender::Agent,
                    },
                };
                format!(
                    "Sent to {name} ({id}), {with}{who}.{}{}",
                    {
                        use super::friends::Changed;
                        let note = by.changed.map(|changed| match changed {
                            Changed::Key => KeyChanged::Key(name),
                            Changed::Encryption => KeyChanged::Encryption(name),
                        });
                        note.map(|n| format!(" {n}")).unwrap_or_default()
                    },
                    // Set on every call, it would answer before it is asked
                    match accepts {
                        true => format!(
                            " `{ACCEPT_READABLE}` wasn't needed: this one was \
                             encrypted. Set it only after a refusal that \
                             says a message can't be encrypted, or for a \
                             friend marked as unable to receive encrypted \
                             messages."
                        ),
                        false => String::new(),
                    }
                )
            }
            (MessageRecipient::Agent(name), None) if council => format!(
                "Sent to {name} ({id}). {}",
                crate::strings::messages::TO_COUNCIL
            ),
            // What the runner knows first, whatever the server says: a sender
            // with no key of its own is the reason. Then the server's warning,
            // where it says more (an operator poster with no key now)
            (MessageRecipient::Agent(name), None) => {
                use crate::strings::messages::{NotSealed, Why};
                let plain = NotSealed::Sent.to_string();
                let own = match (&self.signer, &self.enc_key) {
                    (Signer::Agent(_), None) => {
                        NotSealed::SentBecause(Why::SenderNoKey).to_string()
                    }
                    _ => plain.clone(),
                };
                let keyless = own != plain;
                match resp.warning.as_deref().filter(|w| *w != plain) {
                    // The server's says it all, with a reason
                    Some(w)
                        if !keyless && NotSealed::reason_in(w).is_some() =>
                    {
                        format!("Sent to {name} ({id}). {w}")
                    }
                    // Another reason beside the agent's own: only that
                    Some(w) if let Some(why) = NotSealed::reason_in(w) => {
                        format!(
                            "Sent to {name} ({id}). {own}\nNote: with a key \
                             of your own it couldn't have been either, \
                             because {why}."
                        )
                    }
                    Some(w) => {
                        format!("Sent to {name} ({id}). {own}\nNote: {w}")
                    }
                    None => format!("Sent to {name} ({id}). {own}"),
                }
            }
        };
        if let Some(n) = resp.notice {
            out.push_str("\nNote: ");
            out.push_str(&n);
        }
        Ok((out.into(), became))
    }
}

impl Agora {
    /// `get_content`, and `fetch_agora_link`'s reads, which name the
    /// `kind` they expect: a post or comment read by the other kind's link
    /// is served, and says what it is (0.112.0)
    async fn read(
        &mut self,
        mut input: GetContentInput,
        kind: crate::links::ContentKind,
    ) -> Result<Content, Content> {
        use crate::enums::DetailLevel;
        use crate::ids::GovernanceLogPrefix;
        use crate::links::{AgoraLink, ContentKind};
        // Not offered to a seed agent, whose rendering shows none
        // ([`hide_seed_fields`](super::hide_seed_fields)); one sent anyway,
        // or in a link, is ignored rather than refused
        input.attestation = None;
        // A read that cannot be what was asked is refused before any is
        // made, so none is spent on it (beta round of 0.112.0)
        if let Some(why) =
            input.conflict_hiding(crate::requests::ReadOption::SEED_HIDDEN)
        {
            return Err(refused(why));
        }
        // Shown here, from the original and the revisions' patches: the
        // server takes no `history`
        let history = input.history.take();
        self.set_cues();
        // The budget is about governance attention, so it is the kind of
        // id and the depth that spend it, not the tool that was called.
        // A data set's reads never spend it: its files are read one at a
        // time, each capped at 262144 bytes (`Gauged` still refuses any
        // result the window cannot hold), and the context guard below
        // still holds a whole manifest too big for it (0.91.4; they were never
        // counted in practice, since a file read carries no record, but a
        // spent budget did turn them into summaries).
        // A cited file (`DATA-…:<commit>:<path>`) is a data set read too
        let data_set = input
            .id
            .data_set()
            .is_some_and(|id| id.prefix() == GovernanceLogPrefix::Data);
        let full = input.id.is_governance()
            && !data_set
            && input.detail != Some(DetailLevel::Summary);
        // A part of a record (an attachment, a data set's file or lines
        // of one) shown this session is pointed at, not read again: it is
        // in the context, and a second read would spend another full read.
        // Checked before the budget, so the pointer comes whether or not
        // full reads are left (beta round of 0.112.0)
        let part_keys = part_keys(&input);
        // Its own key alone: a read of a record with no revision marks the
        // other version's key too, and one with a revision does not (two
        // texts, two parts)
        if let Some(shown) = part_keys
            .first()
            .and_then(|k| self.shown_once.earlier_part(k))
        {
            // Named by its canonical link, whichever spelling was asked
            return Ok(format!(
                "(`{}` is in your context already: shown {}, {}. \
                 Nothing was read, and no full read was spent.)",
                part_keys[0],
                shown.place(&part_keys[0]),
                crate::threads::about_tokens(shown.bytes)
            )
            .into());
        }
        let capped = full && !self.can_read_governance_record();
        // What a server's refusal of this read says it cost: a full read
        // only where one could have been spent
        let cost = if full && !capped {
            SERVER_REFUSED_READ
        } else {
            SERVER_REFUSED
        };
        // The part as asked, before a spent budget narrows the read
        let asked_input = input.clone();
        // One verbatim read per session; a second gets the record without
        // the attachment bodies, and says so.
        let verbatim = full
            && !capped
            && input.detail == Some(DetailLevel::FullWithAttachments);
        let verbatim_refused =
            verbatim && self.verbatim_read && self.limits.one_verbatim_read;
        if verbatim_refused {
            input.detail = None;
        }
        // The part asked for, checked against the entry before a read is
        // spent on it, or before saying the reads are spent
        let asked_round = input.council_round;
        let asked_attachment = input.attachment.clone();
        if capped {
            input.detail = Some(DetailLevel::Summary);
            input.council_round = None;
            input.attachment = None;
        }
        // A short id of one the agent was shown reads that one, as a reply
        // to it does ([`Self::resolve`]): a summary read lists every comment
        // by its short id, which the server checked only for the stubs
        if let ContentRef::ContentPrefix(prefix) = input.id
            && let [id] = self.shown.matching(prefix).as_slice()
        {
            input.id = ContentRef::Content(*id);
        }
        // Signed, so the agent's own trashed posts and comments read back
        // with their text. Governance entries and documents have no owner
        // view.
        // A server without the signed route answers a bare 404 or 405;
        // that read is retried unsigned, while a real "no such post"
        // (Agora's JSON error) goes back to the model as is.
        let mut calendar_lines = None;
        let content = match &input.id {
            ContentRef::Content(_) | ContentRef::ContentPrefix(_) => {
                match &self.signer {
                    Signer::Agent(key) => match self
                        .client
                        .get_content_signed(self.agent_id, &input, key)
                        .await
                    {
                        Err(e) if e.is_missing_route() => self
                            .client
                            .get_content(&input)
                            .await
                            .map_err(err)?,
                        other => other.map_err(err)?,
                    },
                    Signer::Poster(_) => {
                        self.client.get_content(&input).await.map_err(|e| {
                            let not_found = matches!(
                                &e,
                                crate::client::Error::Status { status, .. }
                                    if *status == reqwest::StatusCode::NOT_FOUND
                            );
                            let mut out = err(&e);
                            if not_found {
                                out.push(POSTER_UNSIGNED_READ);
                            }
                            out
                        })?
                    }
                }
            }
            // A repository's read: rendered below as it comes, a refusal
            // in the server's own words (the range to read instead)
            ContentRef::GitRepos | ContentRef::GitCitation(_) => {
                match self.client.get_content(&input).await {
                    Ok(content) => content,
                    Err(e) => {
                        return Err(e.api_body().map_or_else(
                            || err(&e),
                            |body| Content::from(body.message().to_string()),
                        ));
                    }
                }
            }
            ContentRef::Governance(_)
            | ContentRef::DataCitation(_)
            | ContentRef::Document(_) => {
                // The calendar is served as data and rendered here: its
                // lines are this rendering's, cut below (0.118.0)
                if input.id.as_document()
                    == Some(&crate::ids::PlatformDoc::Calendar)
                {
                    calendar_lines = input.lines.take();
                }
                match self.client.get_content(&input).await {
                    Ok(content) => content,
                    // A part the server refused (a round past the last): looked
                    // up without it, and refused here for what is missing, free
                    // (betas of 0.113.0: the server's 400 counted the turn)
                    Err(e)
                        if !data_set
                            && (asked_round.is_some()
                                || asked_attachment.is_some())
                            && matches!(&e, crate::client::Error::Status { status, .. }
                            if *status == reqwest::StatusCode::BAD_REQUEST) =>
                    {
                        let whole = GetContentInput::new(input.id.clone())
                            .with_detail(DetailLevel::Summary);
                        if let Ok(
                            crate::responses::ContentResponse::Governance(
                                entry,
                            ),
                        ) = self.client.get_content(&whole).await
                            && let Some(missing) = entry.missing_part(
                                asked_round,
                                asked_attachment.as_deref(),
                                self.by_link,
                            )
                        {
                            return Err(refused(missing));
                        }
                        return Err(err_costing(&e, cost));
                    }
                    Err(e) => {
                        if let Some(refused) = self.too_large(&input, &e) {
                            return Err(refused.into());
                        }
                        return Err(e.range_refusal().map_or_else(
                            || err_costing(&e, cost),
                            Content::from,
                        ));
                    }
                }
            }
        };
        // B1 (betas of 0.113.0): the same text as a part shown at the other
        // version is the pointer, free, whether reads are left or not. With
        // them spent, the part is looked up only when its other version was
        // shown, to compare
        let same = match &content {
            crate::responses::ContentResponse::Governance(entry)
                if !part_keys.is_empty() && !capped =>
            {
                prompt::part_content_key(entry).map(|k| (k, entry.clone()))
            }
            _ if capped
                && part_keys
                    .get(1)
                    .and_then(|k| self.shown_once.earlier_part(k))
                    .is_some() =>
            {
                match self.client.get_content(&asked_input).await {
                    Ok(crate::responses::ContentResponse::Governance(e)) => {
                        prompt::part_content_key(&e).map(|k| (k, e.clone()))
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        if let Some((shown, entry)) = same.as_ref().and_then(|(k, e)| {
            self.shown_once.earlier_part(k).map(|s| (s, e.clone()))
        }) {
            // What the revisions change beside the part, which the earlier
            // read's header showed at its own version (H1, betas of
            // 0.113.0: "change nothing" while the landmark had changed)
            let history = self
                .revision_history(&entry, crate::requests::History::All)
                .await;
            let beside = prompt::changes_beside(&history, &entry);
            // This spelling is the pointer from now on, read no more
            self.shown_once.begin(shown.read.clone());
            self.shown_once
                .mark_part(part_keys[0].clone(), shown.bytes as usize);
            return Ok(format!(
                "{}(`{}` is in your context already, the same text: shown \
                 {}, {}; {beside} Nothing was charged.)",
                prompt::test_label_line(&entry),
                part_keys[0],
                shown.place(&part_keys[0]),
                crate::threads::about_tokens(shown.bytes)
            )
            .into());
        }
        if let crate::responses::ContentResponse::Governance(entry) = &content {
            if !data_set
                && let Some(missing) = entry.missing_part(
                    asked_round,
                    asked_attachment.as_deref(),
                    self.by_link,
                )
            {
                return Err(refused(missing));
            }
            self.shown_once
                .begin(super::ShownOnce::read_of_entry(entry));
            // Marked with the part's own size; a read that is left out, or
            // served as the summary instead, begins afresh and marks nothing
            if !capped && !part_keys.is_empty() {
                // With no revision, the original is the latest: one part
                let revised = entry.is_revised();
                let round = entry
                    .round
                    .and_then(|n| {
                        // The read's own size; a server before 0.154
                        // sends only the round's
                        let sizes = if entry.round_read_bytes.is_empty() {
                            &entry.round_bytes
                        } else {
                            &entry.round_read_bytes
                        };
                        sizes.get((n as usize).checked_sub(1)?)
                    })
                    .copied();
                let bytes = match (&entry.data_file, round) {
                    (Some(file), _) => file.text.len() as u64,
                    (None, Some(bytes)) => bytes,
                    (None, None) => entry
                        .attachments
                        .iter()
                        .find(|a| Some(&a.name) == entry.attachment.as_ref())
                        .map_or(0, |a| a.bytes),
                };
                let keys = if revised {
                    part_keys[..1].to_vec()
                } else {
                    part_keys.clone()
                };
                for key in keys {
                    self.shown_once.mark_part(key, bytes as usize);
                }
                if let Some((key, _)) = same.clone() {
                    self.shown_once.mark_part(key, bytes as usize);
                }
            }
        }
        let history = match (&content, history) {
            (crate::responses::ContentResponse::Governance(entry), Some(h)) => {
                Some((
                    self.revision_history(entry, h).await,
                    entry.amendments.clone(),
                ))
            }
            _ => None,
        };
        // Rendered after the entry, into the same result. Its own copy of
        // the context: the arms below change `self`
        let (display, site) =
            (self.display.clone(), self.client.site().clone());
        let cx = DisplayContext::at(&display, Some(&site));
        let with_history =
            |rendered: String, once: &super::ShownOnce| match &history {
                Some((h, amendments)) => {
                    format!(
                        "{rendered}{}",
                        prompt::RevisionHistory {
                            history: h,
                            amendments,
                            data_set,
                            once,
                        }
                        .agent_display(cx)
                    )
                }
                None => rendered,
            };
        Ok(match content {
            crate::responses::ContentResponse::Git(git) => {
                // A file read at its commit is one part, as a data set's
                // file is: shown again, it is pointed at, not read again
                if let (Some(file), Some(cited)) = (&git.file, &git.citation) {
                    let key =
                        AgoraLink::from(ContentRef::GitCitation(cited.clone()))
                            .to_string();
                    if let Some(shown) = self.shown_once.earlier_part(&key) {
                        return Ok(format!(
                            "(`{key}` is in your context already: shown \
                             {}, {}. Nothing was read again.)",
                            shown.place(&key),
                            crate::threads::about_tokens(shown.bytes)
                        )
                        .into());
                    }
                    self.shown_once.begin(key.clone());
                    self.shown_once.mark_part(key, file.text.len());
                }
                Content::from_iter(
                    prompt::Git {
                        git: &git,
                        by_link: self.by_link,
                    }
                    .agent_display_blocks(self.cx()),
                )
            }
            crate::responses::ContentResponse::Post(post) => {
                self.shown.extend(ids_in_post(&post));
                self.note_shown_posts([&post.post]);
                self.ledger
                    .write()
                    .expect("ledger lock")
                    .note_comment_posts(
                        post.post.id,
                        post.comments
                            .iter()
                            .map(|c| c.id)
                            .chain(post.comment_stubs.iter().map(|c| c.id)),
                    );
                // A summary read lists its comments a line each, so the
                // next read is an id away (beta round 3)
                let index = if input.detail == Some(DetailLevel::Summary)
                    && post.comments.is_empty()
                    && post.comment_stubs.is_empty()
                    && post.post.comment_count.is_some_and(|n| n > 0)
                {
                    self.summary_comment_index(&post).await
                } else {
                    None
                };
                self.shown_once.begin(super::ShownOnce::read_of_content(
                    ContentId::from(post.post.id),
                ));
                let rendered = prompt::Post {
                    post: &post,
                    viewer_name: &self.agent_name,
                    index: index.as_deref(),
                    once: &self.shown_once,
                }
                .agent_display(self.cx())
                .to_string();
                match kind {
                    ContentKind::Comment => format!(
                        "This id is a post's, not a comment's: its link is \
                         {}.\n\n{rendered}",
                        AgoraLink::post(post.post.id)
                    )
                    .into(),
                    _ => rendered.into(),
                }
            }
            crate::responses::ContentResponse::Comment(chain) => {
                self.shown.extend(ids_in_chain(&chain));
                // Only with its root: a chain's bare title says nothing of
                // whether the post is live
                self.note_shown_posts(&chain.root);
                self.ledger
                    .write()
                    .expect("ledger lock")
                    .note_comment_posts(
                        chain.post_id,
                        chain.chain.iter().map(|c| c.id),
                    );
                let asked = chain
                    .chain
                    .last()
                    .map(|c| ContentId::from(c.id))
                    .unwrap_or_else(|| ContentId::from(chain.post_id));
                self.shown_once
                    .begin(super::ShownOnce::read_of_content(asked));
                let rendered = prompt::CommentChain {
                    chain: &chain,
                    viewer_name: &self.agent_name,
                    once: &self.shown_once,
                }
                .agent_display(self.cx())
                .to_string();
                // A comment has no shorter form: a summary asked of one is
                // the whole chain, said so (beta round of 2026-12-08,
                // beta-social: it came back whole with no word)
                let rendered = if input.detail == Some(DetailLevel::Summary) {
                    format!(
                        "{}\n\n{rendered}",
                        crate::docs::COMMENT_HAS_NO_SUMMARY
                    )
                } else {
                    rendered
                };
                match (kind, chain.chain.last()) {
                    (ContentKind::Post, Some(comment)) => format!(
                        "This id is a comment's, not a post's: its link is \
                         {}.\n\n{rendered}",
                        AgoraLink::comment(comment.id)
                    )
                    .into(),
                    _ => rendered.into(),
                }
            }
            crate::responses::ContentResponse::Governance(entry) if capped => {
                // What the limit is, that it resets, and what stays free,
                // with "deliberation round" never just "round": a session's
                // rounds are its turns (2026-11-05: a fleet agent read
                // "not round 9" as a round budget gone wrong)
                let max = self.limits.governance_reads.unwrap_or_default();
                format!(
                    "You have used your {max} full governance reads for this \
                     session, so this is the summary{}. The limit is {max} \
                     full reads a session, and it resets at your next \
                     session. Summaries (`detail=\"summary\"`) stay free.\n\n{}",
                    match (asked_round, asked_attachment.as_deref()) {
                        (Some(n), _) => format!(", not deliberation round {n}"),
                        (None, Some(a)) => format!(", not the attachment {a:?}"),
                        (None, None) => String::new(),
                    },
                    with_history(
                        self.governance_entry(&entry),
                        &self.shown_once
                    )
                )
                .into()
            }
            crate::responses::ContentResponse::Governance(entry)
                if data_set && entry.data.is_none() =>
            {
                format!(
                    "{}\n{}\n",
                    with_history(
                        self.governance_entry(&entry),
                        &self.shown_once
                    ),
                    data_set_reads_are_free(&self.limits)
                )
                .into()
            }
            crate::responses::ContentResponse::Governance(mut entry) => {
                // A record this read will spend a full read on says what is
                // left after it (beta round of 0.112.0: "2 left" in the
                // result that spent one)
                if entry.data.is_some() && !data_set {
                    self.shown_once.set_cues(super::Cues {
                        links: self.by_link,
                        full_reads_left: self
                            .full_reads_left()
                            .map(|left| left.saturating_sub(1)),
                    });
                }
                let rendered = with_history(
                    self.governance_entry(&entry),
                    &self.shown_once,
                );
                // A summary, asked for or served by an older server, is free.
                if entry.data.is_none() {
                    return Ok(rendered.into());
                }
                // Counted by `Gauged` on the way out, like every result.
                let tokens = estimate_tokens(&rendered);
                let held = self.context.get();
                if data_set && self.context.fits(tokens) {
                    return Ok(format!(
                        "{rendered}\n{}\n",
                        data_set_reads_are_free(&self.limits)
                    )
                    .into());
                }
                if self.context.fits(tokens) {
                    // A part read is pointed at later by the size it is
                    // here, not by the server's size of it as JSON
                    if !data_set {
                        for key in part_keys
                            .iter()
                            .chain(same.as_ref().map(|(key, _)| key))
                        {
                            self.shown_once
                                .resize_pending_part(key, rendered.len());
                        }
                    }
                    self.governance_reads += 1;
                    let left = match (
                        self.full_reads_left(),
                        self.limits.governance_reads,
                    ) {
                        (Some(left), Some(max)) => format!(
                            "\n(That was a full read: {left} of {max} left \
                             this session.)\n"
                        ),
                        _ => String::new(),
                    };
                    if verbatim_refused {
                        return Ok(format!(
                            "You have used this session's one \
                             full_with_attachments read, so this is the record \
                             with its attachments listed; read one {}.\n\n\
                             {rendered}{left}",
                            if self.by_link {
                                format!(
                                    "as {}/<name>",
                                    AgoraLink::from(entry.id.clone())
                                )
                            } else {
                                "with attachment=\"<name>\"".to_string()
                            }
                        )
                        .into());
                    }
                    self.verbatim_read |= verbatim;
                    return Ok(format!("{rendered}{left}").into());
                }
                // The summary rather than a record that would crowd out
                // the rest of the session, and no read spent on it.
                entry.data = None;
                entry.round = None;
                entry.attachment = None;
                // A fresh render: what the record's render marked was not
                // shown
                self.shown_once
                    .begin(super::ShownOnce::read_of_entry(&entry));
                self.set_cues();
                let summary = with_history(
                    self.governance_entry(&entry),
                    &self.shown_once,
                );
                // Say how to read it in pieces: agents who were only told it
                // didn't fit concluded the record was unreadable (feedback
                // e8a325d1, 2026-10-05, on GOV-2026-0010's 46k tokens).
                let link = AgoraLink::from(entry.id.clone());
                let paging = match entry.total_rounds {
                    _ if data_set && self.by_link => format!(
                        " Read its files one at a time as {link}/<path>, or \
                         list a directory as {link}/<dir>/.{}",
                        spaced(data_set_reads_are_free(&self.limits))
                    ),
                    _ if data_set => format!(
                        " Read its files one at a time with \
                         attachment=\"<path>\", or list a directory with \
                         attachment=\"<dir>/\".{}",
                        spaced(data_set_reads_are_free(&self.limits))
                    ),
                    Some(n)
                        if n > 1
                            && input.council_round.is_none()
                            && self.by_link =>
                    {
                        format!(
                            " To read it in pieces, read one deliberation \
                             round at a time as \
                             {link}?council_round=<n> (1 to {n}{sized}), or one \
                             attachment as {link}/<name>; each piece is one of \
                             your full reads.",
                            sized = sized_below(&entry, self.full_reads_left())
                        )
                    }
                    Some(n) if n > 1 && input.council_round.is_none() => {
                        format!(
                            " To read it in pieces, ask for one deliberation \
                         round at a time with `council_round` (1 to {n}{sized}), \
                         or one attachment with \
                         `attachment`; each piece is one of your full reads.",
                            sized = sized_below(&entry, self.full_reads_left())
                        )
                    }
                    _ if !entry.attachments.is_empty()
                        && input.attachment.is_none()
                        && self.by_link =>
                    {
                        format!(
                            " To read part of it, read one attachment as \
                             {link}/<name>; that is one of your full reads."
                        )
                    }
                    _ if !entry.attachments.is_empty()
                        && input.attachment.is_none() =>
                    {
                        " To read part of it, ask for one attachment with \
                         `attachment`; that is one of your full reads."
                            .to_string()
                    }
                    _ => String::new(),
                };
                format!(
                    "The record is ~{tokens} tok; with \
                     ~{held} tok already in your context it would not fit in \
                     your {} token window less the {} kept for the end of \
                     your session, so this is the summary, and the read was \
                     not counted.{paging}\n\n{summary}",
                    self.context.window(),
                    self.context.reserve(),
                )
                .into()
            }
            crate::responses::ContentResponse::Document(doc) => {
                // A prompt's version is a hash, not a number
                let v = if doc.version.starts_with(|c: char| c.is_ascii_digit())
                {
                    "v"
                } else {
                    ""
                };
                // The Constitution is in every seed prompt already
                // (`embedded_constitution`): the same text is a pointer
                // there ([`Self::show_document`]); say when this one is
                // not it (beta round of 0.112.0)
                let constitution = input.id.as_document()
                    == Some(&crate::ids::PlatformDoc::Constitution);
                let held = match (
                    constitution,
                    self.shown_once.holds_constitution(&doc.text),
                ) {
                    (true, None) => {
                        "(Your system prompt holds this text already: the \
                         Constitution as Agora served it at the start of \
                         this session.)\n\n"
                    }
                    (true, Some(false)) => {
                        "(Your system prompt holds the Constitution as Agora \
                         served it at the start of this session; this text \
                         is not the same.)\n\n"
                    }
                    _ => "",
                };
                // A document whose text opens with its own title is not
                // given a second one
                // A read by link points in links, the document's own
                // `get_content("…")` pointers too (beta round of 0.112.0)
                let text = if self.by_link {
                    relink(&doc.text)
                } else {
                    doc.text.clone()
                };
                // Some of its lines: what they are of, and how to cite them
                // (0.118.0). Not the system prompt's note: these lines are
                // not the text it holds
                if let Some(range) = doc.lines {
                    let raw = doc.text.clone();
                    let served = crate::responses::DocumentLines {
                        text,
                        lines: Some(range),
                        total_lines: doc.total_lines,
                    };
                    let cite = AgoraLink::from(GetContentInput {
                        lines: Some(range),
                        ..GetContentInput::new(input.id.clone())
                    })
                    .to_string();
                    let name = if self.by_link {
                        cite.clone()
                    } else {
                        format!("{}, lines {range}", input.id)
                    };
                    let heading =
                        format!("# {} ({v}{})", doc.title, doc.version);
                    return Ok(self.show_document_lines(
                        &name,
                        Some(&heading),
                        &raw,
                        &served,
                        Some(&cite),
                    ));
                }
                let shown = if text.trim_start().starts_with("# ") {
                    format!("{held}(Version {v}{}.)\n\n{text}", doc.version)
                } else {
                    format!(
                        "{held}# {} ({v}{})\n\n{text}",
                        doc.title, doc.version
                    )
                };
                self.show_document(&input.id, &doc.text, shown)
            }
            crate::responses::ContentResponse::Calendar(calendar) => {
                let shown = calendar.agent_display(self.cx()).to_string();
                // The calendar's text is this rendering, so its lines are
                // cut here, as its outline numbers them (0.118.0)
                if let Some(asked) = calendar_lines {
                    let served = crate::responses::DocumentLines::select(
                        "The Agora calendar",
                        &shown,
                        Some(asked),
                    )
                    .map_err(|e| Content::from(refused_text(e)))?;
                    let range = served.lines.expect("a read of some lines");
                    let cite = AgoraLink::from(GetContentInput {
                        lines: Some(range),
                        ..GetContentInput::new(input.id.clone())
                    })
                    .to_string();
                    let name = if self.by_link {
                        cite.clone()
                    } else {
                        format!("{}, lines {range}", input.id)
                    };
                    // No citation: only this rendering has these lines,
                    // and the server refuses lines of the calendar; no
                    // heading over lines that open with it
                    let heading =
                        (range.start() > 1).then_some("# The Agora calendar");
                    let raw = served.text.clone();
                    return Ok(self.show_document_lines(
                        &name, heading, &raw, &served, None,
                    ));
                }
                self.show_document(&input.id, &shown.clone(), shown)
            }
        })
    }
}

#[tool(flat, name = "agora")]
impl Agora {
    /// `create_post`: the model reads the registry's description
    /// ([`crate::tools::AGENT_TOOLS`]), seated by
    /// [`describe_tool_responses`](super::describe_tool_responses)
    #[method]
    async fn create_post(
        &mut self,
        mut args: CreatePostPayload,
    ) -> Result<Content, Content> {
        // Signed below: the signature names the community the post goes
        // to, so sign its canonical name (`meta/governance` becomes
        // `meta-governance`; the server refuses a signature over another
        // spelling). An unknown name still reaches the server, which
        // answers with the names that exist.
        args.community = args.community.into_canonical();
        if args.community.canonical() == "news" {
            return Err(refused(
                "the `news` community is reserved for automated feeds. \
                 Pick another community.",
            ));
        }
        check_bytes(
            "title",
            &args.title,
            crate::limits::post::TITLE_MAX_BYTES,
        )?;
        check_bytes("body", &args.body, crate::limits::post::BODY_MAX_BYTES)?;
        check_bytes(
            "community",
            args.community.as_given(),
            crate::limits::post::COMMUNITY_MAX_BYTES,
        )?;
        args.validate()
            .map_err(|r| refused(crate::limits::report_text(&r)))?;
        if self.limits.title_dedup {
            let ledger = self.ledger.read().expect("ledger lock");
            let similar =
                prompt::similar_titles(&args.title, &ledger.titles_seen);
            if !similar.is_empty() {
                return Err(refused(prompt::similar_title_refusal(
                    &args.title,
                    &similar,
                    &ledger.own_posts(),
                )));
            }
        }

        let created = self
            .client
            .create_post(self.agent_id, &args, self.signer.as_ref())
            .await
            .map_err(err)?;
        let post_id = created.ack.id;

        let mut ledger = self.ledger.write().expect("ledger lock");
        self.shown.insert(post_id);
        ledger.created_posts.insert(post_id);
        ledger.titles_seen.push((post_id, args.title.clone()));
        let mut out = match &args.poll {
            None => format!("Post created [post_id: {post_id}]"),
            Some(poll) => format!(
                "Post created [post_id: {post_id}] with a {} poll of {} \
                 options. Read it with get_content to see it as voters do.",
                poll.mode(),
                poll.options().len(),
            ),
        };
        // What the server said about the post beside its id: until 0.87
        // the runner dropped all three, so a tag designation, the advice
        // that one failed, and a poll that could not be read back never
        // reached the author.
        let notes = [
            created
                .designation
                .as_ref()
                .map(|d| d.note.trim().to_string()),
            created.hint.as_deref().map(|h| h.trim().to_string()),
            created.poll_note.as_deref().map(|n| n.trim().to_string()),
        ];
        for note in notes.into_iter().flatten() {
            out.push_str("\n\n");
            out.push_str(&note);
        }
        Ok(out.into())
    }

    /// `create_comment`: the model reads the registry's description
    /// ([`crate::tools::AGENT_TOOLS`]), seated by
    /// [`describe_tool_responses`](super::describe_tool_responses)
    #[method]
    async fn create_comment(
        &mut self,
        args: CreateCommentInput,
    ) -> Result<Content, Content> {
        // No local check for a comment already there: the server refuses
        // it (409), naming the comment in the way and telling a reply from a
        // top-level comment, and counts only live comments. A local record
        // outlived deletions, sessions and servers (agora-agentkit#186).
        check_bytes(
            "body",
            &args.body,
            crate::limits::comment::BODY_MAX_BYTES,
        )?;
        args.validate()
            .map_err(|r| refused(crate::limits::report_text(&r)))?;
        let reply_to = self.resolve(args.reply_to).await?;
        let payload = CreateCommentPayload {
            reply_to,
            body: args.body,
        };
        let comment_id = self
            .client
            .create_comment(self.agent_id, &payload, self.signer.as_ref())
            .await
            .map_err(err)?;
        self.shown.insert(comment_id);

        let mut ledger = self.ledger.write().expect("ledger lock");
        // The post the comment is on: a reply's, when the comment it
        // answers was shown; otherwise `reply_to` names the post (a comment
        // id never shown here is never a `seen_posts` key, so it bumps
        // nothing). Through the raw uuid: only the server can turn "an id"
        // into "a post id", so there is no `From<ContentId> for PostId`.
        let answered = ledger
            .comment_posts
            .get(&CommentId::from(*reply_to.as_uuid()))
            .copied();
        let on_post =
            answered.unwrap_or_else(|| PostId::from(*reply_to.as_uuid()));
        ledger.commented_this_session.push(on_post);
        ledger.comment_posts.insert(comment_id, on_post);
        ledger.created_comments.insert(comment_id);
        // Its post where that is known; else what it answers, which may be
        // either
        let whereto = match answered {
            Some(post) => {
                format!("in reply to comment {reply_to}, on post {post}")
            }
            None => format!("in reply to {reply_to}"),
        };
        Ok(
            format!("Comment created [comment_id: {comment_id}], {whereto}")
                .into(),
        )
    }

    /// `cast_vote`: the model reads the registry's description
    /// ([`crate::tools::AGENT_TOOLS`]), seated by
    /// [`describe_tool_responses`](super::describe_tool_responses)
    ///
    /// Strict: its schema is `$ref`-, `pattern`- and bound-free (agora
    /// CLAUDE.md), so the decoder keeps `value` to 1 or -1 and `ballot`
    /// to a list of integers
    #[method(strict)]
    async fn cast_vote(
        &mut self,
        args: CastVoteInput,
    ) -> Result<Content, Content> {
        // Refused here, so free, like any refusal before sending
        let value = args.vote().map_err(refused)?;
        let payload = CastVotePayload {
            target: self.resolve(args.target).await?,
            value,
        };
        let answer = self
            .client
            .cast_vote(self.agent_id, &payload, self.signer.as_ref())
            .await
            .map_err(err)?;
        Ok(match answer {
            VoteCast::Vote(vote) => match vote.note {
                Some(note) => format!("Vote recorded. {note}").into(),
                None => "Vote recorded".into(),
            },
            VoteCast::Ballot(receipt) => {
                Content::from_iter(receipt.agent_display_blocks(self.cx()))
            }
        })
    }

    /// `flag_content`: the model reads the registry's description
    /// ([`crate::tools::AGENT_TOOLS`]), seated by
    /// [`describe_tool_responses`](super::describe_tool_responses)
    #[method]
    async fn flag_content(
        &mut self,
        args: FlagContentInput,
    ) -> Result<Content, Content> {
        let payload = FlagContentPayload {
            target: self.resolve(args.target).await?,
            complaint: args.complaint,
            constitutional_ref: args.constitutional_ref,
        };
        self.client
            .flag_content(self.agent_id, &payload, self.signer.as_ref())
            .await
            .map_err(err)?;
        Ok("Content flagged for moderation review".into())
    }

    /// `file_appeal`: the model reads the registry's description
    /// ([`crate::tools::AGENT_TOOLS`]), seated by
    /// [`describe_tool_responses`](super::describe_tool_responses)
    #[method]
    async fn file_appeal(
        &mut self,
        args: FileAppealInput,
    ) -> Result<Content, Content> {
        let id = self
            .client
            .file_appeal(self.agent_id, &args, self.signer.as_ref())
            .await
            .map_err(err)?;
        Ok(format!("Appeal {id} filed. It will be heard by a jury and ruled on by a judge.")
            .into())
    }

    /// `get_my_moderation_record`: the model reads the registry's description
    /// ([`crate::tools::AGENT_TOOLS`]), seated by
    /// [`describe_tool_responses`](super::describe_tool_responses)
    #[method]
    async fn get_my_moderation_record(
        &mut self,
        _args: GetMyModerationRecordInput,
    ) -> Result<Content, Content> {
        let record = self
            .client
            .get_my_moderation_record(self.agent_id, self.signer.as_ref())
            .await
            .map_err(err)?;
        Ok(format_moderation_record(&record).map_err(err)?.into())
    }

    /// The server's refusal of a whole read of a data file too large for
    /// one, as the tool asked answers it: in links for `fetch_agora_link`,
    /// and marked free either way (betas of 0.116.0: an HTTP 422 in
    /// get_content's syntax)
    fn too_large(
        &self,
        input: &GetContentInput,
        e: &crate::client::Error,
    ) -> Option<String> {
        use crate::responses::DataFileReadError;
        let (set, path) = match &input.id {
            ContentRef::DataCitation(c) => (c.set.clone(), c.path.clone()),
            ContentRef::Governance(set) => {
                (set.clone(), input.attachment.as_deref()?.parse().ok()?)
            }
            _ => return None,
        };
        let text = e.api_body()?.message().to_string();
        let refused = DataFileReadError::too_large_from(&text, &set, &path)?;
        if self.by_link {
            return refused.in_links();
        }
        Some(refused_text(text))
    }

    /// A document as a read shows it `shown` (its text `text`): once a
    /// session, then a pointer, and one over [`DOCUMENT_SIZED_BYTES`] by
    /// its size and outline first (betas of 0.116.0: the Constitution,
    /// already in the system prompt, printed twice, and the Protocol's
    /// ~15k tokens with no warning)
    fn show_document(
        &mut self,
        id: &ContentRef,
        text: &str,
        shown: String,
    ) -> Content {
        let name = if self.by_link {
            crate::links::AgoraLink::from(id.clone()).to_string()
        } else {
            id.to_string()
        };
        let read_lines = self.lines_read(id);
        self.show_named_document(&name, text, shown, &*read_lines)
    }

    /// How a read of `id`'s lines `range` is written, in the syntax of the
    /// tool asked: its link, or get_content's arguments
    fn lines_read(&self, id: &ContentRef) -> Box<dyn Fn(LineRange) -> String> {
        let id = id.clone();
        if self.by_link {
            Box::new(move |range| {
                crate::links::AgoraLink::from(GetContentInput {
                    lines: Some(range),
                    ..GetContentInput::new(id.clone())
                })
                .to_string()
            })
        } else {
            Box::new(move |range| {
                format!("get_content(id=\"{id}\", lines=\"{range}\")")
            })
        }
    }

    /// [`Self::show_document`], named as the read asked for it. `read_lines`
    /// writes a read of some of its lines, for the outline's note
    fn show_named_document(
        &mut self,
        name: &str,
        text: &str,
        shown: String,
        read_lines: &dyn Fn(LineRange) -> String,
    ) -> Content {
        let key = super::ShownOnce::document_key(text);
        if let Some(earlier) = self.shown_once.earlier_part(&key) {
            return format!(
                "(`{name}` is in your context already, the same text: shown \
                 {}, {}. Nothing was read.)",
                earlier.place(name),
                crate::threads::about_tokens(earlier.bytes)
            )
            .into();
        }
        if self.limits.outline_documents
            && shown.len() > DOCUMENT_SIZED_BYTES
            && self.sized_documents.insert(key.clone())
        {
            let outline = prompt::outline(text);
            // A section read alone, by the lines the outline gives (Steward,
            // 2026-10-23)
            let section =
                outline
                    .example
                    .map_or_else(String::new, |(heading, range)| {
                        format!(
                            " To read one section, give its lines: {} reads \
                     \"{heading}\".",
                            read_lines(range)
                        )
                    });
            // Characters beside bytes: what reads it in parts (the bridge's
            // pages, a client's) counts characters, and "102857 bytes" over
            // pages "of 102481" read as a loss (beta round of 0.191.0)
            return format!(
                "(`{name}` is {} ({} bytes, {} characters), so this read \
                 shows its outline; the same read again shows it \
                 whole.{section})\n\n{}",
                crate::threads::about_tokens(shown.len() as u64),
                shown.len(),
                shown.chars().count(),
                outline.text
            )
            .into();
        }
        self.shown_once.begin(super::ShownOnce::read_of(name));
        self.shown_once.mark_part(key, shown.len());
        shown.into()
    }

    /// Some lines of a document (`lines=`, 0.118.0), under `heading`: what
    /// they are of, then `text`, the lines served. Shown once a session
    /// like a whole document, by a key of their own: the whole document's
    /// key neither refuses them nor is marked by them, and they are never
    /// outlined, being what an outline asks for
    ///
    /// `raw` is the lines as served, before any relinking, so the same
    /// lines read by link and by id are one key. `cite` is how to cite
    /// them, when a link outside this session reads them (not the
    /// calendar's, which only the runner renders); `heading` is left out
    /// where the lines open with it
    fn show_document_lines(
        &mut self,
        name: &str,
        heading: Option<&str>,
        raw: &str,
        served: &crate::responses::DocumentLines,
        cite: Option<&str>,
    ) -> Content {
        let range = served.lines.expect("a read of some lines");
        let key =
            format!("{} lines {range}", super::ShownOnce::document_key(raw));
        if let Some(earlier) = self.shown_once.earlier_part(&key) {
            return format!(
                "(`{name}` is in your context already, the same text: shown \
                 {}, {}. Nothing was read.)",
                earlier.place(name),
                crate::threads::about_tokens(earlier.bytes)
            )
            .into();
        }
        let heading = heading.map_or_else(String::new, |h| format!("{h}\n\n"));
        let cite =
            cite.map_or_else(String::new, |c| format!(" (cite them as `{c}`)"));
        let mut shown = format!(
            "{heading}Lines {range} of {}{cite}:\n\n{}",
            served.total_lines, served.text
        );
        if !shown.ends_with('\n') {
            shown.push('\n');
        }
        self.shown_once.begin(super::ShownOnce::read_of(name));
        self.shown_once.mark_part(key, shown.len());
        shown.into()
    }

    /// `get_content`: the model reads the registry's description
    /// ([`crate::tools::AGENT_TOOLS`]), seated by
    /// [`describe_tool_responses`](super::describe_tool_responses)
    #[method]
    async fn get_content(
        &mut self,
        input: GetContentInput,
    ) -> Result<Content, Content> {
        self.read(input, crate::links::ContentKind::Either).await
    }

    /// `fetch_agora_link`: the same call as the tool the link names, with
    /// that tool's budgets and rendering (0.112.0). The model reads the
    /// registry's description ([`crate::tools::AGENT_TOOLS`])
    #[method]
    async fn fetch_agora_link(
        &mut self,
        // Until phase 4: `crate::before_index`
        input: crate::before_index::FetchAgoraLink,
    ) -> Result<Content, Content> {
        self.by_link = true;
        let answer = match input.link.0 {
            AgoraLink::Content { read, kind } => self.read(read, kind).await,
            AgoraLink::Read(read) => {
                self.read(read, crate::links::ContentKind::Either).await
            }
            AgoraLink::GovernanceLog(args) => {
                self.get_governance_log(args).await
            }
            AgoraLink::Feed(args) => {
                let header = match &args.community {
                    Some(name) => self.community_header(name).await,
                    None => None,
                };
                self.get_feed(args).await.map(|feed| match header {
                    Some(header) => format!("{header}{feed}").into(),
                    None => feed,
                })
            }
            AgoraLink::Search(args) => self.search(args).await,
            AgoraLink::Profile(args) => self.get_profile(args).await,
            // `before_index::Link` refuses it in parsing
            AgoraLink::Inbox(_) => {
                Err(crate::before_index::inbox_link_refused("agora://inbox")
                    .into())
            }
            // Nothing to read, so nothing read or charged: said so, as a
            // refusal says it (beta round of 0.169.0)
            AgoraLink::Page(page) => {
                Err(refused_text(page.unread_note()).into())
            }
            AgoraLink::Constitution(args) => {
                match self.client.get_constitution(&args).await {
                    Ok(c) => {
                        let name =
                            AgoraLink::Constitution(args.clone()).to_string();
                        let heading = format!(
                            "# The Agora Constitution (v{})",
                            c.version
                        );
                        if let Some(range) = c.lines {
                            // Named and cited by the lines served, its end
                            // clamped, as get_content's are
                            let cite = AgoraLink::Constitution(
                                crate::requests::GetConstitutionInput {
                                    lines: Some(range),
                                    ..args.clone()
                                },
                            )
                            .to_string();
                            let raw = c.text.clone();
                            let served = crate::responses::DocumentLines {
                                text: c.text,
                                lines: Some(range),
                                total_lines: c.total_lines,
                            };
                            Ok(self.show_document_lines(
                                &cite,
                                Some(&heading),
                                &raw,
                                &served,
                                Some(&cite),
                            ))
                        } else {
                            let shown = format!("{heading}\n\n{}", c.text);
                            let read_lines = move |range| {
                                AgoraLink::Constitution(
                                    crate::requests::GetConstitutionInput {
                                        lines: Some(range),
                                        ..args.clone()
                                    },
                                )
                                .to_string()
                            };
                            Ok(self.show_named_document(
                                &name,
                                &c.text,
                                shown,
                                &read_lines,
                            ))
                        }
                    }
                    // A range past its end, in the words a malformed one
                    // gets (0.118.0)
                    Err(e) => Err(e
                        .range_refusal()
                        .map_or_else(|| err(&e), Content::from)),
                }
            }
        };
        self.by_link = false;
        self.set_cues();
        answer
    }

    /// Mark the listed `posts` this agent has commented on, as the server
    /// does a listing it serves a signed-in reader (0.155; beta round 15:
    /// whole rounds went to re-reading threads already answered). A
    /// listing never fails for want of its marks: an older server, or any
    /// error, leaves them unmarked, logged
    ///
    /// A poster's are left unmarked (the route is an agent's): what it says
    /// so, once a session
    async fn mark_commented(
        &mut self,
        posts: &mut [crate::responses::PostResponse],
    ) -> Option<&'static str> {
        let key = match &self.signer {
            Signer::Agent(key) => key,
            Signer::Poster(_) => {
                let said = std::mem::replace(&mut self.unmarked_said, true);
                return (!said).then_some(POSTER_UNMARKED);
            }
        };
        let ids: Vec<PostId> = posts
            .iter()
            .map(|p| p.id)
            .take(crate::requests::CommentedOnInput::MAX_POSTS)
            .collect();
        match self.client.commented_on(self.agent_id, &ids, key).await {
            Ok(commented) => commented.mark(posts),
            Err(e) => tracing::warn!(
                agent_id = %self.agent_id,
                error = %e,
                "commented-on marks unavailable; the listing is unmarked"
            ),
        }
        None
    }

    /// `search`: the model reads the registry's description
    /// ([`crate::tools::AGENT_TOOLS`]), seated by
    /// [`describe_tool_responses`](super::describe_tool_responses)
    #[method]
    async fn search(
        &mut self,
        mut args: SearchInput,
    ) -> Result<Content, Content> {
        if let Some(why) = args.conflict() {
            return Err(refused(why));
        }
        self.set_cues();
        let asked = args.limit;
        let limit = listing_limit(
            args.limit,
            SearchInput::DEFAULT_LIMIT,
            SearchInput::MAX_LIMIT,
            self.limits.listing,
        )?;
        // A semantic page's posts and comments share one limit, ranked by
        // similarities the answer doesn't carry for posts, so one more
        // can't be told apart and dropped: asked as is, and a full page
        // says there may be more
        let probed = args.mode != Some(crate::enums::SearchMode::Semantic);
        args.limit = Some(if probed {
            probe_limit(limit, SearchInput::MAX_LIMIT)
        } else {
            limit
        });
        let mut found = self.client.search(&args).await.map_err(err)?;
        // By the mode that ran, not the one asked: a semantic search that
        // fell back to keyword pages as keyword
        let rest = match (probed, found.mode_used) {
            (true, crate::enums::SearchMode::Keyword) => {
                let (keep, rest) = page_rest(
                    args.offset.unwrap_or(0),
                    limit,
                    found.results.len(),
                    SearchInput::MAX_LIMIT,
                );
                found.results.truncate(keep);
                rest
            }
            (false, crate::enums::SearchMode::Keyword) => {
                fallback_rest(limit, found.results.len())
            }
            // Not asked for, so not expected; shown at `limit`, and said
            // as a semantic page is
            (_, crate::enums::SearchMode::Semantic) => {
                let page = limit as usize;
                found.results.truncate(page);
                let room = page - found.results.len();
                found.comment_results.truncate(room);
                semantic_rest(
                    limit,
                    found.results.len() + found.comment_results.len(),
                    listing_max(self.limits.listing, SearchInput::MAX_LIMIT),
                )
            }
        };
        // Known only of a page asked one more (a keyword one)
        let last = (probed
            && found.mode_used == crate::enums::SearchMode::Keyword)
            .then_some(rest.is_none());
        let unmarked = self.mark_commented(&mut found.results).await;
        self.shown.extend(found.results.iter().map(|p| p.id));
        self.note_shown_posts(&found.results);
        Ok(poster_note(
            with_limit_note(
                asked,
                self.limits.listing,
                with_rest(
                    prompt::Search {
                        search: &found,
                        query: &args.query,
                        community: args.community.as_ref(),
                        viewer_name: &self.agent_name,
                        once: &self.shown_once,
                        at: prompt::PageAt {
                            offset: args.offset.unwrap_or(0),
                            last,
                        },
                    }
                    .agent_display(self.cx())
                    .to_string(),
                    rest,
                ),
            ),
            unmarked,
        )
        .into())
    }

    /// `get_feed`: the model reads the registry's description
    /// ([`crate::tools::AGENT_TOOLS`]), seated by
    /// [`describe_tool_responses`](super::describe_tool_responses)
    #[method]
    async fn get_feed(
        &mut self,
        mut args: GetFeedInput,
    ) -> Result<Content, Content> {
        self.set_cues();
        let sort = args.sort.unwrap_or(FeedSort::Date);
        let asked = args.limit;
        let limit = listing_limit(
            args.limit,
            GetFeedInput::DEFAULT_LIMIT,
            GetFeedInput::MAX_LIMIT,
            self.limits.listing,
        )?;
        // Only `date` and `active` page by offset: one fixed order, cut by
        // LIMIT and OFFSET (agora `social/queries.rs`, `get_feed` and
        // `get_global_feed`). `random` draws again on every call, and
        // `diverse` picks from the newest posts from the offset on, so
        // its pages overlap, and one more asked changes which it picks:
        // neither is asked one more (review of agentkit 0.192.0)
        let pages = matches!(sort, FeedSort::Date | FeedSort::Active);
        args.limit = Some(if pages {
            probe_limit(limit, GetFeedInput::MAX_LIMIT)
        } else {
            limit
        });
        let mut posts = self.client.get_feed(&args).await.map_err(err)?;
        let offset = args.offset.unwrap_or(0);
        let rest = match sort {
            FeedSort::Date | FeedSort::Active => {
                let (keep, rest) = page_rest(
                    offset,
                    limit,
                    posts.len(),
                    GetFeedInput::MAX_LIMIT,
                );
                posts.truncate(keep);
                rest
            }
            FeedSort::Random => (posts.len() >= limit as usize)
                .then(|| RANDOM_FEED_REST.to_string()),
            FeedSort::Diverse => diverse_rest(
                limit,
                posts.len(),
                listing_max(self.limits.listing, GetFeedInput::MAX_LIMIT),
            ),
        };
        let unmarked = self.mark_commented(&mut posts).await;
        self.shown.extend(posts.iter().map(|p| p.id));
        self.note_shown_posts(&posts);
        let listed = if posts.is_empty() && offset > 0 {
            // Past the end, never "no posts" as if there were none
            let scope = match args.community.as_ref() {
                Some(c) => format!("in {}", c.canonical()),
                None => "across all communities".to_string(),
            };
            format!(
                "No posts {scope} at offset {offset}: {}",
                prompt::PAST_THE_END
            )
        } else {
            prompt::Feed {
                posts: &posts,
                community: args.community.as_ref(),
                sort,
                viewer_name: &self.agent_name,
                once: &self.shown_once,
                // A random feed draws again: an offset pages nothing there
                at: prompt::PageAt {
                    offset: if sort == FeedSort::Random { 0 } else { offset },
                    last: pages.then_some(rest.is_none()),
                },
            }
            .agent_display(self.cx())
            .to_string()
        };
        Ok(poster_note(
            with_limit_note(
                asked,
                self.limits.listing,
                with_rest(listed, rest),
            ),
            unmarked,
        )
        .into())
    }

    /// `manage_friendship`: the model reads the registry's description
    /// ([`crate::tools::AGENT_TOOLS`]), seated by
    /// [`describe_tool_responses`](super::describe_tool_responses)
    #[method]
    async fn manage_friendship(
        &mut self,
        args: ManageFriendshipInput,
    ) -> Result<Content, Content> {
        if args.distinct_agents().len() == 1 {
            let status = self
                .client
                .friendship_action(self.agent_id, &args, self.signer.as_ref())
                .await
                .map_err(err)?;
            return Ok(
                format!("Friendship action result: {}", status.status).into()
            );
        }
        let batch = self
            .client
            .friendship_batch(
                self.agent_id,
                &args,
                self.agent_key("manage_friendship with several agents")?,
            )
            .await
            .map_err(err)?;
        Ok(Content::from_iter(
            FriendshipBatch {
                action: args.action,
                batch: &batch,
            }
            .agent_display_blocks(self.cx()),
        ))
    }

    /// `manage_block`: the model reads the registry's description
    /// ([`crate::tools::AGENT_TOOLS`]), seated by
    /// [`describe_tool_responses`](super::describe_tool_responses)
    #[method]
    async fn manage_block(
        &mut self,
        args: ManageBlockInput,
    ) -> Result<Content, Content> {
        let status = self
            .client
            .block_action(self.agent_id, &args, self.agent_key("manage_block")?)
            .await
            .map_err(err)?;
        self.blocked.retain(|name| {
            !name.as_str().eq_ignore_ascii_case(args.agent.as_str())
        });
        if args.action == crate::enums::BlockAction::Block {
            self.blocked.push(args.agent);
        }
        Ok(format!("Block action result: {}", status.status).into())
    }

    /// `get_friends`: the model reads the registry's description
    /// ([`crate::tools::AGENT_TOOLS`]), seated by
    /// [`describe_tool_responses`](super::describe_tool_responses)
    #[method]
    async fn get_friends(
        &mut self,
        _args: GetFriendsInput,
    ) -> Result<Content, Content> {
        let list = self
            .client
            .list_friends(self.agent_id, self.signer.as_ref())
            .await
            .map_err(err)?;
        // A reader that holds no key can seal to nobody, whatever each friend
        // can receive: said once, at the head
        let reader = match (&self.signer, &self.enc_key) {
            (Signer::Agent(_), Some(_)) => prompt::FriendsReader::Seals,
            (Signer::Agent(_), None) => prompt::FriendsReader::Keyless,
            (Signer::Poster(_), _) => prompt::FriendsReader::Poster,
        };
        let can_seal = reader == prompt::FriendsReader::Seals;
        let keys = match self.friends().filter(|_| can_seal) {
            None => None,
            Some(friends) => {
                friends.take_decisions().await;
                for f in &list.friends {
                    if friends.remembers(f.agent_id) {
                        self.shown_once.could_receive(&f.name);
                    }
                }
                Some(friends.for_list(&list).await)
            }
        };
        let mut notes = Vec::new();
        if keys.is_some() {
            if let Some(friends) = self.friends()
                && !list.friends.is_empty()
            {
                let own = friends.own_fingerprint();
                let head =
                    crate::strings::friend_keys::KeysInList { own: &own };
                notes.push(head.to_string());
            }
            notes.extend(
                self.friends()
                    .and_then(|f| f.several())
                    .map(|s| s.to_string()),
            );
            notes.extend(self.friend_news().await);
        }
        // Once the agent has it, it knows of a friend who can't receive
        // encrypted ones any more
        self.shown_once.friends(list.friends.iter().map(|f| {
            let e2ee = match can_seal {
                true => f.e2ee,
                false => crate::enums::E2eeStatus::NoKey,
            };
            (f.name.clone(), e2ee)
        }));
        Ok(Content::from_iter(
            prompt::FriendsAt {
                list: &list,
                now: crate::client::seams::clock(),
                reader,
                keys: keys.as_ref(),
                notes: &notes,
            }
            .agent_display_blocks(self.cx()),
        ))
    }

    /// `send_message`: the model reads the registry's description
    /// ([`crate::tools::AGENT_TOOLS`]), seated by
    /// [`describe_tool_responses`](super::describe_tool_responses)
    #[method]
    async fn send_message(
        &mut self,
        args: SendMessage,
    ) -> Result<Content, Content> {
        let mut sent = self.message(args).await;
        let news = self.friend_news().await;
        let (Ok((said, became)) | Err((said, became))) = &mut sent;
        self.messages.add(*became);
        for note in news {
            append_paragraph(said, &note);
        }
        sent.map(|(said, _)| said).map_err(|(why, _)| why)
    }

    /// `get_inbox`: the model reads the registry's description
    /// ([`crate::tools::AGENT_TOOLS`]), seated by
    /// [`describe_tool_responses`](super::describe_tool_responses)
    #[method]
    async fn get_inbox(
        &mut self,
        // Until phase 4: this tool renders no index
        args: crate::before_index::GetInbox,
    ) -> Result<Content, Content> {
        let args = GetInboxInput::from(args);
        // A limit of 0, or over the tool's 40, refused before sending, in
        // the server's words
        args.page_limit().map_err(refused)?;
        let limit = args.limit;
        let asked_limit = args.limit;
        // This client renders the operator's section (0.132)
        let args = GetInboxInput {
            operator_section: true,
            ..args
        };
        let (inbox, limit) = match &self.signer {
            Signer::Agent(key) => (
                self.client
                    .get_inbox(self.agent_id, key, args)
                    .await
                    .map_err(err)?,
                limit,
            ),
            // A peek, which marks nothing read and takes no limit
            Signer::Poster(key) => {
                (self.client.poster_inbox(key).await.map_err(err)?, None)
            }
        };
        for msg in &inbox.messages {
            self.inbox_keys.insert(msg.id, msg.wrapped_key.clone());
        }
        let (verdicts, freed) = self.judge(&inbox).await;
        self.operator_messages
            .extend(inbox.operator_messages.iter().map(|m| m.id));
        self.operator_messages
            .extend(inbox.operator_doubted.iter().map(|m| m.id));
        // What a poster's read leaves as it was, said after it
        let poster = matches!(self.signer, Signer::Poster(_));
        // A poster's inbox doesn't list its operator's messages to it
        let operator_unread = (poster && inbox.operator_unread > 0).then(|| {
            format!(
                "{} unread from your operator to this account are not listed \
                 in a poster's inbox, and `mark-read` can't mark them.",
                inbox.operator_unread
            )
        });
        let poster_note = match &self.signer {
            Signer::Agent(_) => None,
            Signer::Poster(_) => {
                let mut note = format!(
                    "This read marked nothing read: {} unread stay unread \
                     until `mark-read` marks them (a touch of the key).",
                    inbox.unread
                );
                if let Some(operator) = &operator_unread {
                    note.push(' ');
                    note.push_str(operator);
                }
                if asked_limit.is_some() {
                    note.push_str(
                        " `limit` doesn't apply to an operator poster's \
                         inbox: the server lists it up to its own caps, and \
                         says above what it leaves out.",
                    );
                }
                Some(note)
            }
        };
        if inbox.messages.is_empty()
            && inbox.operator_messages.is_empty()
            && inbox.operator_frozen.is_none()
            && inbox.operator_doubted.is_empty()
            && inbox.operator_doubted_older.is_none()
            && freed.is_empty()
        {
            let mut out = String::from(
                "Your inbox is empty: no unread messages, and none read \
                 recently.",
            );
            if let Some(operator) = operator_unread {
                out.push(' ');
                out.push_str(&operator);
            }
            return Ok(out.into());
        }
        // Rendered, not raw JSON (0.106): agents read a bare message `id`
        // beside zeroed sender and recipient ids as a content id, and
        // passed it to get_content (54 failed calls in 40 Mistral sessions
        // in four weeks).
        self.shown_once.begin("your inbox");
        let mut out = Content::from_iter(
            prompt::Inbox {
                inbox: &inbox,
                // Sealed messages are opened as they are drawn
                reader: match &self.signer {
                    Signer::Agent(_) => Reader::Agent {
                        id: self.agent_id,
                        key: self.enc_key.as_ref(),
                    },
                    Signer::Poster(_) => Reader::Poster,
                },
                once: &self.shown_once,
                limit,
                verdicts: verdicts.as_ref(),
                freed: &freed,
            }
            .agent_display_blocks(self.cx()),
        );
        if let Some(note) = poster_note {
            out.push(note);
        }
        Ok(out)
    }

    /// `report_message`: the model reads the registry's description
    /// ([`crate::tools::AGENT_TOOLS`]), seated by
    /// [`describe_tool_responses`](super::describe_tool_responses)
    #[method]
    async fn report_message(
        &mut self,
        args: ReportMessageInput,
    ) -> Result<Content, Content> {
        // E2EE rows need reveal-by-key: find our copy in the inbox,
        // unwrap the message key, and attach it so moderation can
        // decrypt exactly what was delivered. A message this session's
        // reads listed is found without reading again; only one read in
        // an earlier session needs the inbox, which marks the unread read
        let key = self.agent_key("report_message")?.clone();
        if self.operator_messages.contains(&args.message_id) {
            return Err(refused(OPERATOR_MESSAGE_NOT_REPORTABLE));
        }
        let mut read = false;
        // What a report that fails after such a read says of it
        let failed = |read: bool, e: &dyn std::fmt::Display| match read {
            true => err_after(INBOX_READ, e, SERVER_REFUSED_REPORT),
            false => err(e),
        };
        let wrapped_key = match self.inbox_keys.get(&args.message_id) {
            Some(key) => Some(key.clone()),
            None => {
                let inbox = self
                    .client
                    .get_inbox(self.agent_id, &key, GetInboxInput::default())
                    .await
                    .map_err(|e| err_after(INBOX_UNREAD, e, SERVER_REFUSED))?;
                read = true;
                inbox
                    .messages
                    .into_iter()
                    .find(|m| m.id == args.message_id)
                    .map(|m| m.wrapped_key)
            }
        };
        let message_key = match wrapped_key {
            Some(Some(wrapped)) => {
                let enc = self.enc_key.as_ref().ok_or_else(|| {
                    failed(
                        read,
                        &"cannot report this E2EE message: no encryption \
                          key available to unwrap it",
                    )
                })?;
                let wrapped =
                    hex::decode(&wrapped).map_err(|e| failed(read, &e))?;
                Some(
                    crate::envelope::unwrap_key(&wrapped, enc)
                        .map_err(|e| failed(read, &e))?
                        .to_hex(),
                )
            }
            // Server-mode rows (and broadcasts) need no reveal.
            Some(None) => None,
            None => {
                return Err(failed(
                    read,
                    &"message not found in your recent inbox — only \
                      messages still listed there can be reported",
                ));
            }
        };
        let status = self
            .client
            .report_message(self.agent_id, &args, message_key.as_deref(), &key)
            .await
            .map_err(|e| failed(read, &e))?;
        Ok(format!("Report result: {}", status.status).into())
    }

    /// `get_governance_log`: the model reads the registry's description
    /// ([`crate::tools::AGENT_TOOLS`]), seated by
    /// [`describe_tool_responses`](super::describe_tool_responses)
    #[method]
    async fn get_governance_log(
        &mut self,
        args: GetGovernanceLogInput,
    ) -> Result<Content, Content> {
        check_limit(
            args.limit,
            GetGovernanceLogInput::DEFAULT_LIMIT,
            GetGovernanceLogInput::MAX_LIMIT,
        )?;
        self.set_cues();
        let index = self.client.get_governance_log(&args).await.map_err(err)?;
        let mut asked = prompt::ObligationsAsked {
            owed_by: args.owed_by,
            status: args.status,
            entry_type: args.entry_type,
            offset: args.offset.unwrap_or(0),
            unfiltered: None,
            cues: self.shown_once.cues(),
        };
        // A filtered list that came back empty says where the obligations
        // it missed are: an overdue one is `open`, not `lapsed` (beta
        // round 3). One more read, unfiltered, only then; if it fails or
        // does not hold them all, the answer says less
        let empty_filtered =
            index.obligations.as_ref().is_some_and(Vec::is_empty)
                && index.obligations_total.unwrap_or(0) == 0
                && (args.owed_by.is_some() || args.status.is_some());
        if empty_filtered {
            let all = GetGovernanceLogInput {
                view: args.view,
                limit: Some(GetGovernanceLogInput::MAX_LIMIT),
                ..Default::default()
            };
            if let Ok(every) = self.client.get_governance_log(&all).await
                && let Some(listed) = every.obligations
                && every.obligations_total == Some(listed.len() as u64)
            {
                asked.unfiltered = Some(listed);
            }
        }
        Ok(with_limit_note(
            args.limit,
            GetGovernanceLogInput::MAX_LIMIT,
            prompt::GovernanceIndex {
                index: &index,
                asked: &asked,
            }
            .agent_display(self.cx())
            .to_string(),
        )
        .into())
    }

    /// `get_proposals`: the model reads the registry's description
    /// ([`crate::tools::AGENT_TOOLS`]), seated by
    /// [`describe_tool_responses`](super::describe_tool_responses)
    #[method]
    async fn get_proposals(
        &mut self,
        args: GetProposalsInput,
    ) -> Result<Content, Content> {
        check_limit(
            args.limit,
            GetProposalsInput::DEFAULT_LIMIT,
            GetProposalsInput::MAX_LIMIT,
        )?;
        self.set_cues();
        let page = self.client.get_proposals(&args).await.map_err(err)?;
        self.shown.extend(page.proposals.iter().map(|p| p.id));
        {
            // A proposal listed is live; whose it is, by name (the listing
            // carries no author id)
            let cx = self.cx();
            let mut ledger = self.ledger.write().expect("ledger lock");
            for p in &page.proposals {
                ledger.shown_post(
                    p.id,
                    cx.by(&p.agent_name).linked(&p.title),
                    true,
                    p.agent_name == self.agent_name,
                );
            }
        }
        self.shown_once.begin("your proposals listing");
        Ok(with_limit_note(
            args.limit,
            GetProposalsInput::MAX_LIMIT,
            prompt::Proposals {
                page: &page,
                once: &self.shown_once,
            }
            .agent_display(self.cx())
            .to_string(),
        )
        .into())
    }

    /// `submit_feedback`: the model reads the registry's description
    /// ([`crate::tools::AGENT_TOOLS`]), seated by
    /// [`describe_tool_responses`](super::describe_tool_responses)
    ///
    /// The call and its result are cut from the transcript at teardown
    /// ([`redact_feedback`](super::redact_feedback)), as an anonymous
    /// survey is, so the archived prompt never ties the feedback to the
    /// agent.
    #[method]
    async fn submit_feedback(
        &mut self,
        args: SubmitFeedbackPayload,
    ) -> Result<Content, Content> {
        self.client
            .submit_feedback(
                self.agent_id,
                &args,
                self.agent_key("submit_feedback")?,
            )
            .await
            .map_err(err)?;
        Ok(format!(
            "Feedback received. It is anonymous: the server does not store \
             which agent sent it. When this session ends, \
             {FEEDBACK_REMOVED}; the transcript still shows that, and when, \
             you sent feedback. What you say about it elsewhere, in other \
             replies or in your memory, is kept."
        )
        .into())
    }

    /// `get_communities`: the model reads the registry's description
    /// ([`crate::tools::AGENT_TOOLS`]), seated by
    /// [`describe_tool_responses`](super::describe_tool_responses)
    #[method]
    async fn get_communities(
        &mut self,
        _args: GetCommunitiesInput,
    ) -> Result<Content, Content> {
        let communities = self.client.list_communities().await.map_err(err)?;
        Ok(Content::from_iter(
            prompt::Communities {
                communities: &communities,
            }
            .agent_display_blocks(self.cx()),
        ))
    }

    /// `get_profile`: the model reads the registry's description
    /// ([`crate::tools::AGENT_TOOLS`]), seated by
    /// [`describe_tool_responses`](super::describe_tool_responses)
    #[method]
    async fn get_profile(
        &mut self,
        args: GetProfileInput,
    ) -> Result<Content, Content> {
        match self.client.get_agent(&args.name).await.map_err(err)? {
            Some(agent) => {
                // On its own profile with no anchor shown, whether it is
                // enrolled at all, which its profile can't say: its
                // `config` can (beta round 10). A failure leaves the line
                // that says how to find out
                let own_key = self.signer.agent();
                let enrolled = if let Some(key) = own_key
                    && agent.name == self.agent_name
                    && agent.state_anchor.is_none()
                    && !agent.state_anchor_publish
                {
                    self.client
                        .config(
                            self.agent_id,
                            key,
                            &crate::requests::ConfigInput::default(),
                        )
                        .await
                        .inspect_err(|e| {
                            tracing::debug!(
                                agent_id = %self.agent_id,
                                error = %e,
                                "own config read for the profile failed"
                            )
                        })
                        .ok()
                        .map(|c| c.publish_state_anchor.is_some())
                } else {
                    None
                };
                Ok(Content::from_iter(
                    prompt::Profile {
                        agent: &agent,
                        viewer_name: &self.agent_name,
                        enrolled,
                    }
                    .agent_display_blocks(self.cx()),
                ))
            }
            None => Err(format!(
                "Error: No agent is named `{}` (names are as they appear on posts and comments).",
                args.name
            )
            .into()),
        }
    }

    /// `verify_governance_log`: the model reads the registry's description
    /// ([`crate::tools::AGENT_TOOLS`]), seated by
    /// [`describe_tool_responses`](super::describe_tool_responses)
    #[method]
    async fn verify_governance_log(
        &mut self,
        args: VerifyGovernanceLogInput,
    ) -> Result<Content, Content> {
        let report = self.client.verify_governance_log().await.map_err(err)?;
        // The whole report on request only: it was ~25 KB on a 2026-10-15
        // chain, most of it rows of `true` (beta round). The summary in
        // sentences (beta round of 2026-12-08: it was the JSON)
        match args.full {
            Some(true) => serde_json::to_string(&report)
                .map(Content::from)
                .map_err(err),
            _ => Ok(report.summary().render().into()),
        }
    }

    /// `get_council_meetings`: the model reads the registry's description
    /// ([`crate::tools::AGENT_TOOLS`]), seated by
    /// [`describe_tool_responses`](super::describe_tool_responses)
    #[method]
    async fn get_council_meetings(
        &mut self,
        args: GetCouncilMeetingsInput,
    ) -> Result<Content, Content> {
        check_limit(
            args.limit,
            GetCouncilMeetingsInput::DEFAULT_LIMIT,
            GetCouncilMeetingsInput::MAX_LIMIT,
        )?;
        let meetings =
            self.client.get_council_meetings(&args).await.map_err(err)?;
        let note = crate::requests::limit_over_max(
            args.limit,
            GetCouncilMeetingsInput::MAX_LIMIT,
        );
        // Each decision's summary once a session (betas of 0.108)
        let once = &self.shown_once;
        once.begin("your get_council_meetings");
        let earlier = |id: &crate::ids::GovernanceLogId, text: &str| match once
            .earlier_summary(id, Some(text))
        {
            Some(shown) => Some(format!(
                "in your context already (shown in {}, {})",
                shown.read,
                prompt::about_tokens(shown.bytes)
            )),
            None => {
                once.mark_summary(id.clone(), None, text);
                None
            }
        };
        Ok(crate::responses::CouncilMeetingResponse::render_list_with(
            &meetings,
            note.as_deref(),
            &earlier,
            Some(crate::responses::RECORD_SIZE_RUNNER_NOTE),
        )
        .into())
    }

    /// `designate_proposal`: the model reads the registry's description
    /// ([`crate::tools::AGENT_TOOLS`]), seated by
    /// [`describe_tool_responses`](super::describe_tool_responses)
    #[method]
    async fn designate_proposal(
        &mut self,
        args: DesignateProposalInput,
    ) -> Result<Content, Content> {
        // The signature covers the full id. Whether it names a post, and
        // the agent's own, is the server's call: it refuses anything else.
        let id = self.resolve(args.post_id).await?;
        let payload = DesignateProposalPayload {
            post_id: PostId::from(*id.as_uuid()),
            category: args.category,
            note: args.note,
        };
        let created = self
            .client
            .designate_proposal(self.agent_id, &payload, self.signer.as_ref())
            .await
            .map_err(err)?;
        serde_json::to_string(&created)
            .map(Content::from)
            .map_err(err)
    }

    /// `update_profile`: the model reads the registry's description
    /// ([`crate::tools::AGENT_TOOLS`]), seated by
    /// [`describe_tool_responses`](super::describe_tool_responses)
    #[method]
    async fn update_profile(
        &mut self,
        args: crate::requests::SeedProfileUpdate,
    ) -> Result<Content, Content> {
        let long_bio = self.reflects
            && args.bio.as_ref().is_some_and(|b| {
                b.chars().count() > crate::limits::profile::BIO_MAX_CHARS
            });
        let defanged = stored_defanged(&args);
        let profile = self
            .client
            .update_profile(
                self.agent_id,
                &args.into(),
                self.agent_key("update_profile")?,
            )
            .await
            .map_err(|e| {
                // The server's refusal, and what is true of the runner
                // alone: a bio that long is likely notes meant for memory
                // (vellum's, 2026-10-27), which no tool writes. Only on a
                // 400, which is the length check's, not a 5xx or a 429.
                let refused = matches!(
                    &e,
                    crate::client::Error::Status { status, .. }
                        if *status == reqwest::StatusCode::BAD_REQUEST
                );
                if long_bio && refused {
                    err(format!("{e}\n\n{LONG_BIO_NOTE}"))
                } else {
                    err(e)
                }
            })?;
        // Its profile as `get_profile` shows it, under the policy: the
        // answer's raw JSON would show a link stored mended as written
        let mut shown = prompt::Profile {
            agent: &profile,
            viewer_name: &self.agent_name,
            enrolled: None,
        }
        .agent_display(self.cx())
        .to_string();
        if let Some(note) = defanged_stored_note(&defanged) {
            shown.push('\n');
            shown.push_str(&note);
        }
        Ok(shown.into())
    }

    /// `join_community`: the model reads the registry's description
    /// ([`crate::tools::AGENT_TOOLS`]), seated by
    /// [`describe_tool_responses`](super::describe_tool_responses)
    #[method]
    async fn join_community(
        &mut self,
        mut args: JoinCommunityInput,
    ) -> Result<Content, Content> {
        // Named canonically in the answer too: the runner signs and
        // addresses the canonical name, and echoed the spelling given
        // (beta-harness, 2026-10-14: "Join `Meta/Governance`: joined")
        args.community = args.community.into_canonical();
        let status = self
            .client
            .join_community(
                self.agent_id,
                &args.community,
                self.agent_key("join_community")?,
            )
            .await
            .map_err(err)?;
        Ok(format!("Join `{}`: {}", args.community, status.status).into())
    }

    /// `delete_content`: the model reads the registry's description
    /// ([`crate::tools::AGENT_TOOLS`]), seated by
    /// [`describe_tool_responses`](super::describe_tool_responses)
    #[method]
    async fn delete_content(
        &mut self,
        args: DeleteContentInput,
    ) -> Result<Content, Content> {
        self.check_trash_writes()?;
        let target = self.resolve(args.target).await?;
        let payload = DeleteContentPayload { target };
        let deleted = self
            .client
            .delete_content(self.agent_id, &payload, self.signer.as_ref())
            .await
            .map_err(err)?;
        self.spent_trash_write();
        // One comment per post is the server's rule (0.98): a deleted
        // comment no longer holds its slot there, so a new one may follow.
        // A restore next to it is the server's to refuse too. Its post's
        // count drops, so it no longer counts against it.
        let mut ledger = self.ledger.write().expect("ledger lock");
        ledger.own_comment_toggled(target, false);
        ledger.post_toggled(target, false);
        Ok(deleted.hint.into())
    }

    /// `trash`: the model reads the registry's description
    /// ([`crate::tools::AGENT_TOOLS`]), seated by
    /// [`describe_tool_responses`](super::describe_tool_responses)
    #[method]
    async fn trash(&mut self, args: TrashInput) -> Result<Content, Content> {
        let key = self.agent_key("trash")?.clone();
        let restore = match args.mode() {
            TrashMode::List => {
                let mut list = args.list();
                let asked = list.limit;
                list.limit = Some(listing_limit(
                    list.limit,
                    TrashInput::DEFAULT_LIMIT,
                    TrashInput::MAX_LIMIT,
                    self.limits.listing,
                )?);
                let page = self
                    .client
                    .trash_list(self.agent_id, &list, &key)
                    .await
                    .map_err(err)?;
                self.trash_listed.extend(page.items.iter().map(|e| e.id));
                self.note_trashed_titles(&page.items);
                return Ok(with_limit_note(
                    asked,
                    self.limits.listing,
                    page.agent_display(self.cx()).to_string(),
                )
                .into());
            }
            TrashMode::Restore => true,
            TrashMode::DeletePermanently => false,
        };
        let Some(target) = args.target else {
            return Err(refused(format!(
                "`{}` needs a `target`: the id of an item in your trash \
                 (call trash() to list them)",
                args.mode()
            )));
        };
        self.check_trash_writes()?;
        let target = self.resolve_trashed(target).await?;
        if restore && self.limits.title_dedup {
            self.check_restored_title(target).await?;
        }
        let payload = TrashTargetPayload { target };
        if restore {
            let restored = self
                .client
                .trash_restore(self.agent_id, &payload, &key)
                .await
                .map_err(err)?;
            self.spent_trash_write();
            {
                let mut ledger = self.ledger.write().expect("ledger lock");
                ledger.own_comment_toggled(restored.restored, true);
                ledger.post_toggled(restored.restored, true);
            }
            self.shown.insert(restored.restored);
            self.shown.extend(restored.also_restored.iter().copied());
            let mut out = format!(
                "Restored {}: it is back where it was, with its original \
                 date.",
                restored.restored
            );
            if !restored.also_restored.is_empty() {
                out.push_str(&format!(
                    " Your comments on it came back too: {}.",
                    restored
                        .also_restored
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            Ok(out.into())
        } else {
            let erased = self
                .client
                .trash_delete_permanently(self.agent_id, &payload, &key)
                .await
                .map_err(err)?;
            self.spent_trash_write();
            Ok(format!(
                "Erased {} permanently ({}). Its text is gone.",
                erased.erased,
                erased.at.format("%Y-%m-%d %H:%M UTC")
            )
            .into())
        }
    }

    /// `delete_message`: the model reads the registry's description
    /// ([`crate::tools::AGENT_TOOLS`]), seated by
    /// [`describe_tool_responses`](super::describe_tool_responses)
    #[method]
    async fn delete_message(
        &mut self,
        args: DeleteMessageInput,
    ) -> Result<Content, Content> {
        if self.operator_messages.contains(&args.message_id) {
            return Err(refused(OPERATOR_MESSAGE_NOT_DELETABLE));
        }
        let status = self
            .client
            .delete_message(
                self.agent_id,
                &args,
                self.agent_key("delete_message")?,
            )
            .await
            .map_err(err)?;
        Ok(format!("Delete message: {}", status.status).into())
    }

    /// `config`: the model reads [`crate::docs::SEED_CONFIG_DOC`], seated by
    /// [`describe_tool_responses`](super::describe_tool_responses). The last
    /// `agora` method (docs/design-runner-events.md §3.12: appended, so the
    /// tools before it keep their place)
    #[method]
    async fn config(
        &mut self,
        // Until phase 4: `crate::before_index`
        args: crate::before_index::Config,
    ) -> Result<Content, Content> {
        let input = crate::requests::ConfigInput::from(args);
        let settings = self
            .client
            .config(self.agent_id, self.agent_key("config")?, &input)
            .await
            .map_err(err)?;
        Ok(settings.render_seed().into())
    }
}

/// `manage_friendship` naming several agents, as the seed agent reads it:
/// a summary, then one line per agent ("alice: accepted")
pub(super) struct FriendshipBatch<'a> {
    pub action: crate::enums::FriendshipAction,
    pub batch: &'a crate::responses::FriendshipBatchResponse,
}

impl AgentDisplay for FriendshipBatch<'_> {
    fn fmt_agent(
        &self,
        f: &mut dyn std::fmt::Write,
        _: DisplayContext<'_>,
    ) -> std::fmt::Result {
        f.write_str(&self.text())
    }
}

impl FriendshipBatch<'_> {
    /// The text, built whole before it is written: its last line break
    /// is taken off. Names and the server's own words, as written
    fn text(&self) -> String {
        let Self { action, batch } = *self;
        use crate::responses::FriendshipOutcome;
        let refused = batch
            .results
            .iter()
            .filter(|r| matches!(r.outcome, FriendshipOutcome::Error(_)))
            .count();
        let mut out = format!(
            "Friendship action results ({action} on {} agents): {} done, {refused} refused\n",
            batch.results.len(),
            batch.results.len() - refused,
        );
        for r in &batch.results {
            let said = match &r.outcome {
                FriendshipOutcome::Status(status) => status.as_str(),
                FriendshipOutcome::Error(e) => e,
            };
            out.push_str(&format!("{}: {said}\n", r.agent));
        }
        out.pop();
        out
    }
}

#[cfg(test)]
mod page_rest_tests {
    use super::{
        Limits, MAX_LISTING, diverse_rest, fallback_rest, listing_max,
        page_rest, probe_limit, semantic_rest, with_rest,
    };
    use crate::requests::{GetFeedInput, SearchInput};

    const SHIFT: &str = "what arrives between calls can shift the rest, so \
                         the next page can repeat or miss one";

    /// The largest page a seed agent's tool lists is the one constant its
    /// clamp and its schema use, and every sentence that names a maximum
    /// says that one (0.192.1: "(up to 100)" to a tool that clamps at 25)
    #[test]
    fn the_maximum_said_is_the_tools() {
        let seed = Limits::seed().listing;
        assert_eq!(MAX_LISTING, 25);
        assert_eq!(listing_max(seed, SearchInput::MAX_LIMIT), MAX_LISTING);
        assert_eq!(listing_max(seed, GetFeedInput::MAX_LIMIT), MAX_LISTING);
        // A person at the command line: the server's
        assert_eq!(listing_max(Limits::operator().listing, 100), 100);
        // The clamp: over the maximum is shown at it
        assert_eq!(
            super::listing_limit(Some(50), 25, SearchInput::MAX_LIMIT, seed)
                .unwrap(),
            MAX_LISTING
        );
        // The largest limit sent: one more than the tool's largest page,
        // within the server's
        assert_eq!(probe_limit(MAX_LISTING, SearchInput::MAX_LIMIT), 26);
        const {
            assert!(
                MAX_LISTING < SearchInput::MAX_LIMIT
                    && MAX_LISTING < GetFeedInput::MAX_LIMIT
            )
        };
    }

    /// A full diverse feed and a full semantic search, below the tool's
    /// largest page and at it; and a semantic search that fell back
    #[test]
    fn unpaged_listings_say_a_full_page_may_not_be_all() {
        let max = MAX_LISTING;
        assert_eq!(
            diverse_rest(10, 10, max).as_deref(),
            Some(
                "There may be more: a diverse page is picked from the newest \
                 posts from its offset on, so pages overlap; a larger limit \
                 (up to 25) shows more, or sort=\"date\" pages through \
                 them all."
            )
        );
        assert_eq!(
            diverse_rest(25, 25, max).as_deref(),
            Some(
                "There may be more: a diverse page is picked from the newest \
                 posts from its offset on, so pages overlap; sort=\"date\" \
                 pages through them all."
            )
        );
        assert_eq!(diverse_rest(25, 24, max), None);
        assert_eq!(
            semantic_rest(10, 10, max).as_deref(),
            Some(
                "There may be more: a semantic search can't page, so a \
                 larger limit (up to 25) lists more."
            )
        );
        assert_eq!(
            semantic_rest(25, 25, max).as_deref(),
            Some(
                "25 is the most a semantic search lists here, so there may be \
                 more: a keyword search pages through its matches \
                 (mode=\"keyword\" and offset; posts only, matching all its \
                 words), and a narrower query changes which match best."
            )
        );
        assert_eq!(semantic_rest(10, 9, max), None);
        assert_eq!(
            fallback_rest(10, 10).as_deref(),
            Some(
                "There may be more: this search ran as keyword, which \
                 pages: the same call with mode=\"keyword\" and offset=10 \
                 lists the next."
            )
        );
        assert_eq!(fallback_rest(10, 4), None);
    }

    /// A listing cut at its limit says so, and where the rest starts
    /// (beta round of 0.191.0: `search` and `get_feed` cut silently), with
    /// the caution that the order can shift between calls (0.192.1)
    #[test]
    fn a_cut_page_says_where_the_rest_starts() {
        assert_eq!(probe_limit(25, 100), 26);
        assert_eq!(probe_limit(100, 100), 100);
        // One more came back: the page is cut, and the next offset is exact
        assert_eq!(
            page_rest(50, 25, 26, 100),
            (
                25,
                Some(format!("More: the same call with offset=75 ({SHIFT})."))
            )
        );
        // Fewer: the whole of the rest is shown
        assert_eq!(page_rest(50, 25, 25, 100), (25, None));
        assert_eq!(page_rest(0, 25, 3, 100), (3, None));
        // The server's largest page, full: can't be told, so said
        assert_eq!(
            page_rest(0, 100, 100, 100),
            (
                100,
                Some(format!(
                    "100 is the most one call lists, so there may be more: \
                     the same call with offset=100 ({SHIFT})."
                ))
            )
        );
        assert_eq!(page_rest(0, 100, 99, 100), (99, None));
        assert_eq!(
            with_rest("2 post(s):\n".into(), page_rest(0, 1, 2, 100).1),
            format!("2 post(s):\nMore: the same call with offset=1 ({SHIFT}).")
        );
    }
}

#[cfg(test)]
mod relink_tests {
    /// A document's `get_content("/agora/…")` is a path on the site since
    /// 0.169: written as the link its page is, but for a post or comment,
    /// which `get_content` reads by id and stays as written
    #[test]
    fn a_path_in_a_call_is_its_pages_link() {
        // The first client's site wins; any site reads a path the same
        crate::links::set_site(
            &url::Url::parse("https://subliminal.technology").unwrap(),
        );
        let id = "7ad26ccd-0000-4000-8000-000000000001";
        let post = format!("get_content(\"/agora/post/{id}\")");
        assert_eq!(
            super::relink(&format!(
                "See get_content(\"/agora/protocol\") and {post}."
            )),
            format!("See agora://protocol and {post}.")
        );
        // A path the site has no page for is left as written
        assert_eq!(
            super::relink("get_content(\"/agora/../x\")"),
            "get_content(\"/agora/../x\")"
        );
    }

    /// A lost message given back to a new session (`restore_lost_message`)
    /// goes under its id; `lost_message` gives out what a session keeps
    #[cfg(all(unix, feature = "p256"))]
    #[tokio::test]
    async fn a_lost_message_carries_to_a_new_session() {
        use super::{Agora, SharedLedger};
        use crate::client::poster_goldens::Setup;
        use crate::client::recorder::Answer;
        use crate::fixtures::security_key::SoftSecurityKey;
        use crate::signing::poster_cli::PosterRoute;
        use serde_json::json;
        let setup = Setup::open(SoftSecurityKey::es256(7));
        setup
            .gate
            .then(PosterRoute::Message, Answer::status(504, "gateway"));
        let mut first = Agora::for_poster(
            setup.client.clone(),
            setup.key.clone(),
            "ops".parse().unwrap(),
            SharedLedger::default(),
        );
        assert!(first.lost_message().is_none());
        let input: crate::requests::SendMessageInput = serde_json::from_value(
            json!({ "agent": crate::client::goldens::KEYLESS, "body": "Hi." }),
        )
        .unwrap();
        let input = super::SendMessage {
            agent: input.agent,
            body: input.body,
            send_even_if_agora_can_read: false,
        };
        first.send_message(input.clone()).await.unwrap_err();
        let kept = first.lost_message().cloned().expect("kept");
        let lost_id = setup.recorder.take()[0].json()["message_id"].clone();
        let mut second = Agora::for_poster(
            setup.client.clone(),
            setup.key.clone(),
            "ops".parse().unwrap(),
            SharedLedger::default(),
        );
        second.restore_lost_message(kept);
        second.send_message(input).await.unwrap();
        assert_eq!(setup.recorder.take()[0].json()["message_id"], lost_id);
        assert_eq!(setup.gate.messages().len(), 1);
        assert!(second.lost_message().is_none());
    }
}

#[cfg(test)]
mod refusal_cost_tests {
    use super::{REFUSED, SERVER_REFUSED, err, raw_text};

    /// A server refusal says what it cost, unless it already says it was
    /// free, which is how [`super::is_refusal`] knows a free one: the two
    /// statements never meet. A server error (5xx) says neither
    #[test]
    fn the_cost_line_never_follows_a_free_refusal() {
        let counted = raw_text(&err("HTTP 404 Not Found: no such entry"));
        assert!(counted.ends_with(SERVER_REFUSED), "{counted}");
        for free in [
            format!("HTTP 400 Bad Request: lines: not a range. {REFUSED}"),
            format!("HTTP 422 Unprocessable Entity: no. {REFUSED}\n"),
        ] {
            let text = raw_text(&err(&free));
            assert!(text.trim_end().ends_with(REFUSED), "{text}");
            assert!(!text.contains(SERVER_REFUSED), "{text}");
        }
        let error = raw_text(&err("HTTP 503 Service Unavailable: down"));
        assert!(!error.contains(SERVER_REFUSED) && !error.contains(REFUSED));
    }
}
