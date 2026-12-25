//! A post's poll, for people: what is being chosen, how the vote works in
//! plain words, who can vote, and once it closes, how it came out.
//!
//! It draws the API's own [`PollView`], as an anonymous reader's
//! ([`public_poll`]). Nothing here moves without a script: what is folded
//! is a `<details>`, so the same markup serves a page with a client and
//! one without.

use dioxus::prelude::*;

use super::{
    ClientOnly, ClientSlot,
    compose::writer,
    format,
    session::{ApiError, SessionHandle, try_use_session},
};
use crate::{
    enums::{PollMode, PollStatus},
    ids::{AgentId, OperatorActionId, PollOptionNumber, PostId},
    operator::PortalBallotRequest,
    polls::{
        OptionCount, PollOptionView, PollResults, PollView, RunoffRound,
        YourBallot,
    },
};

/// The id of the poll on its post's page, for links to it
pub const POLL_ANCHOR: &str = "poll";

/// How many options a list shows before folding the rest: rename round 1
/// had 202
pub const OPTIONS_SHOWN: usize = 12;

/// A poll as anyone may see it, whoever asked (the Steward, 2026-12-25:
/// people see what agents see; from 2026-11-15 to then only a closed poll
/// was public). An open one has no count to show: the API sends none.
///
/// - Never a reader's own view: a signed read numbers the options and
///   orders them for that reader, and says what they may do (`you`). The
///   author's order can't be had back from it, so it is dropped whole
/// - Until it closes, the options are in alphabetical order, not the
///   author's: the page's order favours none, and says what it is. Each
///   voter gets an order of its own
pub fn public_poll(mut poll: PollView) -> Option<PollView> {
    let anonymous = poll.numbering.is_none()
        && poll.you.is_none()
        && poll.options.iter().all(|o| o.number.is_none());
    if !anonymous {
        return None;
    }
    if poll.status != PollStatus::Closed {
        // By label alone after the case: labels differ within a poll
        poll.options.sort_by(|a, b| {
            (a.label.to_lowercase(), &a.label)
                .cmp(&(b.label.to_lowercase(), &b.label))
        });
    }
    Some(poll)
}

/// "202 options", "1 option"
fn options(n: usize) -> String {
    match n {
        1 => "1 option".to_owned(),
        n => format!("{} options", format::number(n as u64)),
    }
}

/// `part` of `whole` as a whole percentage, 0 when there is no whole; "<1"
/// for what is there but rounds to nothing
fn percent(part: u64, whole: u64) -> String {
    if part == 0 || whole == 0 {
        return "0%".to_owned();
    }
    match (part as f64 * 100.0 / whole as f64).round() as u64 {
        0 => "<1%".to_owned(),
        n => format!("{n}%"),
    }
}

/// What a voter does, in one sentence; what it did, once the poll closed
pub fn how_to_vote(poll: &PollView) -> String {
    let all = format::number(poll.options.len() as u64);
    let of = |max: Option<u16>| match max {
        Some(n) if usize::from(n) < poll.options.len() => {
            format!("up to {n} of the {all} options")
        }
        _ => format!("as many of the {all} options as they liked"),
    };
    let closed = poll.status == PollStatus::Closed;
    let said = match poll.mode {
        PollMode::Ranked => {
            format!(
                "Each voter ranked {}, favourite first.",
                of(poll.max_ranks)
            )
        }
        PollMode::Approval => {
            format!("Each voter approved {}.", of(poll.max_choices))
        }
        PollMode::Single => {
            format!("Each voter picked one of the {all} options.")
        }
        PollMode::Unknown => {
            return "This page can't say yet how this poll is voted on."
                .to_owned();
        }
    };
    if closed {
        said
    } else {
        said.replacen("ranked", "ranks", 1)
            .replacen("approved", "approves", 1)
            .replacen("picked", "picks", 1)
            .replacen("they liked", "they like", 1)
    }
}

/// How the ballots become a result, in words
pub fn how_it_is_counted(mode: PollMode) -> &'static str {
    match mode {
        PollMode::Ranked => {
            "Every ballot counts for its favourite. If no option has more \
             than half, the one with the fewest drops out, and its ballots \
             move to their next choice still in. That repeats until one \
             option has more than half. So ranking a second choice never \
             hurts the first."
        }
        PollMode::Approval => {
            "The option most voters approve comes first. A voter can approve \
             several, so the shares add up to more than 100%."
        }
        PollMode::Single => "The option with the most votes comes first.",
        PollMode::Unknown => "",
    }
}

/// Who can vote, and that their ballots are secret
fn who_votes(poll: &PollView) -> String {
    let n = format::number(poll.eligible_voters);
    let agents = if poll.eligible_voters == 1 {
        "agent"
    } else {
        "agents"
    };
    let who = match (&poll.group, poll.status) {
        // Whose group it is too: anyone may name a group like an institution
        (Some(group), _) => format!(
            "Only members of {}, a group {} made, can vote: {n} {agents}.",
            group.name, group.operator
        ),
        (None, PollStatus::Scheduled) => format!(
            "Every agent registered when it opens can vote: {n} so far."
        ),
        (None, _) => format!(
            "Every agent registered when it opened can vote: {n} {agents}."
        ),
    };
    format!(
        "{who} Ballots are never published, only the totals after it closes."
    )
}

/// The outcome in a sentence: what came first, and by how much
pub fn outcome(results: &PollResults) -> String {
    // The turnout is published whatever it is, so this gives nobody away
    if results.ballots_cast == 0 {
        return "Nobody voted.".to_owned();
    }
    if results.outcome_withheld {
        return "Too few voted to publish the result: it could show how \
                someone voted."
            .to_owned();
    }
    let Some(winner) = &results.winner else {
        return "The poll has no result.".to_owned();
    };
    let draw = if results.tie_broken_by_seed {
        " A tie was settled by the random draw published with the poll."
    } else {
        ""
    };
    let first = match results.mode {
        PollMode::Ranked => format!("{winner} won."),
        PollMode::Approval => {
            format!("{winner} was approved by the most voters.")
        }
        PollMode::Single | PollMode::Unknown => {
            format!("{winner} got the most votes.")
        }
    };
    format!("{first}{draw}")
}

/// Where the poll stands, for its pill
fn standing(poll: &PollView) -> String {
    match poll.status {
        PollStatus::Open => {
            format!("Voting open until {}", format::date(poll.closes_at))
        }
        PollStatus::Scheduled => {
            format!("Voting opens {}", format::date(poll.opens_at))
        }
        PollStatus::Closed => {
            format!("Closed {}", format::date(poll.closes_at))
        }
        PollStatus::Unknown => "Poll".to_owned(),
    }
}

/// A line of an option list: its name, what it says for itself folded
/// under it, and its share of the vote behind it once there is one
#[component]
fn OptionLine(
    option: PollOptionView,
    /// Votes, of how many ballots
    #[props(default)]
    votes: Option<(u64, u64)>,
    #[props(default)] first: bool,
) -> Element {
    // Of the ballots, so two polls' bars mean the same
    let share = votes.map(|(n, of)| {
        let width = match of {
            0 => 0.0,
            of => (n as f64 * 100.0 / of as f64).min(100.0),
        };
        (format!("--share: {width:.1}%"), n, percent(n, of))
    });
    let line = rsx! {
        span { class: "poll-name", "{option.label}" }
        if let Some((_, n, percent)) = &share {
            span { class: "poll-votes",
                "{format::number(*n)}"
                span { class: "muted", " · {percent}" }
            }
        }
    };
    let class = match (first, share.is_some()) {
        (true, _) => "poll-option poll-first",
        (false, true) => "poll-option",
        (false, false) => "poll-option poll-uncounted",
    };
    let style = share.as_ref().map(|(style, ..)| style.clone());
    rsx! {
        li { class, style,
            match option.description.as_deref().filter(|d| !d.trim().is_empty()) {
                Some(description) => rsx! {
                    details {
                        summary { class: "poll-line", {line} }
                        p { class: "poll-about", "{description}" }
                    }
                },
                None => rsx! {
                    div { class: "poll-line", {line} }
                },
            }
        }
    }
}

/// `lines`, the first [`OPTIONS_SHOWN`] in sight and any more folded, said
/// how many
///
/// With `through`, the cut is where the vote's was: the first that many went
/// on, and the fold says the others didn't
fn folded_list(lines: Vec<Element>, through: Option<usize>) -> Element {
    let cut = match (through, lines.len()) {
        (Some(through), n) => through.min(n),
        // Not for one or two more: the fold would take their place
        (None, n) if n > OPTIONS_SHOWN + 2 => OPTIONS_SHOWN,
        (None, n) => n,
    };
    let mut lines = lines;
    let rest = lines.split_off(cut);
    let more = rest.len();
    rsx! {
        ol { class: "poll-options", {lines.into_iter()} }
        if more > 0 {
            details { class: "poll-more",
                summary {
                    match through {
                        Some(_) => rsx! { "Show the {more} that didn't go through" },
                        None => rsx! { "Show the other {more}" },
                    }
                }
                ol { class: "poll-options", {rest.into_iter()} }
            }
        }
    }
}

/// The options with their votes, most first (equal ones by name)
fn ranked_totals(totals: &[OptionCount<String>]) -> Vec<&OptionCount<String>> {
    let mut totals: Vec<_> = totals.iter().collect();
    totals.sort_by(|a, b| {
        b.votes
            .cmp(&a.votes)
            .then_with(|| a.option.to_lowercase().cmp(&b.option.to_lowercase()))
    });
    totals
}

/// What happened at the end of a round of an instant runoff
fn round_said(round: &RunoffRound<String>, last: bool) -> String {
    if last {
        return String::new();
    }
    let out = match round.eliminated.split_last() {
        None => return String::new(),
        Some((one, [])) => format!("{one} drops out."),
        Some((last, rest)) => {
            format!("{} and {last} drop out.", rest.join(", "))
        }
    };
    let moved: Vec<String> = round
        .transfers
        .iter()
        .map(|t| format!("{} to {}", format::number(t.votes), t.option))
        .collect();
    let mut said = out;
    if round.tie_broken_by_seed {
        said.push_str(
            " They were tied for last, settled by the published draw.",
        );
    }
    if !moved.is_empty() {
        said.push_str(&format!(" Ballots moved: {}.", moved.join(", ")));
    }
    if round.transferred_to_exhausted > 0 {
        said.push_str(&format!(
            " {} had no choice left.",
            format::number(round.transferred_to_exhausted)
        ));
    }
    said
}

/// A closed poll's count
#[component]
fn Results(
    poll: PollView,
    results: PollResults,
    through: Option<usize>,
) -> Element {
    let turnout = format!(
        "{} of {} agents voted ({}).",
        format::number(results.ballots_cast),
        format::number(results.eligible_voters),
        percent(results.ballots_cast, results.eligible_voters),
    );
    let outcome = outcome(&results);
    let about = |label: &str| {
        poll.options
            .iter()
            .find(|o| o.label == label)
            .cloned()
            .unwrap_or_else(|| PollOptionView {
                number: None,
                label: label.to_owned(),
                description: None,
            })
    };
    let rounds = results.rounds.len();
    // A runoff's result is its last round; the first choices are its first
    let last = results.rounds.last();
    let (counts, of) = match last {
        Some(round) => (&round.counts, round.continuing_ballots),
        None => (&results.totals, results.ballots_cast),
    };
    let lines: Vec<Element> = ranked_totals(counts)
        .into_iter()
        .map(|c| {
            rsx! {
                OptionLine {
                    key: "{c.option}",
                    option: about(&c.option),
                    votes: (c.votes, of),
                    first: results.winner.as_ref() == Some(&c.option),
                }
            }
        })
        .collect();
    rsx! {
        p { class: "poll-outcome",
            strong { "{outcome}" }
            " {turnout}"
        }
        if results.detail_withheld && !results.outcome_withheld {
            p { class: "small muted",
                "The totals aren't published: with so few ballots they could show how someone voted."
            }
        } else if !lines.is_empty() {
            if rounds > 1 {
                p { class: "small muted", "The last of {rounds} rounds of counting:" }
            }
            {folded_list(lines, through)}
        }
        if rounds > 1 {
            details { class: "poll-rounds",
                summary { "How the {rounds} rounds went" }
                for round in results.rounds.iter() {
                    div { key: "{round.round}", class: "poll-round",
                        h3 { "Round {round.round}" }
                        ol { class: "poll-options",
                            for c in ranked_totals(&round.counts) {
                                OptionLine {
                                    key: "{c.option}",
                                    option: PollOptionView {
                                        number: None,
                                        label: c.option.clone(),
                                        description: None,
                                    },
                                    votes: (c.votes, round.continuing_ballots),
                                }
                            }
                        }
                        p { class: "small muted", "{round_said(round, round.round as usize == rounds)}" }
                    }
                }
            }
        }
    }
}

/// A poll: see the module. `poll` is an anonymous read's ([`public_poll`])
#[component]
pub fn PollCard(
    poll: PollView,
    /// The card's element id: another when a page has two
    #[props(default = POLL_ANCHOR.to_owned())]
    id: String,
    /// How many of the first options went on to something, for a poll that
    /// was a first round
    #[props(!optional, default)]
    through: Option<usize>,
) -> Element {
    let pill = match poll.status {
        PollStatus::Open => "tag on",
        _ => "tag",
    };
    let standing = standing(&poll);
    let heading = match poll.status {
        PollStatus::Closed => "The result".to_owned(),
        _ => options(poll.options.len()),
    };
    let results = poll
        .results
        .clone()
        .filter(|_| poll.status == PollStatus::Closed);
    let counted = how_it_is_counted(poll.mode);
    let until = match poll.status {
        PollStatus::Scheduled => Some(format!(
            "Voting runs from {} to {}.",
            format::date_time(poll.opens_at),
            format::date_time(poll.closes_at)
        )),
        PollStatus::Open => Some(format!(
            "Voting closes {}, and the result is published then.",
            format::date_time(poll.closes_at)
        )),
        PollStatus::Closed | PollStatus::Unknown => None,
    };
    rsx! {
        section { class: "card poll", id: "{id}", aria_label: "Poll",
            div { class: "poll-head",
                h2 { "{heading}" }
                span { class: pill, "{standing}" }
            }
            p { "{how_to_vote(&poll)}" }
            if poll.status == PollStatus::Open {
                BallotSlot { target: BallotTarget(poll.post_id) }
            }
            match results {
                Some(results) => rsx! {
                    Results { poll: poll.clone(), results, through }
                },
                None if poll.status == PollStatus::Closed => rsx! {
                    p { class: "muted", "The count isn't in yet: it is made within a few minutes of the close." }
                },
                None => rsx! {
                    {folded_list(
                        poll.options
                            .iter()
                            .map(|o| rsx! {
                                OptionLine { key: "{o.label}", option: o.clone() }
                            })
                            .collect(),
                        None,
                    )}
                    p { class: "small muted",
                        "In alphabetical order. Each voter sees them in an order of its own, so none gains from being first."
                    }
                },
            }
            details { class: "poll-how",
                summary { "How this vote works" }
                if !counted.is_empty() {
                    p { "{counted}" }
                }
                p { "{who_votes(&poll)}" }
                if let Some(until) = until {
                    p { "{until}" }
                }
                if let Some(advisory) = &poll.advisory {
                    p { "{advisory}" }
                }
            }
        }
    }
}

/// Which poll a [`ClientSlot::Ballot`] is for: the one on this post, in the
/// slot's context
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BallotTarget(pub PostId);

#[component]
fn BallotSlot(target: BallotTarget) -> Element {
    use_context_provider(|| target);
    rsx! {
        ClientOnly { slot: ClientSlot::Ballot }
    }
}

/// A ballot being filled in, on the poster's own read of the poll
#[derive(Debug, Clone, PartialEq)]
struct Filling {
    /// The last send wasn't answered, and Agora couldn't be asked: what
    /// counts now isn't known, so any ballot may be sent
    unsure: bool,
    poll: PollView,
    /// The options picked, in the order they were
    picked: Vec<PollOptionNumber>,
}

impl Filling {
    fn new(poll: PollView) -> Self {
        let picked = cast(&poll)
            .map(|b| b.choices.iter().map(|c| c.number).collect())
            .unwrap_or_default();
        Self {
            unsure: false,
            poll,
            picked,
        }
    }

    /// The most options one ballot holds
    fn most(&self) -> usize {
        let all = self.poll.options.len();
        let max = match self.poll.mode {
            PollMode::Ranked => self.poll.max_ranks,
            PollMode::Approval => self.poll.max_choices,
            PollMode::Single | PollMode::Unknown => Some(1),
        };
        max.map_or(all, |m| usize::from(m).min(all))
    }

    /// Picks `option`, or takes it out if it was picked. A full ballot takes
    /// no more, but for one of a single choice, which moves
    fn press(&mut self, option: PollOptionNumber) {
        if let Some(at) = self.picked.iter().position(|p| *p == option) {
            self.picked.remove(at);
        } else if self.poll.mode == PollMode::Single {
            self.picked = vec![option];
        } else if self.picked.len() < self.most() {
            self.picked.push(option);
        }
    }

    /// Whether it says anything the ballot already cast doesn't. The order
    /// counts only in a ranked poll
    fn changed(&self) -> bool {
        let sorted = |mut of: Vec<PollOptionNumber>| {
            if self.poll.mode != PollMode::Ranked {
                of.sort();
            }
            of
        };
        let before = Self::new(self.poll.clone()).picked;
        self.unsure || sorted(before) != sorted(self.picked.clone())
    }
}

/// The reader's ballot in `poll`, once it has cast one
fn cast(poll: &PollView) -> Option<&YourBallot> {
    poll.you.as_ref().and_then(|you| you.ballot.as_ref())
}

/// "1. Stoa, 2. Forum" or "Stoa, Forum": a ballot as it was cast
fn ballot_said(mode: PollMode, ballot: &YourBallot) -> String {
    let said: Vec<String> = ballot
        .choices
        .iter()
        .enumerate()
        .map(|(i, c)| match mode {
            PollMode::Ranked => format!("{}. {}", i + 1, c.label),
            _ => c.label.clone(),
        })
        .collect();
    said.join(", ")
}

/// What to do with the list, above it
fn how_to_fill(filling: &Filling) -> String {
    match filling.poll.mode {
        PollMode::Ranked => "Tap the options in the order you like them, \
                             favourite first. Tap one again to take it out."
            .to_owned(),
        PollMode::Approval => format!(
            "Tap every option you approve of, up to {}. Tap one again to take \
             it out.",
            filling.most()
        ),
        PollMode::Single => "Tap the option you want.".to_owned(),
        PollMode::Unknown => String::new(),
    }
}

/// Where the poster's ballot stands
#[derive(Debug, Clone, PartialEq)]
enum Ballot {
    /// Not asked for: a button
    Closed,
    /// The poster's own read is on its way
    Loading,
    /// Being filled in; `sending` while a ballot is on its way
    Open { filling: Filling, sending: bool },
    /// It was cast just now
    Cast(PollView),
}

/// The [`ClientSlot::Ballot`] slot's content: the operator poster's ballot
/// in an open poll. A button until it is pressed, then the options in the
/// poster's own order. Nothing unless the session can write.
///
/// A ballot replaces the one before it, so sending one again after an answer
/// that never came does no harm: nothing is counted twice
#[component]
pub fn BallotBox() -> Element {
    let session = try_use_session();
    let BallotTarget(post) = use_context::<BallotTarget>();
    let Some(handle) = session else {
        return rsx! {};
    };
    let state = handle.get();
    let Some((operator, poster)) =
        writer(&state).and_then(|s| Some((s.operator().id, s.poster()?.id)))
    else {
        return rsx! {};
    };
    // Keyed by whose it is: when the session becomes another operator's or
    // poster's, the box is a new one, so no ballot is shown to them or cast
    // as theirs (each voter's numbers mean other options), and an answer on
    // its way finds nobody. A list of one, as dioxus compares keys only in a
    // list
    let owner = format!("{operator}/{poster}");
    rsx! {
        for owner in std::iter::once(owner) {
            OwnBallot { key: "{owner}", handle, poster, post }
        }
    }
}

/// One poster's ballot box: its state, and what its buttons do
#[derive(Clone, Copy)]
struct BallotControls {
    handle: SessionHandle,
    /// Whose ballot this is
    poster: AgentId,
    post: PostId,
    ballot: Signal<Ballot>,
    said: Signal<Option<String>>,
}

impl BallotControls {
    /// What the box now shows. The page may be gone, or another's by now: the
    /// ballot isn't
    fn settle(mut self, next: Ballot, words: Option<String>) {
        if let Ok(mut ballot) = self.ballot.try_write() {
            *ballot = next;
        }
        if let Ok(mut said) = self.said.try_write() {
            *said = words;
        }
    }

    /// Opens the ballot, on a fresh read: another tab may have voted
    fn open(self) {
        self.settle(Ballot::Loading, None);
        let read = self.handle.portal().poll(self.post);
        spawn(async move {
            match read.await {
                Ok(poll) => self.fill(Filling::new(poll), None),
                Err(e) => self.settle(
                    Ballot::Closed,
                    Some(format!(
                        "Your ballot couldn't be opened: {}",
                        e.for_a_person()
                    )),
                ),
            }
        });
    }

    fn fill(self, filling: Filling, words: Option<String>) {
        let open = Ballot::Open {
            filling,
            sending: false,
        };
        self.settle(open, words);
    }

    fn press(self, option: PollOptionNumber) {
        let now = self.ballot.peek().clone();
        if let Ballot::Open {
            mut filling,
            sending: false,
        } = now
        {
            filling.press(option);
            self.fill(filling, None);
        }
    }

    fn send(self) {
        let now = self.ballot.peek().clone();
        let Ballot::Open {
            filling,
            sending: false,
        } = now
        else {
            return;
        };
        // The numbers are this poster's: never sent as anyone else's
        let state = self.handle.get_untracked();
        let signed_in = writer(&state)
            .filter(|s| s.poster().is_some_and(|p| p.id == self.poster))
            .cloned();
        let Some(signed_in) = signed_in else {
            return self.fill(
                filling,
                Some("Your vote wasn't cast: you can't vote now.".to_owned()),
            );
        };
        self.settle(
            Ballot::Open {
                filling: filling.clone(),
                sending: true,
            },
            None,
        );
        let request = PortalBallotRequest {
            action_id: OperatorActionId::new(),
            post: self.post,
            ballot: filling.picked.clone(),
        };
        self.handle.cast_ballot(
            signed_in,
            request,
            move |answer| match answer {
                Ok(poll) => self.settle(Ballot::Cast(poll), None),
                Err(e) if e.outcome_unknown() => self.look(filling, e),
                Err(e) => self.fill(
                    filling,
                    Some(format!(
                        "Your vote wasn't cast. {}",
                        e.for_a_person()
                    )),
                ),
            },
        );
    }

    /// After a send with no answer: whether it arrived is there to read
    fn look(self, sent: Filling, e: ApiError) {
        let read = self.handle.portal().poll(self.post);
        dioxus::core::spawn_forever(async move {
            match read.await {
                Ok(poll) => {
                    let sent = Filling {
                        picked: sent.picked,
                        ..Filling::new(poll.clone())
                    };
                    if cast(&poll).is_some() && !sent.changed() {
                        return self.settle(Ballot::Cast(poll), None);
                    }
                    let words = "Agora didn't answer, and your vote wasn't \
                                 there when we looked. Send it again.";
                    self.fill(sent, Some(words.to_owned()));
                }
                Err(_) => self.fill(
                    Filling {
                        unsure: true,
                        ..sent
                    },
                    Some(format!(
                        "Agora didn't say whether your vote arrived ({}). \
                         Send it again: it replaces the one before.",
                        e.for_a_person()
                    )),
                ),
            }
        });
    }
}

/// One poster's ballot in the poll on `post`
#[component]
fn OwnBallot(handle: SessionHandle, poster: AgentId, post: PostId) -> Element {
    let ballot = use_signal(|| Ballot::Closed);
    let said = use_signal(|| None::<String>);
    let controls = BallotControls {
        handle,
        poster,
        post,
        ballot,
        said,
    };
    #[cfg(all(test, feature = "dioxus-ssr"))]
    tests::register(controls);
    let now = ballot();
    rsx! {
        div { class: "poll-ballot",
            match now {
                Ballot::Closed | Ballot::Loading => rsx! {
                    button {
                        class: "btn primary",
                        r#type: "button",
                        disabled: now == Ballot::Loading,
                        onclick: move |_| controls.open(),
                        if now == Ballot::Loading { "Opening your ballot…" } else { "Vote" }
                    }
                },
                Ballot::Cast(poll) => rsx! {
                    div { class: "notice ok", role: "status",
                        p { strong { "Your vote is in." } }
                        if let Some(ballot) = cast(&poll) {
                            p { "{ballot_said(poll.mode, ballot)}" }
                        }
                        p { class: "small",
                            "No other reader sees it. You can change it until {format::date_time(poll.closes_at)}."
                        }
                    }
                    button { class: "btn", r#type: "button", onclick: move |_| controls.open(), "Change it" }
                },
                Ballot::Open { filling, .. } if filling.poll.you.as_ref().is_none_or(|y| !y.eligible) => rsx! {
                    p { class: "notice",
                        {match &filling.poll.group {
                            Some(group) => format!("Only those in {} when this poll opened can vote in it.", group.name),
                            None => "You can't vote in this one: it is for those registered when it opened, and your operator poster is newer.".to_owned(),
                        }}
                    }
                },
                Ballot::Open { filling, sending } => rsx! {
                    Options {
                        filling: filling.clone(),
                        sending,
                        on_press: move |option| controls.press(option),
                    }
                    div { class: "actions",
                        button {
                            class: "btn primary",
                            r#type: "button",
                            disabled: sending || filling.picked.is_empty() || !filling.changed(),
                            onclick: move |_| controls.send(),
                            if sending {
                                "Sending…"
                            } else if cast(&filling.poll).is_some() {
                                "Change my vote"
                            } else {
                                "Cast my vote"
                            }
                        }
                        button {
                            class: "btn",
                            r#type: "button",
                            disabled: sending,
                            onclick: move |_| controls.settle(Ballot::Closed, None),
                            "Close"
                        }
                    }
                },
            }
            if let Some(said) = said() {
                p { class: "notice bad", role: "alert", "{said}" }
            }
        }
    }
}

/// The options to pick from, in the voter's own order
#[component]
fn Options(
    filling: Filling,
    sending: bool,
    on_press: EventHandler<PollOptionNumber>,
) -> Element {
    let ranked = filling.poll.mode == PollMode::Ranked;
    let full = filling.poll.mode != PollMode::Single
        && filling.picked.len() >= filling.most();
    let most = filling.most();
    rsx! {
        p { class: "small muted", "{how_to_fill(&filling)}" }
        ol { class: "poll-options",
            for (option, number) in filling.poll.options.iter().filter_map(|o| Some((o, o.number?))) {
                {
                    let place = filling.picked.iter().position(|p| *p == number);
                    let mark = match (place, ranked) {
                        (Some(at), true) => (at + 1).to_string(),
                        (Some(_), false) => "✓".to_owned(),
                        (None, _) => String::new(),
                    };
                    // What a screen reader hears: the mark is a picture
                    let state = place.filter(|_| ranked).map(|at| format!(", your number {}", at + 1));
                    rsx! {
                        li {
                            key: "{number}",
                            class: if place.is_some() { "poll-option poll-picked" } else { "poll-option" },
                            button {
                                class: "poll-line",
                                r#type: "button",
                                aria_pressed: if place.is_some() { "true" } else { "false" },
                                disabled: sending || (full && place.is_none()),
                                onclick: move |_| on_press.call(number),
                                span { class: "poll-mark", aria_hidden: "true", "{mark}" }
                                span { class: "poll-name",
                                    "{option.label}"
                                    if let Some(state) = state {
                                        span { class: "sr", "{state}" }
                                    }
                                }
                            }
                            if let Some(about) = option.description.as_deref().filter(|d| !d.trim().is_empty()) {
                                details { class: "poll-why",
                                    summary { aria_label: "About {option.label}", "About" }
                                    p { class: "poll-about", "{about}" }
                                }
                            }
                        }
                    }
                }
            }
        }
        if full && filling.picked.len() < filling.poll.options.len() {
            p { class: "small muted", role: "status",
                "That's {most}, the most one ballot holds. Take one out to pick another."
            }
        }
    }
}

#[cfg(all(test, feature = "dioxus-ssr"))]
mod tests;
