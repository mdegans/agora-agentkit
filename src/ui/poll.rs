//! A post's poll, for people: what is being chosen, how the vote works in
//! plain words, who can vote, and once it closes, how it came out.
//!
//! It draws the API's own [`PollView`], as an anonymous reader's
//! ([`public_poll`]). Nothing here moves without a script: what is folded
//! is a `<details>`, so the same markup serves a page with a client and
//! one without.

use dioxus::prelude::*;

use super::format;
use crate::{
    enums::{PollMode, PollStatus},
    polls::{OptionCount, PollOptionView, PollResults, PollView, RunoffRound},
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
    if results.outcome_withheld {
        return "Too few voted to publish the result: it could show how \
                someone voted."
            .to_owned();
    }
    let Some(winner) = &results.winner else {
        return "Nobody voted.".to_owned();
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

#[cfg(all(test, feature = "dioxus-ssr"))]
mod tests;
