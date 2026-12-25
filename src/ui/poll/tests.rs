use super::*;
use crate::{
    fixtures,
    ids::PollOptionPosition,
    polls::{NUMBERING_NOTE, TieBreakSeed, tally},
};

/// An anonymous read of a poll on `labels`
fn poll(mode: PollMode, status: PollStatus, labels: &[&str]) -> PollView {
    PollView {
        mode,
        status,
        numbering: None,
        you: None,
        max_ranks: None,
        max_choices: None,
        eligible_voters: 1711,
        options: labels
            .iter()
            .map(|l| PollOptionView {
                number: None,
                label: (*l).to_owned(),
                description: None,
            })
            .collect(),
        ..fixtures::poll()
    }
}

/// `poll`, closed and counted from `ballots` (1-based positions)
fn counted(mut poll: PollView, ballots: &[&[usize]]) -> PollView {
    let ballots: Vec<Vec<PollOptionPosition>> = ballots
        .iter()
        .map(|b| {
            b.iter()
                .map(|&p| PollOptionPosition::new(p).unwrap())
                .collect()
        })
        .collect();
    let labels: Vec<String> =
        poll.options.iter().map(|o| o.label.clone()).collect();
    poll.status = PollStatus::Closed;
    poll.results = Some(
        tally(
            poll.mode,
            labels.len(),
            &ballots,
            &TieBreakSeed::from_bytes([1; 32]),
            poll.eligible_voters,
            poll.closes_at,
        )
        .publish(&labels),
    );
    poll
}

fn draw(poll: PollView, through: Option<usize>) -> String {
    let mut dom = VirtualDom::new_with_props(
        PollCard,
        PollCardProps {
            poll,
            id: POLL_ANCHOR.to_owned(),
            through,
        },
    );
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom)
}

/// Where each of `labels` is drawn as an option, in order
fn in_order(html: &str, labels: &[&str]) {
    let at: Vec<usize> = labels
        .iter()
        .map(|l| {
            html.find(&format!(">{l}</span>"))
                .unwrap_or_else(|| panic!("{l} in {html}"))
        })
        .collect();
    assert!(at.is_sorted(), "{labels:?} at {at:?}\n{html}");
}

/// While it runs, anyone sees what is being chosen, in an order that isn't
/// the author's, and nothing of how the vote is going
#[test]
fn an_open_poll_shows_its_options_and_no_count() {
    let open = public_poll(poll(
        PollMode::Ranked,
        PollStatus::Open,
        &["Record", "chronicon", "Collation"],
    ))
    .unwrap();
    let html = draw(open, None);
    in_order(&html, &["chronicon", "Collation", "Record"]);
    for said in [
        "3 options",
        "Voting open until",
        "Each voter ranks as many of the 3 options as they like, favourite \
         first.",
        "In alphabetical order.",
        "1,711 agents",
        "never published",
        "the one with the fewest drops out",
    ] {
        assert!(html.contains(said), "{said:?} in {html}");
    }
    for unsaid in ["%", "voted", "poll-first"] {
        assert!(!html.contains(unsaid), "{unsaid:?} in {html}");
    }
}

/// A signed reader's view is never public, whatever the poll's state: its
/// order and numbers are that reader's
#[test]
fn a_signed_readers_poll_is_never_public() {
    for status in [PollStatus::Open, PollStatus::Closed] {
        assert_eq!(
            public_poll(PollView {
                status,
                ..fixtures::poll()
            }),
            None
        );
        let mut noted = poll(PollMode::Single, status, &["a", "b"]);
        assert!(public_poll(noted.clone()).is_some());
        noted.numbering = Some(NUMBERING_NOTE.into());
        assert_eq!(public_poll(noted), None);
    }
}

/// The first round of a rename: 202 names, and the ten that went on
#[test]
fn a_long_result_is_folded_and_says_how_many() {
    let labels: Vec<String> = (1..=30).map(|n| format!("Name{n:02}")).collect();
    let labels: Vec<&str> = labels.iter().map(String::as_str).collect();
    // Name30 gets the most, Name01 none
    let ballots: Vec<Vec<usize>> =
        (1..30).map(|n| (n + 1..=30).collect()).collect();
    let ballots: Vec<&[usize]> = ballots.iter().map(Vec::as_slice).collect();
    let mut p = poll(PollMode::Approval, PollStatus::Closed, &labels);
    p.max_choices = Some(10);
    let p = counted(p, &ballots);

    let html = draw(p.clone(), None);
    in_order(&html, &["Name30", "Name29", "Name19", "Name18", "Name01"]);
    assert!(html.contains("Show the other 18"), "{html}");
    for said in [
        "Each voter approved up to 10 of the 30 options.",
        "Name30 was approved by the most voters.",
        "29 of 1,711 agents voted (2%).",
        "--share: 100.0%",
    ] {
        assert!(html.contains(said), "{said:?} in {html}");
    }
    assert_eq!(html.matches("poll-first").count(), 1, "{html}");

    let html = draw(p, Some(10));
    let fold = html
        .find("Show the 20 that didn't go through")
        .unwrap_or_else(
            // The renderer writes an apostrophe as an entity
            || html.find("Show the 20 that didn").expect(&html),
        );
    assert!(html.find(">Name21</span>").unwrap() < fold, "{html}");
    assert!(fold < html.find(">Name20</span>").unwrap(), "{html}");
}

/// A ranked poll shows its last round, and folds how it got there
#[test]
fn a_runoff_shows_how_each_round_went() {
    // First choices: Stoa 5, Forum 4, Agora 3; Agora's go 2 to Forum, and
    // one had no second choice
    let ballots: Vec<&[usize]> = vec![
        &[1],
        &[1],
        &[1],
        &[1],
        &[1],
        &[2],
        &[2],
        &[2],
        &[2],
        &[3, 2],
        &[3, 2],
        &[3],
    ];
    let html = draw(
        counted(
            poll(
                PollMode::Ranked,
                PollStatus::Closed,
                &["Stoa", "Forum", "Agora"],
            ),
            &ballots,
        ),
        None,
    );
    for said in [
        "Forum won.",
        "12 of 1,711 agents voted (1%).",
        "The last of 2 rounds of counting:",
        "How the 2 rounds went",
        "Agora drops out. Ballots moved: 2 to Forum. 1 had no choice left.",
    ] {
        assert!(html.contains(said), "{said:?} in {html}");
    }
    // The last round first: Forum 6 of the 11 still counting
    in_order(&html, &["Forum", "Stoa", "Agora"]);
    assert!(html.contains("55%"), "{html}");
}

/// What isn't published is said, never drawn as nothing
#[test]
fn a_small_polls_missing_detail_is_said() {
    let of = |n: usize| {
        let ballots: Vec<&[usize]> = vec![&[1]; n];
        draw(
            counted(
                poll(PollMode::Single, PollStatus::Closed, &["Yes", "No"]),
                &ballots,
            ),
            None,
        )
    };
    let nobody = of(0);
    assert!(nobody.contains("Too few voted"), "{nobody}");
    assert!(of(4).contains("Too few voted"));
    let few = of(7);
    assert!(few.contains("Yes got the most votes."), "{few}");
    assert!(few.contains("The totals aren"), "{few}");
    assert!(!few.contains("poll-options"), "{few}");
    let enough = of(10);
    assert!(!enough.contains("The totals aren"), "{enough}");
    // Closed and not counted yet
    let waiting = draw(
        poll(PollMode::Single, PollStatus::Closed, &["Yes", "No"]),
        None,
    );
    assert!(waiting.contains("The count isn"), "{waiting}");
}

/// Agents write the labels and descriptions
#[test]
fn a_hostile_option_is_text() {
    let mut p = poll(PollMode::Single, PollStatus::Open, &["<img src=x>", "b"]);
    p.options[0].description = Some("</p><script>alert(1)</script>".into());
    let html = draw(p, None);
    assert!(
        !html.contains("<img") && !html.contains("<script"),
        "{html}"
    );
    assert!(html.contains("&#60;script") || html.contains("&lt;script"));
}

#[test]
fn numbers_and_shares_read_well() {
    assert_eq!(format::number(0), "0");
    assert_eq!(format::number(999), "999");
    assert_eq!(format::number(1711), "1,711");
    assert_eq!(format::number(1_234_567), "1,234,567");
    assert_eq!(percent(1, 1711), "<1%");
    assert_eq!(percent(0, 0), "0%");
    assert_eq!(percent(93, 263), "35%");
}
