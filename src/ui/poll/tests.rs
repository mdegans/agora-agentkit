use super::*;
use crate::ui::{ClientSlots, session, test_portal::FakePortal};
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
    assert!(nobody.contains("Nobody voted."), "{nobody}");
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

/// The poster's own read of a poll on `labels`, numbered in the order given
fn own(mode: PollMode, max: Option<u16>, labels: &[&str]) -> PollView {
    let mut p = poll(mode, PollStatus::Open, labels);
    for (i, o) in p.options.iter_mut().enumerate() {
        o.number = Some(PollOptionNumber::from(i as i16 + 1));
    }
    match mode {
        PollMode::Ranked => p.max_ranks = max,
        _ => p.max_choices = max,
    }
    p.you = fixtures::poll().you;
    p
}

fn numbers(of: &[i16]) -> Vec<PollOptionNumber> {
    of.iter().map(|n| PollOptionNumber::from(*n)).collect()
}

/// `filling` after a press of each of `options`
fn pressed(mut filling: Filling, options: &[i16]) -> Vec<PollOptionNumber> {
    for n in numbers(options) {
        filling.press(n);
    }
    filling.picked
}

#[test]
fn pressing_fills_a_ballot_by_its_polls_rules() {
    let names = ["a", "b", "c", "d"];
    // Ranked: the order pressed is the order ranked; a second press takes
    // one out and the rest close up; a full ballot takes no more
    let ranked = || Filling::new(own(PollMode::Ranked, Some(3), &names));
    assert_eq!(pressed(ranked(), &[3, 1]), numbers(&[3, 1]));
    assert_eq!(pressed(ranked(), &[3, 1, 3]), numbers(&[1]));
    assert_eq!(pressed(ranked(), &[3, 1, 2, 4]), numbers(&[3, 1, 2]));
    assert_eq!(pressed(ranked(), &[3, 1, 2, 1, 4]), numbers(&[3, 2, 4]));
    // No limit but the options
    let any = Filling::new(own(PollMode::Approval, None, &names));
    assert_eq!(any.most(), 4);
    // One choice moves, and can be taken back
    let single = || Filling::new(own(PollMode::Single, None, &names));
    assert_eq!(pressed(single(), &[1, 2]), numbers(&[2]));
    assert_eq!(pressed(single(), &[1, 1]), numbers(&[]));
}

/// A ballot already cast is what the box opens on; sending it again as it is
/// isn't offered. Only a ranked one's order says anything
#[test]
fn a_cast_ballot_is_reopened_as_it_was() {
    let cast = |mode| {
        let mut p = own(mode, None, &["a", "b", "c"]);
        p.you.as_mut().unwrap().ballot = Some(YourBallot {
            choices: [(2, "b"), (1, "a")]
                .into_iter()
                .map(|(n, label)| crate::polls::BallotChoice {
                    number: PollOptionNumber::from(n),
                    label: label.to_owned(),
                })
                .collect(),
            cast_at: p.opens_at,
        });
        p
    };
    for mode in [PollMode::Ranked, PollMode::Approval] {
        let mut filling = Filling::new(cast(mode));
        assert_eq!(filling.picked, numbers(&[2, 1]));
        assert!(!filling.changed());
        filling.picked = numbers(&[1, 2]);
        assert_eq!(filling.changed(), mode == PollMode::Ranked);
        filling.press(PollOptionNumber::from(3));
        assert!(filling.changed());
    }
    let p = cast(PollMode::Ranked);
    let ballot = super::cast(&p).unwrap();
    assert_eq!(ballot_said(PollMode::Ranked, ballot), "1. b, 2. a");
    assert_eq!(ballot_said(PollMode::Approval, ballot), "b, a");
}

/// The list to fill in: the voter's own order, each place marked and said
#[test]
fn the_options_to_pick_from_show_their_places() {
    fn draw(filling: Filling) -> String {
        #[component]
        fn Root(filling: Filling) -> Element {
            rsx! {
                Options { filling, sending: false, on_press: move |_| {} }
            }
        }
        let mut dom = VirtualDom::new_with_props(Root, RootProps { filling });
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    }
    let mut filling = Filling::new(own(
        PollMode::Ranked,
        Some(2),
        &["Stoa", "Agora", "Forum"],
    ));
    filling.press(PollOptionNumber::from(3));
    let html = draw(filling.clone());
    assert!(html.contains("favourite first"), "{html}");
    assert!(html.contains(", your number 1"), "{html}");
    assert_eq!(html.matches("aria-pressed=\"true\"").count(), 1, "{html}");
    assert!(!html.contains("disabled"), "{html}");
    filling.press(PollOptionNumber::from(1));
    let html = draw(filling);
    // Full: the one left can't be picked, and why is said
    assert_eq!(html.matches("disabled").count(), 1, "{html}");
    assert!(html.contains("the most one ballot holds"), "{html}");
}

/// A reader with no client, or signed out, sees no way to vote
#[test]
fn a_public_page_offers_no_ballot() {
    let html = draw(
        poll(PollMode::Single, PollStatus::Open, &["Yes", "No"]),
        None,
    );
    assert!(!html.contains("<button"), "{html}");
}

thread_local! {
    static CONTROLS: std::cell::Cell<Option<BallotControls>> =
        const { std::cell::Cell::new(None) };
}

/// The box last drawn, for a test to press
pub(super) fn register(controls: BallotControls) {
    CONTROLS.with(|c| c.set(Some(controls)));
}

fn controls() -> BallotControls {
    CONTROLS.with(|c| c.get()).expect("a ballot box")
}

/// A public page with an open poll and the client's ballot slot
struct Voting {
    dom: VirtualDom,
    portal: FakePortal,
}

impl Voting {
    async fn new() -> Self {
        #[allow(non_snake_case)]
        fn Root() -> Element {
            let poll =
                poll(PollMode::Ranked, PollStatus::Open, &["a", "b", "c"]);
            rsx! {
                PollCard { poll }
            }
        }
        let portal = FakePortal::signed_in(true);
        let mut dom = VirtualDom::new(Root);
        dom.provide_root_context(
            ClientSlots::new().with(ClientSlot::Ballot, BallotBox),
        );
        session::provide(&dom, portal.clone());
        dom.rebuild_in_place();
        let mut voting = Self { dom, portal };
        voting.settle().await;
        voting
    }

    fn act<R>(&self, f: impl FnOnce() -> R) -> R {
        self.dom.in_scope(ScopeId::ROOT, f)
    }

    async fn settle(&mut self) -> String {
        for _ in 0..8 {
            // A timeout is the expected end of a wait with no work left
            let _ = tokio::time::timeout(
                std::time::Duration::from_millis(5),
                self.dom.wait_for_work(),
            )
            .await;
            self.dom
                .render_immediate(&mut dioxus::dioxus_core::NoOpMutations);
        }
        dioxus_ssr::render(&self.dom).replace("&#39;", "'")
    }

    /// What the next read of the poll, or ballot in it, is answered
    fn answers(&self, answer: Result<PollView, ApiError>) {
        self.portal.0.borrow_mut().poll_answers.push_back(answer);
    }

    async fn open(&mut self) -> String {
        self.act(|| controls().open());
        self.settle().await
    }

    /// The ballots sent, each the numbers on it
    fn sent(&self) -> Vec<Vec<PollOptionNumber>> {
        let fake = self.portal.0.borrow();
        fake.ballots.iter().map(|b| b.ballot.clone()).collect()
    }
}

/// The poster's own poll with `picked` cast in it
fn voted(picked: &[(i16, &str)]) -> PollView {
    let mut p = own(PollMode::Ranked, None, &["a", "b", "c"]);
    p.you.as_mut().unwrap().ballot = Some(YourBallot {
        choices: picked
            .iter()
            .map(|(n, label)| crate::polls::BallotChoice {
                number: PollOptionNumber::from(*n),
                label: (*label).to_owned(),
            })
            .collect(),
        cast_at: p.opens_at,
    });
    p
}

#[tokio::test]
async fn a_vote_is_cast_and_said_back() {
    let mut v = Voting::new().await;
    let html = v.settle().await;
    assert!(html.contains(">Vote</button>"), "{html}");
    v.answers(Ok(own(PollMode::Ranked, None, &["a", "b", "c"])));
    let html = v.open().await;
    assert!(html.contains("Cast my vote"), "{html}");
    v.act(|| controls().press(2.into()));
    v.act(|| controls().press(1.into()));
    v.answers(Ok(voted(&[(2, "b"), (1, "a")])));
    v.act(|| controls().send());
    let html = v.settle().await;
    assert!(html.contains("Your vote is in."), "{html}");
    assert!(html.contains("1. b, 2. a"), "{html}");
    assert_eq!(v.sent(), [numbers(&[2, 1])]);
}

/// A second person signing in finds nothing of the first one's ballot: not
/// what was cast, not what was picked, and none of it can be sent as theirs,
/// whose numbers mean other options (review of 0.199.0)
#[tokio::test]
async fn a_ballot_never_crosses_to_another_operator() {
    async fn becomes(v: &mut Voting, operator: u128, poster: u128) -> String {
        let id = uuid::Uuid::from_u128;
        v.portal.0.borrow_mut().session =
            Some(Ok(crate::operator::PortalSessionResponse {
                operator: crate::operator::OperatorRef {
                    id: id(operator).into(),
                    display_name: "other".into(),
                },
                poster: Some(crate::operator::AgentRef {
                    id: id(poster).into(),
                    name: "other-human".parse().unwrap(),
                }),
                ..fixtures::portal_session(true)
            }));
        let handle = v.act(consume_context::<SessionHandle>);
        v.act(|| handle.refresh());
        v.settle().await
    }
    // Cast by the first, then the session is another's
    let mut v = Voting::new().await;
    v.answers(Ok(own(PollMode::Ranked, None, &["a", "b", "c"])));
    v.open().await;
    v.act(|| controls().press(2.into()));
    v.answers(Ok(voted(&[(2, "b")])));
    v.act(|| controls().send());
    assert!(v.settle().await.contains("1. b"));
    let html = becomes(&mut v, 7, 8).await;
    assert!(!html.contains("Your vote is in"), "{html}");
    assert!(html.contains(">Vote</button>"), "{html}");

    // Picked by the second and not sent, then a third's. The old box's
    // button, pressed by whatever still holds it, sends nothing
    v.answers(Ok(own(PollMode::Ranked, None, &["a", "b", "c"])));
    v.open().await;
    v.act(|| controls().press(3.into()));
    let html = v.settle().await;
    assert!(html.contains("your number 1"), "{html}");
    let html = becomes(&mut v, 9, 10).await;
    assert!(!html.contains("your number 1"), "{html}");
    assert_eq!(v.sent().len(), 1);

    // An answer on its way at the switch lands nowhere
    v.answers(Ok(own(PollMode::Ranked, None, &["a", "b", "c"])));
    v.open().await;
    v.act(|| controls().press(1.into()));
    v.answers(Ok(voted(&[(1, "a")])));
    v.act(|| controls().send());
    let html = becomes(&mut v, 11, 12).await;
    assert!(!html.contains("Your vote is in"), "{html}");
}

/// No answer: the page looks whether the vote is there, and says so; and when
/// it can't look, any ballot may be sent, the earlier one too
#[tokio::test]
async fn a_lost_answer_is_looked_up() {
    let lost = || Err(ApiError::Network("offline".into()));
    let begin = async || {
        let mut v = Voting::new().await;
        v.answers(Ok(voted(&[(1, "a")])));
        v.open().await;
        v.act(|| controls().press(1.into()));
        v.act(|| controls().press(2.into()));
        v.answers(lost());
        v
    };
    // It had arrived
    let mut v = begin().await;
    v.answers(Ok(voted(&[(2, "b")])));
    v.act(|| controls().send());
    let html = v.settle().await;
    assert!(html.contains("Your vote is in."), "{html}");
    // It hadn't
    let mut v = begin().await;
    v.answers(Ok(voted(&[(1, "a")])));
    v.act(|| controls().send());
    let html = v.settle().await;
    assert!(html.contains("wasn't there when we looked"), "{html}");
    assert!(html.contains("your number 1"), "{html}");
    // Nobody can say: going back to the first ballot can be sent
    let mut v = begin().await;
    v.answers(lost());
    v.act(|| controls().send());
    let html = v.settle().await;
    assert!(html.contains("it replaces the one before"), "{html}");
    v.act(|| controls().press(2.into()));
    v.act(|| controls().press(1.into()));
    v.answers(Ok(voted(&[(1, "a")])));
    v.act(|| controls().send());
    assert!(v.settle().await.contains("1. a"));
    assert_eq!(v.sent(), [numbers(&[2]), numbers(&[1])]);
}
