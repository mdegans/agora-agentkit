//! The check's rules, each as what the person sees, on the machine alone:
//! no browser, no dioxus, no `Portal`

use chrono::{DateTime, TimeDelta, Utc};

use super::*;

fn t0() -> DateTime<Utc> {
    crate::fixtures::at()
}

fn options(n: u8) -> serde_json::Value {
    serde_json::json!({"challenge": format!("c{n}"), "rpId": "localhost"})
}

fn assertion() -> serde_json::Value {
    serde_json::json!({"id": "a2V5", "type": "public-key"})
}

/// A page: the machine, the browser's clock and attention, and what it
/// was asked to do
struct Page {
    check: Check,
    now: DateTime<Utc>,
    attention: Attention,
    done: Vec<Effect>,
    /// Each prompt's id, in order
    prompt_ids: Vec<PromptId>,
}

impl Page {
    /// A tab that is visible and focused, used a moment ago
    fn active() -> Self {
        Self {
            check: Check::default(),
            now: t0(),
            attention: Attention {
                visible: true,
                focused: true,
                last_input: Some(t0()),
            },
            done: Vec::new(),
            prompt_ids: Vec::new(),
        }
    }

    /// A tab in the background
    fn hidden() -> Self {
        Self {
            attention: Attention::default(),
            ..Self::active()
        }
    }

    /// Gives `input`; what it asks, with each prompt's id left out (so a
    /// test can compare with [`prompt_unpressed`]), the ids kept for
    /// [`Self::answer_prompt`]
    fn give(&mut self, input: Input) -> Vec<Effect> {
        let at = Moment {
            now: self.now,
            attention: self.attention,
        };
        let out: Vec<Effect> = self
            .check
            .step(input, at)
            .into_iter()
            .map(|e| match e {
                Effect::Prompt {
                    prompt,
                    options,
                    pressed,
                } => {
                    self.prompt_ids.push(prompt);
                    Effect::Prompt {
                        prompt: PromptId::default(),
                        options,
                        pressed,
                    }
                }
                e => e,
            })
            .collect();
        self.done.extend(out.iter().cloned());
        out
    }

    /// The newest prompt answers
    fn answer_prompt(
        &mut self,
        answer: Result<serde_json::Value, TapFailed>,
    ) -> Vec<Effect> {
        let prompt = *self.prompt_ids.last().expect("a prompt is open");
        self.give(Input::Prompted { prompt, answer })
    }

    fn see(&mut self, attention: Attention) -> Vec<Effect> {
        self.attention = attention;
        self.give(Input::Attention)
    }

    fn later(&mut self, by: TimeDelta) {
        self.now += by;
    }

    /// The fetch under way, from the last effects
    fn fetch_in(out: &[Effect]) -> FetchId {
        out.iter()
            .find_map(|e| match e {
                Effect::Fetch(f) => Some(*f),
                _ => None,
            })
            .expect("a fetch")
    }

    fn answer(&mut self, fetch: FetchId, answer: Fetched) -> Vec<Effect> {
        self.give(Input::Fetched { fetch, answer })
    }

    fn prompts(&self) -> usize {
        self.done
            .iter()
            .filter(|e| matches!(e, Effect::Prompt { .. }))
            .count()
    }

    fn fetches(&self) -> usize {
        self.done
            .iter()
            .filter(|e| matches!(e, Effect::Fetch(_)))
            .count()
    }

    fn counts(&self) -> usize {
        self.done.iter().filter(|e| **e == Effect::Count).count()
    }

    fn shown(&self) -> Shown {
        self.check.shown()
    }
}

fn prompt_unpressed(n: u8) -> Effect {
    Effect::Prompt {
        prompt: PromptId::default(),
        options: options(n),
        pressed: false,
    }
}

fn prompt_pressed(n: u8) -> Effect {
    Effect::Prompt {
        prompt: PromptId::default(),
        options: options(n),
        pressed: true,
    }
}

/// The button, idle, with nothing beside it
fn button() -> Shown {
    Shown::Offer {
        busy: None,
        note: None,
    }
}

fn looked_at_idle() -> Attention {
    Attention {
        visible: true,
        focused: true,
        last_input: None,
    }
}

/// Signed in on a focused page they have used, the check falls due: the
/// options are fetched at once and the prompt opens with no press; they
/// touch, and the window opens (one count)
#[test]
fn a_check_on_a_page_in_use_opens_the_prompt_by_itself() {
    let mut page = Page::active();
    let out = page.give(Input::Session(Need::Offer));
    let fetch = Page::fetch_in(&out);
    assert_eq!(out, vec![Effect::Fetch(fetch)]);
    let out = page.answer(fetch, Fetched::Options(options(1)));
    assert_eq!(
        out,
        vec![
            Effect::WakeAfter {
                fetch,
                after: OPTIONS_REFRESH
            },
            prompt_unpressed(1)
        ]
    );
    assert_eq!(
        page.shown(),
        Shown::Offer {
            busy: Some(Busy::Confirming),
            note: None
        }
    );
    let out = page.answer_prompt(Ok(assertion()));
    assert_eq!(out, vec![Effect::Finish(assertion())]);
    let out = page.give(Input::Session(Need::None));
    assert!(out.is_empty());
    let out = page.give(Input::Finished {
        opened: true,
        failure: None,
    });
    assert_eq!(out, vec![Effect::Count]);
    assert_eq!(page.shown(), Shown::Nothing);
}

/// A check begins only on the move into `CheckNeeded`: put there again (as
/// a status answering `check_needed` does) nothing begins, so a cancelled
/// prompt never comes back by itself
#[test]
fn being_put_outside_again_begins_nothing() {
    let mut page = Page::active();
    let fetch = Page::fetch_in(&page.give(Input::Session(Need::Offer)));
    page.answer(fetch, Fetched::Options(options(1)));
    page.answer_prompt(Err(TapFailed::Cancelled));
    for _ in 0..3 {
        assert!(page.give(Input::Session(Need::Offer)).is_empty());
    }
    assert_eq!(page.prompts(), 1);
    assert_eq!(page.fetches(), 1);
    assert_eq!(page.shown(), button());
    // Left and come back (a window opened, then ended): a new check
    page.give(Input::Session(Need::None));
    let out = page.give(Input::Session(Need::Offer));
    assert!(matches!(out[..], [Effect::Fetch(_)]), "{out:?}");
}

/// At most one prompt without a press per check: dismissed or refused, it
/// leaves the button with no alarm, and no second one follows, whatever
/// the person does next short of pressing
#[test]
fn one_prompt_without_a_press_per_check() {
    for refusal in [
        TapFailed::Cancelled,
        TapFailed::Unsupported("SecurityError: not now".into()),
        TapFailed::Failed("UnknownError".into()),
    ] {
        let mut page = Page::active();
        let fetch = Page::fetch_in(&page.give(Input::Session(Need::Offer)));
        page.answer(fetch, Fetched::Options(options(1)));
        page.answer_prompt(Err(refusal.clone()));
        assert_eq!(page.shown(), button(), "no alarm: {refusal:?}");
        // More input, more focus changes: no second prompt
        page.later(TimeDelta::seconds(5));
        page.attention.last_input = Some(page.now);
        page.give(Input::Attention);
        page.see(Attention::default());
        let out = page.see(Attention {
            last_input: Some(page.now),
            ..looked_at_idle()
        });
        // Back in focus, it fetches its own options again, but asks nothing
        let fetch = Page::fetch_in(&out);
        page.answer(fetch, Fetched::Options(options(2)));
        assert_eq!(page.prompts(), 1, "{refusal:?}");
        assert_eq!(page.shown(), button());
        // The press opens it, in the press, with the options in hand
        let out = page.give(Input::Pressed);
        assert_eq!(out, vec![prompt_pressed(2)]);
    }
}

/// No fetch and no prompt while the tab is hidden, unfocused, or idle;
/// both follow once it is visible, focused and in use
#[test]
fn nothing_happens_in_a_tab_not_looked_at() {
    for attention in [
        Attention::default(),
        Attention {
            visible: true,
            focused: false,
            last_input: Some(t0()),
        },
        Attention {
            visible: false,
            focused: true,
            last_input: Some(t0()),
        },
    ] {
        let mut page = Page::active();
        page.attention = attention;
        assert!(page.give(Input::Session(Need::Offer)).is_empty());
        assert_eq!(page.shown(), button(), "the button is there to press");
        // Visible and focused: it fetches; in use: it prompts
        let out = page.see(looked_at_idle());
        let fetch = Page::fetch_in(&out);
        let out = page.answer(fetch, Fetched::Options(options(1)));
        assert!(
            !out.iter().any(|e| matches!(e, Effect::Prompt { .. })),
            "idle: no prompt yet"
        );
        let out = page.see(Attention {
            last_input: Some(page.now),
            ..looked_at_idle()
        });
        assert_eq!(out, vec![prompt_unpressed(1)], "{attention:?}");
    }
}

/// Input longer ago than `RECENT_INPUT` is not recent
#[test]
fn input_a_while_ago_is_not_recent() {
    let a = Attention {
        last_input: Some(t0()),
        ..looked_at_idle()
    };
    assert!(a.active_at(t0() + RECENT_INPUT));
    assert!(!a.active_at(t0() + RECENT_INPUT + TimeDelta::seconds(1)));
    assert!(!looked_at_idle().active_at(t0()));
    assert!(
        !Attention {
            focused: false,
            ..a
        }
        .active_at(t0()),
        "in use but unfocused"
    );
}

/// The tab hidden or blurred while the options are fetched: they arrive,
/// but no prompt opens; it opens once the tab is looked at again (with
/// options fetched again for it)
#[test]
fn a_blur_between_the_fetch_and_the_prompt_drops_the_attempt() {
    for gone in [
        Attention {
            focused: false,
            last_input: Some(t0()),
            visible: true,
        },
        Attention {
            visible: false,
            focused: false,
            last_input: Some(t0()),
        },
    ] {
        let mut page = Page::active();
        let fetch = Page::fetch_in(&page.give(Input::Session(Need::Offer)));
        page.see(gone);
        let out = page.answer(fetch, Fetched::Options(options(1)));
        assert_eq!(
            out,
            vec![Effect::WakeAfter {
                fetch,
                after: OPTIONS_REFRESH
            }]
        );
        assert_eq!(page.prompts(), 0);
        let out = page.see(Attention {
            last_input: Some(page.now),
            ..looked_at_idle()
        });
        let fetch = Page::fetch_in(&out);
        let out = page.answer(fetch, Fetched::Options(options(2)));
        assert_eq!(out[1..], [prompt_unpressed(2)]);
    }
}

/// Options older than the refresh age are fetched again before the press
/// uses them (the press's prompt then follows the fetch), and before the
/// prompt without a press
#[test]
fn stale_options_are_fetched_again() {
    // The press
    let mut page = Page::hidden();
    page.give(Input::Session(Need::Offer));
    let fetch = Page::fetch_in(&page.see(looked_at_idle()));
    page.answer(fetch, Fetched::Options(options(1)));
    page.later(OPTIONS_FRESH_FOR);
    let out = page.give(Input::Pressed);
    let fetch = Page::fetch_in(&out);
    assert_eq!(out, vec![Effect::Fetch(fetch)]);
    assert_eq!(
        page.shown(),
        Shown::Offer {
            busy: Some(Busy::Asking),
            note: None
        }
    );
    let out = page.answer(fetch, Fetched::Options(options(2)));
    assert_eq!(out[1..], [prompt_pressed(2)]);

    // Fresh a second before the age: used as they are
    let mut page = Page::hidden();
    page.give(Input::Session(Need::Offer));
    let fetch = Page::fetch_in(&page.see(looked_at_idle()));
    page.answer(fetch, Fetched::Options(options(1)));
    page.later(OPTIONS_FRESH_FOR - TimeDelta::seconds(1));
    assert_eq!(page.give(Input::Pressed), vec![prompt_pressed(1)]);

    // The prompt without a press: the person comes back after the age
    let mut page = Page::hidden();
    page.give(Input::Session(Need::Offer));
    let fetch = Page::fetch_in(&page.see(looked_at_idle()));
    page.answer(fetch, Fetched::Options(options(1)));
    page.later(TimeDelta::minutes(5));
    let out = page.see(Attention {
        last_input: Some(page.now),
        ..looked_at_idle()
    });
    let fetch = Page::fetch_in(&out);
    let out = page.answer(fetch, Fetched::Options(options(2)));
    assert_eq!(out[1..], [prompt_unpressed(2)]);
}

/// The refresh timer fetches ahead of time while the tab is looked at,
/// with or without input, so a press finds fresh options in hand; a tab
/// not looked at fetches nothing by timer
#[test]
fn the_refresh_timer_keeps_options_fresh_while_looked_at() {
    let mut page = Page::active();
    let fetch = Page::fetch_in(&page.give(Input::Session(Need::Offer)));
    page.answer(fetch, Fetched::Options(options(1)));
    page.answer_prompt(Err(TapFailed::Cancelled));
    page.later(OPTIONS_FRESH_FOR);
    page.attention.last_input = Some(page.now);
    let out = page.give(Input::Tick { fetch });
    let second = Page::fetch_in(&out);
    let out = page.answer(second, Fetched::Options(options(2)));
    // No prompt: this check had its one
    assert_eq!(
        out,
        vec![Effect::WakeAfter {
            fetch: second,
            after: OPTIONS_REFRESH
        }]
    );
    // Idle by the next tick, still looked at: fetched again, no prompt
    page.later(OPTIONS_FRESH_FOR + RECENT_INPUT);
    let third = Page::fetch_in(&page.give(Input::Tick { fetch: second }));
    let out = page.answer(third, Fetched::Options(options(3)));
    assert_eq!(out.len(), 1, "no prompt: {out:?}");
    // An old timer: nothing
    page.later(OPTIONS_FRESH_FOR);
    assert!(page.give(Input::Tick { fetch }).is_empty());
    // Not looked at: the timer fetches nothing
    page.attention = Attention::default();
    page.give(Input::Attention);
    assert!(page.give(Input::Tick { fetch: third }).is_empty());
}

/// A press after a minute idle, and after two: the prompt opens inside the
/// press, with the options in hand and no fetch awaited
#[test]
fn a_press_after_idle_minutes_finds_options_in_hand() {
    for idle in [1, 2] {
        let mut page = Page::hidden();
        page.give(Input::Session(Need::Offer));
        let mut fetch = Page::fetch_in(&page.see(looked_at_idle()));
        page.answer(fetch, Fetched::Options(options(1)));
        let mut n = 1;
        let mut waited = TimeDelta::zero();
        // The timer fires each OPTIONS_FRESH_FOR while the tab is looked at
        while waited + OPTIONS_FRESH_FOR <= TimeDelta::minutes(idle) {
            page.later(OPTIONS_FRESH_FOR);
            waited += OPTIONS_FRESH_FOR;
            fetch = Page::fetch_in(&page.give(Input::Tick { fetch }));
            n += 1;
            page.answer(fetch, Fetched::Options(options(n)));
        }
        page.later(TimeDelta::minutes(idle) - waited);
        assert_eq!(
            page.give(Input::Pressed),
            vec![prompt_pressed(n)],
            "{idle} minutes idle"
        );
    }
}

/// "Unknown ceremony" (`tap_refused`) or `network_changed` after an answered
/// prompt starts over once, quietly, with new options for a press; the
/// second time it stops and says why
#[test]
fn a_network_change_starts_over_once_quietly_then_stops_with_words() {
    let mut page = Page::active();
    let fetch = Page::fetch_in(&page.give(Input::Session(Need::Offer)));
    page.answer(fetch, Fetched::Options(options(1)));
    page.answer_prompt(Ok(assertion()));
    let out = page.give(Input::Finished {
        opened: false,
        failure: Some(Failure {
            words: "your network changed".into(),
            start_over: StartOver::Quietly,
        }),
    });
    let fetch = Page::fetch_in(&out);
    assert_eq!(out, vec![Effect::Fetch(fetch)]);
    let quiet = Some(Note {
        words: "your network changed".into(),
        alarm: false,
    });
    page.answer(fetch, Fetched::Options(options(2)));
    assert_eq!(page.prompts(), 1, "the new options wait for the press");
    assert_eq!(
        page.shown(),
        Shown::Offer {
            busy: None,
            note: quiet
        }
    );
    assert_eq!(page.give(Input::Pressed), vec![prompt_pressed(2)]);
    page.answer_prompt(Ok(assertion()));
    let out = page.give(Input::Finished {
        opened: false,
        failure: Some(Failure {
            words: "the request was replaced".into(),
            start_over: StartOver::Quietly,
        }),
    });
    assert!(out.is_empty(), "stopped: {out:?}");
    assert_eq!(
        page.shown(),
        Shown::Offer {
            busy: None,
            note: Some(Note {
                words: "the request was replaced".into(),
                alarm: true
            })
        }
    );
    assert_eq!(page.counts(), 0);
    // The press still works: it fetches, then prompts
    let fetch = Page::fetch_in(&page.give(Input::Pressed));
    assert_eq!(page.shown(), {
        Shown::Offer {
            busy: Some(Busy::Asking),
            note: None,
        }
    });
    let out = page.answer(fetch, Fetched::Options(options(3)));
    assert_eq!(out[1..], [prompt_pressed(3)]);
}

/// Any other refusal after an answered prompt is said as an alert, with
/// the button, and nothing is fetched by itself
#[test]
fn another_refusal_is_said() {
    let mut page = Page::active();
    let fetch = Page::fetch_in(&page.give(Input::Session(Need::Offer)));
    page.answer(fetch, Fetched::Options(options(1)));
    page.answer_prompt(Ok(assertion()));
    let out = page.give(Input::Finished {
        opened: false,
        failure: Some(Failure {
            words: "No passkey in effect.".into(),
            start_over: StartOver::No,
        }),
    });
    assert!(out.is_empty());
    assert_eq!(
        page.shown(),
        Shown::Offer {
            busy: None,
            note: Some(Note {
                words: "No passkey in effect.".into(),
                alarm: true
            })
        }
    );
    assert_eq!(page.prompts(), 1);
}

/// A fetch nobody pressed for that fails is a quiet line, not an alert,
/// gone once options arrive; after a press it is an alert
#[test]
fn a_failed_fetch_is_quiet_unless_pressed_and_cleared_by_options() {
    let mut page = Page::active();
    let fetch = Page::fetch_in(&page.give(Input::Session(Need::Offer)));
    page.answer(fetch, Fetched::Refused("Agora couldn't be asked".into()));
    let quiet = Shown::Offer {
        busy: None,
        note: Some(Note {
            words: "Agora couldn't be asked".into(),
            alarm: false,
        }),
    };
    assert_eq!(page.shown(), quiet);
    assert_eq!(page.prompts(), 0);
    // Focus away and back: fetched again; the options clear the line
    page.see(Attention::default());
    let fetch = Page::fetch_in(&page.see(looked_at_idle()));
    assert_eq!(page.shown(), quiet, "until the options arrive");
    page.answer(fetch, Fetched::Options(options(1)));
    assert_eq!(page.shown(), button());
    // After a press: an alert, kept when later options arrive
    let mut page = Page::hidden();
    page.give(Input::Session(Need::Offer));
    let fetch = Page::fetch_in(&page.give(Input::Pressed));
    page.answer(fetch, Fetched::Refused("Agora couldn't be asked".into()));
    let alert = Shown::Offer {
        busy: None,
        note: Some(Note {
            words: "Agora couldn't be asked".into(),
            alarm: true,
        }),
    };
    assert_eq!(page.shown(), alert);
    let fetch = Page::fetch_in(&page.see(looked_at_idle()));
    page.answer(fetch, Fetched::Options(options(1)));
    assert_eq!(page.shown(), alert);
}

/// A press's own prompt cancelled: a quiet line, the button again with the
/// same options; one that failed otherwise: an alert
#[test]
fn a_pressed_prompt_that_fails_says_so() {
    for (failed, alarm) in [
        (TapFailed::Cancelled, false),
        (TapFailed::Unsupported("no WebAuthn".into()), true),
    ] {
        let mut page = Page::hidden();
        page.give(Input::Session(Need::Offer));
        let fetch = Page::fetch_in(&page.give(Input::Pressed));
        page.answer(fetch, Fetched::Options(options(1)));
        page.answer_prompt(Err(failed.clone()));
        let Shown::Offer {
            busy: None,
            note: Some(note),
        } = page.shown()
        else {
            panic!("{:?}", page.shown());
        };
        assert_eq!(note.alarm, alarm, "{failed:?}");
        assert!(note.words.contains("Nothing was opened"), "{note:?}");
        assert_eq!(page.give(Input::Pressed), vec![prompt_pressed(1)]);
    }
}

/// Another tab opening the window (the status answers open) ends the
/// attempt with no prompt; the session's refresh then ends the check
#[test]
fn another_tab_opening_the_window_ends_the_attempt() {
    let mut page = Page::active();
    let fetch = Page::fetch_in(&page.give(Input::Session(Need::Offer)));
    assert!(page.answer(fetch, Fetched::Open).is_empty());
    assert_eq!(page.shown(), button(), "until the session moves on");
    page.give(Input::Session(Need::None));
    assert_eq!(page.prompts(), 0);
    assert_eq!(page.counts(), 0, "the other tab's check, not this one's");
    assert_eq!(page.shown(), Shown::Nothing);
    // Opened while this tab's prompt was open: its late answer is dropped
    let mut page = Page::active();
    let fetch = Page::fetch_in(&page.give(Input::Session(Need::Offer)));
    page.answer(fetch, Fetched::Options(options(1)));
    page.give(Input::Session(Need::None));
    assert!(page.answer_prompt(Ok(assertion())).is_empty());
}

/// Where no tap could help (an address that can't hold a window, a session
/// signed out) nothing is offered, fetched or prompted
#[test]
fn nothing_is_offered_where_no_tap_could_help() {
    let mut page = Page::active();
    assert!(page.give(Input::Session(Need::NoOffer)).is_empty());
    assert!(page.give(Input::Pressed).is_empty());
    assert!(page.see(page.attention).is_empty());
    assert_eq!(page.shown(), Shown::Nothing);
    // A check under way whose status then says so ends
    let mut page = Page::active();
    let fetch = Page::fetch_in(&page.give(Input::Session(Need::Offer)));
    page.give(Input::Session(Need::NoOffer));
    assert!(!page.check.fetching(fetch));
    assert!(
        page.answer(fetch, Fetched::Options(options(1))).is_empty(),
        "a late answer is dropped"
    );
    assert_eq!(page.shown(), Shown::Nothing);
}

/// Two tabs: only the one looked at fetches; switching to the other, that
/// one fetches its own options (the server keeps one ceremony a session,
/// so the first tab's would be spoiled for it)
#[test]
fn only_the_tab_looked_at_fetches_and_again_when_it_becomes_so() {
    let mut front = Page::active();
    let mut back = Page::hidden();
    let fetch = Page::fetch_in(&front.give(Input::Session(Need::Offer)));
    assert!(back.give(Input::Session(Need::Offer)).is_empty());
    front.answer(fetch, Fetched::Options(options(1)));
    front.answer_prompt(Err(TapFailed::Cancelled));
    // The person switches tabs
    front.see(Attention::default());
    let out = back.see(looked_at_idle());
    let fetch = Page::fetch_in(&out);
    back.answer(fetch, Fetched::Options(options(2)));
    assert_eq!(back.give(Input::Pressed), vec![prompt_pressed(2)]);
    // And back again: the first fetches anew rather than use spoiled ones
    let out = front.see(looked_at_idle());
    assert!(matches!(out[..], [Effect::Fetch(_)]), "{out:?}");
    assert_eq!(front.fetches(), 2);
}

/// The count rises when a check completes (a window opened), never on a
/// render or a failure; three show the explanation beside the button, then
/// it is behind "Why?"; refused storage shows it every time
#[test]
fn the_explanation_is_beside_the_button_for_three_checks() {
    assert_eq!(explanation(&Ok(0)), Explain::Beside);
    assert_eq!(explanation(&Ok(EXPLAINED_FOR - 1)), Explain::Beside);
    assert_eq!(explanation(&Ok(EXPLAINED_FOR)), Explain::BehindWhy);
    assert_eq!(explanation(&Ok(u32::MAX)), Explain::BehindWhy);
    assert_eq!(
        explanation(&Err(StorageRefused("SecurityError".into()))),
        Explain::Beside
    );
    // Failures and a shown check count nothing
    let mut page = Page::active();
    let fetch = Page::fetch_in(&page.give(Input::Session(Need::Offer)));
    page.answer(fetch, Fetched::Options(options(1)));
    page.shown();
    page.answer_prompt(Ok(assertion()));
    page.give(Input::Finished {
        opened: false,
        failure: Some(Failure {
            words: "refused".into(),
            start_over: StartOver::No,
        }),
    });
    assert_eq!(page.counts(), 0);
    // A window opened counts, even if the page's next request is refused
    // outside it
    page.give(Input::Pressed);
    let fetch = page.done.iter().rev().find_map(|e| match e {
        Effect::Fetch(f) => Some(*f),
        _ => None,
    });
    page.answer(fetch.unwrap(), Fetched::Options(options(2)));
    page.answer_prompt(Ok(assertion()));
    page.give(Input::Finished {
        opened: true,
        failure: Some(Failure {
            words: "your network may have changed just after".into(),
            start_over: StartOver::No,
        }),
    });
    assert_eq!(page.counts(), 1);
}

/// The words a person sees, as they are
#[test]
fn the_words() {
    assert_eq!(CONFIRM, "Confirm it's you");
    assert_eq!(
        WHY_AGAIN,
        "Agora asks for your passkey again after a while, or when your \
         network changes, so a session someone else got hold of can't act \
         as you."
    );
    assert_eq!(WHY, "Why?");
}

/// `tap_refused` covers a signature counter that went backwards (a copied
/// key?): the first one is already an alert, in Agora's words, though new
/// options are fetched (the ceremony is used up); the second stops
#[test]
fn a_tap_refused_is_an_alert_the_first_time() {
    let counter = "That security key's signature counter went backwards, \
                   which can mean it was copied. Nothing was opened.";
    let mut page = Page::active();
    let fetch = Page::fetch_in(&page.give(Input::Session(Need::Offer)));
    page.answer(fetch, Fetched::Options(options(1)));
    page.answer_prompt(Ok(assertion()));
    let refused = || Input::Finished {
        opened: false,
        failure: Some(Failure {
            words: counter.into(),
            start_over: StartOver::Alarmed,
        }),
    };
    let fetch = Page::fetch_in(&page.give(refused()));
    let alert = Some(Note {
        words: counter.into(),
        alarm: true,
    });
    page.answer(fetch, Fetched::Options(options(2)));
    assert_eq!(
        page.shown(),
        Shown::Offer {
            busy: None,
            note: alert.clone()
        }
    );
    assert_eq!(page.prompts(), 1, "no prompt by itself after a refusal");
    assert_eq!(page.give(Input::Pressed), vec![prompt_pressed(2)]);
    page.answer_prompt(Ok(assertion()));
    assert!(page.give(refused()).is_empty(), "stopped");
    assert_eq!(page.fetches(), 2);
}

/// The start over fetches only in a tab looked at: a system passkey dialog
/// may hold the focus when the refusal arrives; the fetch follows the focus
#[test]
fn the_start_over_waits_for_the_tab_to_be_looked_at() {
    let mut page = Page::active();
    let fetch = Page::fetch_in(&page.give(Input::Session(Need::Offer)));
    page.answer(fetch, Fetched::Options(options(1)));
    page.answer_prompt(Ok(assertion()));
    page.see(Attention::default());
    let out = page.give(Input::Finished {
        opened: false,
        failure: Some(Failure {
            words: "your network changed".into(),
            start_over: StartOver::Quietly,
        }),
    });
    assert!(out.is_empty(), "{out:?}");
    let out = page.see(looked_at_idle());
    assert!(matches!(out[..], [Effect::Fetch(_)]), "{out:?}");
}

/// A new check gets its own prompt without a press, and its own start over:
/// neither is used up by the check before
#[test]
fn a_new_check_gets_its_own_prompt_and_start_over() {
    let mut page = Page::active();
    let fetch = Page::fetch_in(&page.give(Input::Session(Need::Offer)));
    page.answer(fetch, Fetched::Options(options(1)));
    page.answer_prompt(Ok(assertion()));
    // This check starts over
    let refused = || Input::Finished {
        opened: false,
        failure: Some(Failure {
            words: "your network changed".into(),
            start_over: StartOver::Quietly,
        }),
    };
    let fetch = Page::fetch_in(&page.give(refused()));
    page.answer(fetch, Fetched::Options(options(2)));
    // A window opens elsewhere; later it ends: a new check
    page.give(Input::Session(Need::None));
    let fetch = Page::fetch_in(&page.give(Input::Session(Need::Offer)));
    let out = page.answer(fetch, Fetched::Options(options(3)));
    assert_eq!(out[1..], [prompt_unpressed(3)], "its own prompt");
    page.answer_prompt(Ok(assertion()));
    let out = page.give(refused());
    assert!(matches!(out[..], [Effect::Fetch(_)]), "its own start over");
}

/// A press uses up the prompt without a press: pressed and cancelled, the
/// next input opens nothing
#[test]
fn a_press_uses_up_the_prompt_without_a_press() {
    let mut page = Page::hidden();
    page.give(Input::Session(Need::Offer));
    let fetch = Page::fetch_in(&page.see(looked_at_idle()));
    page.answer(fetch, Fetched::Options(options(1)));
    assert_eq!(page.give(Input::Pressed), vec![prompt_pressed(1)]);
    page.answer_prompt(Err(TapFailed::Cancelled));
    page.attention.last_input = Some(page.now);
    assert!(page.give(Input::Attention).is_empty());
    assert_eq!(page.prompts(), 1);
}

/// An answer to an older fetch is dropped: the tab fetched again, and only
/// the newest options are used
#[test]
fn an_older_fetchs_answer_is_dropped() {
    let mut page = Page::active();
    let first = Page::fetch_in(&page.give(Input::Session(Need::Offer)));
    page.answer(first, Fetched::Options(options(1)));
    page.answer_prompt(Err(TapFailed::Cancelled));
    page.see(Attention::default());
    let second = Page::fetch_in(&page.see(looked_at_idle()));
    assert!(
        page.answer(first, Fetched::Options(options(9))).is_empty(),
        "dropped"
    );
    assert!(page.check.fetching(second));
    page.answer(second, Fetched::Options(options(2)));
    assert_eq!(page.give(Input::Pressed), vec![prompt_pressed(2)]);
}

/// An older prompt's answer is never read as a newer one's: the session
/// left and came back while a prompt was open, and a second prompt opened
#[test]
fn an_older_prompts_answer_is_dropped() {
    let mut page = Page::active();
    let fetch = Page::fetch_in(&page.give(Input::Session(Need::Offer)));
    page.answer(fetch, Fetched::Options(options(1)));
    let first = page.prompt_ids[0];
    page.give(Input::Session(Need::None));
    let fetch = Page::fetch_in(&page.give(Input::Session(Need::Offer)));
    page.answer(fetch, Fetched::Options(options(2)));
    assert_eq!(page.prompt_ids.len(), 2);
    let out = page.give(Input::Prompted {
        prompt: first,
        answer: Err(TapFailed::Cancelled),
    });
    assert!(out.is_empty());
    assert_eq!(
        page.shown(),
        Shown::Offer {
            busy: Some(Busy::Confirming),
            note: None
        },
        "the second prompt is still open"
    );
    assert_eq!(
        page.answer_prompt(Ok(assertion())),
        vec![Effect::Finish(assertion())]
    );
}

/// The times, as they are: options fresh for 90 seconds, refreshed every
/// 90, and input counting as recent for 60
#[test]
fn the_times() {
    assert_eq!(OPTIONS_FRESH_FOR, TimeDelta::seconds(90));
    assert_eq!(OPTIONS_REFRESH, std::time::Duration::from_secs(90));
    assert_eq!(RECENT_INPUT, TimeDelta::seconds(60));
    assert_eq!(EXPLAINED_FOR, 3);
}

/// A prompt left open past the refresh tick, then cancelled: the options
/// are stale and their timer fired while it was open, so they are fetched
/// again at once, and the next press prompts inside the press
#[test]
fn a_prompt_open_past_the_refresh_leaves_fresh_options() {
    let mut page = Page::active();
    let fetch = Page::fetch_in(&page.give(Input::Session(Need::Offer)));
    page.answer(fetch, Fetched::Options(options(1)));
    page.later(TimeDelta::seconds(90));
    assert!(page.give(Input::Tick { fetch }).is_empty(), "prompt open");
    page.later(TimeDelta::seconds(1));
    let out = page.answer_prompt(Err(TapFailed::Cancelled));
    let fetch = Page::fetch_in(&out);
    assert_eq!(out, vec![Effect::Fetch(fetch)]);
    page.answer(fetch, Fetched::Options(options(2)));
    assert_eq!(page.give(Input::Pressed), vec![prompt_pressed(2)]);
    assert_eq!(page.prompts(), 2);
}

/// An alert already shown (a refused tap's words: a copied key?) isn't
/// replaced by a quiet line when the start-over's fetch fails, nor
/// cleared when options later arrive
#[test]
fn a_failed_fetch_never_buries_an_alert() {
    let counter = "That security key's signature counter went backwards.";
    let mut page = Page::active();
    let fetch = Page::fetch_in(&page.give(Input::Session(Need::Offer)));
    page.answer(fetch, Fetched::Options(options(1)));
    page.answer_prompt(Ok(assertion()));
    let fetch = Page::fetch_in(&page.give(Input::Finished {
        opened: false,
        failure: Some(Failure {
            words: counter.into(),
            start_over: StartOver::Alarmed,
        }),
    }));
    page.answer(fetch, Fetched::Refused("Agora couldn't be asked".into()));
    let alert = Shown::Offer {
        busy: None,
        note: Some(Note {
            words: counter.into(),
            alarm: true,
        }),
    };
    assert_eq!(page.shown(), alert);
    page.see(Attention::default());
    let fetch = Page::fetch_in(&page.see(looked_at_idle()));
    page.answer(fetch, Fetched::Options(options(2)));
    assert_eq!(page.shown(), alert);
}

/// A press that has to fetch first uses up the prompt without a press too,
/// even when that fetch fails: the next options, in a tab in use, open
/// nothing by themselves
#[test]
fn a_press_that_fetches_uses_up_the_prompt_without_a_press() {
    let mut page = Page::hidden();
    page.give(Input::Session(Need::Offer));
    let fetch = Page::fetch_in(&page.give(Input::Pressed));
    page.answer(fetch, Fetched::Refused("Agora couldn't be asked".into()));
    let fetch = Page::fetch_in(&page.see(Attention {
        last_input: Some(page.now),
        ..looked_at_idle()
    }));
    let out = page.answer(fetch, Fetched::Options(options(1)));
    assert_eq!(out.len(), 1, "no prompt: {out:?}");
    assert_eq!(page.prompts(), 0);
}
