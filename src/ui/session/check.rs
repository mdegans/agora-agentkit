//! The passkey check outside a check window, as a pure state machine: what
//! the page does (fetch the options, open the prompt, show the button, count
//! a completed check) from what it is told (the session's state, whether the
//! tab is looked at, the person's last input, the clock, and the answers of
//! the fetch, the prompt and the open). No browser and no dioxus: the
//! session's handle ([`super::SessionHandle`]) feeds it and carries out what
//! it asks, through the [`Portal`](super::Portal).
//!
//! **As few steps as possible** (Steward, 2026-12-02; agora
//! `docs/plan-a3-poster-cli.md`, section 6):
//!
//! 1. **A check** begins when the session *moves* into
//!    [`Session::CheckNeeded`](super::Session::CheckNeeded) from another
//!    state ([`Need::Offer`] after something else). Being put there again
//!    (a status that answers `check_needed` once more) begins nothing, so a
//!    cancelled prompt can't come back by itself. Where no tap could help
//!    ([`Need::NoOffer`]: an address that can't hold a window, a session
//!    signed out) nothing is offered.
//! 2. **Only the tab that is looked at fetches** ([`Attention::looked_at`]:
//!    visible and focused), when the check begins or when it becomes so,
//!    and again each time it becomes so later: a new open-window tap
//!    replaces the session's unfinished one on the server, so two tabs
//!    fetching at once would spoil each other's options. Options older than
//!    [`OPTIONS_FRESH_FOR`] are fetched again by a timer while the tab is
//!    looked at, whether or not the person is giving it input, so a press
//!    finds fresh ones in hand (one status and one tap request every 90
//!    seconds per looked-at tab while a check is needed); and before they
//!    are used, wherever they went stale.
//! 3. **One prompt without a press per check**, only in a tab that is
//!    looked at, with input from the person in the last [`RECENT_INPUT`].
//!    A tab that is hidden or loses the focus while the options are fetched
//!    gets no prompt; its attempt waits until it is looked at again.
//! 4. **Otherwise one button**, [`CONFIRM`], whose press opens the prompt
//!    with the options in hand (inside the press, as a browser requires),
//!    or fetches them first when there are none or they are stale.
//! 5. **A prompt without a press that is refused or cancelled is no
//!    error**: the button, with no alarm. A press's cancel says so quietly;
//!    Agora's refusal after an answered prompt is said in words.
//! 6. **Starting over**: an answer refused `tap_refused` or
//!    `network_changed` used the ceremony up, so new options are fetched,
//!    once per check (when the tab is next looked at). A network change is
//!    said quietly. `tap_refused` is said as an alert in Agora's words: the
//!    server gives that one code to every passkey refusal, a signature
//!    counter that went backwards (which can mean a copied key) among them,
//!    as well as to a replaced or expired ceremony. The second refusal in a
//!    check stops the page, saying why.
//! 9. **A fetch that fails** with no press waiting is a quiet line, gone
//!    once options arrive; after a press it is an alert.
//! 7. **Another tab opened the window**: the fetch asks the window's status
//!    first, and an open window ends the attempt with no prompt.
//! 8. **The explanation** ([`WHY_AGAIN`]) is shown beside the button until
//!    [`EXPLAINED_FOR`] checks have completed in this browser
//!    ([`Effect::Count`], on a window opened, never on a render or a
//!    failure), then behind "Why?"; where the browser's storage is refused
//!    it is shown every time ([`explanation`]).

use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};

use super::TapFailed;

/// How long fetched options are used before they are fetched again. The
/// server's ceremony expires after five minutes (webauthn_rp's default);
/// the PIN and the touch need their time inside that
pub const OPTIONS_FRESH_FOR: TimeDelta = TimeDelta::seconds(90);

/// [`OPTIONS_FRESH_FOR`] as a wait, for the timer that refreshes them
pub const OPTIONS_REFRESH: Duration = Duration::from_secs(90);

/// How recent the person's last input must be for the page to open the
/// prompt without a press
pub const RECENT_INPUT: TimeDelta = TimeDelta::seconds(60);

/// How many completed checks in a browser show the explanation beside the
/// button; after that it is behind "Why?"
pub const EXPLAINED_FOR: u32 = 3;

/// Where a browser keeps how many checks have completed in it
/// (`localStorage`): the one name the client and its tests use
pub const CHECKS_DONE_KEY: &str = "agora.passkey-checks-done";

/// The button
pub const CONFIRM: &str = "Confirm it's you";

/// The button while the options are fetched after a press
pub const ASKING: &str = "Asking Agora…";

/// The button while the prompt is open or its answer is with Agora
pub const CONFIRMING: &str = "Confirming…";

/// The link the explanation is behind once it has been shown enough
pub const WHY: &str = "Why?";

/// Why the page asks for the passkey again
pub const WHY_AGAIN: &str = "Agora asks for your passkey again after a \
     while, or when your network changes, so a session someone else got hold \
     of can't act as you.";

/// Whether the tab is looked at, and when the person last gave it input,
/// as the browser says at the moment it is asked
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Attention {
    /// The page is visible (`document.visibilityState` is `visible`)
    pub visible: bool,
    /// The page has the focus (`document.hasFocus()`)
    pub focused: bool,
    /// When the person last pressed, typed or touched on the page, by the
    /// [`Portal::now`](super::Portal::now) clock; `None` before any input
    pub last_input: Option<DateTime<Utc>>,
}

impl Attention {
    /// Visible and focused: the one tab that fetches
    pub fn looked_at(&self) -> bool {
        self.visible && self.focused
    }

    /// Looked at, with input from the person in the last [`RECENT_INPUT`]
    /// before `now`: the prompt may open without a press
    pub fn active_at(&self, now: DateTime<Utc>) -> bool {
        self.looked_at()
            && self
                .last_input
                .is_some_and(|input| now - input <= RECENT_INPUT)
    }
}

/// What the session's state asks of the check
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Need {
    /// Not outside a check window: no check
    #[default]
    None,
    /// Outside its window, and a tap from here can open one
    Offer,
    /// Outside its window, but no tap from here could help (an address that
    /// can't hold a window, a session signed out): nothing is offered
    NoOffer,
}

/// Which fetch of the options an answer or a timer is for: an answer to an
/// older one is dropped
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FetchId(u64);

/// Which prompt an answer is for: an answer to an older one (its check
/// ended, and another began while it was open) is dropped
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PromptId(u64);

/// The moment an input is given at: the clock and the tab's attention, as
/// the [`Portal`](super::Portal) says then
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Moment {
    /// [`Portal::now`](super::Portal::now)
    pub now: DateTime<Utc>,
    /// [`Portal::attention`](super::Portal::attention)
    pub attention: Attention,
}

/// What the check is told
#[derive(Debug, Clone, PartialEq)]
pub enum Input {
    /// The session's state is now this (after any change of it)
    Session(Need),
    /// The tab's attention may have changed (shown, hidden, focused,
    /// blurred, an input): the [`Moment`] carries it
    Attention,
    /// A fetch of the options answered
    Fetched { fetch: FetchId, answer: Fetched },
    /// The refresh timer set with the options of `fetch` fired
    Tick { fetch: FetchId },
    /// The person pressed [`CONFIRM`]
    Pressed,
    /// The prompt `prompt` answered
    Prompted {
        prompt: PromptId,
        answer: Result<serde_json::Value, TapFailed>,
    },
    /// The open answered, and the session was asked about after it. `opened`
    /// when Agora opened the window (the check completed); `failure` when
    /// the page is still outside a window, and why
    Finished {
        opened: bool,
        failure: Option<Failure>,
    },
}

/// What a fetch of the options answered
#[derive(Debug, Clone, PartialEq)]
pub enum Fetched {
    /// The tap's options (`PublicKeyCredentialRequestOptionsJSON`)
    Options(serde_json::Value),
    /// The window's status says it is open: another tab opened it. No
    /// prompt; the page fetches the session, which ends the check
    Open,
    /// Refused, or no answer: why, for a person
    Refused(String),
}

/// Why no window is open after an answered prompt
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// For a person
    pub words: String,
    /// Whether new options may do, and how the refusal is said
    pub start_over: StartOver,
}

/// Whether an answered prompt's refusal fetches new options
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartOver {
    /// No: the refusal is said, and the page waits for a press
    No,
    /// `network_changed`: new options, the refusal said quietly
    Quietly,
    /// `tap_refused`: new options, the refusal said as an alert (the code
    /// covers a signature counter that went backwards too)
    Alarmed,
}

/// What the check asks the page to do
#[derive(Debug, Clone, PartialEq)]
pub enum Effect {
    /// Ask the window's status, then for the tap's options; answer with
    /// [`Input::Fetched`]
    Fetch(FetchId),
    /// Open the browser's prompt with `options`, now (inside the press when
    /// `pressed`); answer with [`Input::Prompted`] for `prompt`
    Prompt {
        prompt: PromptId,
        options: serde_json::Value,
        pressed: bool,
    },
    /// Send the prompt's answer to open the window, then ask the session;
    /// answer with [`Input::Finished`]
    Finish(serde_json::Value),
    /// Give [`Input::Tick`] for `fetch` after `after`
    WakeAfter { fetch: FetchId, after: Duration },
    /// A check completed: one more in this browser's count
    Count,
}

/// A line beside the button
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    /// For a person
    pub words: String,
    /// Said as an alert (Agora refused, or a press's request or prompt
    /// failed); a quiet note otherwise (a press's cancel, a network change,
    /// a fetch nobody pressed for that failed)
    pub alarm: bool,
}

/// Why the button can't be pressed now
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Busy {
    /// The options are being fetched for a press ([`ASKING`])
    Asking,
    /// The prompt is open, or its answer is with Agora ([`CONFIRMING`])
    Confirming,
}

/// What the page shows of the check
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shown {
    /// Nothing: no check, or nothing to offer
    Nothing,
    /// The button, busy or not, and a line beside it
    Offer {
        busy: Option<Busy>,
        note: Option<Note>,
    },
}

/// Where the explanation is
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Explain {
    /// Beside the button
    Beside,
    /// Behind "Why?"
    BehindWhy,
}

/// This browser's storage can't be used (`localStorage` refused or
/// throwing); the explanation is then shown every time
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("this browser's storage can't be used here ({0})")]
pub struct StorageRefused(pub String);

/// Where the explanation is, by how many checks have completed in this
/// browser: beside the button for the first [`EXPLAINED_FOR`], and always
/// when the count can't be read
pub fn explanation(checks_done: &Result<u32, StorageRefused>) -> Explain {
    match checks_done {
        Ok(done) if *done >= EXPLAINED_FOR => Explain::BehindWhy,
        Ok(_) | Err(_) => Explain::Beside,
    }
}

/// How far the check has got
#[derive(Debug, Clone, Default, PartialEq)]
enum Step {
    /// No check
    #[default]
    Off,
    /// In a check, with no options and none asked for
    Waiting,
    /// The options are asked for
    Fetching(FetchId),
    /// The options are here
    Ready(Options),
    /// The prompt is open with these options
    Prompting {
        prompt: PromptId,
        options: Options,
        pressed: bool,
    },
    /// The prompt's answer is with Agora, or the session is asked about
    Opening,
}

/// Options in hand
#[derive(Debug, Clone, PartialEq)]
struct Options {
    options: serde_json::Value,
    fetched_at: DateTime<Utc>,
    fetch: FetchId,
}

impl Options {
    fn fresh_at(&self, now: DateTime<Utc>) -> bool {
        now - self.fetched_at < OPTIONS_FRESH_FOR
    }
}

/// The check: one per page, in the session's handle
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Check {
    step: Step,
    /// What the session last asked
    need: Need,
    /// Whether the tab was looked at, as of the last input
    looked_at: bool,
    /// This check's prompt without a press was opened, or a press made it
    /// unneeded
    tried_unpressed: bool,
    /// This check started over once already
    started_over: bool,
    /// A press is waiting for the options
    pressed: bool,
    /// The last fetch asked for
    fetches: FetchId,
    /// The last prompt opened
    prompts: PromptId,
    note: Option<Note>,
    /// The note is a fetch's failure with no press waiting: options
    /// arriving clear it
    note_from_fetch: bool,
}

impl Check {
    /// What the session last asked of the check
    pub fn need(&self) -> Need {
        self.need
    }

    /// Whether a request of the check's is under way (a fetch, the prompt,
    /// the open): the page's own probe then waits, as the check's answers
    /// say what the session is
    pub fn busy(&self) -> bool {
        matches!(
            self.step,
            Step::Fetching(_) | Step::Prompting { .. } | Step::Opening
        )
    }

    /// Whether there is no check: an attention change, a timer or a press
    /// then changes nothing
    pub fn off(&self) -> bool {
        self.step == Step::Off
    }

    /// Whether `fetch` is the fetch under way
    pub fn fetching(&self, fetch: FetchId) -> bool {
        self.step == Step::Fetching(fetch)
    }

    /// What the page shows
    pub fn shown(&self) -> Shown {
        let busy = match &self.step {
            Step::Off => return Shown::Nothing,
            Step::Waiting | Step::Ready(_) => None,
            Step::Fetching(_) => self.pressed.then_some(Busy::Asking),
            Step::Prompting { .. } | Step::Opening => Some(Busy::Confirming),
        };
        Shown::Offer {
            busy,
            note: self.note.clone(),
        }
    }

    /// Takes `input`, given at `at`, and says what to do, in order
    pub fn step(&mut self, input: Input, at: Moment) -> Vec<Effect> {
        let became_looked_at = !self.looked_at && at.attention.looked_at();
        self.looked_at = at.attention.looked_at();
        let mut out = Vec::new();
        let mut fresh = false;
        match input {
            Input::Session(need) => self.session(need, &mut out),
            // Just looked at: the fetch below comes first, so the prompt
            // never uses options another tab's fetch may have spoiled
            Input::Attention if became_looked_at => {}
            Input::Attention => self.consider(at, &mut out),
            Input::Fetched { fetch, answer } => {
                fresh = self.fetched(fetch, answer, at, &mut out)
            }
            Input::Tick { fetch } => {
                if matches!(&self.step, Step::Ready(o) if o.fetch == fetch) {
                    self.consider(at, &mut out);
                }
            }
            Input::Pressed => self.pressed(at, &mut out),
            Input::Prompted { prompt, answer } => {
                self.prompted(prompt, answer, at, &mut out)
            }
            Input::Finished { opened, failure } => {
                self.finished(opened, failure, &mut out)
            }
        }
        // A tab that has just become the one looked at fetches its own
        // options: another tab's fetch may have replaced the ones it holds
        if became_looked_at
            && !fresh
            && matches!(self.step, Step::Waiting | Step::Ready(_))
        {
            self.fetch(&mut out);
        }
        out
    }

    fn session(&mut self, need: Need, out: &mut Vec<Effect>) {
        let before = std::mem::replace(&mut self.need, need);
        match need {
            Need::None | Need::NoOffer => {
                self.step = Step::Off;
                self.pressed = false;
                self.set_note(None);
            }
            // Put there again: nothing begins
            Need::Offer if before == Need::Offer => {}
            Need::Offer => {
                self.step = Step::Waiting;
                self.tried_unpressed = false;
                self.started_over = false;
                self.pressed = false;
                self.set_note(None);
                if self.looked_at {
                    self.fetch(out);
                }
            }
        }
    }

    fn set_note(&mut self, note: Option<Note>) {
        self.note = note;
        self.note_from_fetch = false;
    }

    fn fetch(&mut self, out: &mut Vec<Effect>) {
        self.fetches = FetchId(self.fetches.0 + 1);
        self.step = Step::Fetching(self.fetches);
        out.push(Effect::Fetch(self.fetches));
    }

    fn prompt(
        &mut self,
        options: Options,
        pressed: bool,
        out: &mut Vec<Effect>,
    ) {
        self.tried_unpressed = true;
        self.prompts = PromptId(self.prompts.0 + 1);
        out.push(Effect::Prompt {
            prompt: self.prompts,
            options: options.options.clone(),
            pressed,
        });
        self.step = Step::Prompting {
            prompt: self.prompts,
            options,
            pressed,
        };
    }

    /// With the options in hand, in a tab looked at: fetch them again if
    /// stale (so a press finds fresh ones, idle or not); else, for someone
    /// active, open the prompt if this check hasn't
    fn consider(&mut self, at: Moment, out: &mut Vec<Effect>) {
        let Step::Ready(options) = &self.step else {
            return;
        };
        if !at.attention.looked_at() {
            return;
        }
        if !options.fresh_at(at.now) {
            self.fetch(out);
        } else if !self.tried_unpressed && at.attention.active_at(at.now) {
            let options = options.clone();
            self.prompt(options, false, out);
        }
    }

    /// True when it brought fresh options
    fn fetched(
        &mut self,
        fetch: FetchId,
        answer: Fetched,
        at: Moment,
        out: &mut Vec<Effect>,
    ) -> bool {
        if !self.fetching(fetch) {
            return false;
        }
        let pressed = std::mem::take(&mut self.pressed);
        match answer {
            Fetched::Options(options) => {
                if self.note_from_fetch {
                    self.set_note(None);
                }
                let options = Options {
                    options,
                    fetched_at: at.now,
                    fetch,
                };
                out.push(Effect::WakeAfter {
                    fetch,
                    after: OPTIONS_REFRESH,
                });
                match pressed {
                    true => self.prompt(options, true, out),
                    false => {
                        self.step = Step::Ready(options);
                        self.consider(at, out);
                    }
                }
                true
            }
            // The page's refresh then carries it on; should the window
            // have ended again by then, the button is there
            Fetched::Open => {
                self.step = Step::Waiting;
                false
            }
            // Said as an alert only to someone who pressed; no press, a
            // quiet line that options arriving later clear
            Fetched::Refused(words) => {
                self.step = Step::Waiting;
                // An alert already showing (a refused tap: a copied key?)
                // stays; a quiet line would bury it
                let alert_shown = self.note.as_ref().is_some_and(|n| n.alarm);
                if pressed || !alert_shown {
                    self.set_note(Some(Note {
                        words,
                        alarm: pressed,
                    }));
                    self.note_from_fetch = !pressed;
                }
                false
            }
        }
    }

    fn pressed(&mut self, at: Moment, out: &mut Vec<Effect>) {
        match &self.step {
            Step::Ready(options) if options.fresh_at(at.now) => {
                let options = options.clone();
                self.set_note(None);
                self.prompt(options, true, out);
            }
            Step::Ready(_) | Step::Waiting => {
                self.set_note(None);
                self.tried_unpressed = true;
                self.pressed = true;
                self.fetch(out);
            }
            Step::Fetching(_) => {
                self.set_note(None);
                self.tried_unpressed = true;
                self.pressed = true;
            }
            Step::Off | Step::Prompting { .. } | Step::Opening => {}
        }
    }

    fn prompted(
        &mut self,
        prompt: PromptId,
        answer: Result<serde_json::Value, TapFailed>,
        at: Moment,
        out: &mut Vec<Effect>,
    ) {
        let Step::Prompting {
            prompt: open,
            options,
            pressed,
        } = &self.step
        else {
            return;
        };
        if *open != prompt {
            return;
        }
        let (options, pressed) = (options.clone(), *pressed);
        let failed = match answer {
            Ok(assertion) => {
                self.step = Step::Opening;
                self.set_note(None);
                out.push(Effect::Finish(assertion));
                return;
            }
            Err(failed) => failed,
        };
        // The ceremony is still the server's: the same options serve the
        // press
        self.step = Step::Ready(options);
        self.set_note(pressed.then(|| Note {
            words: format!(
                "No check was made: {failed}. Nothing was opened, and nothing \
                 here was lost. Confirm again when you are ready."
            ),
            alarm: !matches!(failed, TapFailed::Cancelled),
        }));
        // A prompt left open past the refresh: its timer found no options
        // in hand and set none, so they are refreshed now (only that: the
        // prompt this check allowed was this one or before it)
        self.consider(at, out);
    }

    fn finished(
        &mut self,
        opened: bool,
        failure: Option<Failure>,
        out: &mut Vec<Effect>,
    ) {
        if opened {
            out.push(Effect::Count);
        }
        if self.step != Step::Opening {
            return;
        }
        match failure {
            Some(Failure { words, start_over })
                if start_over != StartOver::No && !self.started_over =>
            {
                self.started_over = true;
                self.set_note(Some(Note {
                    words,
                    alarm: start_over == StartOver::Alarmed,
                }));
                // Only the tab looked at fetches: one that isn't (a system
                // passkey dialog may hold the focus) fetches when it is
                self.step = Step::Waiting;
                if self.looked_at {
                    self.fetch(out);
                }
            }
            Some(Failure { words, .. }) => {
                self.step = Step::Waiting;
                self.set_note(Some(Note { words, alarm: true }));
            }
            None => self.step = Step::Waiting,
        }
    }
}

#[cfg(test)]
mod tests;
