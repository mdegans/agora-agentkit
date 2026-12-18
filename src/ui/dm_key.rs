//! The operator poster's private-message (DM) key on the Security page
//! (agora `docs/design-operator-posting.md`, Track B, build step B3):
//! whether each passkey was given a copy, and the changes, each behind the
//! server's bound passkey tap (0x14).
//!
//! Not a page of its own (Steward, 2026-12-18): "can this passkey open my
//! private messages" is a property of each passkey, so [`DmKeysIsland`]
//! draws beside the Security page's passkey list, one line per passkey
//! ([`keys::CopyState`]), with the actions on the key as a whole below.
//! [`DmKeySetUp`] is the one-time set-up prompt on its own, for another
//! page (the Inbox, later) to show.
//!
//! **Taps.** Each tap is opened by a press ([`Portal::passkey`]'s rule),
//! after the server's `start` answered its options: set-up, reset, rotate
//! and remove take one tap; giving a passkey a copy (add) and giving a
//! copy what it lacks (fill) take two, the copy's own passkey's and then a
//! holder's approval, sent in one request as the server requires.
//! Repairing one wrap (`…/wraps/replace`) is not built here: it needs a
//! third tap (an unlock, to make the new wrap before the copy's own
//! passkey binds its digest), so it doesn't fall out of the fill.
//!
//! **The page's own check.** The server can't check what a wrap holds.
//! Before a wrap to a copy key whose passkey has just tapped is sent, the
//! page opens it again with that copy key's secret and compares it with
//! the generation's public keys ([`keys::checked_wrap`]); if it doesn't
//! open to them, nothing is sent and the page says so. A holder's wraps
//! opened to make copies are checked the same way ([`keys::open`]), and
//! one that fails is reported by its generation ([`DmKeyStore::unopened`]),
//! never skipped. A rotation's wraps can't be checked: its tap gives no
//! copy key's secret.
//!
//! **What is held, and for how long.** Private key material lives only in
//! [`DmKeyStore`]'s pending change (`held`), all of it zeroized on drop
//! and redacted in `Debug`:
//! - a new generation's private keys (set-up, reset, rotate): from the
//!   press that starts the change until its wraps are made after the tap;
//! - a new or filled copy key's secret (derived from its own passkey's PRF
//!   output): from that tap until the holder's tap has made the wraps;
//! - a PRF output: only while the copy key's secret is derived from it;
//! - a holder's opened generations (add, fill): one at a time, while the
//!   generation is wrapped to the new copy.
//!
//! A refusal, a cancel or a failure drops them at once; the request that
//! goes out holds only public keys, ciphertext and the taps' assertions,
//! with the PRF results taken out ([`ceremony::read`]). Nothing is stored
//! in the browser. Unlocking to read is the Inbox's (a later step), not
//! this page's. The browser's own copies (its PRF result buffer, the JSON
//! text of the answer) are out of the page's reach.

pub mod ceremony;
pub mod keys;

use std::collections::BTreeSet;
use std::rc::Rc;

use dioxus::prelude::*;
use serde::{Deserialize, Serialize};

use self::ceremony::Answer;
use self::keys::{CopyState, Listed, WrapCheck};
use super::inbox::Load;
use super::session::{
    ApiError, ApiErrorBodyExt, Session, SessionHandle, SignedIn, TapFailed,
    try_use_session,
};
use crate::dm_key::DmPrivateKeys;
use crate::envelope::EncryptionSecretKey;
use crate::govlog::PublicKeyHex;
use crate::ids::{
    OperatorActionId, OperatorDmCopyKeyId, OperatorPasskeyId,
    PasskeyCredentialId,
};
use crate::operator::{
    DmKeyGeneration, DmKeyPublic, PortalDmCopyAddRequest,
    PortalDmCopyFillRequest, PortalDmCopyRemoveRequest,
    PortalDmKeyCreateRequest, PortalDmKeyRotateRequest, PortalDmKeyStart,
    PortalDmKeyTap, PortalDmKeys, PortalPasskey,
};

#[cfg(all(test, feature = "dioxus-ssr"))]
mod tests;

/// `GET` the poster's DM keys
pub const DM_KEY_PATH: &str = "/agora/api/portal/poster/dm-key";
/// `POST` a 0x14 tap's start
pub const DM_KEY_START_PATH: &str = "/agora/api/portal/poster/dm-key/start";

/// A DM-key change, as [`Portal::dm_key_write`] sends it
///
/// [`Portal::dm_key_write`]: super::session::Portal::dm_key_write
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(untagged)]
pub enum DmKeyWrite {
    /// Set-up, or a reset
    Create(PortalDmKeyCreateRequest),
    AddCopy(PortalDmCopyAddRequest),
    Fill(PortalDmCopyFillRequest),
    Rotate(PortalDmKeyRotateRequest),
    Remove(PortalDmCopyRemoveRequest),
}

impl DmKeyWrite {
    /// Where it is `POST`ed
    pub fn path(&self) -> &'static str {
        match self {
            Self::Create(_) => DM_KEY_PATH,
            Self::AddCopy(_) => "/agora/api/portal/poster/dm-key/copies",
            Self::Fill(_) => "/agora/api/portal/poster/dm-key/copies/fill",
            Self::Rotate(_) => "/agora/api/portal/poster/dm-key/rotate",
            Self::Remove(_) => "/agora/api/portal/poster/dm-key/copies/remove",
        }
    }
}

/// The island's props: the Security page's passkeys, and the one just
/// registered when the page follows a registration (its add step is
/// offered)
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DmKeysPage {
    pub passkeys: Vec<PortalPasskey>,
    #[serde(default)]
    pub just_added: Option<OperatorPasskeyId>,
}

/// A change to the DM keys the page can start
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmKeyAction {
    SetUp,
    Reset,
    /// Give this passkey a copy (add)
    Give(OperatorPasskeyId),
    /// Give this copy key the generations it lacks
    Fill(OperatorDmCopyKeyId),
    Rotate,
    /// Remove this copy key, its own passkey's
    Remove(OperatorDmCopyKeyId),
}

/// What the change area draws
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Step {
    #[default]
    Idle,
    /// Waiting on Agora or the passkey
    Busy(&'static str),
    /// A press opens the passkey prompt
    Tap { button: String, note: String },
}

/// The last change's outcome, in one line
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    pub line: String,
    pub failed: bool,
}

/// A change between its start and its request: what the next tap is for,
/// and the key material it needs. Never cloned; dropped (and zeroized) when
/// taken out and the change ends
struct Held {
    action_id: OperatorActionId,
    start: PortalDmKeyStart,
    tap: Option<PortalDmKeyTap>,
    stage: Stage,
}

enum Stage {
    /// Set-up or reset: the new generation, waiting for the first copy's
    /// passkey
    New {
        keys: DmPrivateKeys,
        public: DmKeyPublic,
    },
    Rotate {
        keys: DmPrivateKeys,
    },
    Remove {
        copy: OperatorDmCopyKeyId,
    },
    /// An add's first tap: the new passkey's own
    GiveOwn {
        passkey: OperatorPasskeyId,
    },
    /// A fill's first tap: the copy's own passkey's acceptance
    FillOwn {
        copy: OperatorDmCopyKeyId,
    },
    /// The holder's approval, after the copy's own tap
    Approve {
        add: bool,
        copy: OperatorDmCopyKeyId,
        copy_public: PublicKeyHex,
        secret: EncryptionSecretKey,
        own: serde_json::Value,
    },
}

impl std::fmt::Debug for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Held([REDACTED])")
    }
}

/// The DM keys as this page knows them, and the change in progress. One per
/// page ([`use_dm_key_store`])
#[derive(Clone, Copy, PartialEq)]
pub struct DmKeyStore {
    listing: Signal<Load<PortalDmKeys>>,
    passkeys: Signal<Vec<PortalPasskey>>,
    just_added: Signal<Option<OperatorPasskeyId>>,
    /// The add offered after a registration was skipped
    skipped: Signal<bool>,
    step: Signal<Step>,
    said: Signal<Option<Said>>,
    /// Passkeys whose tap here gave no PRF output
    no_prf: Signal<BTreeSet<OperatorPasskeyId>>,
    /// Wraps a tap here found don't open, said by generation
    unopened: Signal<Vec<String>>,
    held: Signal<Option<Held>>,
}

/// The page's [`DmKeyStore`]: the one in context, or a new one provided
/// at the root (its signals owned there, as the session's stores are)
pub fn use_dm_key_store() -> DmKeyStore {
    let found = try_use_context::<DmKeyStore>();
    use_hook(move || {
        found.unwrap_or_else(|| {
            dioxus::core::provide_root_context(DmKeyStore {
                listing: Signal::new_in_scope(Load::NotAsked, ScopeId::ROOT),
                passkeys: Signal::new_in_scope(Vec::new(), ScopeId::ROOT),
                just_added: Signal::new_in_scope(None, ScopeId::ROOT),
                skipped: Signal::new_in_scope(false, ScopeId::ROOT),
                step: Signal::new_in_scope(Step::Idle, ScopeId::ROOT),
                said: Signal::new_in_scope(None, ScopeId::ROOT),
                no_prf: Signal::new_in_scope(BTreeSet::new(), ScopeId::ROOT),
                unopened: Signal::new_in_scope(Vec::new(), ScopeId::ROOT),
                held: Signal::new_in_scope(None, ScopeId::ROOT),
            })
        })
    })
}

// ---------------------------------------------------------------------------
// The words
// ---------------------------------------------------------------------------

pub const HEADING: &str = "Private messages";
pub const SET_UP_LEDE: &str = "Private messages aren't set up. Setting them up \
     makes a key in this browser and gives a copy to the passkey you tap.";
pub const SET_UP: &str = "Set up private messages";
pub const HOLDS_NOTHING: &str = "Keys made or opened on this page are used \
     for the change in hand, then dropped; nothing is stored in this browser.";
pub const NOT_VERIFIED: &str = "Your passkey didn't verify you (a PIN or \
     biometric), so its answer can't make or open a copy. Nothing was \
     changed.";
pub const NO_PRF: &str = "That passkey gave no PRF output, so it can't hold a \
     copy in this browser. Nothing was changed.";
pub const NOT_A_HOLDER_HERE: &str = "The passkey you tapped doesn't hold a \
     copy listed here. Nothing was changed.";
pub const LISTED_COPY_DIFFERS: &str = "This passkey's answer doesn't give the \
     copy key Agora lists for it, so the page sent nothing to it. Nothing \
     was changed.";
pub const ROTATE_SAYS: &str = "Replace the key: a new key for new messages, \
     given to every passkey that holds a copy. Old messages stay readable. \
     One tap by a passkey that holds a copy.";
pub const RESET_SAYS: &str = "Reset the key: no passkey in effect holds a \
     copy. A new key for new messages, held by the passkey you tap. Messages \
     sealed to the old key stay unreadable.";

/// While only `holder` holds a usable copy
pub fn one_copy_warning(holder: &str) -> String {
    format!(
        "Only {holder} was given a copy. If you lose it, messages sealed to \
         this key are unreadable for good; a reset gives a new key for new \
         messages only. Give another passkey a copy."
    )
}

/// A row's line for its [`CopyState`]
pub fn state_line(state: &CopyState) -> String {
    match state {
        CopyState::NoKey => "No key yet.".to_owned(),
        CopyState::Given { missing: 0, .. } => "Was given a copy.".to_owned(),
        CopyState::Given { missing, .. } => format!(
            "Was given a copy, without {missing} {} another passkey's copy \
             has.",
            keys_word(*missing)
        ),
        CopyState::NotGiven => "Not given a copy.".to_owned(),
        CopyState::NoPrf => "Not given a copy: its tap here gave no PRF \
             output, so it can't hold one in this browser."
            .to_owned(),
        CopyState::Suspended { withheld: true } => "Suspended: its copy is \
             withheld until the suspension is decided."
            .to_owned(),
        CopyState::Suspended { withheld: false } => "Suspended.".to_owned(),
        CopyState::Revoked { withheld: true } => {
            "Revoked: its copy is kept but never used again.".to_owned()
        }
        CopyState::Revoked { withheld: false } => "Revoked.".to_owned(),
    }
}

fn keys_word(n: usize) -> &'static str {
    if n == 1 { "key" } else { "keys" }
}

/// A refusal of a change, in the server's own words where it gave them;
/// `wrote` when the request may have changed something
fn refusal(e: &ApiError, wrote: bool) -> String {
    match e {
        ApiError::Status {
            status, message, ..
        } if *status < 500 => message.clone(),
        ApiError::SignedOut(_) => "You're no longer signed in. Nothing was \
             changed: sign in again, then try again."
            .to_owned(),
        ApiError::Forbidden(body) => body.human_message(),
        _ if wrote => format!(
            "{e}: the change may or may not have been made. The list was \
             read again."
        ),
        _ => format!("{e}. Nothing was changed."),
    }
}

/// A wrap that didn't open or check, by generation
fn unopened_line(
    generation: &DmKeyGeneration,
    holder: &str,
    why: &WrapCheck,
) -> String {
    format!(
        "{holder}'s copy of the key made {} ({}) doesn't open: {why}.",
        super::format::date(generation.created_at),
        short(generation.id),
    )
}

fn short(id: impl std::fmt::Display) -> String {
    id.to_string().chars().take(8).collect()
}

// ---------------------------------------------------------------------------
// The store
// ---------------------------------------------------------------------------

impl DmKeyStore {
    pub fn listing(&self) -> Load<PortalDmKeys> {
        self.listing.read().clone()
    }

    pub fn step(&self) -> Step {
        self.step.read().clone()
    }

    pub fn said(&self) -> Option<Said> {
        self.said.read().clone()
    }

    /// The wraps a tap here found don't open
    pub fn unopened(&self) -> Vec<String> {
        self.unopened.read().clone()
    }

    /// Whether a change holds key material now
    pub fn holds_keys(&self) -> bool {
        self.held.peek().is_some()
    }

    /// The page's passkeys, and the one just added
    pub fn set_page(&self, page: &DmKeysPage) {
        let (mut passkeys, mut added) = (self.passkeys, self.just_added);
        if *passkeys.peek() != page.passkeys {
            passkeys.set(page.passkeys.clone());
        }
        if *added.peek() != page.just_added {
            added.set(page.just_added);
        }
    }

    /// Reads the keys once a poster is signed in, unless read already
    pub fn ensure(self, handle: SessionHandle) {
        if matches!(*self.listing.peek(), Load::NotAsked) {
            self.read(handle);
        }
    }

    /// Reads the keys (again)
    pub fn read(self, handle: SessionHandle) {
        let mut listing = self.listing;
        if !matches!(*listing.peek(), Load::Loaded(_)) {
            listing.set(Load::Loading);
        }
        let answer = handle.portal().dm_keys();
        dioxus::core::spawn_forever(async move {
            let mut listing = self.listing;
            match answer.await {
                Ok(keys) => listing.set(Load::Loaded(Rc::new(keys))),
                Err(e) => listing.set(Load::Failed(format!(
                    "Your private-message keys couldn't be read: {e}."
                ))),
            }
        });
    }

    fn nickname(&self, passkey: OperatorPasskeyId) -> String {
        self.passkeys
            .peek()
            .iter()
            .find(|p| p.id == passkey)
            .map_or_else(|| "A passkey".to_owned(), |p| p.nickname.clone())
    }

    /// The nickname of copy key `copy`'s passkey in `listing`
    fn holder_name(
        &self,
        listing: &PortalDmKeys,
        copy: OperatorDmCopyKeyId,
    ) -> String {
        match Listed(listing).copy(copy).map(|c| &c.opener) {
            Some(crate::operator::DmCopyOpener::Passkey {
                passkey, ..
            }) => self.nickname(*passkey),
            Some(crate::operator::DmCopyOpener::RecoveryWords) => {
                "Recovery words".to_owned()
            }
            None => "A passkey".to_owned(),
        }
    }

    fn say(self, line: String, failed: bool) {
        let mut said = self.said;
        said.set(Some(Said { line, failed }));
    }

    /// Ends the change: its key material dropped, the line said
    fn end(self, line: String, failed: bool) {
        let (mut held, mut step) = (self.held, self.step);
        held.set(None);
        step.set(Step::Idle);
        self.say(line, failed);
    }

    /// The add offered after a registration, declined: the passkey is
    /// listed as not given a copy, with its own action
    pub fn skip(self) {
        let mut skipped = self.skipped;
        skipped.set(true);
    }

    /// Cancels the change in progress: nothing sent, its keys dropped
    pub fn cancel(self) {
        if self.held.peek().is_some() {
            self.end("Cancelled. Nothing was changed.".to_owned(), false);
        }
    }

    /// Starts `action`: its tap's options asked for, its keys made where it
    /// makes a generation. The press after opens the prompt ([`Self::press`])
    pub fn begin(self, handle: SessionHandle, action: DmKeyAction) {
        if *self.step.peek() != Step::Idle {
            return;
        }
        let mut unopened = self.unopened;
        unopened.set(Vec::new());
        let mut said = self.said;
        said.set(None);
        let Some(signed_in) = writer(&handle) else {
            self.say(cannot_write(&handle), true);
            return;
        };
        let Load::Loaded(listing) = self.listing() else {
            self.say(
                "Your keys haven't been read yet: try again in a moment."
                    .to_owned(),
                true,
            );
            return;
        };
        let (start, stage) = match action {
            DmKeyAction::SetUp | DmKeyAction::Rotate | DmKeyAction::Reset => {
                let (keys, public) = keys::new_generation();
                match action {
                    DmKeyAction::SetUp => (
                        PortalDmKeyStart::Create { public },
                        Stage::New { keys, public },
                    ),
                    DmKeyAction::Rotate => (
                        PortalDmKeyStart::Rotate { public },
                        Stage::Rotate { keys },
                    ),
                    _ => {
                        let Some(live) = Listed(&listing).live() else {
                            self.say("There is no key to reset.".into(), true);
                            return;
                        };
                        (
                            PortalDmKeyStart::Reset {
                                public,
                                retired: live.id,
                            },
                            Stage::New { keys, public },
                        )
                    }
                }
            }
            DmKeyAction::Give(passkey) => (
                PortalDmKeyStart::AddCopy { passkey },
                Stage::GiveOwn { passkey },
            ),
            DmKeyAction::Fill(copy) => (
                PortalDmKeyStart::AcceptCopy { copy },
                Stage::FillOwn { copy },
            ),
            DmKeyAction::Remove(copy) => (
                PortalDmKeyStart::RemoveCopy { copy },
                Stage::Remove { copy },
            ),
        };
        self.start(
            handle,
            signed_in,
            Held {
                action_id: OperatorActionId::new(),
                start,
                tap: None,
                stage,
            },
        );
    }

    /// Asks the server for `held`'s tap, then waits for the press
    fn start(self, handle: SessionHandle, signed_in: SignedIn, held: Held) {
        let start = held.start;
        let mut cell = self.held;
        cell.set(Some(held));
        let mut step = self.step;
        step.set(Step::Busy("Asking Agora for the passkey tap…"));
        let answer = handle.portal().dm_key_start(signed_in.portal(), &start);
        dioxus::core::spawn_forever(async move {
            let answer = answer.await;
            let tap = match answer {
                Ok(tap) => tap,
                Err(e) => {
                    handle.note_write_error(&signed_in, &e);
                    return self.end(refusal(&e, false), true);
                }
            };
            if let Err(e) = tap.subject(&start) {
                return self.end(
                    format!(
                        "Agora's answer doesn't match what was asked ({e}). \
                         Nothing was changed."
                    ),
                    true,
                );
            }
            let mut cell = self.held;
            let (button, note) = {
                let mut held = cell.write();
                let Some(held) = held.as_mut() else {
                    // Cancelled meanwhile
                    return;
                };
                held.tap = Some(tap);
                self.tap_words(&held.stage)
            };
            let mut step = self.step;
            step.set(Step::Tap { button, note });
        });
    }

    fn tap_words(&self, stage: &Stage) -> (String, String) {
        match stage {
            Stage::New { .. } => (
                "Tap a passkey to make the key".into(),
                "The passkey you tap is given the first copy.".into(),
            ),
            Stage::Rotate { .. } => {
                ("Tap a passkey that holds a copy".into(), ROTATE_SAYS.into())
            }
            Stage::Remove { copy } => {
                let name = match &*self.listing.peek() {
                    Load::Loaded(l) => self.holder_name(l, *copy),
                    _ => "A passkey".into(),
                };
                (
                    format!("Tap {name} to remove its copy"),
                    "Only a passkey's own tap removes its copy.".into(),
                )
            }
            Stage::GiveOwn { passkey } => (
                format!("Tap {}", self.nickname(*passkey)),
                "First its own tap, then a passkey that holds a copy \
                 approves."
                    .into(),
            ),
            Stage::FillOwn { copy } => {
                let name = match &*self.listing.peek() {
                    Load::Loaded(l) => self.holder_name(l, *copy),
                    _ => "A passkey".into(),
                };
                (
                    format!("Tap {name}"),
                    "First its own tap, then a passkey that holds a copy \
                     approves."
                        .into(),
                )
            }
            Stage::Approve { .. } => (
                "Tap a passkey that holds a copy".into(),
                "Its tap approves, and opens the key to copy.".into(),
            ),
        }
    }

    /// The press: opens the passkey prompt now (inside the press, as a
    /// browser requires), then carries the change on with the answer
    pub fn press(self, handle: SessionHandle) {
        if !matches!(*self.step.peek(), Step::Tap { .. }) {
            return;
        }
        let options = match &*self.held.peek() {
            Some(Held { tap: Some(tap), .. }) => tap.tap().clone(),
            _ => return,
        };
        let answer = handle.portal().passkey(&options);
        let mut step = self.step;
        step.set(Step::Busy("Waiting for your passkey…"));
        dioxus::core::spawn_forever(async move {
            let answer = answer.await;
            self.tapped(handle, answer);
        });
    }

    /// The passkey's answer to the pending change's tap
    fn tapped(
        self,
        handle: SessionHandle,
        answer: Result<serde_json::Value, TapFailed>,
    ) {
        // Taken out: whatever happens below, its keys go with it
        let mut cell = self.held;
        let Some(held) = cell.write().take() else {
            return;
        };
        let answer =
            match answer.map_err(|e| e.to_string()).and_then(ceremony::read) {
                Ok(answer) => answer,
                Err(e) => {
                    return self
                        .end(format!("Nothing was changed: {e}."), true);
                }
            };
        if !answer.verified {
            return self.end(NOT_VERIFIED.to_owned(), true);
        }
        let Some(signed_in) = writer(&handle) else {
            return self.end(cannot_write(&handle), true);
        };
        let Load::Loaded(listing) = self.listing() else {
            return self.end("Your keys haven't been read.".into(), true);
        };
        let Held {
            action_id,
            tap,
            stage,
            ..
        } = held;
        let Some(tap) = tap else {
            return self.end("No tap was asked for.".into(), true);
        };
        let reset = matches!(tap, PortalDmKeyTap::Reset { .. });
        match (stage, tap) {
            (
                Stage::New { keys, public },
                PortalDmKeyTap::Create { key, copy, .. }
                | PortalDmKeyTap::Reset { key, copy, .. },
            ) => {
                let Some(prf) = answer.prf else {
                    return self.no_prf(&listing, &answer.credential, None);
                };
                let (secret, copy_public) = keys::copy_key(&prf, copy);
                drop(prf);
                let wrap = match keys::checked_wrap(
                    &keys,
                    &public,
                    key,
                    copy,
                    &copy_public,
                    &secret,
                ) {
                    Ok(wrap) => wrap,
                    Err(e) => return self.end(check_failed(&e), true),
                };
                drop((keys, secret));
                self.write(
                    handle,
                    signed_in,
                    DmKeyWrite::Create(PortalDmKeyCreateRequest {
                        action_id,
                        copy_public,
                        wrap,
                        assertion: answer.assertion,
                    }),
                    Done::Created { copy, reset },
                );
            }
            (Stage::Rotate { keys }, PortalDmKeyTap::Rotate { key, .. }) => {
                let wraps: Result<Vec<_>, WrapCheck> = listing
                    .copies
                    .iter()
                    .map(|c| {
                        keys::unchecked_wrap(&keys, key, c.id, &c.x25519_public)
                    })
                    .collect();
                drop(keys);
                let wraps = match wraps {
                    Ok(wraps) => wraps,
                    Err(e) => return self.end(check_failed(&e), true),
                };
                self.write(
                    handle,
                    signed_in,
                    DmKeyWrite::Rotate(PortalDmKeyRotateRequest {
                        action_id,
                        wraps,
                        assertion: answer.assertion,
                    }),
                    Done::Rotated,
                );
            }
            (Stage::Remove { copy }, PortalDmKeyTap::RemoveCopy { .. }) => {
                let name = self.holder_name(&listing, copy);
                self.write(
                    handle,
                    signed_in,
                    DmKeyWrite::Remove(PortalDmCopyRemoveRequest {
                        action_id,
                        copy,
                        assertion: answer.assertion,
                    }),
                    Done::Removed { name },
                );
            }
            (
                Stage::GiveOwn { passkey },
                PortalDmKeyTap::AddCopy { copy, .. },
            ) => {
                let Some(prf) = answer.prf else {
                    return self.no_prf(
                        &listing,
                        &answer.credential,
                        Some(passkey),
                    );
                };
                let (secret, copy_public) = keys::copy_key(&prf, copy);
                drop(prf);
                self.approve(
                    handle,
                    signed_in,
                    action_id,
                    true,
                    copy,
                    copy_public,
                    secret,
                    answer.assertion,
                );
            }
            (Stage::FillOwn { copy }, PortalDmKeyTap::AcceptCopy { .. }) => {
                let Some(prf) = answer.prf else {
                    return self.no_prf(&listing, &answer.credential, None);
                };
                let (secret, copy_public) = keys::copy_key(&prf, copy);
                drop(prf);
                let listed = Listed(&listing);
                if listed.copy(copy).map(|c| c.x25519_public)
                    != Some(copy_public)
                {
                    return self.end(LISTED_COPY_DIFFERS.to_owned(), true);
                }
                // Its own wraps, tested now that its secret is at hand
                let name = self.holder_name(&listing, copy);
                self.test_wraps(&listing, copy, &secret, &name);
                self.approve(
                    handle,
                    signed_in,
                    action_id,
                    false,
                    copy,
                    copy_public,
                    secret,
                    answer.assertion,
                );
            }
            (
                Stage::Approve {
                    add,
                    copy,
                    copy_public,
                    secret,
                    own,
                },
                PortalDmKeyTap::ApproveCopy { .. },
            ) => self.approved(
                handle,
                signed_in,
                &listing,
                action_id,
                Approval {
                    add,
                    copy,
                    copy_public,
                    secret,
                    own,
                },
                answer,
            ),
            _ => self.end(
                "Agora's tap was for another change. Nothing was changed."
                    .into(),
                true,
            ),
        }
    }

    /// A passkey whose tap gave no PRF output: said on its row from now on
    fn no_prf(
        self,
        listing: &PortalDmKeys,
        credential: &PasskeyCredentialId,
        passkey: Option<OperatorPasskeyId>,
    ) {
        let passkey = passkey.or_else(|| {
            match Listed(listing)
                .copy_by_credential(credential)
                .map(|c| &c.opener)
            {
                Some(crate::operator::DmCopyOpener::Passkey {
                    passkey,
                    ..
                }) => Some(*passkey),
                _ => None,
            }
        });
        if let Some(passkey) = passkey {
            let mut no_prf = self.no_prf;
            no_prf.write().insert(passkey);
        }
        self.end(NO_PRF.to_owned(), true);
    }

    /// Opens each of `copy`'s listed wraps with `secret`, reporting the
    /// ones that don't open by generation
    fn test_wraps(
        self,
        listing: &PortalDmKeys,
        copy: OperatorDmCopyKeyId,
        secret: &EncryptionSecretKey,
        name: &str,
    ) {
        let listed = Listed(listing);
        let mut bad = Vec::new();
        for wrap in listing.wraps.iter().filter(|w| w.copy == copy) {
            let Some(generation) = listed.generation(wrap.key) else {
                continue;
            };
            // Opened only to be checked: dropped at once
            if let Err(e) = keys::open(wrap, secret, &generation.public) {
                bad.push(unopened_line(generation, name, &e));
            }
        }
        if !bad.is_empty() {
            let mut unopened = self.unopened;
            unopened.write().extend(bad);
        }
    }

    /// After the copy's own tap: the holder's approval asked for
    #[allow(clippy::too_many_arguments)]
    fn approve(
        self,
        handle: SessionHandle,
        signed_in: SignedIn,
        action_id: OperatorActionId,
        add: bool,
        copy: OperatorDmCopyKeyId,
        copy_public: PublicKeyHex,
        secret: EncryptionSecretKey,
        own: serde_json::Value,
    ) {
        self.start(
            handle,
            signed_in,
            Held {
                action_id,
                start: PortalDmKeyStart::ApproveCopy { copy, copy_public },
                tap: None,
                stage: Stage::Approve {
                    add,
                    copy,
                    copy_public,
                    secret,
                    own,
                },
            },
        );
    }

    /// The holder's tap: its wraps opened and checked, each generation
    /// wrapped to the copy and checked, then the change sent with both taps
    fn approved(
        self,
        handle: SessionHandle,
        signed_in: SignedIn,
        listing: &PortalDmKeys,
        action_id: OperatorActionId,
        approval: Approval,
        answer: Answer,
    ) {
        let listed = Listed(listing);
        let Some(holder) = listed.copy_by_credential(&answer.credential) else {
            return self.end(NOT_A_HOLDER_HERE.to_owned(), true);
        };
        let Some(prf) = answer.prf else {
            return self.no_prf(listing, &answer.credential, None);
        };
        let (holder_secret, holder_public) = keys::copy_key(&prf, holder.id);
        drop(prf);
        let holder_name = self.holder_name(listing, holder.id);
        if holder_public != holder.x25519_public {
            return self.end(
                format!(
                    "{holder_name}'s answer doesn't give the copy key Agora \
                     lists for it, so none of its copy could be opened. \
                     Nothing was changed."
                ),
                true,
            );
        }
        let has = if approval.add {
            BTreeSet::new()
        } else {
            listed.opens(approval.copy)
        };
        let (gives, left) = listed.gives(holder.id, &has);
        let mut wraps = Vec::with_capacity(gives.len());
        let mut bad = Vec::new();
        for key in &gives {
            let (Some(generation), Some(wrap)) =
                (listed.generation(*key), listed.wrap(*key, holder.id))
            else {
                continue;
            };
            match keys::open(wrap, &holder_secret, &generation.public) {
                Ok(keys) => match keys::checked_wrap(
                    &keys,
                    &generation.public,
                    *key,
                    approval.copy,
                    &approval.copy_public,
                    &approval.secret,
                ) {
                    Ok(wrap) => wraps.push(wrap),
                    Err(e) => return self.end(check_failed(&e), true),
                },
                Err(e) => bad.push(unopened_line(generation, &holder_name, &e)),
            }
        }
        drop(holder_secret);
        if !bad.is_empty() {
            let n = bad.len();
            let mut unopened = self.unopened;
            unopened.write().extend(bad);
            return self.end(
                format!(
                    "{n} of {holder_name}'s {} {} (listed below), so \
                     nothing was sent. Nothing was changed.",
                    keys_word(n),
                    if n == 1 { "doesn't open" } else { "don't open" },
                ),
                true,
            );
        }
        let Approval {
            add,
            copy,
            copy_public,
            secret,
            own,
        } = approval;
        drop(secret);
        let given = wraps.len();
        let request = if add {
            DmKeyWrite::AddCopy(PortalDmCopyAddRequest {
                action_id,
                copy_public,
                wraps,
                assertion: own,
                approval: answer.assertion,
            })
        } else {
            DmKeyWrite::Fill(PortalDmCopyFillRequest {
                action_id,
                wraps,
                assertion: own,
                approval: answer.assertion,
            })
        };
        self.write(
            handle,
            signed_in,
            request,
            Done::Given {
                copy,
                add,
                given,
                left,
            },
        );
    }

    /// Sends the change; its answer is the keys as they are now
    fn write(
        self,
        handle: SessionHandle,
        signed_in: SignedIn,
        request: DmKeyWrite,
        done: Done,
    ) {
        let mut step = self.step;
        step.set(Step::Busy("Sending…"));
        let answer = handle.portal().dm_key_write(signed_in.portal(), &request);
        dioxus::core::spawn_forever(async move {
            match answer.await {
                Ok(keys) => {
                    let line = done.line(&self, &keys);
                    let mut listing = self.listing;
                    listing.set(Load::Loaded(Rc::new(keys)));
                    self.end(line, false);
                }
                Err(e) => {
                    handle.note_write_error(&signed_in, &e);
                    if e.outcome_unknown() {
                        self.read(handle);
                    }
                    self.end(refusal(&e, true), true);
                }
            }
        });
    }
}

/// The holder's approval's inputs, from the copy's own tap
struct Approval {
    add: bool,
    copy: OperatorDmCopyKeyId,
    copy_public: PublicKeyHex,
    secret: EncryptionSecretKey,
    own: serde_json::Value,
}

/// What a change did, said once its answer came
enum Done {
    Created {
        copy: OperatorDmCopyKeyId,
        reset: bool,
    },
    Rotated,
    Removed {
        name: String,
    },
    Given {
        copy: OperatorDmCopyKeyId,
        add: bool,
        given: usize,
        left: usize,
    },
}

impl Done {
    fn line(&self, store: &DmKeyStore, keys: &PortalDmKeys) -> String {
        match self {
            Self::Created { copy, reset: false } => format!(
                "Private messages are set up: {} was given a copy of the key.",
                store.holder_name(keys, *copy)
            ),
            Self::Created { copy, reset: true } => format!(
                "The key was reset: a new key for new messages, and {} was \
                 given a copy.",
                store.holder_name(keys, *copy)
            ),
            Self::Rotated => "The key was replaced: each passkey that held a \
                 copy was given the new one."
                .to_owned(),
            Self::Removed { name } => format!("{name}'s copy was removed."),
            Self::Given {
                copy,
                add,
                given,
                left,
            } => {
                let name = store.holder_name(keys, *copy);
                let mut line = if *add {
                    format!(
                        "{name} was given a copy of {given} {}.",
                        keys_word(*given)
                    )
                } else {
                    format!(
                        "{name} was given {given} {} it lacked.",
                        keys_word(*given)
                    )
                };
                if *left > 0 {
                    line.push_str(&format!(
                        " {left} older {} remain: give them with “Give it \
                         the missing keys”.",
                        keys_word(*left)
                    ));
                }
                line
            }
        }
    }
}

fn check_failed(e: &WrapCheck) -> String {
    format!(
        "The page's own check of the copy it made failed ({e}), so it sent \
         nothing. Nothing was changed."
    )
}

fn writer(handle: &SessionHandle) -> Option<SignedIn> {
    match handle.get_untracked() {
        Session::SignedIn(s) if s.can_write() && s.poster().is_some() => {
            Some(s)
        }
        _ => None,
    }
}

fn cannot_write(handle: &SessionHandle) -> String {
    match handle.get_untracked() {
        Session::SignedIn(s) => match s.suspension() {
            Some(ban) => {
                use super::session::BanInfoExt;
                format!("{}. Nothing was changed.", ban.human_summary())
            }
            None => "Your account has no operator poster.".to_owned(),
        },
        Session::SignedOut => {
            "You're no longer signed in. Nothing was changed.".to_owned()
        }
        Session::CheckNeeded(_) => "Agora needs a recent passkey check: \
             confirm with your passkey on this page, then try again."
            .to_owned(),
        Session::Loading => {
            "Still checking who is signed in: try again in a moment.".to_owned()
        }
        Session::Failed(e) => {
            format!(
                "Agora couldn't say who is signed in ({e}). Nothing was changed."
            )
        }
    }
}

// ---------------------------------------------------------------------------
// What is drawn
// ---------------------------------------------------------------------------

/// The Security page's DM-key island: a line per passkey, the change in
/// progress and the actions on the key as a whole. Draws nothing until the
/// keys are read, which is after mount, for an operator with a poster
#[component]
pub fn DmKeysIsland(page: DmKeysPage) -> Element {
    let store = use_dm_key_store();
    store.set_page(&page);
    let session = try_use_session();
    use_effect(move || {
        if let Some(handle) = session
            && let Session::SignedIn(s) = handle.get()
            && s.poster().is_some()
        {
            store.ensure(handle);
        }
    });
    #[cfg(all(test, feature = "dioxus-ssr"))]
    tests::register(store);
    rsx! {
        section { class: "ui-dm-keys",
            h2 { "{HEADING}" }
            if let Some(handle) = session
                && matches!(handle.get(), Session::SignedIn(s) if s.poster().is_some())
            {
                DmKeysBody { store, handle }
            }
        }
    }
}

#[component]
fn DmKeysBody(store: DmKeyStore, handle: SessionHandle) -> Element {
    let listing = match store.listing() {
        Load::NotAsked | Load::Loading => return rsx! {},
        Load::Failed(why) => {
            return rsx! {
                p { class: "ui-notice ui-notice-error", "{why}" }
                button {
                    r#type: "button",
                    onclick: move |_| store.read(handle),
                    "Try again"
                }
            };
        }
        Load::Loaded(listing) => listing,
    };
    let passkeys = store.passkeys.read().clone();
    let no_prf = store.no_prf.read().clone();
    let busy = store.step() != Step::Idle;
    let can_write = writer(&handle).is_some();
    let listed = Listed(&listing);
    let live = listed.live().cloned();
    let holders: Vec<String> = listing
        .copies
        .iter()
        .filter_map(|c| match &c.opener {
            crate::operator::DmCopyOpener::Passkey { passkey, .. } => {
                Some(store.nickname(*passkey))
            }
            crate::operator::DmCopyOpener::RecoveryWords => None,
        })
        .collect();
    let may_give = live.is_some() && !holders.is_empty();
    let just_added = *store.just_added.read();
    let skipped = *store.skipped.read();
    let rows = passkeys.iter().map(|p| {
        let state = CopyState::of(p, &listing, &no_prf);
        let line = state_line(&state);
        let id = p.id;
        let offer_now = just_added == Some(id)
            && !skipped
            && state == CopyState::NotGiven
            && may_give;
        let action = match state {
            CopyState::Given { copy, missing } if missing > 0 => {
                Some(("Give it the missing keys", DmKeyAction::Fill(copy)))
            }
            CopyState::Given { copy, .. } => {
                Some(("Remove its copy", DmKeyAction::Remove(copy)))
            }
            CopyState::NotGiven if may_give && !offer_now => {
                Some(("Give it a copy", DmKeyAction::Give(id)))
            }
            _ => None,
        };
        let disabled = busy || !can_write;
        rsx! {
            li { key: "{id}", class: "ui-dm-key-row",
                strong { "{p.nickname}" }
                " "
                span { "{line}" }
                if let Some((label, action)) = action {
                    " "
                    button {
                        r#type: "button",
                        disabled,
                        onclick: move |_| store.begin(handle, action),
                        "{label}"
                    }
                }
                if offer_now {
                    div { class: "ui-dm-key-offer",
                        p { "Let this passkey open private messages? It takes its own tap, then one by a passkey that holds a copy." }
                        button {
                            r#type: "button",
                            disabled,
                            onclick: move |_| store.begin(handle, DmKeyAction::Give(id)),
                            "Give it a copy"
                        }
                        " "
                        button {
                            r#type: "button",
                            disabled: busy,
                            onclick: move |_| store.skip(),
                            "Skip"
                        }
                    }
                }
            }
        }
    });
    let due = live.as_ref().and_then(|g| g.rotation_due_at).is_some();
    let rotate = keys::may_rotate(&listing);
    let reset = keys::may_reset(&listing, &passkeys);
    let unopened = store.unopened();
    rsx! {
        if listing.keys.is_empty() {
            SetUpPrompt { store, handle }
        }
        ul { class: "ui-dm-key-rows", {rows} }
        if holders.len() == 1 {
            p { class: "ui-notice ui-notice-warning", "{one_copy_warning(&holders[0])}" }
        }
        if due {
            p { class: "ui-notice ui-notice-warning",
                "A copy was removed while this key was in use: replace it below."
            }
        }
        for line in unopened {
            p { class: "ui-notice ui-notice-error", "{line}" }
        }
        if rotate || reset {
            div { class: "ui-dm-key-whole",
                if rotate {
                    p { "{ROTATE_SAYS}" }
                    button {
                        r#type: "button",
                        disabled: busy || !can_write,
                        onclick: move |_| store.begin(handle, DmKeyAction::Rotate),
                        "Replace the key"
                    }
                }
                if reset {
                    p { "{RESET_SAYS}" }
                    button {
                        r#type: "button",
                        disabled: busy || !can_write,
                        onclick: move |_| store.begin(handle, DmKeyAction::Reset),
                        "Reset the key"
                    }
                }
            }
        }
        ChangeArea { store, handle }
        p { class: "ui-muted", "{HOLDS_NOTHING}" }
    }
}

/// The change in progress, and the last one's outcome
#[component]
fn ChangeArea(store: DmKeyStore, handle: SessionHandle) -> Element {
    let step = store.step();
    let said = store.said();
    rsx! {
        match step {
            Step::Idle => rsx! {},
            Step::Busy(what) => rsx! { p { class: "ui-muted", "{what}" } },
            Step::Tap { button, note } => rsx! {
                div { class: "ui-dm-key-tap",
                    p { "{note}" }
                    button {
                        r#type: "button",
                        onclick: move |_| store.press(handle),
                        "{button}"
                    }
                    " "
                    button {
                        r#type: "button",
                        onclick: move |_| store.cancel(),
                        "Cancel"
                    }
                }
            },
        }
        if let Some(said) = said {
            p {
                class: if said.failed { "ui-notice ui-notice-error" } else { "ui-notice" },
                "{said.line}"
            }
        }
    }
}

#[component]
fn SetUpPrompt(store: DmKeyStore, handle: SessionHandle) -> Element {
    let busy = store.step() != Step::Idle;
    let can_write = writer(&handle).is_some();
    rsx! {
        div { class: "ui-dm-key-setup",
            p { "{SET_UP_LEDE}" }
            button {
                r#type: "button",
                disabled: busy || !can_write,
                onclick: move |_| store.begin(handle, DmKeyAction::SetUp),
                "{SET_UP}"
            }
        }
    }
}

/// The one-time set-up prompt on its own, for a page where a sealed
/// message would matter (the Inbox, later): drawn only while the poster has
/// no key, with the change's tap and outcome under it
#[component]
pub fn DmKeySetUp() -> Element {
    let store = use_dm_key_store();
    let session = try_use_session();
    use_effect(move || {
        if let Some(handle) = session
            && let Session::SignedIn(s) = handle.get()
            && s.poster().is_some()
        {
            store.ensure(handle);
        }
    });
    let Some(handle) = session else {
        return rsx! {};
    };
    let unset = matches!(store.listing(), Load::Loaded(l) if l.keys.is_empty());
    let active = store.step() != Step::Idle || store.said().is_some();
    if !unset && !active {
        return rsx! {};
    }
    rsx! {
        div { class: "ui-dm-key-prompt",
            if unset {
                SetUpPrompt { store, handle }
            }
            ChangeArea { store, handle }
        }
    }
}
