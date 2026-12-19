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
//! **Taps.** Each tap is opened by a press
//! ([`Portal::passkey`](super::session::Portal::passkey)'s rule),
//! after the server's `start` answered its options: set-up, reset, rotate
//! and remove take one tap; giving a passkey a copy (add) and giving a
//! copy what it lacks (fill) take two, the copy's own passkey's and then a
//! holder's approval, sent in one request as the server requires. Before
//! a prompt opens, the answer is checked against what was asked
//! ([`PortalDmKeyTap::check`]: the page's own 0x14 bytes, the challenge
//! derived from them, an approval's poster); a mismatch opens nothing.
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
//! never skipped. A rotation checks the tapping holder's own new copy when
//! Agora offers the holders' PRF salts and the tap gives its PRF output
//! (rotation needs none: without it, nothing is checked, and the page says
//! so); the other copies' can't be checked. The page refuses to rotate, at
//! the start and again after the tap, while the listing has a copy it
//! should never have ([`keys::rotation_refusal`]): one of a passkey not on
//! the page, or not in effect, or whose copy is withheld, or two of one
//! passkey or credential. Recovery words are given the new key like a
//! passkey. After a set-up, reset or add, the copy Agora lists must have
//! the public key and PRF salt the page used; after any write, Agora's
//! answer must hold every wrap the page sent, byte for byte, and the new
//! generation's public keys; otherwise the page says not to rely on it.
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
//! It is dropped at once on a refusal, a cancel or a failure; when a tap
//! step is left open past the options' `timeout` (at most [`TAP_LIMIT`]);
//! when Agora hasn't answered a start or a write within [`ANSWER_LIMIT`]; when the island (or the
//! prompt) goes; and when another operator or poster signs in on the page,
//! whose keys are then read afresh. An answer for a change that was
//! dropped changes nothing. The request that goes out holds only public
//! keys, ciphertext and the taps' assertions, with the PRF results taken
//! out ([`ceremony::read`]). Nothing is stored in the browser. Unlocking to
//! read is the Inbox's (a later step), not this page's. The browser's own
//! copies (its PRF result buffer, the JSON text of the answer) are out of
//! the page's reach.

pub mod ceremony;
pub mod keys;

use std::collections::BTreeSet;
use std::rc::Rc;
use std::time::Duration;

use dioxus::prelude::*;
use serde::{Deserialize, Serialize};

use self::ceremony::Answer;
use self::keys::{CopyState, Listed, WrapCheck};
use super::inbox::Load;
use super::session::{
    ApiError, ApiErrorBodyExt, Session, SessionHandle, SignedIn, TapFailed,
    try_use_session,
};
use super::style::{self, Skin, use_skin};
use crate::dm_key::DmPrivateKeys;
use crate::envelope::EncryptionSecretKey;
use crate::govlog::PublicKeyHex;
use crate::ids::{
    AgentId, OperatorActionId, OperatorDmCopyKeyId, OperatorId,
    OperatorPasskeyId, PasskeyCredentialId,
};
use crate::operator::{
    DmCopyKey, DmCopyOpener, DmKeyGeneration, DmKeyPublic,
    PortalDmCopyAddRequest, PortalDmCopyFillRequest, PortalDmCopyRemoveRequest,
    PortalDmKeyCreateRequest, PortalDmKeyRotateRequest, PortalDmKeyStart,
    PortalDmKeyTap, PortalDmKeys, PortalPasskey, PrfSalt,
};

#[cfg(all(test, feature = "dioxus-ssr"))]
mod tests;

/// The id of the element the Security page provides for [`DmKeysIsland`]
pub const ROOT_ID: &str = "agora-dm-keys";

/// The id of its data block ([`crate::ui::island::script_element_own`])
pub const DATA_ID: &str = "agora-dm-keys-data";

/// [`DmKeysIsland`] pre-rendered for `page`, the reader's own data, with
/// its data block: for the session-gated, `no-store` Security page
#[cfg(feature = "dioxus-ssr")]
pub fn render(
    page: DmKeysPage,
) -> Result<super::ssr::Rendered, serde_json::Error> {
    super::ssr::render_own_island(
        DATA_ID,
        DmKeysIsland,
        super::island::Own::of_the_reader(page),
    )
}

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
    Busy {
        what: &'static str,
        /// Whether Cancel is offered: nothing was sent that may have been
        /// written
        cancel: bool,
    },
    /// A press opens the passkey prompt
    Tap {
        button: String,
        note: String,
        /// One line each, under the note (a rotation's recipients)
        lines: Vec<String>,
    },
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
        public: DmKeyPublic,
        /// The recipients the tap step showed: the wraps go to exactly these
        shown: Vec<(OperatorDmCopyKeyId, PublicKeyHex)>,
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
    Approve(Approval),
}

impl std::fmt::Debug for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Held([REDACTED])")
    }
}

/// The holder's approval's inputs, from the copy's own tap
struct Approval {
    add: bool,
    copy: OperatorDmCopyKeyId,
    copy_public: PublicKeyHex,
    /// The PRF salt the copy's own tap was offered (an add's: checked
    /// against the listing after the write)
    salt: Option<PrfSalt>,
    /// Who is being given the copy, for the tap's words
    name: String,
    secret: EncryptionSecretKey,
    own: serde_json::Value,
}

/// Whose keys the page shows: an operator and its poster
type Owner = (OperatorId, AgentId);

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
    /// The passkey whose last tap here gave no PRF output
    no_prf: Signal<Option<OperatorPasskeyId>>,
    /// Wraps a tap here found don't open, said by generation
    unopened: Signal<Vec<String>>,
    held: Signal<Option<Held>>,
    /// Bumped whenever `held` is set or dropped: an answer for an earlier
    /// change (cancelled, timed out, another account's) changes nothing
    seq: CopyValue<u64>,
    /// Bumped by each wait of a change (the ask, the tap step, the prompt,
    /// the send): a timer ends only the wait it was started for
    wait: CopyValue<u64>,
    /// Bumped by each read of the keys: an older answer never replaces a
    /// newer one
    asked: CopyValue<u64>,
    /// Whose keys `listing` is
    owner: CopyValue<Option<Owner>>,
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
                no_prf: Signal::new_in_scope(None, ScopeId::ROOT),
                unopened: Signal::new_in_scope(Vec::new(), ScopeId::ROOT),
                held: Signal::new_in_scope(None, ScopeId::ROOT),
                seq: CopyValue::new_in_scope(0, ScopeId::ROOT),
                wait: CopyValue::new_in_scope(0, ScopeId::ROOT),
                asked: CopyValue::new_in_scope(0, ScopeId::ROOT),
                owner: CopyValue::new_in_scope(None, ScopeId::ROOT),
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
/// A passkey row's button for removing its copy
pub const REMOVE: &str = "Remove its copy";
/// Why the last copy's Remove is disabled, beside it and as its title
pub const LAST_COPY: &str = "This is the only copy of the key, so it can't \
     be removed. Give another passkey a copy first.";
/// The same when other copies are listed, none held by a passkey in effect
pub const LAST_IN_EFFECT: &str = "This is the only copy a passkey of yours \
     in effect holds, so it can't be removed. Give another passkey a copy \
     first.";
/// The id of the [`LAST_COPY`] line, which describes the button
const LAST_COPY_ID: &str = "ui-dm-key-last-copy";
pub const HOLDS_NOTHING: &str = "Keys made or opened on this page are used \
     for the change in hand, then dropped; no key is stored in this browser.";
pub const NOT_VERIFIED: &str = "Your passkey didn't verify you (a PIN or \
     biometric), so its answer can't make or open a copy. Nothing was \
     changed.";
pub const NO_PRF: &str = "That passkey gave no PRF output, so it can't be \
     given a copy in this browser. Nothing was changed.";
pub const NO_PRF_ROW: &str = "Its last tap here gave no PRF output, so it \
     couldn't be given a copy in this browser.";
pub const NOT_A_HOLDER_HERE: &str = "The passkey you tapped doesn't hold a \
     copy listed here. Nothing was changed.";
pub const LISTED_COPY_DIFFERS: &str = "This passkey's answer doesn't give the \
     copy key Agora lists for it, so the page sent nothing to it. Nothing \
     was changed.";
pub const TAP_MISMATCH: &str =
    "Agora's tap was for another change. Nothing was changed.";
pub const TIMED_OUT: &str = "The tap timed out; nothing was changed.";
pub const ACCOUNT_CHANGED: &str = "The account on this page changed, so the \
     change in progress was dropped. Nothing was changed.";
pub const COPY_MAY_NOT_OPEN: &str = "Agora lists the copy just made with \
     another key or PRF salt than this page used: the copy just made may not \
     open; do not rely on it.";
pub const ROTATE_SAYS: &str = "Replace the key: a new key for new messages, \
     given to every passkey that holds a copy. Old messages stay readable. \
     One tap by a passkey that holds a copy. The page can't check the other \
     passkeys' new copies.";
pub const ROTATE_UNSHOWN: &str = "Agora lists a copy of the key held by a \
     passkey that isn't on this page, so the page won't replace the key: the \
     new key would be given to it too. Don't replace the key. Reload the \
     page; if this stays, contact Agora's support.";
pub const ROTATE_NOT_IN_EFFECT: &str = "Agora lists a copy of the key held by \
     a passkey this page shows as suspended or revoked, which it should never \
     do, so the page won't replace the key. Don't replace the key. Reload the \
     page; if this stays, contact Agora's support.";
pub const ROTATE_SHARED: &str = "Agora lists two copies of the key for one \
     passkey, which it should never do, so the page won't replace the key. \
     Don't replace the key. Reload the page; if this stays, contact Agora's \
     support.";
pub const ROTATE_WITHHELD: &str = "Agora lists a copy of the key for a \
     passkey whose copy it also says is withheld, so the page won't replace \
     the key. Don't replace the key. Reload the page; if this stays, contact \
     Agora's support.";
pub const NO_POSTER: &str = "Your account has no operator poster, so it has \
     no private-message key to manage here.";
pub const SIGNED_OUT: &str = "You're not signed in.";
pub const ASK_TIMED_OUT: &str = "Agora didn't answer in time, so the change \
     was dropped. Nothing was changed.";
pub const SEND_TIMED_OUT: &str = "Agora didn't answer in time: the change may \
     or may not have been made. The list was read again.";
pub const STORED_OTHER: &str = "Agora stored something else than this page \
     sent: the new key or copies may not open; do not rely on them.";
pub const DUE_WAITING: &str = "The key must be replaced, but no passkey of \
     yours in effect holds a copy and a suspended one does: it can be \
     replaced or reset once that suspension is decided.";
pub const ROTATE_CHANGED: &str = "Your copies changed while the prompt was \
     open, so the page sent nothing. Nothing was changed: start again.";
// Recovery words: no flow makes a words copy yet, so one listed wasn't put
// there by this operator. When a recovery-words set-up exists, they become
// a known kind and a rotation's recipient
pub const UNSHOWN_WORDS: &str = "A copy held by recovery words, which this \
     page cannot set up: it wasn't made from here.";
pub const ROTATE_WORDS: &str = "Agora lists a copy of the key held by \
     recovery words, which this page cannot set up, so the page won't \
     replace the key: the new key would be given to it too. Don't replace \
     the key. Reload the page; if this stays, contact Agora's support.";
pub const DUE_WORDS: &str = "The key must be replaced, but no passkey of \
     yours in effect holds a copy, and this page can't replace or reset it \
     while Agora lists a copy held by recovery words. Contact Agora's \
     support.";
pub const CHECK_LAPSED: &str = "Your passkey check lapsed, so the change in \
     progress was dropped. Nothing was changed.";
pub const UNREACHABLE: &str = "Agora couldn't say who is signed in, so the \
     change in progress was dropped. Nothing was changed.";
pub const CHECK_LINE: &str = "Agora needs a recent passkey check before this \
     panel can show or change your private-message key.";
pub const LOADING: &str = "Reading your private-message keys…";
/// How long the page waits on Agora with key material held: the web
/// client's 30-second request timeout, and a margin
pub const ANSWER_LIMIT: Duration = Duration::from_secs(45);
/// The longest a tap step stays open, whatever the options say
pub const TAP_LIMIT: Duration = Duration::from_secs(600);

/// The refusal for each [`keys::RotateRefusal`]
pub fn rotate_refusal_words(refusal: keys::RotateRefusal) -> &'static str {
    match refusal {
        keys::RotateRefusal::NotInEffect => ROTATE_NOT_IN_EFFECT,
        keys::RotateRefusal::Shared => ROTATE_SHARED,
        keys::RotateRefusal::Withheld => ROTATE_WITHHELD,
        keys::RotateRefusal::Unshown => ROTATE_UNSHOWN,
        keys::RotateRefusal::Words => ROTATE_WORDS,
    }
}
pub const RESET_SAYS: &str = "Reset the key: no passkey in effect holds a \
     copy. A new key for new messages, held by the passkey you tap. Messages \
     sealed to the old key stay unreadable.";
pub const DUE: &str = "The key must be replaced: a copy of it was removed, or \
     its passkey was suspended or revoked. Replace it below.";
pub const UNSHOWN_PASSKEY: &str = "A copy held by a passkey not listed here.";

/// While only `holder` holds a usable copy
pub fn one_copy_warning(holder: &str) -> String {
    format!(
        "Only one passkey, {holder}, was given a copy. If you lose it, \
         messages sealed to this key are unreadable for good; a reset gives a \
         new key for new messages only. Give another passkey a copy."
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

/// `options`' `publicKey` part, or the options themselves
fn public_key(options: &serde_json::Value) -> &serde_json::Value {
    options.get("publicKey").unwrap_or(options)
}

/// Whether the tap's options ask for PRF
fn asks_prf(options: &serde_json::Value) -> bool {
    public_key(options).pointer("/extensions/prf").is_some()
}

/// The PRF salt `options` offer `credential`: its `evalByCredential` entry,
/// or `eval`
fn offered_salt(
    options: &serde_json::Value,
    credential: &PasskeyCredentialId,
) -> Option<PrfSalt> {
    let prf = public_key(options).pointer("/extensions/prf")?;
    let id = crate::base64url::encode(credential.as_bytes());
    let first = prf
        .get("evalByCredential")
        .and_then(|m| m.get(&id))
        .or_else(|| prf.get("eval"))?
        .get("first")?
        .as_str()?;
    PrfSalt::try_from(crate::base64url::decode(first)?).ok()
}

/// How long the tap's prompt is offered: the options' `timeout`, 5 minutes
/// when they give none
fn tap_timeout(options: &serde_json::Value) -> Duration {
    let ms = public_key(options)
        .get("timeout")
        .and_then(|t| t.as_u64())
        .unwrap_or(300_000);
    Duration::from_millis(ms).min(TAP_LIMIT)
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

    /// The session is `handle`'s now: another operator's or poster's keys
    /// (or no one's) are never shown from what this store holds, and a
    /// change in progress for the last one is dropped with its keys. Reads
    /// the keys when they aren't read yet
    pub fn session_is(self, handle: SessionHandle) {
        let state = handle.get_untracked();
        // Not an account change: a lapsed check, or not knowing for now.
        // The owner and its keys are kept; a change in progress is dropped,
        // saying why, and the line stays for when the panel is back
        let transient = match &state {
            Session::CheckNeeded(_) => Some(CHECK_LAPSED),
            Session::Loading | Session::Failed(_) => Some(UNREACHABLE),
            Session::SignedIn(_) | Session::SignedOut => None,
        };
        if let Some(words) = transient {
            if self.held.peek().is_some() {
                self.end(words.to_owned(), true);
            }
            return;
        }
        let now = match &state {
            Session::SignedIn(s) => s.poster().map(|p| (s.operator().id, p.id)),
            _ => None,
        };
        let mut owner = self.owner;
        if *owner.peek() != now {
            let had = owner.peek().is_some();
            owner.set(now);
            if self.held.peek().is_some() && had {
                self.end(ACCOUNT_CHANGED.to_owned(), true);
            } else {
                self.drop_held();
            }
            let mut asked = self.asked;
            *asked.write() += 1;
            let (mut listing, mut unopened, mut no_prf, mut skipped) =
                (self.listing, self.unopened, self.no_prf, self.skipped);
            listing.set(Load::NotAsked);
            unopened.set(Vec::new());
            no_prf.set(None);
            skipped.set(false);
            if !had {
                let mut said = self.said;
                said.set(None);
            }
        }
        if now.is_some() && matches!(*self.listing.peek(), Load::NotAsked) {
            self.read(handle);
        }
    }

    /// Reads the keys (again); an answer older than the newest read is
    /// dropped
    pub fn read(self, handle: SessionHandle) {
        let mut listing = self.listing;
        if !matches!(*listing.peek(), Load::Loaded(_)) {
            listing.set(Load::Loading);
        }
        let mut asked = self.asked;
        *asked.write() += 1;
        let this = *asked.peek();
        let answer = handle.portal().dm_keys();
        dioxus::core::spawn_forever(async move {
            let answer = answer.await;
            if *self.asked.peek() != this {
                return;
            }
            let mut listing = self.listing;
            match answer {
                Ok(keys) => listing.set(Load::Loaded(Rc::new(keys))),
                Err(e) => listing.set(Load::Failed(format!(
                    "Your private-message keys couldn't be read: {e}."
                ))),
            }
        });
    }

    /// The keys as a write answered them: newer than any read in flight
    fn answered(self, keys: PortalDmKeys) {
        let mut asked = self.asked;
        *asked.write() += 1;
        let mut listing = self.listing;
        listing.set(Load::Loaded(Rc::new(keys)));
    }

    fn nickname(&self, passkey: OperatorPasskeyId) -> String {
        self.passkeys
            .peek()
            .iter()
            .find(|p| p.id == passkey)
            .map_or_else(
                || "A passkey not listed here".to_owned(),
                |p| p.nickname.clone(),
            )
    }

    /// The nickname of copy key `copy`'s passkey in `listing`
    fn holder_name(
        &self,
        listing: &PortalDmKeys,
        copy: OperatorDmCopyKeyId,
    ) -> String {
        match Listed(listing).copy(copy).map(|c| &c.opener) {
            Some(DmCopyOpener::Passkey { passkey, .. }) => {
                self.nickname(*passkey)
            }
            Some(DmCopyOpener::RecoveryWords) => "Recovery words".to_owned(),
            None => "A passkey".to_owned(),
        }
    }

    /// The names of the passkeys holding a listed copy
    fn holder_names(&self, listing: &PortalDmKeys) -> Vec<String> {
        listing
            .copies
            .iter()
            .filter_map(|c| match &c.opener {
                DmCopyOpener::Passkey { passkey, .. } => {
                    Some(self.nickname(*passkey))
                }
                DmCopyOpener::RecoveryWords => None,
            })
            .collect()
    }

    /// A rotation's recipients, one line each: a passkey's nickname and
    /// the day it was added, or the recovery words
    fn recipients(&self, listing: &PortalDmKeys) -> Vec<String> {
        let passkeys = self.passkeys.peek();
        listing
            .copies
            .iter()
            .map(|c| match &c.opener {
                DmCopyOpener::Passkey { passkey, .. } => {
                    match passkeys.iter().find(|p| p.id == *passkey) {
                        Some(p) => format!(
                            "{}, added {}",
                            p.nickname,
                            super::format::date(p.created_at)
                        ),
                        None => "A passkey not listed here".to_owned(),
                    }
                }
                DmCopyOpener::RecoveryWords => "Your recovery words".to_owned(),
            })
            .collect()
    }

    /// A new wait of the change in progress, ending the last one's timer
    fn next_wait(self) -> u64 {
        let mut wait = self.wait;
        *wait.write() += 1;
        *wait.peek()
    }

    /// Whether the change's step `seq` is still in wait `wait`
    fn waiting(&self, seq: u64, wait: u64) -> bool {
        self.current(seq) && *self.wait.peek() == wait
    }

    /// Ends wait `wait` of step `seq` with `words` if it is still that wait
    /// after [`ANSWER_LIMIT`]; a write's (`sent`) reads the keys again
    fn bound(
        self,
        handle: SessionHandle,
        seq: u64,
        wait: u64,
        words: &'static str,
        sent: bool,
    ) {
        let expired = handle.portal().after(ANSWER_LIMIT);
        dioxus::core::spawn_forever(async move {
            expired.await;
            if self.waiting(seq, wait) {
                self.end(words.to_owned(), true);
                if sent {
                    self.read(handle);
                }
            }
        });
    }

    fn say(self, line: String, failed: bool) {
        let mut said = self.said;
        said.set(Some(Said { line, failed }));
    }

    /// Drops the change in progress and its keys, saying nothing
    pub fn drop_held(self) {
        let (mut held, mut step) = (self.held, self.step);
        let mut seq = self.seq;
        *seq.write() += 1;
        if held.peek().is_some() {
            held.set(None);
        }
        if *step.peek() != Step::Idle {
            step.set(Step::Idle);
        }
    }

    /// Ends the change: its key material dropped, the line said
    fn end(self, line: String, failed: bool) {
        self.drop_held();
        self.say(line, failed);
    }

    /// Sets the change in progress, as a new step of it
    fn hold(self, held: Held) -> u64 {
        let mut cell = self.held;
        cell.set(Some(held));
        let mut seq = self.seq;
        *seq.write() += 1;
        *seq.peek()
    }

    /// Whether `seq` is still the change in progress's step
    fn current(&self, seq: u64) -> bool {
        *self.seq.peek() == seq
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
        let (mut unopened, mut said, mut no_prf) =
            (self.unopened, self.said, self.no_prf);
        unopened.set(Vec::new());
        said.set(None);
        no_prf.set(None);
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
        if action == DmKeyAction::Rotate
            && let Some(refusal) =
                keys::rotation_refusal(&listing, &self.passkeys.peek())
        {
            self.say(rotate_refusal_words(refusal).to_owned(), true);
            return;
        }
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
                        Stage::Rotate {
                            keys,
                            public,
                            shown: Vec::new(),
                        },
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

    /// Asks the server for `held`'s tap, checks the answer against what
    /// was asked ([`PortalDmKeyTap::check`]), then waits for the press
    fn start(self, handle: SessionHandle, signed_in: SignedIn, held: Held) {
        let start = held.start;
        let Some(poster) = signed_in.poster().map(|p| p.id) else {
            drop(held);
            return self.end(NO_POSTER.to_owned(), true);
        };
        let seq = self.hold(held);
        let mut step = self.step;
        step.set(Step::Busy {
            what: "Asking Agora for the passkey tap…",
            cancel: true,
        });
        let asking = self.next_wait();
        self.bound(handle, seq, asking, ASK_TIMED_OUT, false);
        let answer = handle.portal().dm_key_start(signed_in.portal(), &start);
        let operator = signed_in.operator().id;
        dioxus::core::spawn_forever(async move {
            let answer = answer.await;
            if !self.waiting(seq, asking) {
                return;
            }
            let tap = match answer {
                Ok(tap) => tap,
                Err(e) => {
                    handle.note_write_error(&signed_in, &e);
                    return self.end(refusal(&e, false), true);
                }
            };
            let checked = tap.check(&start, operator, poster);
            if let Err(cause) = checked {
                tracing::error!(
                    purpose = ?start.purpose(),
                    cause = %cause,
                    "refused a DM-key tap: it is for another change"
                );
                return self.end(TAP_MISMATCH.to_owned(), true);
            }
            let timeout = tap_timeout(tap.tap());
            let mut cell = self.held;
            let (button, note, lines) = {
                let mut held = cell.write();
                let Some(held) = held.as_mut() else {
                    return;
                };
                held.tap = Some(tap);
                // A rotation's recipients, as the tap step shows them
                if let (Stage::Rotate { shown, .. }, Load::Loaded(listing)) =
                    (&mut held.stage, &*self.listing.peek())
                {
                    *shown = recipient_set(listing);
                }
                self.tap_words(&held.stage)
            };
            let tapping = self.next_wait();
            let mut step = self.step;
            step.set(Step::Tap {
                button,
                note,
                lines,
            });
            // The prompt's own time: a tap step left open past it holds
            // nothing
            let expired = handle.portal().after(timeout);
            dioxus::core::spawn_forever(async move {
                expired.await;
                if self.waiting(seq, tapping) {
                    self.end(TIMED_OUT.to_owned(), true);
                }
            });
        });
    }

    fn tap_words(&self, stage: &Stage) -> (String, String, Vec<String>) {
        let listing = match &*self.listing.peek() {
            Load::Loaded(l) => Some(l.clone()),
            _ => None,
        };
        let name_of = |copy| match &listing {
            Some(l) => self.holder_name(l, copy),
            None => "A passkey".into(),
        };
        match stage {
            Stage::New { .. } => (
                "Tap a passkey to make the key".into(),
                "The passkey you tap is given the first copy.".into(),
                Vec::new(),
            ),
            Stage::Rotate { .. } => (
                "Tap a passkey that holds a copy".into(),
                "The new key will be given to these, and the page can't \
                 check the other passkeys' new copies:"
                    .into(),
                listing
                    .as_ref()
                    .map(|l| self.recipients(l))
                    .unwrap_or_default(),
            ),
            Stage::Remove { copy } => (
                format!("Tap {} to remove its copy", name_of(*copy)),
                "Only a passkey's own tap removes its copy.".into(),
                Vec::new(),
            ),
            Stage::GiveOwn { passkey } => (
                format!("Tap {}", self.nickname(*passkey)),
                "First its own tap, then a passkey that holds a copy \
                 approves."
                    .into(),
                Vec::new(),
            ),
            Stage::FillOwn { copy } => (
                format!("Tap {}", name_of(*copy)),
                "First its own tap, then a passkey that holds a copy \
                 approves."
                    .into(),
                Vec::new(),
            ),
            Stage::Approve(approval) => {
                let holders: Vec<String> = listing
                    .as_ref()
                    .map(|l| {
                        l.copies
                            .iter()
                            .filter(|c| c.id != approval.copy)
                            .filter_map(|c| match &c.opener {
                                DmCopyOpener::Passkey { passkey, .. } => {
                                    Some(self.nickname(*passkey))
                                }
                                DmCopyOpener::RecoveryWords => None,
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let holder = match holders.as_slice() {
                    [one] => one.clone(),
                    _ => "a passkey that holds a copy".to_owned(),
                };
                (
                    format!(
                        "Tap {holder} to approve giving {} a copy",
                        approval.name
                    ),
                    "Its tap approves, and opens the key to copy.".into(),
                    Vec::new(),
                )
            }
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
        let seq = *self.seq.peek();
        // The prompt has its own timeout: no timer of ours ends it
        self.next_wait();
        let answer = handle.portal().passkey(&options);
        let mut step = self.step;
        step.set(Step::Busy {
            what: "Waiting for your passkey…",
            cancel: false,
        });
        dioxus::core::spawn_forever(async move {
            let answer = answer.await;
            if self.current(seq) {
                self.tapped(handle, answer);
            }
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
        let salt = offered_salt(tap.tap(), &answer.credential);
        match (stage, &tap) {
            (
                Stage::New { keys, public },
                PortalDmKeyTap::Create { key, copy, .. }
                | PortalDmKeyTap::Reset { key, copy, .. },
            ) => {
                let (key, copy) = (*key, *copy);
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
                    Some(public),
                    DmKeyWrite::Create(PortalDmKeyCreateRequest {
                        action_id,
                        copy_public,
                        wrap,
                        assertion: answer.assertion,
                    }),
                    Done::Created {
                        made: Made {
                            copy,
                            public: copy_public,
                            salt,
                        },
                        reset,
                    },
                );
            }
            (
                Stage::Rotate {
                    keys,
                    public,
                    shown,
                },
                PortalDmKeyTap::Rotate { key, .. },
            ) => {
                let key = *key;
                // The recipients are the ones the tap step showed
                if recipient_set(&listing) != shown {
                    drop(keys);
                    return self.end(ROTATE_CHANGED.to_owned(), true);
                }
                // Checked again on the listing as it is now
                if let Some(refusal) =
                    keys::rotation_refusal(&listing, &self.passkeys.peek())
                {
                    drop(keys);
                    return self
                        .end(rotate_refusal_words(refusal).to_owned(), true);
                }
                // The tapping holder's own new copy is checked when Agora
                // offers the holders' salts and the tap gave its PRF
                // output; rotation itself needs no PRF, so without either it
                // goes unchecked, and says so. The branch without salts goes
                // with agora's rotate start offering each holder's stored
                // PRF salt (`Salts::Stored`, per credential)
                let checked = if let (true, Some(prf)) =
                    (asks_prf(tap.tap()), answer.prf)
                {
                    let Some(holder) =
                        Listed(&listing).copy_by_credential(&answer.credential)
                    else {
                        return self.end(NOT_A_HOLDER_HERE.to_owned(), true);
                    };
                    let (secret, holder_public) =
                        keys::copy_key(&prf, holder.id);
                    drop(prf);
                    if holder_public != holder.x25519_public {
                        let name = self.holder_name(&listing, holder.id);
                        return self.end(holder_differs(&name), true);
                    }
                    Some((holder.id, secret))
                } else {
                    None
                };
                let wraps: Result<Vec<_>, WrapCheck> = listing
                    .copies
                    .iter()
                    .map(|c| match &checked {
                        Some((id, secret)) if *id == c.id => {
                            keys::checked_wrap(
                                &keys,
                                &public,
                                key,
                                c.id,
                                &c.x25519_public,
                                secret,
                            )
                        }
                        _ => keys::unchecked_wrap(
                            &keys,
                            key,
                            c.id,
                            &c.x25519_public,
                        ),
                    })
                    .collect();
                drop(keys);
                let checked_name =
                    checked.map(|(id, _secret)| self.holder_name(&listing, id));
                let wraps = match wraps {
                    Ok(wraps) => wraps,
                    Err(e) => return self.end(check_failed(&e), true),
                };
                self.write(
                    handle,
                    signed_in,
                    Some(public),
                    DmKeyWrite::Rotate(PortalDmKeyRotateRequest {
                        action_id,
                        wraps,
                        assertion: answer.assertion,
                    }),
                    Done::Rotated {
                        checked: checked_name,
                    },
                );
            }
            (Stage::Remove { copy }, PortalDmKeyTap::RemoveCopy { .. }) => {
                let name = self.holder_name(&listing, copy);
                self.write(
                    handle,
                    signed_in,
                    None,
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
                let copy = *copy;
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
                    Approval {
                        add: true,
                        copy,
                        copy_public,
                        salt,
                        name: self.nickname(passkey),
                        secret,
                        own: answer.assertion,
                    },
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
                    Approval {
                        add: false,
                        copy,
                        copy_public,
                        salt,
                        name,
                        secret,
                        own: answer.assertion,
                    },
                );
            }
            (Stage::Approve(approval), PortalDmKeyTap::ApproveCopy { .. }) => {
                self.approved(
                    handle, signed_in, &listing, action_id, approval, answer,
                )
            }
            _ => self.end(TAP_MISMATCH.to_owned(), true),
        }
    }

    /// A passkey whose tap gave no PRF output: said on its row until the
    /// next change starts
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
                Some(DmCopyOpener::Passkey { passkey, .. }) => Some(*passkey),
                _ => None,
            }
        });
        self.end(NO_PRF.to_owned(), true);
        let mut no_prf = self.no_prf;
        no_prf.set(passkey);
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
    fn approve(
        self,
        handle: SessionHandle,
        signed_in: SignedIn,
        action_id: OperatorActionId,
        approval: Approval,
    ) {
        self.start(
            handle,
            signed_in,
            Held {
                action_id,
                start: PortalDmKeyStart::ApproveCopy {
                    copy: approval.copy,
                    copy_public: approval.copy_public,
                },
                tap: None,
                stage: Stage::Approve(approval),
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
            return self.end(holder_differs(&holder_name), true);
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
                    Err(e) => {
                        let mut unopened = self.unopened;
                        unopened.write().extend(bad);
                        return self.end(check_failed(&e), true);
                    }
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
                    "{n} of {holder_name}'s keys {} (listed below), so \
                     nothing was sent. Nothing was changed.",
                    if n == 1 { "doesn't open" } else { "don't open" },
                ),
                true,
            );
        }
        let Approval {
            add,
            copy,
            copy_public,
            salt,
            name,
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
            None,
            request,
            Done::Given {
                made: add.then_some(Made {
                    copy,
                    public: copy_public,
                    salt,
                }),
                name,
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
        live: Option<DmKeyPublic>,
        request: DmKeyWrite,
        done: Done,
    ) {
        let mut step = self.step;
        step.set(Step::Busy {
            what: "Sending…",
            cancel: false,
        });
        let seq = *self.seq.peek();
        let sending = self.next_wait();
        self.bound(handle, seq, sending, SEND_TIMED_OUT, true);
        let answer = handle.portal().dm_key_write(signed_in.portal(), &request);
        dioxus::core::spawn_forever(async move {
            let answer = answer.await;
            if !self.current(seq) {
                return;
            }
            match answer {
                Ok(keys) => {
                    let (line, failed) =
                        if stored_as_sent(&request, live, &keys) {
                            done.line(&self, &keys)
                        } else {
                            (STORED_OTHER.to_owned(), true)
                        };
                    self.answered(keys);
                    self.end(line, failed);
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

/// A rotation's recipients in `listing`, by copy key and public key,
/// sorted
fn recipient_set(
    listing: &PortalDmKeys,
) -> Vec<(OperatorDmCopyKeyId, PublicKeyHex)> {
    let mut set: Vec<_> = listing
        .copies
        .iter()
        .map(|c| (c.id, c.x25519_public))
        .collect();
    set.sort_by_key(|(id, _)| *id);
    set
}

/// Agora's answer to `request` holds what the page sent: every wrap byte
/// for byte, and the new live generation's public keys (`live`) when the
/// change made one
fn stored_as_sent(
    request: &DmKeyWrite,
    live: Option<DmKeyPublic>,
    keys: &PortalDmKeys,
) -> bool {
    let wraps: &[crate::operator::DmKeyWrap] = match request {
        DmKeyWrite::Create(r) => std::slice::from_ref(&r.wrap),
        DmKeyWrite::AddCopy(r) => &r.wraps,
        DmKeyWrite::Fill(r) => &r.wraps,
        DmKeyWrite::Rotate(r) => &r.wraps,
        DmKeyWrite::Remove(_) => &[],
    };
    let live_ok = match live {
        Some(public) => Listed(keys).live().is_some_and(|g| g.public == public),
        None => true,
    };
    live_ok && wraps.iter().all(|w| keys.wraps.contains(w))
}

/// A copy key this page made: what Agora must list for it afterwards
struct Made {
    copy: OperatorDmCopyKeyId,
    public: PublicKeyHex,
    salt: Option<PrfSalt>,
}

impl Made {
    /// Agora lists it with the public key and PRF salt this page used
    fn listed_as_made(&self, keys: &PortalDmKeys) -> bool {
        match (Listed(keys).copy(self.copy), self.salt) {
            (
                Some(DmCopyKey {
                    opener: DmCopyOpener::Passkey { prf_salt, .. },
                    x25519_public,
                    ..
                }),
                Some(salt),
            ) => *x25519_public == self.public && *prf_salt == salt,
            _ => false,
        }
    }
}

/// What a change did, said once its answer came
enum Done {
    Created {
        made: Made,
        reset: bool,
    },
    Rotated {
        /// The tapping holder whose new copy the page checked
        checked: Option<String>,
    },
    Removed {
        name: String,
    },
    Given {
        made: Option<Made>,
        name: String,
        add: bool,
        given: usize,
        left: usize,
    },
}

impl Done {
    /// The line, and whether it is a failure
    fn line(&self, store: &DmKeyStore, keys: &PortalDmKeys) -> (String, bool) {
        let made = match self {
            Self::Created { made, .. } => Some(made),
            Self::Given { made, .. } => made.as_ref(),
            _ => None,
        };
        if let Some(made) = made
            && !made.listed_as_made(keys)
        {
            return (COPY_MAY_NOT_OPEN.to_owned(), true);
        }
        let line = match self {
            Self::Created { made, reset: false } => format!(
                "Private messages are set up: {} was given a copy of the key.",
                store.holder_name(keys, made.copy)
            ),
            Self::Created { made, reset: true } => format!(
                "The key was reset: a new key for new messages, and {} was \
                 given a copy.",
                store.holder_name(keys, made.copy)
            ),
            Self::Rotated {
                checked: Some(name),
            } => format!(
                "The key was replaced: the passkeys listed were given the new \
                 key. {name}'s new copy was checked here; the others' can't \
                 be."
            ),
            Self::Rotated { checked: None } => "The key was replaced: the \
                 passkeys listed were given the new key. None of the new \
                 copies could be checked here."
                .to_owned(),
            Self::Removed { name } => format!("{name}'s copy was removed."),
            Self::Given {
                name,
                add,
                given,
                left,
                ..
            } => {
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
        };
        (line, false)
    }
}

fn check_failed(e: &WrapCheck) -> String {
    format!(
        "The page's own check of the copy it made failed ({e}), so it sent \
         nothing. Nothing was changed."
    )
}

fn holder_differs(name: &str) -> String {
    format!(
        "{name}'s answer doesn't give the copy key Agora lists for it, so \
         none of its copy could be opened. Nothing was changed."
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
        Session::Failed(e) => format!(
            "Agora couldn't say who is signed in ({e}). Nothing was changed."
        ),
    }
}

// ---------------------------------------------------------------------------
// What is drawn
// ---------------------------------------------------------------------------

/// Follows the session in `store`, and drops the change in progress (its
/// keys with it) when the component goes. A hook
fn use_follow_session(store: DmKeyStore, session: Option<SessionHandle>) {
    use_effect(move || {
        if let Some(handle) = session {
            // Subscribes to the session
            let _ = handle.get();
            store.session_is(handle);
        }
    });
    use_drop(move || store.drop_held());
}

/// The Security page's DM-key island: a line per passkey, the change in
/// progress and the actions on the key as a whole. Draws nothing until the
/// keys are read, which is after mount, for an operator with a poster.
/// The root ([`ROOT_ID`]), drawn by [`render`] on the server
#[allow(non_snake_case)]
pub fn DmKeysIsland(page: DmKeysPage) -> Element {
    let store = use_dm_key_store();
    store.set_page(&page);
    // Mounted in the Security page: its buttons and warnings
    style::provide(Skin::OperatorPage);
    let session = try_use_session();
    use_follow_session(store, session);
    #[cfg(all(test, feature = "dioxus-ssr"))]
    tests::register(store);
    // The session's lines only after mount: the server draws none, and
    // the first render is the server's
    let mut mounted = use_signal(|| false);
    use_effect(move || mounted.set(true));
    rsx! {
        section { class: "ui-dm-keys",
            h2 { "{HEADING}" }
            if let Some(handle) = session
                && mounted()
            {
                SessionLines { store, handle }
            }
        }
    }
}

/// What the panel says for each state of the session: the keys for an
/// operator with a poster (and why it can't change them, when it can't),
/// a line otherwise, with the site's passkey check, sign-in or "Try again"
#[component]
fn SessionLines(store: DmKeyStore, handle: SessionHandle) -> Element {
    let skin = use_skin();
    match handle.get() {
        Session::SignedIn(s) if s.poster().is_none() => rsx! {
            p { class: skin.quiet(), "{NO_POSTER}" }
        },
        Session::SignedIn(s) => {
            let blocked = (!s.can_write()).then(|| match s.suspension() {
                Some(ban) => {
                    use super::session::BanInfoExt;
                    format!(
                        "{}. Your private-message key can't be changed while \
                         it lasts.",
                        ban.human_summary()
                    )
                }
                None => {
                    "Your private-message key can't be changed now.".to_owned()
                }
            });
            rsx! {
                if let Some(why) = blocked {
                    p { class: skin.warning(), role: "status", "{why}" }
                }
                DmKeysBody { store, handle }
            }
        }
        Session::SignedOut => {
            let href =
                super::session::sign_in_href(handle.portal().here().as_deref());
            rsx! {
                p { class: skin.quiet(),
                    "{SIGNED_OUT} "
                    a { href: "{href}", "Sign in" }
                    " to manage your private-message key."
                }
            }
        }
        Session::Loading => rsx! {
            p { class: skin.quiet(), "Checking who is signed in…" }
        },
        // Signed out at the window's end: sign in, not a tap
        Session::CheckNeeded(Some(crate::operator::NoWindow::Ended {
            ended: crate::enums::CheckWindowEnd::SignedOut,
        })) => {
            let href =
                super::session::sign_in_href(handle.portal().here().as_deref());
            rsx! {
                p { class: skin.quiet(),
                    "{SIGNED_OUT} "
                    a { href: "{href}", "Sign in" }
                    " to manage your private-message key."
                }
            }
        }
        // The site's passkey check in place, under this page's own line
        Session::CheckNeeded(_) => rsx! {
            p { class: skin.quiet(), "{CHECK_LINE}" }
            super::session::WindowCheck {}
        },
        Session::Failed(e) => rsx! {
            p { class: skin.error(),
                "Agora couldn't be reached ({e}), so your private-message key can't be shown. "
                button {
                    class: skin.button(),
                    r#type: "button",
                    onclick: move |_| handle.refresh(),
                    "Try again"
                }
            }
        },
    }
}

/// A passkey row's button
enum RowAction {
    Do(&'static str, DmKeyAction),
    Remove(OperatorDmCopyKeyId),
    /// [`REMOVE`], disabled, and why ([`LAST_COPY`] or
    /// [`LAST_IN_EFFECT`]) beside it
    LastCopy(&'static str),
}

#[component]
fn DmKeysBody(store: DmKeyStore, handle: SessionHandle) -> Element {
    let skin = use_skin();
    let listing = match store.listing() {
        Load::NotAsked | Load::Loading => {
            return rsx! {
                p { class: skin.quiet(), "{LOADING}" }
                ChangeArea { store, handle }
            };
        }
        Load::Failed(why) => {
            return rsx! {
                p { class: skin.error(), "{why}" }
                button {
                    class: skin.button(),
                    r#type: "button",
                    onclick: move |_| store.read(handle),
                    "Try again"
                }
            };
        }
        Load::Loaded(listing) => listing,
    };
    let passkeys = store.passkeys.read().clone();
    let no_prf = *store.no_prf.read();
    let busy = store.step() != Step::Idle;
    let can_write = writer(&handle).is_some();
    let listed = Listed(&listing);
    let live = listed.live().cloned();
    let holders = store.holder_names(&listing);
    let may_give = live.is_some() && !holders.is_empty();
    let just_added = *store.just_added.read();
    let skipped = *store.skipped.read();
    let words: Vec<String> = listing
        .copies
        .iter()
        .filter(|c| matches!(c.opener, DmCopyOpener::RecoveryWords))
        .map(|c| c.id.to_string())
        .collect();
    let warning = skin.warning();
    // The server refuses to remove the only copy a passkey in effect holds
    let last_copy = match keys::in_effect_holders(&listing, &passkeys) {
        1 if holders.len() == 1 && words.is_empty() => Some(LAST_COPY),
        1 => Some(LAST_IN_EFFECT),
        _ => None,
    };
    let rows = passkeys.iter().map(|p| {
        let state = CopyState::of(p, &listing);
        let line = state_line(&state);
        let id = p.id;
        let offer_now = just_added == Some(id)
            && !skipped
            && state == CopyState::NotGiven
            && may_give;
        let no_prf_note = no_prf == Some(id) && state == CopyState::NotGiven;
        let action = match state {
            CopyState::Given { copy, missing } if missing > 0 => Some(
                RowAction::Do("Give it the missing keys", DmKeyAction::Fill(copy)),
            ),
            CopyState::Given { .. } if let Some(why) = last_copy => {
                Some(RowAction::LastCopy(why))
            }
            CopyState::Given { copy, .. } => Some(RowAction::Remove(copy)),
            CopyState::NotGiven if may_give && !offer_now => Some(
                RowAction::Do("Give it a copy", DmKeyAction::Give(id)),
            ),
            _ => None,
        };
        let disabled = busy || !can_write;
        rsx! {
            li { key: "{id}", class: "ui-dm-key-row",
                strong { "{p.nickname}" }
                " "
                span { "{line}" }
                if no_prf_note {
                    " "
                    span { class: skin.quiet(), "{NO_PRF_ROW}" }
                }
                match action {
                    Some(RowAction::Do(label, action)) => rsx! {
                        " "
                        button {
                            class: skin.button(),
                            r#type: "button",
                            disabled,
                            onclick: move |_| store.begin(handle, action),
                            "{label}"
                        }
                    },
                    Some(RowAction::Remove(copy)) => rsx! {
                        " "
                        button {
                            class: skin.danger(),
                            r#type: "button",
                            disabled,
                            onclick: move |_| store.begin(handle, DmKeyAction::Remove(copy)),
                            "{REMOVE}"
                        }
                    },
                    // Shown, so the reader sees why not: a disabled button
                    // gets no pointer events, so the title is its wrapper's
                    Some(RowAction::LastCopy(why)) => rsx! {
                        " "
                        span { class: "ui-dm-key-remove", title: why,
                            button {
                                class: skin.danger(),
                                r#type: "button",
                                disabled: true,
                                aria_describedby: LAST_COPY_ID,
                                "{REMOVE}"
                            }
                        }
                        " "
                        span { id: LAST_COPY_ID, class: skin.quiet(), "{why}" }
                    },
                    None => rsx! {},
                }
                if offer_now {
                    div { class: "ui-dm-key-offer",
                        p {
                            "Let this passkey open private messages? It takes its own tap, then one by a passkey that holds a copy."
                        }
                        button {
                            class: skin.button(),
                            r#type: "button",
                            disabled,
                            onclick: move |_| store.begin(handle, DmKeyAction::Give(id)),
                            "Give it a copy"
                        }
                        " "
                        button {
                            class: skin.button(),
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
    let unshown: Vec<String> = keys::unshown(&listing, &passkeys)
        .into_iter()
        .map(|c| c.id.to_string())
        .collect();
    let refusal = keys::rotation_refusal(&listing, &passkeys);
    let due = live.as_ref().and_then(|g| g.rotation_due_at).is_some();
    let rotate = keys::may_rotate(&listing);
    let reset = keys::may_reset(&listing, &passkeys);
    let unopened = store.unopened();
    rsx! {
        if listing.keys.is_empty() {
            SetUpPrompt { store, handle }
        }
        ul { class: "ui-dm-key-rows",
            {rows}
            for id in unshown.iter().cloned() {
                li { key: "{id}", class: "ui-dm-key-row {warning}",
                    span { role: "status", "{UNSHOWN_PASSKEY}" }
                }
            }
            for id in words.iter().cloned() {
                li { key: "{id}", class: "ui-dm-key-row {warning}",
                    span { role: "status", "{UNSHOWN_WORDS}" }
                }
            }
        }
        if holders.len() == 1 {
            p { class: skin.warning(), role: "status", "{one_copy_warning(&holders[0])}" }
        }
        if due && (rotate || reset) {
            p { class: skin.warning(), role: "status", "{DUE}" }
        }
        if due && !rotate && !reset {
            p { class: skin.warning(), role: "status",
                if words.is_empty() { "{DUE_WAITING}" } else { "{DUE_WORDS}" }
            }
        }
        for line in unopened {
            p { class: skin.error(), "{line}" }
        }
        if rotate || reset {
            div { class: "ui-dm-key-whole",
                if rotate {
                    p { "{ROTATE_SAYS}" }
                    if let Some(refusal) = refusal {
                        p { class: skin.warning(), role: "status",
                            "{rotate_refusal_words(refusal)}"
                        }
                    }
                    button {
                        class: skin.button(),
                        r#type: "button",
                        disabled: busy || !can_write,
                        onclick: move |_| store.begin(handle, DmKeyAction::Rotate),
                        "Replace the key"
                    }
                }
                if reset {
                    p { "{RESET_SAYS}" }
                    button {
                        class: skin.danger(),
                        r#type: "button",
                        disabled: busy || !can_write,
                        onclick: move |_| store.begin(handle, DmKeyAction::Reset),
                        "Reset the key"
                    }
                }
            }
        }
        ChangeArea { store, handle }
        p { class: skin.quiet(), "{HOLDS_NOTHING}" }
    }
}

/// The change in progress, and the last one's outcome
#[component]
fn ChangeArea(store: DmKeyStore, handle: SessionHandle) -> Element {
    let skin = use_skin();
    let step = store.step();
    let said = store.said();
    rsx! {
        match step {
            Step::Idle => rsx! {},
            Step::Busy { what, cancel } => rsx! {
                p { class: skin.quiet(),
                    "{what}"
                    if cancel {
                        " "
                        button {
                            class: skin.button(),
                            r#type: "button",
                            onclick: move |_| store.cancel(),
                            "Cancel"
                        }
                    }
                }
            },
            Step::Tap { button, note, lines } => rsx! {
                div { class: "ui-dm-key-tap",
                    p { "{note}" }
                    if !lines.is_empty() {
                        ul {
                            for line in lines {
                                li { "{line}" }
                            }
                        }
                    }
                    button {
                        class: skin.primary(),
                        r#type: "button",
                        onclick: move |_| store.press(handle),
                        "{button}"
                    }
                    " "
                    button {
                        class: skin.button(),
                        r#type: "button",
                        onclick: move |_| store.cancel(),
                        "Cancel"
                    }
                }
            },
        }
        if let Some(said) = said {
            p {
                class: if said.failed { skin.error() } else { skin.notice() },
                "{said.line}"
            }
        }
    }
}

#[component]
fn SetUpPrompt(store: DmKeyStore, handle: SessionHandle) -> Element {
    let skin = use_skin();
    let busy = store.step() != Step::Idle;
    let can_write = writer(&handle).is_some();
    rsx! {
        div { class: "ui-dm-key-setup",
            p { "{SET_UP_LEDE}" }
            button {
                class: skin.primary(),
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
    use_follow_session(store, session);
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
