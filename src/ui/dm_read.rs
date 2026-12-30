//! Reading the operator poster's end-to-end encrypted (sealed) messages in
//! the Inbox (agora `docs/design-operator-posting.md`, Track B, build step
//! B4: "Unlock, once per page load and per window" and "The read path").
//!
//! **Unlocking is one passkey tap, and no server ceremony.** The page builds
//! the prompt itself from the poster's DM-key listing
//! ([`super::dm_key::DmKeyStore`]'s, the one read the Security page also
//! uses): a challenge drawn here, `allowCredentials` for the passkeys whose
//! copy keys are listed, `userVerification: "required"`, and each one's
//! stored PRF salt in `evalByCredential`. Nothing of the key or the
//! messages is sent to Agora and nothing is logged, because reading isn't;
//! the page asks Agora only when the passkey check ends (the window's
//! status, at unlock and when the page is shown again). The listing is read
//! again after the tap, and the tap is opened against it. The answer is
//! refused unless the person was verified and the passkey gave a PRF
//! output ([`super::dm_key::ceremony::read`]).
//!
//! **Unless the key wants replacing** ([`renew`]): then the prompt is one
//! Agora gave for a new key, with the same passkeys and salts, and the same
//! tap also approves it.
//!
//! **Each row names the key it was sealed to** ([`MessageSummary::sealed_to`],
//! recorded by Agora when it was sent: agora's B6), so the listing words
//! every row exactly, locked or not ([`locked_line`]): a row sealed to a key
//! no passkey copy of the operator's has a wrap of says so, by that key's
//! date and id; a row that names no key was sealed before Agora recorded
//! one, to the account's earlier key, and says that. Unlock is offered
//! whenever some row names a key a passkey copy has a wrap of.
//!
//! **What the tap opens.** The PRF output gives the copy key's secret
//! ([`keys::copy_key`]), which must give the public key Agora lists for
//! that copy; it opens only the X25519 part of the copy's wrap of each
//! generation (the Ed25519 seed stays wrapped: reading needs no signing;
//! it is B5's), and each opened key is checked against the generation's
//! public key ([`keys::open_x25519`]) and only then handed to the browser
//! to hold non-extractable
//! ([`Portal::hold_x25519`](super::session::Portal::hold_x25519)). A wrap
//! that doesn't open or check is said by generation, never skipped.
//!
//! **What is held, and for how long.** In wasm: the PRF output, the copy
//! secret and each opened generation, only between the tap's answer and the
//! hand-over, all zeroized on drop. In the browser: one non-extractable
//! X25519 handle per generation ([`HeldX25519`]), in [`DmReadStore`]'s
//! `held`, with the texts it opened (the store's own copy is zeroized when
//! dropped; the copies the page drew of them are the browser's, and are
//! not). Both are dropped when the person
//! presses "Lock"; when the page's session stops being this operator's
//! signed-in session with this poster (another account, signed out, the
//! check window lapsed, a session Agora couldn't confirm); when the
//! window's absolute end
//! ([`CheckWindowStatus::expires_at`](crate::operator::CheckWindowStatus))
//! passes, by the browser's clock too (set at unlock from the server's and
//! checked when the page is shown again, so sleep or the back-forward cache
//! can't outlast it); when the page is shown again and Agora can't say the
//! window is open; and when the panel goes (another page). A drop that
//! doesn't clear is its own state ([`Lock::Dropping`]): nothing opens,
//! Unlock isn't offered, the page says so with "Try again" and retries by
//! itself every [`DROP_RETRY`] until it clears, then says what the drop's
//! caller would have. Nothing is written to
//! browser storage. Every wait with keys held is bounded and has its own
//! token: the hand-over ([`OPEN_LIMIT`]), each pass over the listed
//! messages ([`OPEN_LIMIT`]), the window's end; a timer ends only the wait
//! it was started for.
//!
//! **Opening a message** ([`crate::responses::MessageSummary::sealed`], the
//! envelope's one copy): the browser does the X25519 with the wrap's
//! ephemeral key ([`HeldX25519::agree`]); agentkit's envelope does the rest
//! ([`crate::envelope::unwrap_key_from_shared`], then
//! [`crate::responses::SealedRow::open`]: the decryption and the sender's
//! inner signature), with the one held key the row names and no other; a
//! row whose key isn't held here says which key it was sealed to. A failure
//! is said on the row, and no part of its text is shown. An opened text is drawn through [`Markdown`], as every
//! other message is.

mod renew;
#[cfg(all(test, feature = "dioxus-ssr"))]
mod tests;

pub use renew::{RENEW_ASK, RENEW_ASKING_FOR, RenewalSaid, same_prompt};

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use std::time::Duration;

use dioxus::prelude::*;
use futures::future::LocalBoxFuture;
/// Re-exported for the browser's [`HeldX25519`]: its agreement's result
pub use zeroize::Zeroizing;

use super::compose::put;
use super::dm_key::{
    ceremony, keys,
    keys::{Listed, WrapCheck},
    use_dm_key_store,
};
use super::icon::{Glyph, Icon};
use super::inbox::{InboxStore, Load, Owner, owner_of};
use super::markdown::Markdown;
use super::session::{Session, SessionHandle};
use crate::envelope::{EncryptionPublicKey, EnvelopeError};
use crate::ids::{MessageId, OperatorDmKeyId};
use crate::operator::{DmCopyOpener, DmKeyGeneration, PortalDmKeys};
use crate::responses::{InboxResponse, MessageSummary};

/// A generation's X25519 private key as the browser holds it:
/// non-extractable, used only for the key agreement
pub trait HeldX25519 {
    /// X25519(this key, `public`): WebCrypto's `deriveBits` with `{name:
    /// "X25519", public}`, 256 bits. The implementation clears its own
    /// copy of the result once it has handed it over
    fn agree(
        &self,
        public: &EncryptionPublicKey,
    ) -> LocalBoxFuture<'static, Result<Zeroizing<[u8; 32]>, String>>;
}

/// The live generation's Ed25519 private key as the browser holds it:
/// non-extractable, used only to sign inside a sealed message (Track B,
/// B5)
pub trait HeldEd25519 {
    /// Ed25519(this key, `message`): WebCrypto's `sign` with `{name:
    /// "Ed25519"}`, 64 bytes
    fn sign(
        &self,
        message: &[u8],
    ) -> LocalBoxFuture<'static, Result<[u8; 64], String>>;
}

/// Why the browser wouldn't hold a key
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyRefused {
    /// This browser has no X25519 in WebCrypto (or no WebCrypto)
    #[error("this browser can't hold an X25519 key: {0}")]
    Unsupported(String),
    /// It has, and refused this key
    #[error("the browser refused the key: {0}")]
    Failed(String),
}

// ---------------------------------------------------------------------------
// The words
// ---------------------------------------------------------------------------

pub const HEADING: &str = "End-to-end encrypted messages";
pub const LOADING: &str = "Reading your private-message keys…";
pub const NO_KEY: &str = "Private messages aren't set up for your poster, so \
     no key of yours can open these here.";
pub const NO_COPY: &str = "No passkey of yours in effect is enabled for \
     encrypted messages, so these can't be opened here.";
pub const SECURITY_LINK: &str =
    "Your private-message key, on the Security page";
/// The same page, for its passkeys and its sessions
pub const SECURITY_AND_SESSIONS: &str = "Security and sessions";
/// The Security page, where the key is set up and copies are given
pub const SECURITY_PATH: &str = "/agora/account/security";
/// The page that explains private messages, linked from [`UNLOCKING`]'s fold
pub const HOW_PATH: &str = "/agora/private-messages";
pub const HOW_LINK: &str = "How private messages work";
/// Its part on what a replaced key means for friends
pub const FRIENDS_PATH: &str = "/agora/private-messages#friends";
pub const FRIENDS_LINK: &str = "What this means for your friends";
pub const LOCKED_LEDE: &str = "Unlock them with your passkey: your \
     private-message key is opened in this browser and held only while this \
     page is open and your passkey check lasts. Nothing of your key or your \
     messages is sent to Agora, and nothing is stored in this browser; the \
     page asks Agora when your passkey check ends.";
/// Sealed rows listed, none of which a key of the operator's opens here
pub const NONE_OPENABLE: &str = "None of them can be opened with your \
     passkeys: each says which key it was sealed to.";
pub const COPY_SHARED: &str = "Agora lists two copies of your key for the \
     passkey you tapped, which it should never do, so the page opened \
     nothing. Reload the page; if this stays, contact Agora's support.";
pub const KEYS_CHANGED: &str = "Your private-message keys changed while the \
     prompt was open, so nothing was unlocked: try again.";
pub const SHOWN_UNREACHABLE: &str = "Agora couldn't be reached when this page \
     was shown again, so your private-message keys were dropped from it. \
     Unlock again once it answers.";
pub const READ_TIMED_OUT: &str = "Agora didn't answer in time, so nothing \
     was unlocked: try again.";
pub const DROP_FAILED: &str = "This page couldn't clear your \
     private-message keys or the messages they opened just now. It is trying \
     again; close this tab to be sure they are gone.";
/// [`DROP_FAILED`] where the page has no timer to retry with
pub const DROP_FAILED_PRESS: &str = "This page couldn't clear your \
     private-message keys or the messages they opened just now. Press Try \
     again; close this tab to be sure they are gone.";
pub const TRY_AGAIN: &str = "Try again";
/// Two passkey copies listed for one credential, said before any press
pub const COPY_SHARED_LISTED: &str = "Agora lists two copies of your key for \
     one passkey, which it should never do, so the page won't unlock. Reload \
     the page; if this stays, contact Agora's support.";
pub const LEFT_LIST: &str = "Your private-message keys were dropped when the \
     inbox's list went away. Unlock again to read or send end-to-end \
     encrypted messages.";
/// The badge on a sealed row's top line, outside its body
pub const BADGE: &str = "End-to-end encrypted";
pub const BADGE_OPENED: &str = "End-to-end encrypted, opened here";
/// What folds [`LOCKED_LEDE`] away
pub const UNLOCKING: &str = "What unlocking does";
/// What folds [`unlocked_line`] away, while unlocked
pub const UNLOCKED: &str = "Unlocked in this page";
pub const UNLOCK: &str = "Unlock private messages";
pub const ASKING: &str = "Waiting for your passkey…";
pub const OPENING: &str = "Opening your keys…";
pub const LOCK: &str = "Lock";
pub const LOCKED_BY_YOU: &str = "Locked: the keys were dropped from this page.";
pub const NOT_VERIFIED: &str = "Your passkey didn't verify you (a PIN or \
     biometric), so its answer can't open your private messages. Nothing was \
     unlocked.";
pub const NO_PRF: &str = "That passkey gave no PRF output in this browser, so \
     it can't open your private messages here. Nothing was unlocked. Try \
     another passkey of yours, or another browser.";
pub const NOT_A_HOLDER: &str = "The passkey you tapped isn't enabled for \
     encrypted messages. Nothing was unlocked.";
pub const COPY_DIFFERS: &str = "Your passkey's answer doesn't give the copy key \
     Agora lists for it, so nothing could be opened. Nothing was unlocked.";
pub const NONE_OPENED: &str = "None of your passkey's copies of your keys \
     opened (listed below). Nothing was unlocked.";
pub const NO_X25519: &str = "This browser can't hold your private-message key \
     (it has no X25519 in WebCrypto), so sealed messages can't be opened \
     here. Nothing was unlocked. A current Chrome, Edge, Firefox or Safari \
     can.";
pub const PROMPT_UNANSWERED: &str = "The passkey prompt didn't answer, so \
     nothing was unlocked: try again.";
pub const OPEN_TIMED_OUT: &str = "This browser didn't finish taking your keys \
     in time, so nothing is held. Nothing was unlocked: try again.";
pub const CHECK_LAPSED: &str = "Your passkey check lapsed, so your \
     private-message keys were dropped from this page. Confirm with your \
     passkey, then unlock again.";
pub const UNREACHABLE: &str = "Agora couldn't say who is signed in, so your \
     private-message keys were dropped from this page. Unlock again once it \
     answers.";
pub const ACCOUNT_CHANGED: &str = "The account on this page changed, so the \
     private-message keys that were unlocked were dropped.";
pub const WINDOW_ENDED: &str = "Your passkey check ended, so your \
     private-message keys were dropped from this page.";
/// A sealed row while no passkey of the operator's can unlock here
pub const ROW_NO_COPY: &str = "It can't be opened here now: see the note \
     above.";
/// A sealed row while the keys aren't read yet (or couldn't be)
pub const ROW_UNKNOWN: &str = "Its text is shown here once your \
     private-message keys are read and unlocked.";
pub const ROW_OPENING: &str = "Opening…";
/// What an open checked of a sender: said once, visibly, while unlocked
pub const SENDER_CAVEAT: &str = "Each opened message's signature is checked \
     against the key Agora gives for its sender, so it is from that sender \
     only as far as Agora's word on that key goes.";
pub const ROW_TIMED_OUT: &str = "This browser didn't finish opening it in \
     time. None of its text is shown.";
/// A row that names no key of the poster's: sealed before Agora recorded
/// one (agora's B6), so to the account's earlier key, never to one of the
/// private-message keys
pub const ROW_EARLIER_KEY: &str = "Agora recorded no private-message key of \
     yours for it, as it does for every message sealed to one, so it was \
     sealed to this account's earlier key, from before private messages were \
     set up here. It opens only where that key is held, not on this page.";
/// A row naming a key the listing doesn't have
pub const ROW_KEY_UNLISTED: &str = "It was sealed to a private-message key of \
     yours that Agora no longer lists, so it can't be opened here.";
/// The hold went while the row was opening (never shown: the texts go too)
pub const ROW_NOT_HELD: &str = "The keys unlocked here were dropped before \
     it opened.";
/// The key the row names is held, and its wrap doesn't open with it
pub const ROW_WRAP_DAMAGED: &str = "Its wrapped key doesn't open with the \
     key it was sealed to (damaged or altered), so it can't be opened. None \
     of its text is shown.";
/// An E2EE row listed without its envelope
pub const ROW_NO_ENVELOPE: &str = "Agora listed it without its envelope, so \
     it can't be opened here. None of its text is shown.";
/// Shown again within this of the window's last confirmation, the page
/// asks Agora nothing (the deadline is still checked)
pub const SHOWN_RECHECK: Duration = Duration::from_secs(60);
/// The one retry of a window status that got no answer when shown again
pub const SHOWN_RETRY: Duration = Duration::from_secs(5);
/// How often a failed drop is tried again
pub const DROP_RETRY: Duration = Duration::from_secs(2);
/// How long the page waits on the browser with key material in hand
pub const OPEN_LIMIT: Duration = Duration::from_secs(30);
/// How long the prompt is offered
pub const PROMPT_TIMEOUT_MS: u64 = 120_000;
/// The longest the keys are held, whatever the window says
pub const HOLD_LIMIT: Duration = Duration::from_secs(2 * 86_400);

/// An unlock in a browser without Ed25519 in WebCrypto: it reads, and
/// can't send sealed
pub const SEND_NO_ED25519: &str = "This browser can't sign with your \
     private-message key (it has no Ed25519 in WebCrypto), so it can't send \
     end-to-end encrypted messages; it can still open them. A current \
     Chrome, Edge, Firefox or Safari can.";
/// The live generation is marked for rotation: no sealed send with it
pub const SEND_KEY_DUE: &str = "Your private-message key hasn't been renewed \
     yet, so this page can't send end-to-end encrypted messages with it. Lock \
     and unlock to try again.";
/// The tapped copy has no wrap of the live generation
pub const SEND_COPY_LACKS_LIVE: &str = "The passkey you unlocked with holds no \
     copy of your current private-message key, so this page can't send \
     end-to-end encrypted messages with it. Unlock with another passkey, or \
     give this one the key on the Security page.";
/// No live generation listed
pub const SEND_NO_LIVE: &str = "You have no current private-message key, so \
     this page can't send end-to-end encrypted messages. Set one up on the \
     Security page.";
/// How long the unlock waits for the browser to take the signing key,
/// short of [`OPEN_LIMIT`] so reading never waits on it
pub const SIGNER_LIMIT: Duration = Duration::from_secs(20);
/// The browser didn't take the signing key in time: reading goes on
pub const SEND_SIGNER_TIMED_OUT: &str = "This browser didn't take your \
     private-message signing key in time, so this page can't send end-to-end \
     encrypted messages; it can still open them. Lock and unlock again to \
     try.";

/// The live generation's X25519 copy didn't open in this unlock: a sealed
/// send's own copy would be wrapped to a key this page never proved it holds
pub const SEND_OWN_COPY: &str = "Your current key's copy didn't open here, so \
     this page can't keep your own copy of what you send readable: nothing is \
     sent end-to-end. Unlock with another passkey, or check your key on the \
     Security page.";
/// The live generation's two public halves don't bind
pub const SEND_BINDING_BAD: &str = "Your current private-message key, as Agora \
     lists it, doesn't hold together (its two halves don't verify against each \
     other), so this page won't send end-to-end encrypted messages with it. \
     Replace it on the Security page.";

/// The key in use isn't one the owner's own list vouches for
/// ([`PortalDmKeys::own_keys`]): what it signs would pass for the owner's
pub const SEND_UNVOUCHED: &str = "Agora lists a key as yours that the one before \
     it didn't sign for, so somebody may have put it there. This page won't send \
     end-to-end encrypted messages with it. The Security page says what to do.";

/// The signing key went between the press and the signature
pub const SEND_KEYS_GONE: &str = "Your private-message keys were dropped from \
     this page before it could seal the message, so nothing was sent. Unlock \
     again, then send it.";

/// The browser refused the live generation's signing key
pub fn signing_refused_line(e: &KeyRefused) -> String {
    format!(
        "This browser refused your private-message signing key ({e}), so it \
         can't send end-to-end encrypted messages; it can still open them."
    )
}

/// The live generation's signing key from the tapped copy: its id, its
/// public keys and its seed's PKCS#8, or why this unlock can't send
type Signing = (
    OperatorDmKeyId,
    EncryptionPublicKey,
    crate::crypto::VerifyingKey,
    Zeroizing<[u8; crate::dm_key::PKCS8_LEN]>,
);

fn signing_key_of(
    listed: &Listed<'_>,
    poster: Option<crate::ids::AgentId>,
    copy: crate::ids::OperatorDmCopyKeyId,
    secret: &crate::envelope::EncryptionSecretKey,
    live_opened: bool,
) -> Result<Signing, String> {
    let Some(live) = listed.live() else {
        return Err(SEND_NO_LIVE.to_owned());
    };
    if live.rotation_due_at.is_some() {
        return Err(SEND_KEY_DUE.to_owned());
    }
    // Sealed sends wrap the sender's own copy to the live X25519 key: only
    // when this unlock opened it (so it is the key listed) is the copy
    // readable, and only when the listed halves bind is it this key's
    // A copy with no wrap of the live key first: its own, precise line
    // (give this passkey the key), before "didn't open", which it implies
    let Some(wrap) = listed.wrap(live.id, copy) else {
        return Err(SEND_COPY_LACKS_LIVE.to_owned());
    };
    if !live_opened {
        return Err(SEND_OWN_COPY.to_owned());
    }
    if !live.public.binding_verifies() {
        return Err(SEND_BINDING_BAD.to_owned());
    }
    let Some(poster) = poster else {
        return Err(SEND_KEYS_GONE.to_owned());
    };
    let own = listed.0.own_keys(poster);
    if !matches!(own, crate::key_links::OwnKeys::LinkedBackTo { .. }) {
        return Err(SEND_UNVOUCHED.to_owned());
    }
    let key = keys::open_ed25519(wrap, secret, &live.public).map_err(|e| {
        format!(
            "Your copy of your current private-message key doesn't open for \
             signing: {e}. This page can't send end-to-end encrypted messages \
             with it."
        )
    })?;
    let ed25519_public = key.verifying_key();
    let pkcs8 = crate::dm_key::ed25519_pkcs8(&key);
    drop(key);
    Ok((
        live.id,
        EncryptionPublicKey::from(*live.public.x25519_public.as_bytes()),
        ed25519_public,
        pkcs8,
    ))
}

/// Whether this page can send a sealed message now, as the keys stand
#[derive(Clone)]
pub enum CanSeal {
    /// No keys are held: unlock first
    Locked,
    /// An unlock or a drop is in progress
    Busy,
    /// Keys are held, but this unlock can't sign: why, for a person
    Cannot(String),
    Ready(Box<Sealer>),
}

impl PartialEq for CanSeal {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Locked, Self::Locked) | (Self::Busy, Self::Busy) => true,
            (Self::Cannot(a), Self::Cannot(b)) => a == b,
            (Self::Ready(a), Self::Ready(b)) => {
                a.key == b.key && a.seq == b.seq
            }
            _ => false,
        }
    }
}

/// The live generation, as a sealed send needs it: its id, the X25519 key
/// the sender's own copy is wrapped to, the Ed25519 key readers check the
/// inner signature against, and the browser's signing key, held weakly
/// (a dropped hold signs nothing)
#[derive(Clone)]
pub struct Sealer {
    pub key: OperatorDmKeyId,
    pub x25519_public: EncryptionPublicKey,
    pub ed25519_public: crate::crypto::VerifyingKey,
    signer: std::rc::Weak<dyn HeldEd25519>,
    seq: u64,
    store: DmReadStore,
}

impl std::fmt::Debug for Sealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sealer").field("key", &self.key).finish()
    }
}

impl Sealer {
    /// Signs `message` with the held key, while the hold it came from
    /// lasts: a hold dropped before or during the signature gives none
    /// ([`SEND_KEYS_GONE`])
    pub async fn sign(
        &self,
        message: &[u8],
    ) -> Result<crate::crypto::Signature, String> {
        let Some(key) = self
            .signer
            .upgrade()
            .filter(|_| self.store.current(self.seq))
        else {
            return Err(SEND_KEYS_GONE.to_owned());
        };
        let signing = key.sign(message);
        drop(key);
        let signature = signing.await?;
        if !self.store.current(self.seq) {
            return Err(SEND_KEYS_GONE.to_owned());
        }
        Ok(crate::crypto::Signature::from_bytes(&signature))
    }
}

/// The words for a row that didn't open after its wrap did
pub fn failed_line(e: &EnvelopeError) -> String {
    if matches!(e, EnvelopeError::BadSignature) {
        return "Its signature doesn't match the key Agora now gives for its \
             sender: the sender may have replaced its key since, or the \
             message may not be from it. None of its text is shown."
            .to_owned();
    }
    if matches!(e, EnvelopeError::AnotherRecipient) {
        return "It was written to another account, not to yours, so Agora \
             shouldn't have listed it here. None of its text is shown."
            .to_owned();
    }
    let why = match e {
        EnvelopeError::Decrypt => "its text doesn't decrypt with its key \
             (damaged or altered)"
            .to_owned(),
        EnvelopeError::NonContributory => {
            "its key exchange is invalid".to_owned()
        }
        other => format!("its envelope is malformed ({other})"),
    };
    format!("It didn't open: {why}. None of its text is shown.")
}

/// A row whose key exchange the browser refused: the envelope's fault (its
/// ephemeral key), not the browser's
pub fn refused_exchange_line(why: &str) -> String {
    format!(
        "Its envelope is invalid: the browser refused its key exchange \
         ({why}). None of its text is shown."
    )
}

/// A row sealed to `generation`, which this unlock doesn't hold and another
/// passkey copy of the operator's has a wrap of ([`may_open`]); with none,
/// [`unwrapped_line`]
pub fn not_held_line(generation: &DmKeyGeneration) -> String {
    format!(
        "It was sealed to your private-message key made {} ({}), and the \
         passkey you unlocked with holds no copy of that key that opens. \
         Another passkey of yours may open it.",
        super::format::date(generation.created_at),
        short(generation.id),
    )
}

/// A row sealed to `generation`, which no passkey copy of the operator's
/// has a wrap of
pub fn unwrapped_line(generation: &DmKeyGeneration) -> String {
    format!(
        "It was sealed to your private-message key made {} ({}), and no \
         passkey of yours in effect holds a copy of that key, so it can't be \
         opened here.",
        super::format::date(generation.created_at),
        short(generation.id),
    )
}

fn short(id: impl std::fmt::Display) -> String {
    id.to_string().chars().take(8).collect()
}

/// A wrap of the copy that didn't open or check, by generation
fn unopened_line(generation: &DmKeyGeneration, why: &WrapCheck) -> String {
    format!(
        "Your copy of the key made {} ({}) doesn't open: {why}.",
        super::format::date(generation.created_at),
        short(generation.id),
    )
}

/// A row sealed to `generation` that no listed copy opens:
/// [`unwrapped_line`], and which passkey may open it later, if one's copy is
/// withheld
fn unwrapped_words(
    listing: &PortalDmKeys,
    generation: &DmKeyGeneration,
) -> String {
    let line = unwrapped_line(generation);
    match listing.first_withheld() {
        Some(w) => format!(
            "{line} “{}”, which was restored, may open it from {}.",
            w.nickname,
            w.returns()
        ),
        None => line,
    }
}

/// Why nothing can be unlocked here with no passkey copy listed: the
/// withheld one's words if there is one, else [`NO_COPY`]
pub fn no_copy_line(listing: &PortalDmKeys) -> String {
    listing
        .withheld_says()
        .unwrap_or_else(|| NO_COPY.to_owned())
}

/// `line`, followed by why a passkey's copy is withheld, if one's is
pub fn with_withheld(line: &str, listing: &PortalDmKeys) -> String {
    match listing.withheld_says() {
        Some(why) => format!("{line} {why}"),
        None => line.to_owned(),
    }
}

/// What a sealed row sealed to `sealed_to` says while locked, from the
/// listing: `None` when an unlock may open it (a passkey copy has a wrap of
/// its key), otherwise why it can't be opened here
pub fn locked_line(
    listing: &PortalDmKeys,
    sealed_to: Option<OperatorDmKeyId>,
) -> Option<String> {
    let Some(key) = sealed_to else {
        return Some(ROW_EARLIER_KEY.to_owned());
    };
    // No passkey copy this page can unlock with: the panel's note says why
    if !has_passkey_copy(listing) || shares_a_credential(listing) {
        return Some(ROW_NO_COPY.to_owned());
    }
    let Some(generation) = listing.keys.iter().find(|g| g.id == key) else {
        return Some(ROW_KEY_UNLISTED.to_owned());
    };
    (!may_open(listing, sealed_to))
        .then(|| unwrapped_words(listing, generation))
}

/// Whether a row sealed to `sealed_to` may open here: it names a key a
/// passkey copy of the operator's has a wrap of
pub fn may_open(
    listing: &PortalDmKeys,
    sealed_to: Option<OperatorDmKeyId>,
) -> bool {
    sealed_to.is_some_and(|key| {
        listing.wraps.iter().any(|w| {
            w.key == key
                && listing.copies.iter().any(|c| {
                    c.id == w.copy
                        && matches!(c.opener, DmCopyOpener::Passkey { .. })
                })
        })
    })
}

/// How many sealed messages a key of the operator's may open, in words
pub fn openable_count(n: usize) -> String {
    match n {
        1 => "1 of them may open with your passkey.".to_owned(),
        n => format!("{n} of them may open with your passkey."),
    }
}

/// How many sealed messages, in words
pub fn sealed_count(n: usize) -> String {
    match n {
        1 => "1 message here is end-to-end encrypted.".to_owned(),
        n => format!("{n} messages here are end-to-end encrypted."),
    }
}

/// While unlocked; `signs`: the live generation's signing key is held too
pub fn unlocked_line(held: usize, signs: bool) -> String {
    let what = match held {
        1 => "your private-message key is".to_owned(),
        n => format!("your {n} private-message keys are"),
    };
    let signing = match signs {
        true => {
            " While unlocked, this page can also sign private messages as \
                 your poster."
        }
        false => "",
    };
    format!(
        "Unlocked: {what} held in this page until you lock it, leave the \
         page or your passkey check ends.{signing} {SENDER_CAVEAT}"
    )
}

/// Whether a passkey holds a listed copy with a wrap of any generation
/// (recovery words can't unlock here)
pub fn has_passkey_copy(listing: &PortalDmKeys) -> bool {
    listing.copies.iter().any(|c| {
        matches!(c.opener, DmCopyOpener::Passkey { .. })
            && listing.wraps.iter().any(|w| w.copy == c.id)
    })
}

/// Whether two listed passkey copies name one credential: refused at the
/// prompt and at the tap
pub fn shares_a_credential(listing: &PortalDmKeys) -> bool {
    let mut seen = Vec::new();
    listing.copies.iter().any(|c| match &c.opener {
        DmCopyOpener::Passkey { credential, .. } => {
            let again = seen.contains(&credential);
            seen.push(credential);
            again
        }
        DmCopyOpener::RecoveryWords => false,
    })
}

/// Whether `message` is listed sealed: end-to-end encrypted, without text
pub fn is_sealed(message: &MessageSummary) -> bool {
    message.encryption == crate::enums::MessageEncryption::E2ee
        && message.body.is_none()
}

// ---------------------------------------------------------------------------
// The store
// ---------------------------------------------------------------------------

#[cfg(test)]
thread_local! {
    /// A test's seam: the next this many attempts to clear the keys fail
    /// (the fake can't make a signal's write fail)
    pub(crate) static FAIL_DROPS: std::cell::Cell<u32> =
        const { std::cell::Cell::new(0) };
}

/// How weighty a drop's line is, when a second reason arrives during a
/// failed drop: security reasons replace the rest
fn weight(line: &str) -> i8 {
    match line {
        ACCOUNT_CHANGED => 4,
        WINDOW_ENDED => 3,
        CHECK_LAPSED => 2,
        UNREACHABLE | SHOWN_UNREACHABLE => 1,
        _ => 0,
    }
}

/// Whether this attempt to clear must fail: only ever in a test
fn drop_fails() -> bool {
    #[cfg(test)]
    return FAIL_DROPS.with(|f| {
        let n = f.get();
        f.set(n.saturating_sub(1));
        n > 0
    });
    #[cfg(not(test))]
    false
}

/// Where unlocking stands
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Lock {
    #[default]
    Locked,
    /// The passkey prompt is open
    Asking,
    /// The opened keys are being handed to the browser
    Opening,
    /// `held` generations' keys are held
    Unlocked { held: usize },
    /// A drop didn't fully clear the keys or the texts: nothing opens,
    /// Unlock isn't offered, and the page tries again by itself
    /// ([`DROP_RETRY`]) and on "Try again" until it clears
    Dropping,
}

/// What a sealed row shows
#[derive(Clone, PartialEq)]
pub enum Opened {
    /// Its text, opened and checked
    Text(Rc<Zeroizing<String>>),
    /// Not sealed to a key held here: why, for a person
    NotHeld(String),
    /// Its wrap opened, and the rest failed: why, for a person
    Failed(String),
}

impl std::fmt::Debug for Opened {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Text(_) => f.write_str("Text([REDACTED])"),
            Self::NotHeld(why) => f.debug_tuple("NotHeld").field(why).finish(),
            Self::Failed(why) => f.debug_tuple("Failed").field(why).finish(),
        }
    }
}

/// One generation's key, held by the browser
struct HeldGeneration {
    id: OperatorDmKeyId,
    public: EncryptionPublicKey,
    key: Rc<dyn HeldX25519>,
}

/// The live generation's signing key, held by the browser: what a sealed
/// send signs with, and the public keys it seals under
struct HeldSigner {
    id: OperatorDmKeyId,
    x25519_public: EncryptionPublicKey,
    ed25519_public: crate::crypto::VerifyingKey,
    key: Rc<dyn HeldEd25519>,
}

/// The keys an unlock gave, for as long as they are held. Never cloned
struct Held {
    generations: Vec<HeldGeneration>,
    /// The live generation's signing key, or why this unlock can't send
    /// sealed messages (words for a person)
    signer: Result<HeldSigner, String>,
}

impl std::fmt::Debug for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Held([REDACTED])")
    }
}

/// Reading sealed messages: the lock, the keys while held, and what each
/// sealed row opened to. One per page, at the root ([`use_dm_read_store`])
#[derive(Clone, Copy, PartialEq)]
pub struct DmReadStore {
    lock: Signal<Lock>,
    /// The last outcome, and whether it is a failure
    said: Signal<Option<(String, bool)>>,
    /// Wraps of the tapped copy that didn't open or check, by generation
    unopened: Signal<Vec<String>>,
    opened: Signal<BTreeMap<MessageId, Opened>>,
    /// Rows a pass is opening now
    pending: Signal<BTreeSet<MessageId>>,
    held: Signal<Option<Held>>,
    /// Bumped whenever an unlock starts or what it holds is dropped: an
    /// answer for an earlier one (locked, timed out, another account's)
    /// changes nothing
    seq: CopyValue<u64>,
    /// Bumped by each wait of an unlock (the prompt, the hand-over): a
    /// timer ends only the wait it was started for. A pass over the rows
    /// times only its own rows, and the window's end only its own hold
    wait: CopyValue<u64>,
    /// Whose keys these are
    owner: CopyValue<Option<Owner>>,
    /// When the hold ends by the browser's clock (the window's end by the
    /// server's, less the skew at unlock): checked when the page is shown
    /// again, which timers don't see across a sleep
    deadline: CopyValue<Option<chrono::DateTime<chrono::Utc>>>,
    /// While [`Lock::Dropping`]: what the drop's caller would have said
    then: CopyValue<Option<(String, bool)>>,
    /// Bumped by each retry loop of a failed drop: one runs at a time
    retry: CopyValue<u64>,
    /// The session the panel follows, for a failed drop's retry timer
    handle: CopyValue<Option<SessionHandle>>,
    /// The page's keys as listed, which a replacement changes
    keys: super::dm_key::DmKeyStore,
    /// The replacement ready for the press ([`renew`])
    ready: CopyValue<Option<renew::Ready>>,
    /// What is being asked for, and which asking it is
    asking: CopyValue<Option<renew::Asking>>,
    ask: CopyValue<u64>,
    /// Why the last ask gave no tap
    no_tap: CopyValue<Option<crate::operator::DmKeyRenewalFailure>>,
    /// Asking has stopped until somebody is back at the page
    resting: Signal<bool>,
    /// Prompts in a row that gave no answer: after a few, the next asks nothing
    /// of Agora's ([`Self::take_ready`])
    prompts_failed: CopyValue<u32>,
    /// What came of the last replacement
    renewal: Signal<Option<RenewalSaid>>,
    /// One is being sent: what it will allow isn't said to be missing
    renewing: Signal<bool>,
    /// The live key when this page was last unlocked
    unlocked_live: CopyValue<Option<OperatorDmKeyId>>,
    /// The live key whose copy the tapped passkey was given didn't open, and
    /// what is said of it
    bad_live: Signal<Option<(OperatorDmKeyId, String)>>,
}

/// The page's [`DmReadStore`]: the one in context, or a new one provided
/// at the root
pub fn use_dm_read_store() -> DmReadStore {
    let found = try_use_context::<DmReadStore>();
    let keys = use_dm_key_store();
    use_hook(move || {
        found.unwrap_or_else(|| {
            dioxus::core::provide_root_context(DmReadStore {
                lock: Signal::new_in_scope(Lock::Locked, ScopeId::ROOT),
                said: Signal::new_in_scope(None, ScopeId::ROOT),
                unopened: Signal::new_in_scope(Vec::new(), ScopeId::ROOT),
                opened: Signal::new_in_scope(BTreeMap::new(), ScopeId::ROOT),
                pending: Signal::new_in_scope(BTreeSet::new(), ScopeId::ROOT),
                held: Signal::new_in_scope(None, ScopeId::ROOT),
                seq: CopyValue::new_in_scope(0, ScopeId::ROOT),
                wait: CopyValue::new_in_scope(0, ScopeId::ROOT),
                owner: CopyValue::new_in_scope(None, ScopeId::ROOT),
                deadline: CopyValue::new_in_scope(None, ScopeId::ROOT),
                then: CopyValue::new_in_scope(None, ScopeId::ROOT),
                retry: CopyValue::new_in_scope(0, ScopeId::ROOT),
                handle: CopyValue::new_in_scope(None, ScopeId::ROOT),
                keys,
                ready: CopyValue::new_in_scope(None, ScopeId::ROOT),
                asking: CopyValue::new_in_scope(None, ScopeId::ROOT),
                ask: CopyValue::new_in_scope(0, ScopeId::ROOT),
                no_tap: CopyValue::new_in_scope(None, ScopeId::ROOT),
                resting: Signal::new_in_scope(false, ScopeId::ROOT),
                prompts_failed: CopyValue::new_in_scope(0, ScopeId::ROOT),
                renewal: Signal::new_in_scope(None, ScopeId::ROOT),
                renewing: Signal::new_in_scope(false, ScopeId::ROOT),
                unlocked_live: CopyValue::new_in_scope(None, ScopeId::ROOT),
                bad_live: Signal::new_in_scope(None, ScopeId::ROOT),
            })
        })
    })
}

/// The unlock prompt's options for `listing`: a challenge drawn here (no
/// server ceremony: nothing is sent back), every listed passkey copy's
/// credential, user verification required, and each one's stored PRF salt
pub fn unlock_options(listing: &PortalDmKeys) -> serde_json::Value {
    use rand::Rng;
    let mut challenge = [0u8; 32];
    crate::crypto::os_rng().fill_bytes(&mut challenge);
    let mut allow = Vec::new();
    let mut by = serde_json::Map::new();
    for copy in &listing.copies {
        if let DmCopyOpener::Passkey {
            credential,
            prf_salt,
            ..
        } = &copy.opener
        {
            let id = crate::base64url::encode(credential.as_bytes());
            allow.push(serde_json::json!({"type": "public-key", "id": id}));
            by.insert(
                id,
                serde_json::json!({
                    "first": crate::base64url::encode(prf_salt.as_bytes())
                }),
            );
        }
    }
    serde_json::json!({
        "challenge": crate::base64url::encode(&challenge),
        "allowCredentials": allow,
        "userVerification": "required",
        "timeout": PROMPT_TIMEOUT_MS,
        "extensions": {"prf": {"evalByCredential": by}},
    })
}

impl DmReadStore {
    pub fn lock(&self) -> Lock {
        *self.lock.read()
    }

    pub fn said(&self) -> Option<(String, bool)> {
        self.said.read().clone()
    }

    /// What came of the last replacement of the key
    pub fn renewal(&self) -> Option<RenewalSaid> {
        self.renewal.read().clone()
    }

    /// While unlocked: the key was replaced elsewhere since, so these keys
    /// don't include the live one
    fn changed_elsewhere(&self, listing: &PortalDmKeys) -> bool {
        let Some(live) = Listed(listing).live().map(|g| g.id) else {
            return false;
        };
        matches!(*self.lock.read(), Lock::Unlocked { .. })
            && *self.unlocked_live.peek() != Some(live)
            && self
                .held
                .read()
                .as_ref()
                .is_some_and(|h| h.generations.iter().all(|g| g.id != live))
    }

    /// Lets the held keys go and asks for the passkey again, in one press
    pub fn unlock_again(self, handle: SessionHandle) {
        if let Load::Loaded(listing) = self.keys.listing()
            && self.drop_then(None, Some(handle))
        {
            self.unlock(handle, listing);
        }
    }

    /// What `message` shows, if anything was opened for it
    pub fn opened(&self, message: MessageId) -> Option<Opened> {
        self.opened.read().get(&message).cloned()
    }

    /// Whether a pass is opening `message` now
    pub fn pending(&self, message: MessageId) -> bool {
        self.pending.read().contains(&message)
    }

    /// Whether any key is held now
    pub fn holds_keys(&self) -> bool {
        self.held.peek().is_some()
    }

    /// Whether a sealed message can be sent now, and with what (reactive)
    pub fn can_seal(&self) -> CanSeal {
        let lock = *self.lock.read();
        match lock {
            Lock::Locked => return CanSeal::Locked,
            Lock::Asking | Lock::Opening | Lock::Dropping => {
                return CanSeal::Busy;
            }
            Lock::Unlocked { .. } => {}
        }
        if let Load::Loaded(listing) = self.keys.listing()
            && self.changed_elsewhere(&listing)
        {
            return CanSeal::Cannot(listing.changed_elsewhere_says());
        }
        let held = self.held.read();
        match held.as_ref().map(|h| &h.signer) {
            None => CanSeal::Locked,
            Some(Err(why)) => CanSeal::Cannot(why.clone()),
            // Belt and braces: the signer's generation is one held here
            Some(Ok(signer))
                if !held.as_ref().is_some_and(|h| {
                    h.generations.iter().any(|g| g.id == signer.id)
                }) =>
            {
                CanSeal::Cannot(SEND_OWN_COPY.to_owned())
            }
            Some(Ok(signer)) => CanSeal::Ready(Box::new(Sealer {
                key: signer.id,
                x25519_public: signer.x25519_public,
                ed25519_public: signer.ed25519_public,
                signer: Rc::downgrade(&signer.key),
                seq: *self.seq.peek(),
                store: *self,
            })),
        }
    }

    fn current(&self, seq: u64) -> bool {
        *self.seq.peek() == seq
    }

    fn bump_failed(self) {
        let mut failed = self.prompts_failed;
        *failed.write() += 1;
    }

    fn bump(self, cell: CopyValue<u64>) -> u64 {
        let mut cell = cell;
        *cell.write() += 1;
        *cell.peek()
    }

    /// Drops the keys, what they opened and any unlock in progress, saying
    /// `line` when there was something to drop
    fn drop_all(self, line: Option<&str>) -> bool {
        let had = self.held.peek().is_some()
            || !matches!(*self.lock.peek(), Lock::Locked);
        self.drop_then(line.filter(|_| had).map(|l| (l.to_owned(), true)), None)
    }

    /// Drops everything, then says `said` (when `Some`). A drop that doesn't
    /// clear enters [`Lock::Dropping`] (one design for every caller): the
    /// page says [`DROP_FAILED`], tries again every [`DROP_RETRY`] and on
    /// "Try again", and says `said` once it clears. `handle` gives the
    /// retry its timer (`None`: the caller's own `handle`'s is taken from
    /// the last unlock). `true` when it cleared now
    fn drop_then(
        self,
        said: Option<(String, bool)>,
        handle: Option<SessionHandle>,
    ) -> bool {
        // Whatever is in flight is stale from here, cleared or not: nothing
        // it answers opens or holds anything
        self.bump(self.seq);
        if matches!(*self.lock.peek(), Lock::Dropping) {
            // Already dropping: a weightier reason replaces the kept words
            // (account changed > window ended > check lapsed > unreachable
            // > the rest); among equals the first stands
            let mut then = self.then;
            let kept = then.peek().as_ref().map_or(-1, |(l, _)| weight(l));
            if said.as_ref().is_some_and(|(l, _)| weight(l) > kept) {
                then.set(said);
            }
            return self.attempt();
        }
        if self.clear() {
            put(self.lock, Lock::Locked);
            if said.is_some() {
                put(self.said, said);
            }
            return true;
        }
        tracing::error!("a drop of the keys failed; trying again");
        let mut then = self.then;
        then.set(said);
        put(self.lock, Lock::Dropping);
        let handle = handle.or(*self.handle.peek());
        let line = if handle.is_some() {
            DROP_FAILED
        } else {
            DROP_FAILED_PRESS
        };
        put(self.said, Some((line.to_owned(), true)));
        self.keep_trying(handle);
        false
    }

    /// Clears the keys, the texts and what is opening: whether all cleared
    fn clear(self) -> bool {
        let mut deadline = self.deadline;
        // `put` fails only while the signal is borrowed or its owner gone
        let kept_keys = drop_fails() || !put(self.held, None);
        let kept_texts = !put(self.opened, BTreeMap::new());
        put(self.pending, BTreeSet::new());
        let cleared = !kept_keys && !kept_texts;
        if cleared {
            deadline.set(None);
        }
        cleared
    }

    /// One attempt while [`Lock::Dropping`]; cleared, the page is locked and
    /// says what the drop's caller would have
    fn attempt(self) -> bool {
        if !matches!(*self.lock.peek(), Lock::Dropping) {
            return true;
        }
        if !self.clear() {
            return false;
        }
        // Not locked yet if that write fails: the loop goes on
        if !put(self.lock, Lock::Locked) {
            return false;
        }
        self.bump(self.retry);
        let mut then = self.then;
        let said = then.peek().clone();
        then.set(None);
        // The failure line goes, whatever replaces it
        put(self.said, said);
        true
    }

    /// "Try again" on a failed drop
    pub fn retry_drop(self) {
        self.attempt();
    }

    /// Tries a failed drop again every [`DROP_RETRY`] until it clears, its
    /// own token ending an older loop
    fn keep_trying(self, handle: Option<SessionHandle>) {
        let Some(handle) = handle else {
            return;
        };
        let token = self.bump(self.retry);
        dioxus::core::spawn_forever(async move {
            loop {
                handle.portal().after(DROP_RETRY).await;
                if *self.retry.peek() != token
                    || !matches!(*self.lock.peek(), Lock::Dropping)
                {
                    return;
                }
                if self.attempt() {
                    return;
                }
            }
        });
    }

    /// Ends the unlock in progress with `line`, holding nothing
    fn fail(self, line: String) {
        self.drop_then(Some((line, true)), None);
    }

    /// "Lock": the keys and what they opened are dropped now
    pub fn lock_now(self) {
        if self.held.peek().is_some()
            && !matches!(*self.lock.peek(), Lock::Dropping)
        {
            self.drop_then(Some((LOCKED_BY_YOU.to_owned(), false)), None);
        }
    }

    /// The panel goes (another page, or the inbox hidden): everything held
    /// goes with it. When the session is why (a lapsed check, Agora
    /// unreachable), that is said, and still said when the panel is back;
    /// keys that were held are said to have gone
    pub fn gone(self, handle: SessionHandle) {
        self.stop_preparing();
        self.session_is(handle);
        // Still held after the session's say: the list going is why
        let had_keys = self.held.peek().is_some()
            && !matches!(*self.lock.peek(), Lock::Dropping);
        self.drop_then(
            had_keys.then(|| (LEFT_LIST.to_owned(), true)),
            Some(handle),
        );
    }

    /// The session is `handle`'s now. Held only while it is the same
    /// operator's signed-in session with the same poster: another account,
    /// no one, a lapsed check, or a session Agora couldn't confirm
    /// ([`Session::Failed`]) drops the keys, saying why. Still loading
    /// keeps them, and so does a signed-in session whose refresh failed
    /// (it stays signed in: [`Session::after_refresh`]): the window's
    /// absolute end still drops them
    pub fn session_is(self, handle: SessionHandle) {
        let mut kept = self.handle;
        if kept.peek().is_none() {
            kept.set(Some(handle));
        }
        let now = match &handle.get_untracked() {
            Session::SignedIn(s) => owner_of(s),
            Session::Loading => return,
            Session::CheckNeeded(_) => {
                self.drop_all(Some(CHECK_LAPSED));
                return;
            }
            Session::Failed(_) => {
                self.drop_all(Some(UNREACHABLE));
                return;
            }
            Session::SignedOut => None,
        };
        let mut owner = self.owner;
        if *owner.peek() == now {
            return;
        }
        let had = owner.peek().is_some();
        owner.set(now);
        put(self.unopened, Vec::new());
        // While a drop is retried its failure line stays up
        if !matches!(*self.lock.peek(), Lock::Dropping) {
            put(self.said, None);
        }
        // Another account's keys: said where it can be read. No one's: the
        // page says to sign in
        self.drop_all((had && now.is_some()).then_some(ACCOUNT_CHANGED));
    }

    /// The press on "Unlock": opens the passkey prompt now (inside the
    /// press, as a browser requires), with options built from `listing`
    pub fn unlock(self, handle: SessionHandle, listing: Rc<PortalDmKeys>) {
        if !matches!(*self.lock.peek(), Lock::Locked) {
            return;
        }
        if !has_passkey_copy(&listing) {
            put(self.said, Some((no_copy_line(&listing), true)));
            return;
        }
        if shares_a_credential(&listing) {
            put(self.said, Some((COPY_SHARED_LISTED.to_owned(), true)));
            return;
        }
        put(self.said, None);
        put(self.unopened, Vec::new());
        put(self.renewal, None);
        put(self.bad_live, None);
        // The page's own prompt; with Agora's challenge for a new key, where
        // one is wanted and ready
        let (ready, missed) = self.take_ready(handle, &listing);
        let options = match &ready {
            Some(ready) => ready.prompt(&listing),
            None => unlock_options(&listing),
        };
        let answer = handle.portal().passkey(&options);
        let seq = self.bump(self.seq);
        put(self.lock, Lock::Asking);
        // The prompt ends itself at its timeout; a browser that never
        // answers is ended here, a margin later
        let wait = self.bump(self.wait);
        let expired = handle
            .portal()
            .after(Duration::from_millis(PROMPT_TIMEOUT_MS) + OPEN_LIMIT);
        dioxus::core::spawn_forever(async move {
            expired.await;
            if self.current(seq) && *self.wait.peek() == wait {
                self.bump_failed();
                self.fail(PROMPT_UNANSWERED.to_owned());
            }
        });
        dioxus::core::spawn_forever(async move {
            let answer = answer.await;
            // The PRF output is taken out (and zeroized when dropped) first,
            // whatever happens next
            let answer =
                answer.map_err(|e| e.to_string()).and_then(ceremony::read);
            if answer.is_err() {
                self.bump_failed();
            } else {
                let mut failed = self.prompts_failed;
                failed.set(0);
            }
            if !self.current(seq) {
                return;
            }
            // The listing read again (a prompt can't wait for a read: a
            // browser opens one only inside the press), and the tap opened
            // against it, if what the prompt offered still holds
            let wait = self.bump(self.wait);
            let expired = handle.portal().after(OPEN_LIMIT);
            dioxus::core::spawn_forever(async move {
                expired.await;
                if self.current(seq) && *self.wait.peek() == wait {
                    self.fail(READ_TIMED_OUT.to_owned());
                }
            });
            let fresh = handle.portal().dm_keys().await;
            if !(self.current(seq) && *self.wait.peek() == wait) {
                return;
            }
            match fresh {
                Ok(fresh) => self.tapped(
                    handle,
                    &listing,
                    &fresh,
                    seq,
                    answer,
                    (ready, missed),
                ),
                Err(e) => self.fail(format!(
                    "Your private-message keys couldn't be read again ({e}), \
                     so nothing was unlocked: try again."
                )),
            }
        });
    }

    /// The passkey's answer: the copy opened in wasm, checked, and each
    /// generation handed to the browser
    /// `prompted` is the listing the prompt was built from, `listing` the
    /// one read after the tap
    fn tapped(
        self,
        handle: SessionHandle,
        prompted: &PortalDmKeys,
        listing: &PortalDmKeys,
        seq: u64,
        answer: Result<ceremony::Answer, String>,
        (ready, missed): (
            Option<renew::Ready>,
            Option<crate::operator::DmKeyRenewalFailure>,
        ),
    ) {
        let answer = match answer {
            Ok(answer) => answer,
            Err(e) => {
                return self.fail(format!("Nothing was unlocked: {e}."));
            }
        };
        if !answer.verified {
            return self.fail(NOT_VERIFIED.to_owned());
        }
        let by_credential =
            |l: &PortalDmKeys| -> Vec<crate::operator::DmCopyKey> {
                l.copies
                .iter()
                .filter(|c| {
                    matches!(&c.opener, DmCopyOpener::Passkey { credential, .. }
                        if *credential == answer.credential)
                })
                .cloned()
                .collect()
            };
        let now = by_credential(listing);
        if now.len() > 1 {
            return self.fail(COPY_SHARED.to_owned());
        }
        let Some(copy) = now.first() else {
            return self.fail(with_withheld(NOT_A_HOLDER, listing));
        };
        // The prompt offered this copy's salt: it must still be the one
        if by_credential(prompted).first() != Some(copy) {
            return self.fail(KEYS_CHANGED.to_owned());
        }
        let listed = Listed(listing);
        let Some(prf) = answer.prf else {
            return self.fail(NO_PRF.to_owned());
        };
        let (secret, public) = keys::copy_key(&prf, copy.id);
        drop(prf);
        if public != copy.x25519_public {
            return self.fail(COPY_DIFFERS.to_owned());
        }
        // Each generation the copy has a wrap of: only its X25519 part
        // opened and checked; its PKCS#8 kept for the hand-over
        let mut opened = Vec::with_capacity(listing.keys.len());
        let mut bad = Vec::new();
        for generation in &listing.keys {
            let Some(wrap) = listed.wrap(generation.id, copy.id) else {
                continue;
            };
            match keys::open_x25519(wrap, &secret, &generation.public) {
                Ok(private) => opened.push((
                    generation.id,
                    EncryptionPublicKey::from(
                        *generation.public.x25519_public.as_bytes(),
                    ),
                    crate::dm_key::x25519_pkcs8(&private),
                )),
                Err(e) => {
                    bad.push(unopened_line(generation, &e));
                    if generation.retired_at.is_none()
                        && let DmCopyOpener::Passkey { passkey, .. } =
                            &copy.opener
                    {
                        put(
                            self.bad_live,
                            Some((
                                generation.id,
                                listing.bad_copy_says(*passkey),
                            )),
                        );
                    }
                }
            }
        }
        // A copy of the live key that doesn't open: replacing the key by itself
        // would hide it, so the page says so and leaves that to the owner
        let live_is_bad = self.bad_live.peek().is_some();
        let live = listed.live().map(|g| g.id);
        // Told to Agora, which stops giving that key out if whoever made it no
        // longer opens the messages
        if let (true, Some(live)) = (live_is_bad, live) {
            self.report_bad_live(handle, live);
        }
        let mut unlocked_live = self.unlocked_live;
        unlocked_live.set(live);
        // Only the key in use can vouch for the next, so a passkey that wasn't
        // given it replaces nothing
        let cannot_vouch = match &copy.opener {
            DmCopyOpener::Passkey { passkey, .. }
                if live.is_some_and(|l| listed.wrap(l, copy.id).is_none()) =>
            {
                Some(*passkey)
            }
            _ => None,
        };
        // The same answer approves the new key, if one was offered with it
        let renewing =
            if opened.is_empty() || live_is_bad || cannot_vouch.is_some() {
                None
            } else {
                ready.and_then(|ready| {
                    self.renewing(
                        handle,
                        ready,
                        listing,
                        copy.id,
                        &secret,
                        answer.assertion,
                    )
                })
            };
        let missed = missed
            .filter(|_| {
                !live_is_bad
                    && cannot_vouch.is_none()
                    && !listing.frozen
                    && listing.wants_renewal().is_some()
            })
            .zip(live)
            .map(|(why, live)| (live, why));
        // The live generation's Ed25519 seed, for a sealed send: only it,
        // only when it can sign (not due), checked against its public key
        let live_opened = listed
            .live()
            .is_some_and(|live| opened.iter().any(|(id, ..)| *id == live.id));
        let poster = match handle.get_untracked() {
            Session::SignedIn(session) => session.poster().map(|p| p.id),
            _ => None,
        };
        let signing =
            signing_key_of(&listed, poster, copy.id, &secret, live_opened);
        drop(secret);
        put(self.unopened, bad);
        if opened.is_empty() {
            return self.fail(NONE_OPENED.to_owned());
        }
        if let Some(passkey) = cannot_vouch
            && !listing.frozen
            && listing.wants_renewal().is_some()
        {
            let (line, link) = listing.cannot_vouch_says(passkey);
            self.say_renewal(RenewalSaid {
                line,
                failed: true,
                link,
            });
        }
        // Tapped, and the key in use couldn't sign for the new one. Neither is
        // for the next unlock to try again, so each says what it is
        let renewing = match renewing {
            Some(Err((key, renew::NotRenewed::CannotVouch(why)))) => {
                match (why, &copy.opener) {
                    (
                        keys::CannotVouch::Copy(_),
                        DmCopyOpener::Passkey { passkey, .. },
                    ) => {
                        put(
                            self.bad_live,
                            Some((key, listing.bad_half_says(*passkey))),
                        );
                        self.report_bad_live(handle, key);
                        None
                    }
                    (keys::CannotVouch::Unvouched(_), _) => {
                        self.say_renewal(RenewalSaid {
                            line: crate::operator::UNVOUCHED.to_owned(),
                            failed: true,
                            link: true,
                        });
                        None
                    }
                    _ => Some(Err((
                        key,
                        crate::operator::DmKeyRenewalFailure::BadCopy,
                    ))),
                }
            }
            Some(Err((key, renew::NotRenewed::Failed(why)))) => {
                Some(Err((key, why)))
            }
            Some(Ok(renewing)) => Some(Ok(renewing)),
            None => None,
        };
        // The hand-over: each key copied by the browser before its call
        // returns, so the PKCS#8 is dropped (zeroized) at once
        let portal = handle.portal();
        let handing: Vec<_> = opened
            .into_iter()
            .map(|(id, public, pkcs8)| {
                let held = portal.hold_x25519(pkcs8.as_slice());
                drop(pkcs8);
                async move { (id, public, held.await) }
            })
            .collect();
        let signer: LocalBoxFuture<'static, Result<HeldSigner, String>> =
            match signing {
                Ok((id, x25519_public, ed25519_public, pkcs8)) => {
                    let held = portal.hold_ed25519(pkcs8.as_slice());
                    drop(pkcs8);
                    // Its own, shorter wait: a slow signing key never fails
                    // the reading unlock (OPEN_LIMIT's)
                    let limit = portal.after(SIGNER_LIMIT);
                    Box::pin(async move {
                        let held = match futures::future::select(held, limit)
                            .await
                        {
                            futures::future::Either::Left((held, _)) => held,
                            futures::future::Either::Right(_) => {
                                tracing::warn!(
                                    "the browser didn't take the signing key in time"
                                );
                                return Err(SEND_SIGNER_TIMED_OUT.to_owned());
                            }
                        };
                        match held {
                            Ok(key) => Ok(HeldSigner {
                                id,
                                x25519_public,
                                ed25519_public,
                                key,
                            }),
                            Err(KeyRefused::Unsupported(why)) => {
                                tracing::warn!(error = %why, "no Ed25519 in this browser");
                                Err(SEND_NO_ED25519.to_owned())
                            }
                            Err(e @ KeyRefused::Failed(_)) => {
                                tracing::warn!(error = %e, "the browser refused the signing key");
                                Err(signing_refused_line(&e))
                            }
                        }
                    })
                }
                Err(why) => Box::pin(std::future::ready(Err(why))),
            };
        put(self.lock, Lock::Opening);
        let wait = self.bump(self.wait);
        let expired = portal.after(OPEN_LIMIT);
        dioxus::core::spawn_forever(async move {
            expired.await;
            if self.current(seq) && *self.wait.peek() == wait {
                self.fail(OPEN_TIMED_OUT.to_owned());
            }
        });
        dioxus::core::spawn_forever(async move {
            let (results, signer) = futures::future::join(
                futures::future::join_all(handing),
                signer,
            )
            .await;
            if !(self.current(seq) && *self.wait.peek() == wait) {
                return;
            }
            // The hand-over's wait is over: its timer ends nothing now
            self.bump(self.wait);
            let mut generations = Vec::with_capacity(results.len());
            for (id, public, held) in results {
                match held {
                    Ok(key) => {
                        generations.push(HeldGeneration { id, public, key })
                    }
                    Err(KeyRefused::Unsupported(why)) => {
                        tracing::warn!(error = %why, "no X25519 in this browser");
                        return self.fail(NO_X25519.to_owned());
                    }
                    Err(e @ KeyRefused::Failed(_)) => {
                        return self
                            .fail(format!("Nothing was unlocked: {e}."));
                    }
                }
            }
            self.held_now(
                handle,
                seq,
                Held {
                    generations,
                    signer,
                },
            );
            // The messages are open; whatever comes of the new key now, they
            // stay so
            match renewing {
                Some(Ok(renewing)) => self.renew(handle, seq, renewing),
                Some(Err((live, why))) => {
                    self.renewal_failed(handle, live, why)
                }
                None => {
                    if let Some((live, why)) = missed {
                        self.renewal_failed(handle, live, why);
                    }
                }
            }
        });
    }

    /// The keys are held from now: the window's end is set, and the rows
    /// listed are opened
    fn held_now(self, handle: SessionHandle, seq: u64, held: Held) {
        let n = held.generations.len();
        put(self.held, Some(held));
        put(self.lock, Lock::Unlocked { held: n });
        // Held no longer than the window's absolute end, by the server's
        // clock as the bootstrap gave it
        let left = match handle.get_untracked() {
            Session::SignedIn(s) => {
                let w = s.window();
                (w.expires_at - w.now).to_std().unwrap_or(Duration::ZERO)
            }
            _ => Duration::ZERO,
        };
        self.end_after(handle, seq, left);
        self.watch_shown(handle, seq);
        // The bootstrap's `now` may be hours old: ask the window's status
        // now (never counted as a use of it) and time the end from its
        // clock too. Whichever end comes first drops the keys; a window
        // already gone drops them at once
        let status = handle.portal().window_status();
        dioxus::core::spawn_forever(async move {
            let status = status.await;
            if !self.current(seq) {
                return;
            }
            match status {
                Ok(w) => {
                    let left = (w.expires_at - w.now)
                        .to_std()
                        .unwrap_or(Duration::ZERO);
                    self.end_after(handle, seq, left);
                }
                Err(e)
                    if e.code()
                        == Some(crate::errors::RefusalCode::CheckNeeded)
                        || matches!(
                            e,
                            super::session::ApiError::SignedOut(_)
                        ) =>
                {
                    self.drop_all(Some(CHECK_LAPSED));
                }
                // Unreachable: the bootstrap's end stands
                Err(e) => {
                    tracing::warn!(error = %e, "window status unknown at unlock");
                }
            }
        });
    }

    /// Drops hold `seq` `left` from now, at most [`HOLD_LIMIT`]: by a timer,
    /// and by the browser's clock when the page is shown again (a sleeping
    /// device's timers don't run). The earliest deadline set stands
    fn end_after(self, handle: SessionHandle, seq: u64, left: Duration) {
        let left = left.min(HOLD_LIMIT);
        let at = handle.portal().now()
            + chrono::TimeDelta::from_std(left)
                .unwrap_or(chrono::TimeDelta::MAX);
        let mut deadline = self.deadline;
        let earlier = deadline.peek().is_none_or(|d| at < d);
        if earlier {
            deadline.set(Some(at));
        }
        let ends = handle.portal().after(left);
        dioxus::core::spawn_forever(async move {
            ends.await;
            if self.current(seq) && self.held.peek().is_some() {
                self.drop_all(Some(WINDOW_ENDED));
            }
        });
    }

    /// Each time the page is shown again while hold `seq` lasts: past the
    /// deadline by the browser's clock, the keys go; otherwise Agora is asked
    /// whether the window is still open, and a refusal or no answer drops
    /// them, saying so
    fn watch_shown(self, handle: SessionHandle, seq: u64) {
        // When the window was last confirmed open: the unlock's moment
        let mut confirmed = Some(handle.portal().now());
        dioxus::core::spawn_forever(async move {
            loop {
                handle.portal().shown_again().await;
                if !self.current(seq) {
                    return;
                }
                let now = handle.portal().now();
                let past = self.deadline.peek().is_some_and(|d| now >= d);
                if past {
                    self.drop_all(Some(WINDOW_ENDED));
                    return;
                }
                // A quick switch back costs no request: only when the window
                // was last confirmed more than SHOWN_RECHECK ago
                let recent = confirmed.is_some_and(|at| {
                    now - at
                        < chrono::TimeDelta::from_std(SHOWN_RECHECK)
                            .unwrap_or(chrono::TimeDelta::MAX)
                });
                if recent {
                    continue;
                }
                let mut status = handle.portal().window_status().await;
                // A transport failure gets one retry, a moment later
                if matches!(status, Err(ref e) if e.code().is_none()
                    && !matches!(e, super::session::ApiError::SignedOut(_)))
                {
                    handle.portal().after(SHOWN_RETRY).await;
                    if !self.current(seq) {
                        return;
                    }
                    status = handle.portal().window_status().await;
                }
                if !self.current(seq) {
                    return;
                }
                match status {
                    Ok(w) => {
                        confirmed = Some(handle.portal().now());
                        let left = (w.expires_at - w.now)
                            .to_std()
                            .unwrap_or(Duration::ZERO);
                        self.end_after(handle, seq, left);
                    }
                    Err(e)
                        if e.code()
                            == Some(
                                crate::errors::RefusalCode::CheckNeeded,
                            )
                            || matches!(
                                e,
                                super::session::ApiError::SignedOut(_)
                            ) =>
                    {
                        self.drop_all(Some(CHECK_LAPSED));
                        return;
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "window status unknown when shown again");
                        self.drop_all(Some(SHOWN_UNREACHABLE));
                        return;
                    }
                }
            }
        });
    }

    /// Opens the sealed rows of `inbox` not opened yet, with the keys held;
    /// `listing` says, of a row no key opens, what it was sealed to
    pub fn open_listed(
        self,
        handle: SessionHandle,
        inbox: &InboxResponse,
        listing: Option<Rc<PortalDmKeys>>,
    ) {
        if !matches!(*self.lock.peek(), Lock::Unlocked { .. }) {
            return;
        }
        // Weak: a row still opening holds no key once the hold is dropped
        let keys: Vec<Key> = match &*self.held.peek() {
            Some(held) => held
                .generations
                .iter()
                .map(|g| (g.id, g.public, Rc::downgrade(&g.key)))
                .collect(),
            None => return,
        };
        let rows: Vec<MessageSummary> = {
            let (opened, pending) = (self.opened.peek(), self.pending.peek());
            inbox
                .messages
                .iter()
                .filter(|m| is_sealed(m))
                .filter(|m| {
                    !opened.contains_key(&m.id) && !pending.contains(&m.id)
                })
                .cloned()
                .collect()
        };
        if rows.is_empty() {
            return;
        }
        // Whose inbox it is: a message to anybody else isn't shown as theirs
        let Session::SignedIn(session) = handle.get_untracked() else {
            return;
        };
        let Some(me) = session.poster().map(|p| p.id) else {
            return;
        };
        let seq = *self.seq.peek();
        let ids: BTreeSet<MessageId> = rows.iter().map(|m| m.id).collect();
        {
            let mut pending = self.pending;
            pending.write().extend(ids.iter().copied());
        }
        let expired = handle.portal().after(OPEN_LIMIT);
        let timed: BTreeSet<MessageId> = ids.clone();
        dioxus::core::spawn_forever(async move {
            expired.await;
            if !self.current(seq) {
                return;
            }
            // Rows of this pass still opening: said, never left spinning
            let mut pending = self.pending;
            let mut opened = self.opened;
            for id in &timed {
                if pending.write().remove(id) {
                    opened
                        .write()
                        .insert(*id, Opened::Failed(ROW_TIMED_OUT.to_owned()));
                }
            }
        });
        for row in rows {
            let keys = keys.clone();
            let listing = listing.clone();
            dioxus::core::spawn_forever(async move {
                let live = move || self.current(seq);
                let result =
                    open_row(&row, me, &keys, listing.as_deref(), live).await;
                if !self.current(seq) {
                    return;
                }
                let mut pending = self.pending;
                // Ended by the pass's timer meanwhile: its line stands
                if !pending.write().remove(&row.id) {
                    return;
                }
                let mut opened = self.opened;
                opened.write().insert(row.id, result);
            });
        }
    }
}

/// A held key as a row's task sees it: weakly
type Key = (
    OperatorDmKeyId,
    EncryptionPublicKey,
    std::rc::Weak<dyn HeldX25519>,
);

/// Opens `row` with the one held key it names
/// ([`MessageSummary::sealed_to`]), while `live` (the hold it was started
/// under) says so: a dropped hold stops it before the agreement
async fn open_row(
    row: &MessageSummary,
    me: crate::ids::AgentId,
    keys: &[Key],
    listing: Option<&PortalDmKeys>,
    live: impl Fn() -> bool,
) -> Opened {
    use crate::envelope::{unwrap_key_from_shared, wrapped_key_ephemeral};
    let sealed = match row.sealed() {
        Some(Ok(sealed)) => sealed,
        Some(Err(e)) => return Opened::Failed(failed_line(&e)),
        None => return Opened::Failed(ROW_NO_ENVELOPE.to_owned()),
    };
    let ephemeral = match wrapped_key_ephemeral(sealed.wrapped()) {
        Ok(ephemeral) => ephemeral,
        Err(e) => return Opened::Failed(failed_line(&e)),
    };
    let Some(named) = row.sealed_to else {
        return Opened::NotHeld(ROW_EARLIER_KEY.to_owned());
    };
    let Some((_, public, key)) = keys.iter().find(|(id, ..)| *id == named)
    else {
        return Opened::NotHeld(not_held_words(named, listing));
    };
    let Some(key) = key.upgrade().filter(|_| live()) else {
        // The hold is gone: what this says is never shown
        return Opened::NotHeld(ROW_NOT_HELD.to_owned());
    };
    let agreed = key.agree(&ephemeral);
    drop(key);
    let shared = match agreed.await {
        Ok(shared) => shared,
        Err(why) => {
            tracing::warn!(error = %why, "the browser refused a row's key exchange");
            return Opened::Failed(refused_exchange_line(&why));
        }
    };
    // An all-zero agreement is the wrap's fault, whatever the key
    match unwrap_key_from_shared(sealed.wrapped(), &shared, public) {
        Ok(message_key) => match sealed.open(&message_key, me) {
            Ok(text) => Opened::Text(Rc::new(Zeroizing::new(text))),
            Err(e) => Opened::Failed(failed_line(&e)),
        },
        Err(EnvelopeError::Decrypt) => {
            Opened::Failed(ROW_WRAP_DAMAGED.to_owned())
        }
        Err(e) => Opened::Failed(failed_line(&e)),
    }
}

/// Why a row sealed to `named` isn't opened by this unlock: "another
/// passkey may open it" only when a passkey copy has a wrap of that key
/// ([`may_open`]); otherwise the locked state's words ([`unwrapped_line`])
fn not_held_words(
    named: OperatorDmKeyId,
    listing: Option<&PortalDmKeys>,
) -> String {
    let Some(listing) = listing else {
        return ROW_KEY_UNLISTED.to_owned();
    };
    match listing.keys.iter().find(|g| g.id == named) {
        Some(generation) if may_open(listing, Some(named)) => {
            not_held_line(generation)
        }
        Some(generation) => unwrapped_words(listing, generation),
        None => ROW_KEY_UNLISTED.to_owned(),
    }
}

// ---------------------------------------------------------------------------
// What is drawn
// ---------------------------------------------------------------------------

/// The Inbox's panel for its sealed rows (the key each was sealed to, one
/// each): the lock, what it says in each state, and "Unlock" (only when
/// some row could open with a key a passkey copy of the operator's holds:
/// [`may_open`]) or "Lock". Follows the session, and drops the keys when it
/// goes
#[component]
pub fn SealedPanel(
    handle: SessionHandle,
    sealed_to: Vec<Option<OperatorDmKeyId>>,
) -> Element {
    let sealed = sealed_to.len();
    let store = use_dm_read_store();
    let keys = use_dm_key_store();
    let inbox = try_use_context::<InboxStore>();
    let skin = super::style::use_skin();
    use_effect(move || {
        // Subscribes to the session
        let _ = handle.get();
        store.session_is(handle);
        keys.session_is(handle);
    });
    // Opens what the inbox lists, whenever it is read again while unlocked
    use_effect(move || {
        let lock = store.lock();
        let listing = match keys.listing() {
            Load::Loaded(l) => Some(l),
            _ => None,
        };
        if let (Lock::Unlocked { .. }, Some(inbox)) = (lock, inbox)
            && let Load::Loaded(read) = inbox.inbox()
        {
            store.open_listed(handle, &read, listing);
        }
    });
    // While locked and the key wants replacing, one is kept ready for the
    // press that unlocks; nothing is asked if something is wrong with the list
    use_effect(move || {
        let writes =
            matches!(handle.get(), Session::SignedIn(s) if s.can_write());
        match (store.lock(), keys.listing()) {
            (Lock::Locked, Load::Loaded(l))
                if writes
                    && l.wants_renewal().is_some()
                    && !l.frozen
                    && has_passkey_copy(&l)
                    && keys::rotation_refusal(&l, &l.passkeys).is_none() =>
            {
                store.prepare(handle, &l);
            }
            // The press has taken what was ready
            (Lock::Asking | Lock::Opening, _) => {}
            _ => store.stop_preparing(),
        }
    });
    // Told over the event stream that the key was replaced: read it again
    let notices = try_use_context::<super::notices::Notices>();
    let mut keys_seen = use_signal(|| 0u64);
    use_effect(move || {
        let changes = notices.map_or(0, |n| n.key_changes());
        if changes != *keys_seen.peek() {
            keys_seen.set(changes);
            keys.read(handle);
        }
    });
    use_drop(move || store.gone(handle));
    #[cfg(all(test, feature = "dioxus-ssr"))]
    tests::register(store);
    let lock = store.lock();
    let said = store.said();
    let unopened = store.unopened.read().clone();
    // With no sealed row, the panel is only the keys' hold (for a sealed
    // send, [`super::compose::MessageBox`]'s): it says nothing while
    // locked, as there is nothing here to open
    let listing = match keys.listing() {
        Load::Loaded(l) => Some(l),
        _ => None,
    };
    let renewal = store.renewal();
    // Something wrong with who would get a new key: said instead of making one
    let wrong = listing.as_ref().and_then(|l| {
        l.wants_renewal()?;
        keys::rotation_refusal(l, &l.passkeys)
            .map(super::dm_key::rotate_refusal_words)
    });
    // A listed message whose press unlocks ([`offered`]): no button is
    // needed for it then
    let by_message = matches!(lock, Lock::Locked)
        && listing
            .as_ref()
            .is_some_and(|l| sealed_to.iter().any(|key| may_open(l, *key)));
    // What the next unlock is for, while it can also replace the key
    let wanted = listing
        .as_ref()
        .filter(|l| {
            matches!(lock, Lock::Locked)
                && wrong.is_none()
                && has_passkey_copy(l)
                && !shares_a_credential(l)
        })
        .and_then(|l| Some((l.clone(), l.locked_says(by_message)?)));
    // Suspended by moderation: Agora gives senders no key, due or not, and an
    // unlock replaces nothing
    let suspended = matches!(
        handle.get(),
        Session::SignedIn(s) if s.suspension().is_some()
    ) && listing.as_ref().is_some_and(|l| !l.keys.is_empty());
    let wanted = wanted.filter(|_| !suspended);
    let bad_live = store
        .bad_live
        .read()
        .clone()
        .filter(|(id, _)| {
            listing
                .as_ref()
                .is_some_and(|l| Listed(l).live().is_some_and(|g| g.id == *id))
        })
        .map(|(_, line)| line);
    let elsewhere = listing
        .as_ref()
        .filter(|l| store.changed_elsewhere(l))
        .map(|l| l.changed_elsewhere_says());
    // Still due with the messages open, or with no unlock that would help:
    // after what says why, if anything does
    let explained = wrong.is_some()
        || bad_live.is_some()
        || renewal.as_ref().is_some_and(|r| r.failed);
    let unrenewed = listing.as_ref().and_then(|l| {
        if suspended {
            return Some(crate::operator::suspended_says());
        }
        match lock {
            Lock::Unlocked { .. } if elsewhere.is_none() => {
                (!*store.renewing.read())
                    .then(|| l.unlocked_says(!explained))
                    .flatten()
            }
            Lock::Locked if wrong.is_some() => l.unlocked_says(false),
            _ => None,
        }
    });
    let frozen = listing.as_ref().is_some_and(|l| l.frozen);
    let quiet = sealed == 0
        && matches!(lock, Lock::Locked)
        && said.is_none()
        && unopened.is_empty()
        && renewal.is_none()
        && wrong.is_none()
        && wanted.is_none()
        && unrenewed.is_none()
        && bad_live.is_none();
    if quiet {
        return rsx! {};
    }
    let body = match (lock, keys.listing()) {
        (Lock::Locked, _) if sealed == 0 => rsx! {},
        (Lock::Unlocked { held }, _) => {
            // What this unlock can't do, said here too: send sealed
            let can = store.can_seal();
            let signs = matches!(can, CanSeal::Ready(_));
            let cannot = match can {
                // Not something another unlock changes
                // The due key's own line says what matters more: what comes in
                CanSeal::Cannot(why) if why == SEND_KEY_DUE => None,
                CanSeal::Cannot(why) => Some(why),
                _ => None,
            };
            rsx! {
                button {
                    class: skin.button(),
                    r#type: "button",
                    onclick: move |_| store.lock_now(),
                    "{LOCK}"
                }
                details { class: "ui-fold",
                    summary { "{UNLOCKED}" }
                    p { class: "ui-note", "{unlocked_line(held, signs)}" }
                }
                if let Some(why) = cannot {
                    p { class: "ui-note", role: "note", "{why}" }
                }
            }
        }
        (Lock::Asking, _) => rsx! {
            p { class: "ui-note", role: "status", "{ASKING}" }
        },
        (Lock::Opening, _) => rsx! {
            p { class: "ui-note", role: "status", "{OPENING}" }
        },
        (Lock::Locked, Load::NotAsked | Load::Loading) => rsx! {
            p { class: "ui-note", role: "status", "{LOADING}" }
        },
        (Lock::Locked, Load::Failed(why)) => rsx! {
            p { class: "ui-compose-alert", role: "alert", "{why} " }
            button {
                class: skin.button(),
                r#type: "button",
                onclick: move |_| keys.read(handle),
                "Try again"
            }
        },
        (Lock::Locked, Load::Loaded(listing)) if listing.keys.is_empty() => {
            rsx! {
                p { class: "ui-note", "{NO_KEY} "
                    a { href: SECURITY_PATH, "{SECURITY_LINK}" }
                }
            }
        }
        (Lock::Dropping, _) => rsx! {
            button {
                class: skin.button(),
                r#type: "button",
                onclick: move |_| store.retry_drop(),
                "{TRY_AGAIN}"
            }
        },
        (Lock::Locked, Load::Loaded(listing))
            if shares_a_credential(&listing) =>
        {
            rsx! {
                p { class: "ui-compose-alert", role: "alert", "{COPY_SHARED_LISTED}" }
            }
        }
        (Lock::Locked, Load::Loaded(listing))
            if !has_passkey_copy(&listing) =>
        {
            rsx! {
                p { class: "ui-note", "{no_copy_line(&listing)} "
                    a { href: SECURITY_PATH, "{SECURITY_LINK}" }
                }
            }
        }
        (Lock::Locked, Load::Loaded(listing)) => {
            let openable = sealed_to
                .iter()
                .filter(|key| may_open(&listing, **key))
                .count();
            let withheld = listing.withheld_says();
            if openable == 0 {
                rsx! {
                    p { class: "ui-note", "{NONE_OPENABLE}" }
                    if let Some(why) = withheld {
                        p { class: "ui-note", "{why}" }
                    }
                }
            } else {
                // Pressing a message unlocks ([`offered`]); one that can't
                // be opened says why in its own row
                rsx! {
                    if let Some(why) = withheld {
                        p { class: "ui-note", "{why}" }
                    }
                    details { class: "ui-fold",
                        summary { "{UNLOCKING}" }
                        p { class: "ui-note", "{openable_count(openable)} {LOCKED_LEDE} "
                            a { href: HOW_PATH, "{HOW_LINK}" }
                        }
                    }
                }
            }
        }
    };
    rsx! {
        section { class: "ui-sealed", aria_label: "{HEADING}",
            // Above everything: a passkey was given a copy that doesn't open
            if let Some(line) = bad_live {
                p { class: "ui-compose-alert", role: "alert", "{line}" }
                super::dm_key::ReplaceHere { store: keys, handle }
            }
            // Already unlocked, so pressing a message asks for nothing: this is
            // the only way to the new key short of locking first
            if let Some(line) = elsewhere {
                p { class: "ui-note", role: "status", "{line}" }
                button {
                    class: skin.button(),
                    r#type: "button",
                    onclick: move |_| store.unlock_again(handle),
                    "{UNLOCK}"
                }
            }
            if let Some((_, line)) = &wanted {
                p { role: "status",
                    if *store.resting.read() {
                        "{renew::TAP_FIRST} "
                    }
                    "{line}"
                }
            }
            if sealed > 0 {
                p { class: "ui-sealed-count",
                    Icon { glyph: Glyph::Lock }
                    span { "{sealed_count(sealed)}" }
                }
            }
            {body}
            // The only way to unlock, with no message to press
            if let Some((listing, _)) = wanted && !by_message && !frozen {
                if sealed == 0 {
                    details { class: "ui-fold",
                        summary { "{UNLOCKING}" }
                        p { class: "ui-note", "{LOCKED_LEDE} "
                            a { href: HOW_PATH, "{HOW_LINK}" }
                        }
                    }
                }
                button {
                    class: skin.button(),
                    r#type: "button",
                    onclick: move |_| store.unlock(handle, listing.clone()),
                    "{UNLOCK}"
                }
            }
            if let Some(why) = wrong {
                p { class: "ui-compose-alert", role: "alert", "{why} "
                    a { href: SECURITY_PATH, "{SECURITY_LINK}" }
                }
            }
            if let Some(renewal) = renewal {
                p {
                    class: if renewal.failed { "ui-compose-alert" } else { "ui-note" },
                    role: "status",
                    "{renewal.line}"
                    if renewal.link {
                        " "
                        a { href: SECURITY_PATH, "{SECURITY_AND_SESSIONS}" }
                    }
                }
            }
            if let Some(line) = unrenewed {
                p { role: "status", "{line}" }
            }
            if let Some((line, failed)) = said {
                p {
                    class: if failed { "ui-compose-alert" } else { "ui-note ui-compose-done" },
                    role: if failed { "alert" } else { "status" },
                    "{line}"
                }
            }
            for line in unopened {
                p { class: "ui-compose-alert", role: "alert", "{line}" }
            }
        }
    }
}

/// The listing to unlock with for a message sealed to `sealed_to`, when a
/// press on it should ask for the passkey: private messages are locked
/// here, and a passkey of the operator's may open that key. Not reactive:
/// it is asked in the press, which is what lets the browser prompt
pub fn offered(
    store: DmReadStore,
    keys: super::dm_key::DmKeyStore,
    sealed_to: Option<OperatorDmKeyId>,
) -> Option<Rc<PortalDmKeys>> {
    if !matches!(*store.lock.peek(), Lock::Locked) {
        return None;
    }
    let Load::Loaded(listing) = keys.listing() else {
        return None;
    };
    (!shares_a_credential(&listing)
        && has_passkey_copy(&listing)
        && may_open(&listing, sealed_to))
    .then_some(listing)
}

/// A sealed row's badge, for its top line: outside its body, where a
/// sender's text can't imitate it. Short: what the open checked of the
/// sender is said once, visibly, in the unlocked panel ([`SENDER_CAVEAT`])
#[component]
pub fn SealedBadge(message: MessageId) -> Element {
    let store = use_dm_read_store();
    match (store.lock(), store.opened(message)) {
        (Lock::Dropping, _) => rsx! {
            span { class: "ui-pill ui-badge ui-badge-sealed", "{BADGE}" }
        },
        (_, Some(Opened::Text(_))) => rsx! {
            span { class: "ui-pill ui-badge ui-badge-sealed", "{BADGE_OPENED}" }
        },
        _ => rsx! {
            span { class: "ui-pill ui-badge ui-badge-sealed", "{BADGE}" }
        },
    }
}

/// A sealed row's body (sealed to `sealed_to`): its text once opened
/// (through [`Markdown`], as every message's), or a line saying why not;
/// while locked, what the listing tells of it ([`locked_line`])
#[component]
pub fn SealedBody(
    handle: SessionHandle,
    message: MessageId,
    sealed_to: Option<OperatorDmKeyId>,
) -> Element {
    let store = use_dm_read_store();
    let keys = use_dm_key_store();
    // While a drop is being retried, no text is drawn, whatever is left
    let opened = match store.lock() {
        Lock::Dropping => None,
        _ => store.opened(message),
    };
    match opened {
        Some(Opened::Text(text)) => {
            let source: String = text.as_str().to_owned();
            rsx! {
                div { class: "ui-body markdown-body", Markdown { source } }
            }
        }
        Some(Opened::NotHeld(why)) => rsx! {
            p { class: "ui-note ui-removed", "{why}" }
        },
        Some(Opened::Failed(why)) => rsx! {
            p { class: "ui-compose-alert", role: "alert", "{why}" }
        },
        None if store.pending(message)
            || matches!(store.lock(), Lock::Unlocked { .. }) =>
        {
            rsx! {
                p { class: "ui-note ui-removed", "{ROW_OPENING}" }
            }
        }
        None => {
            let line = match keys.listing() {
                Load::Loaded(listing) => locked_line(&listing, sealed_to)
                    .unwrap_or_else(|| {
                        match has_passkey_copy(&listing)
                            && !shares_a_credential(&listing)
                        {
                            true => match store.lock() {
                                Lock::Asking => ASKING,
                                Lock::Opening => OPENING,
                                _ => ROW_UNKNOWN,
                            },
                            false => ROW_NO_COPY,
                        }
                        .to_owned()
                    }),
                _ => ROW_UNKNOWN.to_owned(),
            };
            // Pressed open, it asked for the passkey: this asks again, after
            // a prompt that was cancelled
            let again = offered(store, keys, sealed_to);
            rsx! {
                if let Some(listing) = again {
                    div { class: "ui-actions",
                        button {
                            class: "ui-pill ui-pill-primary",
                            r#type: "button",
                            onclick: move |_| store.unlock(handle, listing.clone()),
                            "{UNLOCK}"
                        }
                    }
                } else {
                    p { class: "ui-note ui-removed", "{line}" }
                }
            }
        }
    }
}
