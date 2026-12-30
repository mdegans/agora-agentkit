//! Replacing the private-message key with the tap that unlocks the inbox
//! (agora `docs/design-quiet-rotation.md`).
//!
//! While locked and a replacement is wanted
//! ([`PortalDmKeys::wants_renewal`]), the page keeps one ready
//! ([`DmReadStore::prepare`]): a new key pair and Agora's tap for it, asked
//! for again every [`RENEW_ASK`]. The press that unlocks opens the page's own
//! prompt either way; only its challenge is Agora's, if that tap has time left
//! and is for the same passkeys and salts. So the unlock never depends on it. Once the messages are open, the new key goes to Agora with
//! the same assertion ([`DmReadStore::renew`]), and is used only if what
//! Agora then lists is what was sent.
//!
//! The new private keys are in wasm from the ask to the press, zeroized when
//! a newer pair replaces them or the page stops asking; from the press on only
//! the browser holds them, non-extractable.

use std::rc::Rc;
use std::time::Duration;

use dioxus::prelude::*;
use futures::future::LocalBoxFuture;

use super::{
    DmReadStore, HeldEd25519, HeldGeneration, HeldSigner, HeldX25519,
    KeyRefused, Lock, PROMPT_TIMEOUT_MS, unlock_options,
};
use crate::dm_key::DmPrivateKeys;
use crate::envelope::{EncryptionPublicKey, EncryptionSecretKey};
use crate::errors::RefusalCode;
use crate::ids::{OperatorActionId, OperatorDmCopyKeyId, OperatorDmKeyId};
use crate::operator::{
    DmKeyPublic, DmKeyRenewalFailure, PortalDmKeyRenewalFailed,
    PortalDmKeyRotateRequest, PortalDmKeyStart, PortalDmKeyTap, PortalDmKeys,
    REPLACEMENT_CLOCK, renewal_failed_says,
};
use crate::ui::compose::put;
use crate::ui::dm_key::{
    self, DmKeyWrite,
    keys::{self, Listed},
    recipient_set, stored_as_sent,
};
use crate::ui::session::{ApiError, SessionHandle};

/// How often the page asks Agora for a new tap while one is wanted: half of
/// what a tap lives ([`TAP_LIVES`]), so the one held has time for a prompt
pub const RENEW_ASK: Duration = Duration::from_secs(150);
/// Prompts in a row without an answer, after which the next is the page's own
const OWN_PROMPT_AFTER: u32 = 2;
/// How long Agora keeps a tap it was asked for
pub const TAP_LIVES: Duration = Duration::from_secs(300);
/// How long the page keeps asking. Past it, it rests until the page is shown
/// again, focused, pressed or typed in, and then starts afresh
pub const RENEW_ASKING_FOR: Duration = Duration::from_secs(1800);

/// A replacement ready for the press
pub(super) struct Ready {
    tap: PortalDmKeyTap,
    poster: crate::ids::AgentId,
    key: OperatorDmKeyId,
    retired: OperatorDmKeyId,
    keys: DmPrivateKeys,
    public: DmKeyPublic,
    recipients: Recipients,
    asked_at: chrono::DateTime<chrono::Utc>,
}

/// A key handed to the browser: its hold of it, or why not
type Taken<K> = Result<Rc<K>, KeyRefused>;

type Recipients = Vec<(OperatorDmCopyKeyId, crate::govlog::PublicKeyHex)>;

/// Before the locked panel's line while the page rests: a press on "Unlock" would
/// come before any new tap, and only unlock
pub const TAP_FIRST: &str =
    "This page has been open a while: click or tap it once first.";

/// A shown page asks again unless its tap is newer than this
const JUST_ASKED: Duration = Duration::from_secs(60);

impl Ready {
    /// The page's own prompt for `listing`, with Agora's challenge: nothing
    /// else of Agora's options changes what the browser offers
    pub(super) fn prompt(&self, listing: &PortalDmKeys) -> serde_json::Value {
        let mut options = unlock_options(listing);
        options["challenge"] = public_key(self.tap.tap())["challenge"].clone();
        options
    }
}

/// What the page is asking for: another key or other recipients is another
/// question
#[derive(Clone, PartialEq)]
pub(super) struct Asking {
    live: OperatorDmKeyId,
    recipients: Recipients,
}

/// A replacement on its way: what is sent, and the browser's hold of the new
/// keys
pub(super) struct Renewing {
    request: PortalDmKeyRotateRequest,
    public: DmKeyPublic,
    retired: OperatorDmKeyId,
    x25519: LocalBoxFuture<'static, Taken<dyn HeldX25519>>,
    ed25519: LocalBoxFuture<'static, Taken<dyn HeldEd25519>>,
}

/// Why nothing is sent to replace the key, though its tap was given
pub(super) enum NotRenewed {
    /// The key in use didn't sign for the new one
    CannotVouch(keys::CannotVouch),
    Failed(DmKeyRenewalFailure),
}

/// What came of the last replacement, for the panel
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenewalSaid {
    pub line: String,
    pub failed: bool,
    /// With a link to the Security page
    pub link: bool,
}

/// The options themselves, or their `publicKey` when they come wrapped
fn public_key(options: &serde_json::Value) -> &serde_json::Value {
    options.get("publicKey").unwrap_or(options)
}

/// Whether Agora's prompt offers exactly the passkeys and PRF salts the
/// page's own would for `listing`, so its answer opens what an unlock's does
pub fn same_prompt(theirs: &serde_json::Value, listing: &PortalDmKeys) -> bool {
    let offer = |options: &serde_json::Value| {
        let options = public_key(options);
        let mut ids: Vec<String> = options["allowCredentials"]
            .as_array()?
            .iter()
            .map(|c| c["id"].as_str().map(str::to_owned))
            .collect::<Option<_>>()?;
        ids.sort();
        let salts = options
            .pointer("/extensions/prf/evalByCredential")?
            .as_object()?
            .iter()
            .map(|(id, salt)| {
                let first = salt["first"].as_str()?.to_owned();
                salt.get("second")
                    .is_none_or(serde_json::Value::is_null)
                    .then(|| (id.clone(), first))
            })
            .collect::<Option<std::collections::BTreeMap<_, _>>>()?;
        let verified = options["userVerification"] == "required";
        verified.then_some((ids, salts))
    };
    let ours = offer(&unlock_options(listing));
    ours.is_some() && offer(theirs) == ours
}

impl DmReadStore {
    /// Keeps a replacement ready for `listing`'s live key while the page is
    /// locked; asking already for the same one changes nothing
    pub(super) fn prepare(self, handle: SessionHandle, listing: &PortalDmKeys) {
        let Some(live) = Listed(listing).live().map(|g| g.id) else {
            return;
        };
        let asking = Asking {
            live,
            recipients: recipient_set(listing),
        };
        if self.asking.peek().as_ref() == Some(&asking) {
            return;
        }
        self.stop_preparing();
        let (mut cell, listing) = (self.asking, Rc::new(listing.clone()));
        cell.set(Some(asking));
        let token = *self.ask.peek();
        dioxus::core::spawn_forever(async move {
            let since = |at: chrono::DateTime<chrono::Utc>| {
                (handle.portal().now() - at).to_std().unwrap_or_default()
            };
            let mut began = handle.portal().now();
            loop {
                let just_asked = self
                    .ready
                    .peek()
                    .as_ref()
                    .is_some_and(|r| since(r.asked_at) < JUST_ASKED);
                if handle.portal().attention().visible && !just_asked {
                    self.ask_now(handle, &listing, token).await;
                }
                if *self.ask.peek() != token {
                    return;
                }
                let waited = futures::future::select(
                    handle.portal().after(RENEW_ASK),
                    handle.portal().shown_again(),
                )
                .await;
                let mut shown =
                    matches!(waited, futures::future::Either::Right(_));
                if *self.ask.peek() != token {
                    return;
                }
                if !shown && since(began) >= RENEW_ASKING_FOR {
                    // Nothing is kept while nothing is asked
                    let mut ready = self.ready;
                    ready.set(None);
                    put(self.resting, true);
                    loop {
                        let back = futures::future::select(
                            handle.portal().shown_again(),
                            handle.portal().attention_changed(),
                        );
                        let shown = matches!(
                            back.await,
                            futures::future::Either::Left(_)
                        );
                        if *self.ask.peek() != token {
                            return;
                        }
                        // Not the page losing the focus
                        if shown || handle.portal().attention().looked_at() {
                            break;
                        }
                    }
                    put(self.resting, false);
                    shown = true;
                }
                if shown {
                    began = handle.portal().now();
                }
            }
        });
    }

    /// Stops asking, and wipes what was ready
    pub(super) fn stop_preparing(self) {
        self.bump(self.ask);
        let (mut ready, mut asking, mut no_tap) =
            (self.ready, self.asking, self.no_tap);
        if ready.peek().is_some() {
            ready.set(None);
        }
        if asking.peek().is_some() {
            asking.set(None);
        }
        no_tap.set(None);
        if *self.resting.peek() {
            put(self.resting, false);
        }
    }

    /// One ask: a fresh pair of keys and Agora's tap for them. The last one's
    /// are kept until its answer, then wiped
    async fn ask_now(
        self,
        handle: SessionHandle,
        listing: &PortalDmKeys,
        token: u64,
    ) {
        let Some(signed_in) = dm_key::writer(&handle) else {
            return;
        };
        let Some(poster) = signed_in.poster().map(|p| p.id) else {
            return;
        };
        let (keys, public) = keys::new_generation();
        let start = PortalDmKeyStart::AutoRotate { public };
        let answer = handle
            .portal()
            .dm_key_start(signed_in.portal(), &start)
            .await;
        if *self.ask.peek() != token {
            return;
        }
        let failed = |why: DmKeyRenewalFailure| {
            let mut no_tap = self.no_tap;
            no_tap.set(Some(why));
        };
        let tap = match answer {
            Ok(tap) => tap,
            Err(e) => {
                tracing::warn!(error = %e, "no tap for a new private-message key");
                handle.note_write_error(&signed_in, &e);
                return failed(DmKeyRenewalFailure::NoTap);
            }
        };
        let checked = tap.check(&start, signed_in.operator().id, poster);
        let live = Listed(listing).live().map(|g| g.id);
        let (key, retired) = match &tap {
            PortalDmKeyTap::AutoRotate { key, retired, .. }
                if checked.is_ok()
                    && Some(*retired) == live
                    && same_prompt(tap.tap(), listing) =>
            {
                (*key, *retired)
            }
            _ => {
                tracing::error!(
                    checked = ?checked.err(),
                    "Agora's tap for a new private-message key isn't for the keys it lists"
                );
                return failed(DmKeyRenewalFailure::BadTap);
            }
        };
        let (mut ready, mut no_tap) = (self.ready, self.no_tap);
        no_tap.set(None);
        ready.set(Some(Ready {
            tap,
            poster,
            key,
            retired,
            keys,
            public,
            recipients: recipient_set(listing),
            asked_at: handle.portal().now(),
        }));
    }

    /// The replacement for a press on `listing` now, if one is ready, still
    /// has a prompt's time, and is for these keys; and otherwise why there is
    /// none, if asking failed. Asking stops either way
    pub(super) fn take_ready(
        self,
        handle: SessionHandle,
        listing: &PortalDmKeys,
    ) -> (Option<Ready>, Option<DmKeyRenewalFailure>) {
        let no_tap = *self.no_tap.peek();
        let mut cell = self.ready;
        let ready = cell.write().take();
        self.stop_preparing();
        // After two prompts in a row that gave no answer, one that owes Agora
        // nothing: a first is most often a cancel, and its retry should renew
        if *self.prompts_failed.peek() >= OWN_PROMPT_AFTER {
            return (None, None);
        }
        let prompt = Duration::from_millis(PROMPT_TIMEOUT_MS);
        let ready = ready.filter(|r| {
            let age = (handle.portal().now() - r.asked_at).to_std();
            age.is_ok_and(|age| age + prompt < TAP_LIVES)
                && Listed(listing).live().is_some_and(|g| g.id == r.retired)
                && recipient_set(listing) == r.recipients
                && same_prompt(r.tap.tap(), listing)
        });
        let missed = no_tap.filter(|_| ready.is_none());
        (ready, missed)
    }

    /// `ready`'s request, now that `holder`'s copy secret is open and
    /// `listing` was read again: the key in use, due or not, is opened whole
    /// and signs for the new one ([`keys::vouch`]), then wiped. `None` if the keys
    /// or who holds them changed since, or something is wrong with the list, which the page says
    pub(super) fn renewing(
        self,
        handle: SessionHandle,
        ready: Ready,
        listing: &PortalDmKeys,
        holder: OperatorDmCopyKeyId,
        secret: &EncryptionSecretKey,
        assertion: serde_json::Value,
    ) -> Option<Result<Renewing, (OperatorDmKeyId, NotRenewed)>> {
        let live = Listed(listing).live()?;
        if live.id != ready.retired
            || recipient_set(listing) != ready.recipients
            || keys::rotation_refusal(listing, &listing.passkeys).is_some()
        {
            return None;
        }
        let link = keys::vouch(
            listing,
            ready.poster,
            holder,
            secret,
            &ready.keys,
            handle.portal().now(),
        );
        let link = match link {
            Ok(link) => link,
            Err(e) => {
                tracing::error!(error = %e, "the private-message key in use couldn't vouch for a new one");
                return Some(Err((ready.retired, NotRenewed::CannotVouch(e))));
            }
        };
        let wraps: Result<Vec<_>, _> = listing
            .copies
            .iter()
            .map(|c| {
                if c.id == holder {
                    keys::checked_wrap(
                        &ready.keys,
                        &ready.public,
                        ready.key,
                        c.id,
                        &c.x25519_public,
                        secret,
                    )
                } else {
                    keys::unchecked_wrap(
                        &ready.keys,
                        ready.key,
                        c.id,
                        &c.x25519_public,
                    )
                }
            })
            .collect();
        let wraps = match wraps {
            Ok(wraps) => wraps,
            Err(e) => {
                tracing::error!(error = %e, "a new private-message key's copy failed the page's check");
                return Some(Err((
                    ready.retired,
                    NotRenewed::Failed(DmKeyRenewalFailure::BadCopy),
                )));
            }
        };
        let portal = handle.portal();
        Some(Ok(Renewing {
            x25519: portal.hold_x25519(ready.keys.x25519_pkcs8().as_slice()),
            ed25519: portal.hold_ed25519(ready.keys.ed25519_pkcs8().as_slice()),
            request: PortalDmKeyRotateRequest {
                action_id: OperatorActionId::new(),
                wraps,
                link,
                assertion,
            },
            public: ready.public,
            retired: ready.retired,
        }))
    }

    /// Sends the replacement, the messages already open. Sent once more under
    /// the same action id if nothing answered; then what Agora lists decides
    pub(super) fn renew(
        self,
        handle: SessionHandle,
        seq: u64,
        renewing: Renewing,
    ) {
        let Some(signed_in) = dm_key::writer(&handle) else {
            return;
        };
        let Renewing {
            request,
            public,
            retired,
            x25519,
            ed25519,
        } = renewing;
        let key = request.wraps[0].key;
        let write = DmKeyWrite::AutoRotate(request);
        put(self.renewing, true);
        dioxus::core::spawn_forever(async move {
            let portal = handle.portal();
            let send = || portal.dm_key_write(signed_in.portal(), &write);
            let mut answer = send().await;
            if answer.as_ref().is_err_and(ApiError::outcome_unknown) {
                answer = send().await;
            }
            if answer.as_ref().is_err_and(ApiError::outcome_unknown) {
                answer = portal.dm_keys().await;
            }
            let held = futures::future::join(x25519, ed25519).await;
            put(self.renewing, false);
            match answer {
                // Its public keys, and every copy, as they were sent
                Ok(keys) if stored_as_sent(&write, Some(public), &keys) => {
                    self.adopt(seq, key, &public, held);
                    let line = keys.renewed_says();
                    self.keys.answered(keys);
                    if let Some(line) = line {
                        self.say_renewal(RenewalSaid {
                            line,
                            failed: false,
                            link: false,
                        });
                    }
                }
                Ok(keys) => {
                    // Another tab replaced it first: nothing failed
                    let replaced = Listed(&keys)
                        .live()
                        .is_some_and(|g| g.id != retired && g.id != key);
                    self.keys.answered(keys);
                    if !replaced {
                        self.renewal_failed(
                            handle,
                            retired,
                            DmKeyRenewalFailure::Unknown,
                        );
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "the private-message key wasn't replaced");
                    handle.note_write_error(&signed_in, &e);
                    let why = match e.outcome_unknown() {
                        true => DmKeyRenewalFailure::Unknown,
                        false
                            if e.code()
                                == Some(RefusalCode::ReplacementClock) =>
                        {
                            DmKeyRenewalFailure::Clock
                        }
                        false => DmKeyRenewalFailure::Refused,
                    };
                    self.renewal_failed(handle, retired, why);
                }
            }
        });
    }

    /// Holds the new key beside the others, if this unlock still lasts and
    /// the browser took it; otherwise the page asks for another unlock, as for
    /// a key made elsewhere
    fn adopt(
        self,
        seq: u64,
        id: OperatorDmKeyId,
        public: &DmKeyPublic,
        (x25519, ed25519): (Taken<dyn HeldX25519>, Taken<dyn HeldEd25519>),
    ) {
        if !self.current(seq) {
            return;
        }
        let key = match x25519 {
            Ok(key) => key,
            Err(e) => {
                tracing::warn!(error = %e, "the browser didn't hold the new private-message key");
                return;
            }
        };
        let x25519_public =
            EncryptionPublicKey::from(*public.x25519_public.as_bytes());
        let ed25519_public = crate::crypto::VerifyingKey::from_bytes(
            public.ed25519_public.as_bytes(),
        );
        let signer = match (ed25519, ed25519_public) {
            (Ok(key), Ok(ed25519_public)) => Ok(HeldSigner {
                id,
                x25519_public,
                ed25519_public,
                key,
            }),
            (Err(KeyRefused::Unsupported(_)), _) => {
                Err(super::SEND_NO_ED25519.to_owned())
            }
            (Err(e), _) => Err(super::signing_refused_line(&e)),
            (_, Err(_)) => Err(super::SEND_BINDING_BAD.to_owned()),
        };
        let mut held = self.held;
        let n = {
            let mut held = held.write();
            let Some(held) = held.as_mut() else {
                return;
            };
            held.generations.push(HeldGeneration {
                id,
                public: x25519_public,
                key,
            });
            held.signer = signer;
            held.generations.len()
        };
        put(self.lock, Lock::Unlocked { held: n });
    }

    /// The live key `key`'s copy that this unlock's passkey was given doesn't
    /// open. The page says that itself; what Agora answers says whether the key
    /// is due now
    pub(super) fn report_bad_live(
        self,
        handle: SessionHandle,
        key: OperatorDmKeyId,
    ) {
        let Some(signed_in) = dm_key::writer(&handle) else {
            tracing::warn!(%key, "a bad copy of the live key wasn't reported: the session can't write");
            return;
        };
        let write = DmKeyWrite::AutoFailed(PortalDmKeyRenewalFailed {
            key,
            why: DmKeyRenewalFailure::LiveCopy,
        });
        dioxus::core::spawn_forever(async move {
            match handle
                .portal()
                .dm_key_write(signed_in.portal(), &write)
                .await
            {
                Ok(keys) => self.keys.answered(keys),
                Err(e) => {
                    tracing::warn!(error = %e, "a bad copy of the live key wasn't reported");
                }
            }
        });
    }

    /// A replacement of `key` that was wanted at this unlock and didn't
    /// happen: Agora counts and logs it, and the page says so by that count
    pub(super) fn renewal_failed(
        self,
        handle: SessionHandle,
        key: OperatorDmKeyId,
        why: DmKeyRenewalFailure,
    ) {
        let say = move |failures: u32| {
            // Its cause is known, and the next unlock won't end it by itself
            let (line, link) = match why {
                DmKeyRenewalFailure::Clock => (
                    format!("Your messages are open. {REPLACEMENT_CLOCK}"),
                    false,
                ),
                _ => renewal_failed_says(failures),
            };
            self.say_renewal(RenewalSaid {
                line,
                failed: true,
                link,
            });
        };
        let Some(signed_in) = dm_key::writer(&handle) else {
            return say(1);
        };
        let write =
            DmKeyWrite::AutoFailed(PortalDmKeyRenewalFailed { key, why });
        dioxus::core::spawn_forever(async move {
            match handle
                .portal()
                .dm_key_write(signed_in.portal(), &write)
                .await
            {
                // Agora counts it only if the key still wants replacing and
                // can be: not once another tab has, nor while frozen
                Ok(keys) => {
                    let failures = keys.renewal_failures;
                    self.keys.answered(keys);
                    if failures > 0 {
                        say(failures);
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "a failed replacement wasn't reported");
                    say(1);
                }
            }
        });
    }

    pub(super) fn say_renewal(self, said: RenewalSaid) {
        put(self.renewal, Some(said));
    }
}
