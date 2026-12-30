//! The operator poster's private-message (DM) key on the Security page
//! (agora `docs/design-operator-posting.md`, Track B, build step B3):
//! whether each passkey was given a copy, and the changes, each behind the
//! server's bound passkey tap (0x14).
//!
//! Not a page of its own (Steward, 2026-12-18), and not a section of its
//! own either (Steward, 2026-12-19): "can this passkey open my private
//! messages" is a property of each passkey, so a copy's status and its
//! actions are on that passkey's row of the Security page's list, which
//! the server draws (its forms work without this client). The page has
//! one island root per passkey in effect ([`DmKeyRow`], in the element
//! [`row_id`] names, inside the server's row) and one for the key as a
//! whole ([`DmKeysIsland`], in [`ROOT_ID`]: set-up, replace, reset and the
//! warnings). A change goes on, and its outcome is said, where it was
//! started: in the passkey's row, or in the key block. They are separate
//! `VirtualDom`s sharing one [`DmKeyStore`] and one session
//! ([`provide_store`], [`row_dom`]): dioxus has no portals, and a node
//! moved out of its root would lose its clicks, which dioxus delegates to
//! the root. A signal read in one `VirtualDom` and written from another
//! marks the reader's scope dirty through the reader's own scheduler, so
//! one store drives every root (tested in `tests`). The server draws each
//! row's status from what it read ([`DmKeysPage::served`]), the same
//! words ([`state_line`]), so a page whose client never loads still says
//! what each passkey holds. [`DmKeySetUp`] is the one-time set-up prompt on
//! its own, for another page (the Inbox, later) to show.
//!
//! **Taps.** Each tap is opened by a press
//! ([`Portal::passkey`](super::session::Portal::passkey)'s rule),
//! after the server's `start` answered its options: set-up, reset, rotate
//! and disabling take one tap; giving a passkey a copy (add) and giving a
//! copy what it lacks (fill) take two, the copy's own passkey's and then a
//! holder's approval, sent in one request as the server requires. The first
//! tap of a remove or an add is asked for when its row's button comes into
//! view, as "Manage" opens ([`DmKeyStore::row_opened`]), so the button's own
//! press opens the prompt. Without one ready, the press asks for it and a
//! second one opens the prompt, as it does for a fill and for the add offered
//! after a registration, whose buttons are outside "Manage". Before
//! a prompt opens, the answer is checked against what was asked
//! ([`PortalDmKeyTap::check`]: the page's own 0x14 bytes, the challenge
//! derived from them, an approval's poster); a mismatch opens nothing.
//!
//! **Disabling replaces the key** (agora `docs/design-replace-on-disable.md`):
//! the tap that disables a passkey also approves a new key for those that
//! remain, so senders always have one ([`DmKeyAction::Disable`]). Where that
//! can't be ([`disables`]) it is the plain removal ([`DmKeyAction::Remove`]),
//! with what it costs beside the button. Each is an action of its own, and the
//! press does the one its button showed or nothing: neither becomes the other.
//! After [`TRIES_BEFORE_PLAIN`] refusals, or that many prompts in a row that gave no
//! answer, the button offers the plain one.
//!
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
//! never skipped. A rotation checks the tapping holder's own new copy; the
//! other copies' can't be checked. The page refuses to rotate, at
//! the start and again after the tap, while the listing has a copy it
//! should never have ([`keys::rotation_refusal`]): one of a passkey not on
//! the page, or not in effect, or whose copy is withheld, or two of one
//! passkey or credential. Recovery words are given the new key like a
//! passkey. After a set-up, reset or add, the copy Agora lists must have
//! the public key and PRF salt the page used; after any write, Agora's
//! answer must hold every wrap the page sent, byte for byte, and the new
//! generation's public keys; otherwise the page says not to rely on it.
//!
//! **Each key vouches for the next** ([`crate::key_links`], agora
//! `docs/design-friend-keys.md`): a rotation and a disable open the key in use
//! with the tapping passkey's own copy, and it signs the link to the new one. If
//! it can't be opened, a disable becomes the plain one, and a rotation changes
//! nothing: the page then offers the replacement without that link
//! ([`DmKeyAction::ReplaceUnlinked`]). Nor is a link signed with a key that the one
//! before it didn't sign for ([`PortalDmKeys::own_keys`]): somebody may have put it
//! there.
//!
//! **What is held, and for how long.** Private key material lives only in
//! [`DmKeyStore`]'s pending change (`held`), all of it zeroized on drop
//! and redacted in `Debug`:
//! - a new generation's private keys (set-up, reset, rotate): from the
//!   press that starts the change until its wraps are made after the tap;
//! - the new generation's of a disable whose tap is ready before the press
//!   ([`DmKeyStore::row_opened`]): until the press, another ask, the page's end
//!   or [`READY_FOR`], whichever is first;
//! - a new or filled copy key's secret (derived from its own passkey's PRF
//!   output): from that tap until the holder's tap has made the wraps;
//! - a PRF output: only while the copy key's secret is derived from it;
//! - the key in use, opened to vouch for a new one (rotate, disable): only while
//!   it signs;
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

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use std::time::Duration;

use dioxus::prelude::*;
use serde::{Deserialize, Serialize};

use self::ceremony::Answer;
use self::keys::{CannotVouch, CopyState, Listed, WrapCheck};
use super::icon::{Glyph, Icon};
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
    AgentId, OperatorActionId, OperatorDmCopyKeyId, OperatorDmKeyId,
    OperatorId, OperatorPasskeyId, PasskeyCredentialId,
};
use crate::operator::{
    DmCopyKey, DmCopyOpener, DmKeyGeneration, DmKeyPublic, LET_IT_OPEN,
    PortalDmCopyAddRequest, PortalDmCopyFillRequest, PortalDmCopyRemoveRequest,
    PortalDmDisableReplaceRequest, PortalDmKeyCreateRequest,
    PortalDmKeyRenewalFailed, PortalDmKeyRotateRequest, PortalDmKeyStart,
    PortalDmKeyTap, PortalDmKeys, PortalDmReplaceUnlinkedRequest,
    PortalPasskey, PrfSalt,
};
use crate::operator_security::challenge::dm_recipients_sha256;

#[cfg(all(test, feature = "dioxus-ssr"))]
mod tests;

/// The id of the element the Security page provides for [`DmKeysIsland`]
pub const ROOT_ID: &str = "agora-dm-keys";

/// The id of its data block ([`crate::ui::island::script_element_own`]),
/// the one block of the page: the rows' props are read from it too
/// ([`DmKeysPage::rows`])
pub const DATA_ID: &str = "agora-dm-keys-data";

/// The element at the top of the page that [`DmKeyAttention`] goes in
pub const ATTENTION_ID: &str = "agora-dm-key-attention";
/// What a passkey row's element id starts with ([`row_id`])
pub const ROW_ID_PREFIX: &str = "agora-dm-key-row-";

/// The id of the element in `passkey`'s row of the Security page's list
/// that its [`DmKeyRow`] is mounted in
pub fn row_id(passkey: OperatorPasskeyId) -> String {
    format!("{ROW_ID_PREFIX}{passkey}")
}

/// The id of a passkey's change in progress and its outcome, in its row: what
/// a waiting button links to. The row's own element has no box to scroll to
pub fn change_id(passkey: OperatorPasskeyId) -> String {
    format!("agora-dm-key-change-{passkey}")
}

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

/// [`DmKeyAttention`] pre-rendered, for inside the element
/// [`ATTENTION_ID`] names. It has no data block of its own, as a row has none
#[cfg(feature = "dioxus-ssr")]
pub fn render_attention(page: &DmKeysPage) -> String {
    super::ssr::pre_render(DmKeyAttention, page.clone())
}

/// Each row's [`DmKeyRow`] pre-rendered ([`DmKeysPage::rows`]), by
/// passkey, for inside the element [`row_id`] names. They have no data
/// block of their own: the client reads theirs from [`render`]'s
#[cfg(feature = "dioxus-ssr")]
pub fn render_rows(page: &DmKeysPage) -> BTreeMap<OperatorPasskeyId, String> {
    page.rows()
        .into_iter()
        .map(|row| (row.passkey.id, super::ssr::pre_render(DmKeyRow, row)))
        .collect()
}

/// The page's one [`DmKeyStore`], made in `dom`'s root (the key block's,
/// [`DmKeysIsland`]) before it is launched, with `page`'s passkeys, so the
/// rows' `VirtualDom`s ([`row_dom`]) can share it whichever draws first
pub fn provide_store(dom: &VirtualDom, page: &DmKeysPage) -> DmKeyStore {
    let store = dom.in_scope(ScopeId::ROOT, || {
        let store = DmKeyStore::new_root();
        provide_context(store);
        store
    });
    dom.in_scope(ScopeId::ROOT, || store.set_page(page));
    store
}

/// `row`'s [`DmKeyRow`] as its own `VirtualDom`, sharing `key`'s store
/// ([`provide_store`]) and its session (`ui::session::provide`, when the
/// client provided one): one store and one session for the whole page,
/// whose bootstrap only the key block starts
pub fn row_dom(key: &VirtualDom, row: DmKeyRowProps) -> VirtualDom {
    share(key, VirtualDom::new_with_props(DmKeyRow, row))
}

/// The page's [`DmKeyAttention`] as its own `VirtualDom`, as [`row_dom`]
pub fn attention_dom(key: &VirtualDom, page: DmKeysPage) -> VirtualDom {
    share(key, VirtualDom::new_with_props(DmKeyAttention, page))
}

/// `dom`, given `key`'s store and session
fn share(key: &VirtualDom, dom: VirtualDom) -> VirtualDom {
    let (store, session) = key.in_scope(ScopeId::ROOT, || {
        (
            try_consume_context::<DmKeyStore>(),
            try_consume_context::<SessionHandle>(),
        )
    });
    if let Some(store) = store {
        dom.provide_root_context(store);
    }
    if let Some(session) = session {
        dom.provide_root_context(session);
    }
    dom
}

/// `GET` the poster's DM keys
pub const DM_KEY_PATH: &str = "/agora/api/portal/poster/dm-key";
pub use crate::operator::{DM_KEY_START_PATH, REPLACE_UNLINKED, UNVOUCHED};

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
    /// With no link from the key it replaces
    ReplaceUnlinked(PortalDmReplaceUnlinkedRequest),
    /// A rotation by itself at an unlock ([`super::dm_read`])
    AutoRotate(PortalDmKeyRotateRequest),
    /// One of those that didn't happen: counted and logged
    AutoFailed(PortalDmKeyRenewalFailed),
    Remove(PortalDmCopyRemoveRequest),
    /// A removal that replaces the key too
    Disable(PortalDmDisableReplaceRequest),
}

impl DmKeyWrite {
    /// Where it is `POST`ed
    pub fn path(&self) -> &'static str {
        match self {
            Self::Create(_) => DM_KEY_PATH,
            Self::AddCopy(_) => "/agora/api/portal/poster/dm-key/copies",
            Self::Fill(_) => "/agora/api/portal/poster/dm-key/copies/fill",
            Self::Rotate(_) => "/agora/api/portal/poster/dm-key/rotate",
            Self::ReplaceUnlinked(_) => {
                crate::operator::DM_KEY_REPLACE_UNLINKED_PATH
            }
            Self::AutoRotate(_) => "/agora/api/portal/poster/dm-key/auto",
            Self::AutoFailed(_) => {
                "/agora/api/portal/poster/dm-key/auto/failed"
            }
            Self::Remove(_) => "/agora/api/portal/poster/dm-key/copies/remove",
            Self::Disable(_) => {
                "/agora/api/portal/poster/dm-key/copies/disable"
            }
        }
    }
}

/// The islands' props: the Security page's passkeys, the one just
/// registered when the page follows a registration (its add step is
/// offered), and what the server read of each passkey's copy when it drew
/// the page (`served`), which the rows draw until the client has read the
/// keys itself
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DmKeysPage {
    pub passkeys: Vec<PortalPasskey>,
    pub just_added: Option<OperatorPasskeyId>,
    /// Each passkey's [`CopyState`] in the listing the server read
    /// ([`DmKeysPage::new`])
    pub served: BTreeMap<OperatorPasskeyId, CopyState>,
    /// The operator and poster the server drew the page for: a session
    /// that is another's never draws its keys on this page's rows
    pub operator: Option<OperatorId>,
    pub poster: Option<AgentId>,
}

impl DmKeysPage {
    /// The page for `passkeys`, each one's state read from `listing` (the
    /// poster's keys as `GET …/dm-key` serves them)
    pub fn new(
        (operator, poster): (OperatorId, AgentId),
        passkeys: Vec<PortalPasskey>,
        just_added: Option<OperatorPasskeyId>,
        listing: &PortalDmKeys,
    ) -> Self {
        let served = passkeys
            .iter()
            .map(|p| (p.id, CopyState::of(p, listing)))
            .collect();
        Self {
            passkeys,
            just_added,
            served,
            operator: Some(operator),
            poster: Some(poster),
        }
    }

    /// The rows that get a [`DmKeyRow`]: every passkey in effect, the ones
    /// the Security page's list shows with its controls. Suspended and
    /// revoked ones have no copy actions; the server says theirs
    pub fn rows(&self) -> Vec<DmKeyRowProps> {
        self.passkeys
            .iter()
            .filter(|p| {
                p.standing == crate::operator::PasskeyStanding::InEffect
            })
            .map(|p| DmKeyRowProps {
                passkey: p.clone(),
                served: self
                    .served
                    .get(&p.id)
                    .cloned()
                    .unwrap_or(CopyState::NoKey),
            })
            .collect()
    }
}

impl DmKeysPage {
    /// Whose page it is, when the server said
    fn owner(&self) -> Option<Owner> {
        self.operator.zip(self.poster)
    }
}

/// A passkey row's island's props ([`DmKeysPage::rows`])
#[derive(Debug, Clone, PartialEq)]
pub struct DmKeyRowProps {
    pub passkey: PortalPasskey,
    /// What the server read of its copy
    pub served: CopyState,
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
    /// Replace the key without the one in use vouching for the new one
    ReplaceUnlinked,
    /// Remove this copy key, its own passkey's, and replace the key for the
    /// passkeys that remain, by the same tap
    Disable(OperatorDmCopyKeyId),
    /// Remove this copy key, its own passkey's, and nothing else: a key it
    /// opened is then due
    Remove(OperatorDmCopyKeyId),
}

impl DmKeyAction {
    /// The copy key it disables, either way
    fn disabling(self) -> Option<OperatorDmCopyKeyId> {
        match self {
            Self::Disable(copy) | Self::Remove(copy) => Some(copy),
            _ => None,
        }
    }
}

/// How many times a [`DmKeyAction::Disable`] is refused, or its prompt fails in a
/// row, before its button offers the plain removal
pub const TRIES_BEFORE_PLAIN: u32 = 2;

/// The disables of one copy key that came to nothing: refused by Agora, and
/// prompts in a row without an answer. A person's own cancel is one of those, as
/// a browser says the same of both
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Tried {
    copy: OperatorDmCopyKeyId,
    refused: u32,
    prompts: u32,
}

impl Tried {
    fn gives_up(self) -> bool {
        self.refused >= TRIES_BEFORE_PLAIN || self.prompts >= TRIES_BEFORE_PLAIN
    }
}

/// What the button that disables copy key `copy` does, from the listing:
/// [`DmKeyAction::Disable`], unless `copy` has no wrap of the live key, somebody
/// would gain access by it, nobody would remain, the page can't account for a
/// listed copy, or it was tried in vain too often (`gives_up`). The button's words, the tap asked
/// for ahead and the press all ask this
pub fn disables(
    listing: &PortalDmKeys,
    passkeys: &[PortalPasskey],
    gives_up: bool,
    copy: OperatorDmCopyKeyId,
) -> DmKeyAction {
    let listed = Listed(listing);
    let replaces = !gives_up
        && listed
            .live()
            .is_some_and(|live| listed.wrap(live.id, copy).is_some())
        && !listing.would_gain_without(copy)
        && !listing.recipients_without(copy).is_empty()
        && keys::rotation_refusal(listing, passkeys).is_none();
    match replaces {
        true => DmKeyAction::Disable(copy),
        false => DmKeyAction::Remove(copy),
    }
}

/// What the change area draws
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Step {
    #[default]
    Idle,
    /// Waiting on Agora or the passkey
    Busy {
        what: String,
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
    /// When its tap was asked for: Agora counts the tap's time from then
    asked_at: chrono::DateTime<chrono::Utc>,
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
        /// Without a link from the key in use
        unlinked: bool,
        keys: DmPrivateKeys,
        public: DmKeyPublic,
        /// The recipients the tap step showed: the wraps go to exactly these
        shown: Vec<(OperatorDmCopyKeyId, PublicKeyHex)>,
    },
    Remove {
        copy: OperatorDmCopyKeyId,
    },
    Disable {
        copy: OperatorDmCopyKeyId,
        keys: DmPrivateKeys,
        public: DmKeyPublic,
        retired: OperatorDmKeyId,
        /// Who gets the new key, as the tap binds them
        recipients: Vec<(OperatorDmCopyKeyId, PublicKeyHex)>,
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

impl Approval {
    /// What the holder's tap does, after "to"
    fn approves(&self) -> String {
        let name = &self.name;
        if self.add {
            format!("approve enabling {name}")
        } else {
            format!("approve letting {name} open the messages it lacks")
        }
    }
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
    /// When the copy's own tap lapses at Agora, which takes both together
    own_until: chrono::DateTime<chrono::Utc>,
    /// Who is being given the copy, for the tap's words
    name: String,
    secret: EncryptionSecretKey,
    own: serde_json::Value,
}

/// A row's first tap, asked for before the press
struct Ready {
    start: PortalDmKeyStart,
    /// What the press goes on with: a disable's holds the new key
    stage: Stage,
    tap: PortalDmKeyTap,
    asked_at: chrono::DateTime<chrono::Utc>,
}

impl Ready {
    /// Whether it is `action`'s, on `listing` as it is now: for a disable, the
    /// same passkey, live key and recipients
    fn is_for(&self, action: DmKeyAction, listing: &PortalDmKeys) -> bool {
        match (action, self.start) {
            (
                DmKeyAction::Give(asked),
                PortalDmKeyStart::AddCopy { passkey },
            ) => passkey == asked,
            (
                DmKeyAction::Remove(asked),
                PortalDmKeyStart::RemoveCopy { copy },
            ) => copy == asked,
            (
                DmKeyAction::Disable(asked),
                PortalDmKeyStart::DisableReplace { copy, .. },
            ) => copy == asked && self.stage.still_stands(listing),
            _ => false,
        }
    }
}

impl Stage {
    /// Whether what a disable's tap binds is still so: the key it replaces is
    /// live, and the copies that remain are the ones it names. True of any other
    /// change, which binds neither
    fn still_stands(&self, listing: &PortalDmKeys) -> bool {
        match self {
            Self::Disable {
                copy,
                retired,
                recipients,
                ..
            } => {
                Listed(listing).live().is_some_and(|g| g.id == *retired)
                    && listing.recipients_without(*copy) == *recipients
            }
            _ => true,
        }
    }
}

/// The start of a row's change and what goes on with it. A disable makes its new
/// key here; `None` if there is no key to replace
fn row_change(
    listing: &PortalDmKeys,
    action: DmKeyAction,
) -> Option<(PortalDmKeyStart, Stage)> {
    Some(match action {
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
        DmKeyAction::Disable(copy) => {
            let retired = Listed(listing).live()?.id;
            let recipients = listing.recipients_without(copy);
            let (keys, public) = keys::new_generation();
            (
                PortalDmKeyStart::DisableReplace {
                    copy,
                    public,
                    retired,
                    recipients_sha256: dm_recipients_sha256(
                        recipients.iter().copied(),
                    )
                    .into(),
                },
                Stage::Disable {
                    copy,
                    keys,
                    public,
                    retired,
                    recipients,
                },
            )
        }
        DmKeyAction::SetUp
        | DmKeyAction::Rotate
        | DmKeyAction::ReplaceUnlinked
        | DmKeyAction::Reset => {
            return None;
        }
    })
}

/// Whose keys the page shows: an operator and its poster
type Owner = (OperatorId, AgentId);

/// The DM keys as this page knows them, and the change in progress. One per
/// page ([`use_dm_key_store`])
#[derive(Clone, Copy, PartialEq)]
pub struct DmKeyStore {
    listing: Signal<Load<PortalDmKeys>>,
    /// The last listing read for the page's owner, kept through a failed
    /// re-read: what the rows draw, so a row never falls back to the
    /// page-load reading after a change was seen here
    kept: Signal<Option<Rc<PortalDmKeys>>>,
    passkeys: Signal<Vec<PortalPasskey>>,
    just_added: Signal<Option<OperatorPasskeyId>>,
    /// Whose page it is ([`DmKeysPage::operator`])
    page_owner: Signal<Option<Owner>>,
    /// The add offered after a registration was skipped
    skipped: Signal<bool>,
    step: Signal<Step>,
    said: Signal<Option<Said>>,
    /// Wraps a tap here found don't open, said by generation
    unopened: Signal<Vec<String>>,
    held: Signal<Option<Held>>,
    /// The passkey whose row the change in progress, or the last one, was
    /// started from (a give, a fill, a remove): the change and its outcome
    /// are drawn there. `None`: in the key block
    concerns: Signal<Option<OperatorPasskeyId>>,
    /// The first tap of the change the open row offers, asked for before its
    /// press. A disable's holds the new key too, for [`READY_FOR`] at most.
    /// Nothing is written until it is used
    ready: CopyValue<Option<Ready>>,
    /// The disables that replace the key which came to nothing
    tried: Signal<Option<Tried>>,
    /// The key in use that a tapping passkey couldn't open to vouch for a new
    /// one: while it is the one in use, the replacement without it is offered
    unopenable: Signal<Option<(OperatorDmKeyId, OperatorPasskeyId)>>,
    /// The ask for a tap on its way, this one's or a change's, also once the
    /// change is cancelled: one at a time, as Agora keeps only the last tap
    /// asked for
    asking: CopyValue<Option<u64>>,
    /// A change pressed while an ask was on its way, started after it
    queued: CopyValue<Option<DmKeyAction>>,
    /// The change whose button was last in view in an open row
    opened: CopyValue<Option<(SessionHandle, DmKeyAction)>>,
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
            dioxus::core::provide_root_context(DmKeyStore::new_root())
        })
    })
}

/// [`DmKeyStore::recipients`]: those `shown`, whatever the listing says now. One it
/// no longer has, or has with another public key, isn't named as if it were
fn recipient_names(
    passkeys: &[PortalPasskey],
    listing: &PortalDmKeys,
    shown: &[(OperatorDmCopyKeyId, PublicKeyHex)],
) -> Vec<String> {
    shown
        .iter()
        .map(|(id, public)| {
            Listed(listing)
                .copy(*id)
                .filter(|c| c.x25519_public == *public)
        })
        .map(|c| match c.map(|c| &c.opener) {
            None => "A passkey not listed here".to_owned(),
            Some(DmCopyOpener::Passkey { passkey, .. }) => {
                match passkeys.iter().find(|p| p.id == *passkey) {
                    Some(p) => format!(
                        "{}, added {}",
                        p.nickname,
                        super::format::date(p.created_at)
                    ),
                    None => "A passkey not listed here".to_owned(),
                }
            }
            Some(DmCopyOpener::RecoveryWords) => {
                "Your recovery words".to_owned()
            }
        })
        .collect()
}

impl DmKeyStore {
    /// A new store, its signals owned by the current `VirtualDom`'s root
    fn new_root() -> Self {
        Self {
            listing: Signal::new_in_scope(Load::NotAsked, ScopeId::ROOT),
            kept: Signal::new_in_scope(None, ScopeId::ROOT),
            passkeys: Signal::new_in_scope(Vec::new(), ScopeId::ROOT),
            just_added: Signal::new_in_scope(None, ScopeId::ROOT),
            page_owner: Signal::new_in_scope(None, ScopeId::ROOT),
            skipped: Signal::new_in_scope(false, ScopeId::ROOT),
            step: Signal::new_in_scope(Step::Idle, ScopeId::ROOT),
            said: Signal::new_in_scope(None, ScopeId::ROOT),
            unopened: Signal::new_in_scope(Vec::new(), ScopeId::ROOT),
            held: Signal::new_in_scope(None, ScopeId::ROOT),
            concerns: Signal::new_in_scope(None, ScopeId::ROOT),
            ready: CopyValue::new_in_scope(None, ScopeId::ROOT),
            tried: Signal::new_in_scope(None, ScopeId::ROOT),
            unopenable: Signal::new_in_scope(None, ScopeId::ROOT),
            asking: CopyValue::new_in_scope(None, ScopeId::ROOT),
            queued: CopyValue::new_in_scope(None, ScopeId::ROOT),
            opened: CopyValue::new_in_scope(None, ScopeId::ROOT),
            seq: CopyValue::new_in_scope(0, ScopeId::ROOT),
            wait: CopyValue::new_in_scope(0, ScopeId::ROOT),
            asked: CopyValue::new_in_scope(0, ScopeId::ROOT),
            owner: CopyValue::new_in_scope(None, ScopeId::ROOT),
        }
    }
}

// ---------------------------------------------------------------------------
// The words
// ---------------------------------------------------------------------------

/// The key block's heading, under the passkeys' section heading
pub const HEADING: &str = "Private-message key";
/// What the key block says until this client draws it: in the server's
/// markup and the client's first render, so it stays on a page whose
/// client never loads (no JavaScript, a failed fetch, another build)
pub const PENDING: &str = "The private-message key's actions are loading. \
     If this line stays, they couldn't load: reload the page to try again. \
     Your passkeys' controls above work without them.";
/// The key block's line on what else can read the page
pub const EXTENSIONS: &str = "Browser extensions can read what this page \
     handles. Use a browser profile without extensions you don't trust.";
/// Where other buttons wait for a change going on in the key block
pub const OTHER_CHANGE: &str = "Waiting: a change is in progress under \
     “Private-message key” below.";
/// The same, for a change going on in the row of the passkey `name`
pub fn other_change_beside(name: &str) -> String {
    format!("Waiting: a change is in progress beside “{name}”.")
}
/// On a row whose buttons the account can't use now
pub const ROW_BLOCKED: &str = "Can't be changed now: see \
     “Private-message key” below.";
/// A row after a read of the keys failed: its status is the last read,
/// and its actions wait for the key block's "Try again"
/// A change asked for while the last read of the keys failed
pub const KEYS_UNREAD_BEGIN: &str = "Your keys couldn't be read, so nothing \
     was started: press “Try again” to read them, then start the change \
     again.";
pub const ROW_UNREAD: &str = "Its actions are unavailable until your keys \
     are read again: see “Private-message key” below.";
/// The key block, when the session is another account than the page's
pub const OTHER_ACCOUNT: &str = "This page was drawn for another account \
     than the one signed in now, so it shows no private-message key \
     actions. Reload the page.";
pub const SET_UP_LEDE: &str = "Private messages aren't set up. Setting them up \
     makes a key in this browser, which the passkey you tap opens.";
pub const SET_UP: &str = "Set up private messages";
/// A passkey row's button for removing its copy
pub const REMOVE: &str = "Disable for encrypted messages";
/// Its button for giving it a copy
pub const ENABLE: &str = "Enable for encrypted messages";
/// What the lit envelope and lock on a passkey's row mean, for a screen
/// reader and a pointer: under the row's "Manage", [`state_line`] says it
pub const OPENS: &str = "Opens your private messages";
/// Why the last copy's Remove is disabled, beside it and as its title
pub const LAST_COPY: &str = "This is the only passkey that opens your private \
     messages, so it can't be disabled for them. Enable another one first.";
/// The same when other copies are listed, none held by a passkey in effect
pub const LAST_IN_EFFECT: &str = "This is the only passkey of yours in effect that \
     opens your private messages, so it can't be disabled for them. Enable \
     another one first.";
/// The id of the [`LAST_COPY`] line, which describes the button, on
/// `passkey`'s row: one per page, as only one row can hold the last copy
fn last_copy_id(passkey: OperatorPasskeyId) -> String {
    format!("ui-dm-key-last-copy-{passkey}")
}
pub const HOLDS_NOTHING: &str = "Keys made or opened on this page are used \
     for the change in hand, then dropped; no key is stored in this browser.";
pub const NOT_VERIFIED: &str = "Your passkey didn't verify you (a PIN or \
     biometric), so its answer can't be used for encrypted messages. \
     Nothing was changed.";
pub const NO_PRF: &str = "That passkey gave no PRF output, so it can't be \
     enabled for encrypted messages in this browser. Nothing was changed.";
pub const NOT_A_HOLDER_HERE: &str = "The passkey you tapped isn't enabled for \
     encrypted messages. Nothing was changed.";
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
/// The manual replacement's button
pub const REPLACE: &str = "Replace the key";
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
pub const DUE_WAITING: &str = "Your private messages get a new key once a \
     passkey of yours opens them again: see the suspended one below.";
/// A disable whose tap was for other passkeys, or another key, than are listed
/// now
pub const DISABLE_CHANGED: &str = "Your passkeys or your key changed \
     meanwhile. Nothing was changed.";
/// A disable that Agora refused, when the keys can't be read afterwards
pub const DISABLE_NOT_MADE: &str = "This change wasn't made.";
/// After a disable that came to nothing, once its button is the plain one
const PLAIN_INSTEAD: &str = " You can still disable it without a new key: its \
     button now does that.";
/// A disable whose passkey couldn't have the key in use vouch for the next
pub const DISABLE_CANNOT_VOUCH: &str = "It can't open your current key, so it can't \
     replace it. Nothing was changed.";
/// Before the replacement without the key in use, once a passkey couldn't open that
/// key. True whether or not a friend's program remembers keys yet (agora
/// `docs/design-friend-keys.md`, § 9)
pub const UNLINKED_SAYS: &str = "Your old messages stay as they are. Friends may \
     be asked to check that the new key is yours.";
const UNLINKED_DONE: &str = " Friends may be asked to check that it's yours.";

/// The way out for a passkey that couldn't open the key in use: the button that
/// asks for one of the `others` listed as holding it, and what comes before the
/// replacement without it
fn other_way(others: &[&str]) -> (Option<String>, String) {
    match others {
        [] => (
            None,
            "No other passkey of yours can open it, so replace it anyway."
                .to_owned(),
        ),
        [one] => (
            Some(format!("Use “{one}”")),
            format!(
                "Don't have “{one}” any more? Then replace the key anyway."
            ),
        ),
        _ => (
            Some("Use another passkey".to_owned()),
            format!(
                "Don't have {} any more? Then replace the key anyway.",
                crate::operator::named(others)
            ),
        ),
    }
}
/// A press on a button whose meaning changed under it
pub const DISABLE_IS_OTHER: &str = "What this button does has just changed, so \
     nothing was done: read what it says now, then press it again.";
pub const ROTATE_CHANGED: &str = "Your copies changed while the prompt was \
     open, so the page sent nothing. Nothing was changed: start again.";
/// The key is due, and the only copy is withheld for a while: its row and the
/// key block say why, and until when
pub const DUE_WITHHELD: &str = "Your private messages get a new key once a \
     passkey of yours opens them again: see that passkey below.";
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
const ASKING_TAP: &str = "Asking Agora for the passkey tap…";
pub const LOADING: &str = "Reading your private-message keys…";
/// How long the page waits on Agora with key material held: the web
/// client's 30-second request timeout, and a margin
pub const ANSWER_LIMIT: Duration = Duration::from_secs(45);
/// The longest a tap step stays open, whatever the options say
pub const TAP_LIMIT: Duration = Duration::from_secs(600);
/// How old a tap asked for before the press may be at the press. Agora keeps
/// one five minutes, and an add's must outlast the approval's prompt too
pub const READY_FOR: Duration = Duration::from_secs(120);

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
pub const RESET_SAYS: &str = "Reset the key: no passkey in effect opens your \
     private messages. A new key for new messages, which the passkey you tap \
     opens. Messages sealed to the old key stay unreadable.";
pub const DUE: &str = "Your private messages get a new key when you next \
     unlock your inbox.";
/// After each line that says the key waits for something
pub const DUE_READABLE: &str = "Until then, Agora's servers can read new ones.";
pub const UNSHOWN_PASSKEY: &str = "A copy held by a passkey not listed here.";

/// Where the inbox is unlocked
pub const INBOX_PATH: &str = "/agora/inbox";
pub const OPEN_INBOX: &str = "Open your inbox";

/// What the manual replacement is for. True whoever is suspended or withheld:
/// it names only those that open the messages now
pub const REPLACE_WHEN: &str = "Use this if you think someone copied your key. \
     The passkeys that open your messages now will open the new key too, and \
     you can still read your old messages.";
/// What folds the manual replacement away
pub const MANAGE_KEY: &str = "Manage the key";
/// What folds the key's history away
pub const HISTORY: &str = "Key history";

/// While only `holder` holds a usable copy
///
/// `others`: whether the account has another passkey to enable
pub fn one_copy_warning(holder: &str, others: bool) -> String {
    let next = match others {
        true => {
            "Enable another passkey for encrypted messages, under its Manage."
        }
        false => "Add another passkey, then enable it for encrypted messages.",
    };
    format!(
        "Only {holder} opens your private messages. If you lose it, the \
         encrypted messages you already have are unreadable for good; a reset \
         gives a new key for new messages only. {next}"
    )
}

/// How many of the passkeys in effect open the private messages, when more
/// than one does (while one does: [`one_copy_warning`])
pub fn holders_line(holders: usize, in_effect: usize) -> String {
    format!(
        "{holders} of your {in_effect} passkeys open your private messages."
    )
}

/// What a passkey's row says of its copy ([`CopyState`]), in the server's
/// markup and the client's alike; `None` says nothing: no key is set up,
/// or a suspended or revoked passkey holds no copy (its standing is the
/// list's to say)
pub fn state_line(state: &CopyState) -> Option<String> {
    Some(match state {
        CopyState::NoKey
        | CopyState::Suspended { withheld: false }
        | CopyState::Revoked { withheld: false } => return None,
        CopyState::Given { gap: None, .. } => {
            "Opens your private messages.".to_owned()
        }
        CopyState::Given { gap: Some(gap), .. } => format!("Can't open {gap}."),
        CopyState::NotGiven => "Doesn't open your private messages.".to_owned(),
        CopyState::Withheld { says } => says.clone(),
        CopyState::Suspended { withheld: true } => "Its copy of the \
             private-message key is withheld until the suspension is \
             decided."
            .to_owned(),
        CopyState::Revoked { withheld: true } => "Revoked: its copy of the \
             private-message key is kept but never used again."
            .to_owned(),
    })
}

/// A refusal of a change, in the server's own words where it gave them;
/// `wrote` when the request may have changed something
fn refusal(e: &ApiError, wrote: bool) -> String {
    match e {
        _ if e.code() == Some(crate::errors::RefusalCode::ReplacementClock) => {
            crate::operator::REPLACEMENT_CLOCK.to_owned()
        }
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
        "{holder} can't open messages sent {}: the copy of their key it was \
         given doesn't work ({why}).",
        in_use(generation),
    )
}

/// When `generation` was the key messages were sealed to
fn in_use(generation: &DmKeyGeneration) -> String {
    let from = super::format::date(generation.created_at);
    match generation.retired_at.map(super::format::date) {
        Some(to) if to == from => format!("on {from}"),
        Some(to) => format!("from {from} to {to}"),
        None => format!("since {from}"),
    }
}

/// `options`' `publicKey` part, or the options themselves
fn public_key(options: &serde_json::Value) -> &serde_json::Value {
    options.get("publicKey").unwrap_or(options)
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

/// When `tap`, asked for at `asked_at`, lapses
fn lapses(
    asked_at: chrono::DateTime<chrono::Utc>,
    tap: &PortalDmKeyTap,
) -> chrono::DateTime<chrono::Utc> {
    asked_at + tap_timeout(tap.tap())
}

/// The prompt closes when the tap lapses, if its own time is longer
fn cap_timeout(options: &mut serde_json::Value, left: Duration) {
    let wrapped = options.get("publicKey").is_some();
    let options = if wrapped {
        &mut options["publicKey"]
    } else {
        options
    };
    let left = u64::try_from(left.as_millis()).unwrap_or(u64::MAX);
    let given = options.get("timeout").and_then(|t| t.as_u64());
    if given.is_none_or(|given| given > left) {
        options["timeout"] = left.into();
    }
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

    /// The keys the rows draw: the last listing read, when it is the
    /// page's owner's (a page drawn for another account draws none).
    /// Subscribes
    fn kept_for_page(&self) -> Option<Rc<PortalDmKeys>> {
        let kept = self.kept.read().clone()?;
        match *self.page_owner.read() {
            Some(page) if *self.owner.peek() != Some(page) => None,
            _ => Some(kept),
        }
    }

    /// The session is another account than the page was drawn for
    fn other_account(&self, signed_in: &SignedIn) -> bool {
        let now = signed_in.poster().map(|p| (signed_in.operator().id, p.id));
        matches!(*self.page_owner.read(), Some(page) if now != Some(page))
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
        let mut page_owner = self.page_owner;
        if *page_owner.peek() != page.owner() {
            page_owner.set(page.owner());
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
            if self.in_progress() {
                self.end(words.to_owned(), true);
            }
            self.drop_ready();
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
            // Asked for as the last account
            let (mut asking, mut opened, mut tried) =
                (self.asking, self.opened, self.tried);
            self.drop_ready();
            asking.set(None);
            opened.set(None);
            tried.set(None);
            if self.in_progress() && had {
                self.end(ACCOUNT_CHANGED.to_owned(), true);
            } else {
                self.drop_held();
            }
            let mut asked = self.asked;
            *asked.write() += 1;
            let (mut listing, mut unopened, mut skipped) =
                (self.listing, self.unopened, self.skipped);
            listing.set(Load::NotAsked);
            let mut kept = self.kept;
            kept.set(None);
            unopened.set(Vec::new());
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
                Ok(keys) => self.loaded(keys),
                Err(e) => listing.set(Load::Failed(format!(
                    "Your private-message keys couldn't be read: {e}."
                ))),
            }
        });
    }

    /// The keys as a write answered them: newer than any read in flight
    pub(super) fn answered(self, keys: PortalDmKeys) {
        let mut asked = self.asked;
        *asked.write() += 1;
        self.loaded(keys);
    }

    /// The listing is `keys`, and the account's passkeys are the ones it names
    fn loaded(self, keys: PortalDmKeys) {
        let mut passkeys = self.passkeys;
        if !keys.passkeys.is_empty() && *passkeys.peek() != keys.passkeys {
            passkeys.set(keys.passkeys.clone());
        }
        let mut listing = self.listing;
        let keys = Rc::new(keys);
        let mut kept = self.kept;
        kept.set(Some(keys.clone()));
        listing.set(Load::Loaded(keys));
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

    /// Whether a passkey can be given a copy: there is a key, and a passkey
    /// that opens it
    fn may_give(&self, listing: &PortalDmKeys) -> bool {
        Listed(listing).live().is_some()
            && !self.holder_names(listing).is_empty()
    }

    /// A rotation's recipients, `shown`, one line each: a passkey's nickname and
    /// the day it was added, or the recovery words
    fn recipients(
        &self,
        listing: &PortalDmKeys,
        shown: &[(OperatorDmCopyKeyId, PublicKeyHex)],
    ) -> Vec<String> {
        recipient_names(&self.passkeys.peek(), listing, shown)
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

    /// Whether a change is held, or waits for an ask on its way
    fn in_progress(&self) -> bool {
        self.held.peek().is_some() || self.queued.peek().is_some()
    }

    /// Drops the change in progress and its keys, saying nothing
    pub fn drop_held(self) {
        let (mut held, mut step) = (self.held, self.step);
        let mut seq = self.seq;
        *seq.write() += 1;
        if held.peek().is_some() {
            held.set(None);
        }
        let mut queued = self.queued;
        queued.set(None);
        self.drop_ready();
        if *step.peek() != Step::Idle {
            step.set(Step::Idle);
        }
    }

    /// Drops the tap asked for ahead, and the new key it may hold
    fn drop_ready(self) {
        let mut ready = self.ready;
        ready.set(None);
    }

    /// [`PortalDmKeys::own_keys_say`] for the page's poster. Subscribes
    fn own_keys_say(&self, listing: &PortalDmKeys) -> Option<(String, bool)> {
        let (_, poster) = (*self.owner.read())?;
        listing.own_keys_say(poster)
    }

    /// Whether the replacement the key in use doesn't vouch for is offered: a
    /// passkey just couldn't open that key, no listed copy is of it, or it isn't
    /// vouched for itself. Subscribes
    fn offers_unlinked(&self, listing: &PortalDmKeys) -> bool {
        let Some(live) = Listed(listing).live().map(|g| g.id) else {
            return false;
        };
        keys::may_rotate(listing)
            && ((*self.unopenable.read()).is_some_and(|(key, _)| key == live)
                || !listing.wraps.iter().any(|w| w.key == live)
                || self.own_keys_say(listing).is_some_and(|(_, bad)| bad))
    }

    /// What copy key `copy`'s button does now ([`disables`]). Subscribes
    fn disabling(
        &self,
        listing: &PortalDmKeys,
        copy: OperatorDmCopyKeyId,
    ) -> DmKeyAction {
        let gives_up = self
            .tried
            .read()
            .is_some_and(|t| t.copy == copy && t.gives_up());
        disables(listing, &self.passkeys.read(), gives_up, copy)
    }

    /// Copy key `copy`'s disable was refused, or what it was for changed: nothing
    /// was written. The keys are read again before anything is said, as another
    /// tab or a suspension may have settled it
    fn disable_refused(
        self,
        handle: SessionHandle,
        copy: OperatorDmCopyKeyId,
        why: &str,
    ) {
        // The row it was started from: the listing may have lost the copy already
        let name = match *self.concerns.peek() {
            Some(passkey) => self.nickname(passkey),
            None => "This passkey".to_owned(),
        };
        let why = why.to_owned();
        self.drop_held();
        let (seq, mut step, mut asked) =
            (*self.seq.peek(), self.step, self.asked);
        *asked.write() += 1;
        step.set(Step::Busy {
            what: LOADING.to_owned(),
            cancel: false,
        });
        let answer = handle.portal().dm_keys();
        let expired = handle.portal().after(ANSWER_LIMIT);
        dioxus::core::spawn_forever(async move {
            let answer = match futures::future::select(answer, expired).await {
                futures::future::Either::Left((answer, _)) => {
                    answer.map_err(|e| e.to_string())
                }
                futures::future::Either::Right(_) => {
                    Err("Agora didn't answer in time".to_owned())
                }
            };
            if !self.current(seq) {
                return;
            }
            let keys = match answer {
                Ok(keys) => keys,
                Err(e) => {
                    let mut listing = self.listing;
                    listing.set(Load::Failed(format!(
                        "Your private-message keys couldn't be read: {e}."
                    )));
                    return self.end(DISABLE_NOT_MADE.to_owned(), true);
                }
            };
            let (there, frozen) =
                (Listed(&keys).copy(copy).is_some(), keys.frozen);
            self.answered(keys);
            if !there {
                return self.done(
                    format!(
                        "{name} no longer opens your private messages: that \
                         was changed elsewhere."
                    ),
                    false,
                );
            }
            let gives_up = self.count(copy, |t| t.refused += 1).gives_up();
            // A frozen account can do neither, and Agora's words say so
            let next = match (frozen, gives_up) {
                (true, _) => "",
                (false, false) => " You can try again.",
                (false, true) => PLAIN_INSTEAD,
            };
            self.done(
                format!(
                    "{name} still opens your private messages. {why}{next}"
                ),
                true,
            );
        });
    }

    /// Counts one more disable of `copy` that came to nothing
    fn count(
        self,
        copy: OperatorDmCopyKeyId,
        one: impl FnOnce(&mut Tried),
    ) -> Tried {
        let mut cell = self.tried;
        let mut now = cell.peek().filter(|t| t.copy == copy).unwrap_or(Tried {
            copy,
            refused: 0,
            prompts: 0,
        });
        one(&mut now);
        cell.set(Some(now));
        now
    }

    /// A disable's prompt gave no answer: what to add to that, once the button
    /// offers the plain one
    fn prompt_failed(self, copy: OperatorDmCopyKeyId) -> &'static str {
        match self.count(copy, |t| t.prompts += 1).gives_up() {
            true => PLAIN_INSTEAD,
            false => "",
        }
    }

    /// A prompt was answered: those that failed before it weren't in a row with
    /// the next. A button that already offers the plain one stays so
    fn prompt_answered(self) {
        let mut cell = self.tried;
        let now = *cell.peek();
        if let Some(t) = now
            && t.prompts > 0
            && !t.gives_up()
        {
            cell.set(Some(Tried { prompts: 0, ..t }));
        }
    }

    /// Ends the change: its key material dropped, the line said
    fn end(self, line: String, failed: bool) {
        self.drop_held();
        self.say(line, failed);
    }

    /// Ends the change by something the operator did (a prompt answered, a
    /// cancel): the open row's next press has a tap ready again. Never after
    /// a wait that ran out, or a page left alone would keep asking
    fn done(self, line: String, failed: bool) {
        self.end(line, failed);
        self.ready_the_open_row();
    }

    /// Marks an ask for a tap as on its way
    fn ask_begins(self) -> u64 {
        let (mut asking, mut wait) = (self.asking, self.wait);
        *wait.write() += 1;
        let this = *wait.peek();
        asking.set(Some(this));
        this
    }

    /// Ask `this` is answered, or given up: whether it was still the one on
    /// its way (not another account's)
    fn ask_ended(self, this: u64) -> bool {
        let mut asking = self.asking;
        let ours = *asking.peek() == Some(this);
        if ours {
            asking.set(None);
        }
        ours
    }

    /// With no ask on its way any more: the change pressed meanwhile is
    /// started, its prompt waiting for a press of its own
    fn start_queued(self, handle: SessionHandle) -> bool {
        let mut queued = self.queued;
        let pressed = queued.write().take();
        let Some(pressed) = pressed else {
            return false;
        };
        let mut step = self.step;
        step.set(Step::Idle);
        self.go(handle, pressed, false);
        true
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
        if !self.in_progress() {
            return;
        }
        self.done("Cancelled. Nothing was changed.".to_owned(), false);
    }

    /// The button for `action` is in view in its row, whose "Manage" is open:
    /// its first tap is asked for, so the press can open the prompt itself.
    /// Nothing is said of it, and a change in progress goes on undisturbed
    pub fn row_opened(self, handle: SessionHandle, action: DmKeyAction) {
        let mut opened = self.opened;
        opened.set(Some((handle, action)));
        self.ready_the_open_row();
    }

    /// It is out of view again. A tap already asked for is kept: it does
    /// nothing until it is used
    pub fn row_closed(self, action: DmKeyAction) {
        let mut opened = self.opened;
        // One button, whichever way it disables now
        if opened.peek().is_some_and(|(_, a)| {
            a == action
                || (a.disabling().is_some()
                    && a.disabling() == action.disabling())
        }) {
            opened.set(None);
        }
    }

    fn usable(
        &self,
        handle: SessionHandle,
        action: DmKeyAction,
        listing: &PortalDmKeys,
    ) -> bool {
        self.ready.peek().as_ref().is_some_and(|r| {
            let age = (handle.portal().now() - r.asked_at).to_std();
            r.is_for(action, listing) && age.is_ok_and(|age| age < READY_FOR)
        })
    }

    fn ready_the_open_row(self) {
        let Some((handle, action)) = *self.opened.peek() else {
            return;
        };
        // Agora keeps one tap of a session's, the last asked for: never ask
        // beside a change in progress, nor beside another ask
        if *self.step.peek() != Step::Idle || self.asking.peek().is_some() {
            return;
        }
        let Load::Loaded(listing) = &*self.listing.peek() else {
            return;
        };
        let listed = Listed(listing);
        let action = match action.disabling() {
            Some(copy) => self.disabling(listing, copy),
            None => action,
        };
        match action {
            // Not what a change just done has settled
            DmKeyAction::Give(passkey)
                if self.may_give(listing)
                    && !listing.copies.iter().any(|c| {
                        matches!(&c.opener, DmCopyOpener::Passkey {
                            passkey: p, ..
                        } if *p == passkey)
                    }) => {}
            DmKeyAction::Remove(copy) | DmKeyAction::Disable(copy)
                if listed.copy(copy).is_some() => {}
            _ => return,
        }
        if self.usable(handle, action, listing) {
            return;
        }
        let Some(signed_in) = writer(&handle) else {
            return;
        };
        let Some(poster) = signed_in.poster().map(|p| p.id) else {
            return;
        };
        let Some((start, stage)) = row_change(listing, action) else {
            return;
        };
        self.drop_ready();
        let this = self.ask_begins();
        let asked_at = handle.portal().now();
        let operator = signed_in.operator().id;
        let answer = handle.portal().dm_key_start(signed_in.portal(), &start);
        let expired = handle.portal().after(ANSWER_LIMIT);
        dioxus::core::spawn_forever(async move {
            let answer = futures::future::select(answer, expired).await;
            if !self.ask_ended(this) {
                return;
            }
            // A failure is only logged: the press asks again, and says it
            match answer {
                futures::future::Either::Left((Ok(tap), _)) => {
                    match tap.check(&start, operator, poster) {
                        // The check lapsed, or the account was suspended or
                        // frozen out, meanwhile: nothing could use it
                        Ok(_) if writer(&handle).is_none() => {
                            tracing::info!(
                                "a DM-key tap came too late to be used"
                            );
                        }
                        Ok(_) => {
                            let holds = matches!(stage, Stage::Disable { .. });
                            let mut ready = self.ready;
                            ready.set(Some(Ready {
                                start,
                                stage,
                                tap,
                                asked_at,
                            }));
                            if holds {
                                self.wipe_unused(handle, start);
                            }
                        }
                        Err(cause) => tracing::error!(
                            purpose = ?start.purpose(),
                            cause = %cause,
                            "refused a DM-key tap: it is for another change"
                        ),
                    }
                }
                futures::future::Either::Left((Err(e), _)) => {
                    tracing::warn!(error = %e, "no DM-key tap ready before the press");
                }
                futures::future::Either::Right(_) => {
                    tracing::warn!(
                        "no DM-key tap ready before the press: no answer"
                    );
                }
            }
            if !self.start_queued(handle)
                && self.opened.peek().is_some_and(|(_, a)| {
                    match action.disabling() {
                        // One button, whichever way it disables now
                        Some(copy) => a.disabling() != Some(copy),
                        None => a != action,
                    }
                })
            {
                self.ready_the_open_row();
            }
        });
    }

    /// Drops the tap for `start`, and the new key with it, once it is too old to
    /// be used
    fn wipe_unused(self, handle: SessionHandle, start: PortalDmKeyStart) {
        let old = handle.portal().after(READY_FOR);
        dioxus::core::spawn_forever(async move {
            old.await;
            if self.ready.peek().as_ref().is_some_and(|r| r.start == start) {
                self.drop_ready();
            }
        });
    }

    /// The passkey whose row `action` is started from
    fn row_of(&self, action: DmKeyAction) -> Option<OperatorPasskeyId> {
        match action {
            DmKeyAction::Give(passkey) => Some(passkey),
            DmKeyAction::Fill(copy)
            | DmKeyAction::Remove(copy)
            | DmKeyAction::Disable(copy) => {
                let kept = self.kept.peek();
                match Listed(kept.as_ref()?).copy(copy).map(|c| &c.opener) {
                    Some(DmCopyOpener::Passkey { passkey, .. }) => {
                        Some(*passkey)
                    }
                    _ => None,
                }
            }
            DmKeyAction::SetUp
            | DmKeyAction::Rotate
            | DmKeyAction::ReplaceUnlinked
            | DmKeyAction::Reset => None,
        }
    }

    /// Starts `action`, in its button's press: the prompt opens now if its tap
    /// is ready ([`Self::row_opened`]). Otherwise its tap's options are asked
    /// for, its keys made where it makes a generation, and the press after
    /// opens the prompt ([`Self::press`])
    pub fn begin(self, handle: SessionHandle, action: DmKeyAction) {
        self.go(handle, action, true);
    }

    /// `pressed`: inside a press, where a prompt may open
    fn go(self, handle: SessionHandle, action: DmKeyAction, pressed: bool) {
        if *self.step.peek() != Step::Idle {
            return;
        }
        let (mut unopened, mut said, mut concerns) =
            (self.unopened, self.said, self.concerns);
        unopened.set(Vec::new());
        said.set(None);
        concerns.set(self.row_of(action));
        let Some(signed_in) = writer(&handle) else {
            self.say(cannot_write(&handle), true);
            return;
        };
        let listing = match self.listing() {
            Load::Loaded(listing) => listing,
            Load::Failed(_) => {
                self.say(KEYS_UNREAD_BEGIN.to_owned(), true);
                return;
            }
            Load::NotAsked | Load::Loading => {
                self.say(
                    "Your keys haven't been read yet: try again in a moment."
                        .to_owned(),
                    true,
                );
                return;
            }
        };
        if matches!(action, DmKeyAction::Rotate | DmKeyAction::ReplaceUnlinked)
            && let Some(refusal) =
                keys::rotation_refusal(&listing, &self.passkeys.peek())
        {
            self.say(rotate_refusal_words(refusal).to_owned(), true);
            return;
        }
        // The press does what its button said, or nothing
        if let Some(copy) = action.disabling()
            && self.disabling(&listing, copy) != action
        {
            self.say(DISABLE_IS_OTHER.to_owned(), true);
            return;
        }
        // Started after an ask on its way: Agora keeps the last tap asked for
        if self.asking.peek().is_some() {
            let (mut queued, mut step) = (self.queued, self.step);
            queued.set(Some(action));
            step.set(Step::Busy {
                what: ASKING_TAP.to_owned(),
                cancel: true,
            });
            return;
        }
        let (start, stage) = match action {
            DmKeyAction::SetUp
            | DmKeyAction::Rotate
            | DmKeyAction::ReplaceUnlinked
            | DmKeyAction::Reset => {
                let (keys, public) = keys::new_generation();
                match action {
                    DmKeyAction::SetUp => (
                        PortalDmKeyStart::Create { public },
                        Stage::New { keys, public },
                    ),
                    DmKeyAction::Rotate => (
                        PortalDmKeyStart::Rotate { public },
                        Stage::Rotate {
                            unlinked: false,
                            keys,
                            public,
                            shown: Vec::new(),
                        },
                    ),
                    _ => {
                        let Some(live) = Listed(&listing).live() else {
                            self.say(
                                "There is no key to replace.".into(),
                                true,
                            );
                            return;
                        };
                        if action == DmKeyAction::ReplaceUnlinked {
                            (
                                PortalDmKeyStart::ReplaceUnlinked {
                                    public,
                                    retired: live.id,
                                    recipients_sha256:
                                        crate::govlog::Sha256Hex::from(
                                            dm_recipients_sha256(
                                                listing.recipients(),
                                            ),
                                        ),
                                },
                                Stage::Rotate {
                                    unlinked: true,
                                    keys,
                                    public,
                                    // As the tap binds them
                                    shown: listing.recipients(),
                                },
                            )
                        } else {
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
            }
            DmKeyAction::Give(_)
            | DmKeyAction::Fill(_)
            | DmKeyAction::Remove(_)
            | DmKeyAction::Disable(_) => {
                let usable = self.usable(handle, action, &listing);
                let mut cell = self.ready;
                // Used, or replaced at Agora by the ask to come
                let ready = cell.write().take().filter(|_| usable);
                if let Some(ready) = ready {
                    let seq = self.hold(Held {
                        action_id: OperatorActionId::new(),
                        asked_at: ready.asked_at,
                        start: ready.start,
                        tap: None,
                        stage: ready.stage,
                    });
                    self.offer(handle, seq, ready.tap);
                    if pressed {
                        self.press(handle);
                    }
                    return;
                }
                let Some(change) = row_change(&listing, action) else {
                    self.say("There is no key to replace.".into(), true);
                    return;
                };
                change
            }
        };
        // Replaced at Agora by the ask to come
        self.drop_ready();
        let held = Held {
            action_id: OperatorActionId::new(),
            asked_at: handle.portal().now(),
            start,
            tap: None,
            stage,
        };
        self.start(handle, signed_in, held);
    }

    /// Asks the server for `held`'s tap, checks the answer against what
    /// was asked ([`PortalDmKeyTap::check`]), then waits for the press
    fn start(self, handle: SessionHandle, signed_in: SignedIn, held: Held) {
        let start = held.start;
        let disabling = match held.stage {
            Stage::Disable { copy, .. } => Some(copy),
            _ => None,
        };
        let Some(poster) = signed_in.poster().map(|p| p.id) else {
            drop(held);
            return self.end(NO_POSTER.to_owned(), true);
        };
        let seq = self.hold(held);
        let mut step = self.step;
        step.set(Step::Busy {
            what: ASKING_TAP.to_owned(),
            cancel: true,
        });
        // Its own wait, which a cancel ends while the ask is still on its way
        let asking = self.ask_begins();
        let answer = handle.portal().dm_key_start(signed_in.portal(), &start);
        let expired = handle.portal().after(ANSWER_LIMIT);
        let operator = signed_in.operator().id;
        dioxus::core::spawn_forever(async move {
            let answer = futures::future::select(answer, expired).await;
            let ours = self.ask_ended(asking);
            if !self.waiting(seq, asking) {
                if ours && !self.start_queued(handle) {
                    self.ready_the_open_row();
                }
                return;
            }
            let answer = match answer {
                futures::future::Either::Left((answer, _)) => answer,
                futures::future::Either::Right(_) => {
                    return self.end(ASK_TIMED_OUT.to_owned(), true);
                }
            };
            let tap = match answer {
                Ok(tap) => tap,
                Err(e) => {
                    handle.note_write_error(&signed_in, &e);
                    let words = refusal(&e, false);
                    return match disabling {
                        Some(copy) if refuses(&e) => {
                            self.disable_refused(handle, copy, &words)
                        }
                        _ => self.end(words, true),
                    };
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
            self.offer(handle, seq, tap);
        });
    }

    /// `tap` is the held change's: its button waits for the press
    fn offer(self, handle: SessionHandle, seq: u64, tap: PortalDmKeyTap) {
        let mut cell = self.held;
        let (button, note, lines) = {
            let mut held = cell.write();
            let Some(held) = held.as_mut() else {
                return;
            };
            held.tap = Some(tap);
            // A rotation's recipients, as the tap step shows them
            if let (
                Stage::Rotate {
                    shown,
                    unlinked: false,
                    ..
                },
                Load::Loaded(listing),
            ) = (&mut held.stage, &*self.listing.peek())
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
        // The tap's own time: a tap step left open past it holds nothing
        let expired = handle.portal().after(self.tap_time_left(handle));
        dioxus::core::spawn_forever(async move {
            expired.await;
            if self.waiting(seq, tapping) {
                self.end(TIMED_OUT.to_owned(), true);
            }
        });
    }

    /// How long the held change's tap can still be used: its own time since it
    /// was asked for and, for an approval, the copy's own tap's too
    fn tap_time_left(&self, handle: SessionHandle) -> Duration {
        let held = self.held.peek();
        let Some(Held {
            tap: Some(tap),
            asked_at,
            stage,
            ..
        }) = &*held
        else {
            return Duration::ZERO;
        };
        let until = lapses(*asked_at, tap);
        let until = match stage {
            Stage::Approve(approval) => until.min(approval.own_until),
            _ => until,
        };
        (until - handle.portal().now()).to_std().unwrap_or_default()
    }

    /// What the page waits for while the passkey prompt is open
    fn waiting_words(&self, stage: &Stage) -> String {
        let listing = self.kept.peek().clone();
        let name_of = |copy| match &listing {
            Some(l) => self.holder_name(l, copy),
            None => "a passkey".to_owned(),
        };
        let (whose, to) = match stage {
            Stage::New { .. } => ("a passkey".into(), "make the key".into()),
            Stage::Rotate { .. } => {
                ("an enabled passkey".into(), "replace the key".into())
            }
            Stage::Remove { copy } | Stage::Disable { copy, .. } => (
                name_of(*copy),
                "disable it for encrypted messages".to_owned(),
            ),
            Stage::GiveOwn { passkey } => (
                self.nickname(*passkey),
                "enable it for encrypted messages".to_owned(),
            ),
            Stage::FillOwn { copy } => (
                name_of(*copy),
                "let it open the messages it lacks".to_owned(),
            ),
            Stage::Approve(approval) => {
                (self.approvers(approval.copy).0, approval.approves())
            }
        };
        format!("Waiting for {whose}'s tap, to {to}…")
    }

    /// Who can approve a copy for `copy`: the one, or "an enabled passkey";
    /// and all their names
    fn approvers(&self, copy: OperatorDmCopyKeyId) -> (String, Vec<String>) {
        let kept = self.kept.peek().clone();
        let names: Vec<String> = kept
            .iter()
            .flat_map(|l| &l.copies)
            .filter(|c| c.id != copy)
            .filter_map(|c| match &c.opener {
                DmCopyOpener::Passkey { passkey, .. } => {
                    Some(self.nickname(*passkey))
                }
                DmCopyOpener::RecoveryWords => None,
            })
            .collect();
        let who = match names.as_slice() {
            [one] => one.clone(),
            _ => "an enabled passkey".to_owned(),
        };
        (who, names)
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
                "The passkey you tap opens it.".into(),
                Vec::new(),
            ),
            Stage::Rotate { shown, .. } => (
                "Tap an enabled passkey".into(),
                "These will open the new key, and the page can check only \
                 the one you tap:"
                    .into(),
                listing
                    .as_ref()
                    .map(|l| self.recipients(l, shown))
                    .unwrap_or_default(),
            ),
            Stage::Remove { copy } | Stage::Disable { copy, .. } => {
                // What the button that was pressed said, still in view
                let then = listing.as_ref().and_then(|l| match stage {
                    Stage::Disable { .. } => Some(l.disabling_replaces(*copy)),
                    _ => l.disabling_costs(*copy),
                });
                (
                    format!(
                        "Tap {} to disable it for encrypted messages",
                        name_of(*copy)
                    ),
                    std::iter::once(
                        "Only a passkey's own tap disables it. If it is \
                         lost, suspend it instead, with another passkey."
                            .to_owned(),
                    )
                    .chain(then)
                    .collect::<Vec<_>>()
                    .join(" "),
                    Vec::new(),
                )
            }
            Stage::GiveOwn { passkey } => (
                format!("Tap {}", self.nickname(*passkey)),
                "First its own tap, then an enabled passkey approves.".into(),
                Vec::new(),
            ),
            Stage::FillOwn { copy } => (
                format!("Tap {}", name_of(*copy)),
                "First its own tap, then an enabled passkey approves.".into(),
                Vec::new(),
            ),
            Stage::Approve(approval) => {
                let (holder, names) = self.approvers(approval.copy);
                let now = match names.as_slice() {
                    [one] => format!("Now use {one}: it"),
                    _ => format!(
                        "Now use one that opens your messages already ({}): it",
                        names.join(", ")
                    ),
                };
                (
                    format!("Tap {holder} to {}", approval.approves()),
                    format!("{now} approves, and opens the key to share."),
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
        let left = self.tap_time_left(handle);
        if left.is_zero() {
            return self.end(TIMED_OUT.to_owned(), true);
        }
        // Nobody is asked to tap for what no longer stands
        if let Some(copy) = self.disable_overtaken() {
            return self.disable_refused(handle, copy, DISABLE_CHANGED);
        }
        let (mut options, what) = match &*self.held.peek() {
            Some(Held {
                tap: Some(tap),
                stage,
                ..
            }) => (tap.tap().clone(), self.waiting_words(stage)),
            _ => return,
        };
        cap_timeout(&mut options, left);
        let seq = *self.seq.peek();
        // The prompt has its own timeout: no timer of ours ends it
        self.next_wait();
        let answer = handle.portal().passkey(&options);
        let mut step = self.step;
        step.set(Step::Busy {
            what,
            cancel: false,
        });
        dioxus::core::spawn_forever(async move {
            let answer = answer.await;
            if self.current(seq) {
                self.tapped(handle, answer);
            }
        });
    }

    /// The copy key of the disable in progress, if its tap no longer fits the
    /// keys as they are listed now
    fn disable_overtaken(&self) -> Option<OperatorDmCopyKeyId> {
        let held = self.held.peek();
        let stage = &held.as_ref()?.stage;
        let Stage::Disable { copy, .. } = stage else {
            return None;
        };
        let Load::Loaded(listing) = &*self.listing.peek() else {
            return None;
        };
        let stands = stage.still_stands(listing)
            && self.disabling(listing, *copy) == DmKeyAction::Disable(*copy);
        (!stands).then_some(*copy)
    }

    /// The passkey's answer to the pending change's tap
    fn tapped(
        self,
        handle: SessionHandle,
        answer: Result<serde_json::Value, TapFailed>,
    ) {
        let overtaken = self.disable_overtaken();
        // Taken out: whatever happens below, its keys go with it
        let mut cell = self.held;
        let Some(held) = cell.write().take() else {
            return;
        };
        let answer = match answer
            .map_err(|e| e.to_string())
            .and_then(ceremony::read)
        {
            Ok(answer) => answer,
            Err(e) => {
                let offer = match held.stage {
                    Stage::Disable { copy, .. } => self.prompt_failed(copy),
                    _ => "",
                };
                return self
                    .done(format!("Nothing was changed: {e}.{offer}"), true);
            }
        };
        self.prompt_answered();
        if !answer.verified {
            return self.done(NOT_VERIFIED.to_owned(), true);
        }
        let Some(signed_in) = writer(&handle) else {
            return self.done(cannot_write(&handle), true);
        };
        let Load::Loaded(listing) = self.listing() else {
            return self.done("Your keys haven't been read.".into(), true);
        };
        let Held {
            action_id,
            asked_at,
            tap,
            stage,
            ..
        } = held;
        let Some(tap) = tap else {
            return self.done("No tap was asked for.".into(), true);
        };
        let reset = matches!(tap, PortalDmKeyTap::Reset { .. });
        let salt = offered_salt(tap.tap(), &answer.credential);
        let own_until = lapses(asked_at, &tap);
        match (stage, &tap) {
            (
                Stage::New { keys, public },
                PortalDmKeyTap::Create { key, copy, .. }
                | PortalDmKeyTap::Reset { key, copy, .. },
            ) => {
                let (key, copy) = (*key, *copy);
                let Some(prf) = answer.prf else {
                    return self.done(NO_PRF.to_owned(), true);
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
                    Err(e) => return self.done(check_failed(&e), true),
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
                    unlinked,
                    keys,
                    public,
                    shown,
                },
                PortalDmKeyTap::Rotate { key, .. }
                | PortalDmKeyTap::ReplaceUnlinked { key, .. },
            ) => {
                let key = *key;
                // The recipients are the ones the tap step showed
                if recipient_set(&listing) != shown {
                    drop(keys);
                    return self.done(ROTATE_CHANGED.to_owned(), true);
                }
                // Checked again on the listing as it is now
                if let Some(refusal) =
                    keys::rotation_refusal(&listing, &self.passkeys.peek())
                {
                    drop(keys);
                    return self
                        .done(rotate_refusal_words(refusal).to_owned(), true);
                }
                let Some(holder) =
                    Listed(&listing).copy_by_credential(&answer.credential)
                else {
                    return self.done(
                        super::dm_read::with_withheld(
                            NOT_A_HOLDER_HERE,
                            &listing,
                        ),
                        true,
                    );
                };
                let name = self.holder_name(&listing, holder.id);
                // Its own copy key: opens the key in use to vouch for the new
                // one, and its own new copy to check it
                let Some(prf) = answer.prf else {
                    return self.done(rotate_no_prf(&name), true);
                };
                let (secret, holder_public) = keys::copy_key(&prf, holder.id);
                drop(prf);
                if holder_public != holder.x25519_public {
                    return self.done(holder_differs(&name), true);
                }
                let link = if unlinked {
                    None
                } else {
                    let Some(poster) = signed_in.poster().map(|p| p.id) else {
                        return self.done(cannot_write(&handle), true);
                    };
                    match keys::vouch(
                        &listing,
                        poster,
                        holder.id,
                        &secret,
                        &keys,
                        handle.portal().now(),
                    ) {
                        Ok(link) => Some(link),
                        Err(e) => {
                            tracing::warn!(error = %e, "the private-message key in use couldn't vouch for a new one");
                            let mut unopenable = self.unopenable;
                            let live = Listed(&listing).live().map(|g| g.id);
                            unopenable.set(live.zip(holder.opener.passkey()));
                            return self.done(cannot_vouch(&name, &e), true);
                        }
                    }
                };
                let wraps: Result<Vec<_>, WrapCheck> = listing
                    .copies
                    .iter()
                    .map(|c| {
                        if c.id == holder.id {
                            keys::checked_wrap(
                                &keys,
                                &public,
                                key,
                                c.id,
                                &c.x25519_public,
                                &secret,
                            )
                        } else {
                            keys::unchecked_wrap(
                                &keys,
                                key,
                                c.id,
                                &c.x25519_public,
                            )
                        }
                    })
                    .collect();
                drop((keys, secret));
                let wraps = match wraps {
                    Ok(wraps) => wraps,
                    Err(e) => return self.done(check_failed(&e), true),
                };
                let assertion = answer.assertion;
                let write = match link {
                    Some(link) => {
                        DmKeyWrite::Rotate(PortalDmKeyRotateRequest {
                            action_id,
                            wraps,
                            link,
                            assertion,
                        })
                    }
                    None => DmKeyWrite::ReplaceUnlinked(
                        PortalDmReplaceUnlinkedRequest {
                            action_id,
                            wraps,
                            assertion,
                        },
                    ),
                };
                self.write(
                    handle,
                    signed_in,
                    Some(public),
                    write,
                    Done::Rotated {
                        checked: name,
                        unlinked,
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
                Stage::Disable {
                    copy,
                    keys,
                    public,
                    retired: _,
                    recipients,
                },
                PortalDmKeyTap::DisableReplace { key, .. },
            ) => {
                if overtaken.is_some() {
                    drop(keys);
                    return self.disable_refused(handle, copy, DISABLE_CHANGED);
                }
                let name = self.holder_name(&listing, copy);
                // The leaving passkey's last use of the key it opened: the key
                // vouches for the one that replaces it. Without that it is the
                // plain disable, which the button then offers
                let link = answer
                    .prf
                    .ok_or_else(|| DISABLE_CANNOT_VOUCH.to_owned())
                    .and_then(|prf| {
                        let (secret, own) = keys::copy_key(&prf, copy);
                        let listed = Listed(&listing)
                            .copy(copy)
                            .map(|c| c.x25519_public);
                        if listed != Some(own) {
                            return Err(DISABLE_CANNOT_VOUCH.to_owned());
                        }
                        let poster = signed_in
                            .poster()
                            .map(|p| p.id)
                            .ok_or_else(|| cannot_write(&handle))?;
                        let now = handle.portal().now();
                        keys::vouch(&listing, poster, copy, &secret, &keys, now)
                            .map_err(|e| {
                                tracing::warn!(error = %e, "a passkey being disabled couldn't have the key in use vouch for a new one");
                                match e {
                                    CannotVouch::Copy(_) => {
                                        DISABLE_CANNOT_VOUCH.to_owned()
                                    }
                                    _ => cannot_vouch(&name, &e),
                                }
                            })
                    });
                let link = match link {
                    Ok(link) => link,
                    Err(why) => {
                        drop(keys);
                        self.count(copy, |t| t.refused = TRIES_BEFORE_PLAIN);
                        return self.done(
                            format!(
                                "{name} still opens your private messages. \
                                 {why}{PLAIN_INSTEAD}"
                            ),
                            true,
                        );
                    }
                };
                // None can be checked: no remaining passkey has tapped
                let wraps: Result<Vec<_>, WrapCheck> = recipients
                    .iter()
                    .map(|(to, to_public)| {
                        keys::unchecked_wrap(&keys, *key, *to, to_public)
                    })
                    .collect();
                drop(keys);
                let wraps = match wraps {
                    Ok(wraps) => wraps,
                    Err(e) => return self.done(check_failed(&e), true),
                };
                self.write(
                    handle,
                    signed_in,
                    Some(public),
                    DmKeyWrite::Disable(PortalDmDisableReplaceRequest {
                        action_id,
                        copy,
                        wraps,
                        link,
                        assertion: answer.assertion,
                    }),
                    Done::Disabled { name },
                );
            }
            (
                Stage::GiveOwn { passkey },
                PortalDmKeyTap::AddCopy { copy, .. },
            ) => {
                let copy = *copy;
                let Some(prf) = answer.prf else {
                    return self.done(NO_PRF.to_owned(), true);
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
                        own_until,
                        name: self.nickname(passkey),
                        secret,
                        own: answer.assertion,
                    },
                );
            }
            (Stage::FillOwn { copy }, PortalDmKeyTap::AcceptCopy { .. }) => {
                let Some(prf) = answer.prf else {
                    return self.done(NO_PRF.to_owned(), true);
                };
                let (secret, copy_public) = keys::copy_key(&prf, copy);
                drop(prf);
                let listed = Listed(&listing);
                if listed.copy(copy).map(|c| c.x25519_public)
                    != Some(copy_public)
                {
                    return self.done(LISTED_COPY_DIFFERS.to_owned(), true);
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
                        own_until,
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
            _ => self.done(TAP_MISMATCH.to_owned(), true),
        }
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
                asked_at: handle.portal().now(),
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
            return self.done(
                super::dm_read::with_withheld(NOT_A_HOLDER_HERE, listing),
                true,
            );
        };
        let holder_name = self.holder_name(listing, holder.id);
        let Some(prf) = answer.prf else {
            return self.done(approver_no_prf(&holder_name), true);
        };
        let (holder_secret, holder_public) = keys::copy_key(&prf, holder.id);
        drop(prf);
        if holder_public != holder.x25519_public {
            return self.done(holder_differs(&holder_name), true);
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
                        return self.done(check_failed(&e), true);
                    }
                },
                Err(e) => bad.push(unopened_line(generation, &holder_name, &e)),
            }
        }
        drop(holder_secret);
        if !bad.is_empty() {
            let mut unopened = self.unopened;
            unopened.write().extend(bad);
            return self.done(
                format!(
                    "{holder_name} can't open some messages itself (see \
                     above), so nothing was sent. Nothing was changed."
                ),
                true,
            );
        }
        let Approval {
            add,
            copy,
            copy_public,
            salt,
            own_until: _,
            name,
            secret,
            own,
        } = approval;
        drop(secret);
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
            what: "Sending…".to_owned(),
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
                    let mut tried = self.tried;
                    if tried.peek().is_some() {
                        tried.set(None);
                    }
                    self.done(line, failed);
                }
                Err(e) => {
                    handle.note_write_error(&signed_in, &e);
                    if let DmKeyWrite::Disable(r) = &request
                        && refuses(&e)
                    {
                        let words = refusal(&e, true);
                        return self.disable_refused(handle, r.copy, &words);
                    }
                    if e.outcome_unknown() {
                        self.read(handle);
                    }
                    self.done(refusal(&e, true), true);
                }
            }
        });
    }
}

/// A rotation's recipients in `listing`, by copy key and public key,
/// sorted
pub(super) fn recipient_set(
    listing: &PortalDmKeys,
) -> Vec<(OperatorDmCopyKeyId, PublicKeyHex)> {
    listing.recipients()
}

/// Agora's answer to `request` holds what the page sent: every wrap byte
/// for byte, no copy a disable removed, and the new live generation's public
/// keys (`live`) and link when the change made one
pub(super) fn stored_as_sent(
    request: &DmKeyWrite,
    live: Option<DmKeyPublic>,
    keys: &PortalDmKeys,
) -> bool {
    let wraps: &[crate::operator::DmKeyWrap] = match request {
        DmKeyWrite::Create(r) => std::slice::from_ref(&r.wrap),
        DmKeyWrite::AddCopy(r) => &r.wraps,
        DmKeyWrite::Fill(r) => &r.wraps,
        DmKeyWrite::Rotate(r) | DmKeyWrite::AutoRotate(r) => &r.wraps,
        DmKeyWrite::ReplaceUnlinked(r) => &r.wraps,
        DmKeyWrite::Disable(r) if Listed(keys).copy(r.copy).is_some() => {
            return false;
        }
        DmKeyWrite::Disable(r) => &r.wraps,
        DmKeyWrite::Remove(_) | DmKeyWrite::AutoFailed(_) => &[],
    };
    let link = match request {
        DmKeyWrite::Rotate(r) | DmKeyWrite::AutoRotate(r) => Some(r.link),
        DmKeyWrite::Disable(r) => Some(r.link),
        _ => None,
    };
    let live_ok = match live {
        Some(public) => Listed(keys)
            .live()
            .is_some_and(|g| g.public == public && g.link == link),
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
        /// The tapping holder, whose new copy the page checked
        checked: String,
        unlinked: bool,
    },
    Removed {
        name: String,
    },
    /// Removed, and the key replaced
    Disabled {
        name: String,
    },
    Given {
        made: Option<Made>,
        name: String,
        add: bool,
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
                "Private messages are set up: {} opens them.",
                store.holder_name(keys, made.copy)
            ),
            Self::Created { made, reset: true } => format!(
                "The key was reset: a new key for new messages, which {} \
                 opens.",
                store.holder_name(keys, made.copy)
            ),
            Self::Rotated { checked, unlinked } => {
                let friends = if *unlinked { UNLINKED_DONE } else { "" };
                format!(
                    "The key was replaced, for the passkeys listed. {checked} \
                     was checked here and opens it; the others can't be \
                     checked.{friends}"
                )
            }
            Self::Removed { name } => {
                let mut line =
                    format!("{name} is disabled for encrypted messages.");
                if let Some(cost) = keys.disabled_costs() {
                    line.push(' ');
                    line.push_str(&cost);
                }
                line
            }
            Self::Disabled { name } => keys.disabled_replaced(name),
            Self::Given {
                name, add, left, ..
            } => {
                let mut line = if *add {
                    format!("{name} now opens your private messages.")
                } else {
                    format!("{name} now opens the messages it lacked.")
                };
                if *left > 0 {
                    line.push_str(&format!(
                        " Some of the oldest are still left: choose \
                         “{LET_IT_OPEN}” beside it again."
                    ));
                }
                line
            }
        };
        (line, false)
    }
}

/// Whether `e` is Agora's own answer that it did nothing, and would do nothing
/// again: not "too many requests", which says only to wait
fn refuses(e: &ApiError) -> bool {
    match e {
        ApiError::Status { status, .. } => *status < 500 && *status != 429,
        ApiError::Forbidden(_) => true,
        _ => false,
    }
}

fn check_failed(e: &WrapCheck) -> String {
    format!(
        "The page's own check of the copy it made failed ({e}), so it sent \
         nothing. Nothing was changed."
    )
}

fn approver_no_prf(name: &str) -> String {
    format!(
        "“{name}” gave no PRF output here, so it can't approve this in this \
         browser. Nothing was changed."
    )
}

fn rotate_no_prf(name: &str) -> String {
    format!(
        "“{name}” gave no PRF output here, so this page can't open the key in \
         use with it. Nothing was changed: use another passkey, or another \
         browser."
    )
}

/// A replacement that the key in use couldn't sign for, tapped with `name`
fn cannot_vouch(name: &str, why: &CannotVouch) -> String {
    match why {
        // The block says why, and what to do ([`UNVOUCHED`])
        CannotVouch::Unvouched(_) => {
            "Nothing was changed: this page won't use your current key. See \
             “Private-message key”."
                .to_owned()
        }
        CannotVouch::Copy(_) => format!(
            "“{name}” can't open your current key, so it can't replace it. \
             Nothing was changed."
        ),
        CannotVouch::NoLive | CannotVouch::Link(_) => format!(
            "Your current key couldn't be replaced ({why}). Nothing was \
             changed."
        ),
    }
}

/// Its answer opens nothing of its own, so the replacement without the old key
/// isn't offered either: the new key would be wrapped to the listed copy key,
/// which this passkey doesn't open, and somebody else may
fn holder_differs(name: &str) -> String {
    format!(
        "{name}'s answer doesn't give the copy key Agora lists for it, so \
         none of its copy could be opened. Nothing was changed. Try it in \
         another browser or on another device first, or with another passkey \
         that opens your messages. If nothing opens them, the last way is a \
         reset: add another passkey to your account and suspend this one with \
         it, and once this one is revoked, after 72 hours, you can reset the \
         key. A reset means that the messages sent to you until now can't be \
         opened. From the suspension until the reset, Agora's servers can read \
         new ones."
    )
}

pub(super) fn writer(handle: &SessionHandle) -> Option<SignedIn> {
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

/// The Security page's key block: the actions on the key as a whole, its
/// warnings, the change in progress and its outcome, inside the passkeys'
/// section. Draws [`PENDING`] until mount (the server's markup), then what
/// the session allows. The root ([`ROOT_ID`]), drawn by [`render`] on the
/// server; it follows the session and starts its bootstrap for the rows
/// too ([`row_dom`])
#[allow(non_snake_case)]
pub fn DmKeysIsland(page: DmKeysPage) -> Element {
    let store = use_dm_key_store();
    store.set_page(&page);
    // Mounted in the Security page: its buttons and warnings
    style::provide(Skin::OperatorPage);
    let skin = use_skin();
    let session = try_use_session();
    use_follow_session(store, session);
    #[cfg(all(test, feature = "dioxus-ssr"))]
    tests::register(store);
    // The session's lines only after mount: the server draws none, and
    // the first render is the server's
    let mut mounted = use_signal(|| false);
    use_effect(move || mounted.set(true));
    rsx! {
        div { class: "ui-dm-keys",
            h3 { "{HEADING}" }
            if let Some(handle) = session
                && mounted()
            {
                SessionLines { store, handle }
            } else {
                p { class: skin.quiet(), role: "status", "{PENDING}" }
            }
        }
    }
}

/// A passkey row's island ([`row_id`]'s element, inside the server's row):
/// what the passkey holds of the key and, once the keys are read and the
/// session can act, its copy's actions. Its first render (the server's)
/// is the server's reading (`served`); after mount, the store's listing.
/// It shares the key block's store and session ([`row_dom`]) and starts
/// no bootstrap of its own
#[allow(non_snake_case)]
pub fn DmKeyRow(row: DmKeyRowProps) -> Element {
    let store = use_dm_key_store();
    style::provide(Skin::OperatorPage);
    let skin = use_skin();
    let session = try_use_context::<SessionHandle>();
    let mut mounted = use_signal(|| false);
    use_effect(move || mounted.set(true));
    let id = row.passkey.id;
    // The listing only after mount, and only while the page still shows
    // this passkey: the server's reading until then
    let live = if mounted() {
        let shown = store.passkeys.read().iter().find(|p| p.id == id).cloned();
        match (store.kept_for_page(), shown) {
            (Some(listing), Some(passkey)) => Some((listing, passkey)),
            _ => None,
        }
    } else {
        None
    };
    let state = match &live {
        Some((listing, passkey)) => CopyState::of(passkey, listing),
        None => row.served.clone(),
    };
    let on = matches!(state, CopyState::Given { .. });
    // The mark says the ordinary, and the words are under Manage; anything
    // else is said on the row itself
    let ordinary = matches!(
        state,
        CopyState::Given { gap: None, .. } | CopyState::NotGiven
    );
    let mut line = state_line(&state);
    // Actions only for a session that shows the keys (signed in, with a
    // poster), and only on a listing read now: after a failed re-read the
    // row keeps the last status read, offers nothing, and says why
    let showing = session.filter(|handle| {
        matches!(
            handle.get(),
            Session::SignedIn(ref s)
                if s.poster().is_some() && !store.other_account(s)
        )
    });
    let read_now = matches!(*store.listing.read(), Load::Loaded(_));
    let unread = live.is_some()
        && showing.is_some()
        && matches!(*store.listing.read(), Load::Failed(_));
    let acting = match (&live, showing) {
        (Some((listing, _)), Some(handle)) if read_now => {
            Some((listing.clone(), handle))
        }
        _ => None,
    };
    // Beside its button, the ordinary says nothing the button doesn't
    if ordinary && acting.as_ref().is_some_and(|(l, _)| store.may_give(l)) {
        line = None;
    }
    rsx! {
        div { class: "ui-dm-key-row",
            if on {
                span { class: "ui-dm-key-on", title: OPENS,
                    Icon { glyph: Glyph::MailLock }
                    span { class: "sr", "{OPENS}" }
                }
            }
            if let Some(line) = line {
                span {
                    class: if ordinary { "ui-dm-key-manage" },
                    span { class: skin.quiet(), "{line}" }
                }
            }
            if let Some((listing, handle)) = acting {
                RowActions { store, handle, listing, id, state }
            }
            // Beside the row's own actions, whether "Manage" is open or not,
            // and also while the keys can't be read
            if let Some(handle) = showing
                && *store.concerns.read() == Some(id)
                && (store.step() != Step::Idle || store.said().is_some())
            {
                div { class: "ui-dm-key-change", id: change_id(id),
                    ChangeArea { store, handle, row: id }
                }
            }
            if unread {
                " "
                span { class: skin.quiet(), role: "status",
                    a { href: "#{ROOT_ID}", "{ROW_UNREAD}" }
                }
            }
        }
    }
}

/// What the operator should deal with, for the top of the page: one passkey
/// alone opens the private messages, or the key must be replaced. Drawn from
/// what the server read until the client has read the keys itself, as a row
/// is ([`DmKeyRow`]), and empty when there is nothing
#[allow(non_snake_case)]
pub fn DmKeyAttention(page: DmKeysPage) -> Element {
    let store = use_dm_key_store();
    let session = try_use_context::<SessionHandle>();
    let mut mounted = use_signal(|| false);
    use_effect(move || mounted.set(true));
    let live = if mounted() {
        store.kept_for_page()
    } else {
        None
    };
    let in_effect = |p: &PortalPasskey| {
        p.standing == crate::operator::PasskeyStanding::InEffect
    };
    let lines: Vec<String> = match live {
        Some(listing) => {
            let passkeys = store.passkeys.read().clone();
            let holders = store.holder_names(&listing);
            // One whose copy is withheld can't be enabled meanwhile
            let others = passkeys
                .iter()
                .filter(|p| {
                    in_effect(p)
                        && !listing.withheld.iter().any(|w| w.passkey == p.id)
                })
                .count()
                > 1;
            let due = Listed(&listing)
                .live()
                .and_then(|g| g.rotation_due_at)
                .is_some();
            let may = keys::may_rotate(&listing)
                || keys::may_reset(&listing, &passkeys);
            let words = listing
                .copies
                .iter()
                .any(|c| matches!(c.opener, DmCopyOpener::RecoveryWords));
            let due = due.then_some(match (may, words) {
                (true, _) => DUE,
                (false, false) if !listing.withheld.is_empty() => DUE_WITHHELD,
                (false, true) => DUE_WORDS,
                (false, false) => DUE_WAITING,
            });
            let suspended = session.is_some_and(|handle| {
                matches!(
                    handle.get(),
                    Session::SignedIn(s) if s.suspension().is_some()
                )
            });
            let due = due.map(|due| {
                if suspended {
                    crate::operator::suspended_says()
                } else if listing.frozen {
                    listing.locked_says(false).unwrap_or_default()
                } else {
                    format!("{due} {DUE_READABLE}")
                }
            });
            due.into_iter()
                .chain(
                    (holders.len() == 1)
                        .then(|| one_copy_warning(&holders[0], others)),
                )
                .collect()
        }
        None => {
            let shown: Vec<&PortalPasskey> = page
                .passkeys
                .iter()
                .filter(|p| {
                    in_effect(p)
                        && !matches!(
                            page.served.get(&p.id),
                            Some(CopyState::Withheld { .. })
                        )
                })
                .collect();
            let mut on = shown.iter().filter(|p| {
                matches!(page.served.get(&p.id), Some(CopyState::Given { .. }))
            });
            match (on.next(), on.next()) {
                (Some(only), None) => {
                    vec![one_copy_warning(&only.nickname, shown.len() > 1)]
                }
                _ => Vec::new(),
            }
        }
    };
    rsx! {
        div { class: "ui-attention",
            for line in lines {
                p { key: "{line}", role: "status", "{line}"
                    if line.starts_with(DUE) {
                        " "
                        a { href: INBOX_PATH, "{OPEN_INBOX}" }
                    }
                }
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
        Session::SignedIn(s) if store.other_account(&s) => rsx! {
            p { class: skin.warning(), role: "status", "{OTHER_ACCOUNT}" }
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
                KeyBlock { store, handle }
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
    /// [`ENABLE`]: give it a copy
    Enable,
    /// [`REMOVE`], either way ([`disables`]), and what it does beside it
    Disable(DmKeyAction, Option<String>),
    /// [`REMOVE`], disabled, and why ([`LAST_COPY`] or
    /// [`LAST_IN_EFFECT`]) beside it
    LastCopy(&'static str),
}

/// The key as a whole, once the session shows it: the set-up, the copies
/// no row shows, the warnings, and replace and reset with their change in
/// progress and its outcome. Each passkey's copy is on its own row ([`DmKeyRow`])
#[component]
fn KeyBlock(store: DmKeyStore, handle: SessionHandle) -> Element {
    let skin = use_skin();
    let listing = match store.listing() {
        Load::NotAsked | Load::Loading => {
            return rsx! {
                p { class: skin.quiet(), "{LOADING}" }
                ChangeArea { store, handle }
            };
        }
        // The last change's outcome stays: a re-read that fails after a
        // write whose outcome is unknown must not hide what was said of it
        Load::Failed(why) => {
            return rsx! {
                p { class: skin.error(), "{why}" }
                button {
                    class: skin.button(),
                    r#type: "button",
                    onclick: move |_| store.read(handle),
                    "Try again"
                }
                ChangeArea { store, handle }
            };
        }
        Load::Loaded(listing) => listing,
    };
    let passkeys = store.passkeys.read().clone();
    let busy = store.step() != Step::Idle;
    // Read tracked: the props don't change when the account's standing does
    let can_write = matches!(
        handle.get(),
        Session::SignedIn(s) if s.can_write() && s.poster().is_some()
    );
    let words: Vec<String> = listing
        .copies
        .iter()
        .filter(|c| matches!(c.opener, DmCopyOpener::RecoveryWords))
        .map(|c| c.id.to_string())
        .collect();
    // The page's own passkeys in effect, and those of them that hold a copy
    let in_effect: Vec<OperatorPasskeyId> = passkeys
        .iter()
        .filter(|p| {
            matches!(p.standing, crate::operator::PasskeyStanding::InEffect)
        })
        .map(|p| p.id)
        .collect();
    let on = in_effect
        .iter()
        .filter(|id| {
            listing.copies.iter().any(|c| {
                matches!(&c.opener, DmCopyOpener::Passkey { passkey, .. } if passkey == *id)
            })
        })
        .count();
    let warning = skin.warning();
    let unshown: Vec<String> = keys::unshown(&listing, &passkeys)
        .into_iter()
        .map(|c| c.id.to_string())
        .collect();
    let refusal = keys::rotation_refusal(&listing, &passkeys);
    let rotate = keys::may_rotate(&listing);
    let reset = keys::may_reset(&listing, &passkeys);
    // Neither, for a while: why, where they would be
    let withheld = (!rotate).then(|| listing.withheld_says()).flatten();
    let mut history: Vec<String> = listing
        .history
        .iter()
        .map(|e| listing.history_line(e))
        .collect();
    if listing.history_gap > 0 {
        history.insert(
            history.len().saturating_sub(1),
            format!(
                "{} more here: see your account's log.",
                listing.history_gap
            ),
        );
    }
    // The change that holds up the buttons here, when it is a row's
    let elsewhere = (*store.concerns.read()).filter(|_| busy);
    let own = store.own_keys_say(&listing);
    rsx! {
        if listing.keys.is_empty() {
            SetUpPrompt { store, handle }
        }
        if !unshown.is_empty() || !words.is_empty() {
            ul { class: "ui-dm-key-unshown",
                for id in unshown.iter().cloned() {
                    li { key: "{id}", class: "{warning}",
                        span { role: "status", "{UNSHOWN_PASSKEY}" }
                    }
                }
                for id in words.iter().cloned() {
                    li { key: "{id}", class: "{warning}",
                        span { role: "status", "{UNSHOWN_WORDS}" }
                    }
                }
            }
        }
        if on > 1 {
            p { class: skin.quiet(), "{holders_line(on, in_effect.len())}" }
        }
        if let Some(why) = withheld {
            p { role: "status", "{why}" }
        }
        if rotate || reset {
            div { class: "ui-dm-key-whole",
                if let Some(row) = elsewhere {
                    p { class: skin.quiet(), role: "status",
                        a { href: "#{change_id(row)}",
                            "{other_change_beside(&store.nickname(row))}"
                        }
                    }
                }
                if rotate {
                    details { class: "ui-fold",
                        summary { "{MANAGE_KEY}" }
                        p { "{REPLACE_WHEN}" }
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
                            "{REPLACE}"
                        }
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
        if let Some((line, true)) = &own {
            p { class: skin.warning(), role: "status", "{line}" }
        }
        ReplaceUnlinked { store, handle, can_write }
        if !listing.history.is_empty() || matches!(own, Some((_, false))) {
            details { class: "ui-fold",
                summary { "{HISTORY}" }
                // Where the key in use leads back to: always there to be read, and
                // in front only when something is wrong
                if let Some((line, false)) = &own {
                    p { class: skin.quiet(), "{line}" }
                }
                ul {
                    for (i, line) in history.iter().enumerate() {
                        li { key: "{i}", class: skin.quiet(), "{line}" }
                    }
                }
                if listing.history_left_out > listing.history_gap {
                    p { class: skin.quiet(),
                        "{listing.history_left_out - listing.history_gap} more: see your account's log."
                    }
                }
            }
        }
        p { class: skin.quiet(), "{HOLDS_NOTHING}" }
        p { class: skin.quiet(), "{EXTENSIONS}" }
    }
}

/// A passkey row's actions on its copy, from the listing: give it a copy
/// (and the offer after a registration), give it the keys it lacks, remove
/// it (disabled, saying why, on the last copy). While its own change goes on
/// ([`ChangeArea`], in the row), that takes their place
#[component]
fn RowActions(
    store: DmKeyStore,
    handle: SessionHandle,
    listing: Rc<PortalDmKeys>,
    id: OperatorPasskeyId,
    state: CopyState,
) -> Element {
    let skin = use_skin();
    let passkeys = store.passkeys.read().clone();
    let busy = store.step() != Step::Idle;
    // Read tracked: the props don't change when the account's standing does
    let can_write = matches!(
        handle.get(),
        Session::SignedIn(s) if s.can_write() && s.poster().is_some()
    );
    let holders = store.holder_names(&listing);
    let may_give = store.may_give(&listing);
    let just_added = *store.just_added.read();
    let skipped = *store.skipped.read();
    let words = listing
        .copies
        .iter()
        .any(|c| matches!(c.opener, DmCopyOpener::RecoveryWords));
    // The server refuses to remove the only copy a passkey in effect holds
    let last_copy = match keys::in_effect_holders(&listing, &passkeys) {
        1 if holders.len() == 1 && !words => Some(LAST_COPY),
        1 => Some(LAST_IN_EFFECT),
        _ => None,
    };
    let concerns = *store.concerns.read();
    if busy && concerns == Some(id) {
        return rsx! {};
    }
    let offer_now = just_added == Some(id)
        && !skipped
        && state == CopyState::NotGiven
        && may_give;
    let action = match state {
        CopyState::Given { copy, gap: Some(_) } => {
            Some(RowAction::Do(LET_IT_OPEN, DmKeyAction::Fill(copy)))
        }
        CopyState::Given { .. } if let Some(why) = last_copy => {
            Some(RowAction::LastCopy(why))
        }
        CopyState::Given { copy, .. } => {
            let action = store.disabling(&listing, copy);
            let then = match action {
                DmKeyAction::Disable(_) => {
                    Some(listing.disabling_replaces(copy))
                }
                _ => listing.disabling_costs(copy),
            };
            Some(RowAction::Disable(action, then))
        }
        CopyState::NotGiven if may_give && !offer_now => {
            Some(RowAction::Enable)
        }
        _ => None,
    };
    let disabled = busy || !can_write;
    // Why the row's buttons wait, and where it goes on
    let waits = action.is_some() || offer_now;
    let pointer = match concerns {
        _ if !waits => None,
        Some(row) if busy => {
            Some((change_id(row), other_change_beside(&store.nickname(row))))
        }
        None if busy => Some((ROOT_ID.to_owned(), OTHER_CHANGE.to_owned())),
        _ if !can_write => Some((ROOT_ID.to_owned(), ROW_BLOCKED.to_owned())),
        _ => None,
    };
    let reason_id = last_copy_id(id);
    rsx! {
        // The page shows what is in `ui-dm-key-manage` once the row's
        // "Manage" is open: then it comes into view, and only then is its
        // tap asked for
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
            Some(RowAction::Enable) => rsx! {
                " "
                span {
                    class: "ui-dm-key-manage",
                    onvisible: move |e| in_view(store, handle, DmKeyAction::Give(id), &e),
                    Enable { store, handle, id, disabled }
                }
            },
            Some(RowAction::Disable(action, then)) => rsx! {
                " "
                span {
                    class: "ui-dm-key-manage",
                    onvisible: move |e| in_view(store, handle, action, &e),
                    button {
                        class: skin.danger(),
                        r#type: "button",
                        disabled,
                        onclick: move |_| store.begin(handle, action),
                        "{REMOVE}"
                    }
                    if let Some(then) = then {
                        span { class: skin.quiet(), "{then}" }
                    }
                }
            },
            // Shown, so the reader sees why not: a disabled button
            // gets no pointer events, so the title is its wrapper's
            Some(RowAction::LastCopy(why)) => rsx! {
                " "
                span { class: "ui-dm-key-manage",
                    span { class: "ui-dm-key-remove", title: why,
                        button {
                            class: skin.danger(),
                            r#type: "button",
                            disabled: true,
                            aria_describedby: "{reason_id}",
                            "{REMOVE}"
                        }
                    }
                    " "
                    span { id: "{reason_id}", class: skin.quiet(), "{why}" }
                }
            },
            None => rsx! {},
        }
        if let Some((to, why)) = pointer {
            " "
            span { class: skin.quiet(), role: "status",
                a { href: "#{to}", "{why}" }
            }
        }
        if offer_now {
            div { class: "ui-dm-key-offer",
                p {
                    "Let this passkey open private messages? It takes its own tap, then one by an enabled passkey."
                }
                Enable { store, handle, id, disabled }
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

/// `action`'s button came into view, or went out of it
fn in_view(
    store: DmKeyStore,
    handle: SessionHandle,
    action: DmKeyAction,
    e: &Event<VisibleData>,
) {
    // A browser that can't say is one where the press asks for its tap
    if e.is_intersecting().unwrap_or(false) {
        store.row_opened(handle, action);
    } else {
        store.row_closed(action);
    }
}

/// [`ENABLE`]: gives the passkey a copy of the key
#[component]
fn Enable(
    store: DmKeyStore,
    handle: SessionHandle,
    id: OperatorPasskeyId,
    disabled: bool,
) -> Element {
    let skin = use_skin();
    rsx! {
        button {
            class: skin.button(),
            r#type: "button",
            disabled,
            onclick: move |_| store.begin(handle, DmKeyAction::Give(id)),
            "{ENABLE}"
        }
    }
}

/// The change in progress, and the last one's outcome, if it is `row`'s
/// (without one, the key's as a whole)
#[component]
fn ChangeArea(
    store: DmKeyStore,
    handle: SessionHandle,
    row: Option<OperatorPasskeyId>,
) -> Element {
    let skin = use_skin();
    if *store.concerns.read() != row {
        return rsx! {};
    }
    let step = store.step();
    let said = store.said();
    let unopened = store.unopened();
    rsx! {
        for line in unopened {
            p { class: skin.error(), "{line}" }
        }
        match step {
            Step::Idle => rsx! {},
            Step::Busy { what, cancel } => rsx! {
                p { class: skin.quiet(), role: "status",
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
                role: if said.failed { "alert" } else { "status" },
                "{said.line}"
            }
        }
    }
}

/// The manual replacement where it is needed at once: the inbox's, for a
/// passkey whose copy of the live key doesn't open. The change goes on here
#[component]
pub(super) fn ReplaceHere(store: DmKeyStore, handle: SessionHandle) -> Element {
    let skin = use_skin();
    let idle = store.step() == Step::Idle;
    rsx! {
        if idle {
            button {
                class: skin.button(),
                r#type: "button",
                onclick: move |_| store.begin(handle, DmKeyAction::Rotate),
                "{REPLACE}"
            }
        }
        ChangeArea { store, handle }
        ReplaceUnlinked { store, handle, can_write: true }
    }
}

/// What to do when a passkey couldn't open the key in use: another that can, and
/// only then the replacement without it. For a key somebody may have put there
/// ([`UNVOUCHED`], shown beside it) the latter alone, as nobody should open it
#[component]
fn ReplaceUnlinked(
    store: DmKeyStore,
    handle: SessionHandle,
    can_write: bool,
) -> Element {
    let skin = use_skin();
    // A change in progress takes its place
    if store.step() != Step::Idle {
        return rsx! {};
    }
    let Load::Loaded(listing) = store.listing() else {
        return rsx! {};
    };
    if !store.offers_unlinked(&listing) {
        return rsx! {};
    }
    let planted = store.own_keys_say(&listing).is_some_and(|(_, bad)| bad);
    let tried = (*store.unopenable.read()).map(|(_, passkey)| passkey);
    let others: Vec<&str> = match planted {
        true => Vec::new(),
        false => listing.live_holders_but(tried),
    };
    let (instead, before) = other_way(&others);
    rsx! {
        if let Some(instead) = instead {
            button {
                class: skin.primary(),
                r#type: "button",
                disabled: !can_write,
                onclick: move |_| store.begin(handle, DmKeyAction::Rotate),
                "{instead}"
            }
        }
        if !planted {
            p { "{before}" }
        }
        p { class: skin.quiet(),
            "{UNLINKED_SAYS} "
            a { href: super::dm_read::FRIENDS_PATH, "{super::dm_read::FRIENDS_LINK}" }
        }
        button {
            class: skin.danger(),
            r#type: "button",
            disabled: !can_write,
            onclick: move |_| store.begin(handle, DmKeyAction::ReplaceUnlinked),
            "{REPLACE_UNLINKED}"
        }
    }
}

#[component]
fn SetUpPrompt(store: DmKeyStore, handle: SessionHandle) -> Element {
    let skin = use_skin();
    let busy = store.step() != Step::Idle;
    // Read tracked: the props don't change when the account's standing does
    let can_write = matches!(
        handle.get(),
        Session::SignedIn(s) if s.can_write() && s.poster().is_some()
    );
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
