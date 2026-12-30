//! What replaced a private-message key, and what is said of it: the one
//! wording of each line, for the web client's pages and agora-server's mails.
//!
//! A replacement happens by itself at an unlock ([`DmKeyRenewal`], tap
//! purpose [`DmKeysPurpose::AutoRotate`]) when the live key is due or a
//! passkey that opens the owner's messages lacks it, or the passkey that made it
//! no longer opens them
//! ([`PortalDmKeys::wants_renewal`]). Every line here is built from what the
//! server found and logged, never from a guess: a cause it doesn't know is
//! said as not known.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::{DmCopyOpener, DmKeyGeneration, PortalDmKeys};
use crate::enums::DmKeyDueReason;
use crate::govlog::PublicKeyHex;
use crate::ids::{
    AgentId, OperatorDmCopyKeyId, OperatorDmKeyId, OperatorPasskeyId,
};
use crate::key_links::{Began, OwnKeys};

/// One reason a live key became due
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct DmKeyDue {
    pub passkey: OperatorPasskeyId,
    pub reason: DmKeyDueReason,
    pub at: DateTime<Utc>,
}

/// Why a key was replaced by itself at an unlock, and what that changed: what
/// the server found under the account's lock, in the log entry and in the
/// key's history
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct DmKeyRenewal {
    /// The key was due. If not, a passkey that opens the owner's messages
    /// lacked it, or [`Self::maker_gone`]
    pub due: bool,
    /// What made it due; empty where that wasn't recorded (keys marked
    /// before agora's migration 180)
    pub causes: Vec<DmKeyDue>,
    /// Passkeys that open the new key and lacked the one it replaced, or had
    /// been suspended while it was in use and are back
    pub gained: Vec<OperatorPasskeyId>,
    /// Passkeys that had the one it replaced and don't open the new one:
    /// suspended, revoked, or withheld for a while
    pub lost: Vec<OperatorPasskeyId>,
    /// The passkey that made the one it replaced, if it held no usable copy
    /// (0.205; absent in entries from before)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maker_gone: Option<OperatorPasskeyId>,
}

/// How a key was made
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(tag = "how", rename_all = "snake_case")]
pub enum DmKeyMade {
    SetUp,
    /// In place of one no passkey opened
    Reset,
    /// By the owner's "Replace the key"
    Replaced,
    /// By itself, at an unlock
    Renewed(DmKeyRenewal),
    /// By the tap that disabled its maker for messages, for the passkeys that
    /// remained (0.205). Its own entry of the history says both
    Disabled,
    /// By the owner, without the last one's signature: nothing shows friends that
    /// it is theirs (0.208)
    Unlinked,
}

/// One entry of the key's history: a new key
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct DmKeyChange {
    pub key: OperatorDmKeyId,
    pub at: DateTime<Utc>,
    /// The passkey whose tap made it
    pub by: OperatorPasskeyId,
    pub made: DmKeyMade,
}

/// What happened to one passkey's copy of the keys
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(rename_all = "snake_case")]
pub enum DmCopyChanged {
    /// Enabled for messages
    Enabled,
    /// Disabled for messages, by its own tap
    Disabled,
    /// Given the older messages it couldn't open ([`LET_IT_OPEN`])
    Filled,
    /// Its copy of a key it already had was made again
    Replaced,
}

/// One entry of the key's history: a passkey's copy, with no new key
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
pub struct DmCopyChange {
    pub at: DateTime<Utc>,
    pub passkey: OperatorPasskeyId,
    /// The passkey whose tap approved it: its own, for [`DmCopyChanged::Disabled`]
    pub by: OperatorPasskeyId,
    pub change: DmCopyChanged,
}

/// One entry of the key's history, from the account's log
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(tag = "of", rename_all = "snake_case")]
pub enum DmKeyEvent {
    Key(DmKeyChange),
    Copy(DmCopyChange),
}

impl DmKeyEvent {
    pub fn at(&self) -> DateTime<Utc> {
        match self {
            Self::Key(c) => c.at,
            Self::Copy(c) => c.at,
        }
    }
}

/// Why an unlock should also replace the key
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RenewalWanted {
    Due,
    /// These passkeys open the owner's messages and lack the live key
    Returned(Vec<OperatorPasskeyId>),
    /// This passkey made the live key, so its browser may have kept it, and no
    /// longer opens the owner's messages. The key is still good to receive with
    MakerGone(OperatorPasskeyId),
}

/// A replacement that didn't happen, as the page reports it, for the server
/// to count and log
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(inline))]
#[serde(rename_all = "snake_case")]
pub enum DmKeyRenewalFailure {
    /// The server refused or didn't answer the request for the tap
    NoTap,
    /// Its tap wasn't one for this account's keys, so it wasn't used
    BadTap,
    /// The page's own check of the new copies failed
    BadCopy,
    /// The server refused the replacement
    Refused,
    /// The server didn't answer it, or stored something else
    Unknown,
    /// The live key's copy that the unlocking passkey was given doesn't open,
    /// so the page replaces nothing by itself. The server marks the key due
    /// if its maker holds no usable copy: whoever left may have made it so
    /// that only they open it (0.205)
    LiveCopy,
    /// The server refused it for the link's time: this device's clock is wrong
    /// (0.208)
    Clock,
}

/// `POST …/dm-key/auto/failed`. Answered with [`PortalDmKeys`], whose
/// `renewal_failures` counts it
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PortalDmKeyRenewalFailed {
    /// The live key that should have been replaced
    pub key: OperatorDmKeyId,
    pub why: DmKeyRenewalFailure,
}

/// `“A”`, `“A” and “B”`, `“A”, “B” and “C”`
pub fn named<S: AsRef<str>>(names: &[S]) -> String {
    let quoted: Vec<String> =
        names.iter().map(|n| format!("“{}”", n.as_ref())).collect();
    listed(&quoted)
}

fn listed(parts: &[String]) -> String {
    match parts {
        [] => String::new(),
        [one] => one.clone(),
        [most @ .., last] => format!("{} and {last}", most.join(", ")),
    }
}

/// Passkeys opening new messages again, and whose tap let them: the page's
/// line and the mail's, in the same words
pub fn regained_says(gained: &[&str], by: &str) -> String {
    let approved = match gained {
        [one] if *one == by => "It approved that itself.".to_owned(),
        _ => format!("“{by}” approved it."),
    };
    format!(
        "{} can open your new private messages again. {approved}",
        named(gained)
    )
}

fn day(at: DateTime<Utc>) -> String {
    at.format("%B %-d, %Y").to_string()
}

/// The Security page's button that gives a passkey the older messages it can't
/// open, as every line that points to it names it
pub const LET_IT_OPEN: &str = "Let it open them";

/// While the account is frozen
const FROZEN: &str = "Your account is frozen, so your messages' key can't be \
     renewed until it is unfrozen.";
const FROZEN_OPENS: &str = "Unlocking still opens your messages.";

/// What a due key means for its owner: Agora gives senders no key, and their
/// client then sends a message Agora can read
const READABLE: &str = "new messages to you aren't end-to-end encrypted: \
     Agora's servers can read them.";

/// While the account is suspended by moderation: Agora gives senders no key
/// for it, due or not, and nothing of the keys can change
pub fn suspended_says() -> String {
    format!("While your account is suspended, {READABLE}")
}

/// A replacement without the old key's signature, in the words of its button
pub const REPLACE_UNLINKED: &str = "Replace the key anyway";

/// A key listed as the owner's that the one before it didn't sign for
/// ([`OwnKeys::Unvouched`])
pub const UNVOUCHED: &str = "Agora lists a key as yours that the one before it \
     didn't sign for, and your account's log doesn't say that you started again. \
     Somebody may have put it there. This page won't let it vouch for a new \
     key. Check your passkeys and signed-in sessions on the Security page. \
     There you can also choose “Replace the key anyway”, which makes a key of \
     your own.";

/// A replacement refused for its time
pub const REPLACEMENT_CLOCK: &str = "This device's clock is more than five \
     minutes off Agora's, and a new key is dated by it. Nothing was changed: set \
     the clock right, then try again.";

/// The first failure in a row
const FAILED_ONCE: &str = "Your messages are open. Their key couldn't be \
     renewed just now: your next unlock tries again.";

/// What to do about a run of them, after the count
const FAILED_AGAIN: &str = "Your messages are kept. If you don't know why, \
     check your passkeys and signed-in sessions.";

/// What is said of `failures` renewals in a row that didn't happen, and
/// whether it links to the Security page
pub fn renewal_failed_says(failures: u32) -> (String, bool) {
    if failures < 2 {
        return (FAILED_ONCE.to_owned(), false);
    }
    (
        format!(
            "Your messages are open, but their key couldn't be renewed \
             {failures} times in a row. {FAILED_AGAIN}"
        ),
        true,
    )
}

impl PortalDmKeys {
    fn live(&self) -> Option<&DmKeyGeneration> {
        self.keys.iter().find(|g| g.retired_at.is_none())
    }

    /// `passkey`'s name on the account
    pub fn name_of(&self, passkey: OperatorPasskeyId) -> &str {
        self.passkeys
            .iter()
            .find(|p| p.id == passkey)
            .map_or("A passkey", |p| p.nickname.as_str())
    }

    fn names_of(&self, passkeys: &[OperatorPasskeyId]) -> Vec<&str> {
        passkeys.iter().map(|p| self.name_of(*p)).collect()
    }

    /// Whether the next unlock should replace the key too, and why: it is
    /// due, or a passkey that opens the owner's messages lacks it, or the one
    /// that made it no longer opens them. The last two are derived from the
    /// copies and wraps, as the server derives them; no mark
    pub fn wants_renewal(&self) -> Option<RenewalWanted> {
        let live = self.live()?;
        if live.rotation_due_at.is_some() {
            return Some(RenewalWanted::Due);
        }
        let lacking: Vec<_> = self
            .copies
            .iter()
            .filter(|c| {
                !self
                    .wraps
                    .iter()
                    .any(|w| w.copy == c.id && w.key == live.id)
            })
            .filter_map(|c| match &c.opener {
                DmCopyOpener::Passkey { passkey, .. } => Some(*passkey),
                DmCopyOpener::RecoveryWords => None,
            })
            .collect();
        if !lacking.is_empty() {
            return Some(RenewalWanted::Returned(lacking));
        }
        live.made_by
            .filter(|maker| self.copy_of(*maker).is_none())
            .map(RenewalWanted::MakerGone)
    }

    /// `passkey`'s copy key, if it has a usable one
    fn copy_of(
        &self,
        passkey: OperatorPasskeyId,
    ) -> Option<OperatorDmCopyKeyId> {
        self.copies
            .iter()
            .find(|c| {
                matches!(&c.opener, DmCopyOpener::Passkey { passkey: p, .. }
                    if *p == passkey)
            })
            .map(|c| c.id)
    }

    /// The copy keys a new key is made for, by id: every usable one. What
    /// [`super::PortalDmKeyStart::ReplaceUnlinked`] is asked with
    pub fn recipients(&self) -> Vec<(OperatorDmCopyKeyId, PublicKeyHex)> {
        let mut to: Vec<_> = self
            .copies
            .iter()
            .map(|c| (c.id, c.x25519_public))
            .collect();
        to.sort_by_key(|(id, _)| *id);
        to
    }

    /// [`Self::recipients`] if `copy` were removed with it: what
    /// [`super::PortalDmKeyStart::DisableReplace`] is asked with
    pub fn recipients_without(
        &self,
        copy: OperatorDmCopyKeyId,
    ) -> Vec<(OperatorDmCopyKeyId, PublicKeyHex)> {
        let mut to = self.recipients();
        to.retain(|(id, _)| *id != copy);
        to
    }

    /// The names of the passkeys behind [`Self::recipients_without`], in the
    /// listing's order
    pub fn openers_without(&self, copy: OperatorDmCopyKeyId) -> Vec<&str> {
        self.copies
            .iter()
            .filter(|c| c.id != copy)
            .filter_map(|c| match &c.opener {
                DmCopyOpener::Passkey { passkey, .. } => {
                    Some(self.name_of(*passkey))
                }
                DmCopyOpener::RecoveryWords => None,
            })
            .collect()
    }

    /// Whether anybody but `copy`'s own passkey would open new messages only
    /// from a replacement on ([`Self::would_gain`]). Then `copy` isn't removed
    /// and the key replaced by one tap: an unlock says who gains, and approves
    /// that
    pub fn would_gain_without(&self, copy: OperatorDmCopyKeyId) -> bool {
        let own = self.copies.iter().find(|c| c.id == copy).and_then(|c| {
            match &c.opener {
                DmCopyOpener::Passkey { passkey, .. } => Some(*passkey),
                DmCopyOpener::RecoveryWords => None,
            }
        });
        self.would_gain().iter().any(|p| Some(*p) != own)
    }

    /// Before the press that disables copy key `copy`'s passkey and replaces
    /// the key
    pub fn disabling_replaces(&self, copy: OperatorDmCopyKeyId) -> String {
        format!(
            "New messages get a new key, which {}.",
            open(&self.openers_without(copy))
        )
    }

    /// Once that is done, `name` being the passkey disabled
    pub fn disabled_replaced(&self, name: &str) -> String {
        let openers: Vec<&str> = self
            .copies
            .iter()
            .filter_map(|c| match &c.opener {
                DmCopyOpener::Passkey { passkey, .. } => {
                    Some(self.name_of(*passkey))
                }
                DmCopyOpener::RecoveryWords => None,
            })
            .collect();
        format!(
            "{name} no longer opens your private messages. New ones use a new \
             key, which {}.",
            open(&openers)
        )
    }

    /// Each passkey behind `causes`, once, by the last thing that happened to
    /// it, in order; all of them, so none is made the only reason. Those in
    /// `back` open the new key, so what brought them back is said too
    fn causes_say(
        &self,
        causes: &[DmKeyDue],
        back: &[OperatorPasskeyId],
    ) -> Option<String> {
        let parts: Vec<String> = last_causes(causes)
            .into_iter()
            .map(|c| {
                let what = match c.reason {
                    DmKeyDueReason::Suspended => "suspended",
                    DmKeyDueReason::Revoked => "revoked",
                    DmKeyDueReason::Disabled => "disabled for messages",
                };
                let since = back
                    .contains(&c.passkey)
                    .then(|| came_back(c.reason))
                    .flatten()
                    .unwrap_or_default();
                format!("“{}” was {what}{since}", self.name_of(c.passkey))
            })
            .collect();
        (!parts.is_empty()).then(|| listed(&parts))
    }

    /// The passkeys that open new messages only from the next replacement on:
    /// they open the owner's messages and lack the live key, or are back after
    /// what made it due. As the server finds [`DmKeyRenewal::gained`]
    pub fn would_gain(&self) -> Vec<OperatorPasskeyId> {
        let Some(live) = self.live() else {
            return Vec::new();
        };
        self.copies
            .iter()
            .filter_map(|c| match &c.opener {
                DmCopyOpener::Passkey { passkey, .. } => Some((c.id, *passkey)),
                DmCopyOpener::RecoveryWords => None,
            })
            .filter(|(copy, passkey)| {
                !self
                    .wraps
                    .iter()
                    .any(|w| w.copy == *copy && w.key == live.id)
                    || self.due.iter().any(|d| d.passkey == *passkey)
            })
            .map(|(_, passkey)| passkey)
            .collect()
    }

    /// While locked and a renewal is wanted, the two things its owner should
    /// know before the press: that new messages come unsealed meanwhile, as
    /// Agora gives senders no key and their client then sends one Agora can
    /// read (`by_message`: a listed one can be pressed to unlock); and which
    /// passkeys the press lets in. The causes are in the history
    pub fn locked_says(&self, by_message: bool) -> Option<String> {
        let wanted = self.wants_renewal()?;
        // The owner has nothing to do about it, and misses nothing
        if matches!(wanted, RenewalWanted::MakerGone(_)) {
            return None;
        }
        if self.frozen {
            return Some(self.frozen_says());
        }
        let due = (wanted == RenewalWanted::Due).then(|| {
            format!(
                "Until you {}, {READABLE}",
                if by_message {
                    "open an encrypted message below"
                } else {
                    "unlock"
                }
            )
        });
        let gains = self.would_gain();
        let gains = (!gains.is_empty()).then(|| {
            format!(
                "Your next unlock also lets {} open new messages.",
                named(&self.names_of(&gains))
            )
        });
        let said: Vec<String> = due.into_iter().chain(gains).collect();
        (!said.is_empty()).then(|| said.join(" "))
    }

    fn is_due(&self) -> bool {
        self.live().is_some_and(|g| g.rotation_due_at.is_some())
    }

    fn frozen_says(&self) -> String {
        if self.is_due() {
            format!("{FROZEN} Until then, {READABLE} {FROZEN_OPENS}")
        } else {
            format!("{FROZEN} {FROZEN_OPENS}")
        }
    }

    /// Unlocked, with the live key still due and nothing renewing it: `again`
    /// when nothing else says why, and another unlock may do it
    pub fn unlocked_says(&self, again: bool) -> Option<String> {
        if !self.is_due() {
            return None;
        }
        Some(if self.frozen {
            self.frozen_says()
        } else if again {
            format!(
                "Your messages are open, but {READABLE} Lock and unlock to \
                 try again."
            )
        } else {
            format!("Meanwhile, {READABLE}")
        })
    }

    /// What disabling copy key `copy`'s passkey costs, before the press: it
    /// makes the live key due. Nothing if it is already, or the copy lacks it
    pub fn disabling_costs(&self, copy: OperatorDmCopyKeyId) -> Option<String> {
        let live = self.live()?;
        let has = self
            .wraps
            .iter()
            .any(|w| w.copy == copy && w.key == live.id);
        (has && !self.is_due()).then(|| {
            "If you disable it, new messages to you aren't end-to-end \
             encrypted until you next unlock your inbox: Agora's servers can \
             read them."
                .to_owned()
        })
    }

    /// The same, once it is disabled
    pub fn disabled_costs(&self) -> Option<String> {
        self.is_due()
            .then(|| format!("Until you next unlock your inbox, {READABLE}"))
    }

    /// The history's entry for the live key
    pub fn live_change(&self) -> Option<&DmKeyChange> {
        self.key_change(self.live()?.id)
    }

    /// The history's entry for `key`, unless it was left out
    /// ([`Self::history_left_out`])
    pub fn key_change(&self, key: OperatorDmKeyId) -> Option<&DmKeyChange> {
        self.history.iter().find_map(|e| match e {
            DmKeyEvent::Key(c) if c.key == key => Some(c),
            _ => None,
        })
    }

    /// That messages use the key `change` made, and why
    fn uses_new_key(&self, change: &DmKeyChange) -> String {
        let by = self.name_of(change.by);
        match &change.made {
            DmKeyMade::Renewed(r) if r.due => format!(
                "Your messages now use a new key, because {}.",
                self.causes_say(&r.causes, &[]).unwrap_or_else(|| {
                    "a passkey that opened the old one was suspended, \
                     revoked or disabled for messages"
                        .to_owned()
                })
            ),
            DmKeyMade::Renewed(_) => {
                "Your messages now use a new key.".to_owned()
            }
            DmKeyMade::Replaced => format!(
                "Your messages now use a new key: “{by}” replaced the old one."
            ),
            DmKeyMade::Unlinked => format!(
                "Your messages now use a new key: “{by}” replaced the old one, \
                 which didn't vouch for it, so tell your friends it was you."
            ),
            DmKeyMade::Reset => format!(
                "Your messages now use a new key: it was reset with “{by}”."
            ),
            DmKeyMade::Disabled => format!(
                "Your messages now use a new key, because “{by}” was disabled \
                 for messages."
            ),
            DmKeyMade::SetUp => {
                format!("Private messages were set up with “{by}”.")
            }
        }
    }

    /// Who opens new messages again since `change`
    fn regained(&self, change: &DmKeyChange) -> Option<String> {
        match &change.made {
            DmKeyMade::Renewed(r) if !r.gained.is_empty() => {
                Some(regained_says(
                    &self.names_of(&r.gained),
                    self.name_of(change.by),
                ))
            }
            _ => None,
        }
    }

    /// The messages copy key `copy` can't open and another can, by when they
    /// were sent: "messages sent from … to … and since …". Keys in use one
    /// after the other are one stretch of time. `None` when it lacks nothing
    pub fn gap_of(&self, copy: OperatorDmCopyKeyId) -> Option<String> {
        let has = |id: OperatorDmKeyId, mine: bool| {
            self.wraps
                .iter()
                .any(|w| w.key == id && (w.copy == copy) == mine)
        };
        let mut lacked: Vec<&DmKeyGeneration> = self
            .keys
            .iter()
            .filter(|g| !has(g.id, true) && has(g.id, false))
            .collect();
        lacked.sort_by_key(|g| g.created_at);
        let mut spans: Vec<(DateTime<Utc>, Option<DateTime<Utc>>)> = Vec::new();
        for g in lacked {
            match spans.last_mut() {
                Some((_, to)) if to.is_none_or(|to| to >= g.created_at) => {
                    *to = g.retired_at;
                }
                _ => spans.push((g.created_at, g.retired_at)),
            }
        }
        // Of a day only partly covered, some
        let mut part = false;
        let mut said: Vec<String> = spans
            .into_iter()
            .map(|(from, to)| {
                let from = day(from);
                match to.map(day) {
                    Some(to) if to == from => {
                        part = true;
                        format!("on {from}")
                    }
                    Some(to) => format!("from {from} to {to}"),
                    None => format!("since {from}"),
                }
            })
            .collect();
        said.dedup();
        let some = if part { "some " } else { "" };
        (!said.is_empty())
            .then(|| format!("{some}messages sent {}", listed(&said)))
    }

    /// Each passkey that lacks messages another opens ([`Self::gap_of`]), and
    /// how to fix it
    pub fn gaps_say(&self) -> Option<String> {
        let said: Vec<String> = self
            .copies
            .iter()
            .filter_map(|c| match &c.opener {
                DmCopyOpener::Passkey { passkey, .. } => Some(format!(
                    "“{}” can't open {}. To fix that, choose “{LET_IT_OPEN}” \
                     beside it on the Security page.",
                    self.name_of(*passkey),
                    self.gap_of(c.id)?,
                )),
                DmCopyOpener::RecoveryWords => None,
            })
            .collect();
        (!said.is_empty()).then(|| said.join(" "))
    }

    /// Just after a renewal: who opens new messages again, and what is left to
    /// do. Nothing otherwise: the new key is in the history
    pub fn renewed_says(&self) -> Option<String> {
        let regained = self.live_change().and_then(|c| self.regained(c));
        let said: Vec<String> =
            regained.into_iter().chain(self.gaps_say()).collect();
        (!said.is_empty()).then(|| said.join(" "))
    }

    /// On a page unlocked before the live key was made elsewhere: why it asks
    /// for another unlock
    pub fn changed_elsewhere_says(&self) -> String {
        let mut said = vec![match self.live_change() {
            Some(change) => self.uses_new_key(change),
            None => "Your messages now use a new key.".to_owned(),
        }];
        said.extend(self.live_change().and_then(|c| self.regained(c)));
        said.push(
            "Unlock once more to read and send with it here. Anything you \
             were writing is kept."
                .to_owned(),
        );
        said.join(" ")
    }

    /// The live key's copy that `passkey` was given doesn't open: who made
    /// it, and what to do
    pub fn bad_copy_says(&self, passkey: OperatorPasskeyId) -> String {
        let mine = self.name_of(passkey);
        let made = match self.live_change() {
            Some(c) if c.by != passkey => {
                let by = self.name_of(c.by);
                format!(
                    " “{by}” made it on {}. If that wasn't you, suspend \
                     “{by}” on the Security page.",
                    day(c.at)
                )
            }
            _ => String::new(),
        };
        format!(
            "“{mine}” can't open your newest messages: the copy of their key \
             it was given doesn't work.{made} Replacing the key gives “{mine}” \
             a copy checked here."
        )
    }

    /// The passkeys listed as holding the key in use, by name. The list's word:
    /// whether a copy opens is found out with its passkey
    pub fn live_holders(&self) -> Vec<&str> {
        let live = self.live().map(|g| g.id);
        self.copies
            .iter()
            .filter(|c| {
                self.wraps
                    .iter()
                    .any(|w| w.copy == c.id && Some(w.key) == live)
            })
            .filter_map(|c| match &c.opener {
                DmCopyOpener::Passkey { nickname, .. } => {
                    Some(nickname.as_str())
                }
                DmCopyOpener::RecoveryWords => None,
            })
            .collect()
    }

    /// An unlock with `passkey`, whose copy has no wrap of the key in use, so it
    /// couldn't have that key vouch for a new one: nothing was replaced, and
    /// which passkeys can; and whether the way out is on the Security page
    /// instead, as none is listed that can
    pub fn cannot_vouch_says(
        &self,
        passkey: OperatorPasskeyId,
    ) -> (String, bool) {
        let mine = self.name_of(passkey);
        let can = self.live_holders();
        let then = match can.as_slice() {
            [] => format!(
                "No passkey listed here has a copy of it. On the Security page \
                 you can choose “{REPLACE_UNLINKED}”."
            ),
            [one] => format!("To replace it, unlock with “{one}”."),
            _ => format!("To replace it, unlock with one of {}.", named(&can)),
        };
        (
            format!(
                "Your key wasn't replaced: “{mine}” can't open the one in use, \
                 which has to vouch for the next. {then}"
            ),
            can.is_empty(),
        )
    }

    /// `passkey` opens the newest messages, and the other half of its copy, which
    /// vouches for the next key, doesn't work
    pub fn bad_half_says(&self, passkey: OperatorPasskeyId) -> String {
        let mine = self.name_of(passkey);
        let others: Vec<&str> = self
            .live_holders()
            .into_iter()
            .filter(|name| *name != mine)
            .collect();
        let then = match others.is_empty() {
            true => String::new(),
            false => {
                format!(" Try unlocking with {} instead.", named(&others))
            }
        };
        format!(
            "“{mine}” opens your newest messages, but part of the copy of their \
             key it was given doesn't work, so that key can't vouch for a new \
             one, and it wasn't replaced.{then}"
        )
    }

    /// What `poster`'s own list of keys shows ([`Self::own_keys`]), and whether it
    /// is a warning: where the key in use leads back to, always, and never that all
    /// is well. `None` when no key is in use
    pub fn own_keys_say(&self, poster: AgentId) -> Option<(String, bool)> {
        let (first, began) = match self.own_keys(poster) {
            OwnKeys::NoneInUse => return None,
            OwnKeys::Unvouched { .. } => {
                return Some((UNVOUCHED.to_owned(), true));
            }
            OwnKeys::LinkedBackTo { first, began } => (first, began),
        };
        let since = self
            .keys
            .iter()
            .find(|k| k.id == first)
            .map(|k| day(k.created_at))
            .unwrap_or_default();
        let line = match self.live().is_some_and(|k| k.id == first) {
            true => format!("Agora lists your key as from {since}."),
            false => format!(
                "Your key was signed for by the one before it, and so on back \
                 to one that Agora lists as from {since}."
            ),
        };
        let whence = match began {
            Began::Recorded(change) => {
                let by = self.who(change.by);
                let how = match change.made {
                    DmKeyMade::SetUp => "set up",
                    DmKeyMade::Reset => "made by a reset",
                    _ => "made in place of one that didn't sign for it",
                };
                format!(
                    "Your account's log says that it was {how}, with {by}. If \
                     that wasn't you, someone else may have made it."
                )
            }
            Began::BeforeLinks => {
                "Agora lists no signature for it, or for any \
                                   key before it."
                    .to_owned()
            }
            Began::HistoryCut => {
                "This page's list doesn't say how it was made: \
                                  see your account's log."
                    .to_owned()
            }
        };
        Some((format!("{line} {whence}"), false))
    }

    /// `passkey`'s quoted name, or what it is when the account no longer
    /// lists it
    fn who(&self, passkey: OperatorPasskeyId) -> String {
        self.passkeys.iter().find(|p| p.id == passkey).map_or_else(
            || "a passkey no longer listed".to_owned(),
            |p| format!("“{}”", p.nickname),
        )
    }

    /// One line of the key's history
    pub fn history_line(&self, event: &DmKeyEvent) -> String {
        let what = match event {
            DmKeyEvent::Key(change) => self.key_line(change),
            DmKeyEvent::Copy(change) => self.copy_line(change),
        };
        format!("{}: {what}", day(event.at()))
    }

    fn copy_line(&self, change: &DmCopyChange) -> String {
        let who = self.who(change.passkey);
        let approved = match change.by == change.passkey {
            true => String::new(),
            false => format!(", approved with {}", self.who(change.by)),
        };
        match change.change {
            DmCopyChanged::Enabled => {
                format!("{who} enabled for messages{approved}")
            }
            DmCopyChanged::Disabled => format!("{who} disabled for messages"),
            DmCopyChanged::Filled => {
                format!("{who} let into messages it couldn't open{approved}")
            }
            DmCopyChanged::Replaced => {
                format!("{who} given a new copy of a key{approved}")
            }
        }
    }

    fn key_line(&self, change: &DmKeyChange) -> String {
        let by = self.who(change.by);
        match &change.made {
            DmKeyMade::SetUp => format!("set up with {by}"),
            DmKeyMade::Reset => format!("new key, reset with {by}"),
            DmKeyMade::Replaced => format!("new key, replaced with {by}"),
            DmKeyMade::Unlinked => format!(
                "new key, replaced with {by}, and the last one didn't vouch \
                 for it"
            ),
            DmKeyMade::Disabled => {
                format!("{by} disabled for messages, and the key replaced")
            }
            DmKeyMade::Renewed(r)
                if (!r.due || r.causes.is_empty())
                    && r.gained.is_empty()
                    && let Some(maker) = r.maker_gone =>
            {
                format!(
                    "renewed when you unlocked with {by}, because {}, which \
                     made the last one, no longer opens your messages",
                    self.who(maker)
                )
            }
            DmKeyMade::Renewed(r) => {
                let why = match self.causes_say(&r.causes, &r.gained) {
                    Some(why) if r.due => format!(", because {why}"),
                    _ => String::new(),
                };
                // Not again those whose cause already said they are back
                let causes = last_causes(&r.causes);
                let gained: Vec<_> = r
                    .gained
                    .iter()
                    .copied()
                    .filter(|p| {
                        !r.due
                            || !causes.iter().any(|c| {
                                c.passkey == *p && came_back(c.reason).is_some()
                            })
                    })
                    .collect();
                let gained = if gained.is_empty() {
                    String::new()
                } else {
                    format!(
                        "; {} can open new messages again",
                        named(&self.names_of(&gained))
                    )
                };
                format!("new key when you unlocked with {by}{why}{gained}")
            }
        }
    }
}

/// `A opens`, `A and B open`
fn open(names: &[&str]) -> String {
    let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
    let verb = if names.len() == 1 { "opens" } else { "open" };
    format!("{} {verb}", listed(&names))
}

/// The last thing that happened to each passkey in `causes`, in order
fn last_causes(causes: &[DmKeyDue]) -> Vec<&DmKeyDue> {
    let mut sorted: Vec<&DmKeyDue> = causes.iter().collect();
    sorted.sort_by_key(|c| c.at);
    let mut last: Vec<&DmKeyDue> = Vec::new();
    for cause in sorted {
        last.retain(|c| c.passkey != cause.passkey);
        last.push(cause);
    }
    last
}

/// What a passkey stopped by `reason` must have had since, to open a new key:
/// a disabled one gets a copy again only by being enabled, a suspended one
/// only by its suspension ending. A revoked one never does
fn came_back(reason: DmKeyDueReason) -> Option<&'static str> {
    match reason {
        DmKeyDueReason::Disabled => Some(", then enabled again"),
        DmKeyDueReason::Suspended => Some(", then in use again"),
        DmKeyDueReason::Revoked => None,
    }
}

#[cfg(test)]
mod tests;
