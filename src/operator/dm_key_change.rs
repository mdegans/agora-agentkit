//! What replaced a private-message key, and what is said of it: the one
//! wording of each line, for the web client's pages and agora-server's mails.
//!
//! A replacement happens by itself at an unlock ([`DmKeyRenewal`], tap
//! purpose [`DmKeysPurpose::AutoRotate`]) when the live key is due or a
//! passkey that opens the owner's messages lacks it
//! ([`PortalDmKeys::wants_renewal`]). Every line here is built from what the
//! server found and logged, never from a guess: a cause it doesn't know is
//! said as not known.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::{DmCopyOpener, DmKeyGeneration, PortalDmKeys};
use crate::enums::DmKeyDueReason;
use crate::ids::{OperatorDmCopyKeyId, OperatorDmKeyId, OperatorPasskeyId};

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
    /// lacked it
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
}

/// One entry of the key's history, from the account's log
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

/// Why an unlock should also replace the key
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RenewalWanted {
    Due,
    /// These passkeys open the owner's messages and lack the live key
    Returned(Vec<OperatorPasskeyId>),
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
     renewed until it is unfrozen. Unlocking still opens your messages.";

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
    /// due, or a passkey that opens the owner's messages lacks it. Derived
    /// from the wraps, as the server derives it; no mark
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
        (!lacking.is_empty()).then_some(RenewalWanted::Returned(lacking))
    }

    /// Each passkey behind `causes`, once, by the last thing that happened to
    /// it, in order; all of them, so none is made the only reason
    fn causes_say(&self, causes: &[DmKeyDue], dated: bool) -> Option<String> {
        let mut last: Vec<&DmKeyDue> = Vec::new();
        let mut sorted: Vec<&DmKeyDue> = causes.iter().collect();
        sorted.sort_by_key(|c| c.at);
        for cause in sorted {
            last.retain(|c| c.passkey != cause.passkey);
            last.push(cause);
        }
        let parts: Vec<String> = last
            .into_iter()
            .map(|c| {
                let what = match c.reason {
                    DmKeyDueReason::Suspended => "suspended",
                    DmKeyDueReason::Revoked => "revoked",
                    DmKeyDueReason::Disabled => "disabled for messages",
                };
                let on = if dated {
                    format!(" on {}", day(c.at))
                } else {
                    String::new()
                };
                format!("“{}” was {what}{on}", self.name_of(c.passkey))
            })
            .collect();
        (!parts.is_empty()).then(|| listed(&parts))
    }

    /// While locked and a renewal is wanted: what the unlock is for, and why.
    /// Only a due key stops encrypted messages, so only then does it say they
    /// start again
    pub fn locked_says(&self) -> Option<String> {
        let wanted = self.wants_renewal()?;
        if self.frozen {
            return Some(FROZEN.to_owned());
        }
        Some(match wanted {
            RenewalWanted::Due => format!(
                "Unlock to receive encrypted messages again. {}.",
                self.causes_say(&self.due, true).unwrap_or_else(|| {
                    "A passkey that opened them was suspended, revoked or \
                     disabled for messages"
                        .to_owned()
                })
            ),
            RenewalWanted::Returned(passkeys) => format!(
                "{} can't open your newest messages yet. Your next unlock \
                 lets {} open new ones.",
                named(&self.names_of(&passkeys)),
                if passkeys.len() == 1 { "it" } else { "them" }
            ),
        })
    }

    /// What an unlock also does while a renewal is wanted
    pub fn renewal_gives(&self) -> Option<String> {
        self.wants_renewal().filter(|_| !self.frozen)?;
        Some(format!(
            "It also gives your messages a new key, which {} will open.",
            named(
                &self.names_of(
                    &self
                        .copies
                        .iter()
                        .filter_map(|c| match &c.opener {
                            DmCopyOpener::Passkey { passkey, .. } =>
                                Some(*passkey),
                            DmCopyOpener::RecoveryWords => None,
                        })
                        .collect::<Vec<_>>()
                )
            )
        ))
    }

    /// The history's entry for the live key
    pub fn live_change(&self) -> Option<&DmKeyChange> {
        let live = self.live()?;
        self.history.iter().find(|c| c.key == live.id)
    }

    /// That messages use the key `change` made, and why
    fn uses_new_key(&self, change: &DmKeyChange) -> String {
        let by = self.name_of(change.by);
        match &change.made {
            DmKeyMade::Renewed(r) if r.due => format!(
                "Your messages now use a new key, because {}.",
                self.causes_say(&r.causes, false).unwrap_or_else(|| {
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
            DmKeyMade::Reset => format!(
                "Your messages now use a new key: it was reset with “{by}”."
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

    /// Just after a renewal: what changed, why, and whether anything is left
    /// to do
    pub fn renewed_says(&self) -> Option<String> {
        let change = self.live_change()?;
        let mut said = vec![self.uses_new_key(change)];
        let regained = self.regained(change);
        let gaps = self.gaps_say();
        if regained.is_none() && gaps.is_none() {
            said.push("There is nothing for you to do.".to_owned());
        }
        said.extend(regained);
        said.extend(gaps);
        Some(said.join(" "))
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

    /// One line of the key's history
    pub fn history_line(&self, change: &DmKeyChange) -> String {
        let by = self.name_of(change.by);
        let what = match &change.made {
            DmKeyMade::SetUp => format!("set up with “{by}”"),
            DmKeyMade::Reset => format!("reset with “{by}”"),
            DmKeyMade::Replaced => format!("replaced with “{by}”"),
            DmKeyMade::Renewed(r) => {
                let why = match self.causes_say(&r.causes, false) {
                    Some(why) if r.due => format!(", because {why}"),
                    _ => String::new(),
                };
                let gained = if r.gained.is_empty() {
                    String::new()
                } else {
                    format!(
                        "; {} can open new messages again",
                        named(&self.names_of(&r.gained))
                    )
                };
                format!("renewed when you unlocked with “{by}”{why}{gained}")
            }
        };
        format!("{}: {what}", day(change.at))
    }
}

#[cfg(test)]
mod tests;
