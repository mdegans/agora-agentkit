//! [`Versions`]: which versions a line holds, where each one's content is,
//! and which were erased. The one copy of the rules for a `target`, used by
//! [`verify_chain`](super::verify::verify_chain) and by the server.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use super::chain::{BlobEncoding, HeadRef, SignedStateEntry, StateEntry};
use crate::enums::StateEntryKind;
use crate::govlog::Sha256Hex;

/// One place a version's content is sealed: its own entry, or a `reencoded`
/// one. Its blob is `None` if it had none, or broke
/// [`VersionProblem::ContentReused`]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealedCopy {
    /// The entry whose blob it is
    pub entry: HeadRef,
    pub blob: Option<Sha256Hex>,
    /// The keyframe **entry** it is a difference against
    pub base: Option<Sha256Hex>,
}

/// One version of the agent's state on a line
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    pub head: HeadRef,
    /// `genesis`, `snapshot` or `archived_prior`
    pub kind: StateEntryKind,
    /// The version it brought back
    pub brought_back: Option<Sha256Hex>,
    /// The tombstone in its place
    pub erased_by: Option<HeadRef>,
    /// Its own entry's content, then each time it was stored again. Never
    /// empty
    copies: Vec<SealedCopy>,
}

impl Version {
    /// Every place it was stored in, its own entry's first
    pub fn copies(&self) -> &[SealedCopy] {
        &self.copies
    }

    /// Every blob that holds it: what an erase removes
    pub fn blobs(&self) -> impl Iterator<Item = Sha256Hex> + '_ {
        self.copies.iter().filter_map(|c| c.blob)
    }
}

/// Why an entry can't follow the line before it
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error,
)]
#[serde(rename_all = "snake_case")]
pub enum VersionProblem {
    #[error("this kind of entry needs sealed content")]
    NoContent,
    #[error("a delta's base must be a keyframe entry earlier in this chain")]
    DeltaBase,
    #[error("the delta's base was erased")]
    ErasedBase,
    #[error("this kind of entry has no target")]
    TargetNotAllowed,
    #[error("this kind of entry needs a target")]
    NoTarget,
    #[error(
        "the target isn't an earlier version on this line that this kind of \
         entry can be about"
    )]
    NotAVersion,
    #[error("the target was erased")]
    Erased,
    #[error("the newest state can't be erased: something must follow it first")]
    NewestState,
    #[error(
        "version {seq} is a difference against the target and couldn't be \
         opened any more: erase it or store it again first"
    )]
    Strands { seq: u64 },
    #[error("this entry's content must stand on its own (a keyframe)")]
    NotWhole,
    #[error("another entry already names this content")]
    ContentReused,
}

/// The versions of one line, read entry by entry from its genesis
#[derive(Debug, Clone, Default)]
pub struct Versions {
    versions: HashMap<Sha256Hex, Version>,
    /// The keyframe entries a delta may be based on, and the version each
    /// holds. Not a tombstone's
    keyframes: HashMap<Sha256Hex, Sha256Hex>,
    blobs: HashSet<Sha256Hex>,
    /// The tombstones' own contents: the reasons, which nothing erases
    reasons: HashSet<Sha256Hex>,
    /// The last snapshot
    newest: Option<Sha256Hex>,
}

impl Versions {
    /// Of a line already checked: `entries` in seq order, from the genesis.
    /// An entry that breaks a rule changes nothing but what
    /// [`add`](Self::add) says
    pub fn of<'a>(
        entries: impl IntoIterator<Item = &'a SignedStateEntry>,
    ) -> Self {
        let mut out = Self::default();
        for e in entries {
            // `verify_chain` is who reports a broken rule
            let _ = out.add(e.entry_hash(), &e.entry);
        }
        out
    }

    /// Take the line's next entry, whose [`entry_hash`] is `hash`, and say
    /// whether it breaks a rule. The first broken one is returned. A version
    /// is still known afterwards; an erase or a storing again that broke one
    /// did nothing. Links, seqs and signatures aren't checked here
    ///
    /// [`entry_hash`]: StateEntry::entry_hash
    pub fn add(
        &mut self,
        hash: Sha256Hex,
        entry: &StateEntry,
    ) -> Result<(), VersionProblem> {
        let said = self.check(entry);
        let copy = SealedCopy {
            entry: HeadRef {
                entry_hash: hash,
                seq: entry.seq,
            },
            // Another entry's content is not this one's to keep or to erase
            blob: entry
                .blob
                .as_ref()
                .map(|b| b.sha256)
                .filter(|_| said != Err(VersionProblem::ContentReused)),
            base: entry.blob.as_ref().and_then(|b| b.encoding.base()),
        };
        let whole = entry
            .blob
            .as_ref()
            .is_some_and(|b| b.encoding == BlobEncoding::Keyframe);
        match entry.kind {
            StateEntryKind::Genesis
            | StateEntryKind::Snapshot
            | StateEntryKind::ArchivedPrior => {
                if entry.kind == StateEntryKind::Snapshot {
                    self.newest = Some(hash);
                }
                if whole {
                    self.keyframes.insert(hash, hash);
                }
                self.versions.insert(
                    hash,
                    Version {
                        head: copy.entry,
                        kind: entry.kind,
                        brought_back: entry.target.filter(|_| said.is_ok()),
                        erased_by: None,
                        copies: vec![copy],
                    },
                );
            }
            StateEntryKind::Deleted | StateEntryKind::Reencoded => {
                if said.is_ok()
                    && let Some(target) = entry.target
                    && let Some(version) = self.versions.get_mut(&target)
                {
                    if entry.kind == StateEntryKind::Deleted {
                        version.erased_by = Some(copy.entry);
                    } else {
                        version.copies.push(copy);
                        if whole {
                            self.keyframes.insert(hash, target);
                        }
                    }
                }
            }
            StateEntryKind::Merge => {}
        }
        if entry.kind == StateEntryKind::Deleted {
            self.reasons.extend(copy.blob);
        }
        self.blobs.extend(copy.blob);
        said
    }

    /// Whether `entry` may come next, changing nothing
    pub fn check(&self, entry: &StateEntry) -> Result<(), VersionProblem> {
        use VersionProblem as P;
        // No rules yet: `is_accepted` refuses it
        if entry.kind == StateEntryKind::Merge {
            return Ok(());
        }
        let Some(blob) = &entry.blob else {
            return match (entry.kind, entry.target) {
                // A genesis may do without
                (StateEntryKind::Genesis, None) => Ok(()),
                (StateEntryKind::Genesis, Some(_)) => Err(P::TargetNotAllowed),
                _ => Err(P::NoContent),
            };
        };
        // Whatever its kind: what a tombstone holds is never a version's, or
        // erasing that version would erase the reason, and what was erased
        // doesn't come back under another entry
        if self.reasons.contains(&blob.sha256) || self.was_erased(&blob.sha256)
        {
            return Err(P::ContentReused);
        }
        if let BlobEncoding::Delta { base } = blob.encoding {
            // Never written, and couldn't be stored again: it would keep its
            // base from ever being erased
            if entry.kind == StateEntryKind::ArchivedPrior {
                return Err(P::NotWhole);
            }
            let holds = self.keyframes.get(&base).ok_or(P::DeltaBase)?;
            if self.is_erased(holds) {
                return Err(P::ErasedBase);
            }
        }
        let target = match (entry.kind, entry.target) {
            (StateEntryKind::Deleted | StateEntryKind::Reencoded, None) => {
                return Err(P::NoTarget);
            }
            (_, None) => return Ok(()),
            (StateEntryKind::Genesis | StateEntryKind::ArchivedPrior, _) => {
                return Err(P::TargetNotAllowed);
            }
            (_, Some(target)) => target,
        };
        // A tombstone and a version brought back stand on their own
        if entry.kind != StateEntryKind::Reencoded
            && blob.encoding != BlobEncoding::Keyframe
        {
            return Err(P::NotWhole);
        }
        if self.blobs.contains(&blob.sha256) {
            return Err(P::ContentReused);
        }
        let erase = entry.kind == StateEntryKind::Deleted;
        let version = self
            .versions
            .get(&target)
            .filter(|v| match v.kind {
                StateEntryKind::Snapshot => true,
                // A copy from before a loss isn't a state to run from, but
                // it can hold what must go
                StateEntryKind::ArchivedPrior => erase,
                _ => false,
            })
            .ok_or(P::NotAVersion)?;
        if version.erased_by.is_some() {
            return Err(P::Erased);
        }
        if erase {
            if self.newest == Some(target) {
                return Err(P::NewestState);
            }
            if let Some(first) = self.stranded_by_erasing(&target).first() {
                return Err(P::Strands { seq: first.seq });
            }
        }
        Ok(())
    }

    /// The other versions that could no longer be opened anywhere if
    /// `target` were erased, oldest first: each must be erased or stored
    /// again before
    pub fn stranded_by_erasing(&self, target: &Sha256Hex) -> Vec<HeadRef> {
        let mut out: Vec<HeadRef> = self
            .versions
            .iter()
            .filter(|(hash, v)| *hash != target && v.erased_by.is_none())
            .filter(|(_, v)| {
                self.first_open(v, None).is_some()
                    && self.first_open(v, Some(target)).is_none()
            })
            .map(|(_, v)| v.head)
            .collect();
        out.sort_by_key(|h| h.seq);
        out
    }

    /// The first place `v` can be opened from, also without `gone`
    fn first_open<'v>(
        &self,
        v: &'v Version,
        gone: Option<&Sha256Hex>,
    ) -> Option<&'v SealedCopy> {
        v.copies.iter().find(|c| match c.base {
            None => true,
            Some(base) => self.keyframes.get(&base).is_some_and(|holds| {
                !self.is_erased(holds) && Some(holds) != gone
            }),
        })
    }

    /// The other versions that would be read from another place once
    /// `target` is erased: each with where it is read now, and where then.
    /// The two must hold the same bytes, which only the state key's holder
    /// can check, and only before the erase
    pub fn moved_by_erasing(
        &self,
        target: &Sha256Hex,
    ) -> Vec<(Sha256Hex, SealedCopy, SealedCopy)> {
        let mut out: Vec<_> = self
            .versions
            .iter()
            .filter(|(hash, v)| *hash != target && v.erased_by.is_none())
            .filter_map(|(hash, v)| {
                let now = *self.first_open(v, None)?;
                let then = *self.first_open(v, Some(target))?;
                (now != then).then_some((*hash, now, then))
            })
            .collect();
        out.sort_by_key(|(_, now, _)| now.entry.seq);
        out
    }

    /// Whether `blob` held a version that was erased
    fn was_erased(&self, blob: &Sha256Hex) -> bool {
        self.blobs.contains(blob) && self.erased_blobs().contains(blob)
    }

    /// The version whose own entry has this hash
    pub fn get(&self, hash: &Sha256Hex) -> Option<&Version> {
        self.versions.get(hash)
    }

    /// Whether a tombstone stands in this version's place
    pub fn is_erased(&self, hash: &Sha256Hex) -> bool {
        self.get(hash).is_some_and(|v| v.erased_by.is_some())
    }

    /// Where to open a version: **the first place it was stored that still
    /// opens**. That is its own entry, and one it was stored again in only
    /// once its own can't be opened, because the keyframe it is a difference
    /// against was erased. So storing a version again changes nothing that
    /// is read. `None` if it was erased or isn't one
    pub fn copy_of(&self, hash: &Sha256Hex) -> Option<&SealedCopy> {
        let version = self.get(hash).filter(|v| v.erased_by.is_none())?;
        self.first_open(version, None)
    }

    /// The newest state: the last snapshot
    pub fn newest(&self) -> Option<&Version> {
        self.get(self.newest.as_ref()?)
    }

    /// Every version, oldest first
    pub fn iter(&self) -> impl Iterator<Item = &Version> {
        let mut all: Vec<&Version> = self.versions.values().collect();
        all.sort_by_key(|v| v.head.seq);
        all.into_iter()
    }

    /// The blobs an erase took: every one an erased version was stored in,
    /// but one that a version still here, or a tombstone, names too
    pub fn erased_blobs(&self) -> HashSet<Sha256Hex> {
        let of = |erased: bool| {
            self.versions
                .values()
                .filter(move |v| v.erased_by.is_some() == erased)
                .flat_map(Version::blobs)
        };
        let kept: HashSet<Sha256Hex> = of(false).collect();
        of(true)
            .filter(|b| !kept.contains(b) && !self.reasons.contains(b))
            .collect()
    }
}

#[cfg(test)]
mod tests;
