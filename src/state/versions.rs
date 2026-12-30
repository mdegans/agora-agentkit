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
    /// Which of them it is read from
    /// ([`Versions::copy_of`])
    read_from: usize,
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
        // Worked out before anything changes: who has to move, and where
        let moved = match (&said, entry.kind, entry.target) {
            (Ok(()), StateEntryKind::Deleted, Some(target)) => {
                self.places_after(&target)
            }
            _ => Vec::new(),
        };
        for (version, place) in moved {
            if let (Some(v), Some(place)) =
                (self.versions.get_mut(&version), place)
            {
                v.read_from = place;
            }
        }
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
                        read_from: 0,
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
        // Whatever its kind. Every seal draws a new nonce, so no two honest
        // entries name one content. Shared, it would survive the erase of
        // either, and a tombstone's reason could be erased with a version
        if self.blobs.contains(&blob.sha256) {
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

    /// Whether this place opens, also without the version `gone`
    fn opens(&self, copy: &SealedCopy, gone: &Sha256Hex) -> bool {
        copy.base.is_none_or(|base| {
            self.keyframes
                .get(&base)
                .is_some_and(|holds| holds != gone && !self.is_erased(holds))
        })
    }

    /// The other versions that lose the place they are read from when
    /// `target` is erased, oldest first, with the place each is read from
    /// then: **the last one written that still opens**, or `None` if none
    /// does
    fn places_after(
        &self,
        target: &Sha256Hex,
    ) -> Vec<(Sha256Hex, Option<usize>)> {
        let mut out: Vec<_> = self
            .versions
            .iter()
            .filter(|(hash, v)| *hash != target && v.erased_by.is_none())
            .filter(|(_, v)| !self.opens(&v.copies[v.read_from], target))
            .map(|(hash, v)| {
                let last = v.copies.iter().rposition(|c| self.opens(c, target));
                (v.head.seq, *hash, last)
            })
            .collect();
        out.sort_by_key(|(seq, ..)| *seq);
        out.into_iter().map(|(_, hash, at)| (hash, at)).collect()
    }

    /// The other versions that could no longer be opened anywhere if
    /// `target` were erased, oldest first: each must be erased or stored
    /// again before
    pub fn stranded_by_erasing(&self, target: &Sha256Hex) -> Vec<HeadRef> {
        self.places_after(target)
            .into_iter()
            .filter(|(_, at)| at.is_none())
            .filter_map(|(hash, _)| Some(self.get(&hash)?.head))
            .collect()
    }

    /// The other versions that are read from another place once `target` is
    /// erased: each with where it is read now, and where then. The two must
    /// hold the same bytes, which only the state key's holder can check, and
    /// only before the erase
    pub fn moved_by_erasing(
        &self,
        target: &Sha256Hex,
    ) -> Vec<(Sha256Hex, SealedCopy, SealedCopy)> {
        self.places_after(target)
            .into_iter()
            .filter_map(|(hash, at)| {
                let v = self.get(&hash)?;
                Some((hash, v.copies[v.read_from], *v.copies.get(at?)?))
            })
            .collect()
    }

    /// The version whose own entry has this hash
    pub fn get(&self, hash: &Sha256Hex) -> Option<&Version> {
        self.versions.get(hash)
    }

    /// Whether a tombstone stands in this version's place
    pub fn is_erased(&self, hash: &Sha256Hex) -> bool {
        self.get(hash).is_some_and(|v| v.erased_by.is_some())
    }

    /// Where to open a version. **Its own entry, while that opens.** When a
    /// tombstone takes the place it is read from, it moves to the last one
    /// written before that tombstone that still opens, and stays there until
    /// that is taken too. So storing a version again changes nothing that is
    /// read by itself, and a false copy is passed over by writing a true one
    /// after it. `None` if it was erased or isn't one
    pub fn copy_of(&self, hash: &Sha256Hex) -> Option<&SealedCopy> {
        let v = self.get(hash).filter(|v| v.erased_by.is_none())?;
        v.copies.get(v.read_from)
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

    /// The blobs an erase took: every one an erased version was stored in.
    /// No other entry names any of them
    pub fn erased_blobs(&self) -> HashSet<Sha256Hex> {
        self.versions
            .values()
            .filter(|v| v.erased_by.is_some())
            .flat_map(Version::blobs)
            .collect()
    }
}

#[cfg(test)]
mod tests;
