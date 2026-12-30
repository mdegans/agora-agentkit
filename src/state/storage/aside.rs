//! Lines recorded here besides the main one (a fork's, one a rebase left, a
//! runner's `lost/`), and an operator's erase on them.
//!
//! **A set-aside line goes on where it stands.** A version stored again and a
//! tombstone are written after its last entry, as on the main line, by the
//! same rules ([`Versions`]); so the format needs nothing for it, and whoever
//! reads the line sees them. They are kept as `.displaced` items and never
//! sent: Agora doesn't hold these lines. Two things follow from the rules:
//!
//! - A line's newest state can't be erased. Where it must go, the agent's
//!   current state is written after it first, as an ordinary snapshot: that is
//!   where the state went on. It is the same state as the main line's newest,
//!   so nothing new is kept.
//! - A version both lines hold gets a tombstone on the set-aside one only
//!   where something else there is read through it. Elsewhere the main line's
//!   tombstone says it.
//!
//! **A record is believed only if its line verifies** from the genesis to it
//! ([`verify_chain`]): one that doesn't takes nothing away and keeps nothing
//! back, and is reported.

use std::collections::{BTreeMap, HashMap, HashSet};

use zeroize::Zeroizing;

use super::*;
use crate::state::acts::ErasureProof;
use crate::state::verify::{TrustedKeys, verify_chain};
use crate::state::versions::Lines;

/// The lines recorded here besides the main one ([`AgentSeal::set_aside`])
#[derive(Debug, Clone)]
pub struct SetAside {
    lines: Vec<Vec<SignedStateEntry>>,
    not_believed: Vec<HeadRef>,
}

impl SetAside {
    /// Each from its genesis to an entry nothing here follows, verified; the
    /// longest ones, so a version may be on several. What a reader opens a
    /// set-aside version from
    /// ([`open_version`](AgentSeal::open_version)): the line that ends at the
    /// version itself wouldn't show that it was stored again or erased since
    pub fn lines(&self) -> &[Vec<SignedStateEntry>] {
        &self.lines
    }

    /// Entries whose line doesn't verify, or isn't all here, oldest first
    pub fn not_believed(&self) -> &[HeadRef] {
        &self.not_believed
    }
}

/// What [`AgentSeal::remove_erased_blobs`] did, and what it left
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Removed {
    /// Blob files deleted, copies in `lost/` counted
    pub blobs: usize,
    /// Versions recorded here, on whatever line, that brought an erased one
    /// back. **They still hold what it held**, and nothing was removed of
    /// them: each is a version of its own, to be erased by its own tombstone
    pub brought_back: Vec<HeadRef>,
    /// Blobs of erased versions **left in place**, because a version that
    /// wasn't erased is recorded as holding or needing them
    pub kept: Vec<KeptBlob>,
    /// Entries recorded here that weren't believed ([`SetAside`]). One may be
    /// of a copy, whose content is then still here
    pub not_believed: Vec<HeadRef>,
}

impl Removed {
    /// Whether every place recorded here is accounted for. A version brought
    /// back is a version of its own, and doesn't count
    pub fn is_complete(&self) -> bool {
        self.kept.is_empty() && self.not_believed.is_empty()
    }
}

/// A blob [`AgentSeal::remove_erased_blobs`] didn't delete
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeptBlob {
    pub blob: Sha256Hex,
    /// The entry it was kept for: a version that wasn't erased, or a
    /// tombstone
    pub needed_by: HeadRef,
}

fn head_of(e: &SignedStateEntry) -> HeadRef {
    HeadRef {
        entry_hash: e.entry_hash(),
        seq: e.entry.seq,
    }
}

/// The lines among `main` and `entries` that aren't `main`'s
fn lines_of(
    agent_id: AgentId,
    main: &[SignedStateEntry],
    entries: &[SignedStateEntry],
    trusted: &TrustedKeys,
) -> SetAside {
    let on_main: HashSet<Sha256Hex> =
        main.iter().map(SignedStateEntry::entry_hash).collect();
    let mut pool: HashMap<Sha256Hex, &SignedStateEntry> = HashMap::new();
    for e in main.iter().chain(entries) {
        pool.entry(e.entry_hash()).or_insert(e);
    }
    let followed: HashSet<Sha256Hex> =
        pool.values().filter_map(|e| e.entry.prev_hash).collect();
    let mut tips: Vec<HeadRef> = pool
        .iter()
        .filter(|(h, _)| !followed.contains(*h) && !on_main.contains(*h))
        .map(|(_, e)| head_of(e))
        .collect();
    tips.sort_by_key(|h| (h.seq, h.entry_hash.to_hex()));
    let mut lines: Vec<Vec<SignedStateEntry>> = Vec::new();
    let mut not_believed: BTreeMap<(u64, String), HeadRef> = BTreeMap::new();
    for tip in tips {
        // Back to the genesis, or as far as it goes
        let mut line = vec![pool[&tip.entry_hash].clone()];
        while let Some(next) = line
            .last()
            .and_then(|e| e.entry.prev_hash.map(|p| (e.entry.seq, p)))
            .and_then(|(seq, p)| pool.get(&p).filter(|e| e.entry.seq < seq))
        {
            line.push((*next).clone());
        }
        line.reverse();
        // As far as it verifies: a start of a line that does, does too
        let intact =
            |n: usize| verify_chain(agent_id, &line[..n], trusted).intact;
        let good = if intact(line.len()) {
            line.len()
        } else {
            let (mut good, mut bad) = (0, line.len());
            while bad - good > 1 {
                let mid = (good + bad) / 2;
                match intact(mid) {
                    true => good = mid,
                    false => bad = mid,
                }
            }
            good
        };
        for e in line.drain(good..) {
            let head = head_of(&e);
            if !on_main.contains(&head.entry_hash) {
                not_believed.insert((head.seq, head.entry_hash.to_hex()), head);
            }
        }
        if line
            .last()
            .is_some_and(|e| !on_main.contains(&e.entry_hash()))
        {
            lines.push(line);
        }
    }
    // One cut short may be the start of another
    let starts: Vec<bool> = lines
        .iter()
        .enumerate()
        .map(|(i, line)| {
            lines.iter().enumerate().any(|(j, other)| {
                let same = other.get(line.len() - 1) == line.last();
                i != j && same && (other.len() > line.len() || j < i)
            })
        })
        .collect();
    let mut start = starts.iter();
    lines.retain(|_| !start.next().expect("one each"));
    SetAside {
        lines,
        not_believed: not_believed.into_values().collect(),
    }
}

/// The lines here, the main one first
fn known(main: &[SignedStateEntry], aside: &SetAside) -> Lines {
    Lines::of(std::iter::once(main.to_vec()).chain(aside.lines.iter().cloned()))
}

/// The versions only a set-aside line has that are read through `gone` there,
/// and that nothing erased. One the main line has too is opened from that,
/// whose own rules see to it
fn depending(
    known: &Lines,
    on_main: &Versions,
    versions: &Versions,
    gone: &Sha256Hex,
) -> Vec<HeadRef> {
    if versions.is_erased(gone) {
        return Vec::new();
    }
    let mut out = versions.read_through(gone);
    out.retain(|h| {
        !known.is_erased(&h.entry_hash) && on_main.get(&h.entry_hash).is_none()
    });
    out
}

/// What to write after a set-aside line
struct Beside {
    tip: HeadRef,
    created_at: i64,
    /// Whether the current state goes first
    current_state: bool,
    owed: Vec<Owed>,
}

impl AgentSeal {
    /// The lines recorded here besides `main`, which the caller verified,
    /// each checked under `trusted`. Reads every record here, so ask once per
    /// erase; it stays right while only the main line grows. An unfinished
    /// save is on no line
    pub async fn set_aside(
        &self,
        main: &[SignedStateEntry],
        trusted: &TrustedKeys,
    ) -> Result<SetAside, SealError> {
        let (entries, _) = self.entries_here(false).await?;
        let (agent_id, main) = (self.agent_id, main.to_vec());
        let trusted = trusted.clone();
        // Signatures by the hundred
        Ok(tokio::task::spawn_blocking(move || {
            lines_of(agent_id, &main, &entries, &trusted)
        })
        .await
        .map_err(std::io::Error::other)?)
    }

    /// The versions only on set-aside lines that couldn't be opened, or would
    /// be read from another place, once `version` is erased, oldest first.
    /// [`prepare_tombstone`](Self::prepare_tombstone) refuses while there are
    /// any; [`erase_set_aside`](Self::erase_set_aside) deals with each
    pub fn set_aside_depending(
        &self,
        main: &[SignedStateEntry],
        aside: &SetAside,
        version: &Sha256Hex,
    ) -> Vec<HeadRef> {
        let known = known(main, aside);
        let on_main = Versions::of(main);
        let out: BTreeMap<_, _> = known
            .iter()
            .skip(1)
            .flat_map(|(_, versions)| {
                depending(&known, &on_main, versions, version)
            })
            .map(|h| ((h.seq, h.entry_hash.to_hex()), h))
            .collect();
        out.into_values().collect()
    }

    /// **For an operator's erase, before the main line's tombstones**: do on
    /// every set-aside line what the erase needs there, and return the entries
    /// written.
    ///
    /// - A version `act` names that is only on set-aside lines gets its
    ///   tombstone on one of them.
    /// - Where a set-aside version is read through one that `act` names, or
    ///   that was erased before, it is stored again after its line, byte for
    ///   byte as it reads now, and then the tombstone is written there too.
    ///
    /// Everything is worked out first: where a version can't be opened here
    /// nothing is written, and [`ReopenError::Stuck`] names it. Its blob can
    /// be put back ([`put_back_blob`](Self::put_back_blob)), or it can be
    /// erased too. Run again after a crash: what was written is found, and the
    /// rest follows. `main` is the main line to the local head, which the
    /// caller verified. Refused while a fork waits for the operator, since
    /// which line is set aside isn't decided yet
    pub async fn erase_set_aside(
        &self,
        lock: &SealLock,
        keys: &SealKeys,
        main: &[SignedStateEntry],
        trusted: &TrustedKeys,
        act: &SealedStateAct,
        site: &PasskeySite,
    ) -> Result<Vec<HeadRef>, ReopenError> {
        let named = self.erase_named(act, site)?;
        if self.is_refused().await.map_err(SealError::from)? {
            return Err(SealError::Refused.into());
        }
        self.line_here(main).await?;
        if self.head().await?.is_some_and(|h| !h.displaced.is_empty()) {
            return Err(SealError::Fork.into());
        }
        let known = known(main, &self.set_aside(main, trusted).await?);
        let on_main = &Versions::of(main);
        if named
            .iter()
            .any(|n| on_main.newest().is_some_and(|v| v.head.entry_hash == *n))
        {
            return Err(SealError::from(VersionProblem::NewestState).into());
        }
        let mut done: HashSet<Sha256Hex> = HashSet::new();
        let mut plans = Vec::new();
        for (line, versions) in known.iter().skip(1) {
            let goes = |h: &Sha256Hex| known.is_erased(h) || named.contains(h);
            // Whether a tombstone is needed on this line itself
            let mut here: Vec<Sha256Hex> = versions
                .iter()
                .filter(|v| v.erased_by.is_none())
                .map(|v| v.head.entry_hash)
                .filter(goes)
                .filter(|h| {
                    let nowhere_else = on_main.get(h).is_none()
                        && !known.is_erased(h)
                        && !done.contains(h);
                    let through = depending(&known, on_main, versions, h);
                    nowhere_else || through.iter().any(|d| !goes(&d.entry_hash))
                })
                .collect();
            // And what goes with them: read through one of them, and to be
            // erased as well
            let mut i = 0;
            while let Some(h) = here.get(i).copied() {
                for d in versions.read_through(&h) {
                    if goes(&d.entry_hash) && !here.contains(&d.entry_hash) {
                        here.push(d.entry_hash);
                    }
                }
                i += 1;
            }
            if here.is_empty() {
                continue;
            }
            done.extend(&here);
            let mut waiting = Vec::new();
            for target in here {
                let act = match named.contains(&target) {
                    true => act.clone(),
                    false => {
                        self.act_that_erased(keys, &known, &target).await?
                    }
                };
                waiting.push(Waiting {
                    target,
                    act,
                    then: Some(on_main.clone()),
                });
            }
            let last = line.last().ok_or(SealError::NoHead)?;
            let among: Vec<SignedStateEntry> =
                line.iter().chain(main).cloned().collect();
            let current_state = versions.newest().is_some_and(|n| {
                waiting.iter().any(|w| w.target == n.head.entry_hash)
            });
            plans.push(Beside {
                tip: head_of(last),
                created_at: last.entry.created_at,
                current_state,
                owed: self
                    .plan(
                        keys,
                        &among,
                        versions,
                        head_of(last),
                        current_state,
                        waiting,
                    )
                    .await?,
            });
        }
        let newest = match plans.iter().any(|p| p.current_state) {
            false => None,
            true => {
                let v = on_main.newest().ok_or(SealError::NoHead)?;
                let copy = on_main
                    .copy_of(&v.head.entry_hash)
                    .ok_or(OpenError::NoBlob)?;
                let plaintext = self.copy_plaintext(keys, main, copy).await?;
                let entry = entry_of(main, &v.head.entry_hash)?;
                Some((plaintext, state_at_of(entry)))
            }
        };
        let mut written = Vec::new();
        for plan in plans {
            let mut after = (plan.tip, plan.created_at);
            let snapshot = StateEntryKind::Snapshot;
            if let Some((plaintext, at)) =
                newest.as_ref().filter(|_| plan.current_state)
            {
                self.write_beside(
                    lock, keys, &mut after, snapshot, plaintext, *at, None,
                )
                .await?;
                written.push(after.0);
            }
            for Owed { target, act, again } in plan.owed {
                let again =
                    again.into_iter().map(|(version, plaintext, at)| {
                        (StateEntryKind::Reencoded, version, plaintext, at)
                    });
                let tombstone = (
                    StateEntryKind::Deleted,
                    target,
                    Zeroizing::new(act.plaintext().to_vec()),
                    Utc::now(),
                );
                for (kind, target, plaintext, at) in
                    again.chain(std::iter::once(tombstone))
                {
                    let target = Some(target);
                    self.write_beside(
                        lock, keys, &mut after, kind, &plaintext, at, target,
                    )
                    .await?;
                    written.push(after.0);
                }
            }
        }
        Ok(written)
    }

    /// The act of a tombstone that stands for `target` on some line
    async fn act_that_erased(
        &self,
        keys: &SealKeys,
        known: &Lines,
        target: &Sha256Hex,
    ) -> Result<SealedStateAct, ReopenError> {
        let mut failed = OpenError::NotAVersion;
        for (line, _, v) in known.versions() {
            let Some(t) = v.erased_by.filter(|_| v.head.entry_hash == *target)
            else {
                continue;
            };
            let entry = entry_of(line, &t.entry_hash)?;
            match self.open_tombstone(keys, entry).await {
                Ok(act) => return Ok(act),
                Err(e) => failed = e,
            }
        }
        Err(failed.into())
    }

    /// Seal one entry after a set-aside line's last, `after`, and move that:
    /// the blob, then the record, whole or not there
    #[allow(clippy::too_many_arguments)]
    async fn write_beside(
        &self,
        _lock: &SealLock,
        keys: &SealKeys,
        after: &mut (HeadRef, i64),
        kind: StateEntryKind,
        plaintext: &[u8],
        state_at: DateTime<Utc>,
        target: Option<Sha256Hex>,
    ) -> Result<(), SealError> {
        let append = Append {
            kind,
            plaintext,
            plaintext_sha256: (kind == StateEntryKind::Snapshot)
                .then(|| sha256(plaintext)),
            state_at,
            parent: Some(after.0),
        };
        let entry = self
            .seal_entry(
                keys,
                &KeyframePolicy::default(),
                &append,
                Some(after.1),
                target,
                None,
            )
            .await?;
        // Not a number of the main line's: the hash names the file
        let ord = self.head().await?.map_or(0, |h| h.next_ord);
        let item = OutboxItem {
            ord: ord.saturating_sub(1),
            entry,
            plaintext_sha256: append.plaintext_sha256,
            keyframe_after: None,
            displaced: None,
        };
        let path = self
            .dir
            .join(OUTBOX)
            .join(super::set_aside(&item, "displaced"));
        write_atomic(&path, &serde_json::to_vec_pretty(&item)?).await?;
        *after = (head_of(&item.entry), item.entry.entry.created_at);
        Ok(())
    }

    /// **For an operator's erase**, once its tombstones are committed: delete
    /// the content here of every version a tombstone stands for, on `line`
    /// (the main line, as in [`prepare_tombstone`](Self::prepare_tombstone))
    /// or a set-aside one: its own, and each time it was stored again, on
    /// whatever line, `lost/` and unfinished saves included. Run again after a
    /// crash, and after a rebase for which a blob was put back.
    ///
    /// A record off the main line counts only if its line verifies under
    /// `trusted`, and **no blob goes that a version not erased holds, or is
    /// read through**: what was left, and for which, is in [`Removed`].
    /// Nothing is removed if a record here can't be read
    pub async fn remove_erased_blobs(
        &self,
        _lock: &SealLock,
        line: &[SignedStateEntry],
        trusted: &TrustedKeys,
    ) -> Result<Removed, SealError> {
        self.line_here(line).await?;
        let (all, lost) = self.entries_here(true).await?;
        let aside = self.set_aside(line, trusted).await?;
        let known = known(line, &aside);
        let mut brought_back = BTreeMap::new();
        for (_, _, v) in known.versions() {
            if !known.is_erased(&v.head.entry_hash)
                && v.brought_back.is_some_and(|t| known.is_erased(&t))
            {
                let key = (v.head.seq, v.head.entry_hash.to_hex());
                brought_back.insert(key, v.head);
            }
        }
        let mut content = known.content(|_| true);
        // A copy in a save never finished
        let mut not_believed = aside.not_believed;
        let on_a_line: HashSet<Sha256Hex> = known
            .iter()
            .flat_map(|(l, _)| l.iter().map(SignedStateEntry::entry_hash))
            .chain(not_believed.iter().map(|h| h.entry_hash))
            .collect();
        for e in all.iter().filter(|e| {
            e.entry.kind == StateEntryKind::Reencoded
                && e.entry.target.is_some_and(|t| known.is_erased(&t))
                && !on_a_line.contains(&e.entry_hash())
        }) {
            let pool: Vec<_> = line.iter().chain(&all).cloned().collect();
            let sound = line_to(&pool, e).is_some_and(|l| {
                verify_chain(self.agent_id, &l, trusted).intact
            });
            match (sound, &e.entry.blob, e.entry.target) {
                (true, Some(b), Some(of)) => {
                    content.erased.insert(b.sha256, of);
                }
                _ => not_believed.push(head_of(e)),
            }
        }
        let mut kept: Vec<KeptBlob> = content
            .erased
            .keys()
            .filter_map(|blob| {
                let needed_by = *content.needed.get(blob)?;
                Some(KeptBlob {
                    blob: *blob,
                    needed_by,
                })
            })
            .collect();
        kept.sort_by_key(|k| (k.needed_by.seq, k.blob.to_hex()));
        let mut blobs = 0;
        for dir in std::iter::once(self.dir.join(BLOBS)).chain(lost) {
            let mut here = 0;
            for (sha, _) in content.gone() {
                match tokio::fs::remove_file(dir.join(sha.to_hex())).await {
                    Ok(()) => here += 1,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
            }
            if here > 0 {
                sync_dir(&dir).await?;
            }
            blobs += here;
        }
        Ok(Removed {
            blobs,
            brought_back: brought_back.into_values().collect(),
            kept,
            not_believed,
        })
    }

    /// What shows Agora which of the files it has no record of any more held
    /// an erased version: every line recorded here, and the operator's acts,
    /// without their reasons. After a database restore, for the server's
    /// operator
    pub async fn erasure_proof(
        &self,
        keys: &SealKeys,
        main: &[SignedStateEntry],
        aside: &SetAside,
    ) -> Result<ErasureProof, ReopenError> {
        let known = known(main, aside);
        let mut acts: Vec<crate::state::acts::SignedStateAct> = Vec::new();
        for (line, _, v) in known.versions() {
            let Some(t) = v.erased_by else { continue };
            let entry = entry_of(line, &t.entry_hash)?;
            let act = self.open_tombstone(keys, entry).await?;
            if !acts.contains(act.signed()) {
                acts.push(act.signed().clone());
            }
        }
        Ok(ErasureProof {
            agent_id: self.agent_id,
            lines: known.iter().map(|(l, _)| l.to_vec()).collect(),
            acts,
        })
    }
}
