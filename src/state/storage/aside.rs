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
use crate::state::acts::{ErasureProof, StateAct};
use crate::state::verify::{TrustedKeys, verify_chain};
use crate::state::versions::Lines;

/// The lines recorded here besides the main one ([`AgentSeal::set_aside`])
#[derive(Debug, Clone)]
pub struct SetAside {
    lines: Vec<Vec<SignedStateEntry>>,
    not_believed: Vec<HeadRef>,
    accepted: Vec<HeadRef>,
    /// Versions that a tombstone among the ones not believed is about
    claimed: HashMap<Sha256Hex, HeadRef>,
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

    /// Entries whose line doesn't verify, or isn't all here, oldest first. An
    /// erase is refused while there are any
    /// ([`go_on_without`](Self::go_on_without))
    pub fn not_believed(&self) -> &[HeadRef] {
        &self.not_believed
    }

    /// **The operator's word** that an erase may go on although `accepted`
    /// don't verify: a version among them may not open afterwards. Only the
    /// ones named, so ask with what [`not_believed`](Self::not_believed)
    /// says, and keep the answer in the erase's report: nothing sealed
    /// records it
    pub fn go_on_without(mut self, accepted: &[HeadRef]) -> Self {
        let (yes, no) = self
            .not_believed
            .drain(..)
            .partition(|h| accepted.contains(h));
        self.not_believed = no;
        self.accepted.extend::<Vec<_>>(yes);
        self
    }

    /// What the operator goes on without
    pub fn accepted(&self) -> &[HeadRef] {
        &self.accepted
    }

    pub(super) fn ensure_believed(&self) -> Result<(), SealError> {
        match self.not_believed.is_empty() {
            true => Ok(()),
            false => Err(SealError::NotBelieved(self.not_believed.clone())),
        }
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
    /// Versions on whatever line whose state was recorded as the same as an
    /// erased one's. **They still hold it, too**: brought back, saved again,
    /// or the current state written after a set-aside line
    pub same_state: Vec<HeadRef>,
    /// Versions, erased or not, whose state was never recorded here and that
    /// don't open here either (another machine's, say): whether one is the
    /// same as an erased one isn't known. Somebody has to say that it doesn't
    /// matter: name them among `accepted`
    pub state_unknown: Vec<HeadRef>,
    /// Saves that were never finished, whose state is still in a file: of no
    /// version, so no tombstone names one. The next save, or the runner's
    /// start, settles each
    pub unfinished: Vec<HeadRef>,
    /// Blobs of erased versions **left in place**, because a version that
    /// wasn't erased is recorded as holding or needing them, or opens from
    /// nothing else on this machine
    pub kept: Vec<KeptBlob>,
    /// Tombstones whose version's content was **left in place**, because no act
    /// that the operator signed is in them, or none that opens here
    pub not_ordered: Vec<HeadRef>,
    /// Entries recorded here that weren't believed ([`SetAside`]). One may be
    /// of a copy, whose content is then still here
    pub not_believed: Vec<HeadRef>,
    /// The same, but the operator went on without them
    pub accepted: Vec<HeadRef>,
}

impl Removed {
    /// Whether nothing recorded here holds an erased version still, or might.
    /// [`accepted`](Self::accepted) doesn't change that, and is to be said
    /// beside it
    pub fn is_complete(&self) -> bool {
        self.brought_back.is_empty()
            && self.same_state.is_empty()
            && self.state_unknown.is_empty()
            && self.unfinished.is_empty()
            && self.kept.is_empty()
            && self.not_ordered.is_empty()
            && self.not_believed.is_empty()
    }
}

/// How far an erase got, as far as this machine's records say
/// ([`AgentSeal::check_erase`]). **Not looked at here**, and for the command
/// to do or to name as not covered: the words themselves in every version
/// that still opens ([`AgentSeal::open_anywhere`]); the agent's local
/// archives, rescue files, notices, search index and logs; whether Agora
/// answers that each blob is gone, and its files that no row names
/// ([`AgentSeal::erasure_proof`]); backups; and the model's provider. A save
/// cut short is looked for in `sealed/` only: its plain copy beside
/// `state.json` is the runner's
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EraseCheck {
    /// Versions asked about with no tombstone on any line
    pub without_tombstone: Vec<Sha256Hex>,
    /// Tombstones set aside that the main line lacks
    /// ([`AgentSeal::owed_tombstones`])
    pub owed: Vec<HeadRef>,
    /// Blobs of erased versions still in a file here: the removal didn't run
    /// after the last write, or was cut, or kept them. Also a blob whose own
    /// write was cut short, which no record names: the next removal, or any
    /// drain, sweeps it
    pub still_here: Vec<Sha256Hex>,
    /// What a removal reports, without removing (`blobs` is 0)
    pub left: Removed,
    /// Versions not erased that can't be read any more because of an erase:
    /// what each is read through is gone
    pub stranded: Vec<HeadRef>,
    /// An erase is prepared and not finished ([`AgentSeal::finish_erase`])
    pub unfinished_erase: bool,
    /// Versions not erased whose content isn't on this machine for another
    /// reason (sealed on Agora only, say). Not the erase's doing, but nobody
    /// looked into them either
    pub not_here: Vec<HeadRef>,
    /// Entries of the main line whose content isn't here and is read: where a
    /// version stored again is read from now, and the reasons of tombstones.
    /// Another machine wrote them, or a runner that doesn't know
    /// `from_agora.json` swept what had been fetched. [`AgentSeal::finish_erase`] fetches them, where Agora has
    /// them
    pub to_fetch: Vec<HeadRef>,
}

impl EraseCheck {
    /// Whether this machine is done, and Agora has every tombstone it is to
    /// have. [`not_here`](Self::not_here), [`to_fetch`](Self::to_fetch) and
    /// [`Removed::accepted`] don't change that, and are to be said beside it
    pub fn is_done(&self) -> bool {
        self.without_tombstone.is_empty()
            && self.owed.is_empty()
            && self.still_here.is_empty()
            && self.stranded.is_empty()
            && !self.unfinished_erase
            && self.left.is_complete()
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

pub(super) fn head_of(e: &SignedStateEntry) -> HeadRef {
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
    let claimed = not_believed
        .values()
        .filter_map(|h| {
            let e = &pool.get(&h.entry_hash)?.entry;
            let version =
                e.target.filter(|_| e.kind == StateEntryKind::Deleted)?;
            Some((version, *h))
        })
        .collect();
    SetAside {
        lines,
        not_believed: not_believed.into_values().collect(),
        accepted: Vec::new(),
        claimed,
    }
}

/// The lines here, the main one first, and [`SetAside::claimed`]
pub(super) struct Known {
    lines: Lines,
    claimed: HashMap<Sha256Hex, HeadRef>,
}

impl std::ops::Deref for Known {
    type Target = Lines;

    fn deref(&self) -> &Lines {
        &self.lines
    }
}

fn known(main: &[SignedStateEntry], aside: &SetAside) -> Known {
    let main = std::iter::once(main.to_vec());
    Known {
        lines: Lines::of(main.chain(aside.lines.iter().cloned())),
        claimed: aside.claimed.clone(),
    }
}

/// The versions only a set-aside line has that are read through `gone` there,
/// that nothing erased, and that no line reads without `gone` and whatever
/// else `goes`. One the main line has too is opened from that, whose own rules
/// see to it
fn depending(
    known: &Lines,
    on_main: &Versions,
    versions: &Versions,
    gone: &Sha256Hex,
    goes: impl Fn(&Sha256Hex) -> bool,
) -> Vec<HeadRef> {
    if versions.is_erased(gone) {
        return Vec::new();
    }
    let mut out = versions.read_through(gone);
    out.retain(|h| {
        !known.is_erased(&h.entry_hash)
            && on_main.get(&h.entry_hash).is_none()
            && !known.reads_without(&h.entry_hash, |v| v == gone || goes(v))
    });
    out
}

/// The versions an act erases
pub(super) fn named_by(act: &StateAct) -> &[Sha256Hex] {
    match &act.deed {
        Deed::Erase { versions } => versions,
        Deed::BringBack { .. } => &[],
    }
}

/// Where a version may be read from besides its own line, the main line first,
/// and every entry there is to look one up in
fn everywhere(known: &Lines) -> (Vec<Versions>, Vec<SignedStateEntry>) {
    let mut seen = HashSet::new();
    let among = known
        .iter()
        .flat_map(|(l, _)| l)
        .filter(|e| seen.insert(e.entry_hash()))
        .cloned()
        .collect();
    (known.iter().map(|(_, v)| v.clone()).collect(), among)
}

/// What `act` names that has no tombstone on any line
pub(super) fn not_erased(
    main: &[SignedStateEntry],
    aside: &SetAside,
    act: &SealedStateAct,
) -> Vec<Sha256Hex> {
    let known = known(main, aside);
    let named = named_by(act.act()).iter();
    named.filter(|n| !known.is_erased(n)).copied().collect()
}

/// What to write after a set-aside line
struct Beside {
    tip: HeadRef,
    created_at: i64,
    /// Whether the current state goes first
    current_state: bool,
    owed: Vec<Owed>,
}

/// Every version of a state on some line, each once, oldest first: not a
/// genesis, which holds none
fn versions_of(known: &Lines) -> Vec<HeadRef> {
    let all: BTreeMap<_, _> = known
        .versions()
        .filter(|(_, _, v)| v.kind != StateEntryKind::Genesis)
        .map(|(_, _, v)| ((v.head.seq, v.head.entry_hash.to_hex()), v.head))
        .collect();
    all.into_values().collect()
}

/// The versions neither erased nor among `these` whose recorded state is one
/// of theirs
fn same_state(
    known: &Lines,
    states: &HashMap<Sha256Hex, Sha256Hex>,
    these: impl Fn(&Sha256Hex) -> bool,
) -> Vec<HeadRef> {
    let all = versions_of(known);
    let theirs: HashSet<&Sha256Hex> = all
        .iter()
        .filter(|v| these(&v.entry_hash))
        .filter_map(|v| states.get(&v.entry_hash))
        .collect();
    all.iter()
        .filter(|v| !these(&v.entry_hash) && !known.is_erased(&v.entry_hash))
        .filter(|v| {
            states
                .get(&v.entry_hash)
                .is_some_and(|s| theirs.contains(s))
        })
        .copied()
        .collect()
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
        let (entries, _) = self.entries_here().await?;
        let (agent_id, main) = (self.agent_id, main.to_vec());
        let trusted = trusted.clone();
        // Signatures by the hundred
        Ok(tokio::task::spawn_blocking(move || {
            lines_of(agent_id, &main, &entries, &trusted)
        })
        .await
        .map_err(std::io::Error::other)?)
    }

    /// The main line's part of an operator's erase, worked out: the tombstones
    /// of what `act` names there, with what has to be stored again before each.
    /// And whether the rest can follow on the set-aside lines
    /// ([`write_beside`](Self::write_beside)): a version that doesn't open is
    /// found now ([`ReopenError::Stuck`]), before anything is sent. Refused
    /// where the act names something that isn't here, or the agent's state now
    /// ([`SealError::StillCurrent`])
    pub(super) async fn plan_erase(
        &self,
        keys: &SealKeys,
        main: &[SignedStateEntry],
        aside: &SetAside,
        act: &SealedStateAct,
        site: &PasskeySite,
    ) -> Result<Vec<Owed>, ReopenError> {
        let named = self.erase_named(act, site)?;
        let known = known(main, aside);
        let on_main = &Versions::of(main);
        let all = versions_of(&known);
        if !named.iter().all(|n| all.iter().any(|v| v.entry_hash == *n)) {
            return Err(SealError::from(VersionProblem::NotAVersion).into());
        }
        if named
            .iter()
            .any(|n| on_main.newest().is_some_and(|v| v.head.entry_hash == *n))
        {
            return Err(SealError::from(VersionProblem::NewestState).into());
        }
        // Erased while the agent has it still, it would be in the next save
        // again, and in what is written after a line below
        let (states, _) = self.states_of(keys, &known).await?;
        if let Some(now) = on_main.newest().map(|v| v.head.entry_hash) {
            let same = |v: &HeadRef| {
                named.contains(&v.entry_hash)
                    && states.contains_key(&now)
                    && states.get(&v.entry_hash) == states.get(&now)
            };
            if let Some(v) = versions_of(&known).into_iter().find(same) {
                return Err(SealError::StillCurrent(v).into());
            }
        }
        self.plan_beside(keys, main, &known, act, named).await?;
        let (elsewhere, among) = everywhere(&known);
        let waiting = named
            .iter()
            .filter(|n| on_main.get(n).is_some_and(|v| v.erased_by.is_none()))
            .map(|n| Waiting {
                target: *n,
                act: act.clone(),
                then: elsewhere.clone(),
            })
            .collect();
        let head = main.last().map(head_of).ok_or(SealError::NoHead)?;
        self.plan(keys, &among, on_main, head, false, waiting, Some(&known))
            .await
    }

    /// What `act` needs on every set-aside line:
    ///
    /// - A version among `named` that is only on set-aside lines gets its
    ///   tombstone on one of them.
    /// - Where a set-aside version is read through one that goes, or that was
    ///   erased before, it is stored again after its line, byte for byte as it
    ///   reads now, and then the tombstone is written there too.
    ///
    /// What is written there already needs nothing, so it can be asked again
    /// after a cut
    async fn plan_beside(
        &self,
        keys: &SealKeys,
        main: &[SignedStateEntry],
        known: &Known,
        act: &SealedStateAct,
        named: &[Sha256Hex],
    ) -> Result<Vec<Beside>, ReopenError> {
        let on_main = &Versions::of(main);
        let (elsewhere, among) = everywhere(known);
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
                    let through = depending(known, on_main, versions, h, goes);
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
                    false => self.act_that_erased(keys, known, &target).await?,
                };
                waiting.push(Waiting {
                    target,
                    act,
                    then: elsewhere.clone(),
                });
            }
            let last = line.last().ok_or(SealError::NoHead)?;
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
                        Some(known),
                    )
                    .await?,
            });
        }
        Ok(plans)
    }

    /// The set-aside part of an operator's erase, once Agora took the act or
    /// has nothing of it: `main` ends with its tombstones. The entries written
    pub(super) async fn write_beside(
        &self,
        _lock: &SealLock,
        keys: &SealKeys,
        main: &[SignedStateEntry],
        trusted: &TrustedKeys,
        accepted: &[HeadRef],
        act: &SealedStateAct,
    ) -> Result<Vec<HeadRef>, ReopenError> {
        let aside =
            self.set_aside(main, trusted).await?.go_on_without(accepted);
        let known = known(main, &aside);
        let on_main = &Versions::of(main);
        // Of the main line's, only those that have their tombstone there
        let named: Vec<Sha256Hex> = named_by(act.act())
            .iter()
            .filter(|n| on_main.get(n).is_none_or(|v| v.erased_by.is_some()))
            .copied()
            .collect();
        let plans = self.plan_beside(keys, main, &known, act, &named).await?;
        let newest = match plans.iter().any(|p| p.current_state) {
            false => None,
            true => {
                let v = on_main.newest().ok_or(SealError::NoHead)?.head;
                let entry = entry_of(main, &v.entry_hash)?;
                let copy =
                    on_main.copy_of(&v.entry_hash).ok_or(OpenError::NoBlob)?;
                let plaintext = self.copy_plaintext(keys, main, copy).await?;
                let state = OpenedState::read(entry, &plaintext, copy)?.state;
                // Only the state: an ordinary snapshot, also where this one
                // was brought back and has the act beside it. Its hash as
                // recorded, for whoever looks for the same state
                let hash =
                    self.states_here().await?.get(&v.entry_hash).copied();
                let plaintext = match entry.target {
                    None => plaintext,
                    Some(_) => codec::plaintext(&state),
                };
                let hash = match hash {
                    Some(hash) => hash,
                    None => sealed_state_hash(&plaintext)
                        .map_err(SealError::from)?,
                };
                Some((plaintext, hash, state_at_of(entry)))
            }
        };
        // Not a number of the main line's: the hash names the file
        let ord = self.head().await?.map_or(0, |h| h.next_ord);
        let mut written = Vec::new();
        for plan in plans {
            // The line goes on as if this were its head
            let mut at = HeadFile {
                head: plan.tip,
                plaintext_sha256: None,
                keyframe: None,
                next_ord: ord.saturating_sub(1),
                displaced: Vec::new(),
                created_at: plan.created_at,
            };
            let state = newest.as_ref().filter(|_| plan.current_state);
            let state = state.map(|(plaintext, hash, state_at)| {
                let plaintext = plaintext.clone();
                (About::Nothing, plaintext, *state_at, Some(*hash))
            });
            let owed = plan.owed.into_iter().flat_map(Owed::entries);
            let entries = state
                .into_iter()
                .chain(owed.map(|(about, said, at)| (about, said, at, None)));
            for (about, plaintext, state_at, hash) in entries {
                let item = self
                    .seal_about(keys, &at, &plaintext, state_at, about)
                    .await?;
                let item = OutboxItem {
                    ord: at.next_ord,
                    plaintext_sha256: hash,
                    keyframe_after: None,
                    beside: true,
                    ..item
                };
                let name = super::set_aside(&item, "displaced");
                let path = self.dir.join(OUTBOX).join(name);
                let bytes = serde_json::to_vec_pretty(&item)
                    .map_err(SealError::from)?;
                write_atomic(&path, &bytes).await.map_err(SealError::from)?;
                written.push(head_of(&item.entry));
                at = HeadFile {
                    head: head_of(&item.entry),
                    created_at: item.entry.entry.created_at,
                    ..at
                };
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

    /// The recorded hash of each version's state, by its entry: the save's
    /// own, or its tombstone's
    pub(super) async fn states_here(
        &self,
    ) -> Result<HashMap<Sha256Hex, Sha256Hex>, SealError> {
        let (items, _) = self.items_here(false).await?;
        let mut out = HashMap::new();
        for i in &items {
            if let Some(state) = i.plaintext_sha256 {
                out.insert(i.entry.entry_hash(), state);
            }
            if let (Some(version), Some(state)) =
                (i.entry.entry.target, i.erased_state)
            {
                out.entry(version).or_insert(state);
            }
        }
        Ok(out)
    }

    /// The hash of every version's state: as recorded, else of what it says,
    /// where it opens here. And the versions for which neither is so
    async fn states_of(
        &self,
        keys: &SealKeys,
        known: &Known,
    ) -> Result<(HashMap<Sha256Hex, Sha256Hex>, Vec<HeadRef>), SealError> {
        let mut states = self.states_here().await?;
        let mut unknown = Vec::new();
        for v in versions_of(known) {
            if states.contains_key(&v.entry_hash) {
                continue;
            }
            let said = self.read_anywhere(keys, known, &v.entry_hash).await;
            match said.ok().and_then(|(.., p)| sealed_state_hash(&p).ok()) {
                Some(state) => {
                    states.insert(v.entry_hash, state);
                }
                None => unknown.push(v),
            }
        }
        Ok((states, unknown))
    }

    /// The versions on any line, not erased, whose state is the same as one of
    /// `versions`', which aren't listed. **Ask before the operator signs**,
    /// and name these in the act too: each holds what they hold. Only a whole
    /// state counts as the same; the words may be in others as well. One that
    /// was never recorded and doesn't open here can't be compared, and is in
    /// [`Removed::state_unknown`] afterwards
    pub async fn same_state(
        &self,
        keys: &SealKeys,
        main: &[SignedStateEntry],
        aside: &SetAside,
        versions: &[Sha256Hex],
    ) -> Result<Vec<HeadRef>, SealError> {
        let known = known(main, aside);
        let (states, _) = self.states_of(keys, &known).await?;
        Ok(same_state(&known, &states, |h| versions.contains(h)))
    }

    /// What the records say of the erased versions' content: which blobs may
    /// go, and what is left whatever goes
    async fn erased_here(
        &self,
        keys: &SealKeys,
        line: &[SignedStateEntry],
        trusted: &TrustedKeys,
        operator: Operator<'_>,
        accepted: &[HeadRef],
    ) -> Result<(HashSet<Sha256Hex>, Vec<PathBuf>, Removed), SealError> {
        self.line_here(line).await?;
        let (_, lost) = self.entries_here().await?;
        let aside =
            self.set_aside(line, trusted).await?.go_on_without(accepted);
        let known = known(line, &aside);
        let (states, unknown) = self.states_of(keys, &known).await?;
        let mut brought_back = BTreeMap::new();
        for (_, _, v) in known.versions() {
            let key = (v.head.seq, v.head.entry_hash.to_hex());
            if !known.is_erased(&v.head.entry_hash)
                && v.brought_back.is_some_and(|t| known.is_erased(&t))
            {
                brought_back.insert(key, v.head);
            }
        }
        let content = known.content(|_| true);
        let not_believed = aside.not_believed;
        let on_a_line: HashSet<Sha256Hex> = known
            .iter()
            .flat_map(|(l, _)| l.iter().map(SignedStateEntry::entry_hash))
            .chain(not_believed.iter().map(|h| h.entry_hash))
            .chain(aside.accepted.iter().map(|h| h.entry_hash))
            .collect();
        let mut went_on = aside.accepted;
        // Saves never finished: no version, and swept once a later one is
        // committed, but until then the state is in a file
        let mut unfinished = Vec::new();
        let (items, _) = self.items_here(true).await?;
        for i in items.iter().filter(|i| {
            matches!(
                i.entry.entry.kind,
                StateEntryKind::Snapshot | StateEntryKind::ArchivedPrior
            ) && !on_a_line.contains(&i.entry.entry_hash())
        }) {
            if let Some(b) = &i.entry.entry.blob
                && exists(&self.dir.join(BLOBS).join(b.sha256.to_hex())).await?
            {
                unfinished.push(head_of(&i.entry));
            }
        }
        let (unknown, mut state_unknown): (Vec<_>, Vec<_>) =
            unknown.into_iter().partition(|h| accepted.contains(h));
        went_on.extend(unknown);
        // Nothing to compare with where nothing was erased
        if !versions_of(&known)
            .iter()
            .any(|v| known.is_erased(&v.entry_hash))
        {
            state_unknown.clear();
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
        let mut gone: HashMap<Sha256Hex, Sha256Hex> =
            content.gone().map(|(blob, of)| (*blob, *of)).collect();
        let not_ordered = self
            .not_ordered(keys, &known, &lost, operator, &mut gone)
            .await?;
        self.keep_last_places(keys, &known, &mut gone, &mut kept)
            .await?;
        kept.sort_by_key(|k| (k.needed_by.seq, k.blob.to_hex()));
        let gone = gone.into_keys().collect();
        let left = Removed {
            blobs: 0,
            brought_back: brought_back.into_values().collect(),
            same_state: same_state(&known, &states, |h| known.is_erased(h)),
            state_unknown,
            unfinished,
            kept,
            not_ordered,
            not_believed,
            accepted: went_on,
        };
        Ok((gone, lost, left))
    }

    /// Take out of `gone`, blobs and the version each is of, what no tombstone
    /// with the operator's act in it stands for. Only asked where the content
    /// is still here
    async fn not_ordered(
        &self,
        keys: &SealKeys,
        known: &Known,
        lost: &[PathBuf],
        operator: Operator<'_>,
        gone: &mut HashMap<Sha256Hex, Sha256Hex>,
    ) -> Result<Vec<HeadRef>, SealError> {
        let mut here: HashSet<Sha256Hex> = HashSet::new();
        for (blob, of) in gone.iter() {
            let own = self.dir.join(BLOBS);
            for dir in std::iter::once(&own).chain(lost) {
                if exists(&dir.join(blob.to_hex())).await? {
                    here.insert(*of);
                }
            }
        }
        let mut out = Vec::new();
        for version in here {
            let (mut ordered, mut last) = (false, None);
            for (line, versions) in known.iter() {
                let by = versions.get(&version).and_then(|v| v.erased_by);
                let Some(by) = by.filter(|_| !ordered) else {
                    continue;
                };
                last = Some(by);
                if let Ok(entry) = entry_of(line, &by.entry_hash)
                    && let Ok(act) = self.open_tombstone(keys, entry).await
                {
                    ordered = operator.signed(&act).is_ok();
                }
            }
            if !ordered {
                gone.retain(|_, of| *of != version);
                out.extend(last);
            }
        }
        out.sort_by_key(|h| (h.seq, h.entry_hash.to_hex()));
        Ok(out)
    }

    /// **No version loses the last place it opens from on this machine**,
    /// whatever the records say of a copy: that may be on Agora only. Take out
    /// of `gone` the bases without which a version not erased wouldn't open
    /// here
    async fn keep_last_places(
        &self,
        keys: &SealKeys,
        known: &Known,
        gone: &mut HashMap<Sha256Hex, Sha256Hex>,
        kept: &mut Vec<KeptBlob>,
    ) -> Result<(), SealError> {
        let base_of = |line: &[SignedStateEntry], copy: &SealedCopy| {
            let base = entry_of(line, copy.base.as_ref()?).ok()?;
            Some(base.blob.as_ref()?.sha256)
        };
        for v in versions_of(known) {
            if known.is_erased(&v.entry_hash) {
                continue;
            }
            // Each place it was ever stored in, and what that is read through
            let places: Vec<_> = known
                .iter()
                .filter_map(|(line, all)| Some((line, all.get(&v.entry_hash)?)))
                .flat_map(|(line, v)| v.copies().iter().map(move |c| (line, c)))
                .map(|(line, copy)| (line, copy, base_of(line, copy)))
                .collect();
            let hangs = |b: &Option<Sha256Hex>| {
                b.is_some_and(|b| gone.contains_key(&b))
            };
            if !places.iter().any(|(.., base)| hangs(base)) {
                continue;
            }
            let (through, free): (Vec<_>, Vec<_>) =
                places.iter().partition(|(.., base)| hangs(base));
            let mut opens = false;
            for (line, copy, _) in free {
                opens = opens
                    || self.copy_plaintext(keys, line, copy).await.is_ok();
            }
            for (line, copy, base) in through {
                if opens {
                    break;
                }
                if self.copy_plaintext(keys, line, copy).await.is_ok()
                    && let Some(blob) = base
                {
                    opens = true;
                    gone.remove(&blob);
                    kept.push(KeptBlob { blob, needed_by: v });
                }
            }
        }
        Ok(())
    }

    /// **For an operator's erase**, once its tombstones are committed: delete
    /// the content here of every version a tombstone stands for, on `line`
    /// (the main line to the local head, which the caller verified)
    /// or a set-aside one: its own, and each time it was stored again, on
    /// whatever line, `lost/` and unfinished saves included. Run again after a
    /// crash, and after a rebase for which a blob was put back. **Nothing else
    /// deletes erased content**: not a rebase, and not the choice between two
    /// lines.
    ///
    /// A record off the main line counts only if its line verifies under
    /// `trusted`, and **no blob goes that a version not erased holds, or is
    /// read through**, nor the last place one opens from on this machine; and
    /// none of a version whose tombstone has no act in it that `operator`
    /// signed. What was left, and for which, is in [`Removed`], with
    /// the versions that hold the same state. `accepted` as in
    /// [`prepare_erase`](Self::prepare_erase), here only for the report.
    /// Nothing is removed if a record here can't be read.
    ///
    /// Every tombstone on record is one Agora took, or of an agent it holds
    /// nothing of ([`finish_erase`](Self::finish_erase), which calls this)
    pub async fn remove_erased_blobs(
        &self,
        lock: &SealLock,
        keys: &SealKeys,
        line: &[SignedStateEntry],
        trusted: &TrustedKeys,
        operator: Operator<'_>,
        accepted: &[HeadRef],
    ) -> Result<Removed, SealError> {
        // What nothing names: an abandoned save's state, above all
        let swept = self.sweep_unnamed(lock).await?;
        let (gone, lost, mut out) = self
            .erased_here(keys, line, trusted, operator, accepted)
            .await?;
        out.blobs = swept;
        for dir in std::iter::once(self.dir.join(BLOBS)).chain(lost) {
            let mut here = 0;
            for sha in &gone {
                step().await?;
                match tokio::fs::remove_file(dir.join(sha.to_hex())).await {
                    Ok(()) => here += 1,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
            }
            if here > 0 {
                sync_dir(&dir).await?;
            }
            out.blobs += here;
        }
        Ok(out)
    }

    /// **Before an erase says "done"**: what this machine's records say of
    /// `versions`, the ones the operator's act names, and of everything else.
    /// Opens every version that isn't erased, and deletes nothing. `line`,
    /// `trusted`, `operator` and `accepted` as in
    /// [`remove_erased_blobs`](Self::remove_erased_blobs), after which it is
    /// asked. What it doesn't look at is in [`EraseCheck`]
    pub async fn check_erase(
        &self,
        keys: &SealKeys,
        line: &[SignedStateEntry],
        trusted: &TrustedKeys,
        operator: Operator<'_>,
        accepted: &[HeadRef],
        versions: &[Sha256Hex],
    ) -> Result<EraseCheck, SealError> {
        let (gone, lost, left) = self
            .erased_here(keys, line, trusted, operator, accepted)
            .await?;
        let aside = self.set_aside(line, trusted).await?;
        let known = known(line, &aside);
        let mut still_here: Vec<Sha256Hex> = Vec::new();
        for dir in std::iter::once(self.dir.join(BLOBS)).chain(lost) {
            for sha in gone.iter().chain(left.kept.iter().map(|k| &k.blob)) {
                if !still_here.contains(sha)
                    && exists(&dir.join(sha.to_hex())).await?
                {
                    still_here.push(*sha);
                }
            }
        }
        // And what a cut write left, of which version nobody can say
        for path in self.cut_short().await? {
            let name = path.file_name().and_then(|n| n.to_str());
            let sha: Option<Sha256Hex> =
                name.and_then(|n| n.split('.').next()?.parse().ok());
            still_here.extend(sha);
        }
        still_here.sort_by_key(Sha256Hex::to_hex);
        let mut stranded = Vec::new();
        let mut not_here = Vec::new();
        for v in versions_of(&known) {
            if known.is_erased(&v.entry_hash)
                || self
                    .open_anywhere(keys, line, &aside, &v.entry_hash)
                    .await
                    .is_ok()
            {
                continue;
            }
            match known.reads_without(&v.entry_hash, |_| false) {
                true => not_here.push(v),
                false => stranded.push(v),
            }
        }
        Ok(EraseCheck {
            without_tombstone: versions
                .iter()
                .filter(|v| !known.is_erased(v))
                .copied()
                .collect(),
            owed: self
                .owed_tombstones(line)
                .await?
                .iter()
                .map(head_of)
                .collect(),
            still_here,
            left,
            stranded,
            unfinished_erase: self.is_erasing().await?,
            not_here,
            to_fetch: self
                .to_fetch(line)
                .await?
                .into_iter()
                .map(head_of)
                .collect(),
        })
    }

    /// Every version recorded here, on the main line or a set-aside one, each
    /// once, oldest first, erased ones too. Not a genesis, which holds no
    /// state
    pub fn versions_here(
        &self,
        main: &[SignedStateEntry],
        aside: &SetAside,
    ) -> Vec<HeadRef> {
        versions_of(&known(main, aside))
    }

    /// Open a version from whichever line it opens on: the main one, then
    /// where it is read from its own entry, then any other.
    /// [`OpenError::Erased`] where a tombstone stands for it on any line, and
    /// [`OpenError::DamagedRecord`] where it doesn't open and the only record
    /// that says why is damaged. Every blob it takes must be here
    pub async fn open_anywhere(
        &self,
        keys: &SealKeys,
        main: &[SignedStateEntry],
        aside: &SetAside,
        version: &Sha256Hex,
    ) -> Result<OpenedState, OpenError> {
        let known = known(main, aside);
        if let Some(tombstone) = known.tombstone_of(version) {
            return Err(OpenError::Erased(tombstone));
        }
        let (line, copy, plaintext) =
            self.read_anywhere(keys, &known, version).await?;
        OpenedState::read(entry_of(line, version)?, &plaintext, copy)
    }

    /// Where a line reads it; and where that isn't here, from any other place it
    /// was stored in. Another machine may have stored it again, and until that
    /// is fetched ([`AgentSeal::finish_erase`]) it opens from where it was.
    /// Where a damaged tombstone says why it is gone ([`SetAside`]), from the
    /// last copy that isn't read through what that one erased, as the line would
    /// read it if the record were whole
    pub(super) async fn read_anywhere<'l>(
        &self,
        keys: &SealKeys,
        known: &'l Known,
        version: &Sha256Hex,
    ) -> Result<
        (&'l [SignedStateEntry], &'l SealedCopy, Zeroizing<Vec<u8>>),
        OpenError,
    > {
        let mut places: Vec<_> = known
            .iter()
            .enumerate()
            .filter_map(|(i, (line, v))| Some((i, line, v.copy_of(version)?)))
            .collect();
        // The main line first, then the version's own entry
        places.sort_by_key(|(i, _, copy)| {
            (*i > 0, copy.entry.entry_hash != *version)
        });
        let mut failed = OpenError::NotAVersion;
        for (_, line, copy) in places {
            match self.copy_plaintext(keys, line, copy).await {
                Ok(plaintext) => return Ok((line, copy, plaintext)),
                Err(e) => failed = e,
            }
        }
        let claimed = &known.claimed;
        let mut record = claimed.get(version);
        for (line, versions) in known.iter() {
            let Some(v) = versions.get(version) else {
                continue;
            };
            let through = |copy: &SealedCopy| {
                claimed.get(&versions.held_by(copy.base.as_ref()?)?)
            };
            let Some(claim) = v.copies().iter().find_map(through) else {
                for copy in v.copies() {
                    if let Ok(plaintext) =
                        self.copy_plaintext(keys, line, copy).await
                    {
                        return Ok((line, copy, plaintext));
                    }
                }
                continue;
            };
            record = record.or(Some(claim));
            for copy in v.copies().iter().rev() {
                if through(copy).is_none()
                    && let Ok(plaintext) =
                        self.copy_plaintext(keys, line, copy).await
                {
                    return Ok((line, copy, plaintext));
                }
            }
        }
        Err(record.map_or(failed, |r| OpenError::DamagedRecord(*r)))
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
            let Some(t) = v.erased_by else {
                continue;
            };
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
