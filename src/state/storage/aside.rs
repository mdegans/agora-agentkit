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
use crate::state::acts::{ErasureProof, SignedStateAct, StateAct};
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

/// Whether the agent's chain is uploaded to Agora
/// ([`Enrolment::uploads`]). What an erase may delete here depends on it, so it
/// is asked for each time. Where Agora holds anything of the agent's main
/// line, erased content waits for it whatever is said here
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Uploads {
    ToAgora,
    /// Kept on this machine only
    KeptHere,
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
    /// Erased versions **whose content is still here because Agora hasn't
    /// taken their tombstone**, or, of a version only a set-aside line has,
    /// that of another its act names. They read as erased already. Finish the
    /// erase if it was cut short, drain, and ask again; where Agora refuses
    /// it, the operator signs the erase again
    /// ([`AgentSeal::rebase_with_acts`]). One stays here too while the act that
    /// erased it can't be opened, or was still to be sent when its line was
    /// set aside: ask Agora about the act, or a new one that names the same
    /// versions, and pass the answer ([`AgentSeal::remove_erased_blobs`])
    pub waiting: Vec<HeadRef>,
    /// Saves that were never finished, whose state is still in a file: of no
    /// version, so no tombstone names one. The next save, or the runner's
    /// start, settles each
    pub unfinished: Vec<HeadRef>,
    /// Blobs of erased versions **left in place**, because a version that
    /// wasn't erased is recorded as holding or needing them
    pub kept: Vec<KeptBlob>,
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
            && self.waiting.is_empty()
            && self.unfinished.is_empty()
            && self.kept.is_empty()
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
    /// Versions not erased whose content isn't on this machine for another
    /// reason (sealed on Agora only, say). Not the erase's doing, but nobody
    /// looked into them either
    pub not_here: Vec<HeadRef>,
}

impl EraseCheck {
    /// Whether this machine is done, and Agora has every tombstone it is to
    /// have. [`not_here`](Self::not_here) and [`Removed::accepted`] don't
    /// change that, and are to be said beside it
    pub fn is_done(&self) -> bool {
        self.without_tombstone.is_empty()
            && self.owed.is_empty()
            && self.still_here.is_empty()
            && self.stranded.is_empty()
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
fn named_by(act: &StateAct) -> &[Sha256Hex] {
    match &act.deed {
        Deed::Erase { versions } => versions,
        Deed::BringBack { .. } => &[],
    }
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
                depending(&known, &on_main, versions, version, |_| false)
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
    /// erased too. And ([`SealError::StillCurrent`]) where the agent's state
    /// now is the same as one to be erased. Run again after a crash: what was
    /// written is found, and the rest follows. `leave` is what was asked about
    /// `act` before anything was written ([`EraseLeave`]);
    /// [`SealError::AskAgora`] if that is nothing, and Agora holds anything of
    /// `main`, the main line to the local head, which the caller verified.
    /// Refused while a fork waits for the operator, since
    /// which line is set aside isn't decided yet, and while a record off the
    /// main line doesn't verify, unless it is among `accepted`
    /// ([`SetAside::go_on_without`])
    #[allow(clippy::too_many_arguments)]
    pub async fn erase_set_aside(
        &self,
        lock: &SealLock,
        keys: &SealKeys,
        main: &[SignedStateEntry],
        trusted: &TrustedKeys,
        accepted: &[HeadRef],
        leave: &EraseLeave,
        act: &SealedStateAct,
        site: &PasskeySite,
    ) -> Result<Vec<HeadRef>, ReopenError> {
        self.line_here(main).await?;
        leave.ensure_for(act, self.agora_holds(main).await?.last().copied())?;
        let named = self.erase_named(act, site)?;
        if self.is_refused().await.map_err(SealError::from)? {
            return Err(SealError::Refused.into());
        }
        if self.head().await?.is_some_and(|h| !h.displaced.is_empty()) {
            return Err(SealError::Fork.into());
        }
        let aside =
            self.set_aside(main, trusted).await?.go_on_without(accepted);
        aside.ensure_believed()?;
        let known = known(main, &aside);
        let on_main = &Versions::of(main);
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
        // Where a version may be read from besides its own line: the main one,
        // then the others, those first that read it from its own entry
        let elsewhere: Vec<Versions> =
            known.iter().map(|(_, v)| v.clone()).collect();
        let among: Vec<SignedStateEntry> = {
            let mut seen = HashSet::new();
            known
                .iter()
                .flat_map(|(l, _)| l)
                .filter(|e| seen.insert(e.entry_hash()))
                .cloned()
                .collect()
        };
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
                    let through = depending(&known, on_main, versions, h, goes);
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
                        Some(&known),
                    )
                    .await?,
            });
        }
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
                let hash = states.get(&v.entry_hash).copied();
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
        let mut written = Vec::new();
        for plan in plans {
            let mut after = (plan.tip, plan.created_at);
            if let Some((plaintext, hash, at)) =
                newest.as_ref().filter(|_| plan.current_state)
            {
                self.write_beside(
                    lock,
                    keys,
                    &mut after,
                    About::Nothing,
                    (plaintext, Some(*hash)),
                    *at,
                )
                .await?;
                written.push(after.0);
            }
            for Owed {
                target,
                state,
                act,
                again,
            } in plan.owed
            {
                let again =
                    again.into_iter().map(|(version, plaintext, at)| {
                        (About::Again(version, None), plaintext, at)
                    });
                let tombstone = (
                    About::Erased(target, state),
                    Zeroizing::new(act.plaintext().to_vec()),
                    Utc::now(),
                );
                for (about, plaintext, at) in
                    again.chain(std::iter::once(tombstone))
                {
                    self.write_beside(
                        lock,
                        keys,
                        &mut after,
                        about,
                        (&plaintext, None),
                        at,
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
    async fn write_beside(
        &self,
        _lock: &SealLock,
        keys: &SealKeys,
        after: &mut (HeadRef, i64),
        about: About<'_>,
        (plaintext, state): (&[u8], Option<Sha256Hex>),
        state_at: DateTime<Utc>,
    ) -> Result<(), SealError> {
        let kind = match about {
            About::Again(..) => StateEntryKind::Reencoded,
            About::Erased(..) => StateEntryKind::Deleted,
            About::Nothing | About::Whole(_) => StateEntryKind::Snapshot,
        };
        let append = Append {
            kind,
            plaintext,
            plaintext_sha256: state,
            state_at,
            parent: Some(after.0),
        };
        let entry = self
            .seal_entry(
                keys,
                &KeyframePolicy::default(),
                &append,
                Some(after.1),
                about.target(),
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
            beside: true,
            erased_state: about.erased_state(),
        };
        let path = self
            .dir
            .join(OUTBOX)
            .join(super::set_aside(&item, "displaced"));
        write_atomic(&path, &serde_json::to_vec_pretty(&item)?).await?;
        *after = (head_of(&item.entry), item.entry.entry.created_at);
        Ok(())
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

    /// How much of `main` Agora holds for certain, from its start. Evidence of
    /// it is an entry in `sent/`, whose upload Agora acknowledged, or that is
    /// recorded nowhere here, which the caller can only have from Agora. An
    /// entry follows all those before it, so the last such one speaks for
    /// them too. **Never that a record is missing from the outbox**: a rebase,
    /// or the runner, may have set it aside before Agora took it
    pub(super) async fn agora_holds(
        &self,
        main: &[SignedStateEntry],
    ) -> Result<Vec<HeadRef>, SealError> {
        let sent = self.items(SENT, "json").await?;
        let sent: HashSet<Sha256Hex> =
            sent.iter().map(|i| i.entry.entry_hash()).collect();
        let (here, _) = self.entries_here(true).await?;
        let here: HashSet<Sha256Hex> =
            here.iter().map(SignedStateEntry::entry_hash).collect();
        let mut out: Vec<HeadRef> = main.iter().map(head_of).collect();
        let last = out.iter().rposition(|h| {
            sent.contains(&h.entry_hash) || !here.contains(&h.entry_hash)
        });
        out.truncate(last.map_or(0, |i| i + 1));
        Ok(out)
    }

    /// The erased versions whose content has to stay for now, because Agora
    /// hasn't taken their erase: until it has, that can still be refused, and
    /// nothing may be lost to one that never happened.
    ///
    /// - **One of the main line** is taken once a tombstone of it is in
    ///   `sent/`, or on what Agora holds of that line.
    /// - **One only set-aside lines have** is never sent. It takes an act that
    ///   names it and that Agora said yes to: one it took for another version,
    ///   one of `leaves`, or the act of a tombstone written there
    ///   ([`OutboxItem::beside`], asked about before) if that names nothing
    ///   Agora was ever to be sent. A tombstone still to be sent when its line
    ///   was set aside says nothing: Agora may be what refused it. And
    ///   whatever the same act names on the main line has to be taken first,
    ///   written there yet or not
    async fn not_taken(
        &self,
        keys: &SealKeys,
        main: &[SignedStateEntry],
        known: &Lines,
        uploads: Uploads,
        leaves: &[EraseLeave],
    ) -> Result<Vec<HeadRef>, SealError> {
        let held = self.agora_holds(main).await?;
        // Whatever the caller says
        let asks = uploads == Uploads::ToAgora || !held.is_empty();
        let held: HashSet<Sha256Hex> =
            held.iter().map(|h| h.entry_hash).collect();
        let mut taken: HashSet<Sha256Hex> = HashSet::new();
        let mut acts: Vec<SignedStateAct> = leaves
            .iter()
            .filter_map(EraseLeave::agora_said_yes_to)
            .cloned()
            .collect();
        // `lost`: taken, and then lost by Agora with a restored database
        for ext in ["json", "lost"] {
            for i in self.items(SENT, ext).await? {
                let e = &i.entry.entry;
                if let (StateEntryKind::Deleted, Some(of)) = (e.kind, e.target)
                {
                    taken.insert(of);
                    // One that doesn't open vouches for its own version only
                    if let Ok(act) = self.open_tombstone(keys, e).await {
                        acts.push(act.signed().clone());
                    }
                }
            }
        }
        let beside: HashSet<Sha256Hex> = self
            .items_here(false)
            .await?
            .0
            .iter()
            .filter(|i| i.beside)
            .map(|i| i.entry.entry_hash())
            .collect();
        let on_main = Versions::of(main);
        let erased: Vec<HeadRef> = versions_of(known)
            .into_iter()
            .filter(|v| known.is_erased(&v.entry_hash))
            .collect();
        let waits_on_main = |version: &Sha256Hex| {
            on_main.get(version).is_some_and(|v| match v.erased_by {
                // Not written on the main line yet, on any machine's word
                None => true,
                Some(t) => {
                    asks && !held.contains(&t.entry_hash)
                        && !taken.contains(version)
                }
            })
        };
        // Whether every tombstone of it, if any, was written beside a line
        let never_sent = |version: &Sha256Hex| {
            on_main.get(version).is_none()
                && known
                    .iter()
                    .filter_map(|(_, v)| v.get(version)?.erased_by)
                    .all(|t| beside.contains(&t.entry_hash))
        };
        let mut out = Vec::new();
        for v in erased {
            let version = v.entry_hash;
            if on_main.get(&version).is_some() {
                if waits_on_main(&version) {
                    out.push(v);
                }
                continue;
            }
            let mut goes = taken.contains(&version)
                || acts.iter().map(|a| named_by(&a.act)).any(|named| {
                    named.contains(&version) && !named.iter().any(waits_on_main)
                });
            for (line, versions) in known.iter() {
                let by = versions.get(&version).and_then(|v| v.erased_by);
                let Some(t) = by.filter(|_| !goes) else {
                    continue;
                };
                // One that can't be opened says nothing
                let entry = entry_of(line, &t.entry_hash);
                if let Ok(entry) = entry
                    && let Ok(act) = self.open_tombstone(keys, entry).await
                {
                    let named = named_by(act.act());
                    goes = (!asks || named.iter().all(never_sent))
                        && !named.iter().any(waits_on_main);
                }
            }
            if !goes {
                out.push(v);
            }
        }
        Ok(out)
    }

    /// What the records say of the erased versions' content: which blobs may
    /// go, and what is left whatever goes
    #[allow(clippy::too_many_arguments)]
    async fn erased_here(
        &self,
        keys: &SealKeys,
        line: &[SignedStateEntry],
        trusted: &TrustedKeys,
        accepted: &[HeadRef],
        uploads: Uploads,
        leaves: &[EraseLeave],
    ) -> Result<(HashSet<Sha256Hex>, Vec<PathBuf>, Removed), SealError> {
        self.line_here(line).await?;
        let (all, lost) = self.entries_here(true).await?;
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
        let waiting =
            self.not_taken(keys, line, &known, uploads, leaves).await?;
        let waits = |version: &Sha256Hex| {
            waiting.iter().any(|w| w.entry_hash == *version)
        };
        let mut content = known.content(|version| !waits(version));
        // A copy in a save never finished
        let mut not_believed = aside.not_believed;
        let on_a_line: HashSet<Sha256Hex> = known
            .iter()
            .flat_map(|(l, _)| l.iter().map(SignedStateEntry::entry_hash))
            .chain(not_believed.iter().map(|h| h.entry_hash))
            .chain(aside.accepted.iter().map(|h| h.entry_hash))
            .collect();
        let mut went_on = aside.accepted;
        for e in all.iter().filter(|e| {
            e.entry.kind == StateEntryKind::Reencoded
                && e.entry
                    .target
                    .is_some_and(|t| known.is_erased(&t) && !waits(&t))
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
                _ if accepted.contains(&head_of(e)) => went_on.push(head_of(e)),
                _ => not_believed.push(head_of(e)),
            }
        }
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
        kept.sort_by_key(|k| (k.needed_by.seq, k.blob.to_hex()));
        let gone = content.gone().map(|(blob, _)| *blob).collect();
        let left = Removed {
            blobs: 0,
            brought_back: brought_back.into_values().collect(),
            same_state: same_state(&known, &states, |h| known.is_erased(h)),
            state_unknown,
            waiting,
            unfinished,
            kept,
            not_believed,
            accepted: went_on,
        };
        Ok((gone, lost, left))
    }

    /// **For an operator's erase**, once its tombstones are committed: delete
    /// the content here of every version a tombstone stands for, on `line`
    /// (the main line, as in [`prepare_tombstone`](Self::prepare_tombstone))
    /// or a set-aside one: its own, and each time it was stored again, on
    /// whatever line, `lost/` and unfinished saves included. Run again after a
    /// crash, and after a rebase for which a blob was put back. **Nothing else
    /// deletes erased content**: not a rebase, and not the choice between two
    /// lines.
    ///
    /// A record off the main line counts only if its line verifies under
    /// `trusted`, and **no blob goes that a version not erased holds, or is
    /// read through**: what was left, and for which, is in [`Removed`], with
    /// the versions that hold the same state. `accepted` as in
    /// [`erase_set_aside`](Self::erase_set_aside), here only for the report.
    /// Nothing is removed if a record here can't be read.
    ///
    /// **Nothing goes before Agora took its tombstone**, for an agent that
    /// uploads and for any that Agora holds something of, whatever `uploads`
    /// says: those are left, and listed as
    /// [`Removed::waiting`]. Until then the erase can still be refused. Run it
    /// again after the drain that sent them. An entry of `line` that is
    /// recorded nowhere in `sealed/` counts as Agora's: the caller can have it
    /// from nowhere else.
    ///
    /// `leaves`: Agora's answers about the acts at hand. They matter for a
    /// version only a set-aside line has, which is never sent. Where its
    /// tombstone was still to be sent when its line was set aside, nothing but
    /// an answer now tells whether the operator may erase it
    #[allow(clippy::too_many_arguments)]
    pub async fn remove_erased_blobs(
        &self,
        lock: &SealLock,
        keys: &SealKeys,
        line: &[SignedStateEntry],
        trusted: &TrustedKeys,
        accepted: &[HeadRef],
        uploads: Uploads,
        leaves: &[EraseLeave],
    ) -> Result<Removed, SealError> {
        // What nothing names: an abandoned save's state, above all
        let swept = self.sweep_unnamed(lock).await?;
        let (gone, lost, mut out) = self
            .erased_here(keys, line, trusted, accepted, uploads, leaves)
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
    /// `trusted`, `accepted` and `leaves` as in
    /// [`remove_erased_blobs`](Self::remove_erased_blobs), after which it is
    /// asked. What it doesn't look at is in [`EraseCheck`]
    #[allow(clippy::too_many_arguments)]
    pub async fn check_erase(
        &self,
        keys: &SealKeys,
        line: &[SignedStateEntry],
        trusted: &TrustedKeys,
        accepted: &[HeadRef],
        uploads: Uploads,
        leaves: &[EraseLeave],
        versions: &[Sha256Hex],
    ) -> Result<EraseCheck, SealError> {
        let (gone, lost, left) = self
            .erased_here(keys, line, trusted, accepted, uploads, leaves)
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
            not_here,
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

    /// What a version says, from whichever line it opens on
    pub(super) async fn said_anywhere(
        &self,
        keys: &SealKeys,
        main: &[SignedStateEntry],
        aside: &SetAside,
        version: &Sha256Hex,
    ) -> Result<Zeroizing<Vec<u8>>, OpenError> {
        let known = known(main, aside);
        Ok(self.read_anywhere(keys, &known, version).await?.2)
    }

    /// Where a line reads it; and where that is gone, and a damaged tombstone
    /// says why ([`SetAside`]), from the last copy of it that isn't read through
    /// what that one erased, as the line would read it if the record were whole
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
