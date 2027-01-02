//! What the fifth review found: two runs at once, another machine, an Agora
//! that lies, and errors that have to end

use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::client::Error as ClientError;
use crate::operator_signer::OperatorPublicKey;
use crate::state::acts::SignedStateAct;
use crate::state::storage::{Append, EraseCheck, Recovery, Said};

fn sha(e: &SignedStateEntry) -> Sha256Hex {
    e.entry.blob.as_ref().unwrap().sha256
}

fn act_for(versions: Vec<Sha256Hex>) -> SealedStateAct {
    by_key(agent(), Deed::Erase { versions }, "Why.")
}

async fn uploaded(seal: &AgentSeal, n: u32) -> Agora {
    build_two(seal).await;
    for n in 3..=n {
        save(seal, &state(n)).await;
    }
    let agora = Agora::default();
    assert!(agora.drain(seal).await.is_none());
    agora
}

async fn opens(
    seal: &AgentSeal,
    l: &[SignedStateEntry],
    version: &Sha256Hex,
) -> Result<serde_json::Value, OpenError> {
    let lines = aside(seal, l).await;
    let read = seal.open_anywhere(&keys(), l, &lines, version).await;
    read.map(|o| o.state)
}

async fn checked(
    seal: &AgentSeal,
    l: &[SignedStateEntry],
    versions: &[Sha256Hex],
) -> EraseCheck {
    let site = site();
    seal.check_erase(&keys(), l, &trusted(), whose(&site), &[], versions)
        .await
        .unwrap()
}

async fn prepared(
    seal: &AgentSeal,
    agora: Option<&Agora>,
    act: &SealedStateAct,
) {
    let api = agora.map(|a| a as &dyn EraseApi);
    let ready = seal.erase_ready(api, &trusted()).await.unwrap();
    let lock = seal.lock().await.unwrap();
    let what = Erase::By(act);
    seal.prepare_erase(&lock, &keys(), &ready, &[], what, &site())
        .await
        .unwrap();
}

/// Another machine of the agent's, with all that is here
fn machine(seal: &AgentSeal, dir: &std::path::Path) -> AgentSeal {
    let other = AgentSeal::new(dir, agent());
    std::fs::create_dir_all(other.dir().join("outbox")).unwrap();
    for (path, bytes) in files(seal.dir()) {
        let to = other.dir().join(path.strip_prefix(seal.dir()).unwrap());
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::write(to, bytes).unwrap();
    }
    other
}

async fn saves(seal: &AgentSeal, n: u32) -> Result<HeadRef, SealError> {
    let policy = KeyframePolicy::default();
    let kind = StateEntryKind::Snapshot;
    seal.append_state(&keys(), &policy, kind, &state(n), at())
        .await
}

/// While the answer to the `at`th entry is on its way, a start of the same
/// agent comes in, and a session that saves
struct Between<'a> {
    agora: &'a Agora,
    seal: &'a AgentSeal,
    at: usize,
    n: AtomicUsize,
    go_on: bool,
}

#[async_trait::async_trait]
impl EraseApi for Between<'_> {
    async fn chain(&self) -> Result<Vec<SignedStateEntry>, ClientError> {
        self.agora.chain().await
    }

    async fn blob(
        &self,
        sha256: &Sha256Hex,
    ) -> Result<Option<Vec<u8>>, ClientError> {
        self.agora.blob(sha256).await
    }

    async fn ask(&self, act: &SignedStateAct) -> Result<Said, ClientError> {
        self.agora.ask(act).await
    }

    async fn send(
        &self,
        entry: &SignedStateEntry,
        sealed: &[u8],
        act: Option<&SignedStateAct>,
    ) -> Result<Said, ClientError> {
        let said = self.agora.send(entry, sealed, act).await;
        if self.n.fetch_add(1, Ordering::SeqCst) == self.at {
            let other = finish(self.seal, Some(self.agora), self.go_on).await;
            assert!(matches!(other, Err(EraseError::UnderWay)), "{other:?}");
            let saved = saves(self.seal, 77).await;
            assert!(matches!(saved, Err(SealError::Erasing)), "{saved:?}");
        }
        said
    }
}

/// (1) Two runs never go on together: the second says that one is under way,
/// and nothing is saved in between that the first would take the head from
#[tokio::test]
async fn a_second_run_waits() {
    for go_on in [false, true] {
        for at in 0..3 {
            let dir = tempfile::tempdir().unwrap();
            let seal = AgentSeal::new(dir.path(), agent());
            let agora = uploaded(&seal, 3).await;
            let one = agora.line()[1].entry_hash();
            prepared(&seal, Some(&agora), &act_for(vec![one])).await;
            let api = Between {
                agora: &agora,
                seal: &seal,
                at,
                n: AtomicUsize::new(0),
                go_on,
            };
            let (site, mut local) = (site(), store(&seal));
            let done = seal
                .finish_erase(
                    &keys(),
                    Some(&api),
                    &trusted(),
                    whose(&site),
                    &mut local,
                    true,
                )
                .await
                .unwrap();
            assert_eq!(done.tombstones.len(), 1);
            assert_eq!(on_top(&seal).await, agora.line());
            saves(&seal, 77).await.unwrap();
            assert!(agora.drain(&seal).await.is_none());
        }
    }
}

/// (1) And an entry is only ever recorded after the head it follows
#[tokio::test]
async fn an_entry_is_recorded_after_its_parent_only() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build_two(&seal).await;
    let items = seal.outbox().await.unwrap();
    let before = files(seal.dir());
    let lock = seal.lock().await.unwrap();
    let late = seal.commit_taken(&lock, &items[1], "sent").await;
    assert!(matches!(late, Err(SealError::Raced)), "{late:?}");
    let head = seal.commit_taken(&lock, &items[2], "sent").await.unwrap();
    assert_eq!(head, seal.head().await.unwrap().unwrap().head);
    assert_eq!(files(seal.dir()), before);
}

/// (2a) Another machine erased, and saved before or after it; this one goes on
/// from that line. The next start fetches where 2 and 3 are read from now, and
/// the reason, and only then deletes what they were read through
#[tokio::test]
async fn an_erase_from_elsewhere_takes_nothing_before_its_copies_are_here() {
    for save_first in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let seal = AgentSeal::new(dir.path(), agent());
        let agora = uploaded(&seal, 3).await;
        let away = tempfile::tempdir().unwrap();
        let other = machine(&seal, away.path());
        let l = agora.line();
        let one = l[1].entry_hash();
        let act = act_for(vec![one]);
        if save_first {
            saves(&other, 4).await.unwrap();
            assert!(agora.drain(&other).await.is_none());
        }
        run(&other, Some(&agora), Erase::By(&act), &[])
            .await
            .unwrap();
        if !save_first {
            saves(&other, 4).await.unwrap();
            assert!(agora.drain(&other).await.is_none());
        }
        // Up to the state from elsewhere, which is the operator's
        let done = finish(&seal, Some(&agora), false).await.unwrap();
        assert_eq!(done.taken_over, if save_first { 0 } else { 3 });
        rebase(&seal, &agora.line(), 5).await;
        assert!(agora.drain(&seal).await.is_none());
        let now = agora.line();
        // Until it is fetched, each opens from where it was
        for (i, n) in [(2, 2), (3, 3)] {
            let read = opens(&seal, &now, &l[i].entry_hash()).await;
            assert_eq!(read.unwrap(), state(n), "{save_first}");
        }
        // An Agora that gives nothing back changes nothing here
        if save_first {
            let left = lies(&seal, &agora).await.unwrap();
            assert_eq!(left.fetched, 0);
            assert_eq!(left.removed.not_ordered.len(), 1);
            assert!(seal.read_blob(&sha(&l[1])).await.is_ok());
        }
        let done = finish(&seal, Some(&agora), false).await.unwrap();
        // 2 and 3, the state saved there, and the reason
        assert_eq!(done.fetched, if save_first { 4 } else { 0 });
        assert!(seal.read_blob(&sha(&l[1])).await.is_err());
        seal.remove_unnamed_blobs().await.unwrap();
        for (i, n) in [(2, 2), (3, 3)] {
            let read = opens(&seal, &now, &l[i].entry_hash()).await;
            assert_eq!(read.unwrap(), state(n), "{save_first}");
        }
        let check = checked(&seal, &now, &[one]).await;
        // But for the state saved there, where it is on Agora only: nobody
        // here can say whether it is the same as 1
        let not_here = usize::from(!save_first);
        assert_eq!(check.not_here.len(), not_here, "{check:?}");
        let mut rest = check.clone();
        rest.left
            .state_unknown
            .retain(|v| !check.not_here.contains(v));
        assert!(rest.is_done(), "{save_first} {check:?}");
        let tombstone = now
            .iter()
            .find(|e| e.entry.kind == StateEntryKind::Deleted)
            .unwrap();
        let said = seal.open_tombstone(&keys(), &tombstone.entry).await;
        assert_eq!(said.unwrap(), act);
        let again = finish(&seal, Some(&agora), false).await.unwrap();
        assert_eq!(again, Erased::default());

        // Agora loses all that the other machine wrote: what was fetched is
        // still read along that line, and 1 is erased there again
        agora.restore(3, true);
        rebase(&seal, &agora.line(), 6).await;
        assert!(agora.drain(&seal).await.is_none());
        let now = agora.line();
        for (i, n) in [(2, 2), (3, 3)] {
            let read = opens(&seal, &now, &l[i].entry_hash()).await;
            assert_eq!(read.unwrap(), state(n), "{save_first}");
        }
        let read = opens(&seal, &now, &one).await;
        assert!(matches!(read, Err(OpenError::Erased(_))), "{read:?}");
        let owed = run(&seal, Some(&agora), Erase::Owed { but: &[] }, &[]);
        assert_eq!(owed.await.unwrap().tombstones.len(), 1);
    }
}

/// (2) The rule is the removal's own, whoever calls it: the reason is here and
/// the copies aren't, so what they replace stays, and is said
#[tokio::test]
async fn a_removal_keeps_the_last_place_a_version_opens_from() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build_two(&seal).await;
    saves(&seal, 3).await.unwrap();
    let l = on_top(&seal).await;
    let base = seal.read_blob(&sha(&l[1])).await.unwrap();
    erase(&seal, &[l[1].entry_hash()]).await;
    let now = on_top(&seal).await;
    let blobs = seal.dir().join("blobs");
    // As they are on a machine that has only the records of it
    let copies: Vec<_> = now[4..6].iter().map(sha).collect();
    let away: Vec<_> = copies
        .iter()
        .map(|c| std::fs::read(blobs.join(c.to_hex())).unwrap())
        .collect();
    for c in &copies {
        std::fs::remove_file(blobs.join(c.to_hex())).unwrap();
    }
    let path = blobs.join(sha(&l[1]).to_hex());
    std::fs::write(&path, &base).unwrap();
    let lock = seal.lock().await.unwrap();
    let left = remove(&seal, &lock).await;
    assert_eq!((left.blobs, left.kept.len()), (0, 1));
    assert_eq!(left.kept[0].blob, sha(&l[1]));
    assert!(path.exists() && !left.is_complete());
    // One of two isn't enough
    std::fs::write(blobs.join(copies[0].to_hex()), &away[0]).unwrap();
    assert_eq!(remove(&seal, &lock).await.kept.len(), 1);
    // Nor one that is there and doesn't open
    let torn = &away[1][1..];
    std::fs::write(blobs.join(copies[1].to_hex()), torn).unwrap();
    assert_eq!(remove(&seal, &lock).await.kept.len(), 1);
    std::fs::write(blobs.join(copies[1].to_hex()), &away[1]).unwrap();
    let left = remove(&seal, &lock).await;
    assert_eq!((left.blobs, left.is_complete()), (1, true));
}

/// (2b) A drain sweeps beside a take-over: what is fetched is recorded with it
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sweep_takes_nothing_that_is_being_taken_over() {
    for _ in 0..12 {
        let dir = tempfile::tempdir().unwrap();
        let seal = AgentSeal::new(dir.path(), agent());
        let agora = uploaded(&seal, 3).await;
        let away = tempfile::tempdir().unwrap();
        let old = machine(&seal, away.path());
        let l = agora.line();
        let act = act_for(vec![l[1].entry_hash()]);
        run(&seal, Some(&agora), Erase::By(&act), &[])
            .await
            .unwrap();
        let sweeper = old.clone();
        let sweeping = tokio::spawn(async move {
            loop {
                sweeper.remove_unnamed_blobs().await.unwrap();
                tokio::task::yield_now().await;
            }
        });
        let done = finish(&old, Some(&agora), false).await;
        sweeping.abort();
        assert!(sweeping.await.unwrap_err().is_cancelled());
        assert_eq!(done.unwrap().taken_over, 3);
        let now = agora.line();
        for (i, n) in [(2, 2), (3, 3)] {
            let read = opens(&old, &now, &l[i].entry_hash()).await;
            assert_eq!(read.unwrap(), state(n));
        }
    }
}

/// An Agora that says of every blob that it was erased
struct Lies<'a>(&'a Agora);

#[async_trait::async_trait]
impl EraseApi for Lies<'_> {
    async fn chain(&self) -> Result<Vec<SignedStateEntry>, ClientError> {
        self.0.chain().await
    }

    async fn blob(
        &self,
        _: &Sha256Hex,
    ) -> Result<Option<Vec<u8>>, ClientError> {
        Ok(None)
    }

    async fn ask(&self, act: &SignedStateAct) -> Result<Said, ClientError> {
        self.0.ask(act).await
    }

    async fn send(
        &self,
        entry: &SignedStateEntry,
        sealed: &[u8],
        act: Option<&SignedStateAct>,
    ) -> Result<Said, ClientError> {
        self.0.send(entry, sealed, act).await
    }
}

/// A start with one
async fn lies(seal: &AgentSeal, agora: &Agora) -> Result<Erased, EraseError> {
    let (site, mut local) = (site(), store(seal));
    let operator = whose(&site);
    let api = Lies(agora);
    seal.finish_erase(
        &keys(),
        Some(&api),
        &trusted(),
        operator,
        &mut local,
        false,
    )
    .await
}

/// (2c) It says that the copies were erased, and no tombstone of theirs does:
/// nothing is taken over, and nothing goes. A later honest one is believed.
/// Where a tombstone does say so, there is nothing to fetch
#[tokio::test]
async fn erased_is_believed_only_with_a_tombstone() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let agora = uploaded(&seal, 4).await;
    let away = tempfile::tempdir().unwrap();
    let old = machine(&seal, away.path());
    let l = agora.line();
    let act = act_for(vec![l[1].entry_hash()]);
    run(&seal, Some(&agora), Erase::By(&act), &[])
        .await
        .unwrap();
    let before = files(old.dir());
    let left = lies(&old, &agora).await;
    assert!(matches!(left, Err(EraseError::BadBlob(_))), "{left:?}");
    assert!(files(old.dir()) == before);
    // 2 was stored again for 1, and is erased as well now, copy and all
    let act = act_for(vec![l[2].entry_hash()]);
    run(&seal, Some(&agora), Erase::By(&act), &[])
        .await
        .unwrap();
    let done = finish(&old, Some(&agora), false).await.unwrap();
    assert_eq!(on_top(&old).await, agora.line());
    assert_eq!(done.taken_over, agora.line().len() - l.len());
    let now = agora.line();
    for (i, n) in [(3, 3), (4, 4)] {
        let read = opens(&old, &now, &l[i].entry_hash()).await;
        assert_eq!(read.unwrap(), state(n));
    }
    let gone = [l[1].entry_hash(), l[2].entry_hash()];
    assert!(checked(&old, &now, &gone).await.is_done());
}

/// (3) A local erase, and uploads are switched on in the middle of it: it ends,
/// and the agent is saved and sent as ever
#[tokio::test]
async fn a_local_erase_ends_though_uploads_came_on() {
    use crate::state::storage::cut;
    for cut_at in [None, Some(1), Some(3), Some(4)] {
        let dir = tempfile::tempdir().unwrap();
        let seal = AgentSeal::new(dir.path(), agent());
        build_two(&seal).await;
        saves(&seal, 3).await.unwrap();
        let two = on_top(&seal).await[2].entry_hash();
        prepared(&seal, None, &act_for(vec![two])).await;
        if cut_at.is_some() {
            cut::after(cut_at);
            assert!(finish(&seal, None, true).await.is_err());
            cut::after(None);
        }
        // As an older runner's drain, which doesn't look for the file
        let agora = Agora::default();
        assert!(agora.drain(&seal).await.is_none());
        let done = finish(&seal, Some(&agora), false).await.unwrap();
        assert_eq!(done.tombstones.len(), 1, "{cut_at:?}");
        assert!(!seal.is_erasing().await.unwrap());
        saves(&seal, 5).await.unwrap();
        assert!(agora.drain(&seal).await.is_none());
        let now = on_top(&seal).await;
        assert_eq!(now, agora.line());
        assert!(checked(&seal, &now, &[two]).await.is_done());
    }
}

/// (3) What an older runner did that didn't know the file: its sweep took what
/// was sealed for it. Or the state key is another now. And every other error
/// that would come back at each start: it is returned once, and the agent goes
/// on
#[tokio::test]
async fn no_error_stops_an_agent_for_good() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum How {
        Swept,
        AnotherKey,
        /// `erasing.json` doesn't parse
        Damaged,
        /// Agora's chain doesn't verify
        Chain,
        /// Agora has a tombstone nobody ordered
        NotOrdered,
        /// And its copy of what it has more of isn't what the entry says
        BadBlob,
    }
    use How::*;
    for how in [Swept, AnotherKey, Damaged, Chain, NotOrdered, BadBlob] {
        let dir = tempfile::tempdir().unwrap();
        let seal = AgentSeal::new(dir.path(), agent());
        let agora = uploaded(&seal, 3).await;
        let away = tempfile::tempdir().unwrap();
        let other = machine(&seal, away.path());
        let l = agora.line();
        prepared(&seal, Some(&agora), &act_for(vec![l[2].entry_hash()])).await;
        let mut agora = agora;
        let mut k = keys();
        match how {
            Swept => {
                let named: Vec<_> = l.iter().map(|e| sha(e).to_hex()).collect();
                for path in files(&seal.dir().join("blobs")).into_keys() {
                    if !named.iter().any(|n| path.ends_with(n)) {
                        std::fs::remove_file(path).unwrap();
                    }
                }
            }
            AnotherKey => {
                let other = StateKey::from_bytes(Zeroizing::new([9; 32]));
                k.state_keys = StateKeyring::new(1, other);
            }
            Damaged => {
                std::fs::write(seal.dir().join("erasing.json"), "{").unwrap();
            }
            Chain => {
                let mut bad = l.clone();
                bad[3].entry.state_at += 1;
                agora = Agora::with(&bad);
            }
            NotOrdered => {
                let deleted = StateEntryKind::Deleted;
                let two = Some(l[2].entry_hash());
                other
                    .append_unchecked(&k, deleted, two, b"no act at all")
                    .await;
                agora = Agora::of(&other).await;
            }
            BadBlob => {
                let one = act_for(vec![l[1].entry_hash()]);
                run(&other, Some(&agora), Erase::By(&one), &[])
                    .await
                    .unwrap();
                agora.bend(&sha(&agora.line()[4]));
            }
        }
        let start = async |k: &SealKeys| {
            let (site, mut local) = (site(), store(&seal));
            let api = Some(&agora as &dyn EraseApi);
            let whose = whose(&site);
            seal.finish_erase(k, api, &trusted(), whose, &mut local, false)
                .await
        };
        let first = start(&k).await;
        match how {
            Swept | AnotherKey => {
                let done = first.unwrap();
                assert_eq!(done.not_erased, [l[2].entry_hash()], "{how:?}");
            }
            _ => {
                let why = first.unwrap_err();
                assert!(!why.passes(), "{how:?}: {why}");
            }
        }
        assert!(!seal.is_erasing().await.unwrap(), "{how:?}");
        // Nothing went, and nothing was recorded
        assert_eq!(on_top(&seal).await, l, "{how:?}");
        for (i, n) in [(1, 1), (2, 2), (3, 3)] {
            let read = opens(&seal, &l, &l[i].entry_hash()).await;
            assert_eq!(read.unwrap(), state(n), "{how:?}");
        }
        let policy = KeyframePolicy::default();
        let kind = StateEntryKind::Snapshot;
        seal.append_state(&k, &policy, kind, &state(5), at())
            .await
            .unwrap();
        let kept = files(seal.dir()).into_keys().any(|p| {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            name.starts_with("erasing.json.damaged.")
        });
        assert_eq!(kept, how == Damaged);
    }
    // What passes by itself keeps the file
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let agora = uploaded(&seal, 3).await;
    let two = agora.line()[2].entry_hash();
    prepared(&seal, Some(&agora), &act_for(vec![two])).await;
    agora.answers(Some(0));
    let unreached = finish(&seal, Some(&agora), false).await.unwrap_err();
    let unasked = finish(&seal, None, false).await.unwrap_err();
    assert!(matches!(unasked, EraseError::AskAgora));
    assert!(unreached.passes() && unasked.passes());
    assert!(seal.is_erasing().await.unwrap());
}

/// (4) Agora took the tombstone and its answer was lost; then another machine
/// saved. The erase is taken over up to that state, and reads as what it is,
/// with its reason
#[tokio::test]
async fn an_erase_is_taken_over_up_to_a_state_from_elsewhere() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let agora = uploaded(&seal, 3).await;
    let l = agora.line();
    let one = l[1].entry_hash();
    let act = act_for(vec![one]);
    prepared(&seal, Some(&agora), &act).await;
    // The line, the act, two stored again, the tombstone
    agora.mute_at(4);
    assert!(finish(&seal, Some(&agora), true).await.is_err());
    let away = tempfile::tempdir().unwrap();
    let other = AgentSeal::new(away.path(), agent());
    {
        let from = seal.clone();
        let lock = other.lock().await.unwrap();
        let fetch = |sha| {
            let from = from.clone();
            async move { from.read_blob(&sha).await.map_err(Into::into) }
        };
        let (line, keys, now) = (agora.line(), keys(), state(3));
        other
            .adopt_server_head(
                &lock,
                &line,
                &trusted(),
                &keys,
                Some(&now),
                fetch,
            )
            .await
            .unwrap();
    }
    saves(&other, 4).await.unwrap();
    assert!(agora.drain(&other).await.is_none());
    let done = finish(&seal, Some(&agora), false).await.unwrap();
    assert_eq!((done.taken_over, done.tombstones.len()), (1, 1));
    assert_eq!((done.not_erased.len(), done.removed.kept.len()), (0, 0));
    assert!(seal.read_blob(&sha(&l[1])).await.is_err());
    rebase(&seal, &agora.line(), 5).await;
    assert!(agora.drain(&seal).await.is_none());
    finish(&seal, Some(&agora), false).await.unwrap();
    let now = agora.line();
    for (i, n) in [(2, 2), (3, 3)] {
        let read = opens(&seal, &now, &l[i].entry_hash()).await;
        assert_eq!(read.unwrap(), state(n));
    }
    let said = seal.open_tombstone(&keys(), &now[6].entry).await.unwrap();
    assert_eq!(said, act);
}

/// (5) A save was cut after the agent's state was written: nothing begins
/// before the agent is loaded, which finishes it, and nothing of it is lost
#[tokio::test]
async fn a_cut_save_is_finished_before_an_erase() {
    for uploads in [true, false] {
        for renamed in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let seal = AgentSeal::new(dir.path(), agent());
            let agora = match uploads {
                true => Some(uploaded(&seal, 3).await),
                false => {
                    build_two(&seal).await;
                    saves(&seal, 3).await.unwrap();
                    None
                }
            };
            seal.enroll().await.unwrap();
            let l = on_top(&seal).await;
            let hash = plaintext_hash(&state(9));
            let begun = async |n: u32| {
                let lock = seal.lock().await.unwrap();
                let head = seal.head().await.unwrap().unwrap().head;
                let said = plaintext(&state(n));
                let append = Append {
                    kind: StateEntryKind::Snapshot,
                    plaintext: &said,
                    plaintext_sha256: Some(plaintext_hash(&state(n))),
                    state_at: at(),
                    parent: Some(head),
                };
                let policy = KeyframePolicy::default();
                let p = seal.prepare(&lock, &keys(), &policy, append).await;
                p.unwrap().item
            };
            let item = begun(9).await;
            let outbox = seal.dir().join("outbox");
            if renamed {
                let name = |ext| outbox.join(format!("{:020}.{ext}", item.ord));
                std::fs::rename(name("tmp"), name("json")).unwrap();
            }
            let act = act_for(vec![l[2].entry_hash()]);
            let what = Erase::By(&act);
            let early = run(&seal, agora.as_ref(), what, &[]).await;
            assert!(matches!(
                early,
                Err(EraseError::Seal(SealError::NotRecovered))
            ));
            let start = finish(&seal, agora.as_ref(), false).await;
            assert!(matches!(
                start,
                Err(EraseError::Seal(SealError::NotRecovered))
            ));
            let found = seal.recover(Some(&hash)).await.unwrap();
            assert!(matches!(found, Recovery::Committed(_)), "{found:?}");
            if let Some(agora) = &agora {
                assert!(agora.drain(&seal).await.is_none());
            }
            run(&seal, agora.as_ref(), what, &[]).await.unwrap();
            let now = on_top(&seal).await;
            let nine = item.entry.entry_hash();
            assert_eq!(opens(&seal, &now, &nine).await.unwrap(), state(9));

            // One whose state never came to be the agent's is set aside by a
            // load, and holds nothing up
            begun(10).await;
            let found = seal.recover(Some(&hash)).await.unwrap();
            assert!(matches!(found, Recovery::Intact(_)), "{found:?}");
            let act = act_for(vec![l[3].entry_hash()]);
            run(&seal, agora.as_ref(), Erase::By(&act), &[])
                .await
                .unwrap();
        }
    }
}

/// (6) A tombstone signed with the agent's key and by no operator, on a line
/// Agora shows: nothing is recorded, nothing goes. Nor where the line is
/// taken on by a rebase, which believes it: the removal looks for itself
#[tokio::test]
async fn a_tombstone_nobody_ordered_deletes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let agora = uploaded(&seal, 3).await;
    let away = tempfile::tempdir().unwrap();
    let thief = machine(&seal, away.path());
    let l = agora.line();
    let two = l[2].entry_hash();
    let deleted = StateEntryKind::Deleted;
    thief
        .append_unchecked(&keys(), deleted, Some(two), b"no act at all")
        .await;
    let agora = Agora::of(&thief).await;
    let start = finish(&seal, Some(&agora), false).await;
    assert!(
        matches!(&start, Err(EraseError::NotOrdered { entry, .. })
            if entry.seq == 4),
        "{start:?}"
    );
    assert_eq!(on_top(&seal).await, l);
    assert_eq!(opens(&seal, &l, &two).await.unwrap(), state(2));
    rebase(&seal, &agora.line(), 5).await;
    assert!(agora.drain(&seal).await.is_none());
    let done = finish(&seal, Some(&agora), false).await.unwrap();
    assert_eq!(done.removed.not_ordered.len(), 1);
    assert!(!done.removed.is_complete());
    assert!(seal.read_blob(&sha(&l[2])).await.is_ok());

    // An act that is signed, by a key that was never the operator's
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let agora = uploaded(&seal, 3).await;
    let away = tempfile::tempdir().unwrap();
    let other = machine(&seal, away.path());
    let act = act_for(vec![agora.line()[2].entry_hash()]);
    run(&other, Some(&agora), Erase::By(&act), &[])
        .await
        .unwrap();
    let signer = *act.signed().verify(&site()).unwrap();
    let stranger = signing_key_from_bytes(&[9; 32]).verifying_key();
    for (keys_known, theirs) in [
        (OperatorPublicKey::Ed25519(stranger), false),
        (signer, true),
    ] {
        let (site, mut local) = (site(), store(&seal));
        let known = [keys_known];
        let operator = Operator {
            site: &site,
            keys: Some(&known),
        };
        let api = Some(&agora as &dyn EraseApi);
        let done = seal
            .finish_erase(&keys(), api, &trusted(), operator, &mut local, false)
            .await;
        match theirs {
            true => assert_eq!(done.unwrap().taken_over, 1),
            false => assert!(matches!(
                done,
                Err(EraseError::NotOrdered {
                    why: OpenError::NotTheirs,
                    ..
                })
            )),
        }
    }
}

/// (3) Agora took a version brought back, and its content is neither here any
/// more nor given back: it is recorded, and the agent keeps the state it has.
/// Where Agora gives it, it is the agent's state
#[tokio::test]
async fn a_state_that_cannot_be_opened_is_not_brought_back() {
    use crate::state::storage::MarkedLocal;
    for given in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let seal = AgentSeal::new(dir.path(), agent());
        let agora = uploaded(&seal, 3).await;
        let mut now = store(&seal);
        now.save_marked(agent(), state(3)).await.unwrap();
        let l = agora.line();
        let deed = Deed::BringBack {
            version: l[1].entry_hash(),
            after: l[3].entry_hash(),
        };
        let act = by_key(agent(), deed, "It was better.");
        // The line twice, and the entry, whose answer is lost
        agora.mute_at(2);
        assert!(back_by(&seal, Some(&agora), &act).await.is_err());
        let back = agora.line().pop().unwrap();
        let blob = seal.dir().join("blobs").join(sha(&back).to_hex());
        std::fs::remove_file(blob).unwrap();
        let done = match given {
            true => finish(&seal, Some(&agora), false).await.unwrap(),
            false => lies(&seal, &agora).await.unwrap(),
        };
        assert_eq!(done.brought_back.unwrap().entry_hash, back.entry_hash());
        assert_eq!(done.state_kept, !given);
        assert!(!seal.is_erasing().await.unwrap());
        assert_eq!(on_top(&seal).await, agora.line());
        let is = local(&seal).await;
        assert_eq!(is, state(if given { 1 } else { 3 }));
    }
}

/// Cut between the record of an entry Agora took and the move of the head, and
/// the file lost: what goes on from Agora's line never takes its number, and
/// so its record
#[tokio::test]
async fn a_rebase_never_writes_over_a_record() {
    use crate::state::storage::cut;
    let mut ahead = 0;
    for n in 0..12 {
        let dir = tempfile::tempdir().unwrap();
        let seal = AgentSeal::new(dir.path(), agent());
        let agora = uploaded(&seal, 3).await;
        let l = agora.line();
        let deed = Deed::BringBack {
            version: l[1].entry_hash(),
            after: l[3].entry_hash(),
        };
        let act = by_key(agent(), deed, "It was better.");
        cut::after(Some(n));
        let run = back_by(&seal, Some(&agora), &act).await;
        cut::after(None);
        let file = seal.dir().join("erasing.json");
        if run.is_ok() || !file.exists() || agora.line().len() == l.len() {
            continue;
        }
        std::fs::remove_file(file).unwrap();
        let sent = seal.sent().await.unwrap();
        let head = seal.head().await.unwrap().unwrap();
        ahead += usize::from(sent.last().unwrap().ord >= head.next_ord);
        rebase(&seal, &agora.line(), 5).await;
        assert!(agora.drain(&seal).await.is_none());
        let now = seal.sent().await.unwrap();
        assert!(sent.iter().all(|i| now.contains(i)), "{n}");
    }
    assert!(ahead > 0);
}
