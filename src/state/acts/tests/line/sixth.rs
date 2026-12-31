//! What the sixth review found: refusals that last, saves an older runner
//! began, and a state that is in no history

use super::*;
use crate::client::Error as ClientError;
use crate::reactor::Loaded;
use crate::state::acts::SignedStateAct;
use crate::state::storage::{
    Append, Enrolment, EraseCheck, MarkedLocal, Mirrored, Recovery, Said, cut,
};

fn sha(e: &SignedStateEntry) -> Sha256Hex {
    e.entry.blob.as_ref().unwrap().sha256
}

fn act_for(version: Sha256Hex) -> SealedStateAct {
    let versions = vec![version];
    by_key(agent(), Deed::Erase { versions }, "Why.")
}

fn back(l: &[SignedStateEntry], i: usize) -> SealedStateAct {
    let deed = Deed::BringBack {
        version: l[i].entry_hash(),
        after: l.last().unwrap().entry_hash(),
    };
    by_key(agent(), deed, "It was better.")
}

/// 0 to 3, and 3 is the agent's state. `Some`: on Agora
async fn agent_with_three(seal: &AgentSeal, uploads: bool) -> Option<Agora> {
    build_two(seal).await;
    save(seal, &state(3)).await;
    seal.enroll().await.unwrap();
    put(seal, 3).await;
    if !uploads {
        return None;
    }
    let agora = Agora::default();
    assert!(agora.drain(seal).await.is_none());
    Some(agora)
}

async fn put(seal: &AgentSeal, n: u32) {
    store(seal).save_marked(agent(), state(n)).await.unwrap();
}

async fn prepare(
    seal: &AgentSeal,
    agora: Option<&Agora>,
    act: &SealedStateAct,
) {
    let api = agora.map(|a| a as &dyn EraseApi);
    let ready = seal.erase_ready(api, &trusted()).await.unwrap();
    let lock = seal.lock().await.unwrap();
    let (k, s) = (keys(), site());
    match act.act().deed {
        Deed::BringBack { .. } => {
            let local = store(seal);
            seal.prepare_brought_back(&lock, &k, &ready, act, &s, &local)
                .await
        }
        _ => {
            let what = Erase::By(act);
            seal.prepare_erase(&lock, &k, &ready, &[], what, &s).await
        }
    }
    .unwrap();
}

async fn saves(seal: &AgentSeal, n: u32) -> Result<HeadRef, SealError> {
    let policy = KeyframePolicy::default();
    let kind = StateEntryKind::Snapshot;
    seal.append_state(&keys(), &policy, kind, &state(n), at())
        .await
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

async fn checked(seal: &AgentSeal, l: &[SignedStateEntry]) -> EraseCheck {
    let site = site();
    seal.check_erase(&keys(), l, &trusted(), whose(&site), &[], &[])
        .await
        .unwrap()
}

/// A copy of everything of `seal`'s, its state too
fn copy(seal: &AgentSeal, dir: &std::path::Path) -> AgentSeal {
    let from = seal.dir().parent().unwrap();
    let other = AgentSeal::new(dir, agent());
    let to_root = other.dir().parent().unwrap();
    std::fs::create_dir_all(other.dir().join("outbox")).unwrap();
    for (path, bytes) in files(from) {
        let to = to_root.join(path.strip_prefix(from).unwrap());
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::write(to, bytes).unwrap();
    }
    other
}

/// (1) An Agora that answers and refuses would do so at every start: the first
/// one ends it. One that asks for patience doesn't
#[tokio::test]
async fn a_lasting_refusal_locks_nobody_out() {
    for (code, lasts) in [
        (400, true),
        (401, true),
        (403, true),
        (404, true),
        (408, false),
        (425, false),
        (429, false),
        (500, false),
        (503, false),
    ] {
        for bring in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let seal = AgentSeal::new(dir.path(), agent());
            let agora = agent_with_three(&seal, true).await.unwrap();
            let l = agora.line();
            let act = match bring {
                true => back(&l, 1),
                false => act_for(l[2].entry_hash()),
            };
            prepare(&seal, Some(&agora), &act).await;
            agora.refuses(Some(code));
            let why = finish(&seal, Some(&agora), false).await.unwrap_err();
            assert!(matches!(why, EraseError::Agora(_)), "{why}");
            assert_eq!(why.passes(), !lasts, "{code}");
            assert_eq!(seal.is_erasing().await.unwrap(), !lasts, "{code}");
            assert_eq!(saves(&seal, 5).await.is_ok(), lasts, "{code}");
            assert_eq!(local(&seal).await, state(3));
        }
    }
}

/// (2) An older runner doesn't know the file. It begins a save beside it, and
/// is cut before or after the save's own rename. The next load sets that
/// aside, whatever the agent's state is, and the start settles the erase
#[tokio::test]
async fn a_save_an_older_runner_began_locks_nobody_out() {
    for uploads in [true, false] {
        for renamed in [false, true] {
            // The state the head has, and one that is nowhere
            for is in [3, 50] {
                let dir = tempfile::tempdir().unwrap();
                let seal = AgentSeal::new(dir.path(), agent());
                let agora = agent_with_three(&seal, uploads).await;
                let two = on_top(&seal).await[2].entry_hash();
                prepare(&seal, agora.as_ref(), &act_for(two)).await;
                let file = seal.dir().join("erasing.json");
                let away = dir.path().join("away");
                std::fs::rename(&file, &away).unwrap();
                let item = {
                    let lock = seal.lock().await.unwrap();
                    let head = seal.head().await.unwrap().unwrap().head;
                    let said = plaintext(&state(9));
                    let append = Append {
                        kind: StateEntryKind::Snapshot,
                        plaintext: &said,
                        plaintext_sha256: Some(plaintext_hash(&state(9))),
                        state_at: at(),
                        parent: Some(head),
                    };
                    let policy = KeyframePolicy::default();
                    seal.prepare(&lock, &keys(), &policy, append)
                        .await
                        .unwrap()
                        .item
                };
                if renamed {
                    let outbox = seal.dir().join("outbox");
                    let name =
                        |ext| outbox.join(format!("{:020}.{ext}", item.ord));
                    std::fs::rename(name("tmp"), name("json")).unwrap();
                }
                std::fs::rename(&away, &file).unwrap();
                let start = finish(&seal, agora.as_ref(), false).await;
                assert!(matches!(
                    start,
                    Err(EraseError::Seal(SealError::NotRecovered))
                ));
                put(&seal, is).await;
                let hash = plaintext_hash(&state(is));
                let found = seal.recover(Some(&hash)).await.unwrap();
                assert_eq!(matches!(found, Recovery::Intact(_)), is == 3);
                finish(&seal, agora.as_ref(), false).await.unwrap();
                assert!(!seal.is_erasing().await.unwrap());
                saves(&seal, 5).await.unwrap();
            }
        }
    }
}

/// (3) A state in no history, and nothing says so: `seal_failed.json` was never
/// written. It is found before anything is sent. Saved, or an earlier version's,
/// it may be replaced
#[tokio::test]
async fn a_state_in_no_history_is_not_replaced() {
    for uploads in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let seal = AgentSeal::new(dir.path(), agent());
        let agora = agent_with_three(&seal, uploads).await;
        put(&seal, 50).await;
        let hash = plaintext_hash(&state(50));
        let found = seal.recover(Some(&hash)).await.unwrap();
        assert!(matches!(found, Recovery::Mismatch(_)));
        let l = on_top(&seal).await;
        let before = files(dir.path());
        let no = back_by(&seal, agora.as_ref(), &back(&l, 1)).await;
        assert!(matches!(no, Err(EraseError::NotSaved)), "{no:?}");
        assert!(files(dir.path()) == before);
        // One that can't be read isn't either
        let own = store(&seal).agent_dir(agent()).join("state.json");
        std::fs::write(&own, "{").unwrap();
        let no = back_by(&seal, agora.as_ref(), &back(&l, 1)).await;
        assert!(matches!(no, Err(EraseError::Local(_))), "{no:?}");
        // As a backup of the state alone leaves it: 2 is in the history
        std::fs::remove_file(&own).unwrap();
        put(&seal, 2).await;
        let done = back_by(&seal, agora.as_ref(), &back(&l, 1)).await.unwrap();
        assert!(done.brought_back.is_some() && !done.state_kept);
        assert_eq!(local(&seal).await, state(1));
        // And an agent whose state is gone gets one
        std::fs::remove_file(&own).unwrap();
        let l = on_top(&seal).await;
        let done = back_by(&seal, agora.as_ref(), &back(&l, 3)).await.unwrap();
        assert!(done.brought_back.is_some() && !done.state_kept);
        assert_eq!(local(&seal).await, state(3));
    }
}

/// (3) Written between the two: kept, whether or not anything says so; and one
/// that can't be read any more isn't written over at a start
#[tokio::test]
async fn a_state_written_meanwhile_is_kept() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Now {
        Another,
        Damaged,
        Gone,
        Back,
    }
    for uploads in [true, false] {
        for now in [Now::Another, Now::Damaged, Now::Gone, Now::Back] {
            let dir = tempfile::tempdir().unwrap();
            let seal = AgentSeal::new(dir.path(), agent());
            let agora = agent_with_three(&seal, uploads).await;
            let l = on_top(&seal).await;
            prepare(&seal, agora.as_ref(), &back(&l, 1)).await;
            if let Some(agora) = &agora {
                // Taken, and its answer lost
                agora.mute_at(1);
                assert!(finish(&seal, Some(agora), true).await.is_err());
            }
            let own = store(&seal).agent_dir(agent()).join("state.json");
            match now {
                Now::Another => put(&seal, 77).await,
                Now::Damaged => std::fs::write(&own, "{").unwrap(),
                Now::Gone => std::fs::remove_file(&own).unwrap(),
                Now::Back => put(&seal, 1).await,
            }
            let done = finish(&seal, agora.as_ref(), false).await.unwrap();
            assert!(done.brought_back.is_some(), "{now:?}");
            let kept = matches!(now, Now::Another | Now::Damaged);
            assert_eq!(done.state_kept, kept, "{now:?}");
            match now {
                Now::Damaged => {
                    assert_eq!(std::fs::read(&own).unwrap(), b"{");
                }
                Now::Another => assert_eq!(local(&seal).await, state(77)),
                _ => assert_eq!(local(&seal).await, state(1)),
            }
            assert!(!seal.is_erasing().await.unwrap());
        }
    }
}

struct Ours;

impl Enrolment for Ours {
    fn uploads(&self, _: crate::ids::AgentId) -> bool {
        false
    }

    fn keys(&self, _: crate::ids::AgentId) -> Option<SealKeys> {
        Some(keys())
    }
}

/// The other process of [`two_processes_lose_no_state`]: sessions that load and
/// save, one after the other, until they are told to stop
#[tokio::test]
#[ignore = "run by two_processes_lose_no_state"]
async fn sessions_of_another_process() {
    let Ok(root) = std::env::var("AGENTKIT_TEST_SESSIONS") else {
        return;
    };
    let root = std::path::PathBuf::from(root);
    let seal = AgentSeal::new(&root, agent());
    let mut own = Mirrored::new(store(&seal), (), Ours);
    // Where `Mirrored` looks for the line, beside the state
    let linked = store(&seal).agent_dir(agent()).join("sealed");
    assert!(linked.join("head.json").exists());
    let stop = root.join("stop");
    let file = seal.dir().join("erasing.json");
    let ms = |n| tokio::time::sleep(std::time::Duration::from_millis(n));
    let mut n = 100;
    while !stop.exists() {
        // One saved while no version is being brought back, the next some time
        // after one began to be
        for during in [false, true] {
            let Loaded { base, .. } = own.load_raw(agent()).await.unwrap();
            while file.exists() != during && !stop.exists() {
                ms(1).await;
            }
            ms(if during { u64::from(n * 37 % 211) } else { 0 }).await;
            own.save_raw(agent(), state(n), base.as_ref())
                .await
                .unwrap();
            n += 1;
        }
    }
}

/// (3) A real second process saves all the while. Every state it wrote is in
/// the history, or is the agent's still, or was followed by one of its own; none
/// is replaced by one brought back
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_processes_lose_no_state() {
    let until = std::time::Instant::now() + std::time::Duration::from_secs(90);
    let (mut back, mut kept) = (0, 0);
    while std::time::Instant::now() < until && (kept < 6 || back - kept < 6) {
        let (b, k) = beside_sessions().await;
        (back, kept) = (back + b, kept + k);
    }
    println!("{back} brought back, {kept} times with a newer state kept");
    assert!(back > kept && kept > 0, "{back} {kept}");
}

/// Until a session that loaded before and saves after makes a fork, as any late
/// save does, or for a while
async fn beside_sessions() -> (usize, usize) {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    agent_with_three(&seal, false).await;
    // One directory, as an agent has it
    let own = store(&seal).agent_dir(agent());
    std::os::unix::fs::symlink(seal.dir(), own.join("sealed")).unwrap();
    let one = on_top(&seal).await[1].entry_hash();
    let mut child =
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "state::acts::tests::line::sixth::sessions_of_another_process",
            ])
            .env("AGENTKIT_TEST_SESSIONS", dir.path())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
    let (mut back, mut kept) = (0, 0);
    let mut replaced = Vec::new();
    let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < until && back < 8 {
        assert!(child.try_wait().unwrap().is_none(), "the sessions ended");
        let ready = match seal.erase_ready(None, &trusted()).await {
            Ok(ready) => ready,
            Err(EraseError::Seal(SealError::Fork)) => break,
            Err(_) => {
                tokio::task::yield_now().await;
                continue;
            }
        };
        let after = ready.line.last().unwrap().entry_hash();
        let deed = Deed::BringBack {
            version: one,
            after,
        };
        let act = by_key(agent(), deed, "It was better.");
        let prepared = {
            let lock = seal.lock().await.unwrap();
            let (k, s, own) = (keys(), site(), store(&seal));
            seal.prepare_brought_back(&lock, &k, &ready, &act, &s, &own)
                .await
        };
        if prepared.is_err() {
            // The line went on, or the state isn't saved yet
            continue;
        }
        let mut own = Noting(store(&seal), &mut replaced);
        let site = site();
        let done = seal
            .finish_erase(
                &keys(),
                None,
                &trusted(),
                whose(&site),
                &mut own,
                true,
            )
            .await
            .unwrap();
        assert!(done.brought_back.is_some());
        back += 1;
        kept += usize::from(done.state_kept);
    }
    std::fs::write(dir.path().join("stop"), "").unwrap();
    assert!(child.wait().unwrap().success());
    // What was replaced by one brought back is in the history
    let l = on_top(&seal).await;
    let lines = aside(&seal, &l).await;
    let mut held = Vec::new();
    for v in seal.versions_here(&l, &lines) {
        held.push(opens(&seal, &l, &v.entry_hash).await.unwrap());
    }
    for r in &replaced {
        assert!(held.contains(r), "a session's state is lost");
    }
    (back, kept)
}

/// The agent's own store, and what was in it each time it was written over
struct Noting<'a>(FsStorage, &'a mut Vec<serde_json::Value>);

#[async_trait::async_trait]
impl Storage for Noting<'_> {
    type Error = <FsStorage as Storage>::Error;
    type Version = <FsStorage as Storage>::Version;

    async fn save_raw(
        &mut self,
        id: crate::ids::AgentId,
        value: serde_json::Value,
        base: Option<&Self::Version>,
    ) -> Result<Option<Self::Version>, Self::Error> {
        self.0.save_raw(id, value, base).await
    }

    async fn load_raw(
        &self,
        id: crate::ids::AgentId,
    ) -> Result<Loaded<serde_json::Value, Self::Version>, Self::Error> {
        self.0.load_raw(id).await
    }
}

#[async_trait::async_trait]
impl MarkedLocal for Noting<'_> {
    async fn save_marked(
        &mut self,
        id: crate::ids::AgentId,
        value: serde_json::Value,
    ) -> Result<(), Self::Error> {
        // Time for a session to come in, if anything lets it
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        self.1.extend(self.0.state_now(id).await?);
        self.0.save_marked(id, value).await
    }

    async fn state_now(
        &self,
        id: crate::ids::AgentId,
    ) -> Result<Option<serde_json::Value>, Self::Error> {
        self.0.state_now(id).await
    }
}

/// (4) What the line is read from isn't here: swept by a runner that doesn't
/// know the file that names it, or a reason this machine never had. The check
/// says so, and a start fetches it
#[tokio::test]
async fn what_is_to_be_fetched_is_named() {
    for swept in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let seal = AgentSeal::new(dir.path(), agent());
        let agora = agent_with_three(&seal, true).await.unwrap();
        let l = agora.line();
        let away = tempfile::tempdir().unwrap();
        let other = copy(&seal, away.path());
        let act = act_for(l[if swept { 1 } else { 2 }].entry_hash());
        run(&other, Some(&agora), Erase::By(&act), &[])
            .await
            .unwrap();
        saves(&other, 4).await.unwrap();
        assert!(agora.drain(&other).await.is_none());
        if !swept {
            // Pruned long ago, or a machine set up anew
            let two = seal.dir().join("blobs").join(sha(&l[2]).to_hex());
            std::fs::remove_file(two).unwrap();
        }
        rebase(&seal, &agora.line(), 5).await;
        assert!(agora.drain(&seal).await.is_none());
        let now = agora.line();
        if swept {
            finish(&seal, Some(&agora), false).await.unwrap();
            assert_eq!(checked(&seal, &now).await.to_fetch, []);
            let file = seal.dir().join("from_agora.json");
            let hidden = dir.path().join("away");
            std::fs::rename(&file, &hidden).unwrap();
            assert!(seal.remove_unnamed_blobs().await.unwrap() > 0);
            std::fs::rename(&hidden, &file).unwrap();
        }
        let check = checked(&seal, &now).await;
        assert!(!check.to_fetch.is_empty());
        assert!(check.still_here.is_empty() && !check.unfinished_erase);
        let done = finish(&seal, Some(&agora), false).await.unwrap();
        assert_eq!(done.fetched, check.to_fetch.len());
        assert_eq!(checked(&seal, &now).await.to_fetch, []);
        let still = if swept { [2, 3] } else { [1, 3] };
        for i in still {
            let read = opens(&seal, &now, &l[i].entry_hash()).await;
            assert_eq!(read.unwrap(), state(i as u32), "{swept}");
        }
        let tombstone = now
            .iter()
            .find(|e| e.entry.kind == StateEntryKind::Deleted)
            .unwrap();
        let said = seal.open_tombstone(&keys(), &tombstone.entry).await;
        assert_eq!(said.unwrap(), act);
    }
}

/// (5) An agent kept here, and what was sealed is gone, all of it or one:
/// nothing is written, and it is asked for again
#[tokio::test]
async fn a_local_erase_is_written_whole_or_not_at_all() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    agent_with_three(&seal, false).await;
    // What the building of it left
    seal.remove_unnamed_blobs().await.unwrap();
    let l = on_top(&seal).await;
    let one = l[1].entry_hash();
    for bring in [false, true] {
        let act = match bring {
            true => back(&l, 1),
            false => act_for(one),
        };
        for at in 0.. {
            let here = files(&seal.dir().join("blobs"));
            prepare(&seal, None, &act).await;
            let named: Vec<_> = seal
                .erasing_entries()
                .await
                .unwrap()
                .iter()
                .map(sha)
                .collect();
            let Some(gone) = named.get(at) else {
                std::fs::remove_file(seal.dir().join("erasing.json")).unwrap();
                seal.remove_unnamed_blobs().await.unwrap();
                break;
            };
            let blob = seal.dir().join("blobs").join(gone.to_hex());
            assert!(!here.contains_key(&blob));
            std::fs::remove_file(blob).unwrap();
            let done = finish(&seal, None, at % 2 == 0).await.unwrap();
            assert_eq!((done.brought_back, done.tombstones.len()), (None, 0));
            assert_eq!(done.not_erased.len(), usize::from(!bring));
            assert_eq!(on_top(&seal).await, l);
            let now = files(&seal.dir().join("blobs"));
            assert!(
                now.keys().eq(here.keys()),
                "{bring} {at} {} {}",
                now.len(),
                here.len()
            );
            assert_eq!(local(&seal).await, state(3));
        }
    }
    let again = run(&seal, None, Erase::By(&act_for(one)), &[]).await;
    assert_eq!(again.unwrap().tombstones.len(), 1);
}

/// Agora's line, with an entry more
struct Stuffed<'a>(&'a Agora, SignedStateEntry);

#[async_trait::async_trait]
impl EraseApi for Stuffed<'_> {
    async fn chain(&self) -> Result<Vec<SignedStateEntry>, ClientError> {
        let mut chain = self.0.line();
        chain.insert(1, self.1.clone());
        Ok(chain)
    }

    async fn blob(
        &self,
        sha256: &Sha256Hex,
    ) -> Result<Option<Vec<u8>>, ClientError> {
        self.0.blob(sha256).await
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

/// (6) A line that doesn't verify leaves nothing here
#[tokio::test]
async fn a_false_line_is_not_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let agora = agent_with_three(&seal, true).await.unwrap();
    let l = agora.line();
    let mut made_up = l[2].entry.clone();
    made_up.kind = StateEntryKind::Deleted;
    made_up.target = Some(l[1].entry_hash());
    made_up.seq = 9;
    let made_up = made_up.sign(&signing_key_from_bytes(&[7; 32]));
    let before = files(seal.dir());
    let stuffed = Stuffed(&agora, made_up);
    let ready = seal.erase_ready(Some(&stuffed), &trusted()).await;
    assert!(matches!(ready, Err(EraseError::Chain(_))));
    assert!(files(seal.dir()) == before);
    let act = act_for(l[2].entry_hash());
    let done = run(&seal, Some(&agora), Erase::By(&act), &[]).await;
    assert_eq!(done.unwrap().tombstones.len(), 1);
}

/// (7) Cut at any point, and then a start that can't go on for good: a version
/// that is in the history as brought back is the agent's state
#[tokio::test]
async fn a_version_recorded_as_brought_back_is_the_agents_state() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let agora = agent_with_three(&seal, true).await.unwrap();
    let l = agora.line();
    prepare(&seal, Some(&agora), &back(&l, 1)).await;
    let (mut recorded, mut taken) = (0, 0);
    for n in 0..30 {
        let away = tempfile::tempdir().unwrap();
        let here = copy(&seal, away.path());
        let agora = Agora::of(&seal).await;
        cut::after(Some(n));
        let first = finish(&here, Some(&agora), true).await;
        cut::after(None);
        if first.is_ok() {
            break;
        }
        let was = local(&here).await;
        if here.head().await.unwrap().unwrap().head.seq == 4 && was == state(3)
        {
            recorded += 1;
            // Nor does it wait for an Agora that isn't there
            let away = tempfile::tempdir().unwrap();
            let alone = copy(&here, away.path());
            agora.answers(Some(0));
            let start = finish(&alone, Some(&agora), false).await;
            agora.answers(None);
            assert!(start.unwrap_err().passes());
            assert_eq!(local(&alone).await, state(1));
        }
        // Agora took one more, whose content it gives wrongly: recorded and
        // dropped in one start
        let false_line = n % 2 == 0;
        let start = if false_line {
            let stuffed = Stuffed(&agora, l[2].clone());
            let (site, mut own) = (site(), store(&here));
            here.finish_erase(
                &keys(),
                Some(&stuffed),
                &trusted(),
                whose(&site),
                &mut own,
                false,
            )
            .await
        } else {
            agora.refuses(Some(403));
            let start = finish(&here, Some(&agora), false).await;
            agora.refuses(None);
            start
        };
        if start.is_ok() {
            continue;
        }
        assert!(!here.is_erasing().await.unwrap(), "{n}");
        let head = here.head().await.unwrap().unwrap().head;
        let is = local(&here).await;
        assert_eq!(is, state(if head.seq == 4 { 1 } else { 3 }), "{n}");
        // (8) Agora has it, and nothing here knows: a state from elsewhere
        if head.seq == 3 && agora.line().len() == 5 {
            taken += 1;
            finish(&here, Some(&agora), false).await.unwrap();
            assert_eq!(here.head().await.unwrap().unwrap().head, head);
            assert_eq!(local(&here).await, state(3));
        }
    }
    assert!(recorded > 0 && taken > 0, "{recorded} {taken}");
}

/// (7) Agora has more after it that can't be taken over: recorded and dropped in
/// the same start, and the state is written all the same
#[tokio::test]
async fn what_follows_it_does_not_keep_the_state_back() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let agora = agent_with_three(&seal, true).await.unwrap();
    let l = agora.line();
    prepare(&seal, Some(&agora), &back(&l, 1)).await;
    let away = tempfile::tempdir().unwrap();
    let other = copy(&seal, away.path());
    finish(&other, Some(&agora), true).await.unwrap();
    let deleted = StateEntryKind::Deleted;
    let two = Some(l[2].entry_hash());
    other
        .append_unchecked(&keys(), deleted, two, b"no act at all")
        .await;
    let agora = Agora::of(&other).await;
    let start = finish(&seal, Some(&agora), false).await;
    assert!(
        matches!(start, Err(EraseError::NotOrdered { .. })),
        "{start:?}"
    );
    assert_eq!(seal.head().await.unwrap().unwrap().head.seq, 4);
    assert_eq!(local(&seal).await, state(1));
}

/// Agora took a version stored again, its answer was lost, and an older runner
/// swept it here: the start that records it fetches it
#[tokio::test]
async fn what_agora_took_and_was_swept_here_comes_back() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let agora = agent_with_three(&seal, true).await.unwrap();
    let l = agora.line();
    prepare(&seal, Some(&agora), &act_for(l[1].entry_hash())).await;
    // The line, the act, and the first entry
    agora.mute_at(2);
    assert!(finish(&seal, Some(&agora), true).await.is_err());
    let again = agora.line().pop().unwrap();
    assert_eq!(again.entry.kind, StateEntryKind::Reencoded);
    let blob = seal.dir().join("blobs").join(sha(&again).to_hex());
    std::fs::remove_file(&blob).unwrap();
    let done = finish(&seal, Some(&agora), false).await.unwrap();
    assert_eq!((done.taken_over, done.tombstones.len()), (1, 0));
    assert!(blob.exists());
    assert_eq!(checked(&seal, &agora.line()).await.to_fetch, []);
}
