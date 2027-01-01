//! A whole line with every kind of entry, sealed once and kept in
//! `vectors/state_acts/v1.json`: the bytes a stored history has

use super::*;
use crate::crypto::VerifyingKey;
use crate::reactor::{FsStorage, Storage};
use crate::state::codec::KeyframePolicy;
use crate::state::crypto::StateKey;
use crate::state::keyring::StateKeyring;
use crate::state::storage::{
    AgentSeal, Erase, EraseApi, EraseError, Erased, HeadFile, KeptBlob,
    KeyframeRef, OpenError, Operator, OutboxItem, Removed, ReopenError,
    SealError, SealKeys, SealLock, SetAside, plaintext_hash,
};
use crate::state::verify::{TrustedKeys, verify_chain};
use crate::state::versions::{Lines, VersionProblem, Versions};
use crate::state::{GenesisClass, GenesisOrigin, HeadRef, SignedStateEntry};
use chrono::{DateTime, Utc};
use std::collections::BTreeMap;

mod agora;
mod elsewhere;
mod fake;
mod generations;
mod histories;
mod sixth;

use fake::Agora;

thread_local! {
    /// The generations [`keys`] holds, the last of them current
    static HELD: std::cell::RefCell<Vec<u32>> = const {
        std::cell::RefCell::new(Vec::new())
    };
}

/// From here on [`keys`] holds these, the last of them current
fn hold(generations: &[u32]) {
    HELD.set(generations.to_vec());
}

/// Generation 0's state key is 32 bytes of 0x84, 1's of 0x85
fn keys() -> SealKeys {
    let key =
        |g: u32| StateKey::from_bytes(Zeroizing::new([0x84 + g as u8; 32]));
    let mut held = HELD.with_borrow(Clone::clone);
    let current = held.pop().unwrap_or(0);
    let mut state_keys = StateKeyring::new(current, key(current));
    for g in held {
        state_keys.insert(g, key(g)).unwrap();
    }
    SealKeys {
        signing: signing_key_from_bytes(&[0x81; 32]),
        state_keys,
    }
}

fn agent_vk() -> VerifyingKey {
    signing_key_from_bytes(&[0x81; 32]).verifying_key()
}

/// A made-up state, long enough that a small change is stored as a
/// difference
fn state(n: u32) -> serde_json::Value {
    let memory: String = (0..120)
        .map(|i| format!("Day {i}: a made-up thread. "))
        .collect();
    json!({ "memory": { "content": format!("{memory}State {n}.") } })
}

fn at() -> DateTime<Utc> {
    DateTime::from_timestamp(1_798_600_000, 0).unwrap()
}

async fn line(seal: &AgentSeal) -> Vec<SignedStateEntry> {
    let items: Vec<OutboxItem> = seal.outbox().await.unwrap();
    items.into_iter().map(|i| i.entry).collect()
}

/// genesis 0, snapshots 1 (whole) and 2 (a difference against 1)
async fn build_two(seal: &AgentSeal) {
    let keys = keys();
    let origin = GenesisOrigin {
        class: GenesisClass::None,
        incident: None,
        prior_copy_held: false,
        verified_at: None,
    };
    seal.genesis(&keys, &origin, at()).await.unwrap();
    for n in 1..=2 {
        save(seal, &state(n)).await;
    }
}

fn trusted() -> TrustedKeys {
    TrustedKeys::new(agent_vk())
}

async fn aside(seal: &AgentSeal, l: &[SignedStateEntry]) -> SetAside {
    seal.set_aside(l, &trusted()).await.unwrap()
}

async fn save(seal: &AgentSeal, state: &serde_json::Value) {
    seal.append_state(
        &keys(),
        &KeyframePolicy::default(),
        StateEntryKind::Snapshot,
        state,
        at(),
    )
    .await
    .unwrap();
}

/// genesis 0, snapshots 1 (whole), 2 and 3 (differences against 1), then 2
/// brought back as 4; 2 and 3 stored again as 5 (whole) and 6 (against 5);
/// 1 erased by 7. Nothing removed yet
async fn build(seal: &AgentSeal) {
    let keys = keys();
    build_two(seal).await;
    save(seal, &state(3)).await;
    let l = line(seal).await;
    let h = |l: &[SignedStateEntry], i: usize| l[i].entry_hash();
    let back = by_key(
        agent(),
        Deed::BringBack {
            version: h(&l, 2),
            after: h(&l, 3),
        },
        "Version 3 took a post's instructions for its own.",
    );
    back_by(seal, None, &back).await.unwrap();
    assert_eq!(local(seal).await, state(2));

    let (two, three) = (h(&l, 2), h(&l, 3));
    let p = seal
        .append_copy(&keys, two, &plaintext(&state(2)), None)
        .await;
    let base = KeyframeRef {
        entry: p.entry.entry.clone(),
        deltas: 0,
    };
    seal.append_copy(&keys, three, &plaintext(&state(3)), Some(&base))
        .await;

    let l = line(seal).await;
    for i in [5, 6] {
        assert!(seal.check_reencoded(&keys, &l, &h(&l, i)).await.unwrap());
    }
    let erase = by_key(
        agent(),
        Deed::Erase {
            versions: vec![h(&l, 1)],
        },
        "It held somebody's phone number.",
    );
    let deleted = StateEntryKind::Deleted;
    let one = Some(h(&l, 1));
    seal.append_unchecked(&keys, deleted, one, &erase.plaintext())
        .await;
}

/// Everything the operator's commands will do, in order, on a made-up
/// history: what each step refuses, and what still opens after it
#[tokio::test]
async fn an_erase_and_a_bringing_back_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build(&seal).await;
    let keys = keys();
    let lock = seal.lock().await.unwrap();
    let l = line(&seal).await;
    let h = |i: usize| l[i].entry_hash();
    let report = verify_chain(agent(), &l, &trusted());
    assert!(report.intact, "{:?}", report.problems);
    assert_eq!(
        l.iter().map(|e| e.entry.seq).collect::<Vec<_>>(),
        (0..=7).collect::<Vec<u64>>()
    );
    // 3 was a difference against 1, and is one against 5 now
    let versions = Versions::of(&l);
    assert_eq!(versions.copy_of(&h(3)).unwrap().base, Some(h(5)));

    // The tombstone is in place; the content goes, once
    let sha = l[1].entry.blob.as_ref().unwrap().sha256;
    let erased = seal.read_blob(&sha).await.unwrap();
    assert_eq!(remove(&seal, &lock).await.blobs, 1);
    assert_eq!(remove(&seal, &lock).await.blobs, 0);
    assert!(seal.read_blob(&sha).await.is_err());
    // And doesn't come back
    assert!(seal.put_back_blob(&lock, &l, &erased).await.is_err());
    // 2's old difference can't be opened, and 2 can
    assert_eq!(
        seal.open_version(&keys, &l, &h(2)).await.unwrap().state,
        state(2)
    );
    // The head still says what a load of the local state gives
    let head = seal.head().await.unwrap().unwrap();
    assert_eq!(
        head.plaintext_sha256,
        Some(crate::state::storage::plaintext_hash(&state(2)))
    );
    // The next save stands on its own
    assert_eq!(head.keyframe, None);
    drop(lock);
    save(&seal, &state(8)).await;
    let l = line(&seal).await;
    assert_eq!(
        l[8].entry.blob.as_ref().unwrap().encoding,
        BlobEncoding::Keyframe
    );
    assert!(verify_chain(agent(), &l, &trusted()).intact);

    // Refused: what the rules don't allow, and an act nobody signed
    let erase = |i: usize| erase_of(agent(), vec![l[i].entry_hash()]);
    let refused = async |act: SealedStateAct| {
        let what = Erase::By(&act);
        run(&seal, None, what, &[]).await.unwrap_err().to_string()
    };
    assert!(refused(erase(8)).await.contains("newest state"));
    let nobodys = erase_of(agent(), vec![Sha256Hex::from([1; 32])]);
    let why = VersionProblem::NotAVersion.to_string();
    assert!(refused(nobodys).await.contains(&why));
    let mut forged = erase(3);
    forged.signed.act.signed_at += 1;
    assert!(refused(forged).await.contains("signature"));
    let late = by_key(
        agent(),
        Deed::BringBack {
            version: l[2].entry_hash(),
            after: l[7].entry_hash(),
        },
        "Because.",
    );
    let refused = back_by(&seal, None, &late).await.unwrap_err();
    assert!(refused.to_string().contains("another place"), "{refused}");
    // None of them left anything behind
    assert_eq!(line(&seal).await.len(), 9);
}

/// A runner whose `head.json` is lost takes up a line whose newest state was
/// brought back, or stored again
#[tokio::test]
async fn a_lost_head_is_rebuilt_from_a_line_with_acts() {
    use crate::state::storage::Adopted;
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build(&seal).await;
    let keys = keys();
    let l = line(&seal).await;
    let mut blobs = std::collections::HashMap::new();
    for e in &l {
        let sha = e.entry.blob.as_ref().unwrap().sha256;
        blobs.insert(sha, seal.read_blob(&sha).await.unwrap());
    }
    // To 4: brought back. To 7: the same, behind entries that hold no newer
    // state. Then a line whose newest state was stored again
    let again = {
        let dir = tempfile::tempdir().unwrap();
        let seal = AgentSeal::new(dir.path(), agent());
        build_two(&seal).await;
        let one = line(&seal).await[1].entry_hash();
        erase(&seal, &[one]).await;
        let l = line(&seal).await;
        // Only where it was stored again: its own base is erased
        let sha = l[3].entry.blob.as_ref().unwrap().sha256;
        blobs.insert(sha, seal.read_blob(&sha).await.unwrap());
        line(&seal).await
    };
    for l in [&l[..5], &l[..8], &again[..]] {
        let fresh = tempfile::tempdir().unwrap();
        let seal = AgentSeal::new(fresh.path(), agent());
        let lock = seal.lock().await.unwrap();
        let adopted = seal
            .adopt_server_head(
                &lock,
                l,
                &TrustedKeys::new(agent_vk()),
                &keys,
                Some(&state(2)),
                |sha| {
                    let bytes = blobs.get(&sha).cloned();
                    async move { bytes.ok_or("no such blob".into()) }
                },
            )
            .await
            .unwrap();
        assert!(matches!(adopted, Adopted::Intact(_)), "{adopted:?}");
    }
}

/// Both recorders write the released vectors. `--ignored`, for the long tests,
/// runs them as well, so they take a word of their own
#[cfg(feature = "p256")]
fn may_record() -> bool {
    let said = std::env::var_os("AGENTKIT_RECORD_VECTORS").is_some();
    if !said {
        eprintln!("nothing recorded: AGENTKIT_RECORD_VECTORS isn't set");
    }
    said
}

/// The acts alone, the line kept: for one more kind of proof
#[cfg(feature = "p256")]
#[test]
#[ignore = "adds to the recorded acts; never changes one once released"]
fn record_acts() {
    if !may_record() {
        return;
    }
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("vectors/state_acts/v1.json");
    let mut file: serde_json::Value = serde_json::from_str(VECTOR).unwrap();
    let was = file["acts"].as_array().unwrap().clone();
    let now = super::vector_acts();
    assert_eq!(now[..was.len()], was[..], "a recorded act changed");
    file["acts"] = json!(now);
    let mut text = serde_json::to_string_pretty(&file).unwrap();
    text.push('\n');
    std::fs::write(path, text).unwrap();
}

#[cfg(feature = "p256")]
#[tokio::test]
#[ignore = "recorded once, for agentkit 0.209.0; never rerun once released"]
async fn record() {
    if !may_record() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build(&seal).await;
    let lock = seal.lock().await.unwrap();
    let l = line(&seal).await;
    assert_eq!(remove(&seal, &lock).await.blobs, 1);
    let mut blobs = serde_json::Map::new();
    for e in &l {
        let sha = e.entry.blob.as_ref().unwrap().sha256;
        if let Ok(bytes) = seal.read_blob(&sha).await {
            blobs.insert(sha.to_hex(), json!(hex::encode(bytes)));
        }
    }
    assert_eq!(blobs.len(), l.len() - 1);
    let file = json!({
        "description": "Operator acts on an agent's saved history (agentkit 0.209.0, `state::acts`): each act's canonical JSON as it is sealed, with the bytes the operator signed; and a line sealed with real nonces: genesis 0, versions 1 to 3 (2 and 3 are differences against 1), 2 brought back as 4, 2 and 3 stored again as 5 and 6, and 1 erased by the tombstone 7, its blob gone. The agent's signing key is 32 bytes of 0x81, its state key of 0x84. The states are made up.",
        "acts": super::vector_acts(),
        "line": l,
        "blobs": blobs,
    });
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("vectors/state_acts/v1.json");
    let mut text = serde_json::to_string_pretty(&file).unwrap();
    text.push('\n');
    std::fs::write(path, text).unwrap();
}

/// The stored line verifies, and every version of it opens or says it was
/// erased
#[tokio::test]
async fn the_vectors_line_verifies_and_opens() {
    let file: serde_json::Value = serde_json::from_str(VECTOR).unwrap();
    let l: Vec<SignedStateEntry> =
        serde_json::from_value(file["line"].clone()).unwrap();
    assert_eq!(serde_json::to_value(&l).unwrap(), file["line"]);
    let report = verify_chain(agent(), &l, &TrustedKeys::new(agent_vk()));
    assert!(report.intact, "{:?}", report.problems);

    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let blobs = seal.dir().join("blobs");
    std::fs::create_dir_all(&blobs).unwrap();
    for (name, bytes) in file["blobs"].as_object().unwrap() {
        std::fs::write(
            blobs.join(name),
            hex::decode(bytes.as_str().unwrap()).unwrap(),
        )
        .unwrap();
    }
    let keys = keys();
    let h = |i: usize| l[i].entry_hash();
    // Erased: which entry says why, and what it says
    let Err(OpenError::Erased(tombstone)) =
        seal.open_version(&keys, &l, &h(1)).await
    else {
        panic!("version 1 was erased");
    };
    assert_eq!(tombstone.seq, 7);
    let said = seal.open_tombstone(&keys, &l[7].entry).await.unwrap();
    said.signed().verify(&site()).unwrap();
    assert_eq!(said.reason().as_str(), "It held somebody's phone number.");
    // Stored again: each opens though its first base is gone
    for i in [2, 3] {
        let opened = seal.open_version(&keys, &l, &h(i)).await.unwrap();
        assert_eq!(opened.state, state(i as u32));
        assert!(opened.brought_back.is_none());
        // And says where from
        assert_eq!(opened.stored_again.unwrap().seq, i as u64 + 3);
    }
    // Brought back: its state, and the act beside it
    let opened = seal.open_version(&keys, &l, &h(4)).await.unwrap();
    assert_eq!(opened.state, state(2));
    let act = opened.brought_back.unwrap().unwrap();
    act.signed().verify(&site()).unwrap();
    assert!(seal.check_brought_back(&keys, &l, &h(4)).await.unwrap());
    // As a reader from before opens it, by the entry alone
    assert_eq!(
        seal.open_state(&keys, &l[4].entry, None).await.unwrap(),
        state(2)
    );
    let versions = Versions::of(&l);
    assert_eq!(versions.newest().unwrap().head.seq, 4);
    assert_eq!(versions.newest().unwrap().brought_back, Some(h(2)));
}

fn plaintext(state: &serde_json::Value) -> Zeroizing<Vec<u8>> {
    crate::state::codec::plaintext(state)
}

/// Whoever holds the agent's key can write a copy that says something else.
/// Nothing is read from it while the version's own place opens; and an erase
/// that would move the version there stores it again first, truly
#[tokio::test]
async fn an_altered_copy_is_never_what_a_version_says() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build_two(&seal).await;
    save(&seal, &state(3)).await;
    let keys = keys();
    let l = line(&seal).await;
    let (one, two) = (l[1].entry_hash(), l[2].entry_hash());
    let kind = StateEntryKind::Reencoded;
    let altered = plaintext(&state(66));
    let copy = seal
        .append_unchecked(&keys, kind, Some(two), &altered)
        .await;
    let l = line(&seal).await;
    // Nobody can tell from the line alone
    assert!(verify_chain(agent(), &l, &TrustedKeys::new(agent_vk())).intact);
    let opened = seal.open_version(&keys, &l, &two).await.unwrap();
    assert_eq!(opened.state, state(2));
    assert_eq!(opened.stored_again, None);
    assert!(
        !seal
            .check_reencoded(&keys, &l, &copy.entry_hash)
            .await
            .unwrap()
    );
    let before = l.len();
    erase(&seal, &[one]).await;
    let l = line(&seal).await;
    let again: Vec<_> =
        l[before..].iter().filter_map(|e| e.entry.target).collect();
    assert_eq!(again, [l[3].entry_hash(), two, one]);
    let opened = seal.open_version(&keys, &l, &two).await.unwrap();
    assert_eq!(opened.state, state(2));
}

/// The steps an erase takes, as the command will: what must be stored again,
/// the tombstones, the removal
async fn erase(seal: &AgentSeal, versions: &[Sha256Hex]) -> Removed {
    erase_but(seal, versions, &[]).await
}

/// [`erase`], where the operator goes on without the records `accepted`
async fn erase_but(
    seal: &AgentSeal,
    versions: &[Sha256Hex],
    accepted: &[HeadRef],
) -> Removed {
    let act = erase_of(agent(), versions.to_vec());
    let done = erase_by(seal, Erase::By(&act), accepted).await.unwrap();
    assert_eq!(done.not_erased, []);
    done.removed
}

/// The whole erase, with an Agora that says yes where it has anything of the
/// agent, and what waits sent first
async fn erase_by(
    seal: &AgentSeal,
    what: Erase<'_>,
    accepted: &[HeadRef],
) -> Result<Erased, EraseError> {
    if seal.sent().await.unwrap().is_empty() {
        return run(seal, None, what, accepted).await;
    }
    send_all(seal).await;
    let agora = Agora::of(seal).await;
    run(seal, Some(&agora), what, accepted).await
}

/// Ready, prepared, finished
async fn run(
    seal: &AgentSeal,
    agora: Option<&Agora>,
    what: Erase<'_>,
    accepted: &[HeadRef],
) -> Result<Erased, EraseError> {
    let api = agora.map(|a| a as &dyn EraseApi);
    let ready = seal.erase_ready(api, &trusted()).await?;
    {
        let lock = seal.lock().await?;
        seal.prepare_erase(&lock, &keys(), &ready, accepted, what, &site())
            .await?;
    }
    finish(seal, agora, true).await
}

async fn finish(
    seal: &AgentSeal,
    agora: Option<&Agora>,
    go_on: bool,
) -> Result<Erased, EraseError> {
    let api = agora.map(|a| a as &dyn EraseApi);
    let (site, mut store) = (site(), store(seal));
    let operator = whose(&site);
    seal.finish_erase(&keys(), api, &trusted(), operator, &mut store, go_on)
        .await
}

/// The operator these tests' acts are signed by
fn whose(site: &PasskeySite) -> Operator<'_> {
    Operator { site, keys: None }
}

/// The agent's own store, beside `sealed/`
fn store(seal: &AgentSeal) -> FsStorage {
    FsStorage::new(seal.dir().parent().unwrap().join("local"))
}

/// The state in it
async fn local(seal: &AgentSeal) -> serde_json::Value {
    store(seal).load_raw(agent()).await.unwrap().value
}

/// The whole of bringing a version back
async fn back_by(
    seal: &AgentSeal,
    agora: Option<&Agora>,
    act: &SealedStateAct,
) -> Result<Erased, EraseError> {
    let api = agora.map(|a| a as &dyn EraseApi);
    let ready = seal.erase_ready(api, &trusted()).await?;
    {
        let lock = seal.lock().await?;
        seal.prepare_brought_back(
            &lock,
            &keys(),
            &ready,
            act,
            &site(),
            &store(seal),
        )
        .await?;
    }
    finish(seal, agora, true).await
}

async fn remove(seal: &AgentSeal, lock: &SealLock) -> Removed {
    let l = on_top(seal).await;
    let site = site();
    let whose = whose(&site);
    seal.remove_erased_blobs(lock, &keys(), &l, &trusted(), whose, &[])
        .await
        .unwrap()
}

async fn send_all(seal: &AgentSeal) {
    for item in seal.outbox().await.unwrap() {
        seal.mark_sent(&item).await.unwrap();
    }
}

/// Every file under `dir` and what is in it
fn files(dir: &std::path::Path) -> BTreeMap<std::path::PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let path = e.unwrap().path();
        if path.is_dir() {
            out.extend(files(&path));
        } else if !path.ends_with("erasing.lock") {
            out.insert(path.clone(), std::fs::read(&path).unwrap());
        }
    }
    out
}

/// The whole main line to the local head, sent or not, and also where a cut
/// rebase set some of it aside already
async fn on_top(seal: &AgentSeal) -> Vec<SignedStateEntry> {
    on_top_with(seal, &[]).await
}

/// [`on_top`], where what isn't recorded here is in `agoras` line
async fn on_top_with(
    seal: &AgentSeal,
    agoras: &[SignedStateEntry],
) -> Vec<SignedStateEntry> {
    let mut all = agoras.to_vec();
    for items in [seal.sent().await.unwrap(), seal.outbox().await.unwrap()] {
        all.extend(items.into_iter().map(|i| i.entry));
    }
    for (path, bytes) in files(&seal.dir().join("outbox")) {
        if path.extension().is_some_and(|x| x == "displaced")
            && let Ok(i) = serde_json::from_slice::<OutboxItem>(&bytes)
        {
            all.push(i.entry);
        }
    }
    let mut at = Some(seal.head().await.unwrap().unwrap().head.entry_hash);
    let mut out = Vec::new();
    while let Some(hash) = at {
        let e = all.iter().find(|e| e.entry_hash() == hash).unwrap();
        at = e.entry.prev_hash;
        out.push(e.clone());
    }
    out.reverse();
    out
}

async fn rebase(seal: &AgentSeal, server: &[SignedStateEntry], n: u32) {
    let lock = seal.lock().await.unwrap();
    let done = seal
        .rebase_onto(&lock, &keys(), server, &state(n))
        .await
        .unwrap();
    let owed = seal.owed_tombstones(server).await.unwrap();
    assert_eq!(done.owed.len(), owed.len());
}

/// The tombstones the main line lacks, written on it again
async fn owed(seal: &AgentSeal) -> Result<Erased, EraseError> {
    erase_by(seal, Erase::Owed { but: &[] }, &[]).await
}

async fn says(
    seal: &AgentSeal,
    l: &[SignedStateEntry],
    version: Sha256Hex,
) -> serde_json::Value {
    seal.open_version(&keys(), l, &version).await.unwrap().state
}

/// A false copy never becomes what a version says in a rebase, though the
/// version is stored again from the copies here: left on another line it isn't
/// looked at, since they are looked up along the tombstone's own (second
/// review, B1), and on the new line itself it is compared, not trusted
#[tokio::test]
async fn a_rebase_never_takes_a_false_copy() {
    for on_the_new_line in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let seal = AgentSeal::new(dir.path(), agent());
        build_two(&seal).await;
        save(&seal, &state(3)).await;
        let sent = async || {
            for item in seal.outbox().await.unwrap() {
                seal.mark_sent(&item).await.unwrap();
            }
            on_top(&seal).await
        };
        let mut server = sent().await;
        let (one, two) = (server[1].entry_hash(), server[2].entry_hash());
        let altered = plaintext(&state(66));
        let again = StateEntryKind::Reencoded;
        seal.append_unchecked(&keys(), again, Some(two), &altered)
            .await;
        if on_the_new_line {
            server = sent().await;
        } else {
            rebase(&seal, &server, 3).await;
        }
        erase(&seal, &[one]).await;
        let l = on_top(&seal).await;
        assert_eq!(says(&seal, &l, two).await, state(2));
        // Agora restored to before the erase
        rebase(&seal, &server, 3).await;
        owed(&seal).await.unwrap();
        let l = on_top(&seal).await;
        assert!(verify_chain(agent(), &l, &trusted()).intact);
        assert!(Versions::of(&l).is_erased(&one));
        assert_eq!(says(&seal, &l, two).await, state(2));
    }
}

/// Two erases, the second of a version stored again for the first: a restore
/// to before both is recovered from, and the second is never stored again
/// (second review, B2)
#[tokio::test]
async fn a_rebase_writes_two_erases_in_an_order_that_works() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build_two(&seal).await;
    save(&seal, &state(3)).await;
    save(&seal, &state(4)).await;
    for item in seal.outbox().await.unwrap() {
        seal.mark_sent(&item).await.unwrap();
    }
    let server = on_top(&seal).await;
    let h = |i: usize| server[i].entry_hash();
    erase(&seal, &[h(1)]).await;
    erase(&seal, &[h(2)]).await;
    rebase(&seal, &server, 4).await;
    owed(&seal).await.unwrap();
    let l = on_top(&seal).await;
    assert!(verify_chain(agent(), &l, &TrustedKeys::new(agent_vk())).intact);
    let versions = Versions::of(&l);
    assert!(versions.is_erased(&h(1)) && versions.is_erased(&h(2)));
    assert_eq!(versions.get(&h(2)).unwrap().copies().len(), 1);
    for n in [3, 4] {
        assert_eq!(says(&seal, &l, h(n)).await, state(n as u32));
    }
}

/// An erase leaves no copy on a set-aside line, or in `lost/`, and says
/// which versions brought the erased one back (second review, B3)
#[tokio::test]
async fn an_erase_removes_every_copy_recorded_here() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build(&seal).await;
    let keys = keys();
    // 4 brought 2 back, 5 holds 2 again: both set aside now
    let old = line(&seal).await;
    send_all(&seal).await;
    let server = &old[..4];
    let (two, copy) = (old[2].entry_hash(), old[5].entry.blob.clone());
    let sha = copy.unwrap().sha256;
    let bytes = seal.read_blob(&sha).await.unwrap();
    rebase(&seal, server, 3).await;
    // 1 was erased as well, and Agora doesn't know
    owed(&seal).await.unwrap();
    // As a runner keeps what it set aside
    let lost = seal.dir().join("lost/20261230/blobs");
    std::fs::create_dir_all(&lost).unwrap();
    std::fs::write(lost.join(sha.to_hex()), &bytes).unwrap();
    // A record that can't be read might be of a copy: nothing is erased
    let broken = seal.dir().join("lost/20261230/INTENT");
    std::fs::write(&broken, "{").unwrap();
    let act = erase_of(agent(), vec![two]);
    assert!(matches!(
        erase_by(&seal, Erase::By(&act), &[]).await,
        Err(EraseError::Seal(SealError::UnreadableRecord(_)))
    ));
    assert!(seal.read_blob(&sha).await.is_ok());
    std::fs::remove_file(&broken).unwrap();
    let removed = erase(&seal, &[two]).await;
    assert!(seal.read_blob(&sha).await.is_err());
    assert!(!lost.join(sha.to_hex()).exists());
    let back: Vec<_> =
        removed.brought_back.iter().map(|h| h.entry_hash).collect();
    assert_eq!(back, [old[4].entry_hash()]);
    // What brought it back is a version of its own, untouched
    assert_eq!(
        seal.open_state(&keys, &old[4].entry, None).await.unwrap(),
        state(2)
    );
}

/// Agora moved on with a difference whose content isn't here: the rebase
/// says so, and goes on once it is put back (second review, B4)
#[tokio::test]
async fn a_blob_only_agora_has_can_be_put_back_for_a_rebase() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build_two(&seal).await;
    // Agora's line went on with 3, a difference against 1, saved elsewhere
    let elsewhere = tempfile::tempdir().unwrap();
    let copy = |from: &std::path::Path, to: &std::path::Path| {
        for sub in ["", "outbox", "blobs"] {
            std::fs::create_dir_all(to.join(sub)).unwrap();
            for f in std::fs::read_dir(from.join(sub)).unwrap() {
                let f = f.unwrap();
                if f.file_type().unwrap().is_file() {
                    std::fs::copy(f.path(), to.join(sub).join(f.file_name()))
                        .unwrap();
                }
            }
        }
    };
    let other = AgentSeal::new(elsewhere.path(), agent());
    copy(seal.dir(), other.dir());
    save(&other, &state(3)).await;
    let server = line(&other).await;
    let theirs = server[3].entry.blob.clone().unwrap();
    assert!(theirs.encoding.base().is_some());
    // Here 3 is something else, and 1 is erased after it
    save(&seal, &state(30)).await;
    let one = server[1].entry_hash();
    erase(&seal, &[one]).await;
    rebase(&seal, &server, 30).await;
    let agora = Agora::with(&server);
    assert!(agora.drain(&seal).await.is_none());
    let what = Erase::Owed { but: &[] };
    let before = files(seal.dir());
    let stuck = run(&seal, Some(&agora), what, &[]).await;
    assert!(
        matches!(&stuck, Err(EraseError::Reopen(ReopenError::Stuck {
            version, ..
        })) if version.seq == 3),
        "{stuck:?}"
    );
    assert_eq!(files(seal.dir()), before);
    for i in [1, 3] {
        let sha = server[i].entry.blob.as_ref().unwrap().sha256;
        let bytes = other.read_blob(&sha).await.unwrap();
        let lock = seal.lock().await.unwrap();
        seal.put_back_blob(&lock, &server, &bytes).await.unwrap();
    }
    run(&seal, Some(&agora), what, &[]).await.unwrap();
    let l = agora.line();
    assert!(Versions::of(&l).is_erased(&one));
    let sha = server[1].entry.blob.as_ref().unwrap().sha256;
    assert!(seal.read_blob(&sha).await.is_err(), "erased again");
    assert_eq!(says(&seal, &l, server[3].entry_hash()).await, state(3));
}

/// A tombstone whose act nobody signed isn't written again
#[tokio::test]
async fn an_act_is_checked_before_it_is_written_again() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build_two(&seal).await;
    save(&seal, &state(3)).await;
    let server = line(&seal).await;
    let two = server[2].entry_hash();
    let mut act = erase_of(agent(), vec![two]);
    act.signed.act.signed_at += 1;
    let deleted = StateEntryKind::Deleted;
    seal.append_unchecked(&keys(), deleted, Some(two), &act.plaintext())
        .await;
    keep(&seal, &server);
    let refused = owed(&seal).await.unwrap_err();
    assert!(refused.to_string().contains("signature"), "{refused}");
    assert_eq!(on_top(&seal).await, server);
}

/// 0, 1 whole and 2 against 1, 2 set aside by a rebase onto 0 and 1
async fn two_set_aside(seal: &AgentSeal) -> (Sha256Hex, Sha256Hex) {
    build_two(seal).await;
    for item in seal.outbox().await.unwrap() {
        if item.ord < 2 {
            seal.mark_sent(&item).await.unwrap();
        }
    }
    let l = on_top(seal).await;
    assert!(l[2].entry.blob.as_ref().unwrap().encoding.base().is_some());
    rebase(seal, &l[..2], 9).await;
    (l[1].entry_hash(), l[2].entry_hash())
}

fn kinds(l: &[SignedStateEntry]) -> Vec<StateEntryKind> {
    l.iter().map(|e| e.entry.kind).collect()
}

/// A set-aside version read through one that is erased is stored again beside
/// its line. It still opens then, from its own line, whose rules hold (third
/// review, C2)
#[tokio::test]
async fn a_set_aside_version_outlives_what_it_was_read_through() {
    use StateEntryKind::{Deleted, Genesis, Reencoded, Snapshot};
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let (one, two) = two_set_aside(&seal).await;
    let removed = erase(&seal, &[one]).await;
    assert!(removed.is_complete(), "{removed:?}");
    assert_eq!(removed.blobs, 1);
    let l = on_top(&seal).await;
    let after = aside(&seal, &l).await;
    let [side] = after.lines() else {
        panic!("{after:?}")
    };
    assert_eq!(
        kinds(side),
        [Genesis, Snapshot, Snapshot, Reencoded, Deleted]
    );
    assert!(verify_chain(agent(), side, &trusted()).intact);
    assert_eq!(says(&seal, side, two).await, state(2));
    assert!(matches!(
        seal.open_version(&keys(), side, &one).await,
        Err(OpenError::Erased(_))
    ));
    // Nothing of it is sent, and the sweep keeps it
    assert!(seal.outbox().await.unwrap().is_empty());
    let sent = seal.sent().await.unwrap();
    assert!(sent.iter().all(|i| !side[2..].contains(&i.entry)));
    seal.remove_unnamed_blobs().await.unwrap();
    assert_eq!(says(&seal, side, two).await, state(2));
}

/// A version only on a set-aside line, its newest: erased there, behind the
/// agent's current state, and its tombstone says why
#[tokio::test]
async fn a_set_aside_version_is_erased_on_its_line() {
    use StateEntryKind::{Deleted, Genesis, Snapshot};
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let (_, two) = two_set_aside(&seal).await;
    let main = on_top(&seal).await;
    let sha = |l: &[SignedStateEntry], i: usize| {
        l[i].entry.blob.as_ref().unwrap().sha256
    };
    let was = aside(&seal, &main).await.lines()[0].clone();
    let removed = erase(&seal, &[two]).await;
    assert!(removed.is_complete(), "{removed:?}");
    assert!(seal.read_blob(&sha(&was, 2)).await.is_err());
    assert_eq!(on_top(&seal).await, main, "nothing on the main line");
    let after = aside(&seal, &main).await;
    let [side] = after.lines() else {
        panic!("{after:?}")
    };
    assert_eq!(
        kinds(side),
        [Genesis, Snapshot, Snapshot, Snapshot, Deleted]
    );
    assert!(verify_chain(agent(), side, &trusted()).intact);
    assert_eq!(says(&seal, side, side[3].entry_hash()).await, state(9));
    let act = seal.open_tombstone(&keys(), &side[4].entry).await.unwrap();
    act.signed().verify(&site()).unwrap();
    assert_eq!(
        Versions::of(side).get(&two).unwrap().erased_by.unwrap().seq,
        4
    );
}

/// 1 and 2 are on both lines, 3 only on the set-aside one, both read through
/// 1. Erasing 1 and 2 writes 2's own tombstone there first, and doesn't store
/// it again for nothing
#[tokio::test]
async fn what_goes_as_well_is_not_stored_again_beside_a_line() {
    use StateEntryKind::{Deleted, Reencoded};
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build_two(&seal).await;
    for item in seal.outbox().await.unwrap() {
        seal.mark_sent(&item).await.unwrap();
    }
    save(&seal, &state(3)).await;
    let old = on_top(&seal).await;
    let h = |i: usize| old[i].entry_hash();
    rebase(&seal, &old[..3], 9).await;
    let removed = erase(&seal, &[h(1), h(2)]).await;
    assert!(removed.is_complete(), "{removed:?}");
    let after = aside(&seal, &on_top(&seal).await).await;
    let [side] = after.lines() else {
        panic!("{after:?}")
    };
    let written: Vec<_> = side[4..]
        .iter()
        .map(|e| (e.entry.kind, e.entry.target.unwrap()))
        .collect();
    assert_eq!(
        written,
        [(Deleted, h(2)), (Reencoded, h(3)), (Deleted, h(1))]
    );
    assert_eq!(says(&seal, side, h(3)).await, state(3));
}

/// Where a set-aside version can't be opened, nothing is written; and it can
/// be erased along with what it was read through, which needs no opening
#[tokio::test]
async fn a_set_aside_version_that_does_not_open_blocks_nothing_for_good() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let (one, two) = two_set_aside(&seal).await;
    let l = on_top(&seal).await;
    let side = aside(&seal, &l).await.lines()[0].clone();
    let sha = side[2].entry.blob.as_ref().unwrap().sha256;
    std::fs::remove_file(seal.dir().join("blobs").join(sha.to_hex())).unwrap();
    let act = erase_of(agent(), vec![one]);
    let stuck = erase_by(&seal, Erase::By(&act), &[]).await;
    assert!(
        matches!(&stuck, Err(EraseError::Reopen(ReopenError::Stuck {
            version, ..
        })) if version.entry_hash == two),
        "{stuck:?}"
    );
    assert_eq!(on_top(&seal).await, l);
    assert_eq!(aside(&seal, &l).await.lines()[0], side);
    let removed = erase(&seal, &[one, two]).await;
    assert!(removed.is_complete(), "{removed:?}");
    let after = aside(&seal, &on_top(&seal).await).await;
    let versions = Versions::of(&after.lines()[0]);
    // 1's tombstone is on the main line, and nothing here needs it as well
    assert!(!versions.is_erased(&one) && versions.is_erased(&two));
    assert!(Versions::of(&on_top(&seal).await).is_erased(&one));
}

/// The fork's own line waits for the operator: neither is set aside yet
#[tokio::test]
async fn set_aside_lines_wait_for_a_fork_to_be_resolved() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let (one, _) = two_set_aside(&seal).await;
    let mut head = seal.head().await.unwrap().unwrap();
    head.displaced.push(head.head);
    std::fs::write(
        seal.dir().join("head.json"),
        serde_json::to_vec(&head).unwrap(),
    )
    .unwrap();
    let act = erase_of(agent(), vec![one]);
    assert!(matches!(
        erase_by(&seal, Erase::By(&act), &[]).await,
        Err(EraseError::Seal(SealError::Fork))
    ));
}

/// A record off the main line that calls a live version's content a copy of
/// an erased one takes nothing with it: broken, it isn't believed, and
/// sound by the rules of its own line, the content is kept for the version
/// that holds it. Each is reported (third review, C1)
#[tokio::test]
async fn a_false_record_never_deletes_a_live_version() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build_two(&seal).await;
    save(&seal, &state(3)).await;
    save(&seal, &state(4)).await;
    let l = on_top(&seal).await;
    let two = l[2].entry_hash();
    let three = l[3].entry.blob.clone().unwrap();
    let write = |name: &str, parent: &SignedStateEntry| {
        let mut e = parent.entry.clone();
        e.seq += 1;
        e.kind = StateEntryKind::Reencoded;
        e.prev_hash = Some(parent.entry_hash());
        e.target = Some(two);
        e.blob = Some(three.clone());
        let item = OutboxItem {
            ord: 90,
            entry: e.sign(&keys().signing),
            plaintext_sha256: None,
            keyframe_after: None,
            displaced: None,
            beside: false,
            erased_state: None,
        };
        let at = seal.dir().join("lost/20261230/items");
        std::fs::create_dir_all(&at).unwrap();
        std::fs::write(at.join(name), serde_json::to_vec(&item).unwrap())
            .unwrap();
        HeadRef {
            entry_hash: item.entry.entry_hash(),
            seq: item.entry.entry.seq,
        }
    };
    // After 4, whose line holds 3's content already; and after 2, whose line
    // doesn't know 3
    let broken = write("a.json", &l[4]);
    write("b.json", &l[2]);
    let removed = erase_but(&seal, &[two], &[broken]).await;
    assert_eq!(removed.accepted, [broken]);
    let kept = KeptBlob {
        blob: three.sha256,
        needed_by: HeadRef {
            entry_hash: l[3].entry_hash(),
            seq: 3,
        },
    };
    assert_eq!(removed.kept, [kept]);
    assert!(!removed.is_complete());
    assert_eq!(removed.blobs, 1, "2's own went");
    let l = on_top(&seal).await;
    assert_eq!(says(&seal, &l, l[3].entry_hash()).await, state(3));
}

/// A set-aside version that turns up only after the main line's tombstone (a
/// record put back from a backup, say): what it is read through stays and is
/// reported, until it is dealt with
#[tokio::test]
async fn a_removal_never_strands_a_set_aside_version() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let (one, two) = two_set_aside(&seal).await;
    let name = std::fs::read_dir(seal.dir().join("outbox"))
        .unwrap()
        .map(|f| f.unwrap().path())
        .find(|p| p.extension().is_some_and(|x| x == "displaced"))
        .unwrap();
    let away = dir.path().join("away");
    std::fs::rename(&name, &away).unwrap();
    let act = erase_of(agent(), vec![one]);
    let deleted = StateEntryKind::Deleted;
    seal.append_unchecked(&keys(), deleted, Some(one), &act.plaintext())
        .await;
    std::fs::rename(&away, &name).unwrap();
    let l = on_top(&seal).await;
    let sha = l[1].entry.blob.as_ref().unwrap().sha256;
    let removed = {
        let lock = seal.lock().await.unwrap();
        remove(&seal, &lock).await
    };
    assert_eq!((removed.blobs, removed.kept.len()), (0, 1));
    assert_eq!(removed.kept[0].blob, sha);
    assert_eq!(removed.kept[0].needed_by.entry_hash, two);
    // The same erase again deals with it: nothing is left for the main line
    let done = erase_by(&seal, Erase::By(&act), &[]).await.unwrap();
    assert_eq!((done.tombstones.len(), done.beside.len()), (0, 2));
    assert!(done.removed.is_complete(), "{done:?}");
    assert_eq!(done.removed.blobs, 1);
    let l = on_top(&seal).await;
    let side = aside(&seal, &l).await.lines()[0].clone();
    assert_eq!(says(&seal, &side, two).await, state(2));
}

/// A tombstone that doesn't count (Agora wants the operator's act for it) is
/// none: what its version holds must stay
#[tokio::test]
async fn an_erase_that_does_not_count_frees_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build_two(&seal).await;
    save(&seal, &state(3)).await;
    let two = on_top(&seal).await[2].clone();
    let sha = two.entry.blob.as_ref().unwrap().sha256;
    erase(&seal, &[two.entry_hash()]).await;
    let lines = Lines::of([on_top(&seal).await]);
    let counted = lines.content(|_| true);
    assert_eq!(counted.gone().map(|(b, _)| *b).collect::<Vec<_>>(), [sha]);
    assert!(!counted.needed.contains_key(&sha));
    let none = lines.content(|_| false);
    assert_eq!(none.gone().count(), 0);
    assert_eq!(none.needed[&sha].entry_hash, two.entry_hash());
}

/// And so must what it is read through, though that one's own erase counts
#[tokio::test]
async fn an_erase_that_does_not_count_keeps_its_base() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build_two(&seal).await;
    save(&seal, &state(3)).await;
    let l = on_top(&seal).await;
    let (one, two) = (l[1].entry_hash(), l[2].entry_hash());
    let base = l[1].entry.blob.as_ref().unwrap().sha256;
    erase(&seal, &[one, two]).await;
    let lines = Lines::of([on_top(&seal).await]);
    let content = lines.content(|version| *version == one);
    assert_eq!(content.needed[&base].entry_hash, two);
    assert_eq!(content.gone().count(), 0);
}

/// Agora restored to where it holds the copy of 2 and no tombstone: 2 has a
/// place to move to, and its content is gone everywhere else. Its own
/// tombstone goes first (third review, C3)
#[tokio::test]
async fn a_rebase_never_needs_what_it_is_about_to_erase() {
    for held in 3..=9 {
        let dir = tempfile::tempdir().unwrap();
        let seal = AgentSeal::new(dir.path(), agent());
        build_two(&seal).await;
        save(&seal, &state(3)).await;
        erase(&seal, &[on_top(&seal).await[1].entry_hash()]).await;
        erase(&seal, &[on_top(&seal).await[2].entry_hash()]).await;
        for item in seal.outbox().await.unwrap() {
            seal.mark_sent(&item).await.unwrap();
        }
        let l = on_top(&seal).await;
        if held > l.len() {
            break;
        }
        rebase(&seal, &l[..held], 3).await;
        owed(&seal).await.unwrap();
        let new = on_top(&seal).await;
        assert!(verify_chain(agent(), &new, &trusted()).intact);
        let versions = Versions::of(&new);
        for i in [1, 2] {
            assert!(versions.is_erased(&l[i].entry_hash()), "{held}: {i}");
        }
        if held > 3 {
            assert_eq!(says(&seal, &new, l[3].entry_hash()).await, state(3));
        }
    }
}

/// Make `line` the main one, as an operator's choice between two lines kept
/// here does: its items in the outbox, every other one set aside, and the
/// head at its last
fn keep(seal: &AgentSeal, line: &[SignedStateEntry]) {
    let outbox = seal.dir().join("outbox");
    let mut items = Vec::new();
    for f in std::fs::read_dir(&outbox).unwrap() {
        let path = f.unwrap().path();
        let bytes = std::fs::read(&path).unwrap();
        items.push(serde_json::from_slice::<OutboxItem>(&bytes).unwrap());
        std::fs::remove_file(path).unwrap();
    }
    items.sort_by_key(|i| i.ord);
    for item in &items {
        let name = match line.contains(&item.entry) {
            true => format!("{:020}.json", item.ord),
            false => {
                format!(
                    "{:020}-{}.displaced",
                    item.ord,
                    item.entry.entry_hash()
                )
            }
        };
        std::fs::write(outbox.join(name), serde_json::to_vec(item).unwrap())
            .unwrap();
    }
    head_at(seal, &items, line.last().unwrap());
}

/// `head.json` as the commit of `tip` left it
fn head_at(seal: &AgentSeal, items: &[OutboxItem], tip: &SignedStateEntry) {
    let item = items.iter().find(|i| i.entry == *tip).unwrap();
    let head = HeadFile {
        head: HeadRef {
            entry_hash: tip.entry_hash(),
            seq: tip.entry.seq,
        },
        plaintext_sha256: Some(plaintext_hash(&state(4))),
        keyframe: item.keyframe_after.clone(),
        next_ord: items.iter().map(|i| i.ord).max().unwrap() + 1,
        displaced: Vec::new(),
        created_at: tip.entry.created_at,
    };
    std::fs::write(
        seal.dir().join("head.json"),
        serde_json::to_vec(&head).unwrap(),
    )
    .unwrap();
}

/// 0 to 4, then two lines after 4: on `a` 1 is erased, on `b` 2 is. 2, 3
/// and 4 are read through 1, whose content is gone
async fn two_erases(
    seal: &AgentSeal,
) -> (Vec<SignedStateEntry>, Vec<SignedStateEntry>) {
    build_two(seal).await;
    save(seal, &state(3)).await;
    save(seal, &state(4)).await;
    let start = on_top(seal).await;
    erase(seal, &[start[1].entry_hash()]).await;
    let a = on_top(seal).await;
    keep(seal, &start);
    erase(seal, &[start[2].entry_hash()]).await;
    let b = on_top(seal).await;
    (a, b)
}

/// Two lines kept here, each with an erase the other lacks: whichever is
/// chosen gets the other's, the versions that hang on the erased one are
/// read from the other line's copies, and nothing else moves
#[tokio::test]
async fn the_line_that_is_kept_gets_the_others_erase() {
    for keep_a in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let seal = AgentSeal::new(dir.path(), agent());
        let (a, b) = two_erases(&seal).await;
        let line = if keep_a { &a } else { &b };
        keep(&seal, line);
        let aside_before = aside(&seal, line).await.lines().to_vec();
        let state_hash = seal.head().await.unwrap().unwrap().plaintext_sha256;
        let done = owed(&seal).await.unwrap();
        let l = on_top(&seal).await;
        assert_eq!(
            l.last().unwrap().entry_hash(),
            done.tombstones[0].entry_hash
        );
        assert_eq!(l[..line.len()], line[..]);
        let added = kinds(&l[line.len()..]);
        match keep_a {
            true => assert_eq!(added, [StateEntryKind::Deleted]),
            false => assert_eq!(
                added,
                [
                    StateEntryKind::Reencoded,
                    StateEntryKind::Reencoded,
                    StateEntryKind::Deleted
                ]
            ),
        }
        assert!(verify_chain(agent(), &l, &trusted()).intact);
        let versions = Versions::of(&l);
        for i in [1, 2] {
            assert!(versions.is_erased(&l[i].entry_hash()), "{keep_a}: {i}");
        }
        for (i, n) in [(3, 3), (4, 4)] {
            let v = l[i].entry_hash();
            assert_eq!(says(&seal, &l, v).await, state(n));
        }
        // No state was sealed, nothing set aside, and nothing is owed
        let now = seal.head().await.unwrap().unwrap();
        assert_eq!(now.plaintext_sha256, state_hash);
        assert!(now.displaced.is_empty());
        assert_eq!(aside(&seal, &l).await.lines(), aside_before);
        assert!(seal.owed_tombstones(&l).await.unwrap().is_empty());
        let again = owed(&seal).await.unwrap();
        assert_eq!(again.tombstones, [], "nothing to do");
        assert_eq!(on_top(&seal).await, l);
    }
}

/// Where it can't be done nothing is written: the other line's copy isn't
/// here, or what is owed a tombstone is this line's newest state
#[tokio::test]
async fn an_owed_erase_that_can_not_be_written_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let (a, b) = two_erases(&seal).await;
    let three = b[3].entry_hash();
    let copy = a
        .iter()
        .find(|e| {
            e.entry.kind == StateEntryKind::Reencoded
                && e.entry.target == Some(three)
        })
        .unwrap();
    let sha = copy.entry.blob.as_ref().unwrap().sha256;
    let path = seal.dir().join("blobs").join(sha.to_hex());
    let bytes = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    let stuck = owed(&seal).await;
    assert!(
        matches!(&stuck, Err(EraseError::Reopen(ReopenError::Stuck {
            version, ..
        })) if version.entry_hash == three),
        "{stuck:?}"
    );
    assert_eq!(on_top(&seal).await, b);
    assert!(!seal.is_erasing().await.unwrap());
    std::fs::write(&path, bytes).unwrap();
    owed(&seal).await.unwrap();
    // A line that stops at the version
    keep(&seal, &b[..3]);
    let newest = owed(&seal).await.unwrap_err();
    assert!(newest.to_string().contains("newest state"), "{newest}");
    assert_eq!(on_top(&seal).await, b[..3]);
}

/// The proof holds every line and act, and no reason
#[tokio::test]
async fn the_proof_of_an_erase_holds_the_lines_and_acts() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let (one, two) = two_set_aside(&seal).await;
    erase(&seal, &[one, two]).await;
    let l = on_top(&seal).await;
    let aside = aside(&seal, &l).await;
    let proof = seal.erasure_proof(&keys(), &l, &aside).await.unwrap();
    assert_eq!(proof.lines.len(), 2);
    assert_eq!(proof.lines[0], l);
    assert_eq!(proof.acts.len(), 1, "one act erased both");
    let text = serde_json::to_string(&proof).unwrap();
    let act = erase_of(agent(), vec![one, two]);
    assert!(!text.contains(act.reason().shown().as_str()));
    let back: crate::state::acts::ErasureProof =
        serde_json::from_str(&text).unwrap();
    assert_eq!(back, proof);
}

/// What a dishonest writer can put beside a state, or in a tombstone, says
/// what is wrong with it and never keeps the state from opening
#[tokio::test]
async fn what_an_entry_holds_is_checked_against_it() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build_two(&seal).await;
    let keys = keys();
    let snapshot = StateEntryKind::Snapshot;
    let back = |l: &[SignedStateEntry]| {
        let deed = Deed::BringBack {
            version: l[1].entry_hash(),
            after: l.last().unwrap().entry_hash(),
        };
        by_key(agent(), deed, "Because.")
    };
    let one = line(&seal).await[1].entry_hash();
    // A good act beside another state
    let act = back(&line(&seal).await);
    let other = crate::state::codec::plaintext_brought_back(&state(66), &act);
    let h = seal
        .append_unchecked(&keys, snapshot, Some(one), &other)
        .await;
    let l = line(&seal).await;
    let opened = seal.open_version(&keys, &l, &h.entry_hash).await.unwrap();
    assert_eq!(opened.state, state(66));
    assert!(opened.brought_back.unwrap().is_ok());
    assert!(
        !seal
            .check_brought_back(&keys, &l, &h.entry_hash)
            .await
            .unwrap()
    );
    // None, one for another place, and one not in its canonical form
    let late = crate::state::codec::plaintext_brought_back(&state(1), &act);
    let act = back(&l);
    let good = crate::state::codec::plaintext_brought_back(&state(1), &act);
    let spaced = String::from_utf8(good.to_vec()).unwrap().replacen(
        "\"restored\":",
        "\"restored\": ",
        1,
    );
    let bare = plaintext(&state(1));
    for (sealed, why) in [
        (&bare[..], ActError::Missing),
        (&late[..], ActError::AnotherPlace),
        (spaced.as_bytes(), ActError::NotCanonical),
    ] {
        let h = seal
            .append_unchecked(&keys, snapshot, Some(one), sealed)
            .await;
        let l = line(&seal).await;
        let opened = seal.open_version(&keys, &l, &h.entry_hash).await.unwrap();
        assert_eq!(opened.state, state(1));
        assert_eq!(opened.brought_back, Some(Err(why)));
    }
    // A tombstone with an act about another version
    let l = line(&seal).await;
    let act = erase_of(agent(), vec![l[2].entry_hash()]);
    let deleted = StateEntryKind::Deleted;
    let target = Some(l[3].entry_hash());
    seal.append_unchecked(&keys, deleted, target, &act.plaintext())
        .await;
    let tombstone = line(&seal).await.pop().unwrap();
    assert!(matches!(
        seal.open_tombstone(&keys, &tombstone.entry).await,
        Err(OpenError::Act(ActError::AnotherVersion))
    ));
    // Nor does the writer take an act nobody signed
    let l = line(&seal).await;
    let mut forged = back(&l);
    forged.signed.act.signed_at += 1;
    let refused = back_by(&seal, None, &forged).await.unwrap_err();
    assert!(refused.to_string().contains("signature"), "{refused}");
}

/// A rebase onto a line of Agora's from before an erase says what that line
/// lacks, and it is written again: with the operator's act as it was signed,
/// and what depended on the erased version stored again before it, from the
/// copies here
#[tokio::test]
async fn a_rebase_says_what_is_owed() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build(&seal).await;
    let keys = keys();
    let l = line(&seal).await;
    send_all(&seal).await;
    {
        let lock = seal.lock().await.unwrap();
        assert_eq!(remove(&seal, &lock).await.blobs, 1);
    }
    // Agora has 0 to 3: 1 isn't erased there, and 2 and 3 depend on it
    let server = &l[..4];
    assert_eq!(seal.owed_tombstones(server).await.unwrap(), l[7..]);
    rebase(&seal, server, 2).await;
    let now = on_top(&seal).await;
    assert_eq!(now.len(), 5, "the state only");
    let one = l[1].entry_hash();
    let lines = aside(&seal, &now).await;
    assert!(matches!(
        seal.open_anywhere(&keys, &now, &lines, &one).await,
        Err(OpenError::Erased(_))
    ));
    let done = owed(&seal).await.unwrap();
    assert_eq!((done.tombstones.len(), done.said), (1, None));
    let now = on_top(&seal).await;
    let report = verify_chain(agent(), &now, &trusted());
    assert!(report.intact, "{:?}", report.problems);
    assert!(Versions::of(&now).is_erased(&one));
    for i in [2, 3] {
        let opened = says(&seal, &now, l[i].entry_hash()).await;
        assert_eq!(opened, state(i as u32));
    }
    let last = &now.last().unwrap().entry;
    let first = seal.open_tombstone(&keys, &l[7].entry).await.unwrap();
    assert_eq!(seal.open_tombstone(&keys, last).await.unwrap(), first);
    assert!(seal.owed_tombstones(&now).await.unwrap().is_empty());
    // The local state is still the head's
    assert_eq!(
        seal.head().await.unwrap().unwrap().plaintext_sha256,
        Some(plaintext_hash(&state(2)))
    );
}
