//! A whole line with every kind of entry, sealed once and kept in
//! `vectors/state_acts/v1.json`: the bytes a stored history has

use super::*;
use crate::crypto::VerifyingKey;
use crate::state::codec::KeyframePolicy;
use crate::state::crypto::StateKey;
use crate::state::leave::EraseLeave;
use crate::state::storage::{
    AgentSeal, HeadFile, KeptBlob, KeyframeRef, OpenError, OutboxItem, Removed,
    ReopenError, SealError, SealKeys, SetAside, Uploads, plaintext_hash,
};
use crate::state::verify::{TrustedKeys, verify_chain};
use crate::state::versions::{Lines, Versions};
use crate::state::{GenesisClass, GenesisOrigin, HeadRef, SignedStateEntry};
use chrono::{DateTime, Utc};
use std::collections::BTreeMap;

mod agora;
mod histories;

fn keys() -> SealKeys {
    SealKeys {
        signing: signing_key_from_bytes(&[0x81; 32]),
        state_key: StateKey::from_bytes(Zeroizing::new([0x84; 32])),
        key_gen: 0,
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
    let lock = seal.lock().await.unwrap();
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
    let (p, value) = seal
        .prepare_brought_back(&lock, &keys, &l, &back, &site())
        .await
        .unwrap();
    assert_eq!(value, state(2));
    seal.commit(&lock, &p).await.unwrap();

    let l = line(seal).await;
    let p = seal
        .prepare_stored_again(
            &lock,
            &keys,
            &l,
            &aside(seal, &l).await,
            h(&l, 2),
            None,
        )
        .await
        .unwrap();
    seal.commit(&lock, &p).await.unwrap();
    let base = KeyframeRef {
        entry: p.item.entry.entry.clone(),
        deltas: 0,
    };
    let l = line(seal).await;
    let p = seal
        .prepare_stored_again(
            &lock,
            &keys,
            &l,
            &aside(seal, &l).await,
            h(&l, 3),
            Some(&base),
        )
        .await
        .unwrap();
    seal.commit(&lock, &p).await.unwrap();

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
    let p = seal
        .prepare_tombstone(
            &lock,
            &keys,
            &l,
            &aside(seal, &l).await,
            &EraseLeave::said_yes(&erase),
            &erase,
            &site(),
            h(&l, 1),
        )
        .await
        .unwrap();
    seal.commit(&lock, &p).await.unwrap();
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
    assert_eq!(
        seal.remove_erased_blobs(
            &lock,
            &self::keys(),
            &l,
            &trusted(),
            &[],
            Uploads::KeptHere,
            &[]
        )
        .await
        .unwrap()
        .blobs,
        1
    );
    assert_eq!(
        seal.remove_erased_blobs(
            &lock,
            &self::keys(),
            &l,
            &trusted(),
            &[],
            Uploads::KeptHere,
            &[]
        )
        .await
        .unwrap()
        .blobs,
        0
    );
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

    // Refused: an act for another version or place, an old line, and what
    // the rules don't allow
    let lock = seal.lock().await.unwrap();
    let erase = |i: usize| {
        by_key(
            agent(),
            Deed::Erase {
                versions: vec![l[i].entry_hash()],
            },
            "Because.",
        )
    };
    let tombstone =
        async |line: &[SignedStateEntry], act: SealedStateAct, i: usize| {
            seal.prepare_tombstone(
                &lock,
                &keys,
                line,
                &aside(&seal, line).await,
                &EraseLeave::said_yes(&act),
                &act,
                &site(),
                l[i].entry_hash(),
            )
            .await
            .unwrap_err()
            .to_string()
        };
    assert!(tombstone(&l, erase(3), 4).await.contains("another version"),);
    assert!(tombstone(&l[..8], erase(3), 3).await.contains("local head"));
    assert!(tombstone(&l, erase(8), 8).await.contains("newest state"));
    assert!(tombstone(&l, erase(1), 1).await.contains("was erased"));
    let mut forged = erase(3);
    forged.signed.act.signed_at += 1;
    assert!(tombstone(&l, forged, 3).await.contains("signature"));
    let late = by_key(
        agent(),
        Deed::BringBack {
            version: l[2].entry_hash(),
            after: l[7].entry_hash(),
        },
        "Because.",
    );
    let refused = seal
        .prepare_brought_back(&lock, &keys, &l, &late, &site())
        .await
        .unwrap_err();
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
        let lock = seal.lock().await.unwrap();
        let l = line(&seal).await;
        let p = seal
            .prepare_stored_again(
                &lock,
                &keys,
                &l,
                &aside(&seal, &l).await,
                l[2].entry_hash(),
                None,
            )
            .await
            .unwrap();
        seal.commit(&lock, &p).await.unwrap();
        let l = line(&seal).await;
        let one = l[1].entry_hash();
        let act = erase_of(agent(), vec![one]);
        let p = seal
            .prepare_tombstone(
                &lock,
                &keys,
                &l,
                &aside(&seal, &l).await,
                &EraseLeave::said_yes(&act),
                &act,
                &site(),
                one,
            )
            .await
            .unwrap();
        seal.commit(&lock, &p).await.unwrap();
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
    assert_eq!(
        seal.remove_erased_blobs(
            &lock,
            &self::keys(),
            &l,
            &trusted(),
            &[],
            Uploads::KeptHere,
            &[]
        )
        .await
        .unwrap()
        .blobs,
        1
    );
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

/// Whoever holds the agent's key can store a version again as something
/// else. It is never read while the version's own entry opens, and the erase
/// that would make it read is refused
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
    // 3 is stored again honestly; erasing 1 would still change what 2 says
    let lock = seal.lock().await.unwrap();
    let p = seal
        .prepare_stored_again(
            &lock,
            &keys,
            &l,
            &aside(&seal, &l).await,
            l[3].entry_hash(),
            None,
        )
        .await
        .unwrap();
    seal.commit(&lock, &p).await.unwrap();
    let l = line(&seal).await;
    let erase = erase_of(agent(), vec![one, two]);
    let refused = seal
        .prepare_tombstone(
            &lock,
            &keys,
            &l,
            &aside(&seal, &l).await,
            &EraseLeave::said_yes(&erase),
            &erase,
            &site(),
            one,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            refused,
            ReopenError::Seal(SealError::NotTheSame { seq: 2, again: 4 })
        ),
        "{refused}"
    );
    // The way out: stored again, last, and truly. Nobody is lost for it
    let which = seal
        .to_store_again(&keys, &l, &aside(&seal, &l).await, &one)
        .await
        .unwrap();
    assert_eq!(which.iter().map(|h| h.seq).collect::<Vec<_>>(), [2]);
    let p = seal
        .prepare_stored_again(
            &lock,
            &keys,
            &l,
            &aside(&seal, &l).await,
            two,
            None,
        )
        .await
        .unwrap();
    seal.commit(&lock, &p).await.unwrap();
    let l = line(&seal).await;
    assert!(
        seal.to_store_again(&keys, &l, &aside(&seal, &l).await, &one)
            .await
            .unwrap()
            .is_empty()
    );
    let p = seal
        .prepare_tombstone(
            &lock,
            &keys,
            &l,
            &aside(&seal, &l).await,
            &EraseLeave::said_yes(&erase),
            &erase,
            &site(),
            one,
        )
        .await
        .unwrap();
    seal.commit(&lock, &p).await.unwrap();
    let l = line(&seal).await;
    seal.remove_erased_blobs(
        &lock,
        &self::keys(),
        &l,
        &trusted(),
        &[],
        Uploads::KeptHere,
        &[],
    )
    .await
    .unwrap();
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
    let keys = keys();
    let act = erase_of(agent(), versions.to_vec());
    let lock = seal.lock().await.unwrap();
    let l = on_top(seal).await;
    seal.erase_set_aside(
        &lock,
        &keys,
        &l,
        &trusted(),
        accepted,
        &EraseLeave::said_yes(&act),
        &act,
        &site(),
    )
    .await
    .unwrap();
    let aside = aside(seal, &l).await.go_on_without(accepted);
    for version in &Versions::of(&l).erase_order(versions) {
        let l = on_top(seal).await;
        let again = seal.to_store_again(&keys, &l, &aside, version).await;
        for h in again.unwrap() {
            let l = on_top(seal).await;
            let version = h.entry_hash;
            let p = seal
                .prepare_stored_again(&lock, &keys, &l, &aside, version, None)
                .await
                .unwrap();
            seal.commit(&lock, &p).await.unwrap();
        }
        let l = on_top(seal).await;
        let p = seal
            .prepare_tombstone(
                &lock,
                &keys,
                &l,
                &aside,
                &EraseLeave::said_yes(&act),
                &act,
                &site(),
                *version,
            )
            .await
            .unwrap();
        seal.commit(&lock, &p).await.unwrap();
    }
    // Agora takes them, for an agent it has anything of
    drop(lock);
    if !seal.sent().await.unwrap().is_empty() {
        send_all(seal).await;
    }
    let lock = seal.lock().await.unwrap();
    let l = on_top(seal).await;
    seal.remove_erased_blobs(
        &lock,
        &self::keys(),
        &l,
        &trusted(),
        accepted,
        Uploads::KeptHere,
        &[EraseLeave::said_yes(&act)],
    )
    .await
    .unwrap()
}

async fn send_all(seal: &AgentSeal) {
    for item in seal.outbox().await.unwrap() {
        seal.mark_sent(&item).await.unwrap();
    }
}

/// A newly signed act, with Agora's yes to it
fn yes(act: &SealedStateAct) -> (SealedStateAct, EraseLeave) {
    (act.clone(), EraseLeave::said_yes(act))
}

/// Every file under `dir` and what is in it
fn files(dir: &std::path::Path) -> BTreeMap<std::path::PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let path = e.unwrap().path();
        if path.is_dir() {
            out.extend(files(&path));
        } else {
            out.insert(path.clone(), std::fs::read(&path).unwrap());
        }
    }
    out
}

/// Agora took all that waits, while the test holds the lock
fn taken(seal: &AgentSeal) {
    let sent = seal.dir().join("sent");
    std::fs::create_dir_all(&sent).unwrap();
    for f in std::fs::read_dir(seal.dir().join("outbox")).unwrap() {
        let path = f.unwrap().path();
        if path.extension().is_some_and(|x| x == "json") {
            std::fs::rename(&path, sent.join(path.file_name().unwrap()))
                .unwrap();
        }
    }
}

/// The whole main line to the local head, sent or not, and also where a cut
/// rebase set some of it aside already
async fn on_top(seal: &AgentSeal) -> Vec<SignedStateEntry> {
    let mut all: Vec<SignedStateEntry> = Vec::new();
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
    seal.rebase_onto(&lock, &keys(), server, &state(n), &site())
        .await
        .unwrap();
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
    let server = &old[..4];
    let (two, copy) = (old[2].entry_hash(), old[5].entry.blob.clone());
    let sha = copy.unwrap().sha256;
    let bytes = seal.read_blob(&sha).await.unwrap();
    rebase(&seal, server, 3).await;
    // As a runner keeps what it set aside
    let lost = seal.dir().join("lost/20261230/blobs");
    std::fs::create_dir_all(&lost).unwrap();
    std::fs::write(lost.join(sha.to_hex()), &bytes).unwrap();
    let mut l = server.to_vec();
    l.extend(line(&seal).await);
    let lock = seal.lock().await.unwrap();
    let act = erase_of(agent(), vec![two]);
    let p = seal
        .prepare_tombstone(
            &lock,
            &keys,
            &l,
            &aside(&seal, &l).await,
            &EraseLeave::said_yes(&act),
            &act,
            &site(),
            two,
        )
        .await
        .unwrap();
    seal.commit(&lock, &p).await.unwrap();
    let mut l = server.to_vec();
    l.extend(line(&seal).await);
    taken(&seal);
    // A record that can't be read might be of a copy: nothing goes
    let broken = seal.dir().join("lost/20261230/INTENT");
    std::fs::write(&broken, "{").unwrap();
    assert!(matches!(
        seal.remove_erased_blobs(
            &lock,
            &self::keys(),
            &l,
            &trusted(),
            &[],
            Uploads::KeptHere,
            &[]
        )
        .await,
        Err(SealError::UnreadableRecord(_))
    ));
    assert!(seal.read_blob(&sha).await.is_ok());
    std::fs::remove_file(&broken).unwrap();
    let removed = seal
        .remove_erased_blobs(
            &lock,
            &self::keys(),
            &l,
            &trusted(),
            &[],
            Uploads::KeptHere,
            &[],
        )
        .await
        .unwrap();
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
    let keys = keys();
    let lock = seal.lock().await.unwrap();
    let head = seal.head().await.unwrap();
    let stuck = seal
        .rebase_onto(&lock, &keys, &server, &state(30), &site())
        .await;
    assert!(
        matches!(&stuck, Err(ReopenError::Stuck { version, .. })
            if version.seq == 3),
        "{stuck:?}"
    );
    assert_eq!(seal.head().await.unwrap(), head);
    for i in [1, 3] {
        let sha = server[i].entry.blob.as_ref().unwrap().sha256;
        let bytes = other.read_blob(&sha).await.unwrap();
        seal.put_back_blob(&lock, &server, &bytes).await.unwrap();
    }
    seal.rebase_onto(&lock, &keys, &server, &state(30), &site())
        .await
        .unwrap();
    let mut l = server.clone();
    l.extend(line(&seal).await);
    assert!(Versions::of(&l).is_erased(&one));
    taken(&seal);
    seal.remove_erased_blobs(
        &lock,
        &self::keys(),
        &l,
        &trusted(),
        &[],
        Uploads::KeptHere,
        &[],
    )
    .await
    .unwrap();
    let sha = server[1].entry.blob.as_ref().unwrap().sha256;
    assert!(seal.read_blob(&sha).await.is_err(), "erased again");
    assert_eq!(says(&seal, &l, server[3].entry_hash()).await, state(3));
}

/// A tombstone whose act nobody signed isn't written again: Agora would
/// refuse it, and everything after it would wait
#[tokio::test]
async fn a_rebase_checks_the_acts_it_writes_again() {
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
    let head = seal.head().await.unwrap();
    let lock = seal.lock().await.unwrap();
    let refused = seal
        .rebase_onto(&lock, &keys(), &server, &state(3), &site())
        .await
        .unwrap_err();
    assert!(refused.to_string().contains("signature"), "{refused}");
    assert_eq!(seal.head().await.unwrap(), head);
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

/// A set-aside version read through one to be erased: named, and the erase
/// refused, until it is stored again beside its line. It still opens then,
/// from its own line, whose rules hold (third review, C2)
#[tokio::test]
async fn an_erase_waits_until_set_aside_versions_are_dealt_with() {
    use StateEntryKind::{Deleted, Genesis, Reencoded, Snapshot};
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let (one, two) = two_set_aside(&seal).await;
    let keys = keys();
    let act = erase_of(agent(), vec![one]);
    let l = on_top(&seal).await;
    let lock = seal.lock().await.unwrap();
    let before = aside(&seal, &l).await;
    let depending = seal.set_aside_depending(&l, &before, &one);
    assert_eq!(depending.len(), 1);
    assert_eq!(depending[0].entry_hash, two);
    let refused = seal
        .prepare_tombstone(
            &lock,
            &keys,
            &l,
            &before,
            &EraseLeave::said_yes(&act),
            &act,
            &site(),
            one,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&refused, ReopenError::Seal(SealError::SetAside(h)) if *h == depending)
    );
    assert_eq!(
        refused.to_string(),
        "version 2 on a set-aside line would lose what it is read from: deal \
         with the set-aside lines first"
    );
    drop(lock);

    let head = seal.head().await.unwrap();
    {
        let lock = seal.lock().await.unwrap();
        let deal = async || {
            seal.erase_set_aside(
                &lock,
                &keys,
                &l,
                &trusted(),
                &[],
                &EraseLeave::said_yes(&act),
                &act,
                &site(),
            )
            .await
            .unwrap()
            .len()
        };
        assert_eq!(deal().await, 2);
        assert_eq!(deal().await, 0, "again: nothing is left to do");
    }
    assert_eq!(
        seal.head().await.unwrap(),
        head,
        "the main line is untouched"
    );
    assert_eq!(on_top(&seal).await, l);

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
        seal.open_version(&keys, side, &one).await,
        Err(OpenError::Erased(_))
    ));
    // Nothing of it is sent, and the sweep keeps it
    assert!(
        seal.outbox()
            .await
            .unwrap()
            .iter()
            .all(|i| { !side[2..].contains(&i.entry) })
    );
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
    {
        let lock = seal.lock().await.unwrap();
        let act = erase_of(agent(), vec![one]);
        let stuck = seal
            .erase_set_aside(
                &lock,
                &keys(),
                &l,
                &trusted(),
                &[],
                &EraseLeave::said_yes(&act),
                &act,
                &site(),
            )
            .await;
        assert!(
            matches!(&stuck, Err(ReopenError::Stuck { version, .. })
                if version.entry_hash == two),
            "{stuck:?}"
        );
        assert_eq!(aside(&seal, &l).await.lines()[0], side);
    }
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
    let l = on_top(&seal).await;
    let lock = seal.lock().await.unwrap();
    let act = erase_of(agent(), vec![one]);
    assert!(matches!(
        seal.erase_set_aside(
            &lock,
            &keys(),
            &l,
            &trusted(),
            &[],
            &EraseLeave::said_yes(&act),
            &act,
            &site()
        )
        .await,
        Err(ReopenError::Seal(SealError::Fork))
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
    {
        let lock = seal.lock().await.unwrap();
        let l = on_top(&seal).await;
        let act = erase_of(agent(), vec![one]);
        let none = aside(&seal, &l).await;
        assert!(none.lines().is_empty());
        let p = seal
            .prepare_tombstone(
                &lock,
                &keys(),
                &l,
                &none,
                &EraseLeave::said_yes(&act),
                &act,
                &site(),
                one,
            )
            .await
            .unwrap();
        seal.commit(&lock, &p).await.unwrap();
    }
    std::fs::rename(&away, &name).unwrap();
    let l = on_top(&seal).await;
    let sha = l[1].entry.blob.as_ref().unwrap().sha256;
    let lock = seal.lock().await.unwrap();
    let remove = async || {
        let l = on_top(&seal).await;
        seal.remove_erased_blobs(
            &lock,
            &self::keys(),
            &l,
            &trusted(),
            &[],
            Uploads::KeptHere,
            &[],
        )
        .await
        .unwrap()
    };
    taken(&seal);
    let removed = remove().await;
    assert_eq!((removed.blobs, removed.kept.len()), (0, 1));
    assert_eq!(removed.kept[0].blob, sha);
    assert_eq!(removed.kept[0].needed_by.entry_hash, two);
    // Another erase, of nothing on that line, deals with it all the same
    drop(removed);
    let act = erase_of(agent(), vec![one]);
    let written = seal
        .erase_set_aside(
            &lock,
            &keys(),
            &l,
            &trusted(),
            &[],
            &EraseLeave::said_yes(&act),
            &act,
            &site(),
        )
        .await
        .unwrap();
    assert_eq!(written.len(), 2);
    let removed = remove().await;
    assert!(removed.is_complete() && removed.blobs == 1, "{removed:?}");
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

/// A copy in a save that was never finished goes with the version
#[tokio::test]
async fn an_unfinished_copy_goes_too() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build_two(&seal).await;
    save(&seal, &state(3)).await;
    let l = on_top(&seal).await;
    let two = l[2].entry_hash();
    let sha = {
        let lock = seal.lock().await.unwrap();
        let p = seal
            .prepare_stored_again(
                &lock,
                &keys(),
                &l,
                &aside(&seal, &l).await,
                two,
                None,
            )
            .await
            .unwrap();
        p.item.entry.entry.blob.unwrap().sha256
    };
    assert!(seal.read_blob(&sha).await.is_ok());
    let removed = erase(&seal, &[two]).await;
    assert!(removed.is_complete(), "{removed:?}");
    assert_eq!(removed.blobs, 2);
    assert!(seal.read_blob(&sha).await.is_err());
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

async fn owed(seal: &AgentSeal) -> Result<HeadRef, ReopenError> {
    let lock = seal.lock().await.unwrap();
    let l = on_top(seal).await;
    seal.write_owed(&lock, &keys(), &l, &site()).await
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
        let head = owed(&seal).await.unwrap();
        let l = on_top(&seal).await;
        assert_eq!(l.last().unwrap().entry_hash(), head.entry_hash);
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
        assert_eq!(owed(&seal).await.unwrap(), head, "again: nothing to do");
        assert_eq!(on_top(&seal).await, l);
    }
}

/// Cut at every step, in each way a commit can be, and run again: the same
/// line in the end, but for what each run signs anew
#[tokio::test]
async fn the_owed_erases_can_be_cut_anywhere_and_run_again() {
    #[derive(Debug, Clone, Copy)]
    enum Cut {
        /// After an entry was committed
        Between,
        /// The next one prepared
        Prepared,
        /// The next one in the outbox, and the head not moved
        HeadNotMoved,
    }
    for committed in 0..=3 {
        for cut in [Cut::Between, Cut::Prepared, Cut::HeadNotMoved] {
            let dir = tempfile::tempdir().unwrap();
            let seal = AgentSeal::new(dir.path(), agent());
            let (_, b) = two_erases(&seal).await;
            owed(&seal).await.unwrap();
            let whole = on_top(&seal).await;
            assert_eq!(whole.len(), b.len() + 3);
            // Back to where it was cut
            let items = seal.outbox().await.unwrap();
            let outbox = seal.dir().join("outbox");
            let at = b.len() + committed;
            for (n, e) in whole.iter().enumerate().skip(at) {
                let ord = items.iter().find(|i| i.entry == *e).unwrap().ord;
                let json = outbox.join(format!("{ord:020}.json"));
                match cut {
                    Cut::HeadNotMoved if n == at => {}
                    Cut::Prepared if n == at => {
                        let tmp = outbox.join(format!("{ord:020}.tmp"));
                        std::fs::rename(json, tmp).unwrap();
                    }
                    _ => std::fs::remove_file(json).unwrap(),
                }
            }
            let done: Vec<_> = items
                .iter()
                .filter(|i| whole[..at].contains(&i.entry))
                .cloned()
                .collect();
            head_at(&seal, &done, &whole[at - 1]);

            let on_line = |l: Vec<SignedStateEntry>| {
                l.into_iter()
                    .map(|e| (e.entry.kind, e.entry.target))
                    .collect::<Vec<_>>()
            };
            owed(&seal)
                .await
                .unwrap_or_else(|e| panic!("{committed} {cut:?}: {e}"));
            let l = on_top(&seal).await;
            assert_eq!(l[..at], whole[..at], "{committed} {cut:?}");
            assert!(verify_chain(agent(), &l, &trusted()).intact);
            assert_eq!(
                on_line(l.clone()),
                on_line(whole.clone()),
                "{committed} {cut:?}"
            );
            let lock = seal.lock().await.unwrap();
            let removed = seal
                .remove_erased_blobs(
                    &lock,
                    &self::keys(),
                    &l,
                    &trusted(),
                    &[],
                    Uploads::KeptHere,
                    &[],
                )
                .await
                .unwrap();
            assert!(removed.is_complete(), "{committed} {cut:?}: {removed:?}");
            for (i, n) in [(3, 3), (4, 4)] {
                let v = l[i].entry_hash();
                assert_eq!(says(&seal, &l, v).await, state(n));
            }
        }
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
        matches!(&stuck, Err(ReopenError::Stuck { version, .. })
            if version.entry_hash == three),
        "{stuck:?}"
    );
    assert_eq!(on_top(&seal).await, b);
    std::fs::write(&path, bytes).unwrap();
    owed(&seal).await.unwrap();
    // A line that isn't the main one, and one that stops at the version
    let lock = seal.lock().await.unwrap();
    assert!(matches!(
        seal.write_owed(&lock, &keys(), &a, &site()).await,
        Err(ReopenError::Seal(SealError::NotTheLine))
    ));
    keep(&seal, &b[..3]);
    let newest = seal
        .write_owed(&lock, &keys(), &b[..3], &site())
        .await
        .unwrap_err();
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
    let lock = seal.lock().await.unwrap();
    let refused = seal
        .prepare_brought_back(&lock, &keys, &l, &forged, &site())
        .await
        .unwrap_err();
    assert!(refused.to_string().contains("signature"), "{refused}");
}

/// A rebase never drops a tombstone, whether it waited or Agora lost it with
/// a restored database: it is written again, and what depended on the erased
/// version is stored again before it, from the copies here
#[tokio::test]
async fn a_rebase_writes_the_tombstones_again() {
    for sent in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let seal = AgentSeal::new(dir.path(), agent());
        build(&seal).await;
        let keys = keys();
        let l = line(&seal).await;
        if sent {
            for item in seal.outbox().await.unwrap() {
                seal.mark_sent(&item).await.unwrap();
            }
        } else {
            for item in &seal.outbox().await.unwrap()[..4] {
                seal.mark_sent(item).await.unwrap();
            }
        }
        let lock = seal.lock().await.unwrap();
        assert_eq!(
            seal.remove_erased_blobs(
                &lock,
                &self::keys(),
                &l,
                &trusted(),
                &[],
                Uploads::KeptHere,
                &[]
            )
            .await
            .unwrap()
            .blobs,
            // Before Agora took it nothing goes
            usize::from(sent)
        );
        // Agora has 0 to 3: 1 isn't erased there, and 2 and 3 depend on it
        let server = &l[..4];
        assert_eq!(seal.owed_tombstones(server).await.unwrap(), l[7..]);
        let head = seal
            .rebase_onto(&lock, &keys, server, &state(2), &site())
            .await
            .unwrap();
        let mut now = server.to_vec();
        now.extend(line(&seal).await);
        assert_eq!(now.last().unwrap().entry_hash(), head.entry_hash);
        let report = verify_chain(agent(), &now, &TrustedKeys::new(agent_vk()));
        assert!(report.intact, "{:?}", report.problems);
        let one = l[1].entry_hash();
        assert!(Versions::of(&now).is_erased(&one));
        for i in [2, 3] {
            let version = l[i].entry_hash();
            let opened =
                seal.open_version(&keys, &now, &version).await.unwrap();
            assert_eq!(opened.state, state(i as u32));
        }
        // The operator's word, as it was signed
        let said = seal
            .open_tombstone(&keys, &now.last().unwrap().entry)
            .await
            .unwrap();
        said.signed().verify(&site()).unwrap();
        assert!(seal.owed_tombstones(&now).await.unwrap().is_empty());
        // The local state is still the head's
        assert_eq!(
            seal.head().await.unwrap().unwrap().plaintext_sha256,
            Some(crate::state::storage::plaintext_hash(&state(2)))
        );
    }
}

/// Agora refused the tombstone because its key was revoked: the operator
/// signs again, and the same erase goes on under the new act
#[tokio::test]
async fn an_erase_signed_again_replaces_the_act_that_waited() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build(&seal).await;
    let keys = keys();
    let l = line(&seal).await;
    // Agora has everything but the tombstone
    for item in &seal.outbox().await.unwrap()[..7] {
        seal.mark_sent(item).await.unwrap();
    }
    let lock = seal.lock().await.unwrap();
    seal.remove_erased_blobs(
        &lock,
        &self::keys(),
        &l,
        &trusted(),
        &[],
        Uploads::KeptHere,
        &[],
    )
    .await
    .unwrap();
    let one = l[1].entry_hash();
    let deed = Deed::Erase {
        versions: vec![one],
    };
    let new = by_key(agent(), deed, "Signed again: the key was replaced.");
    let mut forged = new.clone();
    forged.signed.act.signed_at += 1;
    let head = seal.head().await.unwrap();
    let refused = seal
        .rebase_with_acts(
            &lock,
            &keys,
            &l[..7],
            &state(2),
            &[yes(&forged)],
            &site(),
        )
        .await;
    assert!(refused.is_err());
    assert_eq!(seal.head().await.unwrap(), head);
    seal.rebase_with_acts(
        &lock,
        &keys,
        &l[..7],
        &state(2),
        &[yes(&new)],
        &site(),
    )
    .await
    .unwrap();
    let mut now = l[..7].to_vec();
    now.extend(line(&seal).await);
    let report = verify_chain(agent(), &now, &TrustedKeys::new(agent_vk()));
    assert!(report.intact, "{:?}", report.problems);
    assert!(Versions::of(&now).is_erased(&one));
    let last = &now.last().unwrap().entry;
    assert_eq!(seal.open_tombstone(&keys, last).await.unwrap(), new);
    // The act it replaced is still recorded here. Another rebase keeps to the
    // last one
    seal.rebase_onto(&lock, &keys, &l[..7], &state(2), &site())
        .await
        .unwrap();
    let last = line(&seal).await.pop().unwrap().entry;
    assert_eq!(seal.open_tombstone(&keys, &last).await.unwrap(), new);
}

/// Where a tombstone can't be written again, the rebase is refused and
/// nothing has changed
#[tokio::test]
async fn a_rebase_that_would_drop_a_tombstone_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build(&seal).await;
    let keys = keys();
    let l = line(&seal).await;
    let sha = l[7].entry.blob.as_ref().unwrap().sha256;
    std::fs::remove_file(seal.dir().join("blobs").join(sha.to_hex())).unwrap();
    let head = seal.head().await.unwrap();
    let lock = seal.lock().await.unwrap();
    let refused = seal
        .rebase_onto(&lock, &keys, &l[..4], &state(2), &site())
        .await;
    assert!(matches!(refused, Err(ReopenError::Open(_))), "{refused:?}");
    assert_eq!(seal.head().await.unwrap(), head);
    assert_eq!(line(&seal).await, l);
}
