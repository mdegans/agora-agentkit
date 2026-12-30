//! A whole line with every kind of entry, sealed once and kept in
//! `vectors/state_acts/v1.json`: the bytes a stored history has

use super::*;
use crate::crypto::VerifyingKey;
use crate::state::codec::KeyframePolicy;
use crate::state::crypto::StateKey;
use crate::state::storage::{
    AgentSeal, KeyframeRef, OpenError, OutboxItem, ReopenError, SealError,
    SealKeys,
};
use crate::state::verify::{TrustedKeys, verify_chain};
use crate::state::versions::Versions;
use crate::state::{GenesisClass, GenesisOrigin, SignedStateEntry};
use chrono::{DateTime, Utc};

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
        .prepare_stored_again(&lock, &keys, &l, h(&l, 2), None)
        .await
        .unwrap();
    seal.commit(&lock, &p).await.unwrap();
    let base = KeyframeRef {
        entry: p.item.entry.entry.clone(),
        deltas: 0,
    };
    let l = line(seal).await;
    let p = seal
        .prepare_stored_again(&lock, &keys, &l, h(&l, 3), Some(&base))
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
        .prepare_tombstone(&lock, &keys, &l, &erase, &site(), h(&l, 1))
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
    let trusted = TrustedKeys::new(agent_vk());
    let report = verify_chain(agent(), &l, &trusted);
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
    assert_eq!(seal.remove_erased_blobs(&lock, &l).await.unwrap(), 1);
    assert_eq!(seal.remove_erased_blobs(&lock, &l).await.unwrap(), 0);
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
    assert!(verify_chain(agent(), &l, &trusted).intact);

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
            .prepare_stored_again(&lock, &keys, &l, l[2].entry_hash(), None)
            .await
            .unwrap();
        seal.commit(&lock, &p).await.unwrap();
        let l = line(&seal).await;
        let one = l[1].entry_hash();
        let act = erase_of(agent(), vec![one]);
        let p = seal
            .prepare_tombstone(&lock, &keys, &l, &act, &site(), one)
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

#[cfg(feature = "p256")]
#[tokio::test]
#[ignore = "recorded once, for agentkit 0.209.0; never rerun once released"]
async fn record() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build(&seal).await;
    let lock = seal.lock().await.unwrap();
    let l = line(&seal).await;
    assert_eq!(seal.remove_erased_blobs(&lock, &l).await.unwrap(), 1);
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
        .prepare_stored_again(&lock, &keys, &l, l[3].entry_hash(), None)
        .await
        .unwrap();
    seal.commit(&lock, &p).await.unwrap();
    let l = line(&seal).await;
    let erase = erase_of(agent(), vec![one, two]);
    let refused = seal
        .prepare_tombstone(&lock, &keys, &l, &erase, &site(), one)
        .await
        .unwrap_err();
    assert!(
        matches!(
            refused,
            ReopenError::Seal(SealError::NotTheSame { seq: 2, again: 4 })
        ),
        "{refused}"
    );
    // The way out: 2 goes as well
    for version in [two, one] {
        let l = line(&seal).await;
        let p = seal
            .prepare_tombstone(&lock, &keys, &l, &erase, &site(), version)
            .await
            .unwrap();
        seal.commit(&lock, &p).await.unwrap();
    }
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
                seal.mark_sent(item.ord).await.unwrap();
            }
        } else {
            for item in &seal.outbox().await.unwrap()[..4] {
                seal.mark_sent(item.ord).await.unwrap();
            }
        }
        let lock = seal.lock().await.unwrap();
        assert_eq!(seal.remove_erased_blobs(&lock, &l).await.unwrap(), 1);
        // Agora has 0 to 3: 1 isn't erased there, and 2 and 3 depend on it
        let server = &l[..4];
        assert_eq!(seal.owed_tombstones(server).await.unwrap(), l[7..]);
        let head = seal
            .rebase_onto(&lock, &keys, server, &state(2))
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
        seal.mark_sent(item.ord).await.unwrap();
    }
    let lock = seal.lock().await.unwrap();
    seal.remove_erased_blobs(&lock, &l).await.unwrap();
    let one = l[1].entry_hash();
    let deed = Deed::Erase {
        versions: vec![one],
    };
    let new = by_key(agent(), deed, "Signed again: the key was replaced.");
    let mut forged = new.clone();
    forged.signed.act.signed_at += 1;
    let head = seal.head().await.unwrap();
    let refused = seal
        .rebase_with_acts(&lock, &keys, &l[..7], &state(2), &[forged], &site())
        .await;
    assert!(refused.is_err());
    assert_eq!(seal.head().await.unwrap(), head);
    seal.rebase_with_acts(
        &lock,
        &keys,
        &l[..7],
        &state(2),
        std::slice::from_ref(&new),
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
    let refused = seal.rebase_onto(&lock, &keys, &l[..4], &state(2)).await;
    assert!(matches!(refused, Err(ReopenError::Open(_))), "{refused:?}");
    assert_eq!(seal.head().await.unwrap(), head);
    assert_eq!(line(&seal).await, l);
}
