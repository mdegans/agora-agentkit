//! A line over two generations of the state key. Each test ends with what an
//! agent that holds only one of them is told

use super::*;
use crate::state::keyring::GenerationNotHeld;
use crate::state::storage::{AdoptError, Adopted, MarkedLocal};

/// genesis 0, versions 1 (whole) and 2 (a difference) under generation 0; 3
/// (whole) and 4 (a difference against 3) under generation 1, which is current
/// from there on
async fn two_generations(seal: &AgentSeal) -> Vec<SignedStateEntry> {
    hold(&[0]);
    build_two(seal).await;
    hold(&[0, 1]);
    save(seal, &state(3)).await;
    save(seal, &state(4)).await;
    line(seal).await
}

fn generations(l: &[SignedStateEntry]) -> Vec<u32> {
    l.iter().map(|e| e.entry.key_gen).collect()
}

async fn opens(
    seal: &AgentSeal,
    l: &[SignedStateEntry],
    i: usize,
) -> Result<serde_json::Value, OpenError> {
    let version = l[i].entry_hash();
    Ok(seal.open_version(&keys(), l, &version).await?.state)
}

fn not_held(key_gen: u32, held: u32) -> GenerationNotHeld {
    GenerationNotHeld {
        key_gen,
        held: vec![held],
    }
}

/// Every version opens with its own key. A new generation's first save stands
/// on its own: nothing of it needs an older key
#[tokio::test]
async fn a_history_opens_by_each_versions_own_key() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let l = two_generations(&seal).await;
    assert_eq!(generations(&l), [0, 0, 0, 1, 1]);
    let encoding = |i: usize| l[i].entry.blob.as_ref().unwrap().encoding;
    let base = l[1].entry_hash();
    assert_eq!(encoding(2), BlobEncoding::Delta { base });
    assert_eq!(encoding(3), BlobEncoding::Keyframe);
    let base = l[3].entry_hash();
    assert_eq!(encoding(4), BlobEncoding::Delta { base });
    let report = verify_chain(agent(), &l, &trusted());
    assert!(report.intact, "{:?}", report.problems);

    for i in 1..=4 {
        assert_eq!(opens(&seal, &l, i).await.unwrap(), state(i as u32));
    }
    assert!(seal.open_origin(&keys(), &l[0].entry).await.is_ok());
    // One that is held and not current opens as well
    hold(&[1, 0]);
    assert_eq!(opens(&seal, &l, 4).await.unwrap(), state(4));

    for (held, lacks, opened) in [(0, 1, [1, 2]), (1, 0, [3, 4])] {
        hold(&[held]);
        for i in 1..=4 {
            let read = opens(&seal, &l, i).await;
            if opened.contains(&i) {
                assert_eq!(read.unwrap(), state(i as u32));
                continue;
            }
            let Err(OpenError::KeyGen(why)) = read else {
                panic!("{i} with {held}: {read:?}");
            };
            assert_eq!(why, not_held(lacks, held));
        }
    }
}

/// Erasing an old version stores what was read through it again, and writes
/// its tombstone, under the current key. A tombstone from before still says
/// why, and the content of both is gone
#[tokio::test]
async fn erases_and_their_tombstones_span_generations() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    hold(&[0]);
    build_two(&seal).await;
    save(&seal, &state(3)).await;
    let l = line(&seal).await;
    erase(&seal, &[l[2].entry_hash()]).await;
    hold(&[0, 1]);
    save(&seal, &state(4)).await;
    let l = line(&seal).await;
    assert_eq!(generations(&l), [0, 0, 0, 0, 0, 1]);

    let removed = erase(&seal, &[l[1].entry_hash()]).await;
    assert!(removed.is_complete(), "{removed:?}");
    let l = line(&seal).await;
    // 3 stored again as 6, then 1's tombstone
    assert_eq!(generations(&l), [0, 0, 0, 0, 0, 1, 1, 1]);
    assert_eq!(l[6].entry.target, Some(l[3].entry_hash()));
    for (gone, tombstone) in [(1, 7), (2, 4)] {
        let Err(OpenError::Erased(at)) = opens(&seal, &l, gone).await else {
            panic!("{gone} was erased");
        };
        assert_eq!(at.seq, tombstone as u64);
        let said = seal.open_tombstone(&keys(), &l[tombstone].entry).await;
        said.unwrap().signed().verify(&site()).unwrap();
        let sha = l[gone].entry.blob.as_ref().unwrap().sha256;
        assert!(seal.read_blob(&sha).await.is_err());
    }
    assert_eq!(opens(&seal, &l, 3).await.unwrap(), state(3));
    assert_eq!(opens(&seal, &l, 5).await.unwrap(), state(4));
    assert!(verify_chain(agent(), &l, &trusted()).intact);

    hold(&[1]);
    let why = seal.open_tombstone(&keys(), &l[4].entry).await.unwrap_err();
    assert!(
        matches!(&why, OpenError::KeyGen(g) if *g == not_held(0, 1)),
        "{why}"
    );
}

/// An erase that would have to read what isn't held is refused before anything
/// is written
#[tokio::test]
async fn an_erase_without_the_older_key_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let l = two_generations(&seal).await;
    let before = files(seal.dir());
    hold(&[1]);
    let act = erase_of(agent(), vec![l[1].entry_hash()]);
    let refused = run(&seal, None, Erase::By(&act), &[]).await;
    assert!(refused.is_err(), "{refused:?}");
    let after = files(seal.dir());
    for (path, bytes) in &before {
        assert_eq!(after.get(path), Some(bytes), "{}", path.display());
    }
    hold(&[0, 1]);
    for i in 1..=4 {
        assert_eq!(opens(&seal, &l, i).await.unwrap(), state(i as u32));
    }
}

/// An old version brought back is sealed with the current key
#[tokio::test]
async fn an_older_generations_version_is_brought_back() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let l = two_generations(&seal).await;
    let deed = Deed::BringBack {
        version: l[2].entry_hash(),
        after: l[4].entry_hash(),
    };
    store(&seal).save_marked(agent(), state(4)).await.unwrap();
    let act = by_key(agent(), deed, "It was better.");
    back_by(&seal, None, &act).await.unwrap();
    assert_eq!(local(&seal).await, state(2));
    let l = line(&seal).await;
    assert_eq!(generations(&l), [0, 0, 0, 1, 1, 1]);
    assert_eq!(opens(&seal, &l, 5).await.unwrap(), state(2));
    let back = l[5].entry_hash();
    let same = seal.check_brought_back(&keys(), &l, &back).await;
    assert!(same.unwrap());
}

/// A lost `head.json` is rebuilt whichever generation the newest state is of,
/// and a save goes on from there with the current key
#[tokio::test]
async fn agoras_head_is_adopted_in_either_generation() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let l = two_generations(&seal).await;
    let agora = Agora::of(&seal).await;
    for (upto, held, lacks) in [(3, 1, 0), (5, 0, 1)] {
        let newest = state(upto as u32 - 1);
        let fresh = tempfile::tempdir().unwrap();
        let other = AgentSeal::new(fresh.path(), agent());
        let adopt = async |keys: &SealKeys| {
            let lock = other.lock().await.unwrap();
            let fetch = async |sha| match agora.blob(&sha).await {
                Ok(Some(bytes)) => Ok(bytes),
                _ => Err("no such blob".into()),
            };
            other
                .adopt_server_head(
                    &lock,
                    &l[..upto],
                    &trusted(),
                    keys,
                    Some(&newest),
                    fetch,
                )
                .await
        };
        hold(&[held]);
        let refused = adopt(&keys()).await.unwrap_err();
        assert!(
            matches!(&refused, AdoptError::Open(OpenError::KeyGen(g))
                if *g == not_held(lacks, held)),
            "{refused}"
        );
        assert!(other.head().await.unwrap().is_none());

        hold(&[0, 1]);
        let adopted = adopt(&keys()).await.unwrap();
        assert!(matches!(adopted, Adopted::Intact(_)), "{adopted:?}");
        save(&other, &state(9)).await;
        let item = other.outbox().await.unwrap().pop().unwrap();
        assert_eq!(item.entry.entry.key_gen, 1);
        let key = item.keyframe_after.unwrap().entry.key_gen;
        assert_eq!(key, 1);
    }
}
