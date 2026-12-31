//! What the review of `state/erase-commands` found (E1 to E5), and histories
//! drawn at random

use std::collections::HashSet;

use super::*;
use crate::state::storage::EraseCheck;

fn whole() -> KeyframePolicy {
    KeyframePolicy {
        max_chain: 0,
        ..KeyframePolicy::default()
    }
}

async fn save_whole(seal: &AgentSeal, n: u32) {
    let kind = StateEntryKind::Snapshot;
    seal.append_state(&keys(), &whole(), kind, &state(n), at())
        .await
        .unwrap();
}

async fn anywhere(
    seal: &AgentSeal,
    version: &Sha256Hex,
) -> Result<serde_json::Value, OpenError> {
    let l = on_top(seal).await;
    let aside = aside(seal, &l).await;
    seal.open_anywhere(&keys(), &l, &aside, version)
        .await
        .map(|o| o.state)
}

async fn check(seal: &AgentSeal, versions: &[Sha256Hex]) -> EraseCheck {
    let l = on_top(seal).await;
    seal.check_erase(
        &keys(),
        &l,
        &trusted(),
        &[],
        Uploads::KeptHere,
        &[],
        versions,
    )
    .await
    .unwrap()
}

fn sha(e: &SignedStateEntry) -> Sha256Hex {
    e.entry.blob.as_ref().unwrap().sha256
}

fn here(seal: &AgentSeal, e: &SignedStateEntry) -> bool {
    seal.dir().join("blobs").join(sha(e).to_hex()).exists()
}

/// 2 and 3, differences against 1, on a line set aside before 1 was erased,
/// which needed nothing there: the main line had them, and stored them again.
/// After a rebase past them that line still hangs on 1, and another has the
/// copies: no later erase is stopped by it (E1)
#[tokio::test]
async fn a_version_another_line_reads_stops_no_erase() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build_two(&seal).await;
    save(&seal, &state(3)).await;
    send_all(&seal).await;
    save_whole(&seal, 4).await;
    let old = on_top(&seal).await;
    let h = |i: usize| old[i].entry_hash();
    rebase(&seal, &old[..4], 5).await;
    erase(&seal, &[h(1)]).await;
    let l = on_top(&seal).await;
    let first = aside(&seal, &l).await;
    assert_eq!(first.lines().len(), 1);
    assert_eq!(first.lines()[0], old, "nothing was needed there");
    rebase(&seal, &old[..2], 6).await;
    save(&seal, &state(7)).await;
    let l = on_top(&seal).await;
    let unrelated = l[2].entry_hash();
    let now = aside(&seal, &l).await;
    assert_eq!(now.lines().len(), 2);
    assert!(seal.set_aside_depending(&l, &now, &h(1)).is_empty());
    let removed = erase(&seal, &[unrelated]).await;
    assert!(removed.is_complete(), "{removed:?}");
    for (i, n) in [(2, 2), (3, 3), (4, 4)] {
        assert_eq!(anywhere(&seal, &h(i)).await.unwrap(), state(n));
    }
    let checked = check(&seal, &[unrelated]).await;
    assert!(checked.is_done(), "{checked:?}");
    assert!(checked.not_here.is_empty());
}

/// Each line reads a version through another one that is to go: neither
/// excuses the other
#[tokio::test]
async fn two_lines_that_both_lose_a_version_excuse_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build_two(&seal).await;
    save(&seal, &state(3)).await;
    send_all(&seal).await;
    let old = on_top(&seal).await;
    let h = |i: usize| old[i].entry_hash();
    // Line A: 2 and 3 against 1. Line B: 1 erased, 2 and 3 copied, 3 against
    // the copy of 2
    let lock = seal.lock().await.unwrap();
    let keys = keys();
    let mut base = None;
    for i in [2, 3] {
        let l = on_top(&seal).await;
        let none = aside(&seal, &l).await;
        let p = seal
            .prepare_stored_again(&lock, &keys, &l, &none, h(i), base.as_ref())
            .await
            .unwrap();
        seal.commit(&lock, &p).await.unwrap();
        base.get_or_insert(KeyframeRef {
            entry: p.item.entry.entry.clone(),
            deltas: 0,
        });
    }
    let act = erase_of(agent(), vec![h(1)]);
    let l = on_top(&seal).await;
    let none = aside(&seal, &l).await;
    let p = seal
        .prepare_tombstone(
            &lock,
            &keys,
            &l,
            &none,
            &EraseLeave::said_yes(&act),
            &act,
            &site(),
            h(1),
        )
        .await
        .unwrap();
    seal.commit(&lock, &p).await.unwrap();
    let b = on_top(&seal).await;
    drop(lock);
    rebase(&seal, &old[..2], 6).await;
    save(&seal, &state(7)).await;
    let l = on_top(&seal).await;
    // 2 goes, and 3 was read through its copy on the only line that reads it
    let now = aside(&seal, &l).await;
    assert_eq!(now.lines(), [b]);
    let depending = seal.set_aside_depending(&l, &now, &h(2));
    assert_eq!(depending.len(), 1);
    assert_eq!(depending[0].entry_hash, h(3));
    let removed = erase(&seal, &[h(2)]).await;
    assert!(removed.is_complete(), "{removed:?}");
    assert_eq!(anywhere(&seal, &h(3)).await.unwrap(), state(3));
    assert!(matches!(
        anywhere(&seal, &h(2)).await,
        Err(OpenError::Erased(_))
    ));
}

/// Store `again` again, the first whole and the others against it, then erase
/// 1, on the main line
async fn erase_one_against(seal: &AgentSeal, again: &[Sha256Hex]) {
    let lock = seal.lock().await.unwrap();
    let keys = keys();
    let mut base: Option<KeyframeRef> = None;
    for version in again {
        let l = on_top(seal).await;
        let lines = aside(seal, &l).await;
        let p = seal
            .prepare_stored_again(
                &lock,
                &keys,
                &l,
                &lines,
                *version,
                base.as_ref(),
            )
            .await
            .unwrap();
        seal.commit(&lock, &p).await.unwrap();
        base.get_or_insert(KeyframeRef {
            entry: p.item.entry.entry.clone(),
            deltas: 0,
        });
    }
    let l = on_top(seal).await;
    let one = l[1].entry_hash();
    let act = erase_of(agent(), vec![one]);
    let lines = aside(seal, &l).await;
    let p = seal
        .prepare_tombstone(
            &lock,
            &keys,
            &l,
            &lines,
            &EraseLeave::said_yes(&act),
            &act,
            &site(),
            one,
        )
        .await
        .unwrap();
    seal.commit(&lock, &p).await.unwrap();
}

/// 3 is read through 2 on one set-aside line and through 4 on another. An act
/// that names both leaves it on neither unless it is stored again: they don't
/// excuse each other. Where a line's own copy is damaged, it is read from the
/// other's
#[tokio::test]
async fn what_an_act_names_is_no_excuse_for_another_line() {
    for damaged in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let seal = AgentSeal::new(dir.path(), agent());
        build_two(&seal).await;
        save(&seal, &state(3)).await;
        save_whole(&seal, 4).await;
        let old = on_top(&seal).await;
        let h = |i: usize| old[i].entry_hash();
        erase_one_against(&seal, &[h(2), h(3)]).await;
        let b = on_top(&seal).await;
        keep(&seal, &old);
        erase_one_against(&seal, &[h(4), h(3), h(2)]).await;
        let c = on_top(&seal).await;
        keep(&seal, &old[..2]);
        save_whole(&seal, 5).await;
        owed(&seal).await.unwrap();
        save_whole(&seal, 6).await;
        let through = |l: &[SignedStateEntry]| {
            let versions = Versions::of(l);
            let copy = *versions.copy_of(&h(3)).unwrap();
            let by = l
                .iter()
                .find(|e| Some(e.entry_hash()) == copy.base)
                .unwrap();
            (by.entry.target.unwrap(), copy.blob.unwrap())
        };
        assert_eq!((through(&b).0, through(&c).0), (h(2), h(4)));
        if damaged {
            let blob = seal.dir().join("blobs").join(through(&c).1.to_hex());
            std::fs::remove_file(blob).unwrap();
        }
        let removed = erase(&seal, &[h(2), h(4)]).await;
        assert!(removed.is_complete(), "{removed:?}");
        assert_eq!(anywhere(&seal, &h(3)).await.unwrap(), state(3));
        for i in [2, 4] {
            assert!(matches!(
                anywhere(&seal, &h(i)).await,
                Err(OpenError::Erased(_))
            ));
        }
    }
}

/// The same where the main line has both versions the act names, so that
/// nothing but the version they hold up asks for a tombstone beside a line
#[tokio::test]
async fn what_an_act_names_is_no_excuse_where_the_main_line_has_it() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build_two(&seal).await;
    save_whole(&seal, 3).await;
    let shared = on_top(&seal).await;
    // Against 1 once more
    let mut head = seal.head().await.unwrap().unwrap();
    head.keyframe = Some(KeyframeRef {
        entry: shared[1].entry.clone(),
        deltas: 1,
    });
    std::fs::write(
        seal.dir().join("head.json"),
        serde_json::to_vec(&head).unwrap(),
    )
    .unwrap();
    save(&seal, &state(4)).await;
    let old = on_top(&seal).await;
    let h = |i: usize| old[i].entry_hash();
    let base = old[4].entry.blob.as_ref().unwrap().encoding.base();
    assert_eq!(base, Some(h(1)));
    erase_one_against(&seal, &[h(2), h(4)]).await;
    keep(&seal, &old);
    erase_one_against(&seal, &[h(3), h(4), h(2)]).await;
    keep(&seal, &shared);
    save_whole(&seal, 5).await;
    let l = on_top(&seal).await;
    let lines = aside(&seal, &l).await;
    assert_eq!(lines.lines().len(), 2);
    let removed = erase(&seal, &[h(2), h(3)]).await;
    assert!(removed.kept.is_empty(), "{removed:?}");
    assert_eq!(anywhere(&seal, &h(4)).await.unwrap(), state(4));
}

/// The current state written after a set-aside line is the main line's own
/// state again. Erased there later, it is still on that line, and nothing is
/// done until that goes too (E2)
#[tokio::test]
async fn the_same_state_elsewhere_is_reported_until_it_goes_too() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let (_, two) = two_set_aside(&seal).await;
    assert!(erase(&seal, &[two]).await.is_complete());
    let l = on_top(&seal).await;
    let current = l.last().unwrap().entry_hash();
    save(&seal, &state(10)).await;
    let l = on_top(&seal).await;
    let lines = aside(&seal, &l).await;
    let copy = lines.lines()[0][3].entry_hash();
    // Known before the operator signs
    let same = seal
        .same_state(&self::keys(), &l, &lines, &[current])
        .await
        .unwrap();
    assert_eq!(
        same.iter().map(|v| v.entry_hash).collect::<Vec<_>>(),
        [copy]
    );
    assert!(
        seal.same_state(&self::keys(), &l, &lines, &[current, copy])
            .await
            .unwrap()
            .is_empty()
    );
    let removed = erase(&seal, &[current]).await;
    assert_eq!(removed.same_state, same);
    assert!(!removed.is_complete());
    assert!(!check(&seal, &[current]).await.is_done());
    assert_eq!(anywhere(&seal, &copy).await.unwrap(), state(9));
    // The way on: that one too
    let removed = erase(&seal, &[copy]).await;
    assert!(removed.is_complete(), "{removed:?}");
    assert!(check(&seal, &[current, copy]).await.is_done());
    assert!(matches!(
        anywhere(&seal, &copy).await,
        Err(OpenError::Erased(_))
    ));
}

/// On the main line as well: the same state saved twice
#[tokio::test]
async fn a_state_saved_twice_is_erased_twice() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build_two(&seal).await;
    save(&seal, &state(3)).await;
    save(&seal, &state(2)).await;
    save(&seal, &state(5)).await;
    let l = on_top(&seal).await;
    let removed = erase(&seal, &[l[2].entry_hash()]).await;
    assert_eq!(removed.same_state.len(), 1);
    assert_eq!(removed.same_state[0].seq, 4);
    assert!(!removed.is_complete());
    let removed = erase(&seal, &[l[4].entry_hash()]).await;
    assert!(removed.is_complete(), "{removed:?}");
}

/// The agent still has the state: erasing an older version of the same is
/// refused before anything is written
#[tokio::test]
async fn a_state_the_agent_still_has_is_not_erased() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let (_, two) = two_set_aside(&seal).await;
    save(&seal, &state(2)).await;
    let l = on_top(&seal).await;
    let before = aside(&seal, &l).await.lines().to_vec();
    let lock = seal.lock().await.unwrap();
    let act = erase_of(agent(), vec![two]);
    let refused = seal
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
    assert!(matches!(
        refused,
        Err(ReopenError::Seal(SealError::StillCurrent(v)))
            if v.entry_hash == two
    ));
    assert_eq!(aside(&seal, &l).await.lines(), before);
}

/// What the operator's brought-back state leaves after a set-aside line is
/// the state alone, not the act beside it, and is known as the same
#[tokio::test]
async fn a_brought_back_state_is_written_after_a_line_as_a_state() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let (one, two) = two_set_aside(&seal).await;
    {
        let lock = seal.lock().await.unwrap();
        let l = on_top(&seal).await;
        let after = l.last().unwrap().entry_hash();
        let deed = Deed::BringBack {
            version: one,
            after,
        };
        let act = by_key(agent(), deed, "It was better.");
        let (p, _) = seal
            .prepare_brought_back(&lock, &keys(), &l, &act, &site())
            .await
            .unwrap();
        seal.commit(&lock, &p).await.unwrap();
    }
    erase(&seal, &[two]).await;
    let l = on_top(&seal).await;
    let lines = aside(&seal, &l).await;
    let side = &lines.lines()[0];
    let copy = side[3].entry_hash();
    let opened = seal.open_version(&keys(), side, &copy).await.unwrap();
    assert_eq!(opened.state, state(1));
    assert!(opened.brought_back.is_none());
    // Not even sealed beside it, where nobody would look
    let sealed = seal.read_blob(&sha(&side[3])).await.unwrap();
    let key = keys().state_key;
    let compressed =
        crate::state::crypto::open_entry_blob(&key, &side[3].entry, &sealed)
            .unwrap();
    let text = crate::state::codec::decompress(&compressed, None).unwrap();
    assert!(!String::from_utf8_lossy(&text).contains("It was better."));
    let newest = l.last().unwrap().entry_hash();
    let same = seal
        .same_state(&self::keys(), &l, &lines, &[one])
        .await
        .unwrap();
    let same: HashSet<_> = same.iter().map(|v| v.entry_hash).collect();
    assert_eq!(same, HashSet::from([copy, newest]));
}

/// A line that doesn't verify stops the erase before anything is written,
/// until the operator goes on without it (E3)
#[tokio::test]
async fn an_erase_waits_for_records_that_do_not_verify() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let (one, two) = two_set_aside(&seal).await;
    let file = std::fs::read_dir(seal.dir().join("outbox"))
        .unwrap()
        .map(|f| f.unwrap().path())
        .find(|p| p.extension().is_some_and(|x| x == "displaced"))
        .unwrap();
    let mut item: OutboxItem =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    let bad = item
        .entry
        .entry
        .clone()
        .sign(&signing_key_from_bytes(&[7; 32]));
    item.entry = bad;
    std::fs::write(&file, serde_json::to_vec(&item).unwrap()).unwrap();
    let l = on_top(&seal).await;
    let lock = seal.lock().await.unwrap();
    let act = erase_of(agent(), vec![one]);
    let lines = aside(&seal, &l).await;
    let bad = lines.not_believed().to_vec();
    assert_eq!(bad.len(), 1);
    assert_eq!(bad[0].entry_hash, two);
    let keys = keys();
    let beside = async |accepted: &[HeadRef]| {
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
    };
    let refused = beside(&[]).await.unwrap_err();
    assert!(
        matches!(&refused, ReopenError::Seal(SealError::NotBelieved(h)) if *h == bad)
    );
    assert!(
        refused.to_string().contains("the first at seq 2"),
        "{refused}"
    );
    let other = HeadRef { seq: 3, ..bad[0] };
    assert!(beside(&[other]).await.is_err(), "only the ones named");
    let refused = seal
        .prepare_tombstone(
            &lock,
            &keys,
            &l,
            &lines,
            &EraseLeave::said_yes(&act),
            &act,
            &site(),
            one,
        )
        .await;
    assert!(matches!(
        refused,
        Err(ReopenError::Seal(SealError::NotBelieved(_)))
    ));
    assert_eq!(on_top(&seal).await, l);
    // The operator goes on
    assert!(beside(&bad).await.unwrap().is_empty());
    let lines = lines.go_on_without(&bad);
    assert_eq!(
        (lines.accepted(), lines.not_believed().len()),
        (&bad[..], 0)
    );
    let p = seal
        .prepare_tombstone(
            &lock,
            &keys,
            &l,
            &lines,
            &EraseLeave::said_yes(&act),
            &act,
            &site(),
            one,
        )
        .await
        .unwrap();
    seal.commit(&lock, &p).await.unwrap();
    let l = on_top(&seal).await;
    taken(&seal);
    let removed = seal
        .remove_erased_blobs(
            &lock,
            &self::keys(),
            &l,
            &trusted(),
            &bad,
            Uploads::KeptHere,
            &[],
        )
        .await
        .unwrap();
    assert_eq!((removed.blobs, &removed.accepted), (1, &bad));
    assert!(removed.is_complete());
    // Asked without the operator's word, it says so again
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
    assert_eq!(removed.not_believed, bad);
    assert!(!removed.is_complete());
}

/// Each after those read through it, whatever order they are named in
#[tokio::test]
async fn an_erase_is_ordered_by_what_is_read_through_what() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build_two(&seal).await;
    save(&seal, &state(3)).await;
    save(&seal, &state(4)).await;
    let l = on_top(&seal).await;
    let h = |i: usize| l[i].entry_hash();
    let versions = Versions::of(&l);
    for named in [[h(1), h(2), h(3)], [h(3), h(1), h(2)], [h(2), h(3), h(1)]] {
        assert_eq!(versions.erase_order(&named), [h(2), h(3), h(1)]);
    }
    let mixed = [h(1), Sha256Hex::from([1; 32]), h(2), h(1)];
    assert_eq!(versions.erase_order(&mixed), [h(2), h(1)]);
    // Only 4 is stored again, once
    let removed = erase(&seal, &[h(1), h(2), h(3)]).await;
    assert!(removed.is_complete(), "{removed:?}");
    let now = on_top(&seal).await;
    let again = StateEntryKind::Reencoded;
    assert_eq!(kinds(&now).iter().filter(|k| **k == again).count(), 1);
    assert!(versions_erased(&now, &[h(1), h(2), h(3)]));
    assert!(Versions::of(&now).erase_order(&[h(1)]).is_empty());
}

fn versions_erased(l: &[SignedStateEntry], all: &[Sha256Hex]) -> bool {
    let versions = Versions::of(l);
    all.iter().all(|v| versions.is_erased(v))
}

/// What the check says at each step of an erase
#[tokio::test]
async fn an_erase_is_done_only_when_every_step_is() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build_two(&seal).await;
    save(&seal, &state(3)).await;
    let l = on_top(&seal).await;
    let two = l[2].entry_hash();
    let checked = check(&seal, &[two]).await;
    assert_eq!(checked.without_tombstone, [two]);
    assert!(!checked.is_done());
    let blob = seal.read_blob(&sha(&l[2])).await.unwrap();
    erase(&seal, &[two]).await;
    let checked = check(&seal, &[two]).await;
    assert!(checked.is_done(), "{checked:?}");
    assert_eq!(checked.left.waiting.len(), 0, "never uploaded");
    send_all(&seal).await;
    assert!(check(&seal, &[two]).await.is_done());
    // Its content back in a file
    let path = seal.dir().join("blobs").join(sha(&l[2]).to_hex());
    std::fs::write(&path, blob).unwrap();
    let checked = check(&seal, &[two]).await;
    assert_eq!(checked.still_here, [sha(&l[2])]);
    assert!(!checked.is_done());
    std::fs::remove_file(path).unwrap();
    // A version sealed elsewhere only isn't the erase's doing
    let one = seal.dir().join("blobs").join(sha(&l[1]).to_hex());
    std::fs::remove_file(one).unwrap();
    let checked = check(&seal, &[two]).await;
    assert!(checked.is_done() && checked.stranded.is_empty());
    assert_eq!(checked.not_here.len(), 2, "1, and 3 against it");
    // A line that lacks a tombstone another has
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    two_erases(&seal).await;
    let checked = check(&seal, &[]).await;
    assert_eq!(checked.owed.len(), 1);
    assert!(!checked.is_done());
}

/// Where a version erased before needs its tombstone beside a line, that is
/// its own act's, with its own reason; and everything written there carries
/// the version's date, never goes back in time, and is marked as finished
#[tokio::test]
async fn what_is_written_beside_a_line_is_what_it_was() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let (one, two) = two_set_aside(&seal).await;
    // The set-aside line is from a clock that ran ahead
    let file = std::fs::read_dir(seal.dir().join("outbox"))
        .unwrap()
        .map(|f| f.unwrap().path())
        .find(|p| p.extension().is_some_and(|x| x == "displaced"))
        .unwrap();
    let mut item: OutboxItem =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    let _ = two;
    let away = dir.path().join("away");
    std::fs::rename(&file, &away).unwrap();
    let first = by_key(
        agent(),
        Deed::Erase {
            versions: vec![one],
        },
        "The first reason.",
    );
    save(&seal, &state(10)).await;
    save(&seal, &state(11)).await;
    {
        let lock = seal.lock().await.unwrap();
        let l = on_top(&seal).await;
        let none = aside(&seal, &l).await;
        let p = seal
            .prepare_tombstone(
                &lock,
                &keys(),
                &l,
                &none,
                &EraseLeave::said_yes(&first),
                &first,
                &site(),
                one,
            )
            .await
            .unwrap();
        seal.commit(&lock, &p).await.unwrap();
    }
    let ahead = Utc::now().timestamp_micros() + 3_600_000_000;
    // Its blob is bound to the entry's place, not its time
    item.entry = {
        let mut e = item.entry.entry.clone();
        e.created_at = ahead;
        e.sign(&keys().signing)
    };
    let side_version = item.entry.entry_hash();
    std::fs::write(&file, serde_json::to_vec(&item).unwrap()).unwrap();
    std::fs::remove_file(away).unwrap();
    let l = on_top(&seal).await;
    let other = l[3].entry_hash();
    let next_ord = seal.head().await.unwrap().unwrap().next_ord;
    {
        let lock = seal.lock().await.unwrap();
        let act = erase_of(agent(), vec![other]);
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
    }
    let lines = aside(&seal, &l).await;
    let [side] = lines.lines() else {
        panic!("{lines:?}")
    };
    assert!(verify_chain(agent(), side, &trusted()).intact);
    let [again, tombstone] = &side[3..] else {
        panic!("{side:?}")
    };
    assert_eq!(again.entry.state_at, item.entry.entry.state_at);
    assert_eq!(again.entry.target, Some(side_version));
    assert!(again.entry.created_at >= ahead);
    assert!(tombstone.entry.created_at >= again.entry.created_at);
    let act = seal
        .open_tombstone(&keys(), &tombstone.entry)
        .await
        .unwrap();
    assert_eq!(act, first);
    let items: Vec<OutboxItem> = std::fs::read_dir(seal.dir().join("outbox"))
        .unwrap()
        .map(|f| std::fs::read(f.unwrap().path()).unwrap())
        .map(|b| serde_json::from_slice(&b).unwrap())
        .collect();
    for i in &items {
        let beside = side[3..].contains(&i.entry);
        assert_eq!(i.beside, beside, "{}", i.entry.entry.seq);
        assert!(i.ord < next_ord);
    }
    assert_eq!(seal.head().await.unwrap().unwrap().next_ord, next_ord);
}

/// A version two set-aside lines share, and nothing hangs on, gets one
/// tombstone; the main line's newest state is refused whatever line is asked
#[tokio::test]
async fn one_tombstone_is_enough_for_a_version_two_lines_share() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build_two(&seal).await;
    for item in seal.outbox().await.unwrap() {
        if item.ord < 2 {
            seal.mark_sent(&item).await.unwrap();
        }
    }
    let l = on_top(&seal).await;
    save_whole(&seal, 3).await;
    let a = on_top(&seal).await;
    keep(&seal, &a[2..3]);
    save_whole(&seal, 4).await;
    rebase(&seal, &l[..2], 5).await;
    let main = on_top(&seal).await;
    let lines = aside(&seal, &main).await;
    assert_eq!(lines.lines().len(), 2, "2 then 3, and 2 then 4");
    let two = l[2].entry_hash();
    let lock = seal.lock().await.unwrap();
    let act = erase_of(agent(), vec![two]);
    let keys = keys();
    let beside = async |act: &SealedStateAct| {
        let t = trusted();
        seal.erase_set_aside(
            &lock,
            &keys,
            &main,
            &t,
            &[],
            &EraseLeave::said_yes(act),
            act,
            &site(),
        )
        .await
    };
    assert_eq!(beside(&act).await.unwrap().len(), 1);
    assert_eq!(beside(&act).await.unwrap().len(), 0);
    let newest = main.last().unwrap().entry_hash();
    let act = erase_of(agent(), vec![newest]);
    let refused = beside(&act).await.unwrap_err();
    assert!(refused.to_string().contains("newest state"), "{refused}");
}

/// Only the main line to the local head: with another, whose tombstones and
/// needs are others, nothing is deleted
#[tokio::test]
async fn a_removal_wants_the_main_line() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let (a, b) = two_erases(&seal).await;
    let files = || {
        std::fs::read_dir(seal.dir().join("blobs"))
            .unwrap()
            .map(|f| f.unwrap().file_name())
            .collect::<HashSet<_>>()
    };
    let before = files();
    let lock = seal.lock().await.unwrap();
    for line in [&a[..], &b[..b.len() - 1], &[]] {
        assert!(matches!(
            seal.remove_erased_blobs(
                &lock,
                &self::keys(),
                line,
                &trusted(),
                &[],
                Uploads::KeptHere,
                &[]
            )
            .await,
            Err(SealError::NotTheLine)
        ));
        let asked = seal
            .check_erase(
                &keys(),
                line,
                &trusted(),
                &[],
                Uploads::KeptHere,
                &[],
                &[],
            )
            .await;
        assert!(matches!(asked, Err(SealError::NotTheLine)));
    }
    assert_eq!(files(), before);
}

/// An unfinished copy whose record doesn't verify takes nothing, and is said
#[tokio::test]
async fn an_unfinished_copy_that_does_not_verify_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build_two(&seal).await;
    save(&seal, &state(3)).await;
    let l = on_top(&seal).await;
    let two = l[2].entry_hash();
    let item = {
        let lock = seal.lock().await.unwrap();
        let none = aside(&seal, &l).await;
        let p = seal
            .prepare_stored_again(&lock, &keys(), &l, &none, two, None)
            .await
            .unwrap();
        p.item
    };
    let tmp = seal.dir().join(format!("outbox/{:020}.tmp", item.ord));
    let mut bad = item.clone();
    bad.entry = item
        .entry
        .entry
        .clone()
        .sign(&signing_key_from_bytes(&[7; 32]));
    std::fs::write(&tmp, serde_json::to_vec(&bad).unwrap()).unwrap();
    let removed = erase(&seal, &[two]).await;
    assert_eq!(removed.not_believed.len(), 1);
    assert_eq!(removed.not_believed[0].entry_hash, item.entry.entry_hash());
    assert!(!removed.is_complete());
    // Its own content went all the same: nothing names a save that was passed
    assert!(!here(&seal, &item.entry));
}

/// A tombstone's reason is kept, though a record calls it a copy of an erased
/// version
#[tokio::test]
async fn a_tombstones_reason_is_never_content_that_goes() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build_two(&seal).await;
    save(&seal, &state(3)).await;
    let l = on_top(&seal).await;
    let two = l[2].entry_hash();
    erase(&seal, &[two]).await;
    let reason = on_top(&seal).await.last().unwrap().clone();
    let content = Lines::of([on_top(&seal).await]).content(|_| true);
    assert_eq!(
        content.needed[&sha(&reason)].entry_hash,
        reason.entry_hash()
    );
    let mut e = l[2].entry.clone();
    e.seq += 1;
    e.kind = StateEntryKind::Reencoded;
    e.prev_hash = Some(two);
    e.target = Some(two);
    e.blob = reason.entry.blob.clone();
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
    std::fs::write(at.join("a.json"), serde_json::to_vec(&item).unwrap())
        .unwrap();
    let l = on_top(&seal).await;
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
    assert!(here(&seal, &reason));
    assert_eq!(removed.kept.len(), 1);
    assert_eq!(removed.kept[0].needed_by.entry_hash, reason.entry_hash());
}
