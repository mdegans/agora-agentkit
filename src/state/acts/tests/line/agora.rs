//! An erase and Agora: nothing goes before it took the tombstone, one it
//! refuses is signed again, whatever cuts a run short; and histories drawn at
//! random with all of it

use std::collections::{BTreeMap, HashMap, HashSet};

use super::*;
use crate::state::storage::{EraseCheck, cut};
use crate::state::verify::TrustedKeys;

/// Agora as far as an erase goes: one line, the blobs it holds, and acts whose
/// key isn't in effect
#[derive(Default)]
struct Agora {
    line: Vec<SignedStateEntry>,
    blobs: HashSet<Sha256Hex>,
    refused: HashSet<Vec<u8>>,
    /// The act that a version came erased with, before its tombstone
    promised: HashMap<Sha256Hex, Vec<u8>>,
}

impl Agora {
    fn takes(&self, version: &Sha256Hex, act: &SealedStateAct) -> bool {
        let act = act.act().signing_bytes();
        !self.refused.contains(&act) || self.promised.get(version) == Some(&act)
    }

    /// A drain: every waiting entry in order, up to one it refuses, whose
    /// version's seq is returned
    async fn drain(&mut self, seal: &AgentSeal) -> Option<SignedStateEntry> {
        let items = seal.outbox().await.unwrap();
        for item in &items {
            let e = &item.entry;
            assert_eq!(
                e.entry.prev_hash,
                self.line.last().map(SignedStateEntry::entry_hash),
                "a conflict at seq {}",
                e.entry.seq
            );
            let version = match e.entry.kind {
                StateEntryKind::Reencoded => e.entry.target.unwrap(),
                _ => e.entry_hash(),
            };
            let tombstone = items.iter().map(|i| &i.entry).find(|t| {
                t.entry.kind == StateEntryKind::Deleted
                    && t.entry.target == Some(version)
            });
            if let Some(t) = tombstone {
                let act = seal.open_tombstone(&keys(), &t.entry).await;
                let act = act.unwrap();
                if !self.takes(&version, &act) {
                    return Some(t.clone());
                }
                self.promised.insert(version, act.act().signing_bytes());
            } else {
                let blob = sha(e);
                assert!(seal.read_blob(&blob).await.is_ok(), "nothing to send");
                self.blobs.insert(blob);
            }
            if e.entry.kind == StateEntryKind::Deleted {
                let of = e.entry.target.unwrap();
                let act = seal.open_tombstone(&keys(), &e.entry).await;
                if !self.takes(&of, &act.unwrap()) {
                    return Some(e.clone());
                }
                let versions = Versions::of(&self.line);
                for b in versions.get(&of).unwrap().blobs() {
                    self.blobs.remove(&b);
                }
            }
            self.line.push(e.clone());
            seal.mark_sent(item.ord).await.unwrap();
        }
        None
    }
}

fn sha(e: &SignedStateEntry) -> Sha256Hex {
    e.entry.blob.as_ref().unwrap().sha256
}

/// Another act each time, so that one can be refused by itself
fn act_for(versions: Vec<Sha256Hex>, n: usize) -> SealedStateAct {
    let why = format!("Reason {n}.");
    by_key(agent(), Deed::Erase { versions }, &why)
}

/// What the command writes for `act`. Run again after a cut
async fn write(
    seal: &AgentSeal,
    act: &SealedStateAct,
    accepted: &[HeadRef],
) -> Result<(), ReopenError> {
    let leave = EraseLeave::said_yes(act);
    let Deed::Erase { versions } = &act.act().deed else {
        unreachable!()
    };
    let (keys, site) = (keys(), site());
    let lock = seal.lock().await?;
    let l = on_top(seal).await;
    seal.erase_set_aside(
        &lock,
        &keys,
        &l,
        &trusted(),
        accepted,
        &leave,
        act,
        &site,
    )
    .await?;
    let lines = seal.set_aside(&l, &trusted()).await?;
    let lines = lines.go_on_without(accepted);
    for version in Versions::of(&l).erase_order(versions) {
        let l = on_top(seal).await;
        for h in seal.to_store_again(&keys, &l, &lines, &version).await? {
            let l = on_top(seal).await;
            let p = seal
                .prepare_stored_again(
                    &lock,
                    &keys,
                    &l,
                    &lines,
                    h.entry_hash,
                    None,
                )
                .await?;
            seal.commit(&lock, &p).await?;
        }
        let l = on_top(seal).await;
        let p = seal
            .prepare_tombstone(
                &lock, &keys, &l, &lines, &leave, act, &site, version,
            )
            .await?;
        seal.commit(&lock, &p).await?;
    }
    Ok(())
}

async fn remove(
    seal: &AgentSeal,
    accepted: &[HeadRef],
) -> Result<Removed, SealError> {
    let lock = seal.lock().await?;
    let l = on_top(seal).await;
    let up = Uploads::ToAgora;
    seal.remove_erased_blobs(&lock, &keys(), &l, &trusted(), accepted, up)
        .await
}

async fn checked(
    seal: &AgentSeal,
    accepted: &[HeadRef],
    versions: &[Sha256Hex],
) -> EraseCheck {
    let l = on_top(seal).await;
    let up = Uploads::ToAgora;
    seal.check_erase(&keys(), &l, &trusted(), accepted, up, versions)
        .await
        .unwrap()
}

async fn opens(
    seal: &AgentSeal,
    version: &Sha256Hex,
) -> Result<serde_json::Value, OpenError> {
    let l = on_top(seal).await;
    let lines = aside(seal, &l).await;
    let opened = seal.open_anywhere(&keys(), &l, &lines, version).await;
    opened.map(|o| o.state)
}

/// 0 to `n` on Agora
async fn uploaded(seal: &AgentSeal, n: u32) -> Agora {
    build_two(seal).await;
    for n in 3..=n {
        save(seal, &state(n)).await;
    }
    let mut agora = Agora::default();
    assert!(agora.drain(seal).await.is_none());
    agora
}

/// A version reads as erased at once, and its content is here until Agora took
/// the tombstone
#[tokio::test]
async fn nothing_goes_before_agora_took_the_tombstone() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let mut agora = uploaded(&seal, 3).await;
    let l = on_top(&seal).await;
    let two = l[2].entry_hash();
    let act = act_for(vec![two], 1);
    write(&seal, &act, &[]).await.unwrap();
    let removed = remove(&seal, &[]).await.unwrap();
    assert_eq!(removed.blobs, 0);
    assert_eq!(removed.waiting.len(), 1);
    assert!(!removed.is_complete());
    assert!(seal.read_blob(&sha(&l[2])).await.is_ok());
    assert!(matches!(
        opens(&seal, &two).await,
        Err(OpenError::Erased(_))
    ));
    assert!(!checked(&seal, &[], &[two]).await.is_done());
    // Refused: as before
    agora.refused.insert(act.act().signing_bytes());
    assert!(agora.drain(&seal).await.is_some());
    assert_eq!(remove(&seal, &[]).await.unwrap().blobs, 0);
    // Taken
    agora.refused.clear();
    assert!(agora.drain(&seal).await.is_none());
    let removed = remove(&seal, &[]).await.unwrap();
    assert!(removed.is_complete(), "{removed:?}");
    assert_eq!(removed.blobs, 1);
    assert!(checked(&seal, &[], &[two]).await.is_done());
}

/// An act that names a version only a set-aside line has, which is never sent:
/// that one waits with the others. And one whose erase was only written beside
/// a line so far (a run cut short) is live on the main line, and stays
#[tokio::test]
async fn a_set_aside_version_waits_with_its_act() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let mut agora = uploaded(&seal, 3).await;
    save(&seal, &state(4)).await;
    let old = on_top(&seal).await;
    rebase(&seal, &agora.line, 5).await;
    let (one, two, four) = (
        old[1].entry_hash(),
        old[2].entry_hash(),
        old[4].entry_hash(),
    );
    // 4 is read through 1: this writes beside its line, and nothing else
    let first = act_for(vec![one], 1);
    {
        let lock = seal.lock().await.unwrap();
        let l = on_top(&seal).await;
        let leave = EraseLeave::said_yes(&first);
        let written = seal
            .erase_set_aside(
                &lock,
                &keys(),
                &l,
                &trusted(),
                &[],
                &leave,
                &first,
                &site(),
            )
            .await
            .unwrap();
        assert!(!written.is_empty());
    }
    let removed = remove(&seal, &[]).await.unwrap();
    assert_eq!(removed.waiting.len(), 1);
    assert_eq!(removed.waiting[0].entry_hash, one);
    assert!(seal.read_blob(&sha(&old[1])).await.is_ok());
    write(&seal, &first, &[]).await.unwrap();
    assert!(agora.drain(&seal).await.is_none());
    assert!(remove(&seal, &[]).await.unwrap().is_complete());

    let act = act_for(vec![two, four], 2);
    write(&seal, &act, &[]).await.unwrap();
    let removed = remove(&seal, &[]).await.unwrap();
    assert_eq!((removed.blobs, removed.waiting.len()), (0, 2));
    assert!(seal.read_blob(&sha(&old[4])).await.is_ok());
    assert!(agora.drain(&seal).await.is_none());
    assert!(remove(&seal, &[]).await.unwrap().is_complete());
    assert!(seal.read_blob(&sha(&old[4])).await.is_err());
}

/// Agora took the erase once and lost it with a restored database: the
/// tombstone waits again, and the content, put back for the rebase say, needn't
#[tokio::test]
async fn an_erase_agora_took_once_was_taken() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let mut agora = uploaded(&seal, 3).await;
    let l = on_top(&seal).await;
    let two = l[2].entry_hash();
    let blob = seal.read_blob(&sha(&l[2])).await.unwrap();
    write(&seal, &act_for(vec![two], 1), &[]).await.unwrap();
    assert!(agora.drain(&seal).await.is_none());
    assert_eq!(remove(&seal, &[]).await.unwrap().blobs, 1);
    rebase(&seal, &l, 6).await;
    assert_eq!(seal.outbox().await.unwrap().len(), 2);
    let path = seal.dir().join("blobs").join(sha(&l[2]).to_hex());
    std::fs::write(&path, blob).unwrap();
    let removed = remove(&seal, &[]).await.unwrap();
    assert_eq!((removed.blobs, removed.waiting.len()), (1, 0));
}

/// Said to be kept here only, a version Agora holds waits all the same; and
/// what was never sent doesn't
#[tokio::test]
async fn what_agora_holds_waits_for_it_whatever_is_said() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let _agora = uploaded(&seal, 3).await;
    save(&seal, &state(4)).await;
    save(&seal, &state(5)).await;
    let l = on_top(&seal).await;
    let (two, four) = (l[2].entry_hash(), l[4].entry_hash());
    let act = act_for(vec![two], 1);
    let (leave, key) = EraseLeave::kept_here(&act, &site()).unwrap();
    assert_eq!(key, act.signed().verify(&site()).unwrap());
    let mut forged = act.clone();
    forged.signed.act.signed_at += 1;
    assert!(EraseLeave::kept_here(&forged, &site()).is_err());
    let asked = async |leave: &EraseLeave, act: &SealedStateAct| {
        let lock = seal.lock().await.unwrap();
        let l = on_top(&seal).await;
        seal.erase_set_aside(
            &lock,
            &keys(),
            &l,
            &trusted(),
            &[],
            leave,
            act,
            &site(),
        )
        .await
    };
    let refused = asked(&leave, &act).await.unwrap_err();
    assert!(
        matches!(&refused, ReopenError::Seal(SealError::AskAgora(v)) if v.len() == 1)
    );
    assert!(refused.to_string().contains("ask it whether"), "{refused}");
    // The answer about one act is none about another
    let other = act_for(vec![four], 2);
    assert!(matches!(
        asked(&leave, &other).await,
        Err(ReopenError::Seal(SealError::NotAsked))
    ));
    let lock = seal.lock().await.unwrap();
    let none = aside(&seal, &l).await;
    let wrong = seal
        .prepare_tombstone(
            &lock,
            &keys(),
            &l,
            &none,
            &leave,
            &other,
            &site(),
            four,
        )
        .await;
    assert!(matches!(wrong, Err(ReopenError::Seal(SealError::NotAsked))));
    drop(lock);
    let (leave, _) = EraseLeave::kept_here(&other, &site()).unwrap();
    assert!(asked(&leave, &other).await.unwrap().is_empty());
    write(&seal, &act_for(vec![two, four], 3), &[])
        .await
        .unwrap();
    let lock = seal.lock().await.unwrap();
    let l = on_top(&seal).await;
    let removed = seal
        .remove_erased_blobs(
            &lock,
            &self::keys(),
            &l,
            &trusted(),
            &[],
            Uploads::KeptHere,
        )
        .await
        .unwrap();
    assert_eq!(removed.waiting.len(), 1);
    assert_eq!(removed.waiting[0].entry_hash, two);
    assert!(seal.read_blob(&sha(&l[2])).await.is_ok());
    assert!(seal.read_blob(&sha(&l[4])).await.is_err());
}

/// A new act without Agora's answer to it writes nothing. The acts recorded
/// here are written again without one
#[tokio::test]
async fn an_erase_signed_again_is_asked_about_too() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let mut agora = uploaded(&seal, 4).await;
    let two = on_top(&seal).await[2].entry_hash();
    let bad = act_for(vec![two], 1);
    write(&seal, &bad, &[]).await.unwrap();
    agora.refused.insert(bad.act().signing_bytes());
    assert!(agora.drain(&seal).await.is_some());
    let again = act_for(vec![two], 2);
    let head = seal.head().await.unwrap();
    let before = files(seal.dir());
    let run = async |leave: EraseLeave| {
        let lock = seal.lock().await.unwrap();
        let acts = [(again.clone(), leave)];
        let (line, now, site) = (&agora.line, state(4), site());
        seal.rebase_with_acts(&lock, &keys(), line, &now, &acts, &site)
            .await
    };
    let refused = run(EraseLeave::said_yes(&bad)).await;
    assert!(matches!(
        refused,
        Err(ReopenError::Seal(SealError::NotAsked))
    ));
    let (kept, _) = EraseLeave::kept_here(&again, &site()).unwrap();
    let refused = run(kept).await;
    assert!(
        matches!(
            &refused,
            Err(ReopenError::Seal(SealError::AskAgora(v)))
                if v.len() == 1 && v[0].entry_hash == two
        ),
        "{refused:?}"
    );
    assert_eq!(seal.head().await.unwrap(), head);
    assert_eq!(files(seal.dir()), before);
    run(EraseLeave::said_yes(&again)).await.unwrap();
    assert!(agora.drain(&seal).await.is_none());
    // Taken now. Written again as it is, with no answer
    rebase(&seal, &agora.line[..5], 4).await;
    let last = on_top(&seal).await.pop().unwrap().entry;
    assert_eq!(seal.open_tombstone(&keys(), &last).await.unwrap(), again);
}

/// Three erases wait, the middle one signed with a key revoked since: signed
/// again it goes through, and so do the ones before and after it. Cut at some
/// steps, with a save in between or none, and run again
#[tokio::test]
async fn a_refused_erase_is_signed_again_from_a_cut() {
    signed_again(13).await;
}

/// At every step
#[tokio::test]
#[ignore = "minutes long; run it when the erase or a rebase changes"]
async fn a_refused_erase_is_signed_again_from_any_cut() {
    signed_again(1).await;
}

async fn signed_again(every: usize) {
    for with_a_save in [false, true] {
        for n in (0..).step_by(every) {
            let dir = tempfile::tempdir().unwrap();
            let seal = AgentSeal::new(dir.path(), agent());
            // 2 to 6 are read through 1
            let mut agora = uploaded(&seal, 6).await;
            let l = on_top(&seal).await;
            let h = |i: usize| l[i].entry_hash();
            write(&seal, &act_for(vec![h(5)], 1), &[]).await.unwrap();
            let bad = act_for(vec![h(1), h(2)], 2);
            write(&seal, &bad, &[]).await.unwrap();
            save(&seal, &state(7)).await;
            write(&seal, &act_for(vec![h(4)], 3), &[]).await.unwrap();
            save(&seal, &state(8)).await;
            agora.refused.insert(bad.act().signing_bytes());
            assert!(agora.drain(&seal).await.is_some());
            remove(&seal, &[]).await.unwrap();
            let again = act_for(vec![h(1), h(2)], 4);
            let server = agora.line.clone();
            let run = async || {
                let lock = seal.lock().await.unwrap();
                seal.rebase_with_acts(
                    &lock,
                    &keys(),
                    &server,
                    &state(8),
                    &[yes(&again)],
                    &site(),
                )
                .await
            };
            cut::after(Some(n));
            let first = run().await;
            cut::after(None);
            if first.is_err() {
                if with_a_save {
                    // The agent ran on in between
                    save(&seal, &state(8)).await;
                }
                run().await.unwrap_or_else(|e| panic!("cut {n}: {e}"));
            }
            assert!(agora.drain(&seal).await.is_none(), "cut {n}");
            let removed = remove(&seal, &[]).await.unwrap();
            let gone = [h(5), h(1), h(2), h(4)];
            let check = checked(&seal, &[], &gone).await;
            assert!(removed.is_complete(), "cut {n}: {removed:?}");
            assert!(check.is_done(), "cut {n}: {check:?}");
            for (i, n) in [(3, 3), (6, 6)] {
                assert_eq!(opens(&seal, &h(i)).await.unwrap(), state(n));
            }
            for v in &gone {
                let read = opens(&seal, v).await;
                assert!(matches!(read, Err(OpenError::Erased(_))), "cut {n}");
            }
            let now = on_top(&seal).await;
            assert!(verify_chain(agent(), &now, &trusted()).intact);
            assert_eq!(now, agora.line);
            let tombstone = now.iter().find(|e| {
                e.entry.kind == StateEntryKind::Deleted
                    && e.entry.target == Some(h(1))
            });
            let act = seal
                .open_tombstone(&keys(), &tombstone.unwrap().entry)
                .await
                .unwrap();
            assert_eq!(act, again, "the new act's reason");
            if first.is_ok() {
                assert!(n > 10, "it was cut: {n}");
                break;
            }
        }
    }
}

/// A whole erase cut at some steps and run again
#[tokio::test]
async fn an_erase_is_finished_from_a_cut() {
    erase_cut(6).await;
}

/// At every step
#[tokio::test]
#[ignore = "minutes long; run it when the erase or a rebase changes"]
async fn an_erase_is_finished_from_any_cut() {
    erase_cut(1).await;
}

async fn erase_cut(every: usize) {
    for n in (0..).step_by(every) {
        let dir = tempfile::tempdir().unwrap();
        let seal = AgentSeal::new(dir.path(), agent());
        let mut agora = uploaded(&seal, 3).await;
        save(&seal, &state(4)).await;
        rebase(&seal, &agora.line, 5).await;
        let l = on_top(&seal).await;
        let aside_version = aside(&seal, &l).await.lines()[0][4].entry_hash();
        let act = act_for(vec![l[1].entry_hash(), l[2].entry_hash()], 1);
        let mut whole = async |cuts: bool| -> Result<(), ReopenError> {
            write(&seal, &act, &[]).await?;
            // Agora's part isn't cut here
            cut::after(None);
            agora.drain(&seal).await;
            if cuts {
                cut::after(Some(0));
            }
            remove(&seal, &[]).await?;
            Ok(())
        };
        cut::after(Some(n));
        let first = whole(true).await;
        cut::after(None);
        assert!(first.is_err());
        whole(false)
            .await
            .unwrap_or_else(|e| panic!("cut {n}: {e}"));
        let gone = [l[1].entry_hash(), l[2].entry_hash()];
        let check = checked(&seal, &[], &gone).await;
        assert!(check.is_done(), "cut {n}: {check:?}");
        assert_eq!(opens(&seal, &l[3].entry_hash()).await.unwrap(), state(3));
        assert_eq!(opens(&seal, &aside_version).await.unwrap(), state(4));
        if n > 40 {
            break;
        }
    }
}

/// A version that comes to Agora erased already, whose act's key is revoked
/// before the tombstone gets there: Agora took that act for it, so it takes the
/// tombstone too
#[tokio::test]
async fn a_version_erased_before_its_upload_is_taken_whole() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let mut agora = uploaded(&seal, 3).await;
    save(&seal, &state(4)).await;
    save(&seal, &state(5)).await;
    let l = on_top(&seal).await;
    let four = l[4].entry_hash();
    let act = act_for(vec![four], 1);
    write(&seal, &act, &[]).await.unwrap();
    // Its content is here until then, and never goes to Agora
    assert_eq!(remove(&seal, &[]).await.unwrap().waiting.len(), 1);
    assert!(agora.drain(&seal).await.is_none());
    assert!(!agora.blobs.contains(&sha(&l[4])));
    assert_eq!(remove(&seal, &[]).await.unwrap().blobs, 1);
    assert!(checked(&seal, &[], &[four]).await.is_done());
}

/// The operator doesn't want an erase that was refused (a thief signed it). A
/// rebase writes it again, by design. With `sealed/` set aside whole, what
/// Agora holds is the history as it was, content and all: nothing was deleted
#[tokio::test]
async fn a_refused_erase_nobody_wants_has_lost_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let mut agora = uploaded(&seal, 3).await;
    let l = on_top(&seal).await;
    let two = l[2].entry_hash();
    let act = act_for(vec![two], 1);
    write(&seal, &act, &[]).await.unwrap();
    agora.refused.insert(act.act().signing_bytes());
    assert!(agora.drain(&seal).await.is_some());
    assert_eq!(remove(&seal, &[]).await.unwrap().blobs, 0);
    rebase(&seal, &agora.line, 3).await;
    assert!(Versions::of(&on_top(&seal).await).is_erased(&two));
    assert!(agora.drain(&seal).await.is_some(), "refused again");

    let fresh = tempfile::tempdir().unwrap();
    let restored = AgentSeal::new(fresh.path(), agent());
    let lock = restored.lock().await.unwrap();
    for e in &agora.line {
        assert!(agora.blobs.contains(&sha(e)));
    }
    let from = seal.clone();
    let fetch = |sha| {
        let from = from.clone();
        async move { from.read_blob(&sha).await.map_err(Into::into) }
    };
    restored
        .adopt_server_head(
            &lock,
            &agora.line,
            &trusted(),
            &keys(),
            Some(&state(3)),
            fetch,
        )
        .await
        .unwrap();
    assert!(
        restored
            .owed_tombstones(&agora.line)
            .await
            .unwrap()
            .is_empty()
    );
    for e in &agora.line[1..] {
        let blob = seal.read_blob(&sha(e)).await.unwrap();
        restored
            .put_back_blob(&lock, &agora.line, &blob)
            .await
            .unwrap();
    }
    assert_eq!(says(&restored, &agora.line, two).await, state(2));
}

/// The same state in a copy from before a loss, whose hash no record has, and
/// in a save never finished: known, and nothing is done until both are gone
/// (second review, 6)
#[tokio::test]
async fn the_same_state_without_a_record_is_found_too() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build_two(&seal).await;
    let kind = StateEntryKind::ArchivedPrior;
    let policy = KeyframePolicy::default();
    seal.append_state(&keys(), &policy, kind, &state(2), at())
        .await
        .unwrap();
    // A save of it whose local write never came
    let cut_short = {
        let lock = seal.lock().await.unwrap();
        let parent = seal.head().await.unwrap().unwrap().head;
        let plaintext = plaintext(&state(2));
        let append = crate::state::storage::Append {
            kind: StateEntryKind::Snapshot,
            plaintext: &plaintext,
            plaintext_sha256: Some(plaintext_hash(&state(2))),
            state_at: at(),
            parent: Some(parent),
        };
        seal.prepare(&lock, &keys(), &policy, append)
            .await
            .unwrap()
            .item
            .entry
    };
    let l = on_top(&seal).await;
    let (two, prior) = (l[2].entry_hash(), l[3].entry_hash());
    let lines = aside(&seal, &l).await;
    let checked = async |versions: &[Sha256Hex]| {
        let l = on_top(&seal).await;
        let up = Uploads::KeptHere;
        seal.check_erase(&keys(), &l, &trusted(), &[], up, versions)
            .await
            .unwrap()
    };
    let left = checked(&[]).await.left;
    assert_eq!(left.unfinished.len(), 1);
    assert!(!left.is_complete());
    let mut settled = left;
    settled.unfinished.clear();
    assert!(settled.is_complete(), "only that held it up: {settled:?}");
    // Another save passes it
    save(&seal, &state(4)).await;
    assert!(seal.read_blob(&sha(&cut_short)).await.is_ok());
    let same = seal.same_state(&self::keys(), &l, &lines, &[two]).await;
    let same: Vec<_> = same.unwrap().iter().map(|v| v.entry_hash).collect();
    assert_eq!(same, [prior]);
    let removed = erase(&seal, &[two]).await;
    assert_eq!(removed.same_state.len(), 1);
    assert!(removed.unfinished.is_empty());
    assert!(seal.read_blob(&sha(&cut_short)).await.is_err());
    assert!(!checked(&[two]).await.is_done());
    // And the other way round, once the copy is gone and only the tombstone
    // knows what it held
    save(&seal, &state(2)).await;
    save(&seal, &state(5)).await;
    let removed = erase(&seal, &[prior]).await;
    assert_eq!(removed.same_state.len(), 1, "{removed:?}");
    let last = removed.same_state[0].entry_hash;
    assert!(erase(&seal, &[last]).await.is_complete());
    let check = checked(&[two, prior, last]).await;
    assert!(check.is_done(), "{check:?}");
}

/// A version whose state nobody recorded and that isn't here: what can't be
/// compared is said, and holds up "done" until the operator goes on
#[tokio::test]
async fn what_can_not_be_compared_is_said() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build_two(&seal).await;
    let kind = StateEntryKind::ArchivedPrior;
    let policy = KeyframePolicy::default();
    seal.append_state(&keys(), &policy, kind, &state(9), at())
        .await
        .unwrap();
    save(&seal, &state(4)).await;
    let l = on_top(&seal).await;
    let path = seal.dir().join("blobs").join(sha(&l[3]).to_hex());
    std::fs::remove_file(path).unwrap();
    let two = l[2].entry_hash();
    let removed = erase(&seal, &[two]).await;
    let unknown = removed.state_unknown.clone();
    assert_eq!(unknown.len(), 1);
    assert_eq!(unknown[0].entry_hash, l[3].entry_hash());
    assert!(!removed.is_complete());
    let l = on_top(&seal).await;
    let check = async |accepted: &[HeadRef]| {
        let up = Uploads::KeptHere;
        seal.check_erase(&keys(), &l, &trusted(), accepted, up, &[two])
            .await
            .unwrap()
    };
    let now = check(&[]).await;
    assert!(!now.is_done());
    assert_eq!(now.not_here, unknown, "and it isn't the erase's doing");
    let now = check(&unknown).await;
    assert!(now.is_done(), "{now:?}");
    assert_eq!(now.left.accepted, unknown);
}

/// A live version that hung on an erased one which went all the same, by a
/// hand that isn't this code's: named as the erase's doing, not as a version
/// kept elsewhere
#[tokio::test]
async fn a_version_an_erase_stranded_is_named() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let (one, two) = two_set_aside(&seal).await;
    let l = on_top(&seal).await;
    let deleted = StateEntryKind::Deleted;
    let act = act_for(vec![one], 1);
    save(&seal, &state(10)).await;
    seal.append_unchecked(&keys(), deleted, Some(one), &act.plaintext())
        .await;
    let path = seal.dir().join("blobs").join(sha(&l[1]).to_hex());
    std::fs::remove_file(path).unwrap();
    let l = on_top(&seal).await;
    let up = Uploads::KeptHere;
    let check = seal
        .check_erase(&keys(), &l, &trusted(), &[], up, &[one])
        .await
        .unwrap();
    assert_eq!(check.stranded.len(), 1);
    assert_eq!(check.stranded[0].entry_hash, two);
    assert!(check.not_here.is_empty() && !check.is_done());
}

/// Where the main line and a set-aside one both read a version, the main one's
/// is what it says
#[tokio::test]
async fn the_main_line_is_read_first() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build_two(&seal).await;
    save(&seal, &state(3)).await;
    let start = on_top(&seal).await;
    let (one, two) = (start[1].entry_hash(), start[2].entry_hash());
    // One line reads 2 from a copy that isn't what 2 said
    let again = StateEntryKind::Reencoded;
    seal.append_unchecked(&keys(), again, Some(two), &plaintext(&state(66)))
        .await;
    let three = Some(start[3].entry_hash());
    seal.append_unchecked(&keys(), again, three, &plaintext(&state(3)))
        .await;
    let act = act_for(vec![one], 1);
    let deleted = StateEntryKind::Deleted;
    seal.append_unchecked(&keys(), deleted, Some(one), &act.plaintext())
        .await;
    let false_line = on_top(&seal).await;
    keep(&seal, &start);
    assert_eq!(opens(&seal, &two).await.unwrap(), state(2));
    // And its own entry before a copy, where neither line is the main one
    save(&seal, &state(4)).await;
    let true_line = on_top(&seal).await;
    keep(&seal, &start[..2]);
    save(&seal, &state(5)).await;
    let l = on_top(&seal).await;
    let lines = aside(&seal, &l).await;
    assert_eq!(lines.lines().len(), 2);
    assert!(lines.lines().contains(&false_line));
    assert!(lines.lines().contains(&true_line));
    assert_eq!(opens(&seal, &two).await.unwrap(), state(2));
}

/// A tombstone on a line that doesn't verify: the reader says that the record
/// is damaged, and which, not that a file is missing; and a file that isn't a
/// record any more is named by its path
#[tokio::test]
async fn a_damaged_tombstone_is_named() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let (_, two) = two_set_aside(&seal).await;
    assert!(erase(&seal, &[two]).await.is_complete());
    let l = on_top(&seal).await;
    let line = aside(&seal, &l).await.lines()[0].clone();
    let tombstone = line.last().unwrap();
    assert_eq!(tombstone.entry.kind, StateEntryKind::Deleted);
    let file = file_of(&seal, tombstone);
    let bytes = std::fs::read(&file).unwrap();
    let mut item: OutboxItem = serde_json::from_slice(&bytes).unwrap();
    item.entry = tombstone
        .entry
        .clone()
        .sign(&signing_key_from_bytes(&[7; 32]));
    std::fs::write(&file, serde_json::to_vec(&item).unwrap()).unwrap();
    let read = opens(&seal, &two).await.unwrap_err();
    assert!(
        matches!(&read, OpenError::DamagedRecord(h)
            if h.entry_hash == tombstone.entry_hash()),
        "{read}"
    );
    assert!(read.to_string().contains("entry 4"), "{read}");
    std::fs::write(&file, "{").unwrap();
    let refused = seal.set_aside(&l, &trusted()).await.unwrap_err();
    assert!(
        matches!(&refused, SealError::UnreadableRecord(p) if *p == file),
        "{refused}"
    );
    // Put back, it says why again
    std::fs::write(&file, bytes).unwrap();
    assert!(matches!(
        opens(&seal, &two).await,
        Err(OpenError::Erased(_))
    ));
}

/// The same record holds up a live version too: its copy is there, but only
/// the tombstone says to read it. It is read all the same; and where the copy
/// is on the damaged part as well, the record is named
#[tokio::test]
async fn a_damaged_tombstone_hides_no_live_version() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let (one, two) = two_set_aside(&seal).await;
    assert!(erase(&seal, &[one]).await.is_complete());
    let l = on_top(&seal).await;
    let line = aside(&seal, &l).await.lines()[0].clone();
    assert_eq!(line.len(), 5);
    let damage = |e: &SignedStateEntry| {
        let file = file_of(&seal, e);
        let bytes = std::fs::read(&file).unwrap();
        let mut item: OutboxItem = serde_json::from_slice(&bytes).unwrap();
        item.entry = e.entry.clone().sign(&signing_key_from_bytes(&[7; 32]));
        std::fs::write(&file, serde_json::to_vec(&item).unwrap()).unwrap();
    };
    damage(&line[4]);
    let lines = aside(&seal, &l).await;
    let read = seal.open_anywhere(&keys(), &l, &lines, &two).await.unwrap();
    assert_eq!(read.state, state(2));
    assert_eq!(read.stored_again.unwrap().entry_hash, line[3].entry_hash());
    damage(&line[3]);
    let read = opens(&seal, &two).await.unwrap_err();
    assert!(
        matches!(&read, OpenError::DamagedRecord(h) if h.seq == 4),
        "{read}"
    );
}

/// The record of `entry` in the outbox
fn file_of(seal: &AgentSeal, entry: &SignedStateEntry) -> std::path::PathBuf {
    std::fs::read_dir(seal.dir().join("outbox"))
        .unwrap()
        .map(|f| f.unwrap().path())
        .find(|p| {
            serde_json::from_slice::<OutboxItem>(&std::fs::read(p).unwrap())
                .is_ok_and(|i| i.entry == *entry)
        })
        .unwrap()
}

/// Histories drawn at random: saves, copies from before a loss, versions
/// brought back, drains, erases, keys revoked before Agora took one, erases
/// signed again, Agora restored to an earlier point, records damaged, and runs
/// cut short. After each step:
///
/// - every version not erased opens with its own text;
/// - no content is gone whose tombstone Agora didn't take;
/// - a refused erase, signed again, goes through;
/// - once an erase says "done", nothing erased opens
#[tokio::test]
async fn random_histories_with_agora() {
    histories(0..5).await;
}

/// Many more, for a change to any of it (minutes)
#[tokio::test]
#[ignore = "minutes long; run it when the erase or a rebase changes"]
async fn many_random_histories_with_agora() {
    histories(5..305).await;
}

async fn histories(seeds: std::ops::Range<u64>) {
    // One by itself, to look into
    let only: Option<u64> = std::env::var("HISTORY_SEED")
        .ok()
        .and_then(|s| s.parse().ok());
    for seed in only.map_or(seeds, |s| s..s + 1) {
        Drawn::new(seed).await.run().await;
    }
}

struct Drawn {
    seed: u64,
    rng: u64,
    _dir: tempfile::TempDir,
    seal: AgentSeal,
    agora: Agora,
    /// The agent's state, by number, and the last number used
    now: serde_json::Value,
    n: u32,
    acts: usize,
    texts: BTreeMap<String, serde_json::Value>,
    /// Versions an act named, and those of them that were done
    named: HashSet<Sha256Hex>,
    done: HashSet<Sha256Hex>,
    /// The acts that wait
    waiting: Vec<SealedStateAct>,
    accepted: Vec<HeadRef>,
    /// A record was damaged that some live version is read by: from then on
    /// one may not open, and is named with the record
    damaged: bool,
    trace: Vec<String>,
}

impl Drawn {
    async fn new(seed: u64) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let seal = AgentSeal::new(dir.path(), agent());
        build_two(&seal).await;
        Self {
            seed,
            rng: seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1,
            _dir: dir,
            seal,
            agora: Agora::default(),
            now: state(2),
            n: 2,
            acts: 0,
            texts: BTreeMap::new(),
            named: HashSet::new(),
            done: HashSet::new(),
            waiting: Vec::new(),
            accepted: Vec::new(),
            damaged: false,
            trace: Vec::new(),
        }
    }

    fn draw(&mut self, n: usize) -> usize {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        (self.rng % n as u64) as usize
    }

    /// Now and then, where the next run is cut
    fn cut(&mut self) {
        if self.draw(3) == 0 {
            let at = self.draw(25);
            self.trace.push(format!("cut at {at}"));
            cut::after(Some(at));
        }
    }

    fn fail(&self, why: impl std::fmt::Display) -> ! {
        cut::after(None);
        panic!("seed {} {:?}: {why}", self.seed, self.trace)
    }

    async fn save_next(&mut self) {
        self.n += 1;
        self.now = state(self.n);
        self.trace.push(format!("save {}", self.n));
        let policy = KeyframePolicy {
            max_chain: if self.draw(4) == 0 { 0 } else { 20 },
            ..KeyframePolicy::default()
        };
        let kind = StateEntryKind::Snapshot;
        self.seal
            .append_state(&keys(), &policy, kind, &self.now, at())
            .await
            .unwrap();
    }

    async fn run(mut self) {
        for _ in 0..12 {
            match self.draw(12) {
                0..=2 => self.save_next().await,
                3 => {
                    self.trace.push("prior copy".into());
                    let of = 1 + self.draw(self.n as usize) as u32;
                    let kind = StateEntryKind::ArchivedPrior;
                    let policy = KeyframePolicy::default();
                    self.seal
                        .append_state(&keys(), &policy, kind, &state(of), at())
                        .await
                        .unwrap();
                }
                4 => self.bring_back().await,
                5 | 6 => self.drain().await,
                7 | 8 => self.erase().await,
                9 => self.revoke(),
                10 => self.restore().await,
                _ => self.damage().await,
            }
            self.look().await;
        }
        self.finish().await;
    }

    /// The live versions, and the main line's newest
    async fn live(&self) -> (Vec<Sha256Hex>, Sha256Hex) {
        let l = on_top(&self.seal).await;
        let lines = aside(&self.seal, &l).await;
        let newest = Versions::of(&l).newest().unwrap().head.entry_hash;
        let live = self
            .seal
            .versions_here(&l, &lines)
            .iter()
            .map(|v| v.entry_hash)
            .filter(|v| !self.named.contains(v))
            .collect();
        (live, newest)
    }

    async fn bring_back(&mut self) {
        let l = on_top(&self.seal).await;
        let versions = Versions::of(&l);
        let newest = versions.newest().unwrap().head.entry_hash;
        let candidates: Vec<Sha256Hex> = versions
            .iter()
            .filter(|v| {
                v.kind == StateEntryKind::Snapshot && v.erased_by.is_none()
            })
            .map(|v| v.head.entry_hash)
            .filter(|v| *v != newest && !self.named.contains(v))
            .collect();
        if candidates.is_empty() {
            return;
        }
        let version = candidates[self.draw(candidates.len())];
        self.trace.push("bring back".into());
        let after = l.last().unwrap().entry_hash();
        let deed = Deed::BringBack { version, after };
        let act = by_key(agent(), deed, "It was better.");
        let lock = self.seal.lock().await.unwrap();
        let (p, state) = self
            .seal
            .prepare_brought_back(&lock, &keys(), &l, &act, &site())
            .await
            .unwrap_or_else(|e| self.fail(format!("bringing back: {e}")));
        self.seal.commit(&lock, &p).await.unwrap();
        self.now = state;
    }

    async fn drain(&mut self) {
        let left = self.agora.drain(&self.seal).await;
        self.trace
            .push(format!("drain, refused: {}", left.is_some()));
        match left {
            // Signed again with a key in effect
            Some(_) => self.sign_again().await,
            None => self.waiting.clear(),
        }
        self.removal().await;
    }

    async fn removal(&mut self) {
        self.cut();
        let cut_short = remove(&self.seal, &self.accepted).await;
        cut::after(None);
        if cut_short.is_err() {
            let again = remove(&self.seal, &self.accepted).await;
            again.unwrap_or_else(|e| self.fail(format!("removing: {e}")));
        }
        let named: Vec<_> = self.named.iter().copied().collect();
        let check = checked(&self.seal, &self.accepted, &named).await;
        if check.is_done() {
            self.done = self.named.clone();
        } else if self.waiting.is_empty() && !named.is_empty() {
            if self.damaged && !check.left.kept.is_empty() {
                // A live version hangs on an erased one again, as the record
                // that it doesn't is damaged. The same erase run again sees
                // to it
                self.acts += 1;
                let act = act_for(named, self.acts);
                if write(&self.seal, &act, &self.accepted).await.is_ok() {
                    let removed = remove(&self.seal, &self.accepted).await;
                    let removed = removed.unwrap();
                    if !removed.kept.is_empty() {
                        self.fail(format!("still kept: {removed:?}"));
                    }
                }
                return;
            }
            // Only what another act would name: the same state elsewhere
            let mut rest = check.clone();
            rest.left.same_state.clear();
            rest.left.brought_back.clear();
            if self.damaged {
                rest.stranded.clear();
                rest.left.state_unknown.clear();
            }
            if !rest.is_done() {
                self.fail(format!("not done: {check:?}"));
            }
        }
    }

    async fn sign_again(&mut self) {
        let refused: Vec<SealedStateAct> = self
            .waiting
            .iter()
            .filter(|a| self.agora.refused.contains(&a.act().signing_bytes()))
            .cloned()
            .collect();
        let mut acts = Vec::new();
        for act in &refused {
            let Deed::Erase { versions } = &act.act().deed else {
                unreachable!()
            };
            self.acts += 1;
            acts.push(act_for(versions.clone(), self.acts));
        }
        self.trace.push(format!("{} signed again", acts.len()));
        let line = self.agora.line.clone();
        self.rebase(&line, &acts).await;
        self.waiting.retain(|a| !refused.contains(a));
        self.waiting.extend(acts);
        if self.agora.drain(&self.seal).await.is_some() {
            self.fail("refused again");
        }
        self.waiting.clear();
    }

    /// Run until it is done, cut once or not
    async fn rebase(
        &mut self,
        line: &[SignedStateEntry],
        acts: &[SealedStateAct],
    ) {
        let acts: Vec<_> = acts.iter().map(yes).collect();
        self.cut();
        let mut tries = 0;
        loop {
            let lock = self.seal.lock().await.unwrap();
            let done = self
                .seal
                .rebase_with_acts(
                    &lock,
                    &keys(),
                    line,
                    &self.now,
                    &acts,
                    &site(),
                )
                .await;
            drop(lock);
            cut::after(None);
            match done {
                Ok(_) => return,
                Err(e) if tries > 0 => self.fail(format!("a rebase: {e}")),
                Err(_) => tries += 1,
            }
            if self.draw(2) == 0 && self.seal.head().await.unwrap().is_some() {
                // The agent ran on in between
                self.save_next().await;
            }
        }
    }

    async fn erase(&mut self) {
        let (live, newest) = self.live().await;
        let live: Vec<_> = live.into_iter().filter(|v| *v != newest).collect();
        if live.is_empty() {
            return;
        }
        let mut versions: Vec<Sha256Hex> = (0..1 + self.draw(3))
            .map(|_| live[self.draw(live.len())])
            .collect();
        versions.sort_by_key(Sha256Hex::to_hex);
        versions.dedup();
        let l = on_top(&self.seal).await;
        let lines = aside(&self.seal, &l).await;
        let same = self
            .seal
            .same_state(&keys(), &l, &lines, &versions)
            .await
            .unwrap();
        if same.iter().any(|v| v.entry_hash == newest) {
            self.save_next().await;
            return;
        }
        versions.extend(same.iter().map(|v| v.entry_hash));
        self.acts += 1;
        let act = act_for(versions.clone(), self.acts);
        self.trace.push(format!("erase {}", versions.len()));
        self.cut();
        let first = write(&self.seal, &act, &self.accepted).await;
        cut::after(None);
        if first.is_err() {
            match write(&self.seal, &act, &self.accepted).await {
                Ok(()) => {}
                // Nothing was written, and the message names it: the operator
                // erases that one too, or puts the record back
                Err(ReopenError::Stuck {
                    why: OpenError::DamagedRecord(_),
                    ..
                }) if self.damaged => {
                    self.trace.push("stuck at a damaged record".into());
                    return;
                }
                Err(e) => self.fail(format!("an erase: {e}")),
            }
        }
        self.named.extend(versions);
        self.waiting.push(act);
        self.removal().await;
    }

    /// The key of one that waits isn't in effect any more
    fn revoke(&mut self) {
        if self.waiting.is_empty() {
            return;
        }
        let i = self.draw(self.waiting.len());
        self.trace.push("revoke".into());
        let act = self.waiting[i].act().signing_bytes();
        self.agora.refused.insert(act);
    }

    /// Agora's database is an earlier one: the runner rebases onto it
    async fn restore(&mut self) {
        if self.agora.line.len() < 3 {
            return;
        }
        let to = 2 + self.draw(self.agora.line.len() - 1);
        self.trace.push(format!("Agora restored to {to}"));
        self.agora.line.truncate(to);
        let line = self.agora.line.clone();
        self.rebase(&line, &[]).await;
        // Erases taken once wait again, with the act they had
        for act in all_acts(&self.seal).await {
            if !self.waiting.contains(&act) {
                self.waiting.push(act);
            }
        }
    }

    /// A record set aside is damaged, and the operator goes on without it
    async fn damage(&mut self) {
        let l = on_top(&self.seal).await;
        let lines = aside(&self.seal, &l).await;
        let Some(line) = lines.lines().first() else {
            return;
        };
        let last = line.last().unwrap().clone();
        let outbox = self.seal.dir().join("outbox");
        let held = std::fs::read_dir(outbox).unwrap().any(|f| {
            let f = f.unwrap().path();
            serde_json::from_slice::<OutboxItem>(&std::fs::read(f).unwrap())
                .is_ok_and(|i| i.entry == last)
        });
        if !held {
            return;
        }
        self.trace.push(format!("damage {}", last.entry.seq));
        let file = file_of(&self.seal, &last);
        let mut item: OutboxItem =
            serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        item.entry = last.entry.clone().sign(&signing_key_from_bytes(&[7; 32]));
        std::fs::write(&file, serde_json::to_vec(&item).unwrap()).unwrap();
        let lines = aside(&self.seal, &l).await;
        self.accepted = lines.not_believed().to_vec();
        self.damaged = true;
        // Its tombstone is no word any more, for a version nothing else has
        if last.entry.kind == StateEntryKind::Deleted {
            let known: Vec<_> = self.seal.versions_here(&l, &lines);
            self.named.retain(|v| {
                known.iter().any(|k| k.entry_hash == *v)
                    && *v != last.entry.target.unwrap()
            });
            self.done.retain(|v| self.named.contains(v));
            self.damaged(last.entry.target.unwrap());
        }
    }

    /// A version whose tombstone was damaged is left alone from here on
    fn damaged(&mut self, version: Sha256Hex) {
        self.texts.insert(version.to_hex(), serde_json::Value::Null);
    }

    async fn look(&mut self) {
        let l = on_top(&self.seal).await;
        if !verify_chain(agent(), &l, &TrustedKeys::new(agent_vk())).intact {
            self.fail("the line doesn't verify");
        }
        let lines = aside(&self.seal, &l).await;
        let lines = lines.go_on_without(&self.accepted);
        if !lines.not_believed().is_empty() {
            self.fail("records that don't verify");
        }
        let on_agora: HashSet<Sha256Hex> =
            self.agora.line.iter().map(|e| e.entry_hash()).collect();
        let versions = Versions::of(&l);
        for v in self.seal.versions_here(&l, &lines) {
            let hash = v.entry_hash;
            let read =
                self.seal.open_anywhere(&keys(), &l, &lines, &hash).await;
            let known = self.texts.get(&hash.to_hex()).cloned();
            if known == Some(serde_json::Value::Null) {
                continue;
            }
            match read {
                Err(OpenError::Erased(_)) if self.named.contains(&hash) => {}
                Err(OpenError::DamagedRecord(_)) if self.damaged => {}
                Err(e) => self.fail(format!("{} doesn't open: {e}", v.seq)),
                Ok(_) if self.done.contains(&hash) => {
                    self.fail(format!("{} is done and opens", v.seq))
                }
                Ok(read) => {
                    let text = known.unwrap_or_else(|| read.state.clone());
                    if text != read.state {
                        self.fail(format!("{} says something else", v.seq));
                    }
                    self.texts.insert(hash.to_hex(), text);
                }
            }
            // Its tombstone waits for Agora: its content is here
            if let Some(t) = versions.get(&hash).and_then(|v| v.erased_by)
                && !on_agora.contains(&t.entry_hash)
                && !self.done.contains(&hash)
                && !self.sent_once(&hash).await
            {
                let own = versions.get(&hash).unwrap();
                let mut here = false;
                for b in own.blobs() {
                    here |= self.seal.read_blob(&b).await.is_ok();
                }
                if !here {
                    self.fail(format!("{} went before Agora took it", v.seq));
                }
            }
        }
    }

    async fn sent_once(&self, version: &Sha256Hex) -> bool {
        self.seal.sent().await.unwrap().iter().any(|i| {
            i.entry.entry.kind == StateEntryKind::Deleted
                && i.entry.entry.target == Some(*version)
        })
    }

    /// Whatever happened, uploads can go on
    async fn finish(&mut self) {
        self.trace.push("the end".into());
        self.drain().await;
        self.look().await;
        let l = on_top(&self.seal).await;
        if l != self.agora.line {
            self.fail("Agora doesn't have it all");
        }
    }
}

/// The act of every tombstone in the outbox
async fn all_acts(seal: &AgentSeal) -> Vec<SealedStateAct> {
    let mut out: Vec<SealedStateAct> = Vec::new();
    for i in seal.outbox().await.unwrap() {
        if i.entry.entry.kind == StateEntryKind::Deleted {
            let act = seal.open_tombstone(&keys(), &i.entry.entry).await;
            let act = act.unwrap();
            if !out.contains(&act) {
                out.push(act);
            }
        }
    }
    out
}
