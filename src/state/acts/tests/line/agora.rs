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
    /// It takes one entry more, and its answer never arrives
    mute: bool,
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
            if self.line.contains(e) {
                // Taken before, unacknowledged
                seal.mark_sent(item).await.unwrap();
                continue;
            }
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
            if std::mem::take(&mut self.mute) {
                return None;
            }
            seal.mark_sent(item).await.unwrap();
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
    remove_with(seal, accepted, &[]).await
}

async fn remove_with(
    seal: &AgentSeal,
    accepted: &[HeadRef],
    leaves: &[EraseLeave],
) -> Result<Removed, SealError> {
    let lock = seal.lock().await?;
    let l = on_top(seal).await;
    let up = Uploads::ToAgora;
    seal.remove_erased_blobs(
        &lock,
        &keys(),
        &l,
        &trusted(),
        accepted,
        up,
        leaves,
    )
    .await
}

async fn checked(
    seal: &AgentSeal,
    accepted: &[HeadRef],
    versions: &[Sha256Hex],
) -> EraseCheck {
    let l = on_top(seal).await;
    let up = Uploads::ToAgora;
    seal.check_erase(&keys(), &l, &trusted(), accepted, up, &[], versions)
        .await
        .unwrap()
}

async fn checked_with(
    seal: &AgentSeal,
    accepted: &[HeadRef],
    leaves: &[EraseLeave],
    versions: &[Sha256Hex],
) -> EraseCheck {
    let l = on_top(seal).await;
    let (keys, trusted, up) = (keys(), trusted(), Uploads::ToAgora);
    seal.check_erase(&keys, &l, &trusted, accepted, up, leaves, versions)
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
    let head = l[3].entry_hash();
    let ask = |e: &ReopenError| {
        matches!(e, ReopenError::Seal(SealError::AskAgora(h))
            if h.entry_hash == head)
    };
    let refused = asked(&leave, &act).await.unwrap_err();
    assert!(ask(&refused), "{refused:?}");
    assert!(refused.to_string().contains("up to entry 3"), "{refused}");
    // Nor for one that waits to be uploaded: Agora will be sent its tombstone
    let other = act_for(vec![four], 2);
    let (kept, _) = EraseLeave::kept_here(&other, &site()).unwrap();
    assert!(ask(&asked(&kept, &other).await.unwrap_err()));
    // The answer about one act is none about another, nor about the same one
    // signed by somebody else
    let said_yes = EraseLeave::said_yes(&act);
    let mut resigned = act.clone();
    let key = signing_key_from_bytes(&[9; 32]);
    let signature = key.sign(&act.act().signing_bytes());
    resigned.signed.proof = ActProof::Key {
        public_key: OperatorPublicKey::Ed25519(key.verifying_key()),
        signature: OperatorSignature::Ed25519(signature).into(),
    };
    resigned.signed.verify(&site()).unwrap();
    let not_asked =
        |e: &ReopenError| matches!(e, ReopenError::Seal(SealError::NotAsked));
    assert!(not_asked(&asked(&said_yes, &other).await.unwrap_err()));
    assert!(not_asked(&asked(&said_yes, &resigned).await.unwrap_err()));
    // The same for a tombstone by itself
    let none = aside(&seal, &l).await;
    let before = files(seal.dir());
    {
        let lock = seal.lock().await.unwrap();
        let (keys, site) = (keys(), site());
        let tombstone = async |leave: &EraseLeave, act: &SealedStateAct| {
            let Deed::Erase { versions } = &act.act().deed else {
                unreachable!()
            };
            seal.prepare_tombstone(
                &lock,
                &keys,
                &l,
                &none,
                leave,
                act,
                &site,
                versions[0],
            )
            .await
            .unwrap_err()
        };
        assert!(ask(&tombstone(&leave, &act).await));
        assert!(ask(&tombstone(&kept, &other).await));
        assert!(not_asked(&tombstone(&said_yes, &other).await));
        assert!(not_asked(&tombstone(&said_yes, &resigned).await));
    }
    assert_eq!(files(seal.dir()), before);
    // And the removal waits for both, whatever it is told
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
            &[],
        )
        .await
        .unwrap();
    assert_eq!((removed.blobs, removed.waiting.len()), (0, 2));
    assert!(seal.read_blob(&sha(&l[2])).await.is_ok());
    assert!(seal.read_blob(&sha(&l[4])).await.is_ok());
}

/// A rebase cut at any step, and a removal before it is run again: what Agora
/// refused, or never answered about, is still here (third review, 1)
#[tokio::test]
async fn a_removal_between_a_cut_rebase_and_its_rerun_takes_nothing() {
    for (with_acts, with_a_save) in
        [(false, false), (false, true), (true, false), (true, true)]
    {
        for n in 0.. {
            let dir = tempfile::tempdir().unwrap();
            let seal = AgentSeal::new(dir.path(), agent());
            let mut agora = uploaded(&seal, 3).await;
            let l = on_top(&seal).await;
            let two = l[2].entry_hash();
            let bad = act_for(vec![two], 1);
            write(&seal, &bad, &[]).await.unwrap();
            save(&seal, &state(4)).await;
            agora.refused.insert(bad.act().signing_bytes());
            assert!(agora.drain(&seal).await.is_some());
            let acts: Vec<_> = with_acts
                .then(|| yes(&act_for(vec![two], 2)))
                .into_iter()
                .collect();
            let run = async || {
                let lock = seal.lock().await.unwrap();
                let (line, now, site) = (&agora.line, state(4), site());
                seal.rebase_with_acts(&lock, &keys(), line, &now, &acts, &site)
                    .await
            };
            cut::after(Some(n));
            let first = run().await;
            cut::after(None);
            let kept = async || {
                let removed = remove(&seal, &[]).await.unwrap();
                // Swept at most: what the cut itself left unfinished
                assert_eq!(removed.waiting.len(), 1, "cut {n}");
                assert!(seal.read_blob(&sha(&l[2])).await.is_ok(), "cut {n}");
            };
            kept().await;
            if first.is_ok() {
                break;
            }
            if with_a_save {
                save(&seal, &state(4)).await;
                kept().await;
            }
            run().await.unwrap();
            kept().await;
            assert_eq!(agora.drain(&seal).await.is_none(), with_acts);
        }
    }
}

/// What Agora took and never said so: a rebase onto its line knows, so its
/// erase waits no longer (third review, 1). Also where an earlier rebase had
/// set it aside
#[tokio::test]
async fn a_rebase_learns_what_agora_took() {
    for set_aside_before in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let seal = AgentSeal::new(dir.path(), agent());
        let mut agora = uploaded(&seal, 3).await;
        let before = agora.line.clone();
        let l = on_top(&seal).await;
        let two = l[2].entry_hash();
        write(&seal, &act_for(vec![two], 1), &[]).await.unwrap();
        agora.mute = true;
        assert!(agora.drain(&seal).await.is_none());
        assert_eq!(remove(&seal, &[]).await.unwrap().waiting.len(), 1);
        if set_aside_before {
            rebase(&seal, &before, 3).await;
            assert_eq!(remove(&seal, &[]).await.unwrap().waiting.len(), 1);
        }
        rebase(&seal, &agora.line, 3).await;
        let removed = remove(&seal, &[]).await.unwrap();
        assert_eq!((removed.blobs, removed.waiting.len()), (1, 0));
        assert_eq!(seal.outbox().await.unwrap().len(), 1, "the state only");
        assert!(agora.drain(&seal).await.is_none());
        assert!(checked(&seal, &[], &[two]).await.is_done());
    }
}

/// An entry with no record in `sent/` that comes before one with: Agora took
/// it too, for an entry follows all those before it
#[tokio::test]
async fn what_agora_took_speaks_for_what_is_before_it() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let mut agora = uploaded(&seal, 3).await;
    let l = on_top(&seal).await;
    write(&seal, &act_for(vec![l[2].entry_hash()], 1), &[])
        .await
        .unwrap();
    assert!(agora.drain(&seal).await.is_none());
    // As a rebase used to leave what Agora had taken unanswered
    let tombstone = seal.sent().await.unwrap().pop().unwrap();
    std::fs::rename(
        seal.dir().join(format!("sent/{:020}.json", tombstone.ord)),
        seal.dir()
            .join(format!("outbox/{:020}-x.displaced", tombstone.ord)),
    )
    .unwrap();
    assert_eq!(remove(&seal, &[]).await.unwrap().waiting.len(), 1);
    save(&seal, &state(4)).await;
    assert_eq!(remove(&seal, &[]).await.unwrap().waiting.len(), 1);
    assert!(agora.drain(&seal).await.is_none());
    assert!(remove(&seal, &[]).await.unwrap().is_complete());
}

/// Cut between any two renames, a rebase leaves an outbox a drain can go on
/// with
#[tokio::test]
async fn a_cut_rebase_leaves_an_outbox_that_still_goes() {
    for n in 0..=4 {
        let dir = tempfile::tempdir().unwrap();
        let seal = AgentSeal::new(dir.path(), agent());
        let mut agora = uploaded(&seal, 3).await;
        for i in 4..=7 {
            save(&seal, &state(i)).await;
        }
        let lock = seal.lock().await.unwrap();
        cut::after(Some(n));
        let (line, now, site) = (agora.line.clone(), state(7), site());
        let run = seal.rebase_onto(&lock, &keys(), &line, &now, &site).await;
        cut::after(None);
        assert!(run.is_err());
        drop(lock);
        // It asserts that each follows Agora's last
        assert!(agora.drain(&seal).await.is_none());
        assert_eq!(agora.line.len(), 8 - n);
    }
}

/// One act for a version on Agora and one that only a set-aside line has: the
/// second stays while the first has no tombstone yet, or Agora hasn't taken it
/// (third review, 4). Kept here only, the second goes once the first has one
#[tokio::test]
async fn a_set_aside_version_waits_before_the_first_tombstone() {
    for uploads in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let seal = AgentSeal::new(dir.path(), agent());
        let mut agora = Agora::default();
        let line = if uploads {
            agora = uploaded(&seal, 3).await;
            agora.line.clone()
        } else {
            build_two(&seal).await;
            save(&seal, &state(3)).await;
            on_top(&seal).await
        };
        save(&seal, &state(4)).await;
        let l = on_top(&seal).await;
        let (two, four) = (l[2].entry_hash(), l[4].entry_hash());
        if uploads {
            rebase(&seal, &line, 5).await;
        } else {
            // 4 is on a line of its own
            keep(&seal, &line);
            save(&seal, &state(5)).await;
        }
        let act = act_for(vec![two, four], 1);
        {
            let lock = seal.lock().await.unwrap();
            let l = on_top(&seal).await;
            seal.erase_set_aside(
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
        }
        let up = match uploads {
            true => Uploads::ToAgora,
            false => Uploads::KeptHere,
        };
        let removal = async |leaves: &[EraseLeave]| {
            let lock = seal.lock().await.unwrap();
            let l = on_top(&seal).await;
            let (keys, trusted) = (keys(), trusted());
            seal.remove_erased_blobs(
                &lock,
                &keys,
                &l,
                &trusted,
                &[],
                up,
                leaves,
            )
            .await
            .unwrap()
        };
        // Also where Agora says once more that it would take the act
        for leaves in [vec![], vec![EraseLeave::said_yes(&act)]] {
            let removed = removal(&leaves).await;
            assert_eq!((removed.blobs, removed.waiting.len()), (0, 1));
            assert_eq!(removed.waiting[0].entry_hash, four);
            assert!(seal.read_blob(&sha(&l[4])).await.is_ok());
        }
        write(&seal, &act, &[]).await.unwrap();
        if uploads {
            assert_eq!(removal(&[]).await.waiting.len(), 2);
            assert!(agora.drain(&seal).await.is_none());
        }
        let removed = removal(&[]).await;
        assert!(removed.is_complete(), "{removed:?}");
        assert!(seal.read_blob(&sha(&l[4])).await.is_err());
    }
}

/// An erase Agora refused, of a version it never had, and then the operator
/// goes on from Agora's line: the tombstone is on a set-aside line now and will
/// never be sent. Another erase's removal takes nothing of it, whatever else
/// the refused act names. Agora's yes to an act that names it does
#[tokio::test]
async fn a_refused_erase_set_aside_takes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let mut agora = uploaded(&seal, 3).await;
    // 4 is on a line set aside before, 5 waits to be sent
    save(&seal, &state(4)).await;
    let first = on_top(&seal).await;
    rebase(&seal, &agora.line, 5).await;
    save(&seal, &state(6)).await;
    let l = on_top(&seal).await;
    let (two, four, five) =
        (l[2].entry_hash(), first[4].entry_hash(), l[4].entry_hash());
    let bad = act_for(vec![four, five], 1);
    write(&seal, &bad, &[]).await.unwrap();
    agora.refused.insert(bad.act().signing_bytes());
    assert!(agora.drain(&seal).await.is_some());
    let line = agora.line.clone();
    assert!(!line.iter().any(|e| e.entry_hash() == five));
    rebase(&seal, &line, 6).await;
    let here =
        async |e: &SignedStateEntry| seal.read_blob(&sha(e)).await.is_ok();
    let other = act_for(vec![two], 2);
    write(&seal, &other, &[]).await.unwrap();
    assert!(agora.drain(&seal).await.is_none());
    let mut kept_here = EraseLeave::kept_here(&bad, &site()).unwrap().0;
    for leaves in [vec![], vec![EraseLeave::said_yes(&other)], vec![kept_here]]
    {
        let removed = remove_with(&seal, &[], &leaves).await.unwrap();
        // In the order of their hashes: both are at seq 4
        let waiting: HashSet<_> =
            removed.waiting.iter().map(|v| v.entry_hash).collect();
        assert_eq!(waiting, HashSet::from([four, five]));
        assert!(here(&first[4]).await && here(&l[4]).await);
        assert!(!here(&l[2]).await);
    }
    // The operator wants both gone: Agora says yes to a new act, or to that
    // one after all. For one of them, that one goes
    kept_here = EraseLeave::said_yes(&act_for(vec![five], 3));
    let removed = remove_with(&seal, &[], &[kept_here]).await.unwrap();
    assert_eq!(removed.waiting.len(), 1);
    assert!(here(&first[4]).await && !here(&l[4]).await);
    let leaves = [EraseLeave::said_yes(&bad)];
    assert!(
        remove_with(&seal, &[], &leaves)
            .await
            .unwrap()
            .is_complete()
    );
    assert!(!here(&first[4]).await);
}

/// Agora refused the act for its main-line version, and took another act for
/// that. What the refused one erased on a set-aside line isn't named by the
/// other, and stays
#[tokio::test]
async fn a_refused_act_is_none_for_what_it_erased_beside() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let mut agora = uploaded(&seal, 3).await;
    save(&seal, &state(4)).await;
    let l = on_top(&seal).await;
    let (two, four) = (l[2].entry_hash(), l[4].entry_hash());
    rebase(&seal, &agora.line, 5).await;
    let bad = act_for(vec![two, four], 1);
    write(&seal, &bad, &[]).await.unwrap();
    agora.refused.insert(bad.act().signing_bytes());
    assert!(agora.drain(&seal).await.is_some());
    {
        let lock = seal.lock().await.unwrap();
        let (line, now, site) = (&agora.line, state(5), site());
        let acts = [yes(&act_for(vec![two], 2))];
        seal.rebase_with_acts(&lock, &keys(), line, &now, &acts, &site)
            .await
            .unwrap();
    }
    assert!(agora.drain(&seal).await.is_none());
    let removed = remove(&seal, &[]).await.unwrap();
    assert_eq!(removed.waiting.len(), 1);
    assert_eq!(removed.waiting[0].entry_hash, four);
    assert!(seal.read_blob(&sha(&l[4])).await.is_ok());
    assert!(seal.read_blob(&sha(&l[2])).await.is_err());
}

/// As above, but Agora took the act for another version it names: its word for
/// the act is on record, and the rest goes with it. An act that was never sent
/// has to be opened to look, and what it erased waits where it can't be
#[tokio::test]
async fn an_act_agora_took_counts_for_a_version_set_aside() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let mut agora = uploaded(&seal, 3).await;
    let base = agora.line.clone();
    save(&seal, &state(4)).await;
    save(&seal, &state(5)).await;
    let l = on_top(&seal).await;
    let act = act_for(vec![l[2].entry_hash(), l[4].entry_hash()], 1);
    write(&seal, &act, &[]).await.unwrap();
    rebase(&seal, &base, 5).await;
    assert_eq!(remove(&seal, &[]).await.unwrap().waiting.len(), 2);
    assert!(agora.drain(&seal).await.is_none());
    assert!(remove(&seal, &[]).await.unwrap().is_complete());
    assert!(seal.read_blob(&sha(&l[4])).await.is_err());

    let five = l[5].entry_hash();
    save(&seal, &state(6)).await;
    write(&seal, &act_for(vec![five], 2), &[]).await.unwrap();
    let lines = aside(&seal, &on_top(&seal).await).await;
    let tombstone = lines
        .lines()
        .iter()
        .flatten()
        .find(|e| {
            e.entry.kind == StateEntryKind::Deleted
                && e.entry.target == Some(five)
        })
        .unwrap();
    let blobs = seal.dir().join("blobs");
    let act_blob = blobs.join(sha(tombstone).to_hex());
    let away = dir.path().join("away");
    std::fs::rename(&act_blob, &away).unwrap();
    let removed = remove(&seal, &[]).await.unwrap();
    assert_eq!((removed.blobs, removed.waiting.len()), (0, 1));
    std::fs::rename(&away, &act_blob).unwrap();
    assert!(remove(&seal, &[]).await.unwrap().waiting.is_empty());
    assert!(seal.read_blob(&sha(&l[5])).await.is_err());
}

/// `sent/*.lost` is what Agora took, and lost with its database: its erase was
/// taken once
#[tokio::test]
async fn an_erase_agora_lost_was_taken() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let mut agora = uploaded(&seal, 3).await;
    let l = on_top(&seal).await;
    let two = l[2].entry_hash();
    write(&seal, &act_for(vec![two], 1), &[]).await.unwrap();
    assert!(agora.drain(&seal).await.is_none());
    let last = seal.sent().await.unwrap().pop().unwrap();
    assert_eq!(last.entry.entry.kind, StateEntryKind::Deleted);
    rebase(&seal, &l, 6).await;
    // As the runner sets aside what Agora no longer has
    let sent = seal.dir().join("sent");
    std::fs::rename(
        sent.join(format!("{:020}.json", last.ord)),
        sent.join(format!("{:020}.lost", last.ord)),
    )
    .unwrap();
    let removed = remove(&seal, &[]).await.unwrap();
    assert_eq!((removed.blobs, removed.waiting.len()), (1, 0));
}

/// An unfinished copy of a version that waits for Agora waits with it: here
/// a rebase was cut before it wrote the tombstone again
#[tokio::test]
async fn an_unfinished_copy_waits_too() {
    let mut met = 0;
    for n in 0..20 {
        let dir = tempfile::tempdir().unwrap();
        let seal = AgentSeal::new(dir.path(), agent());
        let agora = uploaded(&seal, 3).await;
        let two = agora.line[2].entry_hash();
        write(&seal, &act_for(vec![two], 1), &[]).await.unwrap();
        cut::after(Some(n));
        {
            let lock = seal.lock().await.unwrap();
            let (line, now, site) = (&agora.line, state(4), site());
            let _ = seal.rebase_onto(&lock, &keys(), line, &now, &site).await;
        }
        cut::after(None);
        let l = on_top(&seal).await;
        let live = Versions::of(&l).get(&two).unwrap().erased_by.is_none();
        if !live || l.len() != agora.line.len() + 1 {
            continue;
        }
        met += 1;
        let lines = aside(&seal, &l).await;
        let copy = {
            let lock = seal.lock().await.unwrap();
            let p = seal
                .prepare_stored_again(&lock, &keys(), &l, &lines, two, None)
                .await
                .unwrap();
            sha(&p.item.entry)
        };
        let removed = remove(&seal, &[]).await.unwrap();
        assert_eq!(removed.waiting.len(), 1);
        assert!(seal.read_blob(&copy).await.is_ok());
        assert!(seal.read_blob(&sha(&agora.line[2])).await.is_ok());
    }
    assert!(met > 0);
}

/// An answer that comes back after a rebase set its entry aside, or for
/// another entry under the same number, marks nothing as sent
#[tokio::test]
async fn only_the_entry_agora_took_is_marked() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let agora = uploaded(&seal, 3).await;
    save(&seal, &state(4)).await;
    let on_its_way = seal.outbox().await.unwrap().remove(0);
    rebase(&seal, &agora.line, 5).await;
    let before = files(seal.dir());
    let raced = seal.mark_sent(&on_its_way).await;
    assert!(matches!(raced, Err(SealError::Raced)));
    let mut other = seal.outbox().await.unwrap().remove(0);
    other.entry = on_its_way.entry;
    let raced = seal.mark_sent(&other).await;
    assert!(matches!(raced, Err(SealError::Raced)));
    assert_eq!(files(seal.dir()), before);
}

/// The number of an entry set aside isn't given out again with a head taken
/// from Agora
#[tokio::test]
async fn an_adopted_head_goes_on_numbering() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let agora = uploaded(&seal, 3).await;
    save(&seal, &state(4)).await;
    let item = seal.outbox().await.unwrap().remove(0);
    let outbox = seal.dir().join("outbox");
    std::fs::rename(
        outbox.join(format!("{:020}.json", item.ord)),
        outbox.join(format!("{:020}-x.displaced", item.ord)),
    )
    .unwrap();
    std::fs::remove_file(seal.dir().join("head.json")).unwrap();
    let lock = seal.lock().await.unwrap();
    let from = seal.clone();
    let fetch = |sha| {
        let from = from.clone();
        async move { from.read_blob(&sha).await.map_err(Into::into) }
    };
    let (keys, now) = (keys(), state(4));
    seal.adopt_server_head(
        &lock,
        &agora.line,
        &trusted(),
        &keys,
        Some(&now),
        fetch,
    )
    .await
    .unwrap();
    let head = seal.head().await.unwrap().unwrap();
    assert_eq!(head.next_ord, item.ord + 1);
}

/// Cut in the middle of writing a blob: no record names the file, so it is
/// named by the check and swept by the next removal, in `lost/` too (third
/// review, 7)
#[tokio::test]
async fn a_blob_cut_short_is_swept() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let mut agora = uploaded(&seal, 3).await;
    let two = on_top(&seal).await[2].entry_hash();
    cut::after(Some(1));
    let policy = KeyframePolicy::default();
    let kind = StateEntryKind::Snapshot;
    let cut_save = seal
        .append_state(&keys(), &policy, kind, &state(2), at())
        .await;
    cut::after(None);
    assert!(cut_save.is_err());
    let lost = seal.dir().join("lost/x/sealed/blobs");
    std::fs::create_dir_all(&lost).unwrap();
    std::fs::write(lost.join(format!("{two}.writing")), "sealed").unwrap();
    let writing = || {
        let all = files(seal.dir()).into_keys();
        all.filter(|p| p.extension().is_some_and(|x| x == "writing"))
            .count()
    };
    assert_eq!(writing(), 2);
    write(&seal, &act_for(vec![two], 1), &[]).await.unwrap();
    assert!(agora.drain(&seal).await.is_none());
    assert_eq!(checked(&seal, &[], &[two]).await.still_here.len(), 3);
    assert_eq!(remove(&seal, &[]).await.unwrap().blobs, 3);
    assert_eq!(writing(), 0);
    assert!(checked(&seal, &[], &[two]).await.is_done());
}

/// Content that isn't here, and a record that doesn't parse, are named (third
/// review, 8)
#[tokio::test]
async fn what_is_missing_or_damaged_is_named() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build_two(&seal).await;
    save(&seal, &state(3)).await;
    let l = on_top(&seal).await;
    let blobs = seal.dir().join("blobs");
    std::fs::remove_file(blobs.join(sha(&l[2]).to_hex())).unwrap();
    let read = opens(&seal, &l[2].entry_hash()).await.unwrap_err();
    assert!(
        matches!(&read, OpenError::NotHere(h) if h.seq == 2),
        "{read}"
    );
    assert_eq!(
        read.to_string(),
        "the sealed content of entry 2 isn't on this machine"
    );
    let ord = seal.head().await.unwrap().unwrap().next_ord;
    let tmp = seal.dir().join(format!("outbox/{ord:020}.tmp"));
    std::fs::write(&tmp, "{").unwrap();
    let policy = KeyframePolicy::default();
    let kind = StateEntryKind::Snapshot;
    let saved = seal
        .append_state(&keys(), &policy, kind, &state(4), at())
        .await
        .unwrap_err();
    assert!(
        matches!(&saved, SealError::UnreadableRecord(p) if *p == tmp),
        "{saved}"
    );
    std::fs::remove_file(&tmp).unwrap();
    let head = seal.dir().join("head.json");
    std::fs::write(&head, "").unwrap();
    let read = seal.head().await.unwrap_err();
    assert!(matches!(&read, SealError::UnreadableRecord(p) if *p == head));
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
            Err(ReopenError::Seal(SealError::AskAgora(h)))
                if h.entry_hash == agora.line.last().unwrap().entry_hash()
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
        seal.check_erase(&keys(), &l, &trusted(), &[], up, &[], versions)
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
        seal.check_erase(&keys(), &l, &trusted(), accepted, up, &[], &[two])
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
        .check_erase(&keys(), &l, &trusted(), &[], up, &[], &[one])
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
    /// Every act signed
    signed: Vec<SealedStateAct>,
    /// Versions only a set-aside line has whose content went
    went: HashSet<Sha256Hex>,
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
            signed: Vec::new(),
            went: HashSet::new(),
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

    /// Agora takes one entry, and nobody here hears of it
    async fn unanswered(&mut self) {
        if self.draw(3) == 0 {
            self.trace.push("no answer".into());
            self.agora.mute = true;
            self.agora.drain(&self.seal).await;
            self.agora.mute = false;
        }
    }

    /// Another run comes in between two of an erase or a rebase: a removal, or
    /// a drain, or both. Neither takes what it may not
    async fn in_between(&mut self) {
        if self.draw(3) == 0 {
            self.trace.push("drain in between".into());
            self.agora.drain(&self.seal).await;
        }
        if self.draw(2) == 0 {
            self.trace.push("removal in between".into());
            let leaves = match self.draw(2) {
                0 => self.leaves(),
                _ => Vec::new(),
            };
            let removed =
                remove_with(&self.seal, &self.accepted, &leaves).await;
            removed.unwrap_or_else(|e| self.fail(format!("removing: {e}")));
            self.look().await;
        }
    }

    async fn drain(&mut self) {
        self.unanswered().await;
        self.in_between().await;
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

    /// What Agora says now of every act there was
    fn leaves(&self) -> Vec<EraseLeave> {
        let taken = |a: &&SealedStateAct| {
            !self.agora.refused.contains(&a.act().signing_bytes())
        };
        let acts = self.signed.iter().filter(taken);
        acts.map(EraseLeave::said_yes).collect()
    }

    async fn removal(&mut self) {
        let leaves = self.leaves();
        self.cut();
        let cut_short = remove_with(&self.seal, &self.accepted, &leaves).await;
        cut::after(None);
        if cut_short.is_err() {
            let again = remove_with(&self.seal, &self.accepted, &leaves).await;
            again.unwrap_or_else(|e| self.fail(format!("removing: {e}")));
        }
        let named: Vec<_> = self.named.iter().copied().collect();
        let check =
            checked_with(&self.seal, &self.accepted, &leaves, &named).await;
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
            let mut rest = check.clone();
            if !rest.left.waiting.is_empty() {
                // Set aside with its line before Agora took it, and the key
                // was revoked: the operator signs again, and that does it
                let l = on_top(&self.seal).await;
                let main = Versions::of(&l);
                let mut waiting = Vec::new();
                for v in &rest.left.waiting {
                    if main.get(&v.entry_hash).is_some() {
                        self.fail(format!("nothing sends it: {check:?}"));
                    }
                    waiting.push(v.entry_hash);
                }
                self.acts += 1;
                self.trace.push("signed again for a set-aside line".into());
                self.signed.push(act_for(waiting, self.acts));
                let (leaves, accepted) = (self.leaves(), &self.accepted);
                let removed = remove_with(&self.seal, accepted, &leaves).await;
                removed.unwrap_or_else(|e| self.fail(format!("removing: {e}")));
                rest =
                    checked_with(&self.seal, accepted, &leaves, &named).await;
            }
            // Only what another act would name: the same state elsewhere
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
            self.signed.extend(acts.last().cloned());
        }
        self.trace.push(format!("{} signed again", acts.len()));
        self.rebase(&acts).await;
        self.waiting.retain(|a| !refused.contains(a));
        self.waiting.extend(acts);
        if self.agora.drain(&self.seal).await.is_some() {
            self.fail("refused again");
        }
        self.waiting.clear();
    }

    /// Onto Agora's line. Run until it is done, cut once or not
    async fn rebase(&mut self, acts: &[SealedStateAct]) {
        let acts: Vec<_> = acts.iter().map(yes).collect();
        self.cut();
        let mut tries = 0;
        loop {
            let line = self.agora.line.clone();
            let lock = self.seal.lock().await.unwrap();
            let done = self
                .seal
                .rebase_with_acts(
                    &lock,
                    &keys(),
                    &line,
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
            self.in_between().await;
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
        self.named.extend(versions.iter().copied());
        self.waiting.push(act.clone());
        self.signed.push(act.clone());
        self.cut();
        let first = write(&self.seal, &act, &self.accepted).await;
        cut::after(None);
        if first.is_err() {
            self.in_between().await;
            match write(&self.seal, &act, &self.accepted).await {
                Ok(()) => {}
                // Nothing was written, and the message names it: the operator
                // erases that one too, or puts the record back
                Err(ReopenError::Stuck {
                    why: OpenError::DamagedRecord(_),
                    ..
                }) if self.damaged => {
                    self.trace.push("stuck at a damaged record".into());
                    self.waiting.pop();
                    self.signed.pop();
                    self.named.retain(|v| !versions.contains(v));
                    return;
                }
                Err(e) => self.fail(format!("an erase: {e}")),
            }
        }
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
        self.unanswered().await;
        self.trace.push(format!("Agora restored to {to}"));
        self.agora.line.truncate(to);
        self.rebase(&[]).await;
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
            // One only a set-aside line has: here while its act names another
            // that Agora hasn't taken
            if versions.get(&hash).is_none() && !self.done.contains(&hash) {
                let mut waits = false;
                for act in &self.waiting {
                    let named = named_by(act);
                    if !named.contains(&hash) {
                        continue;
                    }
                    for n in named {
                        let main = versions.get(n);
                        let on_it = main.and_then(|v| v.erased_by);
                        waits |= main.is_some()
                            && !on_it.is_some_and(|t| {
                                on_agora.contains(&t.entry_hash)
                            })
                            && !self.sent_once(n).await;
                    }
                }
                let mut here = false;
                for line in lines.lines() {
                    let on_it = Versions::of(line);
                    for b in
                        on_it.get(&hash).into_iter().flat_map(|v| v.blobs())
                    {
                        here |= self.seal.read_blob(&b).await.is_ok();
                    }
                }
                // And only while Agora takes an act that names it
                let names = |a: &SealedStateAct| {
                    named_by(a).contains(&hash)
                        && !self
                            .agora
                            .refused
                            .contains(&a.act().signing_bytes())
                };
                if !here
                    && self.named.contains(&hash)
                    && self.went.insert(hash)
                    && !self.signed.iter().any(names)
                {
                    self.fail(format!("{} went for a refused act", v.seq));
                }
                if waits && !here {
                    self.fail(format!("{} went before its act's rest", v.seq));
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

fn named_by(act: &SealedStateAct) -> &[Sha256Hex] {
    match &act.act().deed {
        Deed::Erase { versions } => versions,
        Deed::BringBack { .. } => unreachable!(),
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
