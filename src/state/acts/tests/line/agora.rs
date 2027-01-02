//! An erase and Agora: it takes each entry first, whatever cuts a run short,
//! and one it refuses leaves no trace; and histories drawn at random with all
//! of it

use std::collections::BTreeMap;

use super::*;
use crate::client::ActWaits;
use crate::state::storage::{
    Append, EraseCheck, MarkedLocal, Recovery, Said, cut,
};
use crate::state::verify::TrustedKeys;

const NO: Option<Said> = Some(Said::No(ActWaits::NotAuthorised));

fn sha(e: &SignedStateEntry) -> Sha256Hex {
    e.entry.blob.as_ref().unwrap().sha256
}

/// Another act each time, so that one can be refused by itself
fn act_for(versions: Vec<Sha256Hex>, n: usize) -> SealedStateAct {
    let why = format!("Reason {n}.");
    by_key(agent(), Deed::Erase { versions }, &why)
}

async fn checked(seal: &AgentSeal, versions: &[Sha256Hex]) -> EraseCheck {
    let l = on_top(seal).await;
    seal.check_erase(&keys(), &l, &trusted(), whose(&site()), &[], versions)
        .await
        .unwrap()
}

async fn opens(
    seal: &AgentSeal,
    version: &Sha256Hex,
) -> Result<serde_json::Value, OpenError> {
    opens_on(seal, &on_top(seal).await, version).await
}

async fn opens_on(
    seal: &AgentSeal,
    l: &[SignedStateEntry],
    version: &Sha256Hex,
) -> Result<serde_json::Value, OpenError> {
    let lines = aside(seal, l).await;
    let opened = seal.open_anywhere(&keys(), l, &lines, version).await;
    opened.map(|o| o.state)
}

fn head_of(e: &SignedStateEntry) -> HeadRef {
    HeadRef {
        entry_hash: e.entry_hash(),
        seq: e.entry.seq,
    }
}

/// The act on record for an erased version, as its reader is told
async fn on_record(
    seal: &AgentSeal,
    l: &[SignedStateEntry],
    version: &Sha256Hex,
) -> SealedStateAct {
    told(seal, l, version).await.unwrap()
}

async fn told(
    seal: &AgentSeal,
    l: &[SignedStateEntry],
    version: &Sha256Hex,
) -> Result<SealedStateAct, OpenError> {
    let lines = aside(seal, l).await;
    let read = seal.open_anywhere(&keys(), l, &lines, version).await;
    let Err(OpenError::Erased(by)) = read else {
        panic!("{read:?}")
    };
    let all = l.iter().chain(lines.lines().iter().flatten());
    let entry = all
        .map(|e| &e.entry)
        .find(|e| e.entry_hash() == by.entry_hash);
    seal.open_tombstone(&keys(), entry.unwrap()).await
}

/// 0 to `n` on Agora
async fn uploaded(seal: &AgentSeal, n: u32) -> Agora {
    build_two(seal).await;
    for n in 3..=n {
        save(seal, &state(n)).await;
    }
    let agora = Agora::default();
    assert!(agora.drain(seal).await.is_none());
    agora
}

/// Refused beforehand, or at the first tombstone, there is nothing of it
/// here: no record, no file, and what follows is sent as ever
#[tokio::test]
async fn a_refused_erase_leaves_no_trace() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let agora = uploaded(&seal, 3).await;
    // 4 is only on a set-aside line
    save(&seal, &state(4)).await;
    let four = on_top(&seal).await.pop().unwrap().entry_hash();
    rebase(&seal, &agora.line(), 5).await;
    assert!(agora.drain(&seal).await.is_none());
    let two = agora.line()[2].entry_hash();
    let before = (files(seal.dir()), agora.line());
    for (n, versions) in [vec![two, four], vec![two], vec![four]]
        .into_iter()
        .enumerate()
    {
        let act = act_for(versions.clone(), n);
        agora.revoke(&act);
        let what = Erase::By(&act);
        let done = run(&seal, Some(&agora), what, &[]).await.unwrap();
        assert_eq!((done.said, &done.not_erased), (NO, &versions));
        assert_eq!((done.tombstones.len(), done.beside.len()), (0, 0));
        assert!((files(seal.dir()), agora.line()) == before, "{n}");
    }
    // With a key in effect it is that act's reason, and no other
    let act = act_for(vec![two, four], 9);
    let what = Erase::By(&act);
    let done = run(&seal, Some(&agora), what, &[]).await.unwrap();
    assert_eq!((done.said, done.not_erased.len()), (None, 0));
    // Beside the line the state it went on to, and the tombstone
    assert_eq!((done.tombstones.len(), done.beside.len()), (1, 2));
    assert!(done.removed.is_complete());
    for v in [two, four] {
        assert_eq!(on_record(&seal, &on_top(&seal).await, &v).await, act);
    }
    assert_eq!(on_top(&seal).await, agora.line());
    assert!(checked(&seal, &[two, four]).await.is_done());
}

/// Agora took the first of two tombstones, and the key was revoked before the
/// second: the first stands under the act that erased it, the second is as it
/// was, and erased later under another
#[tokio::test]
async fn an_erase_refused_half_way_stands_as_far_as_it_was_taken() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let agora = uploaded(&seal, 5).await;
    // 6 and 7 are on a set-aside line, read through 1
    save(&seal, &state(6)).await;
    save(&seal, &state(7)).await;
    let side = on_top(&seal).await;
    let (six, seven) = (side[6].entry_hash(), side[7].entry_hash());
    rebase(&seal, &agora.line(), 9).await;
    assert!(agora.drain(&seal).await.is_none());
    let l = agora.line();
    let (one, two) = (l[1].entry_hash(), l[2].entry_hash());
    let first = act_for(vec![one, two, six], 1);
    // The line, the act, one entry
    agora.answers(Some(4));
    let cut = run(&seal, Some(&agora), Erase::By(&first), &[]).await;
    assert!(matches!(cut, Err(EraseError::Agora(_))), "{cut:?}");
    assert!(seal.is_erasing().await.unwrap());
    assert!(!checked(&seal, &[two]).await.is_done());
    // Nothing comes between
    let before = files(seal.dir());
    let policy = KeyframePolicy::default();
    let kind = StateEntryKind::Snapshot;
    let saved = seal
        .append_state(&keys(), &policy, kind, &state(8), at())
        .await;
    assert!(matches!(saved, Err(SealError::Erasing)));
    {
        let lock = seal.lock().await.unwrap();
        let now = state(8);
        let rebased = seal.rebase_onto(&lock, &keys(), &l, &now).await;
        assert!(matches!(rebased, Err(SealError::Erasing)));
    }
    assert_eq!(files(seal.dir()), before);
    let again = run(&seal, Some(&agora), Erase::By(&first), &[]).await;
    assert!(matches!(again, Err(EraseError::Seal(SealError::Erasing))));
    agora.answers(None);
    agora.revoke(&first);
    let done = finish(&seal, Some(&agora), true).await.unwrap();
    assert_eq!((done.said, &done.not_erased), (NO, &vec![one]));
    // Agora took the act, which names what only a set-aside line has
    assert_eq!((done.tombstones.len(), done.beside.len()), (1, 1));
    assert!(done.removed.is_complete());
    // 1 isn't erased beside the line either, where 7 hangs on it
    assert_eq!(opens(&seal, &one).await.unwrap(), state(1));
    assert_eq!(opens(&seal, &seven).await.unwrap(), state(7));
    assert_eq!(on_top(&seal).await, agora.line());
    save(&seal, &state(8)).await;
    assert!(agora.drain(&seal).await.is_none());
    let second = act_for(vec![one], 2);
    let what = Erase::By(&second);
    let done = run(&seal, Some(&agora), what, &[]).await.unwrap();
    assert!(done.removed.is_complete());
    assert_eq!(on_record(&seal, &on_top(&seal).await, &two).await, first);
    assert_eq!(on_record(&seal, &on_top(&seal).await, &six).await, first);
    assert_eq!(on_record(&seal, &on_top(&seal).await, &one).await, second);
}

/// Agora says yes to the act and then refuses the tombstone: nothing is written
/// beside a line either, for its word was for the act it didn't take
#[tokio::test]
async fn a_yes_taken_back_erases_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let agora = uploaded(&seal, 3).await;
    save(&seal, &state(4)).await;
    let four = on_top(&seal).await.pop().unwrap().entry_hash();
    rebase(&seal, &agora.line(), 5).await;
    assert!(agora.drain(&seal).await.is_none());
    let two = agora.line()[2].entry_hash();
    let before = files(seal.dir());
    agora.fickle();
    let act = act_for(vec![two, four], 1);
    let done = run(&seal, Some(&agora), Erase::By(&act), &[])
        .await
        .unwrap();
    assert_eq!((done.said, done.not_erased), (NO, vec![two, four]));
    assert_eq!(files(seal.dir()), before);
}

/// At a start nothing more is sent, whatever was prepared
#[tokio::test]
async fn a_start_only_settles() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let agora = uploaded(&seal, 3).await;
    let l = agora.line();
    let two = l[2].entry_hash();
    let act = act_for(vec![two], 1);
    // The line twice, and not the act
    agora.answers(Some(2));
    let cut = run(&seal, Some(&agora), Erase::By(&act), &[]).await;
    assert!(matches!(cut, Err(EraseError::Agora(_))));
    let mut check = checked(&seal, &[]).await;
    assert!(check.unfinished_erase && !check.is_done());
    check.unfinished_erase = false;
    assert!(check.is_done(), "only that: {check:?}");
    // Without Agora it can't be known
    let unknown = finish(&seal, None, false).await;
    assert!(matches!(unknown, Err(EraseError::AskAgora)));
    agora.answers(None);
    let done = finish(&seal, Some(&agora), false).await.unwrap();
    assert_eq!((done.said, done.not_erased), (None, vec![two]));
    assert_eq!((agora.line(), on_top(&seal).await), (l.clone(), l));
    assert!(!seal.is_erasing().await.unwrap());
}

/// The file is lost after the first tombstone was recorded, and before anything
/// was deleted: the next start deletes what that one erased, and no more
#[tokio::test]
async fn a_start_removes_what_a_lost_erase_left() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let agora = uploaded(&seal, 4).await;
    let l = agora.line();
    let act = act_for(vec![l[2].entry_hash(), l[3].entry_hash()], 1);
    // The line twice, the act, one tombstone
    agora.answers(Some(4));
    let cut = run(&seal, Some(&agora), Erase::By(&act), &[]).await;
    assert!(matches!(cut, Err(EraseError::Agora(_))));
    agora.answers(None);
    std::fs::remove_file(seal.dir().join("erasing.json")).unwrap();
    let done = finish(&seal, Some(&agora), false).await.unwrap();
    // 2's, and what was sealed for the rest: the act, 3's tombstone
    assert_eq!((done.taken_over, done.removed.blobs), (0, 3));
    assert!(seal.read_blob(&sha(&l[2])).await.is_err());
    assert_eq!(opens(&seal, &l[3].entry_hash()).await.unwrap(), state(3));
    assert!(checked(&seal, &[l[2].entry_hash()]).await.is_done());
    let again = finish(&seal, Some(&agora), false).await.unwrap();
    assert_eq!(again, Erased::default());
}

/// The line isn't the one it was prepared for any more, by a hand that isn't
/// this code's: nothing is written on it
#[tokio::test]
async fn an_erase_prepared_for_another_line_is_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    build_two(&seal).await;
    save(&seal, &state(3)).await;
    save(&seal, &state(4)).await;
    let l = on_top(&seal).await;
    let two = l[2].entry_hash();
    let act = act_for(vec![two], 1);
    let ready = seal.erase_ready(None, &trusted()).await.unwrap();
    {
        let lock = seal.lock().await.unwrap();
        let what = Erase::By(&act);
        seal.prepare_erase(&lock, &keys(), &ready, &[], what, &site())
            .await
            .unwrap();
    }
    keep(&seal, &l[..4]);
    let done = finish(&seal, None, true).await.unwrap();
    assert_eq!(done.said, Some(Said::Moved));
    assert_eq!(on_top(&seal).await, l[..4]);
    assert_eq!(opens(&seal, &two).await.unwrap(), state(2));
}

/// All of it was taken, and the key revoked before that was heard: nobody is
/// asked again about what is done
#[tokio::test]
async fn an_erase_taken_whole_is_not_asked_about_again() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let agora = uploaded(&seal, 3).await;
    save(&seal, &state(4)).await;
    let four = on_top(&seal).await.pop().unwrap().entry_hash();
    rebase(&seal, &agora.line(), 5).await;
    assert!(agora.drain(&seal).await.is_none());
    let two = agora.line()[2].entry_hash();
    let act = act_for(vec![two, four], 1);
    // The line twice, the act, the tombstone
    agora.mute_at(3);
    let cut = run(&seal, Some(&agora), Erase::By(&act), &[]).await;
    assert!(matches!(cut, Err(EraseError::Agora(_))));
    agora.revoke(&act);
    let done = finish(&seal, Some(&agora), true).await.unwrap();
    assert_eq!((done.said, done.taken_over), (None, 1));
    assert_eq!((done.tombstones.len(), done.beside.len()), (1, 2));
    assert!(checked(&seal, &[two, four]).await.is_done());
    // As it was prepared, with what only this machine knows of it
    let last = seal.sent().await.unwrap().pop().unwrap();
    assert_eq!(last.erased_state, Some(plaintext_hash(&state(2))));
}

/// Cut at some steps, here or on the way to Agora or back, and run again: the
/// same end
#[tokio::test]
async fn an_erase_is_finished_from_a_cut() {
    erase_cut(7, false).await;
}

/// Begun with one state key and finished once there is a newer
#[tokio::test]
async fn an_erase_is_finished_under_a_new_generation() {
    erase_cut(7, true).await;
}

/// At every step
#[tokio::test]
#[ignore = "minutes long; run it when the erase or a rebase changes"]
async fn an_erase_is_finished_from_any_cut() {
    erase_cut(1, false).await;
    erase_cut(1, true).await;
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Cut {
    Here,
    /// Agora isn't reached from the nth call on
    There,
    /// The nth call is taken, and its answer lost
    Answer,
}

async fn erase_cut(every: usize, new_generation: bool) {
    for kind in [Cut::Here, Cut::There, Cut::Answer] {
        // How it goes on: the command again; the next start, and then the
        // operator once more; or the same with the file lost
        for (go_on, lost) in [(true, false), (false, false), (false, true)] {
            for n in (0..).step_by(every) {
                let dir = tempfile::tempdir().unwrap();
                let seal = AgentSeal::new(dir.path(), agent());
                hold(&[0]);
                // 2 to 5 are read through 1; 6 is on a set-aside line
                let agora = uploaded(&seal, 5).await;
                save(&seal, &state(6)).await;
                let side = on_top(&seal).await;
                rebase(&seal, &agora.line(), 7).await;
                assert!(agora.drain(&seal).await.is_none());
                let l = agora.line();
                let h = |i: usize| l[i].entry_hash();
                let six = side[6].entry_hash();
                let gone = [h(1), h(3), six];
                let act = act_for(gone.to_vec(), 1);
                match kind {
                    Cut::Here => cut::after(Some(n)),
                    Cut::There => agora.answers(Some(n)),
                    Cut::Answer => {
                        // As if the process had died there as well
                        agora.answers(Some(n + 1));
                        agora.mute_at(n);
                    }
                }
                let first =
                    run(&seal, Some(&agora), Erase::By(&act), &[]).await;
                cut::after(None);
                agora.answers(None);
                agora.mute_at(usize::MAX);
                let why = format!("{kind:?} {n}, {go_on}, {lost}");
                if new_generation {
                    hold(&[0, 1]);
                }
                if first.is_err() {
                    if lost {
                        let file = seal.dir().join("erasing.json");
                        let _ = std::fs::remove_file(file);
                    }
                    let again = finish(&seal, Some(&agora), go_on).await;
                    again.unwrap_or_else(|e| panic!("{why}: {e}"));
                    assert!(!seal.is_erasing().await.unwrap());
                    assert_eq!(on_top(&seal).await, agora.line(), "{why}");
                    // Each is as it was, or erased by the act
                    for (v, n) in gone.iter().zip([1, 3, 6]) {
                        match opens(&seal, v).await {
                            Ok(s) => assert_eq!(s, state(n), "{why}"),
                            Err(OpenError::Erased(_)) => {
                                assert_eq!(
                                    on_record(&seal, &on_top(&seal).await, v)
                                        .await,
                                    act
                                )
                            }
                            Err(e) => panic!("{why}: {e}"),
                        }
                    }
                    save(&seal, &state(8)).await;
                    assert!(agora.drain(&seal).await.is_none());
                    if !checked(&seal, &gone).await.is_done() {
                        let what = Erase::By(&act);
                        run(&seal, Some(&agora), what, &[]).await.unwrap();
                    }
                }
                let check = checked(&seal, &gone).await;
                assert!(check.is_done(), "{why}: {check:?}");
                for i in [1, 3] {
                    assert!(!agora.has(&sha(&l[i])), "{why}");
                }
                for (i, n) in [(2, 2), (4, 4), (5, 5), (6, 7)] {
                    let read = opens(&seal, &h(i)).await.unwrap();
                    assert_eq!(read, state(n), "{why}");
                }
                let now = on_top(&seal).await;
                assert_eq!(now, agora.line());
                assert!(verify_chain(agent(), &now, &trusted()).intact);
                if first.is_ok() {
                    break;
                }
            }
        }
    }
}

/// Before the operator signs, it is said what has to be settled first
#[tokio::test]
async fn what_an_erase_begins_from() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let agora = uploaded(&seal, 3).await;
    let ready = async |agora: Option<&Agora>| {
        let api = agora.map(|a| a as &dyn EraseApi);
        seal.erase_ready(api, &trusted()).await
    };
    let as_agoras = ready(Some(&agora)).await.unwrap();
    assert_eq!(as_agoras.line, agora.line());
    // Agora has anything of it: by a record here, by one it lost since, and
    // by one that isn't here
    assert!(matches!(ready(None).await, Err(EraseError::AgoraHolds)));
    let sent = seal.dir().join("sent");
    for f in std::fs::read_dir(&sent).unwrap() {
        let f = f.unwrap().path();
        std::fs::rename(&f, f.with_extension("lost")).unwrap();
    }
    assert!(matches!(ready(None).await, Err(EraseError::AgoraHolds)));
    std::fs::rename(&sent, dir.path().join("away")).unwrap();
    save(&seal, &state(4)).await;
    assert!(matches!(ready(None).await, Err(EraseError::AgoraHolds)));
    // Something waits, or Agora has another line
    let waits = ready(Some(&agora)).await;
    assert!(matches!(waits, Err(EraseError::NotSent(1))));
    std::fs::rename(seal.dir().join("outbox"), dir.path().join("out")).unwrap();
    let other = ready(Some(&agora)).await.unwrap_err();
    assert_eq!(
        other.to_string(),
        "the history here ends at entry 4, and Agora's at entry 3: settle that \
         first"
    );
    // A line prepared for that isn't the one any more
    let lock = seal.lock().await.unwrap();
    let act = act_for(vec![agora.line()[2].entry_hash()], 1);
    let what = Erase::By(&act);
    let late = seal
        .prepare_erase(&lock, &keys(), &as_agoras, &[], what, &site())
        .await;
    assert!(matches!(late, Err(EraseError::Seal(SealError::NotTheLine))));
}

/// Agora's database put back to before an erase: written again with the act it
/// was, which counts though the key was revoked since. Where its blob store was
/// put back too it can't know that, and refuses: nothing waits for it, and the
/// operator signs anew
#[tokio::test]
async fn an_erase_agora_lost_is_written_again() {
    for store in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let seal = AgentSeal::new(dir.path(), agent());
        let agora = uploaded(&seal, 3).await;
        let l = agora.line();
        let two = l[2].entry_hash();
        let act = act_for(vec![two], 1);
        let what = Erase::By(&act);
        run(&seal, Some(&agora), what, &[]).await.unwrap();
        agora.revoke(&act);
        agora.restore(3, store);
        rebase(&seal, &agora.line(), 3).await;
        assert!(agora.drain(&seal).await.is_none());
        let what = Erase::Owed { but: &[] };
        let done = run(&seal, Some(&agora), what, &[]).await.unwrap();
        let mut by = act;
        if store {
            assert_eq!((done.said, &done.not_erased), (NO, &vec![two]));
            // It reads as erased here all the same, and what follows goes
            assert!(opens(&seal, &two).await.is_err());
            save(&seal, &state(4)).await;
            assert!(agora.drain(&seal).await.is_none());
            let but = Erase::Owed { but: &[two] };
            let done = run(&seal, Some(&agora), but, &[]).await.unwrap();
            assert_eq!(done, Erased::default());
            by = act_for(vec![two], 2);
            let what = Erase::By(&by);
            run(&seal, Some(&agora), what, &[]).await.unwrap();
        }
        assert_eq!(on_record(&seal, &on_top(&seal).await, &two).await, by);
        assert!(checked(&seal, &[two]).await.is_done());
        assert_eq!(on_top(&seal).await, agora.line());
    }
}

/// 2 is read through 1, both are erased, and Agora forgot both, acts and all.
/// It refuses 2's, whose key was revoked: 1's waits for that, since 2's content
/// is on Agora only, and both go once 2 is signed for anew
#[tokio::test]
async fn what_a_refused_one_hangs_on_stays_owed_with_it() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let agora = uploaded(&seal, 3).await;
    let l = agora.line();
    let (one, two) = (l[1].entry_hash(), l[2].entry_hash());
    let acts = [act_for(vec![two], 1), act_for(vec![one], 2)];
    for act in &acts {
        run(&seal, Some(&agora), Erase::By(act), &[]).await.unwrap();
    }
    agora.revoke(&acts[0]);
    agora.restore(4, true);
    rebase(&seal, &l, 3).await;
    assert!(agora.drain(&seal).await.is_none());
    let owed = async |but: &[Sha256Hex]| {
        let what = Erase::Owed { but };
        run(&seal, Some(&agora), what, &[]).await.unwrap()
    };
    let done = owed(&[]).await;
    assert_eq!((done.said, &done.not_erased), (NO, &vec![two, one]));
    assert_eq!(owed(&[two]).await, Erased::default());
    let act = act_for(vec![two], 3);
    run(&seal, Some(&agora), Erase::By(&act), &[])
        .await
        .unwrap();
    assert_eq!(owed(&[]).await.tombstones.len(), 1);
    assert_eq!(on_record(&seal, &on_top(&seal).await, &two).await, act);
    assert_eq!(on_record(&seal, &on_top(&seal).await, &one).await, acts[1]);
    assert!(checked(&seal, &[one, two]).await.is_done());
}

/// An agent kept here erases by itself. If it uploads later, Agora is shown the
/// act in place of the content; where it refuses that, the history on Agora
/// goes on from before the version, and nothing waits
#[tokio::test]
async fn an_agent_kept_here_can_upload_later() {
    for revoked in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let seal = AgentSeal::new(dir.path(), agent());
        build_two(&seal).await;
        save(&seal, &state(3)).await;
        let l = on_top(&seal).await;
        let two = l[2].entry_hash();
        let act = act_for(vec![two], 1);
        let what = Erase::By(&act);
        let done = run(&seal, None, what, &[]).await.unwrap();
        assert!(done.removed.is_complete());
        assert!(seal.sent().await.unwrap().is_empty());
        let agora = Agora::default();
        if revoked {
            agora.revoke(&act);
            let refused = agora.drain(&seal).await.unwrap();
            assert_eq!(refused.entry_hash(), two);
            rebase(&seal, &agora.line(), 3).await;
        }
        assert!(agora.drain(&seal).await.is_none());
        assert_eq!(on_top(&seal).await, agora.line());
        assert!(!agora.has(&sha(&l[2])));
        assert_eq!(on_record(&seal, &on_top(&seal).await, &two).await, act);
        assert_eq!(opens(&seal, &l[3].entry_hash()).await.unwrap(), state(3));
    }
}

/// A version brought back goes to Agora first, with its act. Refused, there is
/// nothing of it here, and the agent's state is what it was
#[tokio::test]
async fn a_version_is_brought_back_once_agora_took_it() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let agora = uploaded(&seal, 3).await;
    seal.enroll().await.unwrap();
    let mut local_store = store(&seal);
    local_store.save_marked(agent(), state(3)).await.unwrap();
    let l = agora.line();
    let (one, after) = (l[1].entry_hash(), l[3].entry_hash());
    let act = |why: &str| {
        by_key(
            agent(),
            Deed::BringBack {
                version: one,
                after,
            },
            why,
        )
    };
    let before = files(seal.dir());
    let bad = act("A thief's.");
    agora.revoke(&bad);
    let done = back_by(&seal, Some(&agora), &bad).await.unwrap();
    assert_eq!((done.said, done.brought_back), (NO, None));
    assert_eq!((files(seal.dir()), agora.line()), (before, l.clone()));
    assert_eq!(local(&seal).await, state(3));

    let good = act("It was better.");
    let done = back_by(&seal, Some(&agora), &good).await.unwrap();
    let now = agora.line();
    let head = now.last().unwrap();
    assert_eq!(done.brought_back.unwrap().entry_hash, head.entry_hash());
    assert!(!done.state_kept);
    assert_eq!(on_top(&seal).await, now);
    assert_eq!(local(&seal).await, state(1));
    let said = seal.act_in(&keys(), &head.entry).await.unwrap();
    assert_eq!(said, Some(good));
    let recovery = seal.recover(Some(&plaintext_hash(&state(1)))).await;
    assert!(matches!(recovery.unwrap(), Recovery::Intact(_)));
    save(&seal, &state(4)).await;
    assert!(agora.drain(&seal).await.is_none());
}

/// Cut anywhere, and run again or settled at the next start: it is there whole,
/// state and all, or not at all
#[tokio::test]
async fn bringing_back_is_finished_from_any_cut() {
    for kind in [Cut::Here, Cut::There, Cut::Answer] {
        for go_on in [true, false] {
            for n in 0.. {
                let dir = tempfile::tempdir().unwrap();
                let seal = AgentSeal::new(dir.path(), agent());
                let agora = uploaded(&seal, 3).await;
                let mut local_store = store(&seal);
                local_store.save_marked(agent(), state(3)).await.unwrap();
                let l = agora.line();
                let deed = Deed::BringBack {
                    version: l[1].entry_hash(),
                    after: l[3].entry_hash(),
                };
                let act = by_key(agent(), deed, "It was better.");
                match kind {
                    Cut::Here => cut::after(Some(n)),
                    Cut::There => agora.answers(Some(n)),
                    Cut::Answer => {
                        agora.answers(Some(n + 1));
                        agora.mute_at(n);
                    }
                }
                let first = back_by(&seal, Some(&agora), &act).await;
                cut::after(None);
                agora.answers(None);
                agora.mute_at(usize::MAX);
                let why = format!("{kind:?} {n}, {go_on}");
                if first.is_err() {
                    let done = finish(&seal, Some(&agora), go_on).await;
                    done.unwrap_or_else(|e| panic!("{why}: {e}"));
                }
                assert!(!seal.is_erasing().await.unwrap());
                let now = on_top(&seal).await;
                assert_eq!(now, agora.line(), "{why}");
                let there = now.len() > l.len();
                let is = if there { state(1) } else { state(3) };
                assert_eq!(local(&seal).await, is, "{why}");
                let hash = plaintext_hash(&is);
                let head = seal.head().await.unwrap().unwrap();
                assert_eq!(head.plaintext_sha256, Some(hash), "{why}");
                if first.is_ok() {
                    assert!(there);
                    break;
                }
            }
        }
    }
}

/// A state written unsealed is in no history, so nothing is written over it:
/// neither one from before, nor one from while Agora couldn't be reached
#[tokio::test]
async fn bringing_back_never_loses_a_state() {
    use crate::state::storage::SealFailureKind;
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let agora = uploaded(&seal, 3).await;
    seal.enroll().await.unwrap();
    let mut local_store = store(&seal);
    local_store.save_marked(agent(), state(4)).await.unwrap();
    let unsealed = plaintext_hash(&state(4));
    let kind = SealFailureKind::Act;
    let l = agora.line();
    let deed = Deed::BringBack {
        version: l[1].entry_hash(),
        after: l[3].entry_hash(),
    };
    let act = by_key(agent(), deed, "It was better.");
    seal.record_seal_failed(unsealed, kind).await.unwrap();
    let refused = back_by(&seal, Some(&agora), &act).await;
    assert!(matches!(refused, Err(EraseError::NotSaved)));
    std::fs::remove_file(seal.dir().join("seal_failed.json")).unwrap();
    // Nor where nothing says so
    let refused = back_by(&seal, Some(&agora), &act).await;
    assert!(matches!(refused, Err(EraseError::NotSaved)));
    local_store.save_marked(agent(), state(3)).await.unwrap();

    // The line twice, and the entry, whose answer is lost
    agora.mute_at(2);
    assert!(back_by(&seal, Some(&agora), &act).await.is_err());
    local_store.save_marked(agent(), state(4)).await.unwrap();
    seal.record_seal_failed(unsealed, kind).await.unwrap();
    let done = finish(&seal, Some(&agora), false).await.unwrap();
    assert!(done.brought_back.is_some() && done.state_kept);
    assert_eq!(local(&seal).await, state(4));
    let recovery = seal.recover(Some(&unsealed)).await.unwrap();
    assert!(matches!(recovery, Recovery::SealFailed(..)), "{recovery:?}");
}

/// Kept here at first: the entry waits like any other, and is sent with its act
/// later. Where Agora refuses that, its history goes on from before it; and one
/// erased before it was sent needs no act, for that went with its content
#[tokio::test]
async fn a_version_brought_back_here_can_be_uploaded_later() {
    for (revoked, erased) in [(false, false), (true, false), (false, true)] {
        let dir = tempfile::tempdir().unwrap();
        let seal = AgentSeal::new(dir.path(), agent());
        build_two(&seal).await;
        let l = on_top(&seal).await;
        let deed = Deed::BringBack {
            version: l[1].entry_hash(),
            after: l[2].entry_hash(),
        };
        let act = by_key(agent(), deed, "It was better.");
        let done = back_by(&seal, None, &act).await.unwrap();
        let back = done.brought_back.unwrap().entry_hash;
        assert!(seal.sent().await.unwrap().is_empty());
        save(&seal, &state(3)).await;
        if erased {
            let erase = act_for(vec![back], 1);
            run(&seal, None, Erase::By(&erase), &[]).await.unwrap();
        }
        let agora = Agora::default();
        if revoked {
            agora.revoke(&act);
            let refused = agora.drain(&seal).await.unwrap();
            assert_eq!(refused.entry_hash(), back);
            rebase(&seal, &agora.line(), 3).await;
        }
        assert!(agora.drain(&seal).await.is_none());
        assert_eq!(on_top(&seal).await, agora.line());
        match opens(&seal, &back).await {
            Ok(read) => assert_eq!((read, erased), (state(1), false)),
            Err(e) => assert!(erased, "{e}"),
        }
    }
}

/// What stops an erase half way never stops the agent: Agora's database put
/// back in between, and a record damaged in between
#[tokio::test]
async fn an_erase_cut_short_never_stops_the_agent() {
    for damaged in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let seal = AgentSeal::new(dir.path(), agent());
        let agora = uploaded(&seal, 3).await;
        save(&seal, &state(4)).await;
        let side = on_top(&seal).await;
        rebase(&seal, &agora.line(), 5).await;
        assert!(agora.drain(&seal).await.is_none());
        let l = agora.line();
        let one = l[1].entry_hash();
        let act = act_for(vec![one], 1);
        let what = Erase::By(&act);
        agora.answers(Some(if damaged { 5 } else { 4 }));
        assert!(run(&seal, Some(&agora), what, &[]).await.is_err());
        agora.answers(None);
        if damaged {
            let file = file_of(&seal, &side[4]);
            let whole = std::fs::read(&file).unwrap();
            let mut item: OutboxItem = serde_json::from_slice(&whole).unwrap();
            let bad = signing_key_from_bytes(&[7; 32]);
            item.entry = side[4].entry.clone().sign(&bad);
            std::fs::write(&file, serde_json::to_vec(&item).unwrap()).unwrap();
            let stopped = finish(&seal, Some(&agora), true).await;
            assert!(
                matches!(
                    &stopped,
                    Err(EraseError::Reopen(ReopenError::Seal(
                        SealError::NotBelieved(_)
                    )))
                ),
                "{stopped:?}"
            );
            // 4 is read through it, once its record is whole again
            assert!(seal.read_blob(&sha(&l[1])).await.is_ok());
            std::fs::write(&file, whole).unwrap();
        } else {
            agora.restore(l.len() - 1, false);
            let done = finish(&seal, Some(&agora), true).await.unwrap();
            assert_eq!(done.said, Some(Said::Moved));
            assert_eq!(done.not_erased, [one]);
            rebase(&seal, &agora.line(), 5).await;
        }
        assert!(!seal.is_erasing().await.unwrap());
        save(&seal, &state(6)).await;
        assert!(agora.drain(&seal).await.is_none());
        run(&seal, Some(&agora), what, &[]).await.unwrap();
        assert!(checked(&seal, &[one]).await.is_done());
        for (e, n) in side[2..].iter().zip(2..) {
            assert_eq!(opens(&seal, &e.entry_hash()).await.unwrap(), state(n));
        }
    }
}

/// What Agora has after the line here is taken over only if it is an erase:
/// a state saved elsewhere is the operator's to settle
#[tokio::test]
async fn only_an_erase_is_taken_over() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let agora = uploaded(&seal, 3).await;
    let elsewhere = tempfile::tempdir().unwrap();
    let other = AgentSeal::new(elsewhere.path(), agent());
    for (path, bytes) in files(seal.dir()) {
        let to = other.dir().join(path.strip_prefix(seal.dir()).unwrap());
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::write(to, bytes).unwrap();
    }
    let l = agora.line();
    let one = l[1].entry_hash();
    let act = act_for(vec![one], 1);
    let what = Erase::By(&act);
    run(&other, Some(&agora), what, &[]).await.unwrap();
    // Not on a copy that isn't the one its entry names
    let copy = sha(&agora.line()[4]);
    agora.bend(&copy);
    let bent = finish(&seal, Some(&agora), false).await;
    assert!(matches!(bent, Err(EraseError::BadBlob(b)) if b == copy));
    assert_eq!(on_top(&seal).await, l);
    agora.bend(&copy);
    let done = finish(&seal, Some(&agora), false).await.unwrap();
    // 2 and 3 stored again, and the tombstone
    assert_eq!((done.taken_over, done.removed.blobs), (3, 1));
    assert_eq!(on_top(&seal).await, agora.line());
    assert_eq!(on_record(&seal, &on_top(&seal).await, &one).await, act);
    assert_eq!(opens(&seal, &l[3].entry_hash()).await.unwrap(), state(3));
    save(&other, &state(4)).await;
    assert!(agora.drain(&other).await.is_none());
    let done = finish(&seal, Some(&agora), false).await.unwrap();
    assert_eq!(done, Erased::default());
    assert_eq!(on_top(&seal).await.len(), agora.line().len() - 1);
}

/// An answer that comes back after a rebase set its entry aside, or for
/// another entry under the same number, marks nothing as sent. One that is in
/// `sent/` already is fine
#[tokio::test]
async fn only_the_entry_agora_took_is_marked() {
    let dir = tempfile::tempdir().unwrap();
    let seal = AgentSeal::new(dir.path(), agent());
    let agora = uploaded(&seal, 3).await;
    save(&seal, &state(4)).await;
    let on_its_way = seal.outbox().await.unwrap().remove(0);
    rebase(&seal, &agora.line(), 5).await;
    let before = files(seal.dir());
    let raced = seal.mark_sent(&on_its_way).await;
    assert!(matches!(raced, Err(SealError::Raced)));
    let sent = seal.sent().await.unwrap().pop().unwrap();
    seal.mark_sent(&sent).await.unwrap();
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
        &agora.line(),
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
    let agora = uploaded(&seal, 3).await;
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
    assert_eq!(checked(&seal, &[two]).await.still_here.len(), 2);
    let act = act_for(vec![two], 1);
    let what = Erase::By(&act);
    let done = run(&seal, Some(&agora), what, &[]).await.unwrap();
    assert_eq!(done.removed.blobs, 3);
    assert_eq!(writing(), 0);
    assert!(checked(&seal, &[two]).await.is_done());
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
        seal.check_erase(&keys(), &l, &trusted(), whose(&site()), &[], versions)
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
        seal.check_erase(
            &keys(),
            &l,
            &trusted(),
            whose(&site()),
            accepted,
            &[two],
        )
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
    let check = seal
        .check_erase(&keys(), &l, &trusted(), whose(&site()), &[], &[one])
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

/// Cut between any two renames, a rebase leaves an outbox a drain can go on
/// with
#[tokio::test]
async fn a_cut_rebase_leaves_an_outbox_that_still_goes() {
    for n in 0..=4 {
        let dir = tempfile::tempdir().unwrap();
        let seal = AgentSeal::new(dir.path(), agent());
        let agora = uploaded(&seal, 3).await;
        for i in 4..=7 {
            save(&seal, &state(i)).await;
        }
        let lock = seal.lock().await.unwrap();
        cut::after(Some(n));
        let (line, now) = (agora.line(), state(7));
        let run = seal.rebase_onto(&lock, &keys(), &line, &now).await;
        cut::after(None);
        assert!(run.is_err());
        drop(lock);
        // It asserts that each follows Agora's last
        assert!(agora.drain(&seal).await.is_none());
        assert_eq!(agora.line().len(), 8 - n);
    }
}

/// Histories drawn at random: an agent kept here at first or not; saves,
/// copies from before a loss, versions brought back, drains, erases, keys
/// revoked, Agora restored to an earlier point, records damaged, saves cut,
/// another machine that erases or saves; and runs cut short here, on the way
/// there or back, with the file lost or not, or uploads switched on or off in
/// the middle, or with a start and a drain beside them. After each step:
///
/// - every version opens with its own text, or is erased by a tombstone;
/// - the act a reader is told is one Agora said yes to, or one of an agent it
///   had nothing of;
/// - what waits can always be sent;
/// - once an erase says "done", nothing of it is in a file
#[tokio::test]
async fn random_histories_with_agora() {
    histories(0..8, false).await;
}

/// The same, where the agent gets new state keys on the way, also while an
/// erase isn't finished
#[tokio::test]
async fn random_histories_over_generations() {
    histories(0..8, true).await;
}

/// Many more, for a change to any of it (minutes)
#[tokio::test]
#[ignore = "minutes long; run it when the erase or a rebase changes"]
async fn many_random_histories_with_agora() {
    histories(8..408, false).await;
}

#[tokio::test]
#[ignore = "minutes long; run it when the erase, a rebase or the keys change"]
async fn many_random_histories_over_generations() {
    histories(8..408, true).await;
}

async fn histories(seeds: std::ops::Range<u64>, generations: bool) {
    // One by itself, to look into
    let only: Option<u64> = std::env::var("HISTORY_SEED")
        .ok()
        .and_then(|s| s.parse().ok());
    for seed in only.map_or(seeds, |s| s..s + 1) {
        let mut drawn = Drawn::new(seed).await;
        drawn.generation = generations.then_some(0);
        drawn.run().await;
    }
}

struct Drawn {
    seed: u64,
    rng: u64,
    _dir: tempfile::TempDir,
    seal: AgentSeal,
    agora: Agora,
    uploads: bool,
    /// The agent's state, and the last number used
    now: serde_json::Value,
    n: u32,
    texts: BTreeMap<String, serde_json::Value>,
    signed: Vec<SealedStateAct>,
    /// What Agora said yes to once, or nobody had to
    accepted_acts: Vec<SealedStateAct>,
    accepted: Vec<HeadRef>,
    /// A record was damaged: what it was about may be named with it, or read
    /// as before
    damaged: bool,
    /// Versions saved on another machine: their content may be on Agora only
    theirs: Vec<Sha256Hex>,
    /// Another machine wrote, and this one hasn't caught up
    behind: bool,
    /// An older runner came between an erase and its end: only a start settles
    /// it then, and the save it began is kept, set aside
    older: bool,
    /// The current state key's, if it gets new ones
    generation: Option<u32>,
    trace: Vec<String>,
}

impl Drawn {
    async fn new(seed: u64) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let seal = AgentSeal::new(dir.path(), agent());
        hold(&[0]);
        build_two(&seal).await;
        seal.enroll().await.unwrap();
        store(&seal).save_marked(agent(), state(2)).await.unwrap();
        Self {
            seed,
            rng: seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1,
            _dir: dir,
            seal,
            agora: Agora::default(),
            uploads: !seed.is_multiple_of(3),
            now: state(2),
            n: 2,
            texts: BTreeMap::new(),
            signed: Vec::new(),
            accepted_acts: Vec::new(),
            accepted: Vec::new(),
            damaged: false,
            theirs: Vec::new(),
            behind: false,
            older: false,
            generation: None,
            trace: Vec::new(),
        }
    }

    fn draw(&mut self, n: usize) -> usize {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        (self.rng % n as u64) as usize
    }

    /// A new state key is current from here on, the older ones held
    fn new_generation(&mut self) {
        if let Some(g) = &mut self.generation {
            *g += 1;
            hold(&(0..=*g).collect::<Vec<_>>());
            self.trace.push(format!("generation {g}"));
        }
    }

    fn fail(&self, why: impl std::fmt::Display) -> ! {
        cut::after(None);
        panic!("seed {} {:?}: {why}", self.seed, self.trace)
    }

    /// The line here. A state saved elsewhere has no record on this machine
    async fn line(&self) -> Vec<SignedStateEntry> {
        on_top_with(&self.seal, &self.agora.line()).await
    }

    async fn opens(
        &self,
        version: &Sha256Hex,
    ) -> Result<serde_json::Value, OpenError> {
        opens_on(&self.seal, &self.line().await, version).await
    }

    fn api(&self) -> Option<&Agora> {
        self.uploads.then_some(&self.agora)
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
            .unwrap_or_else(|e| self.fail(format!("a save: {e}")));
        self.write_now().await;
    }

    /// The agent's own store has its state, as a session leaves it
    async fn write_now(&self) {
        let now = self.now.clone();
        store(&self.seal).save_marked(agent(), now).await.unwrap();
    }

    /// What may happen to an erase that was cut, before a start settles it.
    /// `true`: its file is gone, and Agora may have taken some of it
    async fn meanwhile(&mut self) -> bool {
        let file = self.seal.dir().join("erasing.json");
        if !file.exists() {
            return false;
        }
        self.new_generation();
        match self.draw(5) {
            0 if self.uploads => {
                let no = [401, 403, 404, 422][self.draw(4)];
                self.trace.push(format!("Agora says {no}"));
                self.agora.refuses(Some(no));
                let start = finish(&self.seal, self.api(), false).await;
                self.agora.refuses(None);
                match start {
                    Err(why) if !why.passes() => {}
                    done => self.fail(format!("refused for good: {done:?}")),
                }
                if file.exists() {
                    self.fail("a refusal for good keeps the file");
                }
                // It is itself again, and what it took is taken over
                if let Err(why) = finish(&self.seal, self.api(), false).await {
                    self.fail(format!("after a refusal: {why}"));
                }
                true
            }
            1 => {
                self.older_runner(&file).await;
                false
            }
            _ => false,
        }
    }

    /// One that doesn't know the erase's file, nor the one of what another
    /// machine wrote: it sweeps, and begins a save that is cut
    async fn older_runner(&mut self, file: &std::path::Path) {
        let elsewhere = self.seal.dir().join("from_agora.json");
        let (swept, begun) = (self.draw(2) == 0, self.draw(3));
        self.trace.push(format!("an older runner, {swept} {begun}"));
        self.older = true;
        let away = |p: &std::path::Path| p.with_extension("away");
        let hide = [file, &elsewhere];
        for p in hide.iter().filter(|p| p.exists()) {
            std::fs::rename(p, away(p)).unwrap();
        }
        if swept {
            self.seal.remove_unnamed_blobs().await.unwrap();
        }
        if begun > 0 {
            self.n += 1;
            self.begin(&state(self.n), begun == 2).await;
        }
        for p in hide.iter().filter(|p| away(p).exists()) {
            std::fs::rename(away(p), p).unwrap();
        }
        if begun > 0 {
            let early = finish(&self.seal, self.api(), false).await;
            if !matches!(early, Err(EraseError::Seal(SealError::NotRecovered)))
            {
                self.fail(format!("beside an older save: {early:?}"));
            }
            let now = plaintext_hash(&local(&self.seal).await);
            self.seal.recover(Some(&now)).await.unwrap();
        }
    }

    /// Begin a save, cut before the head moves: `.json` or still `.tmp`
    async fn begin(&self, next: &serde_json::Value, renamed: bool) {
        let item = {
            let lock = self.seal.lock().await.unwrap();
            let head = self.seal.head().await.unwrap().unwrap().head;
            let said = plaintext(next);
            let append = Append {
                kind: StateEntryKind::Snapshot,
                plaintext: &said,
                plaintext_sha256: Some(plaintext_hash(next)),
                state_at: at(),
                parent: Some(head),
            };
            let policy = KeyframePolicy::default();
            let made = self.seal.prepare(&lock, &keys(), &policy, append).await;
            made.unwrap().item
        };
        if renamed {
            let outbox = self.seal.dir().join("outbox");
            let name = |ext| outbox.join(format!("{:020}.{ext}", item.ord));
            std::fs::rename(name("tmp"), name("json")).unwrap();
        }
    }

    async fn run(mut self) {
        for step in 1..=12 {
            if step % 4 == 0 {
                self.new_generation();
            }
            match self.draw(15) {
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
                5 => self.drain().await,
                6 if !self.uploads => {
                    self.trace.push("uploads".into());
                    self.uploads = true;
                    self.drain().await;
                }
                6..=8 => self.erase().await,
                9 => self.revoke(),
                10 => self.restore().await,
                11 => self.damage().await,
                12 => self.cut_save().await,
                _ => self.elsewhere().await,
            }
            self.look().await;
        }
        self.trace.push("the end".into());
        self.uploads = true;
        self.drain().await;
        self.look().await;
        if self.line().await != self.agora.line() {
            self.fail("Agora doesn't have it all");
        }
    }

    /// A save cut before the head was moved: before or after the agent's own
    /// state was written. No erase begins before a load looked at it
    async fn cut_save(&mut self) {
        let was = self.now.clone();
        self.n += 1;
        let next = state(self.n);
        let (renamed, written) = (self.draw(2) == 0, self.draw(2) == 0);
        self.trace
            .push(format!("save {} cut, {renamed} {written}", self.n));
        self.begin(&next, renamed).await;
        let early = finish(&self.seal, self.api(), false).await;
        if !matches!(early, Err(EraseError::Seal(SealError::NotRecovered))) {
            self.fail(format!("beside a cut save: {early:?}"));
        }
        self.now = if written { next } else { was };
        self.write_now().await;
        let hash = plaintext_hash(&self.now);
        let found = self.seal.recover(Some(&hash)).await.unwrap();
        let as_it_is = match found {
            Recovery::Committed(_) => written,
            Recovery::Intact(_) => !written,
            _ => false,
        };
        if !as_it_is {
            self.fail(format!("recovered as {found:?}"));
        }
        self.drain().await;
    }

    /// Another machine of the agent's erases, saves, or both, and this one goes
    /// on from there
    async fn elsewhere(&mut self) {
        if !self.uploads {
            return;
        }
        self.drain().await;
        let dir = tempfile::tempdir().unwrap();
        let other = AgentSeal::new(dir.path(), agent());
        std::fs::create_dir_all(other.dir().join("outbox")).unwrap();
        for (path, bytes) in files(self.seal.dir()) {
            let to = path.strip_prefix(self.seal.dir()).unwrap();
            let to = other.dir().join(to);
            std::fs::create_dir_all(to.parent().unwrap()).unwrap();
            std::fs::write(to, bytes).unwrap();
        }
        let l = on_top_with(&other, &self.agora.line()).await;
        let versions = Versions::of(&l);
        let newest = versions.newest().unwrap().head.entry_hash;
        let live: Vec<_> = versions
            .iter()
            .filter(|v| v.erased_by.is_none())
            .map(|v| v.head.entry_hash)
            .filter(|v| *v != newest)
            .collect();
        let what = self.draw(5);
        self.trace.push(format!("elsewhere {what}"));
        let mut erased = None;
        for step in [what & 1, what >> 1] {
            if step == 0 {
                self.n += 1;
                let next = state(self.n);
                let policy = KeyframePolicy::default();
                let kind = StateEntryKind::Snapshot;
                let saved = other
                    .append_state(&keys(), &policy, kind, &next, at())
                    .await
                    .unwrap();
                self.theirs.push(saved.entry_hash);
                if self.agora.drain(&other).await.is_some() {
                    self.fail("a save elsewhere is refused");
                }
            } else if erased.is_none() && !live.is_empty() {
                let one = live[self.draw(live.len())];
                let act = act_for(vec![one], self.signed.len());
                self.signed.push(act.clone());
                self.accepted_acts.push(act.clone());
                let what = Erase::By(&act);
                let done =
                    run(&other, Some(&self.agora), what, &self.accepted).await;
                match done {
                    // The same state may be the one the agent is in
                    Err(EraseError::Reopen(_)) => {}
                    Err(why) => self.fail(format!("elsewhere: {why}")),
                    Ok(_) => erased = Some(one),
                }
            }
        }
        // What this machine still has it can read all the while, whatever it
        // is told and wherever it is cut
        self.behind = true;
        let cut = self.cut();
        let first = finish(&self.seal, self.api(), false).await;
        self.uncut();
        if let (Err(why), false) = (&first, cut)
            && !self.damage_stops(why)
        {
            self.fail(format!("taking over: {why}"));
        }
        self.look().await;
        if let Err(why) = finish(&self.seal, self.api(), false).await
            && !self.damage_stops(&why)
        {
            self.fail(format!("taking over: {why}"));
        }
        if self.line().await != self.agora.line() {
            self.rebase().await;
            self.look().await;
            self.drain().await;
            if let Err(why) = finish(&self.seal, self.api(), false).await
                && !self.damage_stops(&why)
            {
                self.fail(format!("after going on from there: {why}"));
            }
        }
        self.behind = false;
        if let Some(one) = erased
            && !matches!(self.opens(&one).await, Err(OpenError::Erased(_)))
        {
            self.fail("erased elsewhere, and still read here");
        }
    }

    /// A start removes nothing beside a record that doesn't verify. The
    /// operator goes on without it with the next erase
    fn damage_stops(&self, why: &EraseError) -> bool {
        self.damaged
            && matches!(
                why,
                EraseError::Seal(SealError::NotBelieved(_))
                    | EraseError::Reopen(ReopenError::Seal(
                        SealError::NotBelieved(_)
                    ))
            )
    }

    async fn bring_back(&mut self) {
        if self.uploads {
            self.drain().await;
        }
        let l = self.line().await;
        let versions = Versions::of(&l);
        let newest = versions.newest().unwrap().head.entry_hash;
        let mut candidates = Vec::new();
        for v in versions.iter().filter(|v| {
            v.kind == StateEntryKind::Snapshot && v.erased_by.is_none()
        }) {
            let hash = v.head.entry_hash;
            if hash != newest
                && let Ok(state) = self.opens(&hash).await
            {
                candidates.push((hash, state));
            }
        }
        if candidates.is_empty() {
            return;
        }
        let (version, back) =
            candidates.swap_remove(self.draw(candidates.len()));
        self.trace.push("bring back".into());
        let unsaved = self.draw(5) == 0;
        let after = l.last().unwrap().entry_hash();
        let act = by_key(
            agent(),
            Deed::BringBack { version, after },
            "It was better.",
        );
        if unsaved {
            // Written, and cut before anything said that it isn't sealed
            self.trace.push("over a state in no history".into());
            let before = self.kept().await;
            let lost = state(1000 + self.n);
            store(&self.seal)
                .save_marked(agent(), lost.clone())
                .await
                .unwrap();
            let no = back_by(&self.seal, self.api(), &act).await;
            if !matches!(no, Err(EraseError::NotSaved)) {
                self.fail(format!("over a state in no history: {no:?}"));
            }
            if local(&self.seal).await != lost || self.kept().await != before {
                self.fail("a state in no history is gone, or something is not");
            }
            self.write_now().await;
        }
        let refused = self.uploads && self.draw(4) == 0;
        let before = self.kept().await;
        let was = self.now.clone();
        if refused {
            self.trace.push("with a key not in effect".into());
            self.agora.revoke(&act);
        }
        self.older = false;
        let cut = self.cut();
        let first = back_by(&self.seal, self.api(), &act).await;
        self.uncut();
        let mut lost = false;
        let done = match first {
            Ok(done) => Some(done),
            Err(why) if !cut => self.fail(format!("bringing back: {why}")),
            Err(why) => {
                self.trace.push(format!("cut: {why}"));
                let file = self.seal.dir().join("erasing.json");
                lost = self.meanwhile().await;
                if !lost && self.uploads && file.exists() && self.draw(4) == 0 {
                    lost = true;
                    self.trace.push("the file lost".into());
                    std::fs::remove_file(file).unwrap();
                }
                let go_on = self.draw(2) == 0 && !self.older;
                match finish(&self.seal, self.api(), go_on).await {
                    Ok(done) => Some(done),
                    Err(e) if self.damage_stops(&e) => None,
                    Err(e) => self.fail(format!("not finished: {e}")),
                }
            }
        };
        let head = self.seal.head().await.unwrap().unwrap().head;
        if done.and_then(|d| d.brought_back) == Some(head) {
            if refused {
                self.fail("a refused act brought a version back");
            }
            self.now = back;
            if local(&self.seal).await != self.now {
                self.fail("the agent's state isn't the one brought back");
            }
        } else if refused && !self.older && self.kept().await != before {
            self.fail("a refused act left something");
        } else {
            self.now = was;
            if lost && head != l.last().map(head_of).unwrap() {
                // Cut between its record and its state, and the file lost: a
                // load says that the state isn't the head's, and it is saved
                self.trace.push("on record, and not its state".into());
                self.save_next().await;
            }
            if lost && self.agora.line().len() > self.line().await.len() {
                // Agora took it, and nothing here knows: the operator's
                self.trace.push("Agora has it".into());
                let taken = self.agora.line().pop().unwrap();
                self.theirs.push(taken.entry_hash());
                self.rebase().await;
            }
        }
    }

    /// Now and then, a cut here, on the way to Agora or on the way back
    fn cut(&mut self) -> bool {
        let at = self.draw(14);
        match self.draw(6) {
            0 => cut::after(Some(at)),
            1 => self.agora.answers(Some(at % 7)),
            2 => {
                self.agora.answers(Some(at % 7 + 1));
                self.agora.mute_at(at % 7);
            }
            _ => return false,
        }
        self.trace.push(format!("cut at {at}"));
        true
    }

    fn uncut(&self) {
        cut::after(None);
        self.agora.answers(None);
        self.agora.mute_at(usize::MAX);
    }

    async fn drain(&mut self) {
        if !self.uploads {
            return;
        }
        if self.draw(3) == 0 {
            self.trace.push("no answer".into());
            self.agora.mute();
            self.agora.drain(&self.seal).await;
            self.agora.unmute();
        }
        let refused = self.agora.drain(&self.seal).await;
        self.trace.push(format!("drain, {}", refused.is_none()));
        if refused.is_some() {
            // Only an erase from before it uploaded: the operator goes on from
            // Agora's line
            self.rebase().await;
            if self.agora.drain(&self.seal).await.is_some() {
                self.fail("uploads are stuck");
            }
        }
        if self.agora.line().len() != self.line().await.len() {
            self.fail("something wasn't sent");
        }
        self.owed().await;
    }

    async fn rebase(&mut self) {
        let line = self.agora.line();
        if self.draw(2) == 0 {
            let at = self.draw(8);
            self.trace.push(format!("rebase cut at {at}"));
            cut::after(Some(at));
        }
        for last in [false, true] {
            let lock = self.seal.lock().await.unwrap();
            let done = self
                .seal
                .rebase_onto(&lock, &keys(), &line, &self.now)
                .await;
            drop(lock);
            cut::after(None);
            match done {
                Ok(_) => {
                    // What followed a state from elsewhere that Agora lost: the
                    // operator goes on without it
                    let lines = aside(&self.seal, &self.line().await).await;
                    if !self.theirs.is_empty() {
                        self.accepted = lines.not_believed().to_vec();
                    }
                    return;
                }
                Err(e) if last => self.fail(format!("a rebase: {e}")),
                Err(_) => {}
            }
            if self.draw(2) == 0 {
                self.save_next().await;
            }
        }
    }

    /// Tombstones known here that the line lacks, once nothing waits
    async fn owed(&mut self) {
        let l = self.line().await;
        let mut but: Vec<Sha256Hex> = Vec::new();
        loop {
            let owed = self.seal.owed_tombstones(&l).await.unwrap();
            if owed.iter().all(|t| but.contains(&t.entry.target.unwrap())) {
                return;
            }
            self.trace.push(format!("owed {}", owed.len() - but.len()));
            let what = Erase::Owed { but: &but };
            let done = self.whole(what).await;
            match done {
                Some(done) if !done.not_erased.is_empty() => {
                    // The first of them was refused
                    but.push(done.not_erased[0]);
                }
                _ => return,
            }
        }
    }

    /// Run to its end through a cut or two. `None` if it didn't begin, or was
    /// dropped or lost
    async fn whole(&mut self, what: Erase<'_>) -> Option<Erased> {
        self.older = false;
        let cut = self.cut();
        let accepted = self.accepted.clone();
        if !cut && self.draw(3) == 0 {
            self.beside(what, &accepted).await;
            return None;
        }
        let first = run(&self.seal, self.api(), what, &accepted).await;
        self.uncut();
        let why = match first {
            Ok(done) => return Some(done),
            Err(why) if !cut => {
                // Only what a damaged record holds up
                let stuck = matches!(
                    &why,
                    EraseError::Reopen(ReopenError::Stuck {
                        why: OpenError::DamagedRecord(_)
                            | OpenError::NotHere(_),
                        ..
                    })
                );
                if !(stuck && (self.damaged || !self.theirs.is_empty())) {
                    self.fail(format!("an erase: {why}"));
                }
                self.trace.push("stuck at what isn't here".into());
                return None;
            }
            Err(why) => why,
        };
        self.trace.push(format!("cut: {why}"));
        self.meanwhile().await;
        if !self.seal.is_erasing().await.unwrap() {
            return None;
        }
        if !self.uploads && self.draw(2) == 0 {
            // As a runner that doesn't look for the file
            self.trace.push("uploads, in the middle".into());
            self.agora.drain(&self.seal).await;
            self.uploads = true;
        } else if self.uploads {
            let off = finish(&self.seal, None, false).await;
            if !matches!(off, Err(EraseError::AskAgora)) {
                self.fail(format!("with uploads off: {off:?}"));
            }
        }
        let then = self.draw(4);
        let go_on = then < 2 && !self.older;
        if then == 3 && self.uploads {
            self.trace.push("the file lost".into());
            std::fs::remove_file(self.seal.dir().join("erasing.json")).unwrap();
            // The agent is loaded before a start settles anything
            let now = plaintext_hash(&self.now);
            self.seal.recover(Some(&now)).await.unwrap();
        }
        if go_on && self.draw(3) == 0 {
            self.revoke();
        }
        let done = match finish(&self.seal, self.api(), go_on).await {
            Ok(done) => done,
            // Without its file nobody said what to go on without
            Err(e) if !go_on && self.damage_stops(&e) => return None,
            Err(e) => self.fail(format!("not finished: {e}")),
        };
        go_on.then_some(done)
    }

    /// An erase with a start of the same agent beside it, and drains that
    /// sweep: either of the two may be the one that settles it, and a start
    /// drops what isn't sent
    async fn beside(&mut self, what: Erase<'_>, accepted: &[HeadRef]) {
        self.trace.push("a start beside it".into());
        let (seal, api) = (&self.seal, self.api());
        let after = self.rng as usize % 40;
        let one = run(seal, api, what, accepted);
        let two = async {
            let mut said = Vec::new();
            for n in 0..60 {
                if n >= after && n % 8 == 0 {
                    said.push(finish(seal, api, false).await);
                }
                if n % 3 == 0 {
                    seal.remove_unnamed_blobs().await.unwrap();
                }
                tokio::task::yield_now().await;
            }
            said
        };
        let (one, two) = tokio::join!(one, two);
        for done in std::iter::once(one).chain(two) {
            match done {
                Ok(_) | Err(EraseError::UnderWay) => {}
                // It began while the other was at it
                Err(EraseError::Seal(
                    SealError::Erasing | SealError::Raced,
                )) => {}
                Err(EraseError::Reopen(_))
                    if self.damaged || !self.theirs.is_empty() => {}
                Err(why) if self.damage_stops(&why) => {}
                Err(why) => self.fail(format!("beside: {why}")),
            }
        }
        if let Err(why) = finish(&self.seal, self.api(), false).await
            && !self.damage_stops(&why)
        {
            self.fail(format!("after two runs: {why}"));
        }
    }

    async fn erase(&mut self) {
        if self.uploads {
            // What the command says first
            self.drain().await;
        }
        let l = self.line().await;
        let lines = aside(&self.seal, &l).await;
        let newest = Versions::of(&l).newest().unwrap().head.entry_hash;
        let mut live = Vec::new();
        for v in self.seal.versions_here(&l, &lines) {
            let read = self.opens(&v.entry_hash).await;
            if !matches!(read, Err(OpenError::Erased(_)))
                && v.entry_hash != newest
            {
                live.push(v.entry_hash);
            }
        }
        if live.is_empty() {
            return;
        }
        let mut versions: Vec<Sha256Hex> = (0..1 + self.draw(3))
            .map(|_| live[self.draw(live.len())])
            .collect();
        versions.sort_by_key(Sha256Hex::to_hex);
        versions.dedup();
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
        let act = act_for(versions.clone(), self.signed.len());
        self.signed.push(act.clone());
        self.trace.push(format!("erase {}", versions.len()));
        let refused = self.uploads && self.draw(4) == 0;
        let mut before = self.kept().await;
        if refused {
            self.trace.push("with a key not in effect".into());
            self.agora.revoke(&act);
        } else {
            self.accepted_acts.push(act.clone());
        }
        let done = self.whole(Erase::By(&act)).await;
        let after = self.kept().await;
        // What a tombstone on the line erased before may still have been here
        // (a rebase onto another machine's erase, and no start since): that it
        // goes now is no change, whatever becomes of this act. Nothing that is
        // still a version may need it
        let versions_now = Versions::of(&l);
        for blob in versions_now.erased_blobs() {
            let owed = self.seal.dir().join("blobs").join(blob.to_hex());
            if before.contains_key(&owed) && !after.contains_key(&owed) {
                before.remove(&owed);
                self.nothing_live_needs(&versions_now, &l, blob);
            }
        }
        if refused && !self.older && after != before {
            let changed: Vec<_> = before
                .iter()
                .chain(&after)
                .filter(|(p, b)| {
                    before.get(*p) != Some(*b) || after.get(*p) != Some(*b)
                })
                .map(|(p, _)| p.strip_prefix(self.seal.dir()).unwrap())
                .collect();
            self.fail(format!("a refused erase changed {changed:?}"));
        }
        let Some(done) = done else {
            return;
        };
        if refused != done.not_erased.is_empty() && !refused {
            return;
        }
        let l = self.line().await;
        let check = self
            .seal
            .check_erase(
                &keys(),
                &l,
                &trusted(),
                whose(&site()),
                &self.accepted,
                &versions,
            )
            .await
            .unwrap();
        if refused {
            if check.without_tombstone.len() != versions.len() {
                self.fail("a refused erase erased something");
            }
            return;
        }
        // Only what another act would name, or what a damaged record hides
        let mut rest = check.clone();
        rest.left.same_state.clear();
        rest.left.brought_back.clear();
        rest.owed.clear();
        if !self.theirs.is_empty() {
            rest.left.state_unknown.clear();
        }
        if self.damaged {
            rest.stranded.clear();
            rest.left.state_unknown.clear();
            rest.left.kept.clear();
            rest.still_here.clear();
        }
        if done.said.is_none() && !rest.is_done() {
            self.fail(format!("not done: {check:?}"));
        }
    }

    /// No version of `l` that isn't erased is read from `blob`, or through it.
    /// That each still opens, [`look`](Self::look) sees after every step
    fn nothing_live_needs(
        &self,
        versions: &Versions,
        l: &[SignedStateEntry],
        blob: Sha256Hex,
    ) {
        let blob_of = |hash: &Sha256Hex| {
            let e = l.iter().find(|e| e.entry_hash() == *hash);
            e.map(sha)
        };
        for v in versions.iter().filter(|v| v.erased_by.is_none()) {
            let Some(copy) = versions.copy_of(&v.head.entry_hash) else {
                continue;
            };
            let base = copy.base.as_ref().and_then(blob_of);
            let own = blob_of(&copy.entry.entry_hash);
            if own == Some(blob) || base == Some(blob) {
                self.fail(format!("version {} needs what went", v.head.seq));
            }
        }
    }

    /// Every file but what a sweep takes, and what a cut write left
    async fn kept(&self) -> BTreeMap<std::path::PathBuf, Vec<u8>> {
        self.seal.remove_unnamed_blobs().await.unwrap();
        let mut all = files(self.seal.dir());
        all.retain(|p, _| p.extension().is_none_or(|x| x != "writing"));
        all
    }

    /// The key of one act isn't in effect any more
    fn revoke(&mut self) {
        if self.signed.is_empty() {
            return;
        }
        let i = self.draw(self.signed.len());
        self.trace.push(format!("revoke {i}"));
        self.agora.revoke(&self.signed[i]);
    }

    /// Agora's database is an earlier one, and its store too or not
    async fn restore(&mut self) {
        let len = self.agora.line().len();
        if !self.uploads || len < 3 {
            return;
        }
        let to = 2 + self.draw(len - 1);
        let store = self.draw(2) == 0;
        self.trace.push(format!("Agora restored to {to}, {store}"));
        self.agora.restore(to, store);
        self.rebase().await;
        self.drain().await;
    }

    /// A record set aside is damaged, and the operator goes on without it
    async fn damage(&mut self) {
        let l = self.line().await;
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
    }

    async fn look(&mut self) {
        if std::mem::take(&mut self.older) && self.uploads {
            // It may have swept what was fetched, as a check would find
            if let Err(why) = finish(&self.seal, self.api(), false).await
                && !self.damage_stops(&why)
            {
                self.fail(format!("after an older runner: {why}"));
            }
        }
        let l = self.line().await;
        if !verify_chain(agent(), &l, &TrustedKeys::new(agent_vk())).intact {
            self.fail("the line doesn't verify");
        }
        if self.seal.is_erasing().await.unwrap() {
            self.fail("an erase was left unfinished");
        }
        let lines = aside(&self.seal, &l).await;
        for v in self.seal.versions_here(&l, &lines) {
            let hash = v.entry_hash;
            let known = self.texts.get(&hash.to_hex()).cloned();
            match self.opens(&hash).await {
                Err(OpenError::Erased(_)) => {
                    let by = match told(&self.seal, &l, &hash).await {
                        Ok(by) => by,
                        // Another machine's, and not fetched yet
                        Err(OpenError::NotHere(_)) if self.behind => continue,
                        Err(e) => self.fail(format!("why {}: {e}", v.seq)),
                    };
                    if !self.accepted_acts.contains(&by) {
                        self.fail(format!("{} by a refused act", v.seq));
                    }
                }
                Err(OpenError::DamagedRecord(_) | OpenError::NotHere(_))
                    if self.damaged => {}
                Err(OpenError::NotHere(_)) if self.theirs.contains(&hash) => {}
                Err(e) => self.fail(format!("{} doesn't open: {e}", v.seq)),
                Ok(read) => {
                    let text = known.unwrap_or_else(|| read.clone());
                    if text != read {
                        self.fail(format!("{} says something else", v.seq));
                    }
                    self.texts.insert(hash.to_hex(), text);
                }
            }
        }
    }
}
