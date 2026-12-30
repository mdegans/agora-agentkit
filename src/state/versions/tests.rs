use super::*;
use crate::ids::AgentId;
use crate::state::chain::{BlobRef, STATE_ENTRY_VERSION};
use StateEntryKind as K;
use VersionProblem as P;

const WHOLE: BlobEncoding = BlobEncoding::Keyframe;

/// A line built entry by entry; signatures aren't these rules' business
#[derive(Default)]
struct Line {
    versions: Versions,
    hashes: Vec<Sha256Hex>,
}

impl Line {
    fn entry(
        &self,
        kind: K,
        encoding: BlobEncoding,
        target: Option<Sha256Hex>,
    ) -> StateEntry {
        let seq = self.hashes.len() as u64;
        StateEntry {
            agora_state_entry: STATE_ENTRY_VERSION,
            agent_id: AgentId::from(uuid::Uuid::from_u128(1)),
            seq,
            created_at: seq as i64,
            state_at: 0,
            kind,
            prev_hash: self.hashes.last().copied(),
            merged_from: vec![],
            blob: Some(BlobRef {
                sha256: Sha256Hex::from([seq as u8 + 1; 32]),
                size_bytes: 1,
                encoding,
            }),
            target,
            key_gen: 0,
        }
    }

    fn put(&mut self, e: StateEntry) -> Result<Sha256Hex, P> {
        self.versions.check(&e)?;
        let hash = e.entry_hash();
        self.versions.add(hash, &e).expect("just checked");
        self.hashes.push(hash);
        Ok(hash)
    }

    fn add(
        &mut self,
        kind: K,
        encoding: BlobEncoding,
        target: Option<Sha256Hex>,
    ) -> Result<Sha256Hex, P> {
        self.put(self.entry(kind, encoding, target))
    }

    /// genesis, 1 (whole), 2 and 3 (against 1), 4 (whole)
    fn five() -> Self {
        let mut l = Self::default();
        l.add(K::Genesis, WHOLE, None).unwrap();
        let k = l.add(K::Snapshot, WHOLE, None).unwrap();
        for _ in 0..2 {
            l.add(K::Snapshot, BlobEncoding::Delta { base: k }, None)
                .unwrap();
        }
        l.add(K::Snapshot, WHOLE, None).unwrap();
        l
    }

    fn erase(&mut self, i: usize) -> Result<Sha256Hex, P> {
        self.add(K::Deleted, WHOLE, Some(self.hashes[i]))
    }
}

#[test]
fn a_target_is_an_earlier_version_of_this_line() {
    let mut l = Line::five();
    let tombstone = l.erase(2).unwrap();
    let elsewhere = Sha256Hex::from([0xee; 32]);
    for kind in [K::Deleted, K::Reencoded, K::Snapshot] {
        // Not on the line, the genesis, a tombstone
        for target in [elsewhere, l.hashes[0], tombstone] {
            assert_eq!(l.add(kind, WHOLE, Some(target)), Err(P::NotAVersion));
        }
        // Erased already
        assert_eq!(l.add(kind, WHOLE, Some(l.hashes[2])), Err(P::Erased));
    }
    for kind in [K::Deleted, K::Reencoded] {
        assert_eq!(l.add(kind, WHOLE, None), Err(P::NoTarget));
    }
    for kind in [K::Genesis, K::ArchivedPrior] {
        assert_eq!(
            l.add(kind, WHOLE, Some(l.hashes[1])),
            Err(P::TargetNotAllowed)
        );
    }
}

#[test]
fn a_copy_from_before_a_loss_can_only_be_erased() {
    let mut l = Line::five();
    let prior = l.add(K::ArchivedPrior, WHOLE, None).unwrap();
    for kind in [K::Reencoded, K::Snapshot] {
        assert_eq!(l.add(kind, WHOLE, Some(prior)), Err(P::NotAVersion));
    }
    l.add(K::Deleted, WHOLE, Some(prior)).unwrap();
    assert!(l.versions.is_erased(&prior));
}

#[test]
fn the_newest_state_stays() {
    let mut l = Line::five();
    assert_eq!(l.erase(4), Err(P::NewestState));
    // Something follows it: a version brought back, here
    l.add(K::Snapshot, WHOLE, Some(l.hashes[1])).unwrap();
    l.erase(4).unwrap();
    assert_eq!(l.versions.newest().unwrap().head.seq, 5);
}

#[test]
fn no_erase_strands_another_version() {
    let mut l = Line::five();
    let h = l.hashes.clone();
    assert_eq!(l.erase(1), Err(P::Strands { seq: 2 }));
    // 2 is erased too, 3 is stored again
    l.erase(2).unwrap();
    assert_eq!(l.erase(1), Err(P::Strands { seq: 3 }));
    let again = l.add(K::Reencoded, WHOLE, Some(h[3])).unwrap();
    // Read from its own entry while that opens, whatever was stored since
    let own = *l.versions.copy_of(&h[3]).unwrap();
    assert_eq!((own.entry.entry_hash, own.base), (h[3], Some(h[1])));
    let moved = l.versions.moved_by_erasing(&h[1]);
    assert_eq!(moved.len(), 1);
    assert_eq!((moved[0].0, moved[0].1), (h[3], own));
    assert_eq!(moved[0].2.entry.entry_hash, again);
    l.erase(1).unwrap();
    let copy = l.versions.copy_of(&h[3]).unwrap();
    assert_eq!((copy.entry.entry_hash, copy.base), (again, None));
    assert_eq!(l.versions.copy_of(&h[1]), None);
    // Nothing new is a difference against what was erased, or against a
    // tombstone
    let delta = |base| BlobEncoding::Delta { base };
    let tombstone = *l.hashes.last().unwrap();
    assert_eq!(l.add(K::Snapshot, delta(h[1]), None), Err(P::ErasedBase));
    assert_eq!(
        l.add(K::Snapshot, delta(tombstone), None),
        Err(P::DeltaBase)
    );
    l.add(K::Snapshot, delta(again), None).unwrap();
    // The place 3 was stored again in now carries another version, so 3
    // can't go without it
    assert_eq!(l.erase(3), Err(P::Strands { seq: 8 }));
}

#[test]
fn an_erase_takes_every_place_a_version_is_stored_in() {
    let mut l = Line::five();
    let h = l.hashes.clone();
    l.add(K::Reencoded, WHOLE, Some(h[2])).unwrap();
    l.erase(2).unwrap();
    assert_eq!(l.versions.erased_blobs(), HashSet::from([blob(2), blob(5)]));
}

#[test]
fn sealed_content_is_needed_whole_and_its_own() {
    let mut l = Line::five();
    let (one, two) = (l.hashes[1], l.hashes[2]);
    for (kind, target) in [
        (K::Snapshot, None),
        (K::Snapshot, Some(two)),
        (K::ArchivedPrior, None),
        (K::Deleted, Some(two)),
        (K::Reencoded, Some(two)),
    ] {
        let mut bare = l.entry(kind, WHOLE, target);
        bare.blob = None;
        assert_eq!(l.put(bare), Err(P::NoContent), "{kind:?}");
    }
    for kind in [K::Deleted, K::Snapshot] {
        assert_eq!(
            l.add(kind, BlobEncoding::Delta { base: one }, Some(two)),
            Err(P::NotWhole)
        );
    }
    // A "reason" that is the erased version's own content
    let mut same = l.entry(K::Deleted, WHOLE, Some(two));
    same.blob.as_mut().unwrap().sha256 = blob(2);
    assert_eq!(l.put(same), Err(P::ContentReused));
    // A copy from before a loss is never a difference
    let delta = BlobEncoding::Delta { base: one };
    assert_eq!(l.add(K::ArchivedPrior, delta, None), Err(P::NotWhole));
}

/// `Line::entry`'s content at `seq`
fn blob(seq: u8) -> Sha256Hex {
    Sha256Hex::from([seq + 1; 32])
}

/// Every seal draws a new nonce, so no honest entry names another's content.
/// Shared, it would survive the erase of either, and a tombstone's reason
/// could be erased with a version (reviews of 2026-12-30: H1, R2)
#[test]
fn no_entry_of_any_kind_names_anothers_content() {
    let mut l = Line::five();
    l.erase(2).unwrap();
    let three = Some(l.hashes[3]);
    // A live version's, a tombstone's, an erased one's
    for taken in [blob(4), blob(5), blob(2)] {
        for (kind, target) in [
            (K::Snapshot, None),
            (K::ArchivedPrior, None),
            (K::Genesis, None),
            (K::Snapshot, three),
            (K::Reencoded, three),
            (K::Deleted, three),
        ] {
            let mut e = l.entry(kind, WHOLE, target);
            e.blob.as_mut().unwrap().sha256 = taken;
            assert_eq!(l.put(e), Err(P::ContentReused), "{kind:?}");
        }
    }
    // On a line that has one all the same (nobody checked it), the content
    // is the first one's: it goes with that, and with nothing else
    for (taken, goes) in [(blob(4), true), (blob(5), false)] {
        let mut l = Line::five();
        l.erase(2).unwrap();
        let mut w = l.entry(K::Snapshot, WHOLE, None);
        w.blob.as_mut().unwrap().sha256 = taken;
        let hash = w.entry_hash();
        assert_eq!(l.versions.add(hash, &w), Err(P::ContentReused));
        l.hashes.push(hash);
        l.add(K::Snapshot, WHOLE, None).unwrap();
        l.erase(6).unwrap();
        assert!(!l.versions.erased_blobs().contains(&taken));
        l.erase(4).unwrap();
        assert_eq!(l.versions.erased_blobs().contains(&taken), goes);
    }
}

/// Where a version is read from only ever changes with a tombstone, to the
/// last copy before it that opens, and then not again by itself
#[test]
fn a_version_moves_only_when_its_place_goes_and_to_the_last_copy() {
    let mut l = Line::five();
    let h = l.hashes.clone();
    let read = |l: &Line| l.versions.copy_of(&h[2]).unwrap().entry.seq;
    let delta = |base| BlobEncoding::Delta { base };
    // Copies: against 1, whole, against 4
    for encoding in [delta(h[1]), WHOLE, delta(h[4])] {
        l.add(K::Reencoded, encoding, Some(h[2])).unwrap();
        assert_eq!(read(&l), 2, "its own entry, while that opens");
    }
    l.add(K::Reencoded, WHOLE, Some(h[3])).unwrap();
    l.erase(1).unwrap();
    assert_eq!(read(&l), 7, "the last one that opens");
    // A later copy changes nothing, until 7's own base goes
    l.add(K::Reencoded, WHOLE, Some(h[2])).unwrap();
    assert_eq!(read(&l), 7);
    // Nor does a tombstone that takes something else
    l.erase(3).unwrap();
    assert_eq!(read(&l), 7);
    l.add(K::Snapshot, WHOLE, None).unwrap();
    l.erase(4).unwrap();
    assert_eq!(read(&l), 10);
}

#[test]
fn the_wire_shape_of_a_problem() {
    let v = serde_json::to_value(crate::state::verify::ChainProblem::Version {
        seq: 7,
        why: P::Strands { seq: 3 },
    });
    assert_eq!(
        v.unwrap(),
        serde_json::json!({
            "problem": "version", "seq": 7, "why": { "strands": { "seq": 3 } }
        })
    );
    assert_eq!(serde_json::to_value(P::Erased).unwrap(), "erased");
}
