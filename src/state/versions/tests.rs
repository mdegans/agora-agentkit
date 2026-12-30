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
    let blob = |seq: u8| Sha256Hex::from([seq + 1; 32]);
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
    same.blob.as_mut().unwrap().sha256 = Sha256Hex::from([3; 32]);
    assert_eq!(l.put(same), Err(P::ContentReused));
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
