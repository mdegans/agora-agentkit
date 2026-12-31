//! Agora as far as an erase goes, for the tests: one line, what it holds, and
//! acts whose key isn't in effect

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use super::*;
use crate::client::{ActWaits, Error as ClientError};
use crate::state::acts::SignedStateAct;
use crate::state::storage::Said;

#[derive(Default)]
struct Held {
    line: Vec<SignedStateEntry>,
    blobs: HashMap<Sha256Hex, Vec<u8>>,
    erased: HashSet<Sha256Hex>,
    refused: HashSet<Vec<u8>>,
    /// The act it took for a version, which it takes again whatever became of
    /// the key
    taken: HashMap<Sha256Hex, Vec<u8>>,
    /// The key goes right after it said yes to the act
    fickle: bool,
    /// It refuses every call with this status
    refuses: Option<reqwest::StatusCode>,
    /// Calls it still answers
    answers: Option<usize>,
    /// It takes one entry more, and its answer never arrives
    mute: bool,
    /// The same for the call this many from now, if that is one
    mute_at: Option<usize>,
}

/// Unreachable
fn gone() -> ClientError {
    ClientError::Url("nobody is there".into())
}

impl Held {
    fn call(&mut self) -> Result<(), ClientError> {
        self.mute_at = match self.mute_at {
            Some(0) => {
                self.mute = true;
                None
            }
            n => n.map(|n| n - 1),
        };
        if let Some(status) = self.refuses {
            return Err(ClientError::Status {
                status,
                body: "{\"error\":\"no\"}".into(),
                retry_after: None,
            });
        }
        match &mut self.answers {
            Some(0) => return Err(gone()),
            Some(n) => *n -= 1,
            None => {}
        }
        Ok(())
    }

    /// `post_entry`, with what stands in for the content of a version erased
    /// before it came
    fn post(
        &mut self,
        e: &SignedStateEntry,
        sealed: Option<&[u8]>,
        act: Option<&SignedStateAct>,
        erased_by: Option<&SignedStateAct>,
    ) -> Said {
        if self.line.contains(e) {
            return Said::Yes;
        }
        if e.entry.prev_hash
            != self.line.last().map(SignedStateEntry::entry_hash)
        {
            return Said::Moved;
        }
        let version = match e.entry.kind {
            StateEntryKind::Reencoded | StateEntryKind::Deleted => {
                e.entry.target.unwrap()
            }
            _ => e.entry_hash(),
        };
        let deleted = e.entry.kind == StateEntryKind::Deleted;
        let back = e.entry.kind == StateEntryKind::Snapshot
            && e.entry.target.is_some();
        // Its act went with its content, if that was erased before it came
        assert_eq!(act.is_some(), deleted || back && erased_by.is_none());
        if let Some(act) = act {
            act.fits(&e.entry).unwrap();
        }
        if let Some(act) = act.filter(|_| back) {
            if self.refused.contains(&act.act.signing_bytes()) {
                return Said::No(ActWaits::NotAuthorised);
            }
        } else if let Some(act) = act.or(erased_by) {
            let act = act.act.signing_bytes();
            if self.refused.contains(&act)
                && self.taken.get(&version) != Some(&act)
            {
                return Said::No(ActWaits::NotAuthorised);
            }
            self.taken.insert(version, act);
        }
        let mut versions = Versions::of(&self.line);
        versions.add(e.entry_hash(), &e.entry).unwrap();
        let sha = e.entry.blob.as_ref().unwrap().sha256;
        match (sealed, erased_by) {
            (Some(sealed), None) => {
                self.blobs.insert(sha, sealed.to_vec());
            }
            _ => assert!(self.erased.insert(sha)),
        }
        if deleted {
            for b in versions.get(&version).unwrap().blobs() {
                self.blobs.remove(&b);
                self.erased.insert(b);
            }
        }
        self.line.push(e.clone());
        Said::Yes
    }
}

#[derive(Default)]
pub(super) struct Agora(Mutex<Held>);

impl Agora {
    /// It has all that is here
    pub async fn of(seal: &AgentSeal) -> Self {
        Self::with(&on_top(seal).await).stocked(seal).await
    }

    pub fn with(line: &[SignedStateEntry]) -> Self {
        let agora = Self::default();
        agora.0.lock().unwrap().line = line.to_vec();
        agora
    }

    async fn stocked(self, seal: &AgentSeal) -> Self {
        for e in &self.line() {
            let sha = e.entry.blob.as_ref().unwrap().sha256;
            match seal.read_blob(&sha).await {
                Ok(b) => self.0.lock().unwrap().blobs.insert(sha, b).is_some(),
                Err(_) => self.0.lock().unwrap().erased.insert(sha),
            };
        }
        self
    }

    pub fn line(&self) -> Vec<SignedStateEntry> {
        self.0.lock().unwrap().line.clone()
    }

    pub fn has(&self, blob: &Sha256Hex) -> bool {
        self.0.lock().unwrap().blobs.contains_key(blob)
    }

    /// Its copy of a blob is damaged, or whole again
    pub fn bend(&self, blob: &Sha256Hex) {
        self.0.lock().unwrap().blobs.get_mut(blob).unwrap()[0] ^= 1;
    }

    /// The key that signed `act` isn't in effect any more
    pub fn revoke(&self, act: &SealedStateAct) {
        let act = act.act().signing_bytes();
        self.0.lock().unwrap().refused.insert(act);
    }

    /// From now on the key of an act is revoked once it was asked about
    pub fn fickle(&self) {
        self.0.lock().unwrap().fickle = true;
    }

    /// It refuses whatever it is asked, or no longer does
    pub fn refuses(&self, status: Option<u16>) {
        self.0.lock().unwrap().refuses =
            status.map(|s| reqwest::StatusCode::from_u16(s).unwrap());
    }

    /// It answers `n` calls more, or all
    pub fn answers(&self, n: Option<usize>) {
        self.0.lock().unwrap().answers = n;
    }

    /// It takes one more entry, and nobody here hears of it
    pub fn mute(&self) {
        self.0.lock().unwrap().mute = true;
    }

    pub fn unmute(&self) {
        self.0.lock().unwrap().mute = false;
    }

    /// The answer to the `n`th call from here is lost, if it takes an entry
    pub fn mute_at(&self, n: usize) {
        let mut held = self.0.lock().unwrap();
        (held.mute, held.mute_at) = (false, Some(n));
    }

    /// Its database is an earlier one: `to` entries. `store`: its blob store
    /// too, which else remembers what was erased and by which act
    pub fn restore(&self, to: usize, store: bool) {
        let mut held = self.0.lock().unwrap();
        held.line.truncate(to);
        if store {
            held.taken.clear();
        }
        held.answers = None;
    }

    /// A drain: every waiting entry in order, up to one it refuses
    pub async fn drain(&self, seal: &AgentSeal) -> Option<SignedStateEntry> {
        let items = seal.outbox().await.unwrap();
        for item in &items {
            let e = &item.entry;
            let version = match e.entry.kind {
                StateEntryKind::Reencoded => e.entry.target.unwrap(),
                _ => e.entry_hash(),
            };
            let act = async |t: &SignedStateEntry| {
                let act = seal.act_in(&keys(), &t.entry).await;
                act.unwrap().map(|act| act.signed().clone())
            };
            let erased_by = items.iter().map(|i| &i.entry).find(|t| {
                t.entry.kind == StateEntryKind::Deleted
                    && t.entry.target == Some(version)
            });
            let erased_by = match erased_by {
                Some(t) => act(t).await,
                None => None,
            };
            let own = match erased_by {
                None => act(e).await,
                Some(_) => None,
            };
            let sha = e.entry.blob.as_ref().unwrap().sha256;
            let sealed = match erased_by {
                None => Some(seal.read_blob(&sha).await.unwrap()),
                Some(_) => None,
            };
            let said = self.0.lock().unwrap().post(
                e,
                sealed.as_deref(),
                own.as_ref(),
                erased_by.as_ref(),
            );
            match said {
                Said::Yes => {}
                Said::No(_) => return Some(e.clone()),
                Said::Moved => panic!("a conflict at seq {}", e.entry.seq),
            }
            if std::mem::take(&mut self.0.lock().unwrap().mute) {
                return None;
            }
            seal.mark_sent(item).await.unwrap();
        }
        None
    }
}

#[async_trait::async_trait]
impl EraseApi for Agora {
    async fn chain(&self) -> Result<Vec<SignedStateEntry>, ClientError> {
        let mut held = self.0.lock().unwrap();
        held.call()?;
        Ok(held.line.clone())
    }

    async fn blob(
        &self,
        sha256: &Sha256Hex,
    ) -> Result<Option<Vec<u8>>, ClientError> {
        let mut held = self.0.lock().unwrap();
        held.call()?;
        match held.blobs.get(sha256) {
            Some(b) => Ok(Some(b.clone())),
            None if held.erased.contains(sha256) => Ok(None),
            None => Err(gone()),
        }
    }

    async fn ask(&self, act: &SignedStateAct) -> Result<Said, ClientError> {
        let mut held = self.0.lock().unwrap();
        held.call()?;
        let act = act.act.signing_bytes();
        if held.refused.contains(&act) {
            return Ok(Said::No(ActWaits::NotAuthorised));
        }
        if held.fickle {
            held.refused.insert(act);
        }
        Ok(Said::Yes)
    }

    async fn send(
        &self,
        entry: &SignedStateEntry,
        sealed: &[u8],
        act: Option<&SignedStateAct>,
    ) -> Result<Said, ClientError> {
        let mut held = self.0.lock().unwrap();
        held.call()?;
        let said = held.post(entry, Some(sealed), act, None);
        match said == Said::Yes && std::mem::take(&mut held.mute) {
            true => Err(gone()),
            false => Ok(said),
        }
    }
}
