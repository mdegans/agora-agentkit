//! An operator's erase, as one step with Agora: each entry is written here
//! only once Agora took it, so there is no tombstone that waits or was
//! refused.
//!
//! 1. [`AgentSeal::erase_ready`], before the operator signs: nothing waits to
//!    be sent, and the line here is Agora's.
//! 2. [`AgentSeal::prepare_erase`] works everything out and seals it into
//!    `sealed/erasing.json`. No history has changed. While that file is there
//!    nothing else is sealed, so nothing comes between.
//! 3. [`AgentSeal::finish_erase`] sends each entry and writes it here once it
//!    is taken, already as sent; then what set-aside lines need; then it
//!    deletes the content, and the file last. Cut anywhere, run it again. A
//!    refusal leaves what was taken before it, and of the rest no trace.
//!
//! An agent Agora holds nothing of goes the same way, with nobody to ask.

use super::*;
use crate::client::{Client, Error as ClientError, StateAuth};
use crate::client::{state_act_waits, state_blob_erased, state_conflict};
use crate::state::acts::SignedStateAct;
use crate::state::verify::{ChainProblem, TrustedKeys, verify_chain};

const ERASING: &str = "erasing.json";

/// What Agora said to an act, or to an entry
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Said {
    Yes,
    No(ActWaits),
    /// Its line went on without this entry
    Moved,
}

/// What an erase needs of Agora. [`AgoraErases`] is the one there is, but for
/// tests
#[async_trait::async_trait]
pub trait EraseApi: Sync {
    async fn chain(&self) -> Result<Vec<SignedStateEntry>, ClientError>;
    /// A sealed blob, `None` if it was erased
    async fn blob(
        &self,
        sha256: &Sha256Hex,
    ) -> Result<Option<Vec<u8>>, ClientError>;
    /// Whether it would take `act` now
    async fn ask(&self, act: &SignedStateAct) -> Result<Said, ClientError>;
    /// Send an entry with its content, a tombstone with its act. One it took
    /// before is taken again
    async fn send(
        &self,
        entry: &SignedStateEntry,
        sealed: &[u8],
        act: Option<&SignedStateAct>,
    ) -> Result<Said, ClientError>;
}

/// [`EraseApi`] over the client
pub struct AgoraErases<'a> {
    pub client: &'a Client,
    pub auth: StateAuth<'a>,
}

fn said<T>(answer: Result<T, ClientError>) -> Result<Said, ClientError> {
    match answer {
        Ok(_) => Ok(Said::Yes),
        Err(e) if let Some(why) = state_act_waits(&e) => Ok(Said::No(why)),
        Err(e) if state_conflict(&e).is_some() => Ok(Said::Moved),
        Err(e) => Err(e),
    }
}

#[async_trait::async_trait]
impl EraseApi for AgoraErases<'_> {
    async fn chain(&self) -> Result<Vec<SignedStateEntry>, ClientError> {
        self.client.get_state_chain(self.auth).await
    }

    async fn blob(
        &self,
        sha256: &Sha256Hex,
    ) -> Result<Option<Vec<u8>>, ClientError> {
        match self.client.get_state_blob(self.auth, sha256).await {
            Err(e) if state_blob_erased(&e) => Ok(None),
            sealed => sealed.map(Some),
        }
    }

    async fn ask(&self, act: &SignedStateAct) -> Result<Said, ClientError> {
        said(self.client.ask_erase(self.auth, act).await)
    }

    async fn send(
        &self,
        entry: &SignedStateEntry,
        sealed: &[u8],
        act: Option<&SignedStateAct>,
    ) -> Result<Said, ClientError> {
        if let Some(blob) = &entry.entry.blob {
            self.client
                .put_state_blob(self.auth, &blob.sha256, sealed)
                .await?;
        }
        said(match act {
            Some(act) => {
                self.client.post_tombstone(self.auth, entry, act).await
            }
            None => self.client.post_state_entry(self.auth, entry).await,
        })
    }
}

/// Why an erase didn't begin, or stopped where it can go on
#[derive(Debug, thiserror::Error)]
pub enum EraseError {
    #[error(transparent)]
    Seal(#[from] SealError),
    #[error(transparent)]
    Open(#[from] OpenError),
    #[error(transparent)]
    Reopen(#[from] ReopenError),
    /// Agora wasn't reached, or answered something else. The same call goes on
    /// from there
    #[error(transparent)]
    Agora(#[from] ClientError),
    #[error(
        "{0} entries wait to be sent to Agora: send them first, or settle what \
         holds them up"
    )]
    NotSent(usize),
    #[error(
        "the history here ends at entry {}, and Agora's {}: settle that first",
        here.seq,
        agora.map_or("is empty".into(), |h| format!("at entry {}", h.seq))
    )]
    NotAgoras {
        here: HeadRef,
        agora: Option<HeadRef>,
    },
    #[error(
        "Agora holds some of this agent's history, so it has to take the erase \
         first: switch uploads on"
    )]
    AgoraHolds,
    #[error("Agora's copy of sealed content {0} isn't what its entry says")]
    BadBlob(Sha256Hex),
    #[error("the history doesn't verify: {0:?}")]
    Chain(Vec<ChainProblem>),
}

impl From<ActError> for EraseError {
    fn from(e: ActError) -> Self {
        Self::Seal(e.into())
    }
}

/// What an erase begins from ([`AgentSeal::erase_ready`])
#[derive(Debug, Clone)]
pub struct EraseReady {
    /// The main line to the local head, verified
    pub line: Vec<SignedStateEntry>,
    pub aside: SetAside,
    agora: bool,
}

/// What to erase
#[derive(Debug, Clone, Copy)]
pub enum Erase<'a> {
    /// What the operator's act names
    By(&'a SealedStateAct),
    /// The tombstones recorded here that the main line lacks
    /// ([`AgentSeal::owed_tombstones`]), with the acts they hold: Agora's
    /// database was restored to before them, or the operator chose between two
    /// lines. `but`: not of these versions, whose act Agora refused, nor of
    /// what they are read through. They stay owed until the operator signs a
    /// new erase of them
    Owed { but: &'a [Sha256Hex] },
}

/// `sealed/erasing.json`
#[derive(Serialize, Deserialize)]
struct Erasing {
    /// Whether Agora has to take each entry first
    agora: bool,
    /// The operator's act, sealed as a tombstone holds it, so that the reason
    /// isn't here in the clear: this one is never written. `None` for
    /// [`Erase::Owed`]
    act: Option<StateEntry>,
    accepted: Vec<HeadRef>,
    /// The main line's, in order
    items: Vec<OutboxItem>,
}

/// What [`AgentSeal::finish_erase`] did
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Erased {
    /// Tombstones on the main line, this time or before a cut
    pub tombstones: Vec<HeadRef>,
    /// Entries written after set-aside lines, this time
    pub beside: Vec<HeadRef>,
    /// The versions whose tombstone Agora didn't take: they are as they were,
    /// here and there
    pub not_erased: Vec<Sha256Hex>,
    /// Why not. `None` beside some in `not_erased`: nothing more was to be sent
    pub said: Option<Said>,
    /// Entries of Agora's that weren't here, taken over
    pub taken_over: usize,
    pub removed: Removed,
}

impl AgentSeal {
    /// What was prepared and isn't finished
    async fn erasing(&self) -> Result<Option<Erasing>, SealError> {
        read_record(self.dir.join(ERASING)).await
    }

    /// Whether [`finish_erase`](Self::finish_erase) has something to finish
    pub async fn is_erasing(&self) -> std::io::Result<bool> {
        exists(&self.dir.join(ERASING)).await
    }

    /// The blobs of what was prepared, for the sweep
    pub(super) async fn erasing_blobs(
        &self,
    ) -> Result<Vec<Sha256Hex>, SealError> {
        let erasing = self.erasing().await?;
        let act = erasing.iter().filter_map(|e| e.act.as_ref()?.blob.as_ref());
        let act = act.map(|b| b.sha256);
        let items = erasing.iter().flat_map(|e| &e.items);
        Ok(items.flat_map(item_blobs).chain(act).collect())
    }

    /// **Before the operator signs.** `api` for an agent whose history is
    /// uploaded: then nothing may wait to be sent, and the line here must be
    /// Agora's. `None` for one Agora holds nothing of. Refused while a fork
    /// waits, and while an erase isn't finished. Each refusal says what to
    /// settle
    pub async fn erase_ready(
        &self,
        api: Option<&dyn EraseApi>,
        trusted: &TrustedKeys,
    ) -> Result<EraseReady, EraseError> {
        let head = self.erase_may_begin().await?;
        let line = match api {
            Some(api) => {
                let waiting = self.outbox().await?.len();
                if waiting > 0 {
                    return Err(EraseError::NotSent(waiting));
                }
                let chain = api.chain().await?;
                let agora = chain.last().map(aside::head_of);
                if agora != Some(head) {
                    return Err(EraseError::NotAgoras { here: head, agora });
                }
                chain
            }
            None => self.own_line(head).await?,
        };
        let report = verify_chain(self.agent_id, &line, trusted);
        if !report.intact {
            return Err(EraseError::Chain(report.problems));
        }
        Ok(EraseReady {
            aside: self.set_aside(&line, trusted).await?,
            line,
            agora: api.is_some(),
        })
    }

    async fn erase_may_begin(&self) -> Result<HeadRef, SealError> {
        if self.is_erasing().await? {
            return Err(SealError::Erasing);
        }
        if self.is_refused().await? {
            return Err(SealError::Refused);
        }
        let head = self.head().await?.ok_or(SealError::NoHead)?;
        match head.displaced.is_empty() {
            true => Ok(head.head),
            false => Err(SealError::Fork),
        }
    }

    /// The line to `head` of an agent Agora holds nothing of. It holds
    /// something if anything was ever sent, or if an entry isn't recorded
    /// here, which then came from there
    async fn own_line(
        &self,
        head: HeadRef,
    ) -> Result<Vec<SignedStateEntry>, EraseError> {
        for ext in ["json", "lost"] {
            if !self.items(SENT, ext).await?.is_empty() {
                return Err(EraseError::AgoraHolds);
            }
        }
        let (here, _) = self.entries_here().await?;
        here.iter()
            .find(|e| e.entry_hash() == head.entry_hash)
            .and_then(|tip| line_to(&here, tip))
            .ok_or(EraseError::AgoraHolds)
    }

    /// Work out an erase and seal it into `sealed/erasing.json`: what has to be
    /// stored again first, then the tombstones, and whether set-aside lines can
    /// follow. Where a version that needs storing again doesn't open here
    /// nothing is written ([`ReopenError::Stuck`]). `ready` is
    /// [`erase_ready`](Self::erase_ready)'s, of now, and `accepted` the records
    /// that don't verify the operator goes on without
    /// ([`SetAside::go_on_without`]). `site` is where a passkey must have
    /// signed.
    ///
    /// Then [`finish_erase`](Self::finish_erase)
    pub async fn prepare_erase(
        &self,
        _lock: &SealLock,
        keys: &SealKeys,
        ready: &EraseReady,
        accepted: &[HeadRef],
        what: Erase<'_>,
        site: &PasskeySite,
    ) -> Result<(), EraseError> {
        self.erase_may_begin().await?;
        let (head, on_line) = self.line_here(&ready.line).await?;
        if ready.agora && !self.outbox().await?.is_empty() {
            return Err(EraseError::NotSent(self.outbox().await?.len()));
        }
        let aside = ready.aside.clone().go_on_without(accepted);
        aside.ensure_believed()?;
        let plan = match what {
            Erase::By(act) => {
                self.plan_erase(keys, &ready.line, &aside, act, site)
                    .await?
            }
            Erase::Owed { but } => {
                let (among, mut waiting) =
                    self.owed(keys, &ready.line, site).await?;
                // Nor what one of those is read through on this line: its
                // content may be gone here, and only Agora has it still
                let mut stay = but.to_vec();
                loop {
                    let held = |w: &Waiting| {
                        let through = on_line.read_through(&w.target);
                        stay.contains(&w.target)
                            || through
                                .iter()
                                .any(|h| stay.contains(&h.entry_hash))
                    };
                    let more: Vec<_> = waiting
                        .iter()
                        .filter(|w| held(w))
                        .map(|w| w.target)
                        .collect();
                    if more.is_empty() {
                        break;
                    }
                    waiting.retain(|w| !more.contains(&w.target));
                    stay.extend(more);
                }
                self.plan(keys, &among, &on_line, head, false, waiting, None)
                    .await?
            }
        };
        let mut at = self.head().await?.ok_or(SealError::NoHead)?;
        self.clear_unfinished(Some(&at)).await?;
        let act = match what {
            Erase::By(act) => {
                let about = About::Erased(
                    *aside::named_by(act.act())
                        .first()
                        .ok_or(VersionProblem::NoTarget)
                        .map_err(SealError::from)?,
                    None,
                );
                let (said, now) = (act.plaintext(), Utc::now());
                let sealed =
                    self.seal_about(keys, &at, &said, now, about).await?;
                Some(sealed.entry.entry)
            }
            Erase::Owed { .. } => None,
        };
        let mut items = Vec::new();
        for owed in plan {
            for (about, plaintext, state_at) in owed.entries() {
                let item = self
                    .seal_about(keys, &at, &plaintext, state_at, about)
                    .await?;
                at = head_after(Some(&at), &item);
                items.push(item);
            }
        }
        let erasing = Erasing {
            agora: ready.agora,
            act,
            accepted: accepted.to_vec(),
            items,
        };
        let bytes =
            serde_json::to_vec_pretty(&erasing).map_err(SealError::from)?;
        write_atomic(&self.dir.join(ERASING), &bytes)
            .await
            .map_err(SealError::from)?;
        Ok(())
    }

    /// Finish what [`prepare_erase`](Self::prepare_erase) prepared, from
    /// wherever it was cut, and take over what Agora has that isn't here. Also
    /// with nothing prepared: **run it at every start**, where `go_on` is
    /// false. Then nothing more is sent: what Agora took stands, and the rest
    /// is dropped, for the operator to ask again.
    ///
    /// - Agora is asked about the act before the first entry goes. A no, then
    ///   or to a tombstone, ends it: [`Erased::not_erased`].
    /// - An error leaves everything where it is. Until it is run again nothing
    ///   is sealed ([`SealError::Erasing`]). But for [`EraseError::Reopen`]:
    ///   what Agora took is recorded, and something here stops the rest, a
    ///   damaged record say. Settle that, and run the same erase again
    /// - Where nobody is asked, `go_on` changes nothing: the act counts as it
    ///   is.
    ///
    /// **Taking over:** Agora may be ahead by tombstones and versions stored
    /// again, which only this agent's key could write: the file was lost, or a
    /// backup of this machine restored. They are fetched and recorded here. No
    /// state is among them; one that is stays the operator's to settle, as
    /// ever
    pub async fn finish_erase(
        &self,
        keys: &SealKeys,
        api: Option<&dyn EraseApi>,
        trusted: &TrustedKeys,
        go_on: bool,
    ) -> Result<Erased, EraseError> {
        let mut out = Erased::default();
        let erasing = self.erasing().await?;
        let agora = match (&erasing, api) {
            (Some(e), None) if e.agora => return Err(EraseError::AgoraHolds),
            (Some(e), _) if !e.agora => None,
            _ => api,
        };
        let items = erasing.as_ref().map_or(&[][..], |e| &e.items);
        let mut line = match agora {
            Some(api) => {
                let chain = api.chain().await?;
                let report = verify_chain(self.agent_id, &chain, trusted);
                if !report.intact {
                    return Err(EraseError::Chain(report.problems));
                }
                out.taken_over = self.take_over(api, &chain, items).await?;
                chain
            }
            None => Vec::new(),
        };
        let Some(erasing) = &erasing else {
            // A tombstone here, and the content too: the file was lost between
            if self.erased_is_here(&line).await? {
                let lock = self.lock().await?;
                self.settle(&lock, keys, &line, trusted, &[], None, &mut out)
                    .await?;
            }
            return Ok(out);
        };
        let act = match &erasing.act {
            Some(sealed) => Some(self.open_tombstone(keys, sealed).await?),
            None => None,
        };
        let mut head = self.head().await?.ok_or(SealError::NoHead)?.head;
        // How many are on the line here already
        let mut done = items
            .iter()
            .position(|i| is(&i.entry, &head))
            .map_or(0, |i| i + 1);
        let follows = items
            .get(done)
            .is_none_or(|i| i.entry.entry.prev_hash == Some(head.entry_hash))
            && (agora.is_none() || line.last().is_some_and(|e| is(e, &head)));
        if !follows {
            out.said = Some(Said::Moved);
        }
        let mut goes = follows && (go_on || agora.is_none());
        // Its word for what only set-aside lines have: it took the act (below),
        // or says yes to one that names nothing more of the main line
        let mut yes = follows && agora.is_none();
        if let (true, 0, Some(api), Some(act)) = (goes, done, agora, &act) {
            match api.ask(act.signed()).await? {
                Said::Yes => yes = items.is_empty(),
                said => (goes, out.said) = (false, Some(said)),
            }
        }
        for item in items.iter().skip(done).take_while(|_| goes) {
            if let Some(api) = agora {
                let said = self.send(keys, api, item).await?;
                if said != Said::Yes {
                    out.said = Some(said);
                    break;
                }
                line.push(item.entry.clone());
            }
            let _lock = self.lock().await?;
            let to = if agora.is_some() { SENT } else { OUTBOX };
            head = self.commit_taken(item, to).await?;
            done += 1;
        }
        let tombstones = |items: &[OutboxItem]| -> Vec<(Sha256Hex, HeadRef)> {
            let of = |i: &OutboxItem| {
                Some((i.tombstone_of()?, aside::head_of(&i.entry)))
            };
            items.iter().filter_map(of).collect()
        };
        out.tombstones =
            tombstones(&items[..done]).iter().map(|(_, t)| *t).collect();
        yes |= !out.tombstones.is_empty();
        out.not_erased =
            tombstones(&items[done..]).iter().map(|(v, _)| *v).collect();
        match agora {
            // Up to here: Agora's may have gone on, or be an earlier one now
            Some(_) => {
                let at = line.iter().position(|e| is(e, &head));
                line.truncate(at.map_or(0, |i| i + 1));
            }
            None => line = self.own_line(head).await?,
        }
        let lock = self.lock().await?;
        let rest = match line.is_empty() {
            // Settled with Agora's line, which isn't this one any more
            true => Ok(()),
            false => {
                let accepted = &erasing.accepted;
                let act = act.as_ref().map(|act| (act, yes));
                self.settle(
                    &lock, keys, &line, trusted, accepted, act, &mut out,
                )
                .await
            }
        };
        if let Err(ReopenError::Seal(SealError::Io(e))) = rest {
            return Err(SealError::Io(e).into());
        }
        step().await.map_err(SealError::from)?;
        tokio::fs::remove_file(self.dir.join(ERASING))
            .await
            .map_err(SealError::from)?;
        sync_dir(&self.dir).await.map_err(SealError::from)?;
        // What was sealed for the rest, which nothing names now
        self.sweep_unnamed(&lock).await?;
        rest?;
        Ok(out)
    }

    /// Whether content of a version erased on `line`, if that is the one here
    /// to its end, is still in a file
    async fn erased_is_here(
        &self,
        line: &[SignedStateEntry],
    ) -> Result<bool, SealError> {
        let head = self.head().await?;
        if !head.is_some_and(|h| line.last().is_some_and(|e| is(e, &h.head))) {
            return Ok(false);
        }
        for v in Versions::of(line).iter().filter(|v| v.erased_by.is_some()) {
            for b in v.blobs() {
                if exists(&self.dir.join(BLOBS).join(b.to_hex())).await? {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// What follows on this machine: the set-aside lines, if there is a word
    /// for the act, and the content
    #[allow(clippy::too_many_arguments)]
    async fn settle(
        &self,
        lock: &SealLock,
        keys: &SealKeys,
        line: &[SignedStateEntry],
        trusted: &TrustedKeys,
        accepted: &[HeadRef],
        act: Option<(&SealedStateAct, bool)>,
        out: &mut Erased,
    ) -> Result<(), ReopenError> {
        // A version on a record that doesn't verify may hang on what goes
        self.set_aside(line, trusted)
            .await?
            .go_on_without(accepted)
            .ensure_believed()?;
        if let Some((act, yes)) = act {
            if yes {
                out.beside = self
                    .write_beside(lock, keys, line, trusted, accepted, act)
                    .await?;
            }
            let aside = self.set_aside(line, trusted).await?;
            out.not_erased = aside::not_erased(line, &aside, act);
        }
        out.removed = self
            .remove_erased_blobs(lock, keys, line, trusted, accepted)
            .await?;
        Ok(())
    }

    async fn send(
        &self,
        keys: &SealKeys,
        api: &dyn EraseApi,
        item: &OutboxItem,
    ) -> Result<Said, EraseError> {
        let entry = &item.entry.entry;
        let blob = entry.blob.as_ref().ok_or(OpenError::NoBlob)?;
        let sealed = self.read_blob(&blob.sha256).await;
        let sealed = sealed.map_err(SealError::from)?;
        let act = match item.tombstone_of() {
            Some(_) => Some(self.open_tombstone(keys, entry).await?),
            None => None,
        };
        let act = act.as_ref().map(SealedStateAct::signed);
        Ok(api.send(&item.entry, &sealed, act).await?)
    }

    /// Record what `chain` has after the local head, if that is only what an
    /// erase writes: from `items` where it is one of
    /// them. How many
    async fn take_over(
        &self,
        api: &dyn EraseApi,
        chain: &[SignedStateEntry],
        items: &[OutboxItem],
    ) -> Result<usize, EraseError> {
        let Some(head) = self.head().await? else {
            return Ok(0);
        };
        let Some(at) = chain.iter().position(|e| is(e, &head.head)) else {
            return Ok(0);
        };
        let more = &chain[at + 1..];
        let erases = |e: &SignedStateEntry| {
            matches!(
                e.entry.kind,
                StateEntryKind::Deleted | StateEntryKind::Reencoded
            )
        };
        if !more.iter().all(erases) {
            return Ok(0);
        }
        for e in more {
            let item = match items.iter().find(|i| i.entry == *e) {
                Some(item) => item.clone(),
                None => {
                    if let Some(blob) = &e.entry.blob
                        && let Some(sealed) = api.blob(&blob.sha256).await?
                    {
                        let _lock = self.lock().await?;
                        if sha256(&sealed) != blob.sha256 {
                            return Err(EraseError::BadBlob(blob.sha256));
                        }
                        let path =
                            self.dir.join(BLOBS).join(blob.sha256.to_hex());
                        write_atomic(&path, &sealed)
                            .await
                            .map_err(SealError::from)?;
                    }
                    let head = self.head().await?.ok_or(SealError::NoHead)?;
                    OutboxItem {
                        ord: head.next_ord,
                        entry: e.clone(),
                        plaintext_sha256: None,
                        keyframe_after: None,
                        displaced: None,
                        beside: false,
                        erased_state: None,
                    }
                }
            };
            let lock = self.lock().await?;
            // Nothing was saved meanwhile
            let now = self.head().await?.ok_or(SealError::NoHead)?.head;
            if e.entry.prev_hash != Some(now.entry_hash) {
                return Err(SealError::Raced.into());
            }
            self.commit_taken(&item, SENT).await?;
            drop(lock);
        }
        Ok(more.len())
    }

    /// Record `item`, which the line goes on with, in `to` and move the head:
    /// a cut between them is run again
    pub(super) async fn commit_taken(
        &self,
        item: &OutboxItem,
        to: &str,
    ) -> Result<HeadRef, SealError> {
        let path = self.dir.join(to).join(ord_name(item.ord, "json"));
        write_atomic(&path, &serde_json::to_vec_pretty(item)?).await?;
        let file = head_after(self.head().await?.as_ref(), item);
        write_atomic(&self.dir.join(HEAD), &serde_json::to_vec_pretty(&file)?)
            .await?;
        Ok(file.head)
    }
}

fn is(e: &SignedStateEntry, head: &HeadRef) -> bool {
    e.entry.seq == head.seq && e.entry_hash() == head.entry_hash
}
