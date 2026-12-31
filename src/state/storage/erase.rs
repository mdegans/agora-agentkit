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
//! An agent Agora holds nothing of goes the same way, with nobody to ask. And
//! so does **a version brought back** ([`AgentSeal::prepare_brought_back`]):
//! one entry, with its act, and then the state itself.

use super::*;
use crate::client::{Client, Error as ClientError, StateAuth};
use crate::client::{state_act_waits, state_blob_erased, state_conflict};
use crate::operator_signer::OperatorPublicKey;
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
    /// A sealed blob, `None` if it says that it was erased, or hasn't it
    async fn blob(
        &self,
        sha256: &Sha256Hex,
    ) -> Result<Option<Vec<u8>>, ClientError>;
    /// Whether it would take `act` now
    async fn ask(&self, act: &SignedStateAct) -> Result<Said, ClientError>;
    /// Send an entry with its content, and the operator's act where it holds
    /// one. An entry it took before is taken again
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
            Err(ClientError::Status { status, .. })
                if status == reqwest::StatusCode::NOT_FOUND =>
            {
                Ok(None)
            }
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
                self.client.post_acted_entry(self.auth, entry, act).await
            }
            None => self.client.post_state_entry(self.auth, entry).await,
        })
    }
}

/// Whose acts count on this machine
#[derive(Debug, Clone, Copy)]
pub struct Operator<'a> {
    /// Where a passkey must have signed
    pub site: &'a PasskeySite,
    /// Every key and passkey the agent's operators ever had, if the caller
    /// knows them: an act signed by another is none. `None`: only that it was
    /// signed is checked
    pub keys: Option<&'a [OperatorPublicKey]>,
}

impl Operator<'_> {
    pub(super) fn signed(&self, act: &SealedStateAct) -> Result<(), OpenError> {
        let key = act.signed().verify(self.site)?;
        match self.keys.is_none_or(|keys| keys.contains(key)) {
            true => Ok(()),
            false => Err(OpenError::NotTheirs),
        }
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
    /// Another run of [`AgentSeal::finish_erase`] is at it
    #[error("this agent's erase is being finished by another run: wait for it")]
    UnderWay,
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
    /// Prepared with Agora, and finished without `api`
    #[error(
        "this was begun with Agora, which may have taken it: only Agora can \
         say. To settle it nothing is sent, so uploads needn't be on"
    )]
    AskAgora,
    /// Agora has a tombstone after the line here that no act of the operator's
    /// stands behind. Nothing of it was recorded or deleted
    #[error(
        "Agora's history has an erase at entry {} that this agent's operator \
         didn't order, as far as this machine can tell: {why}. Nothing was \
         deleted here",
        entry.seq
    )]
    NotOrdered {
        entry: HeadRef,
        #[source]
        why: OpenError,
    },
    #[error("Agora's copy of sealed content {0} isn't what its entry says")]
    BadBlob(Sha256Hex),
    /// Bringing a version back would lose it
    #[error(
        "the agent's state now isn't in its history, and would be lost. It has \
         to be saved first"
    )]
    NotSaved,
    #[error("the agent's own state: {0}")]
    Local(String),
    #[error("the history doesn't verify: {0:?}")]
    Chain(Vec<ChainProblem>),
}

impl EraseError {
    /// Whether it ends without anybody doing anything to this agent's files:
    /// Agora or the disk is back, or the other run done. An Agora that answers
    /// and refuses, or that can't be understood, would do so again
    pub fn passes(&self) -> bool {
        match self {
            Self::Agora(ClientError::Status { status, .. }) => {
                !status.is_client_error()
                    || matches!(status.as_u16(), 408 | 425 | 429)
            }
            Self::Agora(e) => !e.is_unreadable_answer(),
            Self::UnderWay
            | Self::AskAgora
            | Self::Local(_)
            | Self::Open(OpenError::Io(_))
            | Self::Reopen(ReopenError::Open(OpenError::Io(_))) => true,
            Self::Seal(e) | Self::Reopen(ReopenError::Seal(e)) => matches!(
                e,
                SealError::Io(_) | SealError::Raced | SealError::NotRecovered
            ),
            _ => false,
        }
    }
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
    /// The hash of the agent's state that a version brought back replaces: it
    /// is in the history. `None` for an agent without one, and for an erase
    replaces: Option<Sha256Hex>,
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
    /// Contents fetched for entries of Agora's line that a reader here needs
    pub fetched: usize,
    pub removed: Removed,
    /// The version brought back, on the line now
    pub brought_back: Option<HeadRef>,
    /// The agent's state wasn't replaced by it: another was written meanwhile,
    /// and is the next to be saved; or the version's content is gone here
    pub state_kept: bool,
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

    /// The entries that were prepared
    pub(in crate::state) async fn erasing_entries(
        &self,
    ) -> Result<Vec<SignedStateEntry>, SealError> {
        let items = self.erasing().await?.map_or_else(Vec::new, |e| e.items);
        Ok(items.into_iter().map(|i| i.entry).collect())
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
        if api.is_some() {
            let lock = self.lock().await?;
            self.record_elsewhere(&lock, &line).await?;
        }
        Ok(EraseReady {
            aside: self.set_aside(&line, trusted).await?,
            line,
            agora: api.is_some(),
        })
    }

    /// Entries of Agora's that another machine wrote
    pub(super) async fn elsewhere_entries(
        &self,
    ) -> Result<Vec<SignedStateEntry>, SealError> {
        let there = read_record(self.dir.join(FROM_AGORA)).await?;
        Ok(there.map_or_else(Vec::new, |f: FromAgora| f.entries))
    }

    /// Keep what `line`, Agora's and verified, has that isn't recorded here.
    /// Without it, nothing here could be read along that line once Agora lost
    /// it, though the content is here
    pub(super) async fn record_elsewhere(
        &self,
        _lock: &SealLock,
        line: &[SignedStateEntry],
    ) -> Result<(), SealError> {
        let (here, _) = self.entries_here().await?;
        let here: HashSet<Sha256Hex> =
            here.iter().map(SignedStateEntry::entry_hash).collect();
        let missing: Vec<_> = line
            .iter()
            .filter(|e| !here.contains(&e.entry_hash()))
            .cloned()
            .collect();
        if missing.is_empty() {
            return Ok(());
        }
        let mut entries = self.elsewhere_entries().await?;
        entries.extend(missing);
        let bytes = serde_json::to_vec_pretty(&FromAgora { entries })?;
        write_atomic(&self.dir.join(FROM_AGORA), &bytes).await?;
        Ok(())
    }

    async fn erase_may_begin(&self) -> Result<HeadRef, SealError> {
        if self.is_erasing().await? {
            return Err(SealError::Erasing);
        }
        if self.is_refused().await? {
            return Err(SealError::Refused);
        }
        let head = self.head().await?.ok_or(SealError::NoHead)?;
        if !self.unfinished(&head).await?.is_empty() {
            return Err(SealError::NotRecovered);
        }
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
        let line = self.recorded_line(head).await?;
        let theirs = self.elsewhere_entries().await?;
        line.filter(|l| !l.iter().any(|e| theirs.contains(e)))
            .ok_or(EraseError::AgoraHolds)
    }

    /// The line to `head`, if all of it is recorded here
    async fn recorded_line(
        &self,
        head: HeadRef,
    ) -> Result<Option<Vec<SignedStateEntry>>, SealError> {
        let (here, _) = self.entries_here().await?;
        let tip = here.iter().find(|e| e.entry_hash() == head.entry_hash);
        Ok(tip.and_then(|tip| line_to(&here, tip)))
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
            replaces: None,
        };
        self.write_erasing(&erasing).await
    }

    async fn write_erasing(&self, erasing: &Erasing) -> Result<(), EraseError> {
        let bytes =
            serde_json::to_vec_pretty(erasing).map_err(SealError::from)?;
        write_atomic(&self.dir.join(ERASING), &bytes)
            .await
            .map_err(SealError::from)?;
        Ok(())
    }

    /// Work out bringing back the version `act` names, and seal it into the
    /// same `sealed/erasing.json`: opened here, from whichever line it opens
    /// on, so it is that version and no other. No history and no state has
    /// changed. `ready` and `site` as in
    /// [`prepare_erase`](Self::prepare_erase); `act` names the last entry of
    /// its line as the place.
    ///
    /// `local` is the agent's own store, to be read only: its state goes to the
    /// history first if it isn't there ([`EraseError::NotSaved`]).
    ///
    /// Then [`finish_erase`](Self::finish_erase), which also writes the state
    pub async fn prepare_brought_back<L: MarkedLocal>(
        &self,
        _lock: &SealLock,
        keys: &SealKeys,
        ready: &EraseReady,
        act: &SealedStateAct,
        site: &PasskeySite,
        local: &L,
    ) -> Result<(), EraseError> {
        self.erase_may_begin().await?;
        if self.seal_failed().await?.is_some() {
            return Err(EraseError::NotSaved);
        }
        act.act().check()?;
        act.signed().verify(site)?;
        let Deed::BringBack { version, after } = act.act().deed else {
            return Err(ActError::AnotherDeed.into());
        };
        if act.act().agent_id != self.agent_id {
            return Err(ActError::AnotherAgent.into());
        }
        let (head, versions) = self.line_here(&ready.line).await?;
        if after != head.entry_hash {
            return Err(ActError::AnotherPlace.into());
        }
        if ready.agora && !self.outbox().await?.is_empty() {
            return Err(EraseError::NotSent(self.outbox().await?.len()));
        }
        self.allowed(
            &versions,
            head,
            StateEntryKind::Snapshot,
            version,
            BlobEncoding::Keyframe,
        )?;
        let opened = self
            .open_anywhere(keys, &ready.line, &ready.aside, &version)
            .await?;
        let state = as_reloaded(&opened.state).map_err(SealError::from)?;
        let at = self.head().await?;
        let now = local.state_now(self.agent_id).await;
        let now = now.map_err(|e| EraseError::Local(e.to_string()))?;
        let replaces = now.as_ref().map(plaintext_hash);
        if let Some(now) = &replaces
            && at.as_ref().and_then(|h| h.plaintext_sha256) != Some(*now)
            && !self
                .is_a_version(keys, &ready.line, &ready.aside, now)
                .await?
        {
            return Err(EraseError::NotSaved);
        }
        let append = Append {
            kind: StateEntryKind::Snapshot,
            plaintext: &codec::plaintext_brought_back(&state, act),
            // As for any state: a load compares the state's own hash
            plaintext_sha256: Some(plaintext_hash(&state)),
            state_at: Utc::now(),
            parent: Some(head),
        };
        let policy = KeyframePolicy::default();
        let about = About::Whole(version);
        let item = self
            .seal_item(keys, &policy, append, about, at.as_ref())
            .await?;
        self.write_erasing(&Erasing {
            agora: ready.agora,
            act: None,
            accepted: Vec::new(),
            items: vec![item],
            replaces,
        })
        .await
    }

    /// Finish what [`prepare_erase`](Self::prepare_erase) or
    /// [`prepare_brought_back`](Self::prepare_brought_back) prepared, from
    /// wherever it was cut, and take over what Agora has that isn't here. Also
    /// with nothing prepared.
    ///
    /// **When a start must call it**, with `go_on` false, once
    /// [`recover`](Self::recover) finished a cut save. Then nothing more is
    /// sent: what Agora took stands, and the rest is dropped, for the operator
    /// to ask again. In any of these:
    ///
    /// 1. [`is_erasing`](Self::is_erasing): until it ran, nothing is saved
    ///    sealed ([`SealError::Erasing`]).
    /// 2. Agora's head isn't one that is recorded here: another machine
    ///    erased, or a backup of this one was put back.
    /// 3. [`check_erase`](Self::check_erase) names content of an erased
    ///    version that is still here, as after
    ///    [`rebase_onto`](Self::rebase_onto) a line another machine erased on.
    ///
    /// 4. [`EraseCheck::to_fetch`](super::EraseCheck::to_fetch) names
    ///    something: what the line is read from now, or a tombstone's reason,
    ///    is on Agora only. A runner that doesn't know
    ///    `from_agora.json` swept it, or this machine never had it.
    ///
    /// In no other is there anything for it to do, and it needn't be called.
    /// None of them is lost by coming late: what is still here stays readable
    /// until it ran. `api` is needed for an agent Agora has anything of,
    /// whether or not uploads are on.
    ///
    /// If neither [`Erased::tombstones`] nor [`Erased::not_erased`] names
    /// anything after a [`prepare_erase`](Self::prepare_erase), another run
    /// settled it between the two calls: look at the line.
    ///
    /// - Agora is asked about an erase before the first entry goes. A no, then
    ///   or to a tombstone, ends it: [`Erased::not_erased`]. A version brought
    ///   back is one entry, so sending that is the question.
    /// - An error leaves everything where it is, and until it is run again
    ///   nothing is sealed ([`SealError::Erasing`]). **But never for good:**
    ///   with `go_on` false, any error that a later run would meet again drops
    ///   what was prepared, and is returned once. What is left are the ones that
    ///   end by themselves ([`EraseError::passes`]).
    /// - Where nobody is asked, `go_on` changes nothing: the act counts as it
    ///   is.
    /// - A version brought back is recorded, and then its state is written to
    ///   `local`, the agent's own store, before the file goes, under the agent's
    ///   lock. Only over the state it was prepared for, which is in the history
    ///   ([`Erased::state_kept`]).
    ///
    /// **Taking over:** Agora may be ahead by tombstones and versions stored
    /// again, which only this agent's key could write: the file was lost, a
    /// backup of this machine restored, or another machine erased. They are
    /// fetched and recorded here, up to the first state: that one stays the
    /// operator's to settle, as ever. A tombstone is only taken over with an act
    /// in it that `operator` signed ([`EraseError::NotOrdered`]).
    pub async fn finish_erase<L: MarkedLocal>(
        &self,
        keys: &SealKeys,
        api: Option<&dyn EraseApi>,
        trusted: &TrustedKeys,
        operator: Operator<'_>,
        local: &mut L,
        go_on: bool,
    ) -> Result<Erased, EraseError> {
        let _only = self.finishing()?;
        let done = self
            .finish(keys, api, trusted, operator, local, go_on)
            .await;
        if let Err(e) = &done
            && !go_on
            && !e.passes()
        {
            // It may have been recorded just now
            if let Err(e) = self.put_recorded(keys, local).await {
                tracing::error!(
                    agent_id = %self.agent_id,
                    error = %e,
                    "a version was brought back, and isn't the agent's state"
                );
            }
            self.drop_erasing().await?;
        }
        done
    }

    /// Keep any other run of [`finish_erase`](Self::finish_erase) out, over the
    /// network calls too, which the agent's lock isn't held for. Let go of with
    /// the process
    fn finishing(&self) -> Result<std::fs::File, EraseError> {
        let open = || {
            std::fs::create_dir_all(&self.dir)?;
            std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(self.dir.join(FINISHING))
        };
        let file = open().map_err(SealError::from)?;
        match file.try_lock() {
            Ok(()) => Ok(file),
            Err(std::fs::TryLockError::WouldBlock) => Err(EraseError::UnderWay),
            Err(std::fs::TryLockError::Error(e)) => {
                Err(SealError::from(e).into())
            }
        }
    }

    /// Whether `state` is that of a version recorded here and not erased
    async fn is_a_version(
        &self,
        keys: &SealKeys,
        line: &[SignedStateEntry],
        aside: &SetAside,
        state: &Sha256Hex,
    ) -> Result<bool, SealError> {
        let recorded = self.states_here().await?;
        for v in self.versions_here(line, aside) {
            let read = match recorded.get(&v.entry_hash) {
                Some(said) if said != state => continue,
                // Recorded, and that it opens: it may be erased, or not be here
                _ => self.open_anywhere(keys, line, aside, &v.entry_hash).await,
            };
            if read.is_ok_and(|o| plaintext_hash(&o.state) == *state) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Write the state of a version brought back that is the head already, if
    /// its content is here: nobody has to be asked. `None` if there is none,
    /// else whether the agent's state was kept
    async fn put_recorded<L: MarkedLocal>(
        &self,
        keys: &SealKeys,
        local: &mut L,
    ) -> Result<Option<bool>, EraseError> {
        let Some(erasing) = self.erasing().await? else {
            return Ok(None);
        };
        let head = self.head().await?.ok_or(SealError::NoHead)?.head;
        let back = erasing.items.iter().find(|i| i.brings_back());
        let Some(item) = back.filter(|i| is(&i.entry, &head)) else {
            return Ok(None);
        };
        let blob = item.entry.entry.blob.as_ref().ok_or(OpenError::NoBlob)?;
        let path = self.dir.join(BLOBS).join(blob.sha256.to_hex());
        if !exists(&path).await.map_err(SealError::from)? {
            return Ok(None);
        }
        let done = self.put_back(keys, item, erasing.replaces, local, false);
        done.await.map(Some)
    }

    /// Make the state of `item` the agent's, unless that is another by now than
    /// `replaces`. Whether it was kept
    async fn put_back<L: MarkedLocal>(
        &self,
        keys: &SealKeys,
        item: &OutboxItem,
        replaces: Option<Sha256Hex>,
        local: &mut L,
        go_on: bool,
    ) -> Result<bool, EraseError> {
        // A session's save holds it over its write of the state and the note
        // that this one wasn't sealed
        let _lock = self.lock().await?;
        if self.seal_failed().await?.is_some() {
            return Ok(true);
        }
        match local.state_now(self.agent_id).await {
            Ok(None) => {}
            Ok(Some(now)) => {
                let now = Some(plaintext_hash(&now));
                if now == item.plaintext_sha256 {
                    return Ok(false);
                }
                if now != replaces {
                    return Ok(true);
                }
            }
            // Damaged, maybe for good: never written over
            Err(e) if !go_on => {
                tracing::error!(
                    agent_id = %self.agent_id,
                    error = %e,
                    "the agent's state can't be read: the version brought back \
                     isn't written over it"
                );
                return Ok(true);
            }
            Err(e) => return Err(EraseError::Local(e.to_string())),
        }
        step().await.map_err(SealError::from)?;
        match self.open_state(keys, &item.entry.entry, None).await {
            Ok(state) => local
                .save_marked(self.agent_id, state)
                .await
                .map(|()| false)
                .map_err(|e| EraseError::Local(e.to_string())),
            // Swept by an older runner: the start check finds that the state
            // isn't the head's
            Err(e) if !go_on && !matches!(e, OpenError::Io(_)) => Ok(true),
            Err(e) => Err(e.into()),
        }
    }

    /// Give up what was prepared. A file that doesn't parse is kept under
    /// another name
    async fn drop_erasing(&self) -> Result<(), SealError> {
        let lock = self.lock().await?;
        let path = self.dir.join(ERASING);
        match self.erasing().await {
            Ok(None) => return Ok(()),
            Ok(Some(_)) => tokio::fs::remove_file(&path).await?,
            Err(SealError::UnreadableRecord(_)) => {
                let at = Utc::now().format("%Y%m%dT%H%M%S%3fZ");
                let to = format!("{ERASING}.damaged.{at}");
                tokio::fs::rename(&path, self.dir.join(to)).await?;
            }
            Err(e) => return Err(e),
        }
        sync_dir(&self.dir).await?;
        self.sweep_unnamed(&lock).await?;
        Ok(())
    }

    async fn finish<L: MarkedLocal>(
        &self,
        keys: &SealKeys,
        api: Option<&dyn EraseApi>,
        trusted: &TrustedKeys,
        operator: Operator<'_>,
        local: &mut L,
        go_on: bool,
    ) -> Result<Erased, EraseError> {
        let mut out = Erased::default();
        let erasing = self.erasing().await?;
        let head = self.head().await?.ok_or(SealError::NoHead)?;
        // But for an entry of its own, recorded before the head was moved
        let own = |i: &OutboxItem| {
            let items = erasing.iter().flat_map(|e| &e.items);
            items.into_iter().any(|own| own.entry == i.entry)
        };
        if self.unfinished(&head).await?.iter().any(|(i, _)| !own(i)) {
            return Err(SealError::NotRecovered.into());
        }
        let put = self.put_recorded(keys, local).await?;
        let agora = match (&erasing, api) {
            (Some(e), None) if e.agora => return Err(EraseError::AskAgora),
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
                out.taken_over =
                    self.take_over(keys, api, &chain, items, operator).await?;
                chain
            }
            None => Vec::new(),
        };
        let Some(erasing) = &erasing else {
            // A tombstone here, and the content too: the file was lost between,
            // or the line is one another machine erased on
            let head = self.head().await?.ok_or(SealError::NoHead)?.head;
            let at = line.iter().position(|e| is(e, &head));
            line.truncate(at.map_or(0, |i| i + 1));
            if let (Some(api), false) = (agora, line.is_empty()) {
                out.fetched = self.fetch_missing(api, &line).await?;
            }
            if self.erased_is_here(&line).await? {
                let lock = self.lock().await?;
                self.settle(
                    &lock,
                    keys,
                    &line,
                    trusted,
                    operator,
                    &[],
                    None,
                    &mut out,
                )
                .await?;
            }
            return Ok(out);
        };
        let act = match &erasing.act {
            Some(sealed) => match self.open_tombstone(keys, sealed).await {
                Ok(act) => Some(act),
                // Sealed under another key, or swept by an older runner that
                // didn't know the file
                Err(e) if !go_on && !matches!(e, OpenError::Io(_)) => None,
                Err(e) => return Err(e.into()),
            },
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
        // With nobody to ask: all of it, or nothing. An older runner that
        // didn't know the file may have swept what was sealed
        let whole = agora.is_some() || self.all_here(&items[done..]).await?;
        let mut goes = follows && whole && (go_on || agora.is_none());
        // Its word for what only set-aside lines have: it took the act (below),
        // or says yes to one that names nothing more of the main line
        let mut yes = goes && agora.is_none();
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
            let lock = self.lock().await?;
            let to = if agora.is_some() { SENT } else { OUTBOX };
            head = self.commit_taken(&lock, item, to).await?;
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
        if let Some(item) = items[..done].iter().find(|i| i.brings_back()) {
            out.brought_back = Some(aside::head_of(&item.entry));
            out.state_kept = match put {
                Some(kept) => kept,
                None => {
                    self.fetch_own(agora, item).await?;
                    self.put_back(keys, item, erasing.replaces, local, go_on)
                        .await?
                }
            };
        }
        match agora {
            // Up to here: Agora's may have gone on, or be an earlier one now
            Some(_) => {
                let at = line.iter().position(|e| is(e, &head));
                line.truncate(at.map_or(0, |i| i + 1));
            }
            // Whether or not something was sent meanwhile
            None => line = self.recorded_line(head).await?.unwrap_or_default(),
        }
        let lock = self.lock().await?;
        let rest =
            match line.is_empty() || items.iter().any(|i| i.brings_back()) {
                // Settled with Agora's line, which isn't this one any more; or
                // nothing was erased
                true => Ok(()),
                false => {
                    let accepted = &erasing.accepted;
                    let act = act.as_ref().map(|act| (act, yes));
                    self.settle(
                        &lock, keys, &line, trusted, operator, accepted, act,
                        &mut out,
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

    /// Whether the content of each of `items` is here
    async fn all_here(&self, items: &[OutboxItem]) -> Result<bool, SealError> {
        for blob in items.iter().filter_map(|i| i.entry.entry.blob.as_ref()) {
            let path = self.dir.join(BLOBS).join(blob.sha256.to_hex());
            if !exists(&path).await? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether content of a version erased on `line` is still in a file
    async fn erased_is_here(
        &self,
        line: &[SignedStateEntry],
    ) -> Result<bool, SealError> {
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
        operator: Operator<'_>,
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
            .remove_erased_blobs(lock, keys, line, trusted, operator, accepted)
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
        let act = self.act_in(keys, entry).await?;
        let act = act.as_ref().map(SealedStateAct::signed);
        Ok(api.send(&item.entry, &sealed, act).await?)
    }

    /// Record what `chain` has after the local head, up to the first entry that
    /// neither an erase writes nor was prepared here: from `items` where it is
    /// one of them. How many
    async fn take_over(
        &self,
        keys: &SealKeys,
        api: &dyn EraseApi,
        chain: &[SignedStateEntry],
        items: &[OutboxItem],
        operator: Operator<'_>,
    ) -> Result<usize, EraseError> {
        let head = self.head().await?.ok_or(SealError::NoHead)?.head;
        let Some(at) = chain.iter().position(|e| is(e, &head)) else {
            return Ok(0);
        };
        let ours = |e: &SignedStateEntry| items.iter().find(|i| i.entry == *e);
        let mut n = 0;
        for e in &chain[at + 1..] {
            let prepared = ours(e);
            let sealed = match (prepared, e.entry.kind) {
                (Some(item), _) => {
                    // Sealed here, and maybe swept since by an older runner
                    self.fetch_own(Some(api), item).await?;
                    None
                }
                (None, StateEntryKind::Deleted | StateEntryKind::Reencoded) => {
                    let sealed = self.of_agora(api, chain, e).await?;
                    if e.entry.kind == StateEntryKind::Deleted {
                        let act = sealed
                            .as_deref()
                            .ok_or(OpenError::NoBlob)
                            .and_then(|s| act_sealed(keys, &e.entry, s))
                            .and_then(|act| operator.signed(&act));
                        act.map_err(|why| EraseError::NotOrdered {
                            entry: aside::head_of(e),
                            why,
                        })?;
                    }
                    sealed
                }
                _ => break,
            };
            // The content and its record at once, or a sweep takes the first
            let lock = self.lock().await?;
            let head = self.head().await?.ok_or(SealError::NoHead)?;
            if let Some(sealed) = &sealed {
                self.write_blob(sealed).await?;
            }
            let item = prepared.cloned().unwrap_or_else(|| OutboxItem {
                ord: head.next_ord,
                entry: e.clone(),
                plaintext_sha256: None,
                keyframe_after: None,
                displaced: None,
                beside: false,
                erased_state: None,
            });
            self.commit_taken(&lock, &item, SENT).await?;
            n += 1;
        }
        Ok(n)
    }

    /// The content of `e`, an entry of `chain`. `None` only where a tombstone
    /// further on erased the version it stored again: Agora's word alone isn't
    /// enough, for what it replaces may go next
    async fn of_agora(
        &self,
        api: &dyn EraseApi,
        chain: &[SignedStateEntry],
        e: &SignedStateEntry,
    ) -> Result<Option<Vec<u8>>, EraseError> {
        let Some(blob) = &e.entry.blob else {
            return Ok(None);
        };
        let sealed = api.blob(&blob.sha256).await?;
        let erased = || {
            let of = e.entry.target;
            e.entry.kind == StateEntryKind::Reencoded
                && chain.iter().any(|t| {
                    t.entry.kind == StateEntryKind::Deleted
                        && t.entry.target == of
                })
        };
        match &sealed {
            Some(s) if sha256(s) == blob.sha256 => Ok(sealed),
            None if erased() => Ok(None),
            _ => Err(EraseError::BadBlob(blob.sha256)),
        }
    }

    async fn write_blob(&self, sealed: &[u8]) -> Result<(), SealError> {
        let path = self.dir.join(BLOBS).join(sha256(sealed).to_hex());
        if !exists(&path).await? {
            write_atomic(&path, sealed).await?;
        }
        Ok(())
    }

    /// The entries of `line` whose content a reader needs and isn't here: where
    /// a version that was stored again is read from now, and the reasons of its
    /// tombstones
    pub(super) async fn to_fetch<'l>(
        &self,
        line: &'l [SignedStateEntry],
    ) -> Result<Vec<&'l SignedStateEntry>, SealError> {
        let versions = Versions::of(line);
        let read: HashSet<Sha256Hex> = versions
            .iter()
            .filter(|v| v.erased_by.is_none())
            .filter_map(|v| versions.copy_of(&v.head.entry_hash))
            .flat_map(|c| [Some(c.entry.entry_hash), c.base])
            .flatten()
            .collect();
        let mut out = Vec::new();
        for e in line.iter().filter(|e| {
            e.entry.kind == StateEntryKind::Deleted
                || e.entry.kind == StateEntryKind::Reencoded
                    && read.contains(&e.entry_hash())
        }) {
            if let Some(blob) = &e.entry.blob
                && !exists(&self.dir.join(BLOBS).join(blob.sha256.to_hex()))
                    .await?
            {
                out.push(e);
            }
        }
        Ok(out)
    }

    /// Fetch what [`to_fetch`](Self::to_fetch) names. For a line another machine
    /// wrote on, which this one was rebased onto. What Agora doesn't give is
    /// left, and what it would replace here stays
    /// ([`remove_erased_blobs`](Self::remove_erased_blobs)). How many
    async fn fetch_missing(
        &self,
        api: &dyn EraseApi,
        line: &[SignedStateEntry],
    ) -> Result<usize, EraseError> {
        let mut n = 0;
        for e in self.to_fetch(line).await? {
            let sealed = match self.of_agora(api, line, e).await {
                Ok(Some(sealed)) => sealed,
                Ok(None) => continue,
                Err(EraseError::BadBlob(b)) => {
                    tracing::error!(
                        agent_id = %self.agent_id,
                        seq = e.entry.seq,
                        blob = %b,
                        "Agora's copy of a stored-again version or of a \
                         tombstone isn't there, or isn't what its entry says"
                    );
                    continue;
                }
                Err(e) => return Err(e),
            };
            // Named already, or a sweep would take it
            let _lock = self.lock().await?;
            self.write_blob(&sealed).await?;
            n += 1;
        }
        Ok(n)
    }

    /// The content of an entry Agora took, if it isn't here any more
    async fn fetch_own(
        &self,
        agora: Option<&dyn EraseApi>,
        item: &OutboxItem,
    ) -> Result<(), EraseError> {
        let (Some(api), Some(blob)) = (agora, &item.entry.entry.blob) else {
            return Ok(());
        };
        if self.read_blob(&blob.sha256).await.is_err()
            && let Some(sealed) = api.blob(&blob.sha256).await?
            && sha256(&sealed) == blob.sha256
        {
            let _lock = self.lock().await?;
            self.write_blob(&sealed).await?;
        }
        Ok(())
    }

    /// Record `item`, which the line goes on with, in `to` and move the head:
    /// a cut between them is run again. Only where it follows the head, which
    /// another run may have moved ([`SealError::Raced`])
    pub(in crate::state) async fn commit_taken(
        &self,
        _lock: &SealLock,
        item: &OutboxItem,
        to: &str,
    ) -> Result<HeadRef, SealError> {
        let old = self.head().await?.ok_or(SealError::NoHead)?;
        if is(&item.entry, &old.head) {
            return Ok(old.head);
        }
        if item.entry.entry.prev_hash != Some(old.head.entry_hash) {
            return Err(SealError::Raced);
        }
        let path = self.dir.join(to).join(ord_name(item.ord, "json"));
        write_atomic(&path, &serde_json::to_vec_pretty(item)?).await?;
        let file = head_after(Some(&old), item);
        write_atomic(&self.dir.join(HEAD), &serde_json::to_vec_pretty(&file)?)
            .await?;
        Ok(file.head)
    }
}

/// The act in `sealed`, the content of `tombstone`, if it is this entry's
fn act_sealed(
    keys: &SealKeys,
    tombstone: &StateEntry,
    sealed: &[u8],
) -> Result<SealedStateAct, OpenError> {
    if tombstone.key_gen != keys.key_gen {
        return Err(OpenError::KeyGen(tombstone.key_gen));
    }
    let compressed = open_entry_blob(&keys.state_key, tombstone, sealed)?;
    let plaintext = codec::decompress(&compressed, None)?;
    let act = SealedStateAct::from_plaintext(&plaintext)?;
    act.signed().fits(tombstone)?;
    Ok(act)
}

fn is(e: &SignedStateEntry, head: &HeadRef) -> bool {
    e.entry.seq == head.seq && e.entry_hash() == head.entry_hash
}
